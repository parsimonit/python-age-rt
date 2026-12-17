"""Resource limits, WrongPassphraseError, two-phase unlock, and API hygiene."""

import io
import os
import subprocess
import sys
import textwrap

import pytest
from conftest import FILE_KEY, craft_header

import age_rt
from age_rt import (
    CHUNK_SIZE,
    AgeAutoDecoder,
    AgeDecoder,
    AgeEncoder,
    AgeRTDecoder,
    AgeRTEncoder,
    ChunkAuthenticationError,
    DecodeError,
    HeaderParseError,
    WrongPassphraseError,
    _b64_encode,
    _encode_age_scrypt_header,
    iter_decode_callable,
    iter_decode_chunks,
)

AGE_ID = "age-encryption.org/v1"
RT_ID = "github.com/parsimonit/age-rt-encryption/v0.2"
SCRYPT_BODY = "A" * 43  # 32 bytes, canonical


def scrypt_stanza(work_factor="10", salt=None, body=SCRYPT_BODY) -> str:
    salt = _b64_encode(bytes(16)) if salt is None else salt
    return f"-> scrypt {salt} {work_factor}\n{body}\n"


@pytest.fixture
def no_kdf(monkeypatch):
    """Fail the test if any key derivation is attempted."""

    def boom(*args, **kwargs):
        raise AssertionError("KDF must not be called")

    monkeypatch.setattr(age_rt, "_scrypt_derive", boom)


def decode_all(wire: bytes, decoder) -> list[bytes]:
    return list(iter_decode_callable(io.BytesIO(wire).read, decoder))


# ---------------------------------------------------------------- chunk limits


def test_auto_decoder_rejects_oversized_age_chunk_param(no_kdf):
    """Reproduced bug: chunk=1099511627776 was accepted and bytes_wanted became ~1 TiB."""
    header = craft_header(scrypt_stanza(), identifier=f"{AGE_ID}?chunk=1099511627776")
    decoder = AgeAutoDecoder("pw", max_chunk_size=1024)
    with pytest.raises(HeaderParseError, match="exceeds"):
        decode_all(header + bytes(16), decoder)
    assert decoder.bytes_wanted <= 1024 + 16


def test_auto_decoder_real_header_chunk_bomb():
    header = _encode_age_scrypt_header(
        "pw", os.urandom(16), os.urandom(16), f"{AGE_ID}?chunk=1099511627776", work_factor=10
    )
    with pytest.raises(HeaderParseError):
        decode_all(header + bytes(16), AgeAutoDecoder("pw", max_chunk_size=1024))


def test_auto_decoder_applies_limit_to_both_formats():
    encoder = AgeEncoder.from_passphrase("pw", chunk_size=2048, work_factor=10)
    wire = encoder.get_header() + encoder.encode_chunk(b"x")
    assert decode_all(wire, AgeAutoDecoder("pw", max_chunk_size=2048)) == [b"x"]
    with pytest.raises(HeaderParseError, match="exceeds"):
        decode_all(wire, AgeAutoDecoder("pw", max_chunk_size=1024))
    rt = AgeRTEncoder.from_passphrase("pw", max_chunk_size=2048, work_factor=10)
    wire = rt.get_header() + rt.encode_chunk(b"x", is_final=True)
    assert decode_all(wire, AgeAutoDecoder("pw", max_chunk_size=2048)) == [b"x"]
    with pytest.raises(HeaderParseError, match="exceeds"):
        decode_all(wire, AgeAutoDecoder("pw", max_chunk_size=1024))


@pytest.mark.parametrize(
    "identifier",
    [
        f"{AGE_ID}?chunk=²",
        f"{AGE_ID}?chunk=0",
        f"{AGE_ID}?chunk=01",
        f"{AGE_ID}?chunk=abc",
        f"{AGE_ID}?chunk",
        f"{AGE_ID}?chunk=-1",
        f"{AGE_ID}?chunk=1&chunk=2",
        f"{AGE_ID}?foo=1",
        f"{AGE_ID}?maxchunk=1024",
        f"{RT_ID}?maxchunk=0",
        f"{RT_ID}?maxchunk=١",
        f"{RT_ID}?foo=1",
        f"{RT_ID}?chunk=1024",
        f"{RT_ID}?",
    ],
)
@pytest.mark.parametrize("decoder_cls", [AgeDecoder, AgeRTDecoder, AgeAutoDecoder])
def test_invalid_identifier_params_rejected_before_kdf(identifier, decoder_cls, no_kdf):
    header = craft_header(scrypt_stanza(), identifier=identifier)
    with pytest.raises(HeaderParseError):
        decode_all(header, decoder_cls("pw"))


def test_non_ascii_header_is_header_parse_error(no_kdf):
    header = b"age-encryption.org/v1\n-> scrypt \xff\xfe 10\nAAAA\n--- AAAA\n"
    with pytest.raises(HeaderParseError):
        decode_all(header, AgeAutoDecoder("pw"))


def test_unknown_identifier_does_not_call_kdf(no_kdf):
    header = craft_header(scrypt_stanza(), identifier="example.org/other/v9")
    for decoder in (AgeDecoder("pw"), AgeRTDecoder("pw"), AgeAutoDecoder("pw")):
        with pytest.raises(HeaderParseError):
            decode_all(header + bytes(16), decoder)


# ---------------------------------------------------------------- work factor


@pytest.mark.parametrize("work_factor", [10, 12])
def test_work_factor_roundtrip(work_factor):
    rt = AgeRTEncoder.from_passphrase("pw", work_factor=work_factor)
    assert f" {work_factor}\n".encode() in rt.get_header()
    wire = rt.get_header() + rt.encode_chunk(b"rt", is_final=True)
    assert decode_all(wire, AgeRTDecoder("pw")) == [b"rt"]
    age = AgeEncoder.from_passphrase("pw", work_factor=work_factor)
    assert f" {work_factor}\n".encode() in age.get_header()
    wire = age.get_header() + age.encode_chunk(b"age")
    assert decode_all(wire, AgeDecoder("pw")) == [b"age"]
    assert decode_all(wire, AgeAutoDecoder("pw")) == [b"age"]


def test_max_work_factor_rejects_before_kdf(monkeypatch):
    wire = AgeRTEncoder.from_passphrase("pw", work_factor=12)
    data = wire.get_header() + wire.encode_chunk(b"x", is_final=True)
    calls = []
    real = age_rt._scrypt_derive
    monkeypatch.setattr(age_rt, "_scrypt_derive", lambda *a: calls.append(a) or real(*a))
    for decoder in (
        AgeRTDecoder("pw", max_work_factor=10),
        AgeAutoDecoder("pw", max_work_factor=10),
    ):
        with pytest.raises(HeaderParseError, match="max_work_factor"):
            decode_all(data, decoder)
    assert calls == []
    assert decode_all(data, AgeRTDecoder("pw", max_work_factor=12)) == [b"x"]


def test_work_factor_above_default_max_rejected_without_kdf(no_kdf):
    header = craft_header(scrypt_stanza("23"))
    with pytest.raises(HeaderParseError, match="max_work_factor"):
        decode_all(header, AgeDecoder("pw"))
    with pytest.raises(HeaderParseError, match="max_work_factor"):
        decode_all(craft_header(scrypt_stanza("30")), AgeAutoDecoder("pw"))


@pytest.mark.parametrize("bad", [0, 31, -1])
def test_work_factor_arguments_validated(bad):
    with pytest.raises(ValueError, match="work_factor"):
        AgeRTEncoder.from_passphrase("pw", work_factor=bad)
    with pytest.raises(ValueError, match="work_factor"):
        AgeEncoder.from_passphrase("pw", work_factor=bad)
    for cls in (AgeRTDecoder, AgeDecoder, AgeAutoDecoder):
        with pytest.raises(ValueError, match="max_work_factor"):
            cls("pw", max_work_factor=bad)


def test_work_factor_is_keyword_only():
    with pytest.raises(TypeError):
        AgeRTEncoder.from_passphrase("pw", CHUNK_SIZE, 10)  # type: ignore[misc]
    with pytest.raises(TypeError):
        AgeRTDecoder("pw", CHUNK_SIZE, 10)  # type: ignore[misc]


@pytest.mark.parametrize(
    "stanza",
    [
        scrypt_stanza("0"),
        scrypt_stanza("010"),
        scrypt_stanza("+10"),
        scrypt_stanza("0x10"),
        scrypt_stanza("1x"),
        scrypt_stanza("100"),
        scrypt_stanza("99999999999999999999"),
        scrypt_stanza(salt=_b64_encode(bytes(15))),
        scrypt_stanza(salt=_b64_encode(bytes(17))),
        scrypt_stanza(salt="AAAAAAAAAAAAAAAAAAAAAB"),  # non-canonical 16-byte salt
        scrypt_stanza(body="A" * 42),
        scrypt_stanza(body="A" * 44),
        "-> scrypt " + _b64_encode(bytes(16)) + "\n" + SCRYPT_BODY + "\n",
        "-> scrypt " + _b64_encode(bytes(16)) + " 10 extra\n" + SCRYPT_BODY + "\n",
        scrypt_stanza() + scrypt_stanza(),
        scrypt_stanza() + "-> X25519 abc\nAAAA\n",
        "-> X25519 abc\nAAAA\n" + scrypt_stanza(),
    ],
)
def test_malformed_scrypt_stanza_is_header_error_without_kdf(stanza, no_kdf):
    header = craft_header(stanza)
    with pytest.raises(HeaderParseError):
        decode_all(header, AgeDecoder("pw"))


def test_kdf_failure_is_header_parse_error(monkeypatch):
    def fail(*args):
        raise MemoryError

    monkeypatch.setattr(age_rt, "_scrypt_derive", fail)
    header = craft_header(scrypt_stanza())
    with pytest.raises(HeaderParseError, match="cannot be computed"):
        decode_all(header + bytes(16), AgeDecoder("pw"))


# ---------------------------------------------------------------- WrongPassphraseError


def test_wrong_passphrase_error_hierarchy():
    assert issubclass(WrongPassphraseError, DecodeError)
    assert issubclass(WrongPassphraseError, age_rt.AgeRTError)
    assert not issubclass(WrongPassphraseError, ChunkAuthenticationError)
    assert not issubclass(ChunkAuthenticationError, WrongPassphraseError)
    assert "WrongPassphraseError" in age_rt.__all__


def test_wrong_passphrase_all_decoders():
    rt = AgeRTEncoder.from_passphrase("right", work_factor=10)
    rt_wire = rt.get_header() + rt.encode_chunk(b"x", is_final=True)
    age = AgeEncoder.from_passphrase("right", work_factor=10)
    age_wire = age.get_header() + age.encode_chunk(b"x")
    for wire, decoder in (
        (rt_wire, AgeRTDecoder("wrong")),
        (age_wire, AgeDecoder("wrong")),
        (rt_wire, AgeAutoDecoder("wrong")),
        (age_wire, AgeAutoDecoder("wrong")),
    ):
        with pytest.raises(WrongPassphraseError) as info:
            decode_all(wire, decoder)
        assert not str(info.value).rstrip().endswith(":")


@pytest.mark.parametrize("stanza_type", ["Scrypt", "SCRYPT", "X25519", "ssh-ed25519", "scrypt2"])
@pytest.mark.parametrize("decoder_cls", [AgeDecoder, AgeRTDecoder, AgeAutoDecoder])
def test_header_without_scrypt_stanza_is_wrong_passphrase(stanza_type, decoder_cls, no_kdf):
    identifier = RT_ID if decoder_cls is AgeRTDecoder else AGE_ID
    header = craft_header(f"-> {stanza_type} abc\nAAAA\n", identifier=identifier)
    with pytest.raises(WrongPassphraseError):
        decode_all(header + bytes(16), decoder_cls("pw"))


def test_wrong_header_mac_with_right_passphrase_is_header_error():
    header = _encode_age_scrypt_header("pw", FILE_KEY, bytes(16), AGE_ID, work_factor=10)
    tampered = header.replace(b"\n-> scrypt", b"\n-> scrypt", 1)
    # Flip one MAC character (keeping canonical base64: change a middle character)
    idx = len(tampered) - 20
    tampered = (
        tampered[:idx] + (b"B" if tampered[idx : idx + 1] != b"B" else b"C") + tampered[idx + 1 :]
    )
    with pytest.raises(HeaderParseError, match="MAC"):
        decode_all(tampered + bytes(16), AgeDecoder("pw"))


# ---------------------------------------------------------------- two-phase unlock


@pytest.mark.parametrize(
    ("encoder_cls", "decoder_cls", "kind"),
    [
        (AgeRTEncoder, AgeRTDecoder, "rt"),
        (AgeEncoder, AgeDecoder, "age"),
        (AgeEncoder, AgeAutoDecoder, "age"),
        (AgeRTEncoder, AgeAutoDecoder, "rt"),
    ],
)
def test_unlock_sequence(encoder_cls, decoder_cls, kind):
    encoder = encoder_cls.from_passphrase("pw", work_factor=10)
    tail = (
        encoder.encode_chunk(b"data", is_final=True)
        if kind == "rt"
        else encoder.encode_chunk(b"data")
    )
    wire = encoder.get_header() + tail
    header_len = len(encoder.get_header()) - 16

    decoder = decoder_cls("pw")
    assert decoder.unlock_pending is False
    decoder.unlock()  # no-op before the header
    for i in range(header_len):
        decoder.feed(wire[i : i + 1])
        if i < header_len - 1:
            assert decoder.unlock_pending is False
    assert decoder.unlock_pending is True
    assert decoder.bytes_wanted == 16  # nonce is already the next requirement
    decoder.unlock()
    assert decoder.unlock_pending is False
    decoder.unlock()  # idempotent
    assert decoder.unlock_pending is False
    assert decoder.feed(wire[header_len : header_len + 16]) is None
    assert decoder.bytes_wanted > 0


@pytest.mark.parametrize("decoder_cls", [AgeRTDecoder, AgeDecoder, AgeAutoDecoder])
def test_feed_auto_unlocks_and_wrong_passphrase_surfaces_at_next_feed(decoder_cls):
    kind_rt = decoder_cls is AgeRTDecoder
    encoder = (AgeRTEncoder if kind_rt else AgeEncoder).from_passphrase("pw", work_factor=10)
    wire = encoder.get_header()
    header_len = len(wire) - 16

    good = decoder_cls("pw")
    for i in range(header_len):
        good.feed(wire[i : i + 1])
    assert good.unlock_pending
    good.feed(wire[header_len:])  # auto-unlock inside feed
    assert not good.unlock_pending

    bad = decoder_cls("nope")
    for i in range(header_len):
        bad.feed(wire[i : i + 1])  # the header-completing byte does not raise
    assert bad.unlock_pending
    with pytest.raises(WrongPassphraseError):
        bad.feed(wire[header_len:])
    with pytest.raises(WrongPassphraseError):
        bad.unlock()  # still pending, raises again


def test_unlock_pending_for_standard_decoder_protocol_shape():
    for cls in (AgeRTDecoder, AgeDecoder, AgeAutoDecoder):
        assert cls("pw").unlock_pending is False


# ---------------------------------------------------------------- hygiene


def test_encoder_constructors_are_keyword_only():
    header = _encode_age_scrypt_header("pw", FILE_KEY, bytes(16), RT_ID, work_factor=10)
    with pytest.raises(TypeError):
        AgeRTEncoder(FILE_KEY, header, CHUNK_SIZE)  # type: ignore[misc]
    with pytest.raises(TypeError):
        AgeEncoder(FILE_KEY, header, CHUNK_SIZE)  # type: ignore[misc]
    enc = AgeRTEncoder(file_key=FILE_KEY, age_header=header, max_chunk_size=CHUNK_SIZE)
    wire = enc.get_header() + enc.encode_chunk(b"k", is_final=True)
    assert decode_all(wire, AgeRTDecoder("pw")) == [b"k"]


def test_decode_bytes_rejects_trailing_data():
    wire = age_rt.encode_bytes([b"a", b"b"], AgeRTEncoder.from_passphrase("pw", work_factor=10))
    assert list(age_rt.decode_bytes(wire, AgeRTDecoder("pw"))) == [b"a", b"b"]
    with pytest.raises(DecodeError, match="trailing data"):
        list(age_rt.decode_bytes(wire + b"x", AgeRTDecoder("pw")))
    with pytest.raises(DecodeError, match="trailing data"):
        list(iter_decode_chunks([wire + b"x"], AgeRTDecoder("pw")))


def test_no_assert_statements_in_source():
    import ast
    import inspect

    tree = ast.parse(inspect.getsource(age_rt))
    assert not [n for n in ast.walk(tree) if isinstance(n, ast.Assert)]


def test_roundtrip_under_python_dash_O():
    code = textwrap.dedent(
        """
        from age_rt import *
        rt = AgeRTEncoder.from_passphrase("pw", work_factor=10)
        data = encode_bytes([b"one", b"two"], rt)
        assert list(decode_bytes(data, AgeAutoDecoder("pw"))) == [b"one", b"two"]
        age = AgeEncoder.from_passphrase("pw", work_factor=10)
        data = encode_bytes([b"abc"], age)
        assert b"".join(decode_bytes(data, AgeAutoDecoder("pw"))) == b"abc"
        try:
            list(decode_bytes(data, AgeDecoder("bad")))
        except WrongPassphraseError:
            print("ok")
        """
    )
    # Real asserts are stripped by -O, so verify via output instead of exit status alone
    result = subprocess.run(
        [sys.executable, "-O", "-c", code], capture_output=True, text=True, check=False
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "ok"


# ---------------------------------------------------------------- default work factor 18

FIXED_HEADER = (
    b"age-encryption.org/v1\n"
    b"-> scrypt AAAAAAAAAAAAAAAAAAAAAA 18\n"
    b"Ef5k1nUs2sKIl4/BEClzhP6YnSJdXP4zVEI8kFS1b0k\n"
    b"--- mA4n9D8xOsPCYIu3muR/yaQoQK5+eL8paHdWbJMJ0R8\n"
)


def test_default_work_factor_matches_fixed_vector():
    """Fixed expectation at the default work factor 18 (what age-compatible tools produce)."""
    assert age_rt.WORK_FACTOR == 18
    assert age_rt.MAX_WORK_FACTOR == 22
    header = _encode_age_scrypt_header("correct-horse-battery-staple", FILE_KEY, bytes(16), AGE_ID)
    assert header == FIXED_HEADER

    decoder = AgeDecoder("correct-horse-battery-staple")
    for byte in FIXED_HEADER:
        decoder.feed(bytes([byte]))
    decoder.unlock()
    assert decoder._file_key == FILE_KEY


def test_default_work_factor_roundtrip():
    encoder = AgeEncoder.from_passphrase("pw")
    assert b" 18\n" in encoder.get_header()
    wire = encoder.get_header() + encoder.encode_chunk(b"interop")
    assert decode_all(wire, AgeAutoDecoder("pw")) == [b"interop"]
