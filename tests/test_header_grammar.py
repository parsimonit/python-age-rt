"""Strict age header grammar (C2SP age.md) and the _decode_age_with_file_key test hook."""

import base64

import pytest
from conftest import FILE_KEY, age_file_with_header, craft_header

from age_rt import (
    AgeEncoder,
    ChunkAuthenticationError,
    DecodeError,
    HeaderParseError,
    StreamTruncatedError,
    _b64_encode,
    _decode_age_with_file_key,
)

BODY64 = "A" * 64


def decode(header: bytes, plaintext: bytes = b"hi") -> bytes:
    return _decode_age_with_file_key(age_file_with_header(header, plaintext), FILE_KEY)


def test_hook_accepts_arbitrary_well_formed_stanzas():
    middle = "-> X25519 abc\nAAAA\n-> some-type a b c\n\n-> third\n" + BODY64 + "\nAA\n"
    assert decode(craft_header(middle)) == b"hi"


def test_hook_roundtrip_with_real_encoder_header():
    encoder = AgeEncoder.from_passphrase("pw", work_factor=10)
    wire = encoder.get_header() + encoder.encode_chunk(b"data")
    # The hook cannot know the file key of a random encoder: MAC fails
    with pytest.raises(HeaderParseError, match="MAC"):
        _decode_age_with_file_key(wire, FILE_KEY)


def test_hook_requires_exact_identifier():
    with pytest.raises(HeaderParseError):
        decode(craft_header("-> foo\n\n", identifier="age-encryption.org/v2"))
    with pytest.raises(HeaderParseError):
        decode(craft_header("-> foo\n\n", identifier="age-encryption.org/v1?chunk=65536"))


def test_hook_wrong_file_key_fails_mac():
    wire = age_file_with_header(craft_header("-> foo\n\n"))
    with pytest.raises(HeaderParseError, match="MAC"):
        _decode_age_with_file_key(wire, bytes(16))


def test_hook_payload_rules():
    wire = age_file_with_header(craft_header("-> foo\n\n"))
    assert _decode_age_with_file_key(wire, FILE_KEY) == b"hi"
    header_len = len(craft_header("-> foo\n\n")) + 16
    with pytest.raises(StreamTruncatedError):
        _decode_age_with_file_key(wire[:header_len], FILE_KEY)
    with pytest.raises(StreamTruncatedError):
        _decode_age_with_file_key(wire[: header_len - 5], FILE_KEY)
    with pytest.raises(ChunkAuthenticationError):
        _decode_age_with_file_key(wire[:-3], FILE_KEY)
    with pytest.raises(DecodeError):
        _decode_age_with_file_key(wire + b"x", FILE_KEY)


def test_hook_empty_payload_and_multi_chunk():
    header = craft_header("-> foo\n\n")
    assert decode(header, b"") == b""
    encoder = AgeEncoder(file_key=FILE_KEY, age_header=header, chunk_size=65536)
    wire = encoder.get_header() + encoder.encode_chunk(b"a" * 65536)
    wire += encoder.encode_chunk(b"tail")
    assert _decode_age_with_file_key(wire, FILE_KEY) == b"a" * 65536 + b"tail"


@pytest.mark.parametrize(
    "middle",
    [
        pytest.param("-> foo\nAB\n", id="non-canonical-trailing-bits"),
        pytest.param("-> foo\nAA==\n", id="padding"),
        pytest.param("-> foo\nAA!A\n", id="invalid-char"),
        pytest.param("-> foo\nA\n", id="length-mod-4-is-1"),
        pytest.param("-> foo\n" + "A" * 65 + "\n", id="long-body-line"),
        pytest.param("-> foo\n" + BODY64 + "\n", id="missing-short-final-line"),
        pytest.param("-> foo\nAAAA\nAAAA\n", id="short-line-followed-by-more-body"),
        pytest.param("-> foo  bar\n\n", id="double-space-in-args"),
        pytest.param("-> foo \n\n", id="trailing-space-in-args"),
        pytest.param("-> \n\n", id="empty-args"),
        pytest.param("->foo\n\n", id="missing-space-after-arrow"),
        pytest.param("-> foo\r\n\r\n", id="crlf"),
        pytest.param("-> foo\x7f\n\n", id="non-printable-arg"),
        pytest.param("", id="no-stanza"),
        pytest.param("foo\n\n", id="not-a-stanza-line"),
    ],
)
def test_grammar_violations_rejected(middle):
    with pytest.raises(HeaderParseError):
        decode(craft_header(middle))


def test_valid_baseline_for_violations():
    assert decode(craft_header("-> foo bar\n" + BODY64 + "\n\n")) == b"hi"


def test_non_ascii_and_cr_rejected():
    with pytest.raises(HeaderParseError):
        _decode_age_with_file_key(b"age-encryption.org/v1\n-> f\xc3\xa9\n\n--- AAAA\n", FILE_KEY)
    with pytest.raises(HeaderParseError):
        decode(craft_header("-> foo\n\n", identifier="age-encryption.org/v1\r"))


def _mac_footer_cases():
    import hashlib
    import hmac

    from age_rt import _header_mac_key  # noqa: F401  (documenting dependency)

    no_mac = b"age-encryption.org/v1\n-> foo\n\n---"
    mac = hmac.new(_header_mac_key(FILE_KEY), no_mac, hashlib.sha256).digest()
    good = _b64_encode(mac)
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    alt = next(
        c for c in alphabet if c != good[-1] and base64.b64decode(good[:-1] + c + "=") == mac
    )
    return {
        "trailing-space": " " + good + " ",
        "double-space": "  " + good,
        "missing-space": good,
        "truncated": " " + _b64_encode(mac[:31]),
        "too-long": " " + _b64_encode(mac + b"x"),
        "garbage": " !!!!",
        "non-canonical": " " + good[:-1] + alt,
        "empty": " ",
    }


@pytest.mark.parametrize("name", list(_mac_footer_cases()))
def test_footer_violations_rejected(name):
    footer = "---" + _mac_footer_cases()[name]
    header = craft_header("-> foo\n\n", footer=footer[3:])
    with pytest.raises(HeaderParseError):
        decode(header)


def test_footer_baseline_valid():
    assert decode(craft_header("-> foo\n\n")) == b"hi"


def test_header_size_cap():
    from age_rt import AgeRTDecoder

    decoder = AgeRTDecoder("pw")
    with pytest.raises(HeaderParseError, match="too large"):
        for byte in b"github.com/parsimonit/age-rt-encryption/v0.2\n" + b"x" * 5000:
            decoder.feed(bytes([byte]))
