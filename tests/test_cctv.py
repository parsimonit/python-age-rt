"""Tests against the official age test vectors from C2SP CCTV.

The vectors are vendored under ``tests/vectors/cctv-age/testdata`` and updated
with ``scripts/update-cctv-age.sh``.  Each vector file contains a textual header
(``key: value`` lines), a blank line, and then an age file.  The file may be
zlib-compressed when the header says ``compressed: zlib``.

Passphrase vectors are decoded through the public API.  Vectors that need a
recipient identity are decoded with ``age_rt._decode_age_with_file_key``: the
file key is known, so the recipient stanza does not need to be unwrapped, but
the header grammar, MAC, nonce and payload are still fully validated.
"""

from __future__ import annotations

import hashlib
import zlib
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

import pytest

import age_rt

VECTORS_DIR = Path(__file__).resolve().parent / "vectors" / "cctv-age" / "testdata"

# Explicit, justified places where age-rt's error category intentionally differs
# from the category in the upstream vector header.
_ACCEPTED_DEVIATIONS: dict[str, tuple[type[age_rt.AgeRTError], str]] = {
    "stream_no_nonce": (
        age_rt.StreamTruncatedError,
        "age-rt reads the nonce after the header, so a missing nonce is truncation",
    ),
    "stream_short_nonce": (
        age_rt.StreamTruncatedError,
        "age-rt reads the nonce after the header, so a short nonce is truncation",
    ),
}

_KNOWN_KEYS = {
    "expect",
    "payload",
    "file key",
    "identity",
    "passphrase",
    "armored",
    "compressed",
    "comment",
}

_EXPECT_VALUES = {
    "success",
    "no match",
    "HMAC failure",
    "header failure",
    "payload failure",
    "armor failure",
}

# Prefixes whose outcome does not depend on recipient-specific stanza processing.
_FILE_KEY_PREFIXES = ("header_", "hmac_", "stanza_", "stream_", "version_")


@dataclass(frozen=True)
class Vector:
    """One parsed CCTV age test vector."""

    name: str
    expect: str
    body: bytes
    file_key: bytes
    payload_sha256: str | None
    identities: tuple[str, ...] = field(default_factory=tuple)
    passphrases: tuple[str, ...] = field(default_factory=tuple)
    armored: bool = False
    compressed: str | None = None
    comment: str | None = None
    unknown_keys: tuple[str, ...] = field(default_factory=tuple)


def _load_vector(path: Path) -> Vector:
    """Parse a CCTV age vector file into a :class:`Vector`."""
    raw = path.read_bytes()
    header_bytes, separator, body = raw.partition(b"\n\n")
    if not separator:
        raise ValueError(f"{path.name}: missing blank line between header and body")

    try:
        header_text = header_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"{path.name}: header is not valid UTF-8") from exc

    fields: dict[str, list[str]] = {}
    for line in header_text.split("\n"):
        key, separator, value = line.partition(": ")
        if not separator:
            raise ValueError(f"{path.name}: malformed header line {line!r}")
        fields.setdefault(key, []).append(value)

    unknown_keys = tuple(key for key in fields if key not in _KNOWN_KEYS)

    try:
        expect = fields["expect"][0]
    except (KeyError, IndexError) as exc:
        raise ValueError(f"{path.name}: missing expect header") from exc

    try:
        file_key = bytes.fromhex(fields["file key"][0])
    except (KeyError, IndexError, ValueError) as exc:
        raise ValueError(f"{path.name}: invalid or missing file key header") from exc

    payload_sha256 = fields.get("payload", [None])[0]
    compressed = fields.get("compressed", [None])[0]
    if compressed == "zlib":
        try:
            body = zlib.decompress(body)
        except zlib.error as exc:
            raise ValueError(f"{path.name}: invalid zlib payload") from exc

    return Vector(
        name=path.name,
        expect=expect,
        body=body,
        file_key=file_key,
        payload_sha256=payload_sha256,
        identities=tuple(fields.get("identity", ())),
        passphrases=tuple(fields.get("passphrase", ())),
        armored=fields.get("armored", ["no"])[0] == "yes",
        compressed=compressed,
        comment=fields.get("comment", [None])[0],
        unknown_keys=unknown_keys,
    )


VECTOR_PATHS = tuple(sorted(path for path in VECTORS_DIR.iterdir() if path.is_file()))


def _resolve_error_class(
    name: str, actual: age_rt.AgeRTError | None = None
) -> type[age_rt.AgeRTError]:
    """Look up an age_rt error class, failing clearly while it is missing."""
    error_class = getattr(age_rt, name, None)
    if not isinstance(error_class, type) or not issubclass(error_class, age_rt.AgeRTError):
        detail = "" if actual is None else f"; decoder raised {type(actual).__name__}: {actual}"
        pytest.fail(f"age_rt.{name} is not implemented{detail}")
    return error_class


def _uses_file_key_path(vector: Vector) -> bool:
    return vector.name.startswith(_FILE_KEY_PREFIXES) and bool(vector.identities)


def _skip_reason(vector: Vector) -> str | None:
    if vector.unknown_keys:
        return f"unknown header key(s): {', '.join(vector.unknown_keys)}"
    if vector.armored:
        return "armor not supported"
    if vector.compressed not in (None, "zlib"):
        return f"unsupported compression: {vector.compressed}"
    if not vector.passphrases and not _uses_file_key_path(vector):
        return "no passphrase and not a recipient-independent file-key vector"
    return None


def _assert_payload_hash(vector: Vector, plaintext: bytes, source: str) -> None:
    if vector.payload_sha256 is None:
        pytest.fail(f"{vector.name} ({source}): success vector has no payload hash")
    actual = hashlib.sha256(plaintext).hexdigest()
    assert actual == vector.payload_sha256, (
        f"{vector.name} ({source}): payload hash mismatch: {actual} != {vector.payload_sha256}"
    )


def _assert_failure(vector: Vector, source: str, call: Callable[[], object]) -> None:
    """Run one decode attempt and assert its failure category.

    The outer ``pytest.raises`` enforces the API contract that every failure is
    an ``AgeRTError``; the inner assertion names the actual subclass.
    """
    deviations = _ACCEPTED_DEVIATIONS.get(vector.name)

    with pytest.raises(age_rt.AgeRTError) as exc_info:
        call()
    error = exc_info.value

    if vector.expect == "no match":
        expected_class = _resolve_error_class("WrongPassphraseError", error)
    elif vector.expect in {"header failure", "HMAC failure"}:
        expected_class = age_rt.HeaderParseError
    elif vector.expect == "payload failure":
        expected_class = age_rt.DecodeError
    else:
        pytest.fail(f"{vector.name}: unexpected expectation {vector.expect!r}")

    if deviations is not None:
        accepted_class, reason = deviations
        assert isinstance(error, accepted_class), (
            f"{vector.name} ({source}): accepted deviation expects "
            f"{accepted_class.__name__} ({reason}), got {type(error).__name__}: {error}"
        )
        return

    if vector.expect == "payload failure":
        assert isinstance(error, age_rt.DecodeError) and not isinstance(
            error, age_rt.HeaderParseError
        ), (
            f"{vector.name} ({source}): expected DecodeError but not HeaderParseError, "
            f"got {type(error).__name__}: {error}"
        )
        return

    assert isinstance(error, expected_class), (
        f"{vector.name} ({source}): expected {expected_class.__name__}, "
        f"got {type(error).__name__}: {error}"
    )


def _passphrase_attempts(vector: Vector, passphrase: str) -> list[tuple[str, Callable[[], bytes]]]:
    pieces = [vector.body[offset : offset + 7] for offset in range(0, len(vector.body), 7)]

    def decode_auto() -> bytes:
        decoder = age_rt.AgeAutoDecoder(passphrase)
        return b"".join(age_rt.decode_bytes(vector.body, decoder))

    def decode_age() -> bytes:
        decoder = age_rt.AgeDecoder(passphrase)
        return b"".join(age_rt.decode_bytes(vector.body, decoder))

    def decode_streamed() -> bytes:
        decoder = age_rt.AgeAutoDecoder(passphrase)
        return b"".join(age_rt.iter_decode_chunks(pieces, decoder))

    return [
        ("decode_bytes/AgeAutoDecoder", decode_auto),
        ("decode_bytes/AgeDecoder", decode_age),
        ("iter_decode_chunks/AgeAutoDecoder", decode_streamed),
    ]


def _check_passphrase_vector(vector: Vector) -> None:
    passphrase = vector.passphrases[0]
    for source, attempt in _passphrase_attempts(vector, passphrase):
        if vector.expect == "success":
            _assert_payload_hash(vector, attempt(), source)
        else:
            _assert_failure(vector, source, attempt)


def _check_file_key_vector(vector: Vector) -> None:
    hook = getattr(age_rt, "_decode_age_with_file_key", None)
    if hook is None or not callable(hook):
        pytest.fail("age_rt._decode_age_with_file_key is not implemented")

    if vector.expect == "no match":
        pytest.skip("no match depends on recipient stanza processing")

    if vector.expect == "success":
        _assert_payload_hash(vector, hook(vector.body, vector.file_key), "file key")
    else:
        _assert_failure(vector, "file key", lambda: hook(vector.body, vector.file_key))


def _check_vector(vector: Vector) -> None:
    reason = _skip_reason(vector)
    if reason is not None:
        pytest.skip(reason)
    if vector.passphrases:
        _check_passphrase_vector(vector)
    else:
        _check_file_key_vector(vector)


@pytest.mark.parametrize("path", VECTOR_PATHS, ids=[path.name for path in VECTOR_PATHS])
def test_cctv_age_vector(path: Path) -> None:
    """Decrypt one official C2SP CCTV age test vector."""
    _check_vector(_load_vector(path))


def test_vectors_load() -> None:
    """Sanity-check that every vendored vector has a parseable header."""
    assert VECTOR_PATHS, "no CCTV age vectors found; run scripts/update-cctv-age.sh"

    for path in VECTOR_PATHS:
        vector = _load_vector(path)
        assert not vector.unknown_keys, f"{vector.name}: unknown header keys"
        assert vector.expect in _EXPECT_VALUES, f"{vector.name}: unexpected expectation"
        assert vector.file_key, f"{vector.name}: missing file key"
        if vector.expect == "success":
            assert len(vector.file_key) == 16, f"{vector.name}: file key is not 16 bytes"
            assert vector.payload_sha256 is not None, f"{vector.name}: missing payload hash"
