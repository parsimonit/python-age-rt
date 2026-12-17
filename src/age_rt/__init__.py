"""
age-rt: age-based real-time encryption for streaming data

This module implements the age-rt v0.2 protocol, providing authenticated
encryption for streaming data using the age v1 format with passphrase-based
key derivation (scrypt).

age-rt v0.2 features:
- Variable-length chunks with authentication
- ChaCha20-Poly1305 AEAD encryption
- HKDF-based payload key derivation (info="payload")
- age v1 scrypt header format
- Truncation detection via final flag in nonce

Wire format:
    [age header][16-byte nonce][length-prefixed chunks]

Example (encoding):
    # Simple: encode to file
    with open("data.age-rt", "wb") as f:
        encode_file([b"chunk1", b"chunk2"], f, AgeRTEncoder.from_passphrase("secret"))

    # Or: iterate over wire chunks
    encoder = AgeRTEncoder.from_passphrase("secret")
    for wire_chunk in iter_encode_chunks([b"chunk1", b"chunk2"], encoder):
        output.write(wire_chunk)

Example (decoding):
    # Simple: decode from file
    with open("data.age-rt", "rb") as f:
        for plaintext in decode_file(f, AgeRTDecoder("secret")):
            process(plaintext)

    # Or: decode from read function
    with open("data.age-rt", "rb") as f:
        for plaintext in iter_decode_callable(f.read, AgeRTDecoder("secret")):
            process(plaintext)

Example (async decoding):
    async for plaintext in aiter_decode_callable(
        reader.read_fixed_block, AgeRTDecoder("secret"), run_sync=asyncio.to_thread
    ):
        await process(plaintext)

scrypt (work factor 18: ~0.5 s, ~256 MiB) blocks in from_passphrase() and in the decoders'
header unlock; pass run_sync (asyncio.to_thread, anyio.to_thread.run_sync) to keep it off the
event loop. The library itself never imports asyncio.

Requires: cryptography>=41.0.0
"""

import base64
import hashlib as _hashlib
import hmac as _hmac
import io
import os
import re
import struct
from collections.abc import (
    AsyncIterable,
    AsyncIterator,
    Awaitable,
    Callable,
    Iterable,
    Iterator,
)
from dataclasses import dataclass
from enum import Enum, auto
from importlib.metadata import PackageNotFoundError, version
from typing import TYPE_CHECKING, BinaryIO, Protocol, TypeAlias, TypeGuard

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

try:
    __version__ = version("age-rt")
except PackageNotFoundError:
    __version__ = "unknown"

__all__ = [
    "CHUNK_SIZE",
    "MAX_WORK_FACTOR",
    "WORK_FACTOR",
    "AgeAutoDecoder",
    "AgeDecoder",
    "AgeEncoder",
    "AgeRTDecoder",
    "AgeRTEncoder",
    "AgeRTError",
    "ChunkAuthenticationError",
    "DecodeError",
    "Decoder",
    "Encoder",
    "HeaderParseError",
    "InsufficientDataError",
    "RunSync",
    "StreamTruncatedError",
    "WrongPassphraseError",
    "__version__",
    "aiter_decode_callable",
    "aiter_decode_chunks",
    "aiter_encode_chunks",
    "decode_bytes",
    "decode_file",
    "encode_bytes",
    "encode_file",
    "iter_decode_callable",
    "iter_decode_chunks",
    "iter_encode_chunks",
]


# ============================================================================
# Constants
# ============================================================================

_AGE_IDENTIFIER = "age-encryption.org/v1"
_AGE_RT_IDENTIFIER = "github.com/parsimonit/age-rt-encryption/v0.2"
_AGE_FILE_KEY_SIZE = 16  # age v1 and age-rt: 128-bit file key
_SCRYPT_CONTEXT = b"age-encryption.org/v1/scrypt"
CHUNK_SIZE = 65536  # Standard age chunk size (64 KiB)
_MAX_CHUNK_SIZE = 16 * 1024 * 1024  # 16 MiB absolute maximum for DoS protection
WORK_FACTOR = 18  # Default scrypt work factor of encoders (N = 2**18), as in age
MAX_WORK_FACTOR = 22  # Default upper limit of decoders (N = 2**22), as in age
_MAX_WORK_FACTOR_LIMIT = 30  # Largest accepted work_factor / max_work_factor argument
_MAX_HEADER_SIZE = 4096  # Header cap in bytes; larger headers are rejected while scanning

RunSync: TypeAlias = Callable[[Callable[[], None]], Awaitable[object]]
"""Runs a blocking zero-argument callable off the event loop, e.g. ``asyncio.to_thread``."""


# ============================================================================
# Base64 helpers (unpadded, 64-column wrapped per age spec)
# ============================================================================

_B64_ALPHABET = re.compile(r"[A-Za-z0-9+/]*")


def _b64_encode(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii").rstrip("=")


def _b64_decode_strict(text: str, what: str) -> bytes:
    """Decode canonical unpadded standard base64; HeaderParseError on anything else."""
    if not _B64_ALPHABET.fullmatch(text) or len(text) % 4 == 1:
        raise HeaderParseError(f"Invalid base64 in {what}")
    data = base64.b64decode(text + "=" * (-len(text) % 4))
    if _b64_encode(data) != text:  # non-zero trailing bits
        raise HeaderParseError(f"Non-canonical base64 in {what}")
    return data


def _b64_encode_wrapped(data: bytes) -> str:
    """Encode to unpadded base64, wrapped at 64 columns; final line always < 64 chars."""
    raw = _b64_encode(data) if data else ""
    lines = [raw[i : i + 64] for i in range(0, len(raw), 64)] if raw else [""]
    if raw and len(raw) % 64 == 0:
        lines.append("")  # empty final line ensures last line < 64 chars
    return "\n".join(lines)


# ============================================================================
# Exception Classes
#
# Error contract: anything derived from stream content raises an AgeRTError subclass.
# ValueError / TypeError are only for invalid arguments, RuntimeError only for API misuse.
# ============================================================================


class AgeRTError(Exception):
    """Base exception for age-rt errors."""

    pass


class DecodeError(AgeRTError):
    """Base class for decoding errors."""

    pass


class HeaderParseError(DecodeError):
    """Raised when age header parsing fails."""

    pass


class WrongPassphraseError(DecodeError):
    """Wrong passphrase, or no passphrase recipient in the header; the two cannot be told apart."""

    pass


class ChunkAuthenticationError(DecodeError):
    """Raised when authentication of a payload chunk fails."""

    pass


class InsufficientDataError(DecodeError):
    """Decoder received insufficient data in feed()."""

    pass


class StreamTruncatedError(DecodeError):
    """I/O stream ended before decoding complete (factory-level)."""

    pass


# ============================================================================
# Public Protocols
# ============================================================================


class Encoder(Protocol):
    """Structural type for stream encoders. The encode helpers accept any implementation."""

    @property
    def finalized(self) -> bool:
        """Whether the stream has been finalized."""
        ...

    def get_header(self) -> bytes:
        """Return the stream header."""
        ...

    def encode_chunk(self, plaintext: bytes, is_final: bool | None = None) -> bytes:
        """Encode one chunk."""
        ...


class Decoder(Protocol):
    """Structural type for decoders. The decode helpers accept any implementation."""

    @property
    def bytes_wanted(self) -> int:
        """Number of bytes the decoder wants next."""
        ...

    @property
    def unlock_pending(self) -> bool:
        """Whether an expensive unlock step is pending.

        Implementations without an expensive step return False.
        """
        ...

    def unlock(self) -> None:
        """Run the pending expensive step (blocking, CPU-heavy).

        Implementations without an expensive step do nothing.
        """
        ...

    def is_done(self) -> bool:
        """Whether decoding is complete."""
        ...

    def feed(self, data: bytes) -> bytes | None:
        """Feed bytes to the decoder."""
        ...


# ============================================================================
# Internal Helper Functions
# ============================================================================


def _check_work_factor(value: int, name: str) -> None:
    if not 1 <= value <= _MAX_WORK_FACTOR_LIMIT:
        raise ValueError(f"{name} must be 1..{_MAX_WORK_FACTOR_LIMIT}")


def _scrypt_derive(passphrase: str, salt: bytes, work_factor: int) -> bytes:
    """Derive the 32-byte wrap key via scrypt (CPU- and memory-heavy: ~0.5 s/256 MiB at 18)."""
    kdf = Scrypt(salt=_SCRYPT_CONTEXT + salt, length=32, n=2**work_factor, r=8, p=1)
    return kdf.derive(passphrase.encode("utf-8"))


def _encode_age_scrypt_header(
    passphrase: str,
    file_key: bytes,
    scrypt_salt: bytes,
    identifier: str,
    work_factor: int = WORK_FACTOR,
) -> bytes:
    """
    Encode age-format scrypt header stanza and HMAC.

    Returns complete header bytes: identifier + stanza + "--- <mac>\n"
    """
    if len(scrypt_salt) != 16:
        raise ValueError("Salt must be 16 bytes")
    _check_work_factor(work_factor, "work_factor")
    wrap_key = _scrypt_derive(passphrase, scrypt_salt, work_factor)
    wrapped_key = ChaCha20Poly1305(wrap_key).encrypt(b"\x00" * 12, file_key, None)
    salt_b64 = _b64_encode(scrypt_salt)
    body_b64 = _b64_encode_wrapped(wrapped_key)
    # Build header_no_mac: ends with b"---" (no space or newline)
    header_no_mac = (f"{identifier}\n-> scrypt {salt_b64} {work_factor}\n{body_b64}\n---").encode()
    mac = _hmac.new(_header_mac_key(file_key), header_no_mac, _hashlib.sha256).digest()
    return header_no_mac + b" " + _b64_encode(mac).encode("ascii") + b"\n"


def _header_mac_key(file_key: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"header").derive(file_key)


def _make_aead_nonce(chunk_index: int, is_final: bool) -> bytes:
    """
    Create 12-byte AEAD nonce: 11-byte counter + 1-byte final flag.

    Args:
        chunk_index: Chunk sequence number
        is_final: Whether this is the final chunk

    Returns:
        12-byte nonce for ChaCha20-Poly1305
    """
    last_chunk_flag = 0x01 if is_final else 0x00
    return chunk_index.to_bytes(11, "big") + bytes([last_chunk_flag])


def _derive_payload_key(file_key: bytes, nonce: bytes) -> bytes:
    """Derive 32-byte payload key: HKDF-SHA256(ikm=file_key, salt=nonce, info=b'payload')."""
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=nonce, info=b"payload").derive(file_key)


_PARAM_NAME = re.compile(r"[a-zA-Z][a-zA-Z0-9]*")
_PARAM_VALUE = re.compile(r"[1-9][0-9]{0,15}")  # ASCII digits only, positive, no leading zeros
_IDENTIFIER_PARAMS = {_AGE_IDENTIFIER: "chunk", _AGE_RT_IDENTIFIER: "maxchunk"}


def _parse_identifier_params(identifier: str) -> tuple[str, dict[str, int]]:
    """
    Parse identifier into base + integer parameters.

    Examples:
        "age-encryption.org/v1" -> ("age-encryption.org/v1", {})
        "age-encryption.org/v1?chunk=32768" -> ("age-encryption.org/v1", {"chunk": 32768})

    Each known identifier accepts exactly one parameter (age: chunk, age-rt: maxchunk); it must
    be a positive integer in ASCII digits without leading zeros.

    Raises:
        HeaderParseError: If parameter format is invalid
    """
    if "?" not in identifier:
        return identifier, {}

    base, query = identifier.split("?", 1)
    params: dict[str, int] = {}

    for pair in query.split("&"):
        if "=" not in pair:
            raise HeaderParseError(f"Invalid parameter format: {pair!r}")
        key, value = pair.split("=", 1)

        if not _PARAM_NAME.fullmatch(key):
            raise HeaderParseError(f"Invalid parameter name: {key!r}")
        if key in params:
            raise HeaderParseError(f"Duplicate parameter: {key!r}")
        if base in _IDENTIFIER_PARAMS and key != _IDENTIFIER_PARAMS[base]:
            raise HeaderParseError(f"Unknown parameter {key!r} for identifier {base!r}")
        if not _PARAM_VALUE.fullmatch(value):
            raise HeaderParseError(f"Invalid parameter value for {key}: {value!r}")

        params[key] = int(value)

    return base, params


def _build_identifier(base: str, **params: int) -> str:
    """
    Build identifier with optional integer parameters.

    Parameters are sorted alphabetically for canonical form.
    """
    if not params:
        return base
    query = "&".join(f"{k}={v}" for k, v in sorted(params.items()))
    return f"{base}?{query}"


# ============================================================================
# Header Parsing (age spec, C2SP age.md)
# ============================================================================


@dataclass
class _Stanza:
    """One recipient stanza: arguments of the "-> " line and the decoded body."""

    args: list[str]
    body: bytes


@dataclass
class _Header:
    """Structural parse of an age header (no crypto)."""

    full_identifier: str
    base_id: str
    params: dict[str, int]
    stanzas: list[_Stanza]
    mac_data: bytes  # bytes that are MACed (up to and including b"---")
    mac: bytes  # b64-decoded MAC value


_STANZA_ARG = re.compile(r"[!-~]+")  # printable ASCII 33..126


def _parse_stanzas(lines: list[str]) -> list[_Stanza]:
    """Parse the lines between the identifier and the footer into stanzas."""
    stanzas: list[_Stanza] = []
    i = 0
    while i < len(lines):
        line = lines[i]
        if not line.startswith("-> "):
            raise HeaderParseError("Invalid header: expected stanza line")
        args = line[3:].split(" ")
        if not all(_STANZA_ARG.fullmatch(arg) for arg in args):
            raise HeaderParseError("Invalid stanza arguments")
        i += 1
        body_lines: list[str] = []
        while True:
            if i >= len(lines):
                raise HeaderParseError("Invalid stanza body: missing final short line")
            body_line = lines[i]
            i += 1
            if len(body_line) > 64:
                raise HeaderParseError("Invalid stanza body: line longer than 64 columns")
            body_lines.append(body_line)
            if len(body_line) < 64:
                break
        body = _b64_decode_strict("".join(body_lines), "stanza body")
        stanzas.append(_Stanza(args=args, body=body))
    return stanzas


def _parse_header_bytes(buf: bytes) -> _Header:
    """
    Strict structural parse of a complete age header buffer (no crypto).

    Accepts any well-formed stanza; only scrypt stanzas are ever unwrapped.

    Raises:
        HeaderParseError: If the buffer violates the age header grammar.
    """
    try:
        text = buf.decode("ascii")
    except UnicodeDecodeError as e:
        raise HeaderParseError("Invalid header: not ASCII") from e
    if "\r" in text:
        raise HeaderParseError("Invalid header: carriage return")
    if not text.endswith("\n"):
        raise HeaderParseError("Invalid header: missing final newline")
    lines = text[:-1].split("\n")
    if len(lines) < 3:
        raise HeaderParseError("Invalid header: too few lines")

    footer = lines[-1]
    if not footer.startswith("--- "):
        raise HeaderParseError("Invalid header: missing MAC footer")
    mac = _b64_decode_strict(footer[4:], "header MAC")
    if len(mac) != 32:
        raise HeaderParseError(f"Invalid header MAC length: {len(mac)}")
    mac_data = text[: len(text) - len(footer) - 1 + 3].encode("ascii")  # through b"---"

    full_identifier = lines[0]
    base_id, params = _parse_identifier_params(full_identifier)
    stanzas = _parse_stanzas(lines[1:-1])
    if not stanzas:
        raise HeaderParseError("Invalid header: no stanzas")

    return _Header(
        full_identifier=full_identifier,
        base_id=base_id,
        params=params,
        stanzas=stanzas,
        mac_data=mac_data,
        mac=mac,
    )


def _verify_header_mac(parsed: _Header, file_key: bytes) -> None:
    """Verify the header MAC (HMAC-SHA256 under HKDF(file_key, info=b"header"))."""
    expected = _hmac.new(_header_mac_key(file_key), parsed.mac_data, _hashlib.sha256).digest()
    if not _hmac.compare_digest(expected, parsed.mac):
        raise HeaderParseError("Header MAC verification failed")


@dataclass
class _Unlock:
    """Validated scrypt stanza of a header, waiting for the expensive key derivation."""

    header: _Header
    salt: bytes
    work_factor: int
    wrapped_key: bytes


_WORK_FACTOR_FIELD = re.compile(r"[1-9][0-9]?")


def _prepare_unlock(parsed: _Header, max_work_factor: int) -> _Unlock:
    """
    Cheap validation of the recipient stanzas; no key derivation happens here.

    Raises:
        WrongPassphraseError: If the header has no scrypt stanza at all.
        HeaderParseError: If the scrypt stanza is malformed, not alone, or exceeds the limit.
    """
    scrypt = [s for s in parsed.stanzas if s.args[0] == "scrypt"]
    if not scrypt:
        raise WrongPassphraseError("No scrypt recipient in the header (wrong passphrase?)")
    if len(parsed.stanzas) != 1:
        raise HeaderParseError("scrypt stanza must be the only stanza in the header")
    stanza = scrypt[0]
    if len(stanza.args) != 3:
        raise HeaderParseError("Invalid scrypt stanza format")
    salt = _b64_decode_strict(stanza.args[1], "scrypt salt")
    if len(salt) != 16:
        raise HeaderParseError("Scrypt salt must be 16 bytes")
    if not _WORK_FACTOR_FIELD.fullmatch(stanza.args[2]):
        raise HeaderParseError(f"Invalid scrypt work factor encoding: {stanza.args[2]!r}")
    work_factor = int(stanza.args[2])
    if work_factor > max_work_factor:
        raise HeaderParseError(
            f"scrypt work factor 2^{work_factor} exceeds max_work_factor={max_work_factor}"
        )
    if len(stanza.body) != _AGE_FILE_KEY_SIZE + 16:
        raise HeaderParseError("Invalid scrypt stanza body length")
    return _Unlock(parsed, salt, work_factor, stanza.body)


def _unlock(pending: _Unlock, passphrase: str) -> bytes:
    """
    Expensive part of header decoding: scrypt, unwrap the file key, verify the header MAC.

    Raises:
        WrongPassphraseError: If the file key cannot be unwrapped with the passphrase.
        HeaderParseError: If the work factor cannot be computed or the MAC is invalid.
    """
    passphrase.encode("utf-8")  # unencodable passphrase: ValueError, an argument error
    try:
        wrap_key = _scrypt_derive(passphrase, pending.salt, pending.work_factor)
    except (ValueError, MemoryError) as e:
        raise HeaderParseError("scrypt work factor 2^N cannot be computed on this system") from e
    try:
        file_key = ChaCha20Poly1305(wrap_key).decrypt(b"\x00" * 12, pending.wrapped_key, None)
    except InvalidTag as e:
        raise WrongPassphraseError("Wrong passphrase") from e
    _verify_header_mac(pending.header, file_key)
    return file_key


class _HeaderParser:
    """
    Byte-by-byte age header accumulator.

    feed() always receives exactly 1 byte and returns None until the header
    is complete, then returns the parsed _Header. Headers are capped at 4096 bytes.
    """

    def __init__(self) -> None:
        self._buf = bytearray()

    def feed(self, data: bytes) -> _Header | None:
        self._buf.extend(data)
        if len(self._buf) > _MAX_HEADER_SIZE:
            raise HeaderParseError("Header too large (input may not be an age-format stream)")
        if self._buf[-1:] != b"\n":
            return None
        buf = bytes(self._buf)
        # On the first newline, structurally validate the identifier line:
        # age identifiers are URL-like paths (contain '/', no spaces).
        if b"\n" not in buf[:-1]:
            first_line = buf[:-1]
            if b" " in first_line or b"/" not in first_line:
                raise HeaderParseError(
                    f"Not an age-format stream: invalid identifier {first_line[:60]!r}"
                )
        last_nl = buf.rfind(b"\n", 0, len(buf) - 1)
        last_line = buf[last_nl + 1 : -1]
        if not last_line.startswith(b"---"):
            return None
        return _parse_header_bytes(buf)


class _Unlocker:
    """Shared two-phase header handling of the decoders."""

    def __init__(self, passphrase: str, max_work_factor: int) -> None:
        _check_work_factor(max_work_factor, "max_work_factor")
        self._passphrase = passphrase
        self._max_work_factor = max_work_factor
        self._hp = _HeaderParser()
        self._pending: _Unlock | None = None
        self._file_key: bytes | None = None

    @property
    def unlock_pending(self) -> bool:
        """True from header completion until the file key is unlocked."""
        return self._pending is not None

    def unlock(self) -> None:
        """
        Run the CPU-heavy header unlock (scrypt, file key unwrap, header MAC check).

        Blocks for ~0.5 s and ~256 MiB at the default work factor 18. Does nothing when no
        unlock is pending, so it is idempotent. If it is not called, the next feed() calls it.
        Async callers run it in a thread, e.g. ``await asyncio.to_thread(decoder.unlock)``.

        Raises:
            WrongPassphraseError: If the passphrase does not unlock the header
            HeaderParseError: If the header MAC is invalid or the work factor cannot be computed
        """
        pending = self._pending
        if pending is None:
            return
        self._file_key = _unlock(pending, self._passphrase)
        self._pending = None

    def _require_file_key(self) -> bytes:
        if self._file_key is None:
            raise RuntimeError("decoder in inconsistent state")
        return self._file_key


# Encoder
# ============================================================================


class AgeRTEncoder:
    """
    age-rt v0.2 stream encoder.

    Encodes plaintext chunks into age-rt wire format with authentication.
    Supports passphrase-based encryption with age v1 scrypt headers.

    Do not instantiate directly. Use factory methods:
    - AgeRTEncoder.from_passphrase("secret")

    Example:
        encoder = AgeRTEncoder.from_passphrase("secret")
        output.write(encoder.get_header())
        for chunk in chunks:
            output.write(encoder.encode_chunk(chunk))
        output.write(encoder.encode_chunk(b'', is_final=True))
    """

    def __init__(self, *, file_key: bytes, age_header: bytes, max_chunk_size: int):
        """
        Low-level constructor; use from_passphrase().

        Args:
            file_key: 16-byte file key
            age_header: Pre-encoded age header bytes
            max_chunk_size: Maximum chunk size in bytes

        Raises:
            ValueError: If file_key is not 16 bytes or max_chunk_size is invalid
        """
        if len(file_key) != _AGE_FILE_KEY_SIZE:
            raise ValueError(f"File key must be {_AGE_FILE_KEY_SIZE} bytes")
        if max_chunk_size < 1 or max_chunk_size > _MAX_CHUNK_SIZE:
            raise ValueError(f"max_chunk_size must be 1..{_MAX_CHUNK_SIZE}")

        self._file_key = file_key
        self._age_header = age_header
        self._max_chunk_size = max_chunk_size
        self._nonce = os.urandom(16)
        self._cipher = ChaCha20Poly1305(_derive_payload_key(file_key, self._nonce))
        self._chunk_index = 0
        self._finalized = False

    @classmethod
    def from_passphrase(
        cls,
        passphrase: str,
        max_chunk_size: int = CHUNK_SIZE,
        *,
        work_factor: int = WORK_FACTOR,
    ) -> "AgeRTEncoder":
        """
        Create encoder from passphrase with age scrypt header.

        Generates random file key and scrypt salt internally. Blocks: scrypt at the default
        work factor 18 takes ~0.5 s and ~256 MiB. In async code run it in a thread, e.g.
        ``await asyncio.to_thread(AgeRTEncoder.from_passphrase, passphrase)``.

        Args:
            passphrase: User passphrase
            max_chunk_size: Maximum chunk size (default 65536). Non-standard values produce
                          non-interoperable files with modified identifier.
            work_factor: scrypt work factor, N = 2**work_factor (default 18, range 1..30).
                Decoders reject work factors above their max_work_factor (default 22).

        Returns:
            New AgeRTEncoder instance

        Raises:
            ValueError: If max_chunk_size or work_factor is invalid
        """
        if max_chunk_size < 1 or max_chunk_size > _MAX_CHUNK_SIZE:
            raise ValueError(f"max_chunk_size must be 1..{_MAX_CHUNK_SIZE}")
        _check_work_factor(work_factor, "work_factor")

        file_key = os.urandom(_AGE_FILE_KEY_SIZE)
        scrypt_salt = os.urandom(16)

        # Build identifier (omit param if standard)
        if max_chunk_size == CHUNK_SIZE:
            identifier = _AGE_RT_IDENTIFIER
        else:
            identifier = _build_identifier(_AGE_RT_IDENTIFIER, maxchunk=max_chunk_size)

        age_header = _encode_age_scrypt_header(
            passphrase, file_key, scrypt_salt, identifier, work_factor
        )
        return cls(file_key=file_key, age_header=age_header, max_chunk_size=max_chunk_size)

    @property
    def finalized(self) -> bool:
        """Return True if the stream has been finalized."""
        return self._finalized

    def get_header(self) -> bytes:
        """
        Get complete stream header (age header + nonce).

        Returns:
            Stream header bytes
        """
        return self._age_header + self._nonce

    def encode_chunk(self, plaintext: bytes, is_final: bool | None = None) -> bytes:
        """
        Encode a single chunk into wire format.

        Wire format: [4-byte length][ciphertext + tag]

        Args:
            plaintext: Plaintext data to encode
            is_final: Whether this is the final chunk. If None (default), never auto-finalizes.
                     age-rt streams must be explicitly finalized by the caller.

        Returns:
            Encoded chunk in wire format

        Raises:
            RuntimeError: If stream already finalized
            ValueError: If chunk exceeds max_chunk_size
        """
        if self._finalized:
            raise RuntimeError("Stream already finalized")

        # Validate chunk size
        if len(plaintext) > self._max_chunk_size:
            raise ValueError(
                f"Chunk too large: {len(plaintext)} > max_chunk_size={self._max_chunk_size}"
            )

        # age-rt: never auto-finalize (is_final defaults to False if None)
        if is_final is None:
            is_final = False

        aead_nonce = _make_aead_nonce(self._chunk_index, is_final)
        ciphertext = self._cipher.encrypt(aead_nonce, plaintext, None)
        self._chunk_index += 1

        if is_final:
            self._finalized = True

        return struct.pack(">I", len(ciphertext)) + ciphertext


# ============================================================================
# Decoder State Machine
# ============================================================================


class AgeRTDecoder(_Unlocker):
    """
    age-rt v0.2 stateful decoder.

    Push-based decoder that announces data needs and processes incrementally.
    Decouples I/O from parsing/crypto logic.

    Usage pattern:
        decoder = AgeRTDecoder(passphrase)
        while needed := decoder.bytes_wanted:
            data = source.read(needed)
            result = decoder.feed(data)
            if result is not None:
                process(result)

    The byte that completes the header only parses and validates it (cheap). The scrypt
    derivation, file key unwrap and header MAC check run in unlock(), which feed() calls
    itself if the caller did not; async callers can run it in a thread (see unlock()).

    For most use cases, use factory functions instead:
        - iter_decode_callable(): Sync from read function
        - aiter_decode_callable(): Async from read function
        - iter_decode_chunks(): Sync from byte iterable
        - aiter_decode_chunks(): Async from byte iterable
        - decode_file(): From file path
        - decode_bytes(): From bytes object
    """

    class _State(Enum):
        HEADER_SCAN = auto()
        NONCE = auto()
        CHUNK_LENGTH = auto()
        CHUNK_DATA = auto()
        DONE = auto()

    def __init__(
        self,
        passphrase: str,
        max_chunk_size: int = CHUNK_SIZE,
        *,
        max_work_factor: int = MAX_WORK_FACTOR,
    ):
        """
        Initialize decoder with passphrase.

        Args:
            passphrase: Passphrase for decryption
            max_chunk_size: Maximum chunk size to accept (default 65536)
            max_work_factor: Highest scrypt work factor to accept (default 22, range 1..30);
                larger values in the header are rejected before any key derivation.

        Raises:
            ValueError: If max_chunk_size or max_work_factor is invalid
        """
        if max_chunk_size < 1 or max_chunk_size > _MAX_CHUNK_SIZE:
            raise ValueError(f"max_chunk_size must be 1..{_MAX_CHUNK_SIZE}")
        super().__init__(passphrase, max_work_factor)

        self._max_chunk_size = max_chunk_size
        self._header_max_chunk_size = CHUNK_SIZE
        self._state = AgeRTDecoder._State.HEADER_SCAN
        self._chunk_index = 0
        self._cipher: ChaCha20Poly1305 | None = None
        self._bytes_wanted = 1

    def _on_header(self, parsed: _Header) -> None:
        """Validate a completed header (cheap, no key derivation) and arm the unlock."""
        if parsed.base_id != _AGE_RT_IDENTIFIER:
            raise HeaderParseError(
                f"Invalid header identifier: expected '{_AGE_RT_IDENTIFIER}', "
                f"got '{parsed.base_id}'"
            )
        header_maxchunk = parsed.params.get("maxchunk", CHUNK_SIZE)
        if header_maxchunk > self._max_chunk_size:
            raise HeaderParseError(
                f"Header max_chunk_size {header_maxchunk} exceeds "
                f"decoder limit {self._max_chunk_size}"
            )
        self._pending = _prepare_unlock(parsed, self._max_work_factor)
        self._header_max_chunk_size = header_maxchunk
        self._state = AgeRTDecoder._State.NONCE
        self._bytes_wanted = 16

    @property
    def bytes_wanted(self) -> int:
        """
        Number of bytes wanted for next operation.

        Returns 0 when decoding is complete.
        """
        return self._bytes_wanted

    def is_done(self) -> bool:
        """Return True when decoding is complete (bytes_wanted == 0)."""
        return self._bytes_wanted == 0

    def feed(self, data: bytes) -> bytes | None:
        """
        Feed exactly bytes_wanted bytes to decoder.

        Returns decrypted plaintext when a chunk is available, else None. A pending unlock
        (see unlock_pending) is run first, so a wrong passphrase surfaces at the first feed
        after the header.

        Args:
            data: Must be exactly bytes_wanted bytes

        Returns:
            Decrypted plaintext chunk, or None if more data is needed.

        Raises:
            InsufficientDataError: If wrong amount of data provided
            HeaderParseError: If header is invalid
            WrongPassphraseError: If the passphrase does not unlock the header
            ChunkAuthenticationError: If authentication of a chunk fails
        """
        if len(data) != self._bytes_wanted:
            raise InsufficientDataError(f"Expected {self._bytes_wanted} bytes, got {len(data)}")
        self.unlock()

        state = self._state
        if state == AgeRTDecoder._State.HEADER_SCAN:
            parsed = self._hp.feed(data)
            if parsed is not None:
                self._on_header(parsed)
            return None

        if state == AgeRTDecoder._State.NONCE:
            self._cipher = ChaCha20Poly1305(_derive_payload_key(self._require_file_key(), data))
            self._state = AgeRTDecoder._State.CHUNK_LENGTH
            self._bytes_wanted = 4
            return None

        if state == AgeRTDecoder._State.CHUNK_LENGTH:
            length = struct.unpack(">I", data)[0]
            max_allowed = self._header_max_chunk_size + 16
            if length < 16 or length > max_allowed:
                raise ChunkAuthenticationError(
                    f"Chunk length {length} outside valid range [16, {max_allowed}]"
                )
            self._state = AgeRTDecoder._State.CHUNK_DATA
            self._bytes_wanted = length
            return None

        if state == AgeRTDecoder._State.CHUNK_DATA:
            cipher = self._cipher
            if cipher is None:
                raise RuntimeError("decoder in inconsistent state")
            try:
                plaintext = cipher.decrypt(_make_aead_nonce(self._chunk_index, False), data, None)
                self._chunk_index += 1
                self._state = AgeRTDecoder._State.CHUNK_LENGTH
                self._bytes_wanted = 4
                return plaintext
            except InvalidTag:
                pass
            try:
                plaintext = cipher.decrypt(_make_aead_nonce(self._chunk_index, True), data, None)
                self._chunk_index += 1
                self._state = AgeRTDecoder._State.DONE
                self._bytes_wanted = 0
                return plaintext
            except InvalidTag as e:
                raise ChunkAuthenticationError(
                    f"Auth failed at chunk {self._chunk_index}: {e}"
                ) from e

        raise RuntimeError("Decoder already complete")


# ============================================================================
# Standard age v1 Encoder / Decoder
# ============================================================================


class AgeEncoder:
    """
    Standard age v1 stream encoder.

    Produces raw age v1 ciphertext (no length-prefixed chunks).
    File key is 16 bytes; non-final chunks must be exactly CHUNK_SIZE bytes.

    Since age v1.1.0 an empty final chunk is only valid as the sole chunk of an empty
    payload. A full chunk can only be encrypted once it is known whether it is the last
    one, so the encoder holds back one full chunk. Return values are therefore not aligned
    with the input chunks: the first full chunk returns b"", later calls return the
    previous chunk, and finalizing may return two chunks joined. Only concatenate them.
    An empty final chunk is a pure end-of-stream marker and is never encrypted, unless
    the payload is empty. The stream is incomplete until a final chunk is encoded.

    Do not instantiate directly. Use factory methods:
    - AgeEncoder.from_passphrase("secret")
    """

    def __init__(self, *, file_key: bytes, age_header: bytes, chunk_size: int):
        """
        Low-level constructor; use from_passphrase().

        Args:
            file_key: 16-byte file key
            age_header: Pre-encoded age header bytes
            chunk_size: Fixed chunk size in bytes

        Raises:
            ValueError: If file_key is not 16 bytes or chunk_size is invalid
        """
        if len(file_key) != _AGE_FILE_KEY_SIZE:
            raise ValueError(f"File key must be {_AGE_FILE_KEY_SIZE} bytes")
        if chunk_size < 1 or chunk_size > _MAX_CHUNK_SIZE:
            raise ValueError(f"chunk_size must be 1..{_MAX_CHUNK_SIZE}")

        self._age_header = age_header
        self._chunk_size = chunk_size
        self._nonce = os.urandom(16)
        self._cipher = ChaCha20Poly1305(_derive_payload_key(file_key, self._nonce))
        self._chunk_index = 0
        self._pending: bytes | None = None
        self._finalized = False

    @classmethod
    def from_passphrase(
        cls,
        passphrase: str,
        chunk_size: int = CHUNK_SIZE,
        *,
        work_factor: int = WORK_FACTOR,
    ) -> "AgeEncoder":
        """
        Create encoder from passphrase with age scrypt header.

        Blocks: scrypt at the default work factor 18 takes ~0.5 s and ~256 MiB. In async code
        run it in a thread, e.g. ``await asyncio.to_thread(AgeEncoder.from_passphrase, pw)``.

        Args:
            passphrase: User passphrase
            chunk_size: Fixed chunk size (default 65536). Non-standard values produce
                       non-interoperable files with modified identifier.
            work_factor: scrypt work factor, N = 2**work_factor (default 18, range 1..30).
                Decoders reject work factors above their max_work_factor (default 22).

        Returns:
            New AgeEncoder instance

        Raises:
            ValueError: If chunk_size or work_factor is invalid
        """
        if chunk_size < 1 or chunk_size > _MAX_CHUNK_SIZE:
            raise ValueError(f"chunk_size must be 1..{_MAX_CHUNK_SIZE}")
        _check_work_factor(work_factor, "work_factor")

        file_key = os.urandom(_AGE_FILE_KEY_SIZE)
        scrypt_salt = os.urandom(16)

        # Build identifier (omit param if standard)
        if chunk_size == CHUNK_SIZE:
            identifier = _AGE_IDENTIFIER
        else:
            identifier = _build_identifier(_AGE_IDENTIFIER, chunk=chunk_size)

        age_header = _encode_age_scrypt_header(
            passphrase, file_key, scrypt_salt, identifier, work_factor
        )
        return cls(file_key=file_key, age_header=age_header, chunk_size=chunk_size)

    @property
    def finalized(self) -> bool:
        """Return True if the stream has been finalized."""
        return self._finalized

    def get_header(self) -> bytes:
        """Return age header + 16-byte payload nonce."""
        return self._age_header + self._nonce

    def encode_chunk(self, plaintext: bytes, is_final: bool | None = None) -> bytes:
        """
        Encrypt one chunk.

        Args:
            plaintext: Plaintext data to encode (0..chunk_size bytes)
            is_final: Whether this is the final chunk. If None (default), auto-detects:
                     chunks < chunk_size are automatically marked as final.
                     If True, chunk must be ≤ chunk_size.
                     If False, chunk must be exactly chunk_size.
                     A full chunk is not auto-final: pass is_final=True (or end the
                     stream with an empty final chunk) if it is the last one.

        Returns:
            Raw ciphertext (plaintext + 16-byte AEAD tag); no length prefix. May be empty
            or hold two chunks; see the class docstring. An empty final chunk promotes the
            held-back chunk to final and is not encrypted itself (unless payload is empty).

        Raises:
            RuntimeError: If stream already finalized
            ValueError: If chunk size violates constraints
        """
        if self._finalized:
            raise RuntimeError("Stream already finalized")

        # A chunk may be held back: copy buffer-like input so a reused buffer can't alter it
        if not isinstance(plaintext, bytes):
            plaintext = bytes(memoryview(plaintext))

        # Auto-detect: short chunks are final
        if is_final is None:
            is_final = len(plaintext) < self._chunk_size

        # Validate chunk size (before touching any state)
        if not is_final and len(plaintext) != self._chunk_size:
            raise ValueError(f"Non-final chunks must be exactly {self._chunk_size} bytes")
        if is_final and len(plaintext) > self._chunk_size:
            raise ValueError(f"Chunk too large: {len(plaintext)} > {self._chunk_size}")

        if not is_final:
            # A full chunk may turn out to be the last one: hold it back.
            out = self._emit(self._pending, False) if self._pending is not None else b""
            self._pending = plaintext
            return out

        pending = self._pending
        if not plaintext:
            # Empty final chunk is a pure end-of-stream marker: it promotes the pending
            # chunk to final. It is only encrypted as the sole chunk of an empty payload.
            out = self._emit(pending if pending is not None else b"", True)
        else:
            out = self._emit(pending, False) if pending is not None else b""
            out += self._emit(plaintext, True)
        self._pending = None
        self._finalized = True
        return out

    def _emit(self, plaintext: bytes, is_final: bool) -> bytes:
        """Encrypt one chunk with the next chunk index."""
        ciphertext = self._cipher.encrypt(
            _make_aead_nonce(self._chunk_index, is_final), plaintext, None
        )
        self._chunk_index += 1
        return ciphertext


class AgeDecoder(_Unlocker):
    """
    Standard age v1 stateful decoder.

    bytes_wanted is CHUNK_SIZE + 16 (65552) during the data phase.
    feed() accepts 1..bytes_wanted bytes; a short feed signals the final chunk.

    Usage pattern:
        decoder = AgeDecoder(passphrase)
        while not decoder.is_done():
            wanted = decoder.bytes_wanted
            data = source.read(wanted)   # may return fewer bytes at end of stream
            if not data:
                break
            result = decoder.feed(data)
            if result is not None:
                process(result)

    The byte that completes the header only parses and validates it (cheap). The scrypt
    derivation, file key unwrap and header MAC check run in unlock(), which feed() calls
    itself if the caller did not; async callers can run it in a thread (see unlock()).
    """

    class _State(Enum):
        HEADER_SCAN = auto()
        NONCE = auto()
        CHUNK_DATA = auto()
        DONE = auto()

    def __init__(
        self,
        passphrase: str,
        chunk_size: int = CHUNK_SIZE,
        *,
        max_work_factor: int = MAX_WORK_FACTOR,
    ):
        """
        Initialize decoder with passphrase.

        Args:
            passphrase: Passphrase for decryption
            chunk_size: Expected chunk size (default 65536)
            max_work_factor: Highest scrypt work factor to accept (default 22, range 1..30);
                larger values in the header are rejected before any key derivation.

        Raises:
            ValueError: If chunk_size or max_work_factor is invalid
        """
        if chunk_size < 1 or chunk_size > _MAX_CHUNK_SIZE:
            raise ValueError(f"chunk_size must be 1..{_MAX_CHUNK_SIZE}")
        super().__init__(passphrase, max_work_factor)

        self._chunk_size = chunk_size
        self._chunk_size_is_limit = False  # AgeAutoDecoder: header may use any size <= limit
        self._preset_file_key: bytes | None = None  # tests only: skip stanza unwrapping
        self._state = AgeDecoder._State.HEADER_SCAN
        self._chunk_index = 0
        self._cipher: ChaCha20Poly1305 | None = None
        self._bytes_wanted = 1

    @classmethod
    def _with_file_key(cls, file_key: bytes) -> "AgeDecoder":
        """Decoder for a known file key: stanzas are parsed but not unwrapped (tests)."""
        decoder = cls("")
        decoder._preset_file_key = file_key
        return decoder

    def _on_header(self, parsed: _Header) -> None:
        """Validate a completed header (cheap, no key derivation) and arm the unlock."""
        if parsed.base_id != _AGE_IDENTIFIER:
            raise HeaderParseError(
                f"Invalid header identifier: expected '{_AGE_IDENTIFIER}', got '{parsed.base_id}'"
            )
        header_chunk = parsed.params.get("chunk", CHUNK_SIZE)
        if self._chunk_size_is_limit:
            if header_chunk > self._chunk_size:
                raise HeaderParseError(
                    f"Header chunk size {header_chunk} exceeds decoder limit {self._chunk_size}"
                )
        elif header_chunk != self._chunk_size:
            raise HeaderParseError(
                f"Chunk size mismatch: header={header_chunk}, decoder={self._chunk_size}"
            )
        if self._preset_file_key is not None:
            if parsed.full_identifier != _AGE_IDENTIFIER:
                raise HeaderParseError("Invalid header identifier")
            _verify_header_mac(parsed, self._preset_file_key)
            self._file_key = self._preset_file_key
        else:
            self._pending = _prepare_unlock(parsed, self._max_work_factor)
        self._chunk_size = header_chunk
        self._state = AgeDecoder._State.NONCE
        self._bytes_wanted = 16

    @property
    def bytes_wanted(self) -> int:
        """
        Maximum bytes to supply to the next feed() call.

        Returns 0 when decoding is complete.
        """
        return self._bytes_wanted

    def is_done(self) -> bool:
        """Return True when decoding is complete (bytes_wanted == 0)."""
        return self._bytes_wanted == 0

    def feed(self, data: bytes) -> bytes | None:
        """
        Feed 1..bytes_wanted bytes to the decoder.

        In HEADER_SCAN state: exactly 1 byte at a time.
        In NONCE state: exactly 16 bytes.
        In CHUNK_DATA state: 1..CHUNK_SIZE+16 bytes; short = final chunk.

        A pending unlock (see unlock_pending) is run first, so a wrong passphrase surfaces at
        the first feed after the header.

        Returns:
            Decrypted plaintext chunk, or None if more data is needed.

        Raises:
            InsufficientDataError: If data is empty or too large
            HeaderParseError: If header is invalid
            WrongPassphraseError: If the passphrase does not unlock the header
            ChunkAuthenticationError: If chunk authentication fails
            DecodeError: If the stream ends with an empty chunk after a non-empty payload
                (invalid since age v1.1.0)
        """
        if not data:
            raise InsufficientDataError("Cannot feed empty bytes")
        if len(data) > self._bytes_wanted:
            raise InsufficientDataError(
                f"Too many bytes: got {len(data)}, max {self._bytes_wanted}"
            )
        self.unlock()

        state = self._state
        if state == AgeDecoder._State.HEADER_SCAN:
            parsed = self._hp.feed(data)
            if parsed is not None:
                self._on_header(parsed)
            return None

        if state == AgeDecoder._State.NONCE:
            self._cipher = ChaCha20Poly1305(_derive_payload_key(self._require_file_key(), data))
            self._state = AgeDecoder._State.CHUNK_DATA
            self._bytes_wanted = self._chunk_size + 16
            return None

        if state == AgeDecoder._State.CHUNK_DATA:
            cipher = self._cipher
            if cipher is None:
                raise RuntimeError("decoder in inconsistent state")
            ciphertext = data
            is_short = len(ciphertext) < self._chunk_size + 16

            if not is_short:
                try:
                    plaintext = cipher.decrypt(
                        _make_aead_nonce(self._chunk_index, False), ciphertext, None
                    )
                    self._chunk_index += 1
                    return plaintext
                except InvalidTag:
                    pass

            try:
                plaintext = cipher.decrypt(
                    _make_aead_nonce(self._chunk_index, True), ciphertext, None
                )
            except InvalidTag as e:
                raise ChunkAuthenticationError(
                    f"Auth failed at chunk {self._chunk_index}: {e}"
                ) from e

            # age v1.1.0: an empty final chunk is only valid as the sole chunk
            if not plaintext and self._chunk_index > 0:
                raise DecodeError("Invalid age stream: empty final chunk after non-empty payload")
            self._chunk_index += 1
            self._state = AgeDecoder._State.DONE
            self._bytes_wanted = 0
            return plaintext

        raise RuntimeError("Decoder already complete")


# ============================================================================
# Auto-detecting Decoder
# ============================================================================


class AgeAutoDecoder:
    """
    Auto-detecting decoder for both age v1 and age-rt wire formats.

    Reads the header byte-by-byte, detects the format from the identifier,
    then delegates all payload decoding to an inner AgeDecoder or AgeRTDecoder.

    Usage pattern:
        decoder = AgeAutoDecoder(passphrase)
        while needed := decoder.bytes_wanted:
            data = source.read(needed)
            if not data:
                break
            result = decoder.feed(data)
            if result is not None:
                process(result)

    unlock_pending and unlock() delegate to the inner decoder (see AgeRTDecoder.unlock()).
    """

    def __init__(
        self,
        passphrase: str,
        max_chunk_size: int = CHUNK_SIZE,
        *,
        max_work_factor: int = MAX_WORK_FACTOR,
    ):
        """
        Initialize auto-detecting decoder.

        Args:
            passphrase: Passphrase for decryption
            max_chunk_size: Maximum chunk size to accept, for both age v1 (chunk=) and age-rt
                (maxchunk=) streams (default 65536)
            max_work_factor: Highest scrypt work factor to accept (default 22, range 1..30);
                larger values in the header are rejected before any key derivation.

        Raises:
            ValueError: If max_chunk_size or max_work_factor is invalid
        """
        if max_chunk_size < 1 or max_chunk_size > _MAX_CHUNK_SIZE:
            raise ValueError(f"max_chunk_size must be 1..{_MAX_CHUNK_SIZE}")
        _check_work_factor(max_work_factor, "max_work_factor")
        self._passphrase = passphrase
        self._max_chunk_size = max_chunk_size
        self._max_work_factor = max_work_factor
        self._hp = _HeaderParser()
        self._inner: AgeDecoder | AgeRTDecoder | None = None

    @property
    def bytes_wanted(self) -> int:
        """Number of bytes wanted for next operation. Returns 0 when done."""
        return self._inner.bytes_wanted if self._inner is not None else 1

    @property
    def unlock_pending(self) -> bool:
        """True from header completion until the header is unlocked."""
        return self._inner is not None and self._inner.unlock_pending

    def unlock(self) -> None:
        """Run the pending header unlock (blocking, CPU-heavy); no-op if none is pending."""
        if self._inner is not None:
            self._inner.unlock()

    def is_done(self) -> bool:
        """Return True when decoding is complete."""
        return self._inner is not None and self._inner.is_done()

    def feed(self, data: bytes) -> bytes | None:
        """
        Feed bytes to the decoder.

        Returns decrypted plaintext when a chunk is available, else None.

        Raises:
            HeaderParseError: If the header is invalid or the format is unknown
            WrongPassphraseError: If the passphrase does not unlock the header
            ChunkAuthenticationError: If authentication of a chunk fails
        """
        if self._inner is not None:
            return self._inner.feed(data)
        parsed = self._hp.feed(data)
        if parsed is None:
            return None
        inner: AgeDecoder | AgeRTDecoder
        if parsed.base_id == _AGE_IDENTIFIER:
            age = AgeDecoder(
                self._passphrase, self._max_chunk_size, max_work_factor=self._max_work_factor
            )
            age._chunk_size_is_limit = True
            inner = age
        elif parsed.base_id == _AGE_RT_IDENTIFIER:
            inner = AgeRTDecoder(
                self._passphrase, self._max_chunk_size, max_work_factor=self._max_work_factor
            )
        else:
            raise HeaderParseError(f"Unknown format identifier: {parsed.base_id!r}")
        inner._on_header(parsed)
        self._inner = inner
        return None


def _decode_age_with_file_key(data: bytes, file_key: bytes) -> bytes:
    """
    Decode a complete age v1 file with a known 16-byte file key (test hook).

    Parses and validates the whole header (all stanzas, any type) without unwrapping stanzas,
    requires the identifier ``age-encryption.org/v1``, verifies the header MAC with ``file_key``,
    then decodes the payload with the strict AgeDecoder rules.

    Raises:
        HeaderParseError: Header grammar or MAC violation
        StreamTruncatedError: Truncated stream
        DecodeError: Trailing data, invalid final chunk
        ChunkAuthenticationError: Payload chunk fails authentication
    """
    return b"".join(iter_decode_chunks([data], AgeDecoder._with_file_key(file_key)))


# ============================================================================
# Factory Functions
# ============================================================================


def iter_encode_chunks(
    chunks: Iterable[bytes],
    encoder: Encoder,
) -> Iterator[bytes]:
    """
    Encode chunks as an iterator, delegating all crypto to the provided encoder.

    The caller is responsible for providing correctly-sized chunks:
    - AgeRTEncoder: any chunk size
    - AgeEncoder: non-final chunks must be exactly CHUNK_SIZE bytes (unless using auto-detect)

    Terminates the stream with an empty final chunk if it has not been finalized yet.
    For AgeRTEncoder this iterator appends it as the end-of-stream marker, which lets every
    chunk be encoded and flushed immediately (a non-empty final chunk via is_final=True is
    equally valid). AgeEncoder never encrypts it (it just promotes the held-back chunk to
    final), unless the payload is empty. For AgeEncoder, a short chunk automatically
    finalizes the stream.

    Args:
        chunks: Iterable of plaintext chunks
        encoder: A pre-constructed AgeRTEncoder or AgeEncoder instance

    Yields:
        Wire-format bytes (header first, then encrypted chunks)

    Example:
        >>> encoder = AgeRTEncoder.from_passphrase("secret")
        >>> for wire_chunk in iter_encode_chunks(plaintext_chunks, encoder):
        ...     output.write(wire_chunk)
    """
    yield encoder.get_header()
    for chunk in chunks:
        if wire := encoder.encode_chunk(chunk):  # AgeEncoder defers output, may be empty
            yield wire
    if not encoder.finalized:
        yield encoder.encode_chunk(b"", is_final=True)


async def aiter_encode_chunks(
    chunks: AsyncIterable[bytes],
    encoder: Encoder,
) -> AsyncIterator[bytes]:
    """
    Encode chunks from an async iterable, delegating all crypto to the provided encoder.

    Args:
        chunks: Async iterable of plaintext chunks
        encoder: A pre-constructed AgeRTEncoder or AgeEncoder instance

    Yields:
        Wire-format bytes (header first, then encrypted chunks)
    """
    yield encoder.get_header()
    async for chunk in chunks:
        if wire := encoder.encode_chunk(chunk):  # AgeEncoder defers output, may be empty
            yield wire
    if not encoder.finalized:
        yield encoder.encode_chunk(b"", is_final=True)


def _is_message(
    result: bytes | None,
    decoder: Decoder,
) -> TypeGuard[bytes]:
    """
    Whether a feed() result is a message for the caller of a decode iterator.

    An empty final chunk is the end-of-stream marker, not a message: it is written by the
    encode iterators of age-rt and is the sole chunk of an empty age payload. Empty
    non-final chunks (e.g. age-rt heartbeats) are messages and are kept.
    """
    return result is not None and (bool(result) or not decoder.is_done())


def iter_decode_callable(
    read_func: Callable[[int], bytes],
    decoder: Decoder,
) -> Iterator[bytes]:
    """
    Decode from a synchronous read function using the provided decoder.

    Calls read_func(decoder.bytes_wanted) in a loop and feeds the result to
    the decoder.  An empty read signals unexpected stream truncation.

    Args:
        read_func: Callable(n: int) -> bytes
        decoder: A pre-constructed AgeRTDecoder or AgeDecoder instance

    Yields:
        Decrypted plaintext chunks. An empty final chunk is the end-of-stream marker
        (written by the encode iterators) and is not yielded. Empty non-final chunks
        (age-rt heartbeats) are yielded. Use decoder.feed() directly for the marker;
        decoder.is_done() is the end-of-stream signal.

    Raises:
        StreamTruncatedError: If read returns empty bytes before decoding is done
        HeaderParseError: If the age header is invalid
        ChunkAuthenticationError: If a chunk fails authentication

    Example:
        >>> with open('encrypted.age-rt', 'rb') as f:
        ...     for chunk in iter_decode_callable(f.read, AgeRTDecoder("secret")):
        ...         print(chunk)
    """
    while not decoder.is_done():
        data = read_func(decoder.bytes_wanted)
        if not data:
            raise StreamTruncatedError("Stream ended unexpectedly")
        if _is_message(result := decoder.feed(data), decoder):
            yield result


async def aiter_decode_callable(
    read_func: Callable[[int], Awaitable[bytes]],
    decoder: Decoder,
    *,
    run_sync: RunSync | None = None,
) -> AsyncIterator[bytes]:
    """
    Decode from an asynchronous read function using the provided decoder.

    The header unlock (scrypt, ~0.5 s and ~256 MiB at work factor 18) blocks. Pass
    ``run_sync=asyncio.to_thread`` (or ``anyio.to_thread.run_sync``) to run it off the event
    loop; without it the unlock runs inline in the first feed() after the header.

    Args:
        read_func: Async callable(n: int) -> bytes
        decoder: A pre-constructed AgeRTDecoder, AgeDecoder, or AgeAutoDecoder instance
        run_sync: Awaitable runner for blocking callables, used for decoder.unlock

    Yields:
        Decrypted plaintext chunks. An empty final chunk is the end-of-stream marker
        (written by the encode iterators) and is not yielded. Empty non-final chunks
        (age-rt heartbeats) are yielded. Use decoder.feed() directly for the marker;
        decoder.is_done() is the end-of-stream signal.

    Raises:
        StreamTruncatedError: If read returns empty bytes before decoding is done
        HeaderParseError: If the age header is invalid
        ChunkAuthenticationError: If a chunk fails authentication
    """
    while not decoder.is_done():
        if run_sync is not None and decoder.unlock_pending:
            await run_sync(decoder.unlock)
        data = await read_func(decoder.bytes_wanted)
        if not data:
            raise StreamTruncatedError("Stream ended unexpectedly")
        if _is_message(result := decoder.feed(data), decoder):
            yield result


def _feed_decoder_from_buffer(
    buffer: bytearray,
    decoder: Decoder,
    source_exhausted: bool,
) -> bytes | None:
    """
    Feed one decoder step from the buffer, handling source exhaustion.

    Normal case (buffer ≥ bytes_wanted): feeds exactly bytes_wanted bytes.

    Exhausted case (buffer < bytes_wanted): attempts a short feed — valid for
    AgeDecoder's final chunk. AgeRTDecoder raises InsufficientDataError (strict
    exact-size contract), re-raised as StreamTruncatedError. Also raises
    StreamTruncatedError if the buffer is empty or the decoder is not done
    after the short feed.

    Mutates buffer in place. Returns plaintext or None.
    """
    needed = decoder.bytes_wanted
    if source_exhausted and len(buffer) < needed:
        if not buffer:
            raise StreamTruncatedError("Source exhausted before decoding complete")
        data = bytes(buffer)
        buffer.clear()
        try:
            result = decoder.feed(data)
        except InsufficientDataError:
            raise StreamTruncatedError("Source exhausted before decoding complete") from None
        if not decoder.is_done():
            raise StreamTruncatedError("Source exhausted before decoding complete")
        return result
    data = bytes(buffer[:needed])
    del buffer[:needed]
    return decoder.feed(data)


def iter_decode_chunks(
    data_source: Iterable[bytes],
    decoder: Decoder,
) -> Iterator[bytes]:
    """
    Decode from an iterable of byte blobs using the provided decoder.

    Buffers internally to satisfy decoder.bytes_wanted exactly.  Works with
    AgeRTDecoder, AgeDecoder, and AgeAutoDecoder.  When the source is exhausted
    with a partial buffer, a short feed is attempted so that AgeDecoder can
    detect its final chunk; AgeRTDecoder's strict-size contract raises
    InsufficientDataError, which is re-raised as StreamTruncatedError.
    After decoding completes, any remaining buffered bytes are an error.

    Args:
        data_source: Iterable yielding bytes blobs of arbitrary size
        decoder: A pre-constructed AgeRTDecoder, AgeDecoder, or AgeAutoDecoder instance

    Yields:
        Decrypted plaintext chunks. An empty final chunk is the end-of-stream marker
        (written by the encode iterators) and is not yielded. Empty non-final chunks
        (age-rt heartbeats) are yielded. Use decoder.feed() directly for the marker;
        decoder.is_done() is the end-of-stream signal.

    Raises:
        StreamTruncatedError: If source is exhausted before decoding is done
        DecodeError: If bytes remain in the buffer after decoding completes
    """
    buffer = bytearray()
    source_iter = iter(data_source)
    source_exhausted = False

    while not decoder.is_done():
        needed = decoder.bytes_wanted
        while len(buffer) < needed and not source_exhausted:
            try:
                buffer.extend(next(source_iter))
            except StopIteration:
                source_exhausted = True
        result = _feed_decoder_from_buffer(buffer, decoder, source_exhausted)
        if _is_message(result, decoder):
            yield result

    if buffer:
        raise DecodeError("Unexpected trailing data after end of stream")
    if not source_exhausted:
        try:
            extra = next(source_iter)
            if extra:
                raise DecodeError("Unexpected trailing data after end of stream")
        except StopIteration:
            pass


async def aiter_decode_chunks(
    data_source: AsyncIterable[bytes],
    decoder: Decoder,
    *,
    run_sync: RunSync | None = None,
) -> AsyncIterator[bytes]:
    """
    Decode from an async iterable of byte blobs using the provided decoder.

    Buffers internally to satisfy decoder.bytes_wanted exactly.  Works with
    AgeRTDecoder, AgeDecoder, and AgeAutoDecoder.  When the source is exhausted
    with a partial buffer, a short feed is attempted so that AgeDecoder can
    detect its final chunk; AgeRTDecoder's strict-size contract raises
    InsufficientDataError, which is re-raised as StreamTruncatedError.
    After decoding completes, any remaining buffered bytes are an error.

    The header unlock (scrypt, ~0.5 s and ~256 MiB at work factor 18) blocks. Pass
    ``run_sync=asyncio.to_thread`` (or ``anyio.to_thread.run_sync``) to run it off the event
    loop; without it the unlock runs inline in the first feed() after the header.

    Args:
        data_source: Async iterable yielding bytes blobs of arbitrary size
        decoder: A pre-constructed AgeRTDecoder, AgeDecoder, or AgeAutoDecoder instance
        run_sync: Awaitable runner for blocking callables, used for decoder.unlock

    Yields:
        Decrypted plaintext chunks. An empty final chunk is the end-of-stream marker
        (written by the encode iterators) and is not yielded. Empty non-final chunks
        (age-rt heartbeats) are yielded. Use decoder.feed() directly for the marker;
        decoder.is_done() is the end-of-stream signal.

    Raises:
        StreamTruncatedError: If source is exhausted before decoding is done
        DecodeError: If bytes remain in the buffer after decoding completes
    """
    buffer = bytearray()
    source_iter = aiter(data_source)
    source_exhausted = False

    while not decoder.is_done():
        if run_sync is not None and decoder.unlock_pending:
            await run_sync(decoder.unlock)
        needed = decoder.bytes_wanted
        while len(buffer) < needed and not source_exhausted:
            try:
                buffer.extend(await anext(source_iter))
            except StopAsyncIteration:
                source_exhausted = True
        result = _feed_decoder_from_buffer(buffer, decoder, source_exhausted)
        if _is_message(result, decoder):
            yield result

    if buffer:
        raise DecodeError("Unexpected trailing data after end of stream")
    if not source_exhausted:
        try:
            extra = await anext(source_iter)
            if extra:
                raise DecodeError("Unexpected trailing data after end of stream")
        except StopAsyncIteration:
            pass


# ============================================================================
# Convenience Wrappers
# ============================================================================


def encode_file(
    chunks: Iterable[bytes],
    file: BinaryIO,
    encoder: Encoder,
) -> None:
    """
    Encode chunks to a file-like object.

    Example:
        >>> with open('data.age-rt', 'wb') as f:
        ...     encode_file([b'chunk1', b'chunk2'], f, AgeRTEncoder.from_passphrase("secret"))
    """
    for wire_chunk in iter_encode_chunks(chunks, encoder):
        file.write(wire_chunk)


def encode_bytes(
    chunks: Iterable[bytes],
    encoder: Encoder,
) -> bytes:
    """
    Encode chunks to a bytes object.

    Example:
        >>> encrypted = encode_bytes([b'chunk1', b'chunk2'], AgeRTEncoder.from_passphrase("secret"))
    """
    stream = io.BytesIO()
    for wire_chunk in iter_encode_chunks(chunks, encoder):
        stream.write(wire_chunk)
    return stream.getvalue()


def decode_file(
    file: BinaryIO,
    decoder: Decoder,
) -> Iterator[bytes]:
    """
    Decode from a file-like object.

    Example:
        >>> with open('data.age-rt', 'rb') as f:
        ...     for chunk in decode_file(f, AgeRTDecoder("secret")):
        ...         print(chunk)
    """
    yield from iter_decode_callable(file.read, decoder)


def decode_bytes(
    data: bytes,
    decoder: Decoder,
) -> Iterator[bytes]:
    """
    Decode from a bytes object.

    Raises:
        DecodeError: If bytes remain in data after the end of the stream

    Example:
        >>> for chunk in decode_bytes(encrypted, AgeRTDecoder("secret")):
        ...     print(chunk)
    """
    stream = io.BytesIO(data)
    yield from iter_decode_callable(stream.read, decoder)
    if stream.read(1):
        raise DecodeError("Unexpected trailing data after end of stream")


if TYPE_CHECKING:

    def _check_encoder(encoder: AgeRTEncoder | AgeEncoder) -> Encoder:
        return encoder

    def _check_decoder(decoder: AgeRTDecoder | AgeDecoder | AgeAutoDecoder) -> Decoder:
        return decoder
