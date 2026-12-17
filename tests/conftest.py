"""Shared fixtures and test utilities for age-rt test suite."""

import pytest

from age_rt import (
    CHUNK_SIZE,
    AgeEncoder,
    AgeRTEncoder,
)

# ============================================================================
# Shared Test Data
# ============================================================================


@pytest.fixture
def passphrase():
    """Standard test passphrase."""
    return "correct-horse-battery-staple"


@pytest.fixture
def passphrase_wrong():
    """Wrong passphrase for authentication tests."""
    return "wrong-passphrase"


@pytest.fixture
def sample_chunks():
    """Standard set of test chunks."""
    return [b"Hello", b"World", b"!"]


@pytest.fixture
def large_chunk():
    """A large chunk at standard CHUNK_SIZE."""
    return bytes(range(256)) * (CHUNK_SIZE // 256)


@pytest.fixture
def multi_chunk_payload(large_chunk):
    """Payload spanning multiple chunks."""
    return large_chunk * 2 + b"tail"


# ============================================================================
# Helper Functions
# ============================================================================


def age_encode(plaintext: bytes, passphrase: str) -> bytes:
    """Helper: encode arbitrary-length plaintext with AgeEncoder."""
    encoder = AgeEncoder.from_passphrase(passphrase, work_factor=10)
    out = [encoder.get_header()]
    offset = 0
    while offset + CHUNK_SIZE <= len(plaintext):
        out.append(encoder.encode_chunk(plaintext[offset : offset + CHUNK_SIZE]))
        offset += CHUNK_SIZE
    # Final chunk (auto-detects is_final=True since len < CHUNK_SIZE)
    out.append(encoder.encode_chunk(plaintext[offset:]))
    return b"".join(out)


def age_rt_encode(chunks: list[bytes], passphrase: str) -> bytes:
    """Helper: encode chunks with AgeRTEncoder."""
    from age_rt import iter_encode_chunks

    encoder = AgeRTEncoder.from_passphrase(passphrase, work_factor=10)
    return b"".join(iter_encode_chunks(chunks, encoder))


FILE_KEY = bytes(range(16))


def craft_header(
    middle: str,
    *,
    identifier: str = "age-encryption.org/v1",
    file_key: bytes = FILE_KEY,
    footer: str | None = None,
) -> bytes:
    """Helper: build header bytes from raw stanza text, with a valid MAC unless footer is given.

    `middle` is everything between the identifier line and the footer (stanza lines, each
    ending in a newline). `footer` replaces the whole footer line text (without newline).
    """
    import hashlib
    import hmac

    from age_rt import _b64_encode, _header_mac_key

    no_mac = f"{identifier}\n{middle}---".encode("latin-1", "replace")
    if footer is None:
        mac = hmac.new(_header_mac_key(file_key), no_mac, hashlib.sha256).digest()
        footer = " " + _b64_encode(mac)
    return no_mac + footer.encode("latin-1") + b"\n"


def age_file_with_header(header: bytes, plaintext: bytes = b"hi", file_key: bytes = FILE_KEY):
    """Helper: complete age v1 file (nonce + payload) behind an arbitrary header."""
    encoder = AgeEncoder(file_key=file_key, age_header=header, chunk_size=CHUNK_SIZE)
    return encoder.get_header() + encoder.encode_chunk(plaintext)
