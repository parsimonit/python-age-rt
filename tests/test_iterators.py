"""Tests for iterator functions: iter_encode_chunks, iter_decode_callable, iter_decode_chunks."""

import io

import pytest
from conftest import age_encode, age_rt_encode

from age_rt import (
    AgeDecoder,
    AgeEncoder,
    AgeRTDecoder,
    AgeRTEncoder,
    iter_decode_callable,
    iter_decode_chunks,
    iter_encode_chunks,
)


def test_iter_encode_chunks(passphrase):
    """Test iter_encode_chunks convenience method."""
    chunks = [b"Chunk1", b"Chunk2", b"Chunk3"]

    # Encode using iter_encode_chunks
    output = io.BytesIO()
    for wire_chunk in iter_encode_chunks(
        chunks, AgeRTEncoder.from_passphrase(passphrase, work_factor=10)
    ):
        output.write(wire_chunk)

    # Decode using factory function
    output.seek(0)
    decoded = list(iter_decode_callable(output.read, AgeRTDecoder(passphrase)))

    # The final empty chunk is the end-of-stream marker, not a message.
    assert decoded == chunks


def test_iter_decode_chunks_age_rt(passphrase, sample_chunks):
    """Test iter_decode_chunks with age-rt format."""
    # Encode
    wire = age_rt_encode(sample_chunks, passphrase)

    # Decode from single chunk
    decoded = list(iter_decode_chunks([wire], AgeRTDecoder(passphrase)))
    assert decoded == sample_chunks

    # Decode from multiple wire chunks (simulate network packets)
    chunk_size = 100
    wire_chunks = [wire[i : i + chunk_size] for i in range(0, len(wire), chunk_size)]
    decoded2 = list(iter_decode_chunks(wire_chunks, AgeRTDecoder(passphrase)))
    assert decoded2 == sample_chunks


def test_iter_decode_chunks_age_v1(passphrase):
    """Test iter_decode_chunks with age v1 format (single blob)."""
    plaintext = b"Hello from age v1"
    wire = age_encode(plaintext, passphrase)

    decoded = list(iter_decode_chunks([wire], AgeDecoder(passphrase)))
    assert b"".join(decoded) == plaintext


def test_iter_decode_chunks_age_v1_small_blobs(passphrase, large_chunk):
    """Test iter_decode_chunks with age v1 format split into small blobs."""
    plaintext = large_chunk + b"tail"
    wire = age_encode(plaintext, passphrase)

    blob_size = 50
    blobs = [wire[i : i + blob_size] for i in range(0, len(wire), blob_size)]
    decoded = list(iter_decode_chunks(blobs, AgeDecoder(passphrase)))
    assert b"".join(decoded) == plaintext


def test_iter_decode_chunks_trailing_data_age_rt(passphrase, sample_chunks):
    """Test that trailing bytes after a valid age-rt stream raise DecodeError."""
    from age_rt import DecodeError

    wire = age_rt_encode(sample_chunks, passphrase)
    with pytest.raises(DecodeError):
        list(iter_decode_chunks([wire + b"extra"], AgeRTDecoder(passphrase)))


def test_iter_decode_chunks_trailing_data_age_v1(passphrase):
    """Test that trailing bytes after a valid age v1 stream raise DecodeError."""
    from age_rt import DecodeError

    wire = age_encode(b"hello", passphrase)
    with pytest.raises(DecodeError):
        list(iter_decode_chunks([wire + b"extra"], AgeDecoder(passphrase)))


def test_iter_decode_chunks_trailing_data_separate_blob(passphrase, sample_chunks):
    """Test that trailing bytes arriving as a separate blob also raise DecodeError."""
    from age_rt import DecodeError

    wire = age_rt_encode(sample_chunks, passphrase)
    blob_size = 50
    blobs = [wire[i : i + blob_size] for i in range(0, len(wire), blob_size)]
    blobs.append(b"extra")
    with pytest.raises(DecodeError):
        list(iter_decode_chunks(blobs, AgeRTDecoder(passphrase)))


def test_iter_decode_chunks_auto_decoder_age_rt(passphrase, sample_chunks):
    """Test iter_decode_chunks with AgeAutoDecoder on an age-rt stream."""
    from age_rt import AgeAutoDecoder

    wire = age_rt_encode(sample_chunks, passphrase)
    blob_size = 50
    blobs = [wire[i : i + blob_size] for i in range(0, len(wire), blob_size)]
    decoded = list(iter_decode_chunks(blobs, AgeAutoDecoder(passphrase)))
    assert decoded == sample_chunks


def test_iter_decode_chunks_auto_decoder_age_v1(passphrase, large_chunk):
    """Test iter_decode_chunks with AgeAutoDecoder on an age v1 stream."""
    from age_rt import AgeAutoDecoder

    plaintext = large_chunk + b"tail"
    wire = age_encode(plaintext, passphrase)
    blob_size = 50
    blobs = [wire[i : i + blob_size] for i in range(0, len(wire), blob_size)]
    decoded = list(iter_decode_chunks(blobs, AgeAutoDecoder(passphrase)))
    assert b"".join(decoded) == plaintext


def test_iter_decode_chunks_partial_feeds(passphrase):
    """Test iter_decode_chunks with very small partial chunks."""
    chunks = [b"A", b"B", b"C"]
    wire = age_rt_encode(chunks, passphrase)

    # Feed 1 byte at a time
    wire_chunks = [bytes([b]) for b in wire]
    decoded = list(iter_decode_chunks(wire_chunks, AgeRTDecoder(passphrase)))
    assert decoded == chunks


def test_iter_decode_chunks_empty_input(passphrase):
    """Test iter_decode_chunks with empty input iterator."""
    from age_rt import StreamTruncatedError

    # Empty input should fail (no header)
    with pytest.raises(StreamTruncatedError):
        list(iter_decode_chunks([], AgeRTDecoder(passphrase)))


def test_iter_decode_callable_vs_chunks(passphrase, sample_chunks):
    """Verify iter_decode_callable and iter_decode_chunks produce same results."""
    wire = age_rt_encode(sample_chunks, passphrase)

    # Decode via callable
    decoded_callable = list(iter_decode_callable(io.BytesIO(wire).read, AgeRTDecoder(passphrase)))

    # Decode via chunks
    decoded_chunks = list(iter_decode_chunks([wire], AgeRTDecoder(passphrase)))

    assert decoded_callable == decoded_chunks


def test_iter_encode_chunks_with_age_encoder(passphrase, large_chunk):
    """Test iter_encode_chunks with AgeEncoder (standard age v1)."""
    chunks = [large_chunk, large_chunk, b"tail"]

    encoder = AgeEncoder.from_passphrase(passphrase, work_factor=10)
    wire = b"".join(iter_encode_chunks(chunks, encoder))

    # Decode
    decoder = AgeDecoder(passphrase)
    recovered = b"".join(iter_decode_callable(io.BytesIO(wire).read, decoder))

    expected = large_chunk + large_chunk + b"tail"
    assert recovered == expected


def test_iter_decode_chunks_zero_length_non_final(passphrase):
    """Test that zero-byte non-final chunks are handled correctly."""
    # Create encoder and manually encode zero-byte non-final chunk
    encoder = AgeRTEncoder.from_passphrase(passphrase, work_factor=10)
    output = io.BytesIO()
    output.write(encoder.get_header())
    output.write(encoder.encode_chunk(b"", is_final=False))  # Zero-byte non-final
    output.write(encoder.encode_chunk(b"data", is_final=True))  # Real data

    wire = output.getvalue()
    decoded = list(iter_decode_chunks([wire], AgeRTDecoder(passphrase)))
    assert decoded == [b"", b"data"]


def test_iter_encode_chunks_age_rt_heartbeat_roundtrip(passphrase):
    """An empty non-final chunk (heartbeat) survives; the end-of-stream marker does not."""
    chunks = [b"a", b"", b"b", b""]
    wire = b"".join(
        iter_encode_chunks(chunks, AgeRTEncoder.from_passphrase(passphrase, work_factor=10))
    )

    decoded = list(iter_decode_chunks([wire], AgeRTDecoder(passphrase)))
    assert decoded == chunks


def test_iter_encode_chunks_empty_payload_decodes_to_nothing(passphrase):
    """An empty payload round-trips to no chunks for both age-rt and age."""
    for encoder, decoder in (
        (AgeRTEncoder.from_passphrase(passphrase, work_factor=10), AgeRTDecoder(passphrase)),
        (AgeEncoder.from_passphrase(passphrase, work_factor=10), AgeDecoder(passphrase)),
    ):
        wire = b"".join(iter_encode_chunks([], encoder))
        assert list(iter_decode_chunks([wire], decoder)) == []
