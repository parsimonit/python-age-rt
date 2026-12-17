"""Minimal smoke tests for async iterator functions."""

import asyncio

import pytest

from age_rt import (
    AgeAutoDecoder,
    AgeDecoder,
    AgeEncoder,
    AgeRTDecoder,
    AgeRTEncoder,
    WrongPassphraseError,
    aiter_decode_callable,
    aiter_decode_chunks,
    aiter_encode_chunks,
    iter_encode_chunks,
)


async def async_chunk_source(chunks):
    """Helper: async generator for chunks."""
    for chunk in chunks:
        yield chunk


@pytest.mark.asyncio
async def test_aiter_encode_chunks_age_rt(passphrase, sample_chunks):
    """Test aiter_encode_chunks with age-rt format."""
    encoder = AgeRTEncoder.from_passphrase(passphrase, work_factor=10)

    wire_chunks = []
    async for wire_chunk in aiter_encode_chunks(async_chunk_source(sample_chunks), encoder):
        wire_chunks.append(wire_chunk)

    # Should produce header + encoded chunks
    assert len(wire_chunks) > 0
    wire = b"".join(wire_chunks)

    # Verify we can decode
    from age_rt import decode_bytes

    decoded = list(decode_bytes(wire, AgeRTDecoder(passphrase)))
    assert decoded == sample_chunks


@pytest.mark.asyncio
async def test_aiter_encode_chunks_age_v1(passphrase, large_chunk):
    """Test aiter_encode_chunks with age v1 format."""
    encoder = AgeEncoder.from_passphrase(passphrase, work_factor=10)
    chunks = [large_chunk, b"tail"]

    wire_chunks = []
    async for wire_chunk in aiter_encode_chunks(async_chunk_source(chunks), encoder):
        wire_chunks.append(wire_chunk)

    wire = b"".join(wire_chunks)

    # Verify we can decode
    from age_rt import decode_bytes

    decoded = list(decode_bytes(wire, AgeDecoder(passphrase)))
    assert b"".join(decoded) == large_chunk + b"tail"


@pytest.mark.asyncio
async def test_aiter_decode_callable(passphrase, sample_chunks):
    """Test aiter_decode_callable with age-rt format."""
    from conftest import age_rt_encode

    wire = age_rt_encode(sample_chunks, passphrase)

    # Create async read function
    offset = [0]  # Use list to allow mutation in nested function

    async def async_read(n: int) -> bytes:
        result = wire[offset[0] : offset[0] + n]
        offset[0] += len(result)
        return result

    # Decode
    decoded = []
    async for chunk in aiter_decode_callable(async_read, AgeRTDecoder(passphrase)):
        decoded.append(chunk)

    assert decoded == sample_chunks


@pytest.mark.asyncio
async def test_aiter_decode_chunks(passphrase, sample_chunks):
    """Test aiter_decode_chunks with age-rt format."""
    from conftest import age_rt_encode

    wire = age_rt_encode(sample_chunks, passphrase)

    # Split into small wire chunks
    chunk_size = 50
    wire_chunks = [wire[i : i + chunk_size] for i in range(0, len(wire), chunk_size)]

    # Decode
    decoded = []
    async for chunk in aiter_decode_chunks(
        async_chunk_source(wire_chunks), AgeRTDecoder(passphrase)
    ):
        decoded.append(chunk)

    assert decoded == sample_chunks


@pytest.mark.asyncio
async def test_aiter_decode_callable_age_v1(passphrase):
    """Test aiter_decode_callable with age v1 format."""
    from conftest import age_encode

    plaintext = b"Hello async age v1"
    wire = age_encode(plaintext, passphrase)

    offset = [0]

    async def async_read(n: int) -> bytes:
        result = wire[offset[0] : offset[0] + n]
        offset[0] += len(result)
        return result

    decoded = []
    async for chunk in aiter_decode_callable(async_read, AgeDecoder(passphrase)):
        decoded.append(chunk)

    assert b"".join(decoded) == plaintext


@pytest.mark.asyncio
async def test_aiter_decode_chunks_empty_source(passphrase):
    """Test aiter_decode_chunks with empty async source."""
    from age_rt import StreamTruncatedError

    async def empty_source():
        return
        yield  # Make it a generator

    with pytest.raises(StreamTruncatedError):
        async for _ in aiter_decode_chunks(empty_source(), AgeRTDecoder(passphrase)):
            pass


@pytest.mark.asyncio
async def test_aiter_decode_chunks_age_v1(passphrase):
    """Test aiter_decode_chunks with age v1 format split into small blobs."""
    from conftest import age_encode

    from age_rt import CHUNK_SIZE

    plaintext = bytes(range(256)) * (CHUNK_SIZE // 256) + b"tail"
    wire = age_encode(plaintext, passphrase)

    blob_size = 50
    blobs = [wire[i : i + blob_size] for i in range(0, len(wire), blob_size)]

    decoded = []
    async for chunk in aiter_decode_chunks(async_chunk_source(blobs), AgeDecoder(passphrase)):
        decoded.append(chunk)

    assert b"".join(decoded) == plaintext


@pytest.mark.asyncio
async def test_aiter_decode_chunks_trailing_data(passphrase, sample_chunks):
    """Test that trailing bytes after a valid stream raise DecodeError."""
    from conftest import age_rt_encode

    from age_rt import DecodeError

    wire = age_rt_encode(sample_chunks, passphrase)
    blob_size = 50
    blobs = [wire[i : i + blob_size] for i in range(0, len(wire), blob_size)]
    blobs.append(b"extra")
    with pytest.raises(DecodeError):
        async for _ in aiter_decode_chunks(async_chunk_source(blobs), AgeRTDecoder(passphrase)):
            pass


@pytest.mark.asyncio
async def test_aiter_decode_chunks_auto_decoder_age_v1(passphrase):
    """Test aiter_decode_chunks with AgeAutoDecoder on an age v1 stream."""
    from conftest import age_encode

    from age_rt import CHUNK_SIZE, AgeAutoDecoder

    plaintext = bytes(range(256)) * (CHUNK_SIZE // 256) + b"tail"
    wire = age_encode(plaintext, passphrase)

    blob_size = 50
    blobs = [wire[i : i + blob_size] for i in range(0, len(wire), blob_size)]

    decoded = []
    async for chunk in aiter_decode_chunks(async_chunk_source(blobs), AgeAutoDecoder(passphrase)):
        decoded.append(chunk)

    assert b"".join(decoded) == plaintext


@pytest.mark.asyncio
async def test_aiter_encode_chunks_age_full_last_chunk_has_no_empty_chunk(passphrase):
    """A payload that is a multiple of chunk_size must not get a trailing empty chunk."""
    chunk_size = 16
    chunks = [b"a" * chunk_size, b"b" * chunk_size]
    encoder = AgeEncoder.from_passphrase(passphrase, chunk_size=chunk_size, work_factor=10)

    wire_chunks = [w async for w in aiter_encode_chunks(async_chunk_source(chunks), encoder)]

    assert all(wire_chunks)  # deferred (empty) encoder output is not yielded
    body = b"".join(wire_chunks[1:])
    assert len(body) == 2 * (chunk_size + 16)

    from age_rt import decode_bytes

    decoded = list(decode_bytes(wire_chunks[0] + body, AgeDecoder(passphrase, chunk_size=16)))
    assert decoded == chunks


@pytest.mark.asyncio
async def test_aiter_encode_chunks_age_rt_heartbeat_roundtrip(passphrase):
    """Async: an empty non-final chunk (heartbeat) survives; the end-of-stream marker does not."""
    chunks = [b"a", b"", b"b", b""]
    encoder = AgeRTEncoder.from_passphrase(passphrase, work_factor=10)
    wire = b"".join([w async for w in aiter_encode_chunks(async_chunk_source(chunks), encoder)])

    decoded = [
        chunk
        async for chunk in aiter_decode_chunks(async_chunk_source([wire]), AgeRTDecoder(passphrase))
    ]
    assert decoded == chunks


@pytest.mark.asyncio
@pytest.mark.parametrize("decoder_cls", [AgeRTDecoder, AgeDecoder, AgeAutoDecoder])
async def test_run_sync_fake_records_unlock(passphrase, decoder_cls):
    """run_sync is awaited with decoder.unlock exactly once, before the unlock would run inline."""
    if decoder_cls is AgeRTDecoder:
        wire = b"".join(
            iter_encode_chunks(
                [b"a", b"b"], AgeRTEncoder.from_passphrase(passphrase, work_factor=10)
            )
        )
    else:
        wire = b"".join(
            iter_encode_chunks([b"ab"], AgeEncoder.from_passphrase(passphrase, work_factor=10))
        )
    decoder = decoder_cls(passphrase)
    calls = []

    async def run_sync(func):
        calls.append((func, decoder.unlock_pending))
        func()

    out = [
        c async for c in aiter_decode_chunks(async_chunk_source([wire]), decoder, run_sync=run_sync)
    ]
    assert b"".join(out) == (b"ab")
    assert len(calls) == 1
    assert calls[0][0] == decoder.unlock
    assert calls[0][1] is True
    assert not decoder.unlock_pending

    decoder = decoder_cls(passphrase)
    calls.clear()

    async def read(n, _buf=[wire]):  # noqa: B006
        data, _buf[0] = _buf[0][:n], _buf[0][n:]
        return data

    out = [c async for c in aiter_decode_callable(read, decoder, run_sync=run_sync)]
    assert b"".join(out) == b"ab"
    assert len(calls) == 1


@pytest.mark.asyncio
async def test_run_sync_asyncio_to_thread(passphrase, sample_chunks):
    enc = await asyncio.to_thread(AgeRTEncoder.from_passphrase, passphrase, work_factor=10)
    wire = b"".join([c async for c in aiter_encode_chunks(async_chunk_source(sample_chunks), enc)])
    out = [
        c
        async for c in aiter_decode_chunks(
            async_chunk_source([wire]), AgeAutoDecoder(passphrase), run_sync=asyncio.to_thread
        )
    ]
    assert out == sample_chunks


@pytest.mark.asyncio
async def test_run_sync_propagates_wrong_passphrase(passphrase):
    wire = b"".join(
        iter_encode_chunks([b"a"], AgeRTEncoder.from_passphrase(passphrase, work_factor=10))
    )
    with pytest.raises(WrongPassphraseError):
        async for _ in aiter_decode_chunks(
            async_chunk_source([wire]), AgeRTDecoder("nope"), run_sync=asyncio.to_thread
        ):
            pass


@pytest.mark.asyncio
async def test_without_run_sync_still_decodes(passphrase, sample_chunks):
    wire = b"".join(
        iter_encode_chunks(sample_chunks, AgeRTEncoder.from_passphrase(passphrase, work_factor=10))
    )
    out = [
        c async for c in aiter_decode_chunks(async_chunk_source([wire]), AgeRTDecoder(passphrase))
    ]
    assert out == sample_chunks
