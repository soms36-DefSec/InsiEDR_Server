"""Streaming bounded payload reading and decompression (zstd/gzip/identity)."""
from __future__ import annotations

import zlib
from typing import Any


class DecompressionError(Exception):
    """Base error raised for bounded request read/decompression violations."""
    status_code = 400

    def __init__(self, message: str, status_code: int | None = None) -> None:
        super().__init__(message)
        if status_code is not None:
            self.status_code = status_code


class PayloadTooLargeError(DecompressionError):
    status_code = 413


class UnsupportedEncodingError(DecompressionError):
    status_code = 415


def _zstd_decompressor():
    try:
        from compression import zstd as stdlib_zstd  # Python 3.14+
        return stdlib_zstd.ZstdDecompressor()
    except ImportError:
        from backports import zstd as backport_zstd
        return backport_zstd.ZstdDecompressor()


def _decompress_zstd_bounded(compressed: bytes, max_decoded_bytes: int) -> bytes:
    decomp = _zstd_decompressor()
    out_chunks: list[bytes] = []
    total = 0
    mv = memoryview(compressed)
    offset = 0
    chunk_step = 65536
    try:
        while offset < len(mv):
            piece = bytes(mv[offset : offset + chunk_step])
            offset += len(piece)
            remaining = max_decoded_bytes - total + 1
            decoded = decomp.decompress(piece, max_length=remaining)
            if decoded:
                total += len(decoded)
                if total > max_decoded_bytes:
                    raise PayloadTooLargeError(
                        f"Decompressed payload exceeds limit of {max_decoded_bytes} bytes"
                    )
                out_chunks.append(decoded)
            while getattr(decomp, "needs_input", True) is False and not getattr(decomp, "eof", False):
                remaining = max_decoded_bytes - total + 1
                more = decomp.decompress(b"", max_length=remaining)
                if not more:
                    break
                total += len(more)
                if total > max_decoded_bytes:
                    raise PayloadTooLargeError(
                        f"Decompressed payload exceeds limit of {max_decoded_bytes} bytes"
                    )
                out_chunks.append(more)
        if not getattr(decomp, "eof", True):
            raise DecompressionError("Incomplete zstd stream", status_code=400)
    except PayloadTooLargeError:
        raise
    except DecompressionError:
        raise
    except Exception as exc:
        raise DecompressionError("Corrupt or invalid zstd stream", status_code=400) from exc
    return b"".join(out_chunks)


def _decompress_zlib_bounded(compressed: bytes, max_decoded_bytes: int, wbits: int) -> bytes:
    decomp = zlib.decompressobj(wbits)
    out_chunks: list[bytes] = []
    total = 0
    mv = memoryview(compressed)
    offset = 0
    chunk_step = 65536
    try:
        while offset < len(mv):
            piece = bytes(mv[offset : offset + chunk_step])
            offset += len(piece)
            decoded = decomp.decompress(piece, max_decoded_bytes - total + 1)
            if decoded:
                total += len(decoded)
                if total > max_decoded_bytes:
                    raise PayloadTooLargeError(
                        f"Decompressed payload exceeds limit of {max_decoded_bytes} bytes"
                    )
                out_chunks.append(decoded)
            while decomp.unconsumed_tail:
                decoded = decomp.decompress(
                    decomp.unconsumed_tail,
                    max_decoded_bytes - total + 1,
                )
                if not decoded:
                    break
                total += len(decoded)
                if total > max_decoded_bytes:
                    raise PayloadTooLargeError(
                        f"Decompressed payload exceeds limit of {max_decoded_bytes} bytes"
                    )
                out_chunks.append(decoded)
        tail = decomp.flush(max_decoded_bytes - total + 1)
        if tail:
            total += len(tail)
            if total > max_decoded_bytes:
                raise PayloadTooLargeError(
                    f"Decompressed payload exceeds limit of {max_decoded_bytes} bytes"
                )
            out_chunks.append(tail)
        if not decomp.eof:
            raise DecompressionError("Incomplete compressed stream", status_code=400)
    except PayloadTooLargeError:
        raise
    except DecompressionError:
        raise
    except zlib.error as exc:
        raise DecompressionError("Corrupt compressed payload", status_code=400) from exc
    return b"".join(out_chunks)


def decompress_bytes_bounded(
    raw_bytes: bytes,
    encoding: str | None,
    max_decoded_bytes: int = 8 * 1024 * 1024,
) -> bytes:
    """Decompress raw bytes according to Content-Encoding with strict output cap."""
    norm = (encoding or "").strip().lower()
    if norm in ("", "identity"):
        if len(raw_bytes) > max_decoded_bytes:
            raise PayloadTooLargeError(f"Payload exceeds limit of {max_decoded_bytes} bytes")
        return raw_bytes
    if norm == "zstd":
        return _decompress_zstd_bounded(raw_bytes, max_decoded_bytes)
    if norm == "gzip":
        return _decompress_zlib_bounded(raw_bytes, max_decoded_bytes, 16 + zlib.MAX_WBITS)
    if norm == "deflate":
        return _decompress_zlib_bounded(raw_bytes, max_decoded_bytes, zlib.MAX_WBITS)
    raise UnsupportedEncodingError(f"Unsupported content encoding: {norm}")


async def read_bounded_payload(
    request: Any,
    max_compressed_bytes: int = 2 * 1024 * 1024,
    max_decoded_bytes: int = 8 * 1024 * 1024,
) -> bytes:
    """Stream request body up to max_compressed_bytes, then decompress boundedly."""
    content_len = request.headers.get("content-length") if hasattr(request, "headers") else None
    if content_len:
        try:
            if int(content_len) > max_compressed_bytes:
                raise PayloadTooLargeError(
                    f"Request compressed size exceeds limit of {max_compressed_bytes} bytes"
                )
        except ValueError:
            pass

    encoding = (request.headers.get("content-encoding") or "") if hasattr(request, "headers") else ""
    chunks: list[bytes] = []
    total = 0

    if hasattr(request, "stream") and callable(request.stream):
        try:
            async for chunk in request.stream():
                total += len(chunk)
                if total > max_compressed_bytes:
                    raise PayloadTooLargeError(
                        f"Request compressed size exceeds limit of {max_compressed_bytes} bytes"
                    )
                chunks.append(chunk)
        except DecompressionError:
            raise
        except Exception as exc:
            raise DecompressionError("Error reading request stream", status_code=400) from exc
        raw_bytes = b"".join(chunks)
    elif hasattr(request, "body") and callable(request.body):
        raw_bytes = await request.body()
        if len(raw_bytes) > max_compressed_bytes:
            raise PayloadTooLargeError(
                f"Request compressed size exceeds limit of {max_compressed_bytes} bytes"
            )
    else:
        raise DecompressionError("Unsupported request body interface", status_code=400)

    return decompress_bytes_bounded(raw_bytes, encoding, max_decoded_bytes=max_decoded_bytes)
