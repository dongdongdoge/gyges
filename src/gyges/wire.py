from __future__ import annotations

import asyncio
import json
import ssl
import struct
from dataclasses import dataclass
from typing import Any


MAX_FRAME_BYTES = 1 << 30


@dataclass(frozen=True)
class WireReply:
    value: dict[str, Any]
    sent_bytes: int
    received_bytes: int
    peer_certificate: bytes | None


def encode_frame(value: dict[str, Any]) -> bytes:
    body = json.dumps(value, separators=(",", ":"), sort_keys=True).encode("utf-8")
    if len(body) > MAX_FRAME_BYTES:
        raise ValueError("wire frame exceeds maximum size")
    return struct.pack("!I", len(body)) + body


async def read_frame(reader: asyncio.StreamReader) -> tuple[dict[str, Any], int]:
    header = await reader.readexactly(4)
    (length,) = struct.unpack("!I", header)
    if length > MAX_FRAME_BYTES:
        raise ValueError(f"wire frame is too large: {length} bytes")
    body = await reader.readexactly(length)
    value = json.loads(body.decode("utf-8"))
    if not isinstance(value, dict):
        raise ValueError("wire frame must contain a JSON object")
    return value, length + 4


async def write_frame(writer: asyncio.StreamWriter, value: dict[str, Any]) -> int:
    frame = encode_frame(value)
    writer.write(frame)
    await writer.drain()
    return len(frame)


def peer_certificate(writer: asyncio.StreamWriter) -> bytes | None:
    ssl_object = writer.get_extra_info("ssl_object")
    if ssl_object is None:
        return None
    return ssl_object.getpeercert(binary_form=True)


async def request(
    host: str,
    port: int,
    value: dict[str, Any],
    *,
    ssl_context: ssl.SSLContext | None = None,
    server_hostname: str | None = None,
) -> WireReply:
    reader, writer = await asyncio.open_connection(
        host,
        port,
        ssl=ssl_context,
        server_hostname=server_hostname if ssl_context is not None else None,
    )
    try:
        certificate = peer_certificate(writer)
        sent = await write_frame(writer, value)
        response, received = await read_frame(reader)
        return WireReply(response, sent, received, certificate)
    finally:
        writer.close()
        await writer.wait_closed()
