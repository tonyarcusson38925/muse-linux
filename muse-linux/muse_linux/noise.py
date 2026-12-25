"""Tigon Noise WebSocket gateway client and protobuf framing (noise_transport.proto / noise_envelope.proto)."""

from __future__ import annotations

import asyncio
import json
import logging
import os
import struct
import time
import urllib.parse
import uuid
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any

from .native_bindings import NoiseXXSession

log = logging.getLogger("muse_linux.noise")

MAX_CHUNK_PAYLOAD = 65489
MAX_TOTAL_CHUNKS = 256
MAX_PENDING_ASSEMBLIES = 16
MAX_ASSEMBLED_BYTES = 16 * 1024 * 1024
DEFAULT_GATEWAY_HOST = "hatch.metaaivm.com"
NOISE_WS_PATH = "/v1/noise"
MUSE_APP_ID_HEADER = ("x-app-id", "1831149514895559")

# Standard Noise XX handshake payloads (live-verified against hatch.metaaivm.com):
# msg1 is empty; msg3 carries protobuf field 2 (varint) = 1.
MSG1_STANDARD_PAYLOAD = b""
MSG3_STANDARD_PAYLOAD = b"\x10\x01"


class ServiceType(IntEnum):
    DAEMON = 0
    SENTINEL = 1
    VAULT = 2
    AUTHD = 3
    SSH_ACCESS = 4
    YOLK = 5


class ResetCode(IntEnum):
    CODE_UNSPECIFIED = 0
    CANCELLED = 1
    TIMEOUT = 2
    PROTOCOL_ERROR = 3
    REFUSED_STREAM = 4
    INTERNAL_ERROR = 5
    SERVICE_UNAVAILABLE = 6


# --- Minimal protobuf wire helpers (zero external dependency) ---

def _encode_varint(value: int) -> bytes:
    if value < 0:
        value &= (1 << 64) - 1
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def _decode_varint(buf: bytes, pos: int) -> tuple[int, int]:
    shift = 0
    result = 0
    while pos < len(buf):
        b = buf[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            return result, pos
        shift += 7
        if shift > 70:
            raise ValueError("varint too long")
    raise ValueError("truncated varint")


def _to_signed64(val: int) -> int:
    val &= (1 << 64) - 1
    return val - (1 << 64) if val >= (1 << 63) else val


def _field_varint(field_no: int, value: int) -> bytes:
    return _encode_varint((field_no << 3) | 0) + _encode_varint(value)


def _field_bytes(field_no: int, data: bytes) -> bytes:
    return _encode_varint((field_no << 3) | 2) + _encode_varint(len(data)) + data


def _iter_fields(buf: bytes):
    pos = 0
    end = len(buf)
    while pos < end:
        tag, pos = _decode_varint(buf, pos)
        field_no = tag >> 3
        wire = tag & 7
        if wire == 0:
            val, pos = _decode_varint(buf, pos)
            yield field_no, wire, val
        elif wire == 2:
            ln, pos = _decode_varint(buf, pos)
            if pos + ln > end:
                raise ValueError("truncated length-delimited field")
            yield field_no, wire, buf[pos : pos + ln]
            pos += ln
        elif wire == 5:
            yield field_no, wire, buf[pos : pos + 4]
            pos += 4
        elif wire == 1:
            yield field_no, wire, buf[pos : pos + 8]
            pos += 8
        else:
            raise ValueError(f"unsupported protobuf wire type {wire}")


# --- NoiseTransportFrame (ingress_rev_proxy.NoiseTransportFrame) ---

def encode_transport_frames(payload: bytes, *, chunk_id: int | None = None) -> list[bytes]:
    cid = _to_signed64(int.from_bytes(os.urandom(8), "little")) if chunk_id is None else _to_signed64(chunk_id)
    if len(payload) == 0:
        return [
            _field_varint(1, cid)
            + _field_varint(2, 0)
            + _field_varint(3, 1)
            + _field_bytes(4, b"")
        ]
    total = (len(payload) + MAX_CHUNK_PAYLOAD - 1) // MAX_CHUNK_PAYLOAD
    if total > MAX_TOTAL_CHUNKS:
        raise ValueError(f"payload too large for noise framing ({len(payload)} bytes, {total} chunks)")
    frames: list[bytes] = []
    for idx in range(total):
        chunk = payload[idx * MAX_CHUNK_PAYLOAD : (idx + 1) * MAX_CHUNK_PAYLOAD]
        frame = (
            _field_varint(1, cid)
            + _field_varint(2, idx)
            + _field_varint(3, total)
            + _field_bytes(4, chunk)
        )
        frames.append(frame)
    return frames


def decode_transport_frame(data: bytes) -> tuple[int, int, int, bytes]:
    chunk_id = 0
    chunk_index = 0
    total_chunks = 1
    payload = b""
    for fno, wire, val in _iter_fields(data):
        if fno == 1 and wire == 0:
            chunk_id = _to_signed64(val)
        elif fno == 2 and wire == 0:
            chunk_index = val
        elif fno == 3 and wire == 0:
            total_chunks = val
        elif fno == 4 and wire == 2:
            payload = val
    return chunk_id, chunk_index, total_chunks, payload


class NoiseFrameAssembler:
    """Reassembles chunked NoiseTransportFrame messages."""

    def __init__(self) -> None:
        self._pending: dict[int, tuple[int, dict[int, bytes], int, float]] = {}

    def feed(self, raw_frame: bytes) -> bytes | None:
        cid, idx, total, payload = decode_transport_frame(raw_frame)
        if total < 1 or total > MAX_TOTAL_CHUNKS:
            raise ValueError(f"invalid total_chunks: {total}")
        if idx < 0 or idx >= total:
            raise ValueError(f"chunk_index {idx} out of range [0, {total})")
        if len(payload) > MAX_CHUNK_PAYLOAD:
            raise ValueError(f"chunk payload too large: {len(payload)}")

        if cid not in self._pending:
            if len(self._pending) >= MAX_PENDING_ASSEMBLIES:
                raise ValueError("too many pending noise frame assemblies")
            self._pending[cid] = (total, {}, 0, time.monotonic())

        exp_total, chunks, total_bytes, created = self._pending[cid]
        if exp_total != total:
            del self._pending[cid]
            raise ValueError(f"inconsistent total_chunks for chunk_id {cid}")
        if idx in chunks:
            del self._pending[cid]
            raise ValueError(f"duplicate chunk_index {idx}")
        total_bytes += len(payload)
        if total_bytes > MAX_ASSEMBLED_BYTES:
            del self._pending[cid]
            raise ValueError("assembled payload exceeds byte budget")
        chunks[idx] = payload
        if len(chunks) < total:
            self._pending[cid] = (exp_total, chunks, total_bytes, created)
            return None
        del self._pending[cid]
        if total == 1:
            return chunks[0]
        return b"".join(chunks[i] for i in range(total))


# --- ServiceRequest / ServiceResponse / ServiceFrame (hatch.noise) ---

@dataclass
class NoiseHttpResponse:
    stream_id: int
    status: int = 0
    headers: list[tuple[str, str]] = field(default_factory=list)
    body: bytes = b""
    end_body: bool = True


def encode_service_http_request(
    stream_id: int,
    service: ServiceType,
    verb: str,
    path: str,
    *,
    headers: list[tuple[str, str]] | None = None,
    body: bytes = b"",
    end_body: bool = True,
) -> bytes:
    req = bytearray()
    req += _field_bytes(1, verb.encode("utf-8"))
    req += _field_bytes(2, path.encode("utf-8"))
    for k, v in headers or []:
        hdr = _field_bytes(1, k.encode("utf-8")) + _field_bytes(2, v.encode("utf-8"))
        req += _field_bytes(3, hdr)
    if body:
        req += _field_bytes(4, body)
    if end_body:
        req += _field_varint(5, 1)

    service_frame = _field_varint(1, stream_id) + _field_bytes(2, bytes(req))
    return _field_varint(1, int(service)) + _field_bytes(2, service_frame)


def decode_service_response(data: bytes) -> tuple[str, int, Any]:
    inner = b""
    for fno, wire, val in _iter_fields(data):
        if fno == 1 and wire == 2:
            inner = val
    if not inner:
        raise ValueError("empty ServiceResponse payload")

    stream_id = 0
    for fno, wire, val in _iter_fields(inner):
        if fno == 1 and wire == 0:
            stream_id = _to_signed64(val)
        elif fno == 3 and wire == 2:
            status = 0
            headers: list[tuple[str, str]] = []
            body = b""
            end_body = False
            for rno, rwire, rval in _iter_fields(val):
                if rno == 1 and rwire == 0:
                    status = rval
                elif rno == 2 and rwire == 2:
                    hk = hv = ""
                    for hno, hwire, hval in _iter_fields(rval):
                        if hno == 1 and hwire == 2:
                            hk = hval.decode("utf-8", errors="replace")
                        elif hno == 2 and hwire == 2:
                            hv = hval.decode("utf-8", errors="replace")
                    headers.append((hk, hv))
                elif rno == 3 and rwire == 2:
                    body = rval
                elif rno == 4 and rwire == 0:
                    end_body = bool(rval)
            return "response", stream_id, NoiseHttpResponse(stream_id, status, headers, body, end_body)
        elif fno == 4 and wire == 2:
            chunk = b""
            end_body = False
            for cno, cwire, cval in _iter_fields(val):
                if cno == 1 and cwire == 2:
                    chunk = cval
                elif cno == 2 and cwire == 0:
                    end_body = bool(cval)
            return "body_chunk", stream_id, (chunk, end_body)
        elif fno == 5 and wire == 2:
            code = 0
            reason = ""
            for xno, xwire, xval in _iter_fields(val):
                if xno == 1 and xwire == 0:
                    code = xval
                elif xno == 2 and xwire == 2:
                    reason = xval.decode("utf-8", errors="replace")
            return "reset", stream_id, (code, reason)
    raise ValueError("unknown ServiceFrame variant")


def build_noise_ws_url(
    gateway_url: str,
    auth_token: str,
    *,
    vm_name: str | None = None,
    notary_token: str | None = None,
    app_id: str = "endo-linux",
    app_version: str = "7.19.0",
    request_id: str | None = None,
) -> str:
    parsed = urllib.parse.urlparse(gateway_url.strip())
    scheme = "ws" if parsed.scheme in ("http", "ws") else "wss"
    host = parsed.netloc or DEFAULT_GATEWAY_HOST
    path = parsed.path.rstrip("/")
    if path.endswith("/ws"):
        path = path[:-3]
    params: list[tuple[str, str]] = []
    if vm_name:
        params.append(("vm_id", vm_name))
    params.append(("auth_token", auth_token))
    if notary_token:
        params.append(("notary_token", notary_token))
    params.append(("app_id", app_id))
    params.append(("app_version", app_version))
    params.append(("request_id", request_id or str(uuid.uuid4())))
    return f"{scheme}://{host}{path}{NOISE_WS_PATH}?{urllib.parse.urlencode(params)}"


class JsonEventLineParser:
    """Buffers chunked UTF-8 bytes and parses NDJSON or SSE `data:` JSON objects."""

    def __init__(self, *, max_line_bytes: int = 2 * 1024 * 1024) -> None:
        self._buf = bytearray()
        self._max_line_bytes = max_line_bytes

    def feed(self, chunk: bytes) -> list[dict[str, Any]]:
        if not chunk:
            return []
        self._buf.extend(chunk)
        events: list[dict[str, Any]] = []
        while True:
            nl = self._buf.find(b"\n")
            if nl < 0:
                if len(self._buf) > self._max_line_bytes:
                    log.warning("Discarding oversized incomplete event line (%d bytes)", len(self._buf))
                    self._buf.clear()
                break
            raw_line = bytes(self._buf[:nl])
            del self._buf[: nl + 1]
            ev = self._parse_line(raw_line)
            if ev is not None:
                events.append(ev)
        return events

    def flush(self) -> list[dict[str, Any]]:
        if not self._buf:
            return []
        raw_line = bytes(self._buf)
        self._buf.clear()
        ev = self._parse_line(raw_line)
        return [ev] if ev is not None else []

    def _parse_line(self, raw_line: bytes) -> dict[str, Any] | None:
        line = raw_line.decode("utf-8", errors="replace").strip()
        if not line or line.startswith(":"):
            return None
        if line.startswith("data:"):
            line = line[5:].strip()
            if not line or line == "[DONE]":
                return None
        if line.startswith(("event:", "id:", "retry:")):
            return None
        try:
            obj = json.loads(line)
            return obj if isinstance(obj, dict) else None
        except json.JSONDecodeError:
            log.debug("Skipping malformed event line: %s", line[:160])
            return None


class NoiseGatewayClient:
    """Async multiplexed WebSocket client speaking Tigon Noise_XX_25519_AESGCM_SHA256."""

    def __init__(self, ws_url: str) -> None:
        self.ws_url = ws_url
        self._ws = None
        self._noise: NoiseXXSession | None = None
        self._assembler = NoiseFrameAssembler()
        self._next_stream_id = 1
        self._send_lock = asyncio.Lock()
        self._streams: dict[int, asyncio.Queue[tuple[str, Any]]] = {}
        self._recv_task: asyncio.Task[None] | None = None
        self._recv_error: BaseException | None = None
        self._closed = False

    @property
    def is_connected(self) -> bool:
        return self._ws is not None and self._noise is not None and not self._closed

    async def connect(self) -> None:
        import websockets

        self._closed = False
        self._recv_error = None
        self._noise = NoiseXXSession(initiator=True)
        self._ws = await websockets.connect(self.ws_url, max_size=None)
        msg1 = self._noise.write_msg1(MSG1_STANDARD_PAYLOAD)
        await self._ws.send(msg1)
        msg2 = await self._ws.recv()
        if not isinstance(msg2, (bytes, bytearray)):
            raise RuntimeError("Expected binary Noise msg2 frame")
        self._noise.read_msg2(bytes(msg2))
        msg3 = self._noise.write_msg3(MSG3_STANDARD_PAYLOAD)
        await self._ws.send(msg3)
        self._recv_task = asyncio.create_task(self._recv_loop())

    async def _recv_loop(self) -> None:
        err: BaseException | None = None
        try:
            while not self._closed and self._ws is not None and self._noise is not None:
                raw = await self._ws.recv()
                if not isinstance(raw, (bytes, bytearray)):
                    continue
                pt = self._noise.decrypt(bytes(raw))
                assembled = self._assembler.feed(pt)
                if assembled is None:
                    continue
                kind, r_sid, payload = decode_service_response(assembled)
                q = self._streams.get(r_sid)
                if q is not None:
                    await q.put((kind, payload))
        except asyncio.CancelledError:
            return
        except BaseException as exc:
            err = exc
            self._recv_error = exc
        finally:
            self._closed = True
            for q in list(self._streams.values()):
                try:
                    q.put_nowait(("eof", err))
                except asyncio.QueueFull:
                    pass

    async def _send_request_frames(
        self,
        sid: int,
        service: ServiceType,
        verb: str,
        path: str,
        headers: list[tuple[str, str]] | None,
        body: bytes,
        end_body: bool,
    ) -> None:
        if not self._ws or not self._noise or self._closed:
            raise RuntimeError("NoiseGatewayClient is not connected")
        env = encode_service_http_request(sid, service, verb, path, headers=headers, body=body, end_body=end_body)
        frames = encode_transport_frames(env)
        async with self._send_lock:
            if not self._ws or not self._noise:
                raise RuntimeError("NoiseGatewayClient closed during send")
            for frame in frames:
                await self._ws.send(self._noise.encrypt(frame))

    def close_stream(self, stream_id: int) -> None:
        self._streams.pop(stream_id, None)

    async def open_stream(
        self,
        service: ServiceType,
        verb: str,
        path: str,
        *,
        headers: list[tuple[str, str]] | None = None,
        body: bytes = b"",
        timeout: float = 30.0,
    ) -> tuple[int, NoiseHttpResponse, asyncio.Queue[tuple[str, Any]]]:
        """Opens a multiplexed streaming request; returns (stream_id, initial_response, event_queue)."""
        sid = self._next_stream_id
        self._next_stream_id += 1
        q: asyncio.Queue[tuple[str, Any]] = asyncio.Queue()
        self._streams[sid] = q
        try:
            await self._send_request_frames(sid, service, verb, path, headers, body, end_body=True)
            kind, payload = await asyncio.wait_for(q.get(), timeout=timeout)
            if kind == "eof":
                raise RuntimeError(f"Noise stream {sid} closed before response: {payload}")
            if kind == "reset":
                code, reason = payload
                raise RuntimeError(f"Noise stream {sid} reset ({code}): {reason}")
            if kind != "response":
                raise RuntimeError(f"Unexpected first frame kind on stream {sid}: {kind}")
            return sid, payload, q
        except BaseException:
            self.close_stream(sid)
            raise

    async def request(
        self,
        service: ServiceType,
        verb: str,
        path: str,
        *,
        headers: list[tuple[str, str]] | None = None,
        body: bytes = b"",
        timeout: float = 30.0,
    ) -> NoiseHttpResponse:
        sid = self._next_stream_id
        self._next_stream_id += 1
        q: asyncio.Queue[tuple[str, Any]] = asyncio.Queue()
        self._streams[sid] = q
        deadline = time.monotonic() + timeout
        body_parts: list[bytes] = []
        response: NoiseHttpResponse | None = None
        try:
            await self._send_request_frames(sid, service, verb, path, headers, body, end_body=True)
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError(f"Noise request {verb} {path} timed out after {timeout}s")
                kind, payload = await asyncio.wait_for(q.get(), timeout=remaining)
                if kind == "response":
                    response = payload
                    if response.body:
                        body_parts.append(response.body)
                    if response.end_body:
                        response.body = b"".join(body_parts)
                        return response
                elif kind == "body_chunk":
                    chunk, end_body = payload
                    if chunk:
                        body_parts.append(chunk)
                    if end_body:
                        if response is None:
                            response = NoiseHttpResponse(sid, 200)
                        response.body = b"".join(body_parts)
                        response.end_body = True
                        return response
                elif kind == "reset":
                    code, reason = payload
                    raise RuntimeError(f"Noise stream {sid} reset ({code}): {reason}")
                elif kind == "eof":
                    if response is not None:
                        response.body = b"".join(body_parts)
                        return response
                    raise RuntimeError(f"Noise connection closed during {verb} {path}: {payload}")
        finally:
            self.close_stream(sid)

    async def close(self) -> None:
        self._closed = True
        if self._recv_task is not None:
            self._recv_task.cancel()
            try:
                await self._recv_task
            except (asyncio.CancelledError, Exception):
                pass
            self._recv_task = None
        for q in list(self._streams.values()):
            try:
                q.put_nowait(("eof", None))
            except asyncio.QueueFull:
                pass
        self._streams.clear()
        if self._ws is not None:
            try:
                await self._ws.close()
            except Exception:
                pass
            self._ws = None
        if self._noise is not None:
            self._noise.close()
            self._noise = None
