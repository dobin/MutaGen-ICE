"""Merlin callback integration.

Merlin's server exposes an authenticated gRPC API (default
``127.0.0.1:50051``) that ``merlinCLI`` uses. The operator password is sent in
the ``authorization`` gRPC metadata key, and the server serves TLS with a
self-signed certificate by default. Agents check in on the separate listener
(e.g. an H2C HTTP listener on port 8443); their IDs are read from the server's
``rpc.Merlin/GetAgentRows`` RPC.

Only the Python standard library is used: this module implements the minimal
TLS + HTTP/2 + HPACK + gRPC framing and protobuf decoding needed for that
unary RPC.
"""

from __future__ import annotations

import os
import re
import socket
import ssl
import struct
from dataclasses import dataclass
from typing import Any, TYPE_CHECKING

from mutagen_ice.callbacks import register_callback
from mutagen_ice.callbacks.base import CallbackError, CallbackIntegration

if TYPE_CHECKING:  # pragma: no cover
    from mutagen_ice.config import CallbackConfig

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 50051
DEFAULT_PASSWORD = "merlin"
DEFAULT_ENDPOINT = "/rpc.Merlin/GetAgentRows"

# HTTP/2 frame types and flags
_FRAME_DATA = 0x0
_FRAME_HEADERS = 0x1
_FRAME_RST_STREAM = 0x3
_FRAME_SETTINGS = 0x4
_FRAME_PING = 0x6
_FRAME_GOAWAY = 0x7
_FRAME_CONTINUATION = 0x9
_FLAG_END_STREAM = 0x1
_FLAG_ACK = 0x1
_FLAG_END_HEADERS = 0x4
_CLIENT_PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"


@dataclass
class MerlinConfig:
    host: str = DEFAULT_HOST
    port: int = DEFAULT_PORT
    password: str = DEFAULT_PASSWORD
    verify_tls: bool = False  # Merlin generates a self-signed gRPC certificate by default
    ca_file: str | None = None
    request_timeout_s: float = 10.0


class ProtoError(ValueError):
    """A protobuf response could not be decoded."""


def _as_bool(value: Any, default: bool = False) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    text = str(value).strip().lower()
    if text in {"1", "true", "yes", "on"}:
        return True
    if text in {"0", "false", "no", "off", ""}:
        return False
    return default


def _split_addr(value: str, default_port: int = DEFAULT_PORT) -> tuple[str, int]:
    addr = str(value).strip()
    if not addr:
        raise ValueError("empty Merlin gRPC address")
    if addr.startswith("["):
        # IPv6 literal: [::1]:50051
        closing = addr.find("]")
        if closing < 0:
            raise ValueError(f"invalid Merlin gRPC address: {addr!r}")
        host = addr[1:closing]
        rest = addr[closing + 1 :]
        if rest.startswith(":"):
            return host, int(rest[1:])
        return host, default_port
    if addr.count(":") == 1:
        host, raw_port = addr.rsplit(":", 1)
        return host, int(raw_port)
    return addr, default_port


# ---------------------------------------------------------------------------
# Protobuf (wire format) decoding
# ---------------------------------------------------------------------------


def _read_varint(data: bytes, pos: int) -> tuple[int, int]:
    result = 0
    shift = 0
    while True:
        if pos >= len(data):
            raise ProtoError("truncated protobuf varint")
        byte = data[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        if not (byte & 0x80):
            return result, pos
        shift += 7
        if shift > 63:
            raise ProtoError("protobuf varint is too long")


def _iter_fields(data: bytes):
    pos = 0
    end = len(data)
    while pos < end:
        key, pos = _read_varint(data, pos)
        field = key >> 3
        wire = key & 0x7
        if field == 0:
            raise ProtoError("invalid protobuf field number 0")
        if wire == 0:
            value, pos = _read_varint(data, pos)
            yield field, wire, value
        elif wire == 1:
            if pos + 8 > end:
                raise ProtoError("truncated 64-bit protobuf field")
            value = data[pos : pos + 8]
            pos += 8
            yield field, wire, value
        elif wire == 2:
            length, pos = _read_varint(data, pos)
            if pos + length > end:
                raise ProtoError("truncated length-delimited protobuf field")
            value = data[pos : pos + length]
            pos += length
            yield field, wire, value
        elif wire == 5:
            if pos + 4 > end:
                raise ProtoError("truncated 32-bit protobuf field")
            value = data[pos : pos + 4]
            pos += 4
            yield field, wire, value
        else:
            raise ProtoError(f"unsupported protobuf wire type {wire}")


def _decode_string(raw: bytes) -> str:
    return raw.decode("utf-8", errors="replace")


def decode_slice(data: bytes) -> list[str]:
    """Decode ``rpc.Slice { repeated string data = 1; }``."""
    out: list[str] = []
    for field, wire, value in _iter_fields(data):
        if field == 1 and wire == 2:
            out.append(_decode_string(value))
    return out


def decode_table_row(data: bytes) -> list[str]:
    """Decode ``rpc.TableRows { repeated string row = 1; }``."""
    row: list[str] = []
    for field, wire, value in _iter_fields(data):
        if field == 1 and wire == 2:
            row.append(_decode_string(value))
    return row


def decode_table_data(data: bytes) -> tuple[list[str], list[list[str]]]:
    """Decode ``rpc.TableData { repeated string header = 1; repeated TableRows rows = 2; }``."""
    headers: list[str] = []
    rows: list[list[str]] = []
    for field, wire, value in _iter_fields(data):
        if field == 1 and wire == 2:
            headers.append(_decode_string(value))
        elif field == 2 and wire == 2:
            rows.append(decode_table_row(value))
    return headers, rows


# ---------------------------------------------------------------------------
# Minimal HTTP/2 + HPACK + gRPC client
# ---------------------------------------------------------------------------


def _encode_int(value: int, prefix_bits: int, prefix: int) -> bytes:
    max_prefix = (1 << prefix_bits) - 1
    if value < max_prefix:
        return bytes([prefix | value])
    out = bytearray([prefix | max_prefix])
    value -= max_prefix
    while value >= 128:
        out.append((value & 0x7F) | 0x80)
        value >>= 7
    out.append(value)
    return bytes(out)


def _encode_string(value: str | bytes) -> bytes:
    raw = value.encode("utf-8") if isinstance(value, str) else bytes(value)
    return _encode_int(len(raw), 7, 0) + raw


def encode_hpack_headers(headers: list[tuple[str, str]]) -> bytes:
    """Encode headers as HPACK literal header fields without indexing.

    No dynamic table or Huffman coding is used, which every HTTP/2 peer
    accepts. All names/values are sent literally.
    """
    out = bytearray()
    for name, value in headers:
        out.append(0x00)  # literal header field without indexing, new name
        out += _encode_string(name)
        out += _encode_string(value)
    return bytes(out)


def _frame(frame_type: int, flags: int, stream_id: int, payload: bytes = b"") -> bytes:
    return (
        len(payload).to_bytes(3, "big")
        + bytes([frame_type, flags])
        + struct.pack(">I", stream_id & 0x7FFFFFFF)
        + payload
    )


def _read_exact(sock: socket.socket, length: int) -> bytes:
    buf = bytearray()
    while len(buf) < length:
        chunk = sock.recv(length - len(buf))
        if not chunk:
            raise CallbackError("Merlin gRPC connection closed unexpectedly")
        buf += chunk
    return bytes(buf)


def _read_frame(sock: socket.socket) -> tuple[int, int, int, bytes]:
    header = _read_exact(sock, 9)
    length = int.from_bytes(header[:3], "big")
    frame_type = header[3]
    flags = header[4]
    stream_id = struct.unpack(">I", header[5:9])[0] & 0x7FFFFFFF
    payload = _read_exact(sock, length) if length else b""
    return frame_type, flags, stream_id, payload


def _parse_grpc_messages(payload: bytes) -> bytes:
    """Extract the single protobuf message from a unary gRPC response body."""
    pos = 0
    messages: list[bytes] = []
    while pos + 5 <= len(payload):
        compressed = payload[pos]
        length = struct.unpack(">I", payload[pos + 1 : pos + 5])[0]
        pos += 5
        if pos + length > len(payload):
            raise CallbackError("Merlin gRPC response contained a truncated message")
        message = payload[pos : pos + length]
        pos += length
        if compressed:
            raise CallbackError("Merlin gRPC returned a compressed response (unsupported)")
        messages.append(message)
    if not messages:
        raise CallbackError(
            "Merlin gRPC returned no response data (check password and server logs)"
        )
    return messages[0]


def _wrap_socket(settings: MerlinConfig) -> socket.socket:
    context = ssl.create_default_context()
    if settings.verify_tls:
        if settings.ca_file:
            context.load_verify_locations(settings.ca_file)
    else:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    context.set_alpn_protocols(["h2"])

    timeout = max(float(settings.request_timeout_s), 0.05)
    raw = socket.create_connection((settings.host, int(settings.port)), timeout=timeout)
    try:
        sock = context.wrap_socket(raw, server_hostname=settings.host)
    except Exception:
        try:
            raw.close()
        except Exception:
            pass
        raise
    selected = sock.selected_alpn_protocol()
    if selected not in (None, "h2"):
        sock.close()
        raise CallbackError(
            f"Merlin gRPC server did not negotiate HTTP/2 (ALPN {selected!r})"
        )
    sock.settimeout(timeout)
    return sock


def grpc_unary(settings: MerlinConfig, method_path: str, request: bytes = b"") -> bytes:
    """Perform a unary gRPC call against the Merlin RPC server."""
    authority = f"{settings.host}:{int(settings.port)}"
    headers = [
        (":method", "POST"),
        (":scheme", "https"),
        (":path", method_path),
        (":authority", authority),
        ("content-type", "application/grpc"),
        ("te", "trailers"),
        ("authorization", settings.password),
        ("grpc-accept-encoding", "identity"),
        ("user-agent", "mutagen-ice/1.0"),
    ]
    # A unary gRPC request body is one length-prefixed message. An empty
    # google.protobuf.Empty message is encoded as zero bytes.
    framed = b"\x00" + struct.pack(">I", len(request)) + request

    sock: socket.socket | None = None
    try:
        sock = _wrap_socket(settings)
        sock.sendall(_CLIENT_PREFACE)
        sock.sendall(_frame(_FRAME_SETTINGS, 0, 0))
        sock.sendall(
            _frame(_FRAME_HEADERS, _FLAG_END_HEADERS, 1, encode_hpack_headers(headers))
        )
        sock.sendall(_frame(_FRAME_DATA, _FLAG_END_STREAM, 1, framed))

        response = bytearray()
        while True:
            frame_type, flags, stream_id, payload = _read_frame(sock)
            if frame_type == _FRAME_SETTINGS and not (flags & _FLAG_ACK):
                sock.sendall(_frame(_FRAME_SETTINGS, _FLAG_ACK, 0))
            elif frame_type == _FRAME_PING and not (flags & _FLAG_ACK):
                sock.sendall(_frame(_FRAME_PING, _FLAG_ACK, 0, payload))
            elif frame_type == _FRAME_GOAWAY and not response:
                raise CallbackError("Merlin gRPC server sent GOAWAY")
            elif frame_type == _FRAME_RST_STREAM and stream_id == 1:
                code = struct.unpack(">I", payload[:4])[0] if len(payload) >= 4 else 0
                raise CallbackError(f"Merlin gRPC stream reset (error code {code})")
            elif stream_id == 1 and frame_type == _FRAME_DATA:
                response += payload
            if stream_id == 1 and (flags & _FLAG_END_STREAM):
                break
        return _parse_grpc_messages(bytes(response))
    except CallbackError:
        raise
    except (OSError, ssl.SSLError, TimeoutError, ValueError) as exc:
        raise CallbackError(
            f"Merlin gRPC {settings.host}:{int(settings.port)} {method_path} failed: {exc}"
        ) from exc
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass


# ---------------------------------------------------------------------------
# Callback integration
# ---------------------------------------------------------------------------

_HEADER_KEYS = {
    "Agent GUID": "id",
    "Transport": "transport",
    "Platform": "platform",
    "Host": "host",
    "User": "user",
    "Process": "process",
    "Status": "status",
    "Last Checkin": "last_checkin",
    "Note": "note",
}


def _normalize_header(header: str) -> str:
    name = header.strip()
    if name in _HEADER_KEYS:
        return _HEADER_KEYS[name]
    slug = re.sub(r"[^a-z0-9]+", "_", name.lower()).strip("_")
    return slug or name


def summarize_agent_rows(headers: list[str], rows: list[list[str]]) -> list[dict]:
    """Turn a ``GetAgentRows`` table into normalized callback summaries."""
    callbacks: list[dict] = []
    for row in rows:
        summary: dict[str, Any] = {}
        for index, header in enumerate(headers):
            key = _normalize_header(header)
            value = row[index] if index < len(row) else ""
            if key:
                summary[key] = value
        raw_id = summary.get("id")
        if not raw_id and row:
            raw_id = row[0]
        if not raw_id:
            continue
        summary["id"] = str(raw_id)
        summary["kind"] = "agent"
        callbacks.append(summary)
    return callbacks


@register_callback
class MerlinIntegration(CallbackIntegration):
    """Detect active Merlin agents through the server's gRPC API."""

    type_name = "merlin"
    label = "Merlin agent"

    def __init__(
        self, settings: MerlinConfig, timeout_s: float = 30.0, poll_interval_s: float = 1.0
    ):
        super().__init__(timeout_s=timeout_s, poll_interval_s=poll_interval_s)
        self.settings = settings

    @classmethod
    def from_config(cls, config: "CallbackConfig") -> "MerlinIntegration":
        opts = config.options
        raw_addr = opts.get("addr") or opts.get("endpoint") or os.environ.get("MERLIN_RPC_ADDR")
        if raw_addr:
            host, port = _split_addr(str(raw_addr))
        else:
            host = str(
                opts.get("host") or os.environ.get("MERLIN_RPC_HOST") or DEFAULT_HOST
            )
            raw_port = opts.get(
                "port", os.environ.get("MERLIN_RPC_PORT", DEFAULT_PORT)
            )
            try:
                port = int(raw_port)
            except (TypeError, ValueError) as exc:
                raise ValueError("callback.port must be an integer") from exc

        password = str(
            opts.get("password")
            or opts.get("pass")
            or os.environ.get("MERLIN_RPC_PASSWORD")
            or os.environ.get("MERLIN_PASSWORD")
            or DEFAULT_PASSWORD
        )
        verify_tls = _as_bool(
            opts.get(
                "verify_tls",
                opts.get("secure", os.environ.get("MERLIN_RPC_VERIFY_TLS")),
            ),
            default=False,
        )
        ca_file = opts.get("tls_ca") or opts.get("ca_file") or os.environ.get("MERLIN_RPC_TLS_CA")
        settings = MerlinConfig(
            host=host,
            port=port,
            password=password,
            verify_tls=verify_tls,
            ca_file=str(ca_file) if ca_file else None,
            request_timeout_s=float(
                opts.get("request_timeout_s", os.environ.get("MERLIN_RPC_TIMEOUT_S", 10.0))
            ),
        )
        return cls(
            settings, timeout_s=config.timeout_s, poll_interval_s=config.poll_interval_s
        )

    def list_callbacks(self) -> list[dict]:
        payload = grpc_unary(self.settings, DEFAULT_ENDPOINT)
        try:
            headers, rows = decode_table_data(payload)
        except ProtoError as exc:
            raise CallbackError(f"Merlin GetAgentRows returned invalid protobuf: {exc}") from exc
        return summarize_agent_rows(headers, rows)

    def close(self) -> None:
        # Connections are per-request; nothing persistent to close.
        pass
