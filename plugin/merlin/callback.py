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

import base64
import os
import re
import socket
import ssl
import struct
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, TYPE_CHECKING

from mutagen_ice.callbacks import register_callback
from mutagen_ice.callbacks.base import CallbackError, CallbackIntegration

if TYPE_CHECKING:  # pragma: no cover
    from mutagen_ice.config import CallbackConfig

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 50051
DEFAULT_PASSWORD = "merlin"
DEFAULT_ENDPOINT = "/rpc.Merlin/GetAgentRows"
REGISTER_ENDPOINT = "/rpc.Merlin/Register"
LISTEN_ENDPOINT = "/rpc.Merlin/Listen"
CMD_ENDPOINT = "/rpc.Merlin/CMD"
EXECUTE_SHELLCODE_ENDPOINT = "/rpc.Merlin/ExecuteShellcode"
EXECUTE_ASSEMBLY_ENDPOINT = "/rpc.Merlin/ExecuteAssembly"
EXECUTE_PE_ENDPOINT = "/rpc.Merlin/ExecutePE"
GET_ALL_JOBS_ENDPOINT = "/rpc.Merlin/GetAllJobs"
DEFAULT_SPAWNTO = r"C:\Windows\System32\dllhost.exe"

# HTTP/2 frame types and flags
_FRAME_DATA = 0x0
_FRAME_HEADERS = 0x1
_FRAME_RST_STREAM = 0x3
_FRAME_SETTINGS = 0x4
_FRAME_PING = 0x6
_FRAME_GOAWAY = 0x7
_FRAME_WINDOW_UPDATE = 0x8
_FRAME_CONTINUATION = 0x9
_FLAG_END_STREAM = 0x1
_FLAG_ACK = 0x1
_FLAG_END_HEADERS = 0x4
_CLIENT_PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
_DEFAULT_WINDOW = 65535
_DEFAULT_MAX_FRAME_SIZE = 16384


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
# Protobuf encoding for command/job RPCs
# ---------------------------------------------------------------------------


def _encode_varint(value: int) -> bytes:
    value = int(value)
    out = bytearray()
    while value >= 0x80:
        out.append((value & 0x7F) | 0x80)
        value >>= 7
    out.append(value)
    return bytes(out)


def _pb_varint(field: int, value: int) -> bytes:
    return _encode_varint(field << 3) + _encode_varint(value)


def _pb_string(field: int, value: str) -> bytes:
    raw = str(value).encode("utf-8")
    return _encode_varint((field << 3) | 2) + _encode_varint(len(raw)) + raw


def encode_pb_id(identifier: str) -> bytes:
    """Encode ``rpc.ID { string id = 1; }``."""
    return _pb_string(1, str(identifier))


def encode_agent_cmd(agent_id: str, arguments: list[str]) -> bytes:
    """Encode ``rpc.AgentCMD { string ID = 1; repeated string arguments = 2; }``."""
    out = bytearray(_pb_string(1, str(agent_id)))
    for argument in arguments:
        out += _pb_string(2, str(argument))
    return bytes(out)


def decode_pb_id(data: bytes) -> str:
    """Decode ``rpc.ID``."""
    for field, wire, value in _iter_fields(data):
        if field == 1 and wire == 2:
            return _decode_string(value)
    raise CallbackError("Merlin RPC returned an ID response without an id")


def decode_agent_cmd(data: bytes) -> tuple[str, list[str]]:
    """Decode ``rpc.AgentCMD`` (used by tests and diagnostics)."""
    agent_id = ""
    arguments: list[str] = []
    for field, wire, value in _iter_fields(data):
        if field == 1 and wire == 2:
            agent_id = _decode_string(value)
        elif field == 2 and wire == 2:
            arguments.append(_decode_string(value))
    return agent_id, arguments


def decode_pb_message(data: bytes) -> dict:
    """Decode ``rpc.Message`` into level/message/timestamp/error."""
    out: dict[str, Any] = {
        "level": 0,
        "message": "",
        "timestamp": "",
        "error": False,
    }
    for field, wire, value in _iter_fields(data):
        if field == 1 and wire == 0:
            out["level"] = int(value)
        elif field == 2 and wire == 2:
            out["message"] = _decode_string(value)
        elif field == 3 and wire == 2:
            out["timestamp"] = _decode_string(value)
        elif field == 4 and wire == 0:
            out["error"] = bool(value)
    return out


def decode_pb_jobs(data: bytes) -> list[dict]:
    """Decode ``rpc.Jobs { repeated Job jobs = 1; }``."""
    jobs: list[dict] = []
    for field, wire, value in _iter_fields(data):
        if field != 1 or wire != 2:
            continue
        job: dict[str, Any] = {}
        for jf, jw, jv in _iter_fields(value):
            if jw == 2 and jf in {1, 2, 3, 4, 5, 6, 7}:
                job[_JOB_FIELDS[jf]] = _decode_string(jv)
        job.setdefault("id", "")
        jobs.append(job)
    return jobs


_JOB_FIELDS = {
    1: "id",
    2: "agent_id",
    3: "command",
    4: "created",
    5: "completed",
    6: "status",
    7: "sent",
}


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


def _grpc_framed(request: bytes) -> bytes:
    return b"\x00" + struct.pack(">I", len(request)) + request


def _send_grpc_start(
    sock: socket.socket, settings: MerlinConfig, method_path: str
) -> None:
    """Send the client preface, SETTINGS and request HEADERS (stream 1)."""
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
    sock.sendall(_CLIENT_PREFACE)
    sock.sendall(_frame(_FRAME_SETTINGS, 0, 0))
    sock.sendall(
        _frame(_FRAME_HEADERS, _FLAG_END_HEADERS, 1, encode_hpack_headers(headers))
    )


def _send_grpc_request(
    sock: socket.socket, settings: MerlinConfig, method_path: str, request: bytes
) -> None:
    """Send an HTTP/2 gRPC request stream on a freshly opened connection."""
    _send_grpc_start(sock, settings, method_path)
    sock.sendall(_frame(_FRAME_DATA, _FLAG_END_STREAM, 1, _grpc_framed(request)))


def grpc_unary(settings: MerlinConfig, method_path: str, request: bytes = b"") -> bytes:
    """Perform a unary gRPC call against the Merlin RPC server.

    Large protobuf requests (for example an uploaded assembly/PE) must obey
    HTTP/2 flow control: send DATA in frame-sized chunks and wait for
    WINDOW_UPDATE frames instead of exceeding the peer's receive window.
    """
    sock: socket.socket | None = None
    try:
        sock = _wrap_socket(settings)
        _send_grpc_start(sock, settings, method_path)
        framed = _grpc_framed(request)
        connection_window = _DEFAULT_WINDOW
        stream_window = _DEFAULT_WINDOW
        peer_initial_window = _DEFAULT_WINDOW
        max_frame_size = _DEFAULT_MAX_FRAME_SIZE
        offset = 0
        response = bytearray()
        finished = False

        def apply_frame(
            frame_type: int, flags: int, stream_id: int, payload: bytes
        ) -> None:
            nonlocal connection_window, stream_window, peer_initial_window
            nonlocal max_frame_size, response, finished
            if frame_type == _FRAME_SETTINGS and not (flags & _FLAG_ACK):
                sock.sendall(_frame(_FRAME_SETTINGS, _FLAG_ACK, 0))
                # SETTINGS entries are (2-byte id, 4-byte value).
                for pos in range(0, len(payload) - 5, 6):
                    setting = int.from_bytes(payload[pos : pos + 2], "big")
                    value = int.from_bytes(payload[pos + 2 : pos + 6], "big")
                    if setting == 0x4:  # INITIAL_WINDOW_SIZE
                        delta = value - peer_initial_window
                        peer_initial_window = value
                        stream_window += delta
                    elif setting == 0x5 and value:
                        max_frame_size = max(16384, min(int(value), 1 << 24))
            elif frame_type == _FRAME_PING and not (flags & _FLAG_ACK):
                sock.sendall(_frame(_FRAME_PING, _FLAG_ACK, 0, payload))
            elif frame_type == _FRAME_WINDOW_UPDATE:
                if len(payload) >= 4:
                    increment = struct.unpack(">I", payload[:4])[0] & 0x7FFFFFFF
                    if stream_id == 0:
                        connection_window += increment
                    elif stream_id == 1:
                        stream_window += increment
            elif frame_type == _FRAME_GOAWAY and not response:
                raise CallbackError("Merlin gRPC server sent GOAWAY")
            elif frame_type == _FRAME_RST_STREAM and stream_id == 1:
                code = struct.unpack(">I", payload[:4])[0] if len(payload) >= 4 else 0
                raise CallbackError(f"Merlin gRPC stream reset (error code {code})")
            elif stream_id == 1 and frame_type == _FRAME_DATA:
                response += payload
            if stream_id == 1 and (flags & _FLAG_END_STREAM):
                finished = True

        while offset < len(framed) and not finished:
            while connection_window <= 0 or stream_window <= 0:
                if finished:
                    break
                apply_frame(*_read_frame(sock))
            if finished:
                break
            chunk = min(
                max_frame_size,
                len(framed) - offset,
                connection_window,
                stream_window,
            )
            if chunk <= 0:
                continue
            end = offset + chunk == len(framed)
            flags = _FLAG_END_STREAM if end else 0
            sock.sendall(
                _frame(_FRAME_DATA, flags, 1, framed[offset : offset + chunk])
            )
            offset += chunk
            connection_window -= chunk
            stream_window -= chunk

        while not finished:
            apply_frame(*_read_frame(sock))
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


def _recv_exact_timeout(
    sock: socket.socket, length: int, timeout_s: float
) -> bytes | None:
    buf = bytearray()
    while len(buf) < length:
        sock.settimeout(max(float(timeout_s), 0.01))
        try:
            chunk = sock.recv(length - len(buf))
        except (socket.timeout, TimeoutError):
            if not buf:
                return None
            raise CallbackError("Merlin gRPC stream timed out in the middle of a frame")
        if not chunk:
            return None
        buf.extend(chunk)
    return bytes(buf)


def _read_frame_timeout(
    sock: socket.socket, idle_timeout_s: float, payload_timeout_s: float
) -> tuple[int, int, int, bytes] | None:
    header = _recv_exact_timeout(sock, 9, idle_timeout_s)
    if header is None:
        return None
    length = int.from_bytes(header[:3], "big")
    frame_type = header[3]
    flags = header[4]
    stream_id = struct.unpack(">I", header[5:9])[0] & 0x7FFFFFFF
    payload = (
        _recv_exact_timeout(sock, length, payload_timeout_s) if length else b""
    )
    if payload is None:
        return None
    return frame_type, flags, stream_id, payload


def grpc_listen_messages(
    settings: MerlinConfig,
    client_id: str,
    quiet_timeout_s: float = 0.25,
    timeout_s: float = 2.0,
) -> list[bytes]:
    """Read buffered ``rpc.Message`` protobufs from the server ``Listen`` stream.

    The stream is server-side streaming (no message delimiter for the overall
    stream), so we stop once no new message arrives for ``quiet_timeout_s`` or
    the overall ``timeout_s`` expires. Callers issue Register first so result
    messages are queued in the server-side channel even if they arrive before
    this stream is opened.
    """
    sock: socket.socket | None = None
    try:
        sock = _wrap_socket(settings)
        _send_grpc_request(sock, settings, LISTEN_ENDPOINT, encode_pb_id(client_id))
        deadline = time.monotonic() + max(float(timeout_s), 0.05)
        idle = max(float(quiet_timeout_s), 0.05)
        messages: list[bytes] = []
        buffer = bytearray()
        got_message = False
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            wait = min(remaining, idle) if got_message else remaining
            frame = _read_frame_timeout(sock, wait, settings.request_timeout_s)
            if frame is None:
                break
            frame_type, flags, stream_id, payload = frame
            if frame_type == _FRAME_SETTINGS and not (flags & _FLAG_ACK):
                sock.sendall(_frame(_FRAME_SETTINGS, _FLAG_ACK, 0))
            elif frame_type == _FRAME_PING and not (flags & _FLAG_ACK):
                sock.sendall(_frame(_FRAME_PING, _FLAG_ACK, 0, payload))
            elif frame_type == _FRAME_GOAWAY:
                break
            elif frame_type == _FRAME_RST_STREAM and stream_id == 1:
                code = struct.unpack(">I", payload[:4])[0] if len(payload) >= 4 else 0
                raise CallbackError(f"Merlin gRPC stream reset (error code {code})")
            elif stream_id == 1 and frame_type == _FRAME_DATA:
                buffer.extend(payload)
                while len(buffer) >= 5:
                    compressed = buffer[0]
                    length = struct.unpack(">I", buffer[1:5])[0]
                    if len(buffer) < 5 + length:
                        break
                    message = bytes(buffer[5 : 5 + length])
                    del buffer[: 5 + length]
                    if compressed:
                        raise CallbackError(
                            "Merlin gRPC stream returned a compressed message (unsupported)"
                        )
                    messages.append(message)
                    got_message = True
            if stream_id == 1 and frame_type in (_FRAME_HEADERS, _FRAME_DATA) and (flags & _FLAG_END_STREAM):
                break
        return messages
    except CallbackError:
        raise
    except (OSError, ssl.SSLError, TimeoutError, ValueError) as exc:
        raise CallbackError(
            f"Merlin gRPC stream {settings.host}:{int(settings.port)} {LISTEN_ENDPOINT} failed: {exc}"
        ) from exc
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass


def _split_command_line(command: str) -> list[str]:
    """Split a scenario command while preserving Windows backslashes."""
    args: list[str] = []
    current: list[str] = []
    quote: str | None = None
    i = 0
    text = str(command).strip()
    while i < len(text):
        ch = text[i]
        if quote is not None:
            if ch == quote:
                quote = None
            elif ch == "\\" and quote == '"' and i + 1 < len(text) and text[i + 1] in ('"', "\\"):
                current.append(text[i + 1])
                i += 1
            else:
                current.append(ch)
        elif ch in ('"', "'"):
            quote = ch
        elif ch.isspace():
            if current:
                args.append("".join(current))
                current = []
        else:
            current.append(ch)
        i += 1
    if quote is not None:
        raise CallbackError(f"unterminated quote in Merlin command: {command!r}")
    if current:
        args.append("".join(current))
    return args


def _encode_shellcode_arg(value: str) -> str:
    """Return base64 shellcode bytes from a file path, hex string or base64."""
    raw = str(value).strip()
    if not raw:
        raise CallbackError("Merlin execute-shellcode requires shellcode bytes or a file path")
    candidate = Path(raw).expanduser()
    try:
        if candidate.is_file():
            return base64.b64encode(candidate.read_bytes()).decode("ascii")
    except OSError:
        pass
    normalized = (
        raw.replace(",", " ")
        .replace("\\x", " ")
        .replace("\\X", " ")
        .replace("0x", " ")
        .replace("0X", " ")
    )
    parts = [p for p in normalized.split() if p]
    if parts and all(len(p) % 2 == 0 and re.fullmatch(r"[0-9A-Fa-f]+", p) for p in parts):
        return base64.b64encode(bytes.fromhex("".join(parts))).decode("ascii")
    compact = "".join(raw.split())
    try:
        decoded = base64.b64decode(compact, validate=True)
    except Exception as exc:
        raise CallbackError(
            f"Merlin shellcode {value!r} is not a file path, hex, or base64 data"
        ) from exc
    return base64.b64encode(decoded).decode("ascii")


def _file_base64(path_value: str, command_name: str) -> str:
    path = Path(path_value).expanduser()
    if not path.is_file():
        raise CallbackError(f"Merlin {command_name} file not found: {path_value}")
    try:
        return base64.b64encode(path.read_bytes()).decode("ascii")
    except OSError as exc:
        raise CallbackError(f"Merlin {command_name} could not read {path_value}: {exc}") from exc


def build_merlin_command(command: str) -> tuple[str, list[str], dict]:
    """Translate a Merlin CLI-style scenario command into an RPC method/arguments.

    Supported scenario verbs mirror ``merlin-cli``:
    ``shell <command>``, ``run|exec <program> [args]``,
    ``execute-shellcode <method> [pid] <shellcode|file>``,
    ``execute-assembly <file> [args] [spawnto] [spawnto args]`` and
    ``execute-pe <file> [args] [spawnto] [spawnto args]``.
    """
    tokens = _split_command_line(command)
    if not tokens:
        raise CallbackError("empty Merlin scenario command")
    verb = tokens[0].lower()
    rest = tokens[1:]

    if verb == "shell":
        if not rest:
            raise CallbackError("Merlin 'shell' requires a command argument")
        return CMD_ENDPOINT, ["shell", *rest], {"verb": "shell"}
    if verb in ("run", "exec"):
        if not rest:
            raise CallbackError(f"Merlin {verb!r} requires a program argument")
        return CMD_ENDPOINT, [verb, *rest], {"verb": verb}
    if verb == "execute-shellcode":
        if len(rest) < 2:
            raise CallbackError(
                "Merlin execute-shellcode usage: "
                "execute-shellcode {self|remote|RtlCreateUserThread|UserAPC} [PID] <shellcode|file>"
            )
        method = rest[0].lower()
        if method == "self":
            encoded = _encode_shellcode_arg(" ".join(rest[1:]))
            return EXECUTE_SHELLCODE_ENDPOINT, [encoded, "self"], {"verb": verb, "method": "self"}
        if method in {"remote", "rtlcreateuserthread", "userapc"}:
            if len(rest) < 3:
                raise CallbackError(
                    f"Merlin execute-shellcode {method} requires PID and shellcode"
                )
            try:
                pid = int(rest[1], 10)
            except ValueError as exc:
                raise CallbackError(
                    f"Merlin execute-shellcode {method} PID is not an integer: {rest[1]!r}"
                ) from exc
            if pid <= 0:
                raise CallbackError(
                    f"Merlin execute-shellcode {method} PID must be positive: {pid}"
                )
            encoded = _encode_shellcode_arg(" ".join(rest[2:]))
            return (
                EXECUTE_SHELLCODE_ENDPOINT,
                [encoded, method, str(pid)],
                {"verb": verb, "method": method, "pid": pid},
            )
        raise CallbackError(
            f"unsupported Merlin execute-shellcode method {rest[0]!r}; "
            "expected self, remote, RtlCreateUserThread or UserAPC"
        )
    if verb in ("execute-assembly", "execute-pe"):
        if not rest:
            raise CallbackError(f"Merlin {verb} requires a file path")
        encoded = _file_base64(rest[0], verb)
        params = rest[1] if len(rest) >= 2 else ""
        spawn_to = rest[2] if len(rest) >= 3 and rest[2] else DEFAULT_SPAWNTO
        spawn_args = " ".join(rest[3:]) if len(rest) >= 4 else ""
        endpoint = (
            EXECUTE_ASSEMBLY_ENDPOINT if verb == "execute-assembly" else EXECUTE_PE_ENDPOINT
        )
        return (
            endpoint,
            [encoded, params, spawn_to, spawn_args],
            {"verb": verb, "spawnto": spawn_to},
        )
    raise CallbackError(
        f"unsupported Merlin scenario command {tokens[0]!r}; supported: "
        "shell, run/exec, execute-shellcode, execute-assembly, execute-pe"
    )


def _parse_job_id(message: str) -> str:
    match = re.search(r"Created job\s+(\S+)", str(message))
    return match.group(1) if match else ""


def _extract_job_output(messages: list[dict], job_id: str) -> tuple[str, str]:
    """Extract stdout/stderr messages emitted for one completed Merlin job."""
    start = None
    marker = f"Results of job {job_id}"
    for index, message in enumerate(messages):
        if message.get("level") == 2 and marker in str(message.get("message", "")):
            start = index
            break
    selected = messages[start + 1 :] if start is not None else messages
    stdout: list[str] = []
    stderr: list[str] = []
    for message in selected:
        if start is not None and message.get("level") == 2:
            break
        text = str(message.get("message", ""))
        if not text:
            continue
        if message.get("level") == 5:  # MessageLevel.SUCCESS
            stdout.append(text)
        elif message.get("level") == 3:  # MessageLevel.WARN
            stderr.append(text)
    return "\n".join(stdout), "\n".join(stderr)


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
        self._client_id: str | None = None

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

    def _register_client(self) -> str:
        payload = grpc_unary(self.settings, REGISTER_ENDPOINT, b"")
        try:
            client_id = decode_pb_id(payload)
        except ProtoError as exc:
            raise CallbackError(f"Merlin Register returned invalid protobuf: {exc}") from exc
        if not client_id:
            raise CallbackError("Merlin Register returned an empty client ID")
        self._client_id = client_id
        return client_id

    def _wait_for_job(self, job_id: str, command: str, timeout_s: float) -> dict:
        deadline = time.monotonic() + max(float(timeout_s), 0.05)
        while True:
            payload = grpc_unary(self.settings, GET_ALL_JOBS_ENDPOINT, b"")
            try:
                jobs = decode_pb_jobs(payload)
            except ProtoError as exc:
                raise CallbackError(f"Merlin GetAllJobs returned invalid protobuf: {exc}") from exc
            job = next((item for item in jobs if item.get("id") == job_id), None)
            if job is not None:
                status = str(job.get("status", "")).lower()
                if status == "complete" or job.get("completed"):
                    return job
                if status == "canceled":
                    raise CallbackError(
                        f"Merlin job {job_id} for command {command!r} was canceled"
                    )
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise CallbackError(
                    f"Merlin job {job_id} for command {command!r} did not complete within "
                    f"{timeout_s:g}s"
                )
            time.sleep(min(max(self.poll_interval_s, 0.05), remaining))

    def execute_command(
        self,
        callback_id: str,
        command: str,
        timeout_s: float | None = None,
        wait_for_result: bool = True,
    ) -> dict:
        """Queue a Merlin job and wait for its completion/output.

        Commands use Merlin CLI syntax. ``shell``/``run`` go through the CMD RPC;
        ``execute-shellcode`` maps to ExecuteShellcode for process injection
        (self/remote/RtlCreateUserThread/UserAPC); ``execute-assembly``/``execute-pe``
        map to their dedicated RPCs. Output is collected from the gRPC Listen
        stream for the temporary RPC client registered for this integration.
        """
        endpoint, arguments, details = build_merlin_command(command)
        client_id = self._client_id or self._register_client()
        request = encode_agent_cmd(callback_id, arguments)
        try:
            response = decode_pb_message(grpc_unary(self.settings, endpoint, request))
        except ProtoError as exc:
            raise CallbackError(f"Merlin {endpoint} returned invalid protobuf: {exc}") from exc
        if response.get("error"):
            raise CallbackError(
                f"Merlin {endpoint} failed: {response.get('message') or 'unknown error'}"
            )
        job_id = _parse_job_id(response.get("message", ""))
        if not job_id:
            raise CallbackError(
                f"Merlin {endpoint} response did not contain a job ID: "
                f"{response.get('message')!r}"
            )
        base_details = {
            "job_id": job_id,
            "endpoint": endpoint,
            "rpc_arguments": arguments,
            **details,
        }
        if not wait_for_result:
            return self.command_result(
                True, command, output="", dispatched=True, **base_details
            )

        wait = self.timeout_s if timeout_s is None else float(timeout_s)
        job = self._wait_for_job(job_id, command, wait)
        raw_messages = grpc_listen_messages(
            self.settings,
            client_id,
            quiet_timeout_s=min(max(self.poll_interval_s, 0.1), 0.5),
            timeout_s=min(max(wait, 1.0), 5.0),
        )
        messages: list[dict] = []
        for raw_message in raw_messages:
            try:
                messages.append(decode_pb_message(raw_message))
            except ProtoError as exc:
                raise CallbackError(
                    f"Merlin Listen returned invalid protobuf: {exc}"
                ) from exc
        stdout, stderr = _extract_job_output(messages, job_id)
        ok = not stderr
        return self.command_result(
            ok,
            command,
            stdout=stdout,
            stderr=stderr,
            message=stderr,
            job=job,
            messages=messages,
            **base_details,
        )

    def close(self) -> None:
        # Connections are per-request; only the registered RPC client ID is cached.
        self._client_id = None
