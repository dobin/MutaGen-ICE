"""Havoc teamserver WebSocket protocol helpers.

This module has no MutaGen-ICE imports so it can be shared by the callback
plugin (``callback.py``) and the standalone build tool (``agent_compile.py``).
It implements the subset of Havoc's package protocol needed to authenticate,
observe Demon sessions and request a payload build, plus a small standard
library-only WebSocket client (Havoc's teamserver speaks wss://).

Havoc package format (see ``client/src/Havoc/Packager.cc``)::

    {
      "Head": {"Event": 0x1, "User": "...", "Time": "...", "OneTime": ""},
      "Body": {"SubEvent": 0x3, "Info": {"User": "...", "Password": "<sha3-256 hex>"}}
    }
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import socket
import ssl
import struct
import time
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit


# ---------------------------------------------------------------------------
# Protocol constants (match teamserver/pkg/packager/types.go and Packager.cc)
# ---------------------------------------------------------------------------

EVENT_INIT_CONNECTION = 0x1
INIT_SUCCESS = 0x1
INIT_ERROR = 0x2
INIT_LOGIN = 0x3

EVENT_LISTENER = 0x2
LISTENER_ADD = 0x1
LISTENER_EDIT = 0x2
LISTENER_REMOVE = 0x3
LISTENER_MARK = 0x4
LISTENER_ERROR = 0x5

EVENT_CHAT = 0x4
EVENT_GATE = 0x5
GATE_STAGELESS = 0x2

EVENT_SESSION = 0x7
SESSION_NEW = 0x1
SESSION_REMOVE = 0x2
SESSION_SEND_COMMAND = 0x3
SESSION_RECEIVE_COMMAND = 0x4
SESSION_MARK_AS_DEAD = 0x5

EVENT_SERVICE = 0x9
EVENT_TEAMSERVER = 0x10
TEAMSERVER_PROFILE = 0x2

WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


class HavocError(RuntimeError):
    """Base error for the Havoc protocol/WebSocket client."""


class HavocConnectionError(HavocError):
    """The connection to the teamserver failed or was closed."""


class HavocProtocolError(HavocError):
    """The teamserver sent an invalid frame or package."""


class HavocConnectionClosed(HavocConnectionError):
    """The teamserver closed the WebSocket connection."""


# ---------------------------------------------------------------------------
# Package helpers
# ---------------------------------------------------------------------------


def now_string() -> str:
    """Timestamp format used by the Havoc client (DD/MM/YYYY HH:MM:SS)."""
    return time.strftime("%d/%m/%Y %H:%M:%S", time.localtime())


def make_package(
    event: int,
    sub_event: int,
    info: dict[str, Any],
    user: str = "",
    one_time: str = "",
) -> dict[str, Any]:
    return {
        "Head": {
            "Event": int(event),
            "User": str(user),
            "Time": now_string(),
            "OneTime": str(one_time),
        },
        "Body": {
            "SubEvent": int(sub_event),
            "Info": info,
        },
    }


def password_hash(password: str) -> str:
    return hashlib.sha3_256(password.encode("utf-8")).hexdigest()


def make_login_package(username: str, password: str) -> dict[str, Any]:
    return make_package(
        EVENT_INIT_CONNECTION,
        INIT_LOGIN,
        {"User": str(username), "Password": password_hash(str(password))},
        user=str(username),
    )


def make_build_package(
    username: str,
    listener: str,
    config: dict[str, Any],
    arch: str = "x64",
    payload_format: str = "Windows Exe",
    agent_type: str = "Demon",
) -> dict[str, Any]:
    """Request a stageless Demon build from the teamserver."""
    return make_package(
        EVENT_GATE,
        GATE_STAGELESS,
        {
            "AgentType": str(agent_type),
            "Listener": str(listener),
            "Arch": str(arch),
            "Format": str(payload_format),
            "Config": json.dumps(config),
        },
        user=str(username),
        one_time="true",
    )


_FORMAT_ALIASES = {
    "exe": "Windows Exe",
    "windows exe": "Windows Exe",
    "service": "Windows Service Exe",
    "service exe": "Windows Service Exe",
    "windows service exe": "Windows Service Exe",
    "dll": "Windows Dll",
    "windows dll": "Windows Dll",
    "reflective dll": "Windows Reflective Dll",
    "windows reflective dll": "Windows Reflective Dll",
    "shellcode": "Windows Shellcode",
    "bin": "Windows Shellcode",
    "raw binary": "Windows Shellcode",
    "windows shellcode": "Windows Shellcode",
}

VALID_FORMATS = (
    "Windows Exe",
    "Windows Service Exe",
    "Windows Dll",
    "Windows Reflective Dll",
    "Windows Shellcode",
)


def normalize_format(value: str) -> str:
    key = str(value).strip().lower()
    normalized = _FORMAT_ALIASES.get(key)
    if not normalized:
        raise ValueError(
            "format must be one of: " + ", ".join(VALID_FORMATS) + f" (got {value!r})"
        )
    return normalized


def default_demon_config(
    *,
    sleep: int = 2,
    jitter: int = 0,
    indirect_syscall: bool = False,
    sleep_technique: str = "WaitForSingleObjectEx",
    sleep_jmp_gadget: str = "None",
    stack_duplication: bool = False,
    proxy_loading: str = "None (LdrLoadDll)",
    amsi_etw_patch: str = "None",
    alloc: str = "Native/Syscall",
    execute: str = "Native/Syscall",
    spawn64: str = r"C:\Windows\System32\notepad.exe",
    spawn32: str = r"C:\Windows\SysWOW64\notepad.exe",
    service_name: str | None = None,
) -> dict[str, Any]:
    """Build the config object the Havoc client's payload dialog sends."""
    config: dict[str, Any] = {
        "Sleep": str(sleep),
        "Jitter": str(jitter),
        "Indirect Syscall": bool(indirect_syscall),
        "Sleep Technique": str(sleep_technique),
        "Sleep Jmp Gadget": str(sleep_jmp_gadget),
        "Stack Duplication": bool(stack_duplication),
        "Proxy Loading": str(proxy_loading),
        "Amsi/Etw Patch": str(amsi_etw_patch),
        "Injection": {
            "Alloc": str(alloc),
            "Execute": str(execute),
            "Spawn64": str(spawn64),
            "Spawn32": str(spawn32),
        },
    }
    if service_name is not None:
        config["Service Name"] = str(service_name)
    return config


def merge_config(base: dict[str, Any], overrides: dict[str, Any]) -> dict[str, Any]:
    merged = dict(base)
    for key, value in overrides.items():
        if isinstance(value, dict) and isinstance(merged.get(key), dict):
            merged[key] = {**merged[key], **value}
        else:
            merged[key] = value
    return merged


def packet_event(package: Any) -> tuple[int | None, int | None, dict[str, Any]]:
    if not isinstance(package, dict):
        return None, None, {}
    head = package.get("Head")
    body = package.get("Body")
    if not isinstance(head, dict) or not isinstance(body, dict):
        return None, None, {}
    event = head.get("Event")
    sub_event = body.get("SubEvent")
    info = body.get("Info")
    if not isinstance(info, dict):
        info = {}
    try:
        event_int = int(event) if event is not None else None
    except (TypeError, ValueError):
        event_int = None
    try:
        sub_int = int(sub_event) if sub_event is not None else None
    except (TypeError, ValueError):
        sub_int = None
    return event_int, sub_int, info


def is_active_session(info: dict[str, Any]) -> bool:
    value = info.get("Active", info.get("active", True))
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() not in {"false", "0", "no", "dead", "offline"}
    if isinstance(value, (int, float)):
        return bool(value)
    return True


def _pick(info: dict[str, Any], *keys: str) -> Any:
    for key in keys:
        if key in info and info[key] is not None:
            return info[key]
    return None


def summarize_session(info: dict[str, Any]) -> dict[str, Any]:
    """Return a safe Demon session summary (never exposes AES key/IV)."""
    if not isinstance(info, dict):
        return {}
    raw_id = _pick(info, "NameID", "AgentID", "id")
    if raw_id is None:
        return {}
    out: dict[str, Any] = {"id": str(raw_id)}
    mapping = {
        "name": ("NameID", "AgentID", "id"),
        "computer": ("Hostname", "hostname", "computer"),
        "username": ("Username", "username", "user"),
        "domain": ("DomainName", "domain"),
        "process": ("ProcessName", "process", "process_name"),
        "process_path": ("ProcessPath", "process_path"),
        "pid": ("ProcessPID", "pid"),
        "ppid": ("ProcessPPID", "ppid"),
        "arch": ("ProcessArch", "arch", "architecture"),
        "os_desc": ("OSVersion", "os", "os_desc"),
        "os_arch": ("OSArch", "os_arch"),
        "os_build": ("OSBuild", "os_build"),
        "elevated": ("Elevated", "elevated"),
        "listener": ("Listener", "listener"),
        "magic_value": ("MagicValue", "magic_value"),
        "external_ip": ("ExternalIP", "external_ip"),
        "internal_ip": ("InternalIP", "internal_ip"),
        "sleep_delay": ("SleepDelay", "sleep_delay"),
        "sleep_jitter": ("SleepJitter", "sleep_jitter"),
        "kill_date": ("KillDate", "kill_date"),
        "working_hours": ("WorkingHours", "working_hours"),
        "first_callin": ("FirstCallIn", "first_callin"),
        "last_callin": ("LastCallIn", "last_callin"),
        "active": ("Active", "active"),
    }
    for name, keys in mapping.items():
        value = _pick(info, *keys)
        if value is not None:
            if name == "active":
                value = is_active_session(info)
            out[name] = value
    return out


# ---------------------------------------------------------------------------
# Minimal WebSocket client (RFC 6455) using only the standard library
# ---------------------------------------------------------------------------


@dataclass
class HavocWebSocket:
    """Blocking WebSocket client for Havoc's wss://host:port/havoc/ endpoint."""

    url: str
    verify_tls: bool = False
    timeout: float = 10.0

    def __post_init__(self) -> None:
        self._sock: socket.socket | None = None
        self._buf = bytearray()
        self._frag_opcode: int | None = None
        self._frag_data = bytearray()

    # -- connection lifecycle -------------------------------------------------

    @staticmethod
    def build_url(host: str, port: int, path: str = "/havoc/", secure: bool = True) -> str:
        scheme = "wss" if secure else "ws"
        if not path.startswith("/"):
            path = "/" + path
        return f"{scheme}://{host}:{int(port)}{path}"

    def _parse_url(self) -> tuple[str, int, str]:
        parsed = urlsplit(self.url)
        scheme = parsed.scheme.lower()
        if scheme in ("https", "wss"):
            secure = True
        elif scheme in ("http", "ws"):
            secure = False
        else:
            raise HavocConnectionError(
                f"unsupported Havoc URL scheme {parsed.scheme!r}; use ws:// or wss://"
            )
        host = parsed.hostname
        if not host:
            raise HavocConnectionError(f"invalid Havoc URL: {self.url!r}")
        port = parsed.port or (443 if secure else 80)
        path = parsed.path or "/havoc/"
        if parsed.query:
            path += "?" + parsed.query
        return host, port, path

    def connect(self) -> "HavocWebSocket":
        host, port, path = self._parse_url()
        secure = self.url.lower().startswith(("wss://", "https://"))
        try:
            raw = socket.create_connection((host, port), timeout=self.timeout)
        except OSError as exc:
            raise HavocConnectionError(
                f"cannot connect to Havoc teamserver at {host}:{port}: {exc}"
            ) from exc

        sock: socket.socket = raw
        try:
            if secure:
                context = ssl.create_default_context()
                if not self.verify_tls:
                    context.check_hostname = False
                    context.verify_mode = ssl.CERT_NONE
                sock = context.wrap_socket(sock, server_hostname=host)
            sock.settimeout(self.timeout)
            self._handshake(sock, host, port, path)
        except Exception:
            try:
                sock.close()
            finally:
                if raw is not sock:
                    try:
                        raw.close()
                    except OSError:
                        pass
            raise
        self._sock = sock
        return self

    def _handshake(self, sock: socket.socket, host: str, port: int, path: str) -> None:
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        expected_accept = base64.b64encode(
            hashlib.sha1((key + WS_GUID).encode("ascii")).digest()
        ).decode("ascii")
        host_header = host if port in (80, 443) else f"{host}:{port}"
        request = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host_header}\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            "Sec-WebSocket-Version: 13\r\n"
            "\r\n"
        )
        try:
            sock.sendall(request.encode("ascii"))
            while b"\r\n\r\n" not in self._buf:
                chunk = sock.recv(4096)
                if not chunk:
                    raise HavocConnectionError(
                        "Havoc teamserver closed the connection during WebSocket handshake"
                    )
                self._buf.extend(chunk)
        except socket.timeout as exc:
            raise HavocConnectionError(
                f"timed out during WebSocket handshake with {host}:{port}"
            ) from exc
        header_bytes = bytes(self._buf).split(b"\r\n\r\n", 1)[0]
        del self._buf[: len(header_bytes) + 4]
        lines = header_bytes.decode("iso-8859-1", errors="replace").split("\r\n")
        status = lines[0] if lines else ""
        if " 101 " not in status:
            detail = " | ".join(lines[1:4])
            raise HavocConnectionError(
                f"Havoc WebSocket handshake failed: {status}"
                + (f" ({detail})" if detail else "")
            )
        headers = {}
        for line in lines[1:]:
            if ":" in line:
                name, value = line.split(":", 1)
                headers[name.strip().lower()] = value.strip()
        accept = headers.get("sec-websocket-accept")
        if accept and accept != expected_accept:
            raise HavocConnectionError("Havoc WebSocket handshake returned a bad accept key")

    def close(self) -> None:
        sock = self._sock
        self._sock = None
        if sock is None:
            return
        try:
            self._send_frame(0x8, b"", sock)
        except Exception:
            pass
        try:
            sock.close()
        except OSError:
            pass

    def __enter__(self) -> "HavocWebSocket":
        return self.connect()

    def __exit__(self, *exc: Any) -> None:
        self.close()

    @property
    def connected(self) -> bool:
        return self._sock is not None

    # -- framing --------------------------------------------------------------

    def _send_frame(self, opcode: int, payload: bytes, sock: socket.socket | None = None) -> None:
        target = sock or self._sock
        if target is None:
            raise HavocConnectionError("WebSocket is not connected")
        length = len(payload)
        header = bytearray([0x80 | (opcode & 0x0F)])
        if length < 126:
            header.append(0x80 | length)
        elif length < 65536:
            header.append(0x80 | 126)
            header.extend(struct.pack("!H", length))
        else:
            header.append(0x80 | 127)
            header.extend(struct.pack("!Q", length))
        mask = os.urandom(4)
        header.extend(mask)
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        try:
            target.sendall(bytes(header) + masked)
        except OSError as exc:
            self._sock = None
            raise HavocConnectionError(f"failed to send WebSocket frame: {exc}") from exc

    def send_binary(self, payload: bytes) -> None:
        self._send_frame(0x2, payload)

    def send_json(self, package: Any) -> None:
        data = json.dumps(package, separators=(",", ":")).encode("utf-8")
        self.send_binary(data)

    def _parse_frame(self) -> tuple[int, bool, bytes] | None:
        buf = self._buf
        if len(buf) < 2:
            return None
        b1, b2 = buf[0], buf[1]
        fin = bool(b1 & 0x80)
        opcode = b1 & 0x0F
        masked = bool(b2 & 0x80)
        length = b2 & 0x7F
        offset = 2
        if length == 126:
            if len(buf) < offset + 2:
                return None
            length = struct.unpack("!H", bytes(buf[offset : offset + 2]))[0]
            offset += 2
        elif length == 127:
            if len(buf) < offset + 8:
                return None
            length = struct.unpack("!Q", bytes(buf[offset : offset + 8]))[0]
            offset += 8
        mask = None
        if masked:
            if len(buf) < offset + 4:
                return None
            mask = bytes(buf[offset : offset + 4])
            offset += 4
        total = offset + length
        if len(buf) < total:
            return None
        payload = bytes(buf[offset:total])
        del buf[:total]
        if mask:
            payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        return opcode, fin, payload

    def _recv_frame(self, timeout: float) -> tuple[int, bool, bytes] | None:
        if self._sock is None:
            raise HavocConnectionClosed("WebSocket is not connected")
        deadline = time.monotonic() + max(float(timeout), 0.0)
        while True:
            frame = self._parse_frame()
            if frame is not None:
                return frame
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None
            # always give the socket a small positive timeout; 0 means blocking
            self._sock.settimeout(max(min(remaining, self.timeout), 0.01))
            try:
                chunk = self._sock.recv(65536)
            except socket.timeout:
                return None
            except OSError as exc:
                self._sock = None
                raise HavocConnectionClosed(f"WebSocket receive failed: {exc}") from exc
            if not chunk:
                self._sock = None
                raise HavocConnectionClosed("Havoc teamserver closed the WebSocket connection")
            self._buf.extend(chunk)

    def recv_binary(self, timeout: float | None = None) -> bytes | None:
        """Receive one complete binary/text message payload, or None on timeout."""
        wait = self.timeout if timeout is None else float(timeout)
        deadline = time.monotonic() + max(wait, 0.0)
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                # Still allow buffered complete frames to be processed.
                frame = self._parse_frame()
                if frame is None:
                    return None
                opcode, fin, payload = frame
            else:
                result = self._recv_frame(remaining)
                if result is None:
                    return None
                opcode, fin, payload = result

            if opcode == 0x8:  # close
                self._sock = None
                reason = payload[2:].decode("utf-8", errors="replace") if len(payload) > 2 else ""
                raise HavocConnectionClosed(
                    "Havoc teamserver closed the WebSocket connection"
                    + (f": {reason}" if reason else "")
                )
            if opcode == 0x9:  # ping -> pong
                if self._sock is not None:
                    self._send_frame(0xA, payload)
                continue
            if opcode == 0xA:  # pong
                continue
            if opcode in (0x1, 0x2):
                if fin:
                    if self._frag_opcode is not None:
                        raise HavocProtocolError("unexpected new data frame during fragmentation")
                    return payload
                self._frag_opcode = opcode
                self._frag_data = bytearray(payload)
                continue
            if opcode == 0x0:  # continuation
                if self._frag_opcode is None:
                    raise HavocProtocolError("unexpected WebSocket continuation frame")
                self._frag_data.extend(payload)
                if fin:
                    combined = bytes(self._frag_data)
                    self._frag_opcode = None
                    self._frag_data = bytearray()
                    return combined
                continue
            raise HavocProtocolError(f"unsupported WebSocket opcode: {opcode}")

    def recv_json(self, timeout: float | None = None) -> Any | None:
        payload = self.recv_binary(timeout)
        if payload is None:
            return None
        try:
            text = payload.decode("utf-8")
            return json.loads(text)
        except (UnicodeDecodeError, ValueError) as exc:
            raise HavocProtocolError(f"teamserver sent invalid JSON: {exc}") from exc
