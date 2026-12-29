"""Merlin callback integration.

Merlin's server exposes an authenticated gRPC API (default
``127.0.0.1:50051``) that ``merlinCLI`` uses. The operator password is sent in
the ``authorization`` gRPC metadata key, and the server serves TLS with a
self-signed certificate by default. Agents check in on the separate listener
(e.g. an H2C HTTP listener on port 8443); their IDs are read from the server's
``rpc.Merlin/GetAgentRows`` RPC.

The plugin talks to the server with ``grpclib`` (gRPC over HTTP/2/HPACK) and
generated ``protobuf`` messages from ``merlin_rpc.proto``. Command lines are
tokenized with ``shlex``.
"""

from __future__ import annotations

import asyncio
import base64
import logging
import os
import re
import shlex
import ssl
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, TYPE_CHECKING

from google.protobuf import empty_pb2
from google.protobuf.message import DecodeError
from grpclib.client import Channel
from grpclib.const import Cardinality
from grpclib.exceptions import GRPCError, ProtocolError, StreamTerminatedError

from mutagen_ice.callbacks import register_callback
from mutagen_ice.callbacks.base import CallbackError, CallbackIntegration

# Support both package imports and the plugin loader loading callback.py by path.
_PLUGIN_DIR = Path(__file__).resolve().parent
if str(_PLUGIN_DIR) not in sys.path:
    sys.path.insert(0, str(_PLUGIN_DIR))

import merlin_rpc_pb2 as rpc_pb2  # noqa: E402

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
PS_ENDPOINT = "/rpc.Merlin/PS"
GET_ALL_JOBS_ENDPOINT = "/rpc.Merlin/GetAllJobs"
DEFAULT_SPAWNTO = r"C:\Windows\System32\dllhost.exe"
MERLIN_PROGRESS_LOG_INTERVAL_S = 5.0

log = logging.getLogger("mutagen_ice")


def _preview(text: Any, limit: int = 200) -> str:
    flat = " ".join(str(text).split())
    if len(flat) <= limit:
        return flat
    return f"{flat[: limit - 3]}..."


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
# Protobuf messages (generated from merlin_rpc.proto)
# ---------------------------------------------------------------------------


def _parse_pb(message_type: type, data: bytes):
    message = message_type()
    try:
        message.ParseFromString(data)
    except DecodeError as exc:
        raise ProtoError(str(exc)) from exc
    return message


def decode_slice(data: bytes) -> list[str]:
    """Decode ``rpc.Slice { repeated string data = 1; }``."""
    return list(_parse_pb(rpc_pb2.Slice, data).data)


def decode_table_row(data: bytes) -> list[str]:
    """Decode ``rpc.TableRows { repeated string row = 1; }``."""
    return list(_parse_pb(rpc_pb2.TableRows, data).row)


def decode_table_data(data: bytes) -> tuple[list[str], list[list[str]]]:
    """Decode ``rpc.TableData { repeated string header = 1; repeated TableRows rows = 2; }``."""
    message = _parse_pb(rpc_pb2.TableData, data)
    return list(message.header), [list(row.row) for row in message.rows]


def encode_pb_id(identifier: str) -> bytes:
    """Encode ``rpc.ID { string id = 1; }``."""
    return rpc_pb2.ID(id=str(identifier)).SerializeToString()


def encode_agent_cmd(agent_id: str, arguments: list[str]) -> bytes:
    """Encode ``rpc.AgentCMD { string ID = 1; repeated string arguments = 2; }``."""
    return rpc_pb2.AgentCMD(
        ID=str(agent_id), arguments=[str(argument) for argument in arguments]
    ).SerializeToString()


def decode_pb_id(data: bytes) -> str:
    """Decode ``rpc.ID``."""
    identifier = _parse_pb(rpc_pb2.ID, data).id
    if not identifier:
        raise CallbackError("Merlin RPC returned an ID response without an id")
    return identifier


def decode_agent_cmd(data: bytes) -> tuple[str, list[str]]:
    """Decode ``rpc.AgentCMD`` (used by tests and diagnostics)."""
    message = _parse_pb(rpc_pb2.AgentCMD, data)
    return message.ID, list(message.arguments)


def decode_pb_message(data: bytes) -> dict:
    """Decode ``rpc.Message`` into level/message/timestamp/error."""
    message = _parse_pb(rpc_pb2.Message, data)
    return {
        "level": int(message.level),
        "message": message.message,
        "timestamp": message.timestamp,
        "error": bool(message.error),
    }


def decode_pb_jobs(data: bytes) -> list[dict]:
    """Decode ``rpc.Jobs { repeated Job jobs = 1; }``."""
    message = _parse_pb(rpc_pb2.Jobs, data)
    jobs: list[dict] = []
    for job_message in message.jobs:
        job: dict[str, Any] = {}
        for field, value in job_message.ListFields():
            if field.number in _JOB_FIELDS:
                job[_JOB_FIELDS[field.number]] = str(value)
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
# gRPC client (grpclib + generated protobuf messages)
# ---------------------------------------------------------------------------


_METHOD_TYPES: dict[str, tuple[type, type]] = {
    DEFAULT_ENDPOINT: (empty_pb2.Empty, rpc_pb2.TableData),
    REGISTER_ENDPOINT: (empty_pb2.Empty, rpc_pb2.ID),
    LISTEN_ENDPOINT: (rpc_pb2.ID, rpc_pb2.Message),
    CMD_ENDPOINT: (rpc_pb2.AgentCMD, rpc_pb2.Message),
    EXECUTE_SHELLCODE_ENDPOINT: (rpc_pb2.AgentCMD, rpc_pb2.Message),
    EXECUTE_ASSEMBLY_ENDPOINT: (rpc_pb2.AgentCMD, rpc_pb2.Message),
    EXECUTE_PE_ENDPOINT: (rpc_pb2.AgentCMD, rpc_pb2.Message),
    PS_ENDPOINT: (rpc_pb2.ID, rpc_pb2.Message),
    GET_ALL_JOBS_ENDPOINT: (empty_pb2.Empty, rpc_pb2.Jobs),
}

_GRPC_ERRORS = (
    GRPCError,
    ProtocolError,
    StreamTerminatedError,
    OSError,
    TimeoutError,
    ValueError,
)


def _ssl_context(settings: MerlinConfig) -> ssl.SSLContext:
    context = ssl.create_default_context()
    if settings.verify_tls:
        if settings.ca_file:
            context.load_verify_locations(settings.ca_file)
    else:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    context.set_alpn_protocols(["h2"])
    return context


def _grpc_metadata(settings: MerlinConfig) -> dict[str, str]:
    return {"authorization": settings.password}


async def _grpc_unary_async(
    settings: MerlinConfig,
    method_path: str,
    request_bytes: bytes,
    request_type: type,
    reply_type: type,
) -> bytes:
    request = request_type()
    try:
        request.ParseFromString(request_bytes)
    except DecodeError as exc:
        raise CallbackError(
            f"Merlin gRPC {method_path} request is not valid {request_type.__name__}: {exc}"
        ) from exc

    timeout = max(float(settings.request_timeout_s), 0.05)
    async with Channel(
        settings.host, int(settings.port), ssl=_ssl_context(settings)
    ) as channel:
        async with channel.request(
            method_path,
            Cardinality.UNARY_UNARY,
            request_type,
            reply_type,
            timeout=timeout,
            metadata=_grpc_metadata(settings),
        ) as stream:
            await stream.send_message(request, end=True)
            reply = await stream.recv_message()
    if reply is None:
        raise CallbackError(
            "Merlin gRPC returned no response data (check password and server logs)"
        )
    return reply.SerializeToString()


def grpc_unary(
    settings: MerlinConfig, method_path: str, request: bytes = b""
) -> bytes:
    """Perform a unary gRPC call against the Merlin RPC server."""
    types = _METHOD_TYPES.get(method_path)
    if types is None:
        raise CallbackError(f"unsupported Merlin gRPC method: {method_path}")
    request_type, reply_type = types
    try:
        return asyncio.run(
            _grpc_unary_async(
                settings, method_path, request, request_type, reply_type
            )
        )
    except CallbackError:
        raise
    except _GRPC_ERRORS as exc:
        raise CallbackError(
            f"Merlin gRPC {settings.host}:{int(settings.port)} {method_path} failed: {exc}"
        ) from exc


async def _grpc_listen_async(
    settings: MerlinConfig,
    client_id: str,
    quiet_timeout_s: float,
    timeout_s: float,
) -> list[bytes]:
    timeout = max(float(timeout_s), 0.05)
    idle = max(float(quiet_timeout_s), 0.05)
    deadline = time.monotonic() + timeout
    messages: list[bytes] = []
    got_message = False
    request = rpc_pb2.ID(id=str(client_id))

    async with Channel(
        settings.host, int(settings.port), ssl=_ssl_context(settings)
    ) as channel:
        async with channel.request(
            LISTEN_ENDPOINT,
            Cardinality.UNARY_STREAM,
            rpc_pb2.ID,
            rpc_pb2.Message,
            metadata=_grpc_metadata(settings),
        ) as stream:
            await stream.send_message(request, end=True)
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    await stream.cancel()
                    break
                wait = min(remaining, idle) if got_message else remaining
                try:
                    message = await asyncio.wait_for(
                        stream.recv_message(), timeout=wait
                    )
                except asyncio.TimeoutError:
                    await stream.cancel()
                    break
                if message is None:
                    break
                messages.append(message.SerializeToString())
                got_message = True
    return messages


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
    try:
        return asyncio.run(
            _grpc_listen_async(settings, client_id, quiet_timeout_s, timeout_s)
        )
    except CallbackError:
        raise
    except _GRPC_ERRORS as exc:
        raise CallbackError(
            f"Merlin gRPC stream {settings.host}:{int(settings.port)} "
            f"{LISTEN_ENDPOINT} failed: {exc}"
        ) from exc


def _split_command_line(command: str) -> list[str]:
    """Split a scenario command while preserving Windows backslashes."""
    lexer = shlex.shlex(str(command), posix=True)
    lexer.whitespace_split = True
    lexer.commenters = ""
    lexer.escape = ""  # keep Windows path separators and \xNN shellcode intact
    try:
        return list(lexer)
    except ValueError as exc:
        raise CallbackError(
            f"unterminated quote in Merlin command: {command!r}"
        ) from exc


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
    ``execute-shellcode <method> [pid|process-name] <shellcode|file>``,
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
            target = rest[1].strip()
            if not target:
                raise CallbackError(
                    f"Merlin execute-shellcode {method} requires a target PID or process name"
                )
            try:
                pid = int(target, 10)
            except ValueError:
                pid = None
            if pid is not None and pid <= 0:
                raise CallbackError(
                    f"Merlin execute-shellcode {method} PID must be positive: {pid}"
                )
            encoded = _encode_shellcode_arg(" ".join(rest[2:]))
            if pid is not None:
                return (
                    EXECUTE_SHELLCODE_ENDPOINT,
                    [encoded, method, str(pid)],
                    {"verb": verb, "method": method, "pid": pid, "target": target},
                )
            return (
                EXECUTE_SHELLCODE_ENDPOINT,
                [encoded, method, target],
                {"verb": verb, "method": method, "target": target},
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


def parse_ps_output(text: str) -> list[dict[str, Any]]:
    """Parse the Merlin agent's ``ps`` output into process records.

    The agent emits a tab-separated table:
    ``PID\tPPID\tARCH\tOWNER\tEXE``.
    """
    entries: list[dict[str, Any]] = []
    for line in str(text).splitlines():
        stripped = line.strip()
        if not stripped or stripped.upper().startswith("PID\t"):
            continue
        parts = line.strip().split("\t", 4)
        if len(parts) < 5:
            continue
        try:
            pid = int(parts[0].strip(), 10)
            ppid = int(parts[1].strip(), 10)
        except ValueError:
            continue
        entries.append({
            "pid": pid,
            "ppid": ppid,
            "arch": parts[2].strip(),
            "owner": parts[3].strip(),
            "exe": parts[4].strip(),
        })
    return entries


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
        log.info("Merlin: registered RPC listener client %s", client_id)
        return client_id

    def _wait_for_job(self, job_id: str, command: str, timeout_s: float) -> dict:
        started = time.monotonic()
        deadline = started + max(float(timeout_s), 0.05)
        next_progress = started + MERLIN_PROGRESS_LOG_INTERVAL_S
        last_status: str | None = None
        log.info(
            "Merlin: waiting up to %gs for job %s (%s) to complete",
            timeout_s,
            job_id,
            _preview(command),
        )
        while True:
            payload = grpc_unary(self.settings, GET_ALL_JOBS_ENDPOINT, b"")
            try:
                jobs = decode_pb_jobs(payload)
            except ProtoError as exc:
                raise CallbackError(f"Merlin GetAllJobs returned invalid protobuf: {exc}") from exc
            job = next((item for item in jobs if item.get("id") == job_id), None)
            if job is not None:
                status = str(job.get("status", "")).lower()
                if status != last_status:
                    log.info(
                        "Merlin: job %s status=%s",
                        job_id,
                        status or "unknown",
                    )
                    last_status = status
                if status == "complete" or job.get("completed"):
                    log.info(
                        "Merlin: job %s completed after %.1fs",
                        job_id,
                        time.monotonic() - started,
                    )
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
            now = time.monotonic()
            if now >= next_progress:
                log.info(
                    "Merlin: still waiting for job %s (%.0fs elapsed, status=%s)",
                    job_id,
                    now - started,
                    last_status or "not seen yet",
                )
                next_progress = now + MERLIN_PROGRESS_LOG_INTERVAL_S
            time.sleep(min(max(self.poll_interval_s, 0.05), remaining))

    def _listen_job_messages(
        self,
        client_id: str,
        job_id: str,
        command: str,
        timeout_s: float,
    ) -> tuple[dict, list[dict], str, str]:
        job = self._wait_for_job(job_id, command, timeout_s)
        log.info("Merlin: collecting result messages for job %s", job_id)
        raw_messages = grpc_listen_messages(
            self.settings,
            client_id,
            quiet_timeout_s=min(max(self.poll_interval_s, 0.1), 0.5),
            timeout_s=min(max(timeout_s, 1.0), 5.0),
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
        log.info(
            "Merlin: collected %d message(s) for job %s "
            "(stdout=%d char(s), stderr=%d char(s))",
            len(messages),
            job_id,
            len(stdout),
            len(stderr),
        )
        return job, messages, stdout, stderr

    def _resolve_process_pid(
        self,
        callback_id: str,
        process_name: str,
        timeout_s: float,
    ) -> int:
        client_id = self._client_id or self._register_client()
        command = f"ps {process_name}"
        log.info(
            "Merlin: resolving process %r to a PID on agent %s",
            process_name,
            callback_id,
        )
        request = encode_pb_id(callback_id)
        try:
            response = decode_pb_message(grpc_unary(self.settings, PS_ENDPOINT, request))
        except ProtoError as exc:
            raise CallbackError(f"Merlin {PS_ENDPOINT} returned invalid protobuf: {exc}") from exc
        if response.get("error"):
            raise CallbackError(
                f"Merlin {PS_ENDPOINT} failed: {response.get('message') or 'unknown error'}"
            )
        job_id = _parse_job_id(response.get("message", ""))
        if not job_id:
            raise CallbackError(
                f"Merlin {PS_ENDPOINT} response did not contain a job ID: "
                f"{response.get('message')!r}"
            )
        _job, _messages, stdout, stderr = self._listen_job_messages(
            client_id, job_id, command, timeout_s
        )
        if stderr:
            raise CallbackError(
                f"Merlin could not list processes to resolve {process_name!r}: {stderr}"
            )
        entries = parse_ps_output(stdout)
        target = process_name.strip().lower()
        exact = [
            entry for entry in entries
            if str(entry.get("exe", "")).strip().lower() == target
        ]
        if not exact:
            raise CallbackError(f"Merlin process {process_name!r} not found")
        x64 = [
            entry for entry in exact
            if str(entry.get("arch", "")).strip().lower() == "x64"
        ]
        candidates = x64 or exact
        pid = int(candidates[0]["pid"])
        log.info("Merlin: resolved %r to PID %d", process_name, pid)
        return pid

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
        map to their dedicated RPCs. Process-name injection targets are resolved
        to a PID through the PS RPC before injection. Output is collected from
        the gRPC Listen stream for the temporary RPC client registered for this
        integration.
        """
        endpoint, arguments, details = build_merlin_command(command)
        wait = self.timeout_s if timeout_s is None else float(timeout_s)
        client_id = self._client_id or self._register_client()
        if (
            endpoint == EXECUTE_SHELLCODE_ENDPOINT
            and details.get("method") != "self"
            and details.get("pid") is None
        ):
            target = str(details.get("target") or "")
            pid = self._resolve_process_pid(callback_id, target, wait)
            arguments = list(arguments)
            arguments[2] = str(pid)
            details = {**details, "pid": pid}
        request = encode_agent_cmd(callback_id, arguments)
        log.info(
            "Merlin: dispatching command to agent %s via %s: %s%s",
            callback_id,
            endpoint,
            _preview(command),
            f" (pid={details['pid']})" if details.get("pid") else "",
        )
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
        log.info(
            "Merlin: command accepted by server; job %s queued for agent %s",
            job_id,
            callback_id,
        )
        base_details = {
            "job_id": job_id,
            "endpoint": endpoint,
            "rpc_arguments": arguments,
            **details,
        }
        if not wait_for_result:
            log.info("Merlin: job %s dispatched (not waiting for result)", job_id)
            return self.command_result(
                True, command, output="", dispatched=True, **base_details
            )

        job, messages, stdout, stderr = self._listen_job_messages(
            client_id, job_id, command, wait
        )
        ok = not stderr
        log.info(
            "Merlin: result received for job %s: ok=%s, stdout=%d char(s), "
            "stderr=%d char(s)%s",
            job_id,
            ok,
            len(stdout),
            len(stderr),
            f", output={_preview(stdout or stderr)!r}" if (stdout or stderr) else "",
        )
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
