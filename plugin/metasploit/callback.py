"""Metasploit callback integration.

Metasploit's ``msgrpc`` plugin exposes the live framework instance over an
HTTP MessagePack RPC endpoint (default ``http://127.0.0.1:55552/api/``). Load
it inside the running msfconsole session that hosts the ``multi/handler``:

    load msgrpc User=msf Pass=mutagen ServerHost=127.0.0.1 ServerPort=55552

This plugin authenticates with ``auth.login`` and polls ``session.list`` to
detect new Meterpreter/shell sessions. RPC bodies are encoded and decoded with
the ``msgpack`` library (see ``requirements.txt``).
"""

from __future__ import annotations

import http.client
import os
import re
import secrets
import shlex
import ssl
import time
from dataclasses import dataclass
from typing import Any, TYPE_CHECKING

import msgpack

from mutagen_ice.callbacks import register_callback
from mutagen_ice.callbacks.base import CallbackError, CallbackIntegration

if TYPE_CHECKING:  # pragma: no cover
    from mutagen_ice.config import CallbackConfig

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 55552  # msgrpc plugin default (msfrpcd uses 55553 with TLS)
DEFAULT_ENDPOINT = "/api/"
DEFAULT_USERNAME = "msf"


@dataclass
class MetasploitConfig:
    host: str = DEFAULT_HOST
    port: int = DEFAULT_PORT
    endpoint: str = DEFAULT_ENDPOINT
    username: str = DEFAULT_USERNAME
    password: str = ""
    ssl: bool = False
    verify_tls: bool = False
    token: str = ""
    request_timeout_s: float = 10.0


class _RPCError(CallbackError):
    """The Metasploit RPC service returned an error response."""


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


def _normalize_endpoint(value: str) -> str:
    endpoint = str(value or DEFAULT_ENDPOINT).strip()
    if not endpoint.startswith("/"):
        endpoint = "/" + endpoint
    return endpoint


def _decode_ruby_strings(value: Any) -> Any:
    """Convert MessagePack bin fields returned by Ruby's msgpack into text.

    msgpack-ruby encodes Ruby ``String`` values using the bin family while
    Metasploit's RPC responses consist of textual fields. ``msgpack.unpackb``
    keeps bin values as ``bytes``; normalize them for the callback API.
    """
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value).decode("utf-8", errors="replace")
    if isinstance(value, list):
        return [_decode_ruby_strings(item) for item in value]
    if isinstance(value, dict):
        return {
            _decode_ruby_strings(key): _decode_ruby_strings(item)
            for key, item in value.items()
        }
    return value


def _split_command_line(command: str) -> list[str]:
    """Split a scenario command while preserving Windows backslashes."""
    lexer = shlex.shlex(str(command), posix=True)
    lexer.whitespace_split = True
    lexer.commenters = ""
    lexer.escape = ""  # keep Windows path separators intact
    try:
        return list(lexer)
    except ValueError as exc:
        raise CallbackError(
            f"unterminated quote in Metasploit command: {command!r}"
        ) from exc


def _positive_pid(value: str, label: str = "PID") -> int:
    text = str(value).strip()
    if not text.isdigit():
        raise CallbackError(f"Metasploit migrate {label} must be a positive integer: {value!r}")
    pid = int(text, 10)
    if pid <= 0:
        raise CallbackError(f"Metasploit migrate {label} must be positive: {pid}")
    return pid


def parse_metasploit_command(command_line: str) -> dict[str, Any]:
    """Parse a Meterpreter scenario command line.

    Supported verbs are ``execute -f <file> [options]``,
    ``shell <command...>`` and ``migrate <pid|process-name> [options]``
    (also ``-P <pid>`` / ``-N <name>`` / ``-t <seconds>`` / ``-p <dir>``).
    """
    line = str(command_line).strip()
    if not line:
        raise CallbackError("empty Metasploit scenario command")
    parts = line.split(None, 1)
    verb_raw = parts[0]
    verb = verb_raw.lower()
    rest = parts[1].strip() if len(parts) > 1 else ""

    if verb == "execute":
        if not rest:
            raise CallbackError(
                "Metasploit 'execute' requires options (usage: execute -f <file> [options])"
            )
        tokens = _split_command_line(line)
        if "-f" not in tokens[1:]:
            raise CallbackError("Metasploit 'execute' requires -f <file>")
        return {"verb": "execute", "line": line}

    if verb == "shell":
        if not rest:
            raise CallbackError("Metasploit 'shell' requires a command argument")
        return {"verb": "shell", "line": line, "command": rest}

    if verb == "migrate":
        tokens = _split_command_line(rest)
        if not tokens:
            raise CallbackError("Metasploit 'migrate' requires a target PID or process name")
        pid: int | None = None
        name: str | None = None
        timeout: int | None = None
        writable_dir: str | None = None
        positional: str | None = None
        index = 0
        while index < len(tokens):
            token = tokens[index]
            if token in ("-P", "--pid", "-N", "--name", "-t", "--timeout", "-p"):
                if index + 1 >= len(tokens):
                    raise CallbackError(f"Metasploit migrate option {token} requires a value")
                value = tokens[index + 1]
                if token in ("-P", "--pid"):
                    pid = _positive_pid(value)
                elif token in ("-N", "--name"):
                    name = value.strip()
                    if not name:
                        raise CallbackError("Metasploit migrate requires a process name")
                elif token in ("-t", "--timeout"):
                    try:
                        timeout = int(value, 10)
                    except ValueError as exc:
                        raise CallbackError(
                            f"Metasploit migrate timeout must be an integer: {value!r}"
                        ) from exc
                    if timeout <= 0:
                        raise CallbackError("Metasploit migrate timeout must be positive")
                else:
                    writable_dir = value
                index += 2
                continue
            if token in ("-h", "--help"):
                raise CallbackError("Metasploit migrate help is not a scenario command")
            if token.startswith("-"):
                raise CallbackError(f"unsupported Metasploit migrate option {token!r}")
            if positional is not None:
                raise CallbackError(
                    f"unexpected extra Metasploit migrate argument {token!r}"
                )
            positional = token
            index += 1
        if positional is not None:
            if pid is not None or name is not None:
                raise CallbackError(
                    "Metasploit migrate target specified both positionally and with -P/-N"
                )
            if positional.isdigit():
                pid = _positive_pid(positional)
            else:
                name = positional.strip()
        if pid is not None and name is not None:
            raise CallbackError("Metasploit migrate accepts either a PID or a process name, not both")
        if pid is None and not name:
            raise CallbackError("Metasploit 'migrate' requires a target PID or process name")
        return {
            "verb": "migrate",
            "line": line,
            "pid": pid,
            "name": name,
            "timeout": timeout,
            "writable_dir": writable_dir,
        }

    raise CallbackError(
        f"unsupported Metasploit scenario command {verb_raw!r}; "
        "supported: execute, shell, migrate"
    )


def parse_ps_output(text: str) -> list[dict[str, Any]]:
    """Parse Meterpreter's ``ps`` table into PID/name/arch records."""
    entries: list[dict[str, Any]] = []
    for line in str(text).splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        parts = stripped.split()
        if len(parts) < 3 or not (parts[0].isdigit() and parts[1].isdigit()):
            continue
        arch = ""
        if len(parts) >= 4 and parts[3].lower() in {"x86", "x64", "x86_64", "arm", "arm64"}:
            arch = parts[3].lower()
        entries.append({
            "pid": int(parts[0], 10),
            "ppid": int(parts[1], 10),
            "name": parts[2],
            "arch": arch,
        })
    return entries


def _meterpreter_error_lines(text: str) -> list[str]:
    return [
        line.strip()
        for line in str(text).splitlines()
        if re.match(r"^\s*\[-\]", line)
    ]


class MetasploitRPCClient:
    """Small MessagePack-over-HTTP client for the ``msgrpc`` plugin."""

    def __init__(self, settings: MetasploitConfig):
        self.settings = settings
        self._token: str | None = settings.token or None

    def _post(self, payload: list[Any]) -> Any:
        body = msgpack.packb(payload, use_bin_type=True)
        host = self.settings.host
        port = int(self.settings.port)
        endpoint = self.settings.endpoint
        timeout = max(float(self.settings.request_timeout_s), 0.05)

        try:
            if self.settings.ssl:
                context = ssl.create_default_context()
                if not self.settings.verify_tls:
                    context.check_hostname = False
                    context.verify_mode = ssl.CERT_NONE
                conn: http.client.HTTPConnection = http.client.HTTPSConnection(
                    host, port, timeout=timeout, context=context
                )
            else:
                conn = http.client.HTTPConnection(host, port, timeout=timeout)
        except Exception as exc:  # pragma: no cover - constructor rarely raises
            raise CallbackError(f"failed to create Metasploit RPC connection: {exc}") from exc

        try:
            conn.request(
                "POST",
                endpoint,
                body=body,
                headers={
                    "Content-Type": "binary/message-pack",
                    "Content-Length": str(len(body)),
                    "Connection": "close",
                },
            )
            response = conn.getresponse()
            data = response.read()
            status = response.status
        except (OSError, http.client.HTTPException, ssl.SSLError) as exc:
            raise CallbackError(
                f"Metasploit RPC connection to {host}:{port}{endpoint} failed: {exc}"
            ) from exc
        finally:
            try:
                conn.close()
            except Exception:
                pass

        if status not in (200, 401, 403, 500):
            detail = data[:200].decode("utf-8", errors="replace")
            raise CallbackError(
                f"Metasploit RPC {host}:{port}{endpoint} returned HTTP {status}: {detail}"
            )
        try:
            parsed = _decode_ruby_strings(
                msgpack.unpackb(data, raw=False, strict_map_key=False)
            )
        except (msgpack.exceptions.UnpackException, ValueError) as exc:
            raise CallbackError(f"Metasploit RPC returned invalid MessagePack: {exc}") from exc

        if isinstance(parsed, dict) and parsed.get("error") is True:
            message = (
                parsed.get("error_message")
                or parsed.get("error_string")
                or f"RPC error (code {parsed.get('error_code', status)})"
            )
            raise _RPCError(str(message))
        return parsed

    def login(self) -> None:
        user = self.settings.username
        password = self.settings.password
        if not password:
            raise CallbackError(
                "Metasploit RPC password is not configured (set callback.password or MSF_RPC_PASS)"
            )
        response = self._post(["auth.login", user, password])
        if not isinstance(response, dict) or response.get("result") != "success":
            raise CallbackError(f"Metasploit RPC authentication failed for user {user!r}")
        token = response.get("token")
        if not isinstance(token, str) or not token:
            raise CallbackError("Metasploit RPC auth.login returned no token")
        self._token = token

    def call(self, method: str, args: list[Any] | None = None) -> Any:
        arguments = list(args or [])
        if not self._token:
            self.login()
        assert self._token is not None
        try:
            return self._post([method, self._token, *arguments])
        except _RPCError as exc:
            # Tokens expire after a period of inactivity; transparently re-login once.
            if "invalid authentication token" in str(exc).lower() and self.settings.password:
                self._token = None
                self.login()
                assert self._token is not None
                try:
                    return self._post([method, self._token, *arguments])
                except _RPCError as retry_exc:
                    raise CallbackError(f"Metasploit RPC {method} failed: {retry_exc}") from retry_exc
            raise CallbackError(f"Metasploit RPC {method} failed: {exc}") from exc
        except CallbackError:
            raise

    def session_list(self) -> dict[Any, Any]:
        result = self.call("session.list")
        if result is None:
            return {}
        if not isinstance(result, dict):
            raise CallbackError(
                f"Metasploit RPC session.list returned unexpected {type(result).__name__}"
            )
        return result


def summarize_sessions(payload: dict[Any, Any]) -> list[dict]:
    """Turn a ``session.list`` hash into normalized callback summaries."""
    callbacks: list[dict] = []
    for raw_sid, item in payload.items():
        if not isinstance(item, dict):
            continue
        sid_text = str(raw_sid)
        try:
            sid: int | str = int(raw_sid) if not isinstance(raw_sid, bool) else sid_text
        except (TypeError, ValueError):
            sid = sid_text
        summary: dict[str, Any] = {
            k: v for k, v in item.items() if v is not None and k not in {"id", "sid", "kind"}
        }
        # Session IDs are monotonically allocated per framework instance, so
        # they are a stable unique key for snapshot/wait detection. The payload
        # UUID is kept as ``uuid`` for display/debugging.
        summary["id"] = sid_text
        summary["sid"] = sid
        summary["kind"] = "session"
        callbacks.append(summary)
    callbacks.sort(
        key=lambda cb: (0, cb["sid"]) if isinstance(cb.get("sid"), int) else (1, str(cb.get("sid")))
    )
    return callbacks


@register_callback
class MetasploitIntegration(CallbackIntegration):
    """Detect active Metasploit sessions through the msgrpc MessagePack API."""

    type_name = "metasploit"
    label = "Metasploit session"

    def __init__(self, settings: MetasploitConfig, timeout_s: float = 30.0, poll_interval_s: float = 1.0):
        super().__init__(timeout_s=timeout_s, poll_interval_s=poll_interval_s)
        self.settings = settings
        self._rpc = MetasploitRPCClient(settings)

    @classmethod
    def from_config(cls, config: "CallbackConfig") -> "MetasploitIntegration":
        opts = config.options
        host = str(opts.get("host") or os.environ.get("MSF_RPC_HOST", DEFAULT_HOST))
        raw_port = opts.get("port", os.environ.get("MSF_RPC_PORT", DEFAULT_PORT))
        try:
            port = int(raw_port)
        except (TypeError, ValueError) as exc:
            raise ValueError("callback.port must be an integer") from exc
        endpoint = _normalize_endpoint(
            str(opts.get("endpoint") or opts.get("uri") or os.environ.get("MSF_RPC_ENDPOINT", DEFAULT_ENDPOINT))
        )
        username = str(
            opts.get("username")
            or opts.get("user")
            or os.environ.get("MSF_RPC_USER", DEFAULT_USERNAME)
        )
        password = str(
            opts.get("password")
            or opts.get("pass")
            or os.environ.get("MSF_RPC_PASS")
            or os.environ.get("MSF_RPC_PASSWORD")
            or ""
        )
        token = str(opts.get("token") or os.environ.get("MSF_RPC_TOKEN") or "")
        ssl_enabled = _as_bool(
            opts.get("ssl", opts.get("secure", os.environ.get("MSF_RPC_SSL"))),
            default=False,
        )
        verify_tls = _as_bool(
            opts.get("verify_tls", os.environ.get("MSF_RPC_VERIFY_TLS")),
            default=False,
        )
        settings = MetasploitConfig(
            host=host,
            port=port,
            endpoint=endpoint,
            username=username,
            password=password,
            ssl=ssl_enabled,
            verify_tls=verify_tls,
            token=token,
            request_timeout_s=float(
                opts.get("request_timeout_s", os.environ.get("MSF_RPC_TIMEOUT_S", 10.0))
            ),
        )
        return cls(settings, timeout_s=config.timeout_s, poll_interval_s=config.poll_interval_s)

    def list_callbacks(self) -> list[dict]:
        return summarize_sessions(self._rpc.session_list())

    # -- agent commands -------------------------------------------------------

    @staticmethod
    def _sid(callback_id: str) -> int | str:
        text = str(callback_id).strip()
        if not text:
            raise CallbackError("Metasploit session id is required")
        try:
            return int(text, 10)
        except ValueError:
            return text

    def _interactive_read(self, sid: int | str) -> str:
        response = self._rpc.call("session.interactive_read", [sid])
        if isinstance(response, dict):
            data = response.get("data")
            return "" if data is None else str(data)
        if isinstance(response, str):
            return response
        return ""

    def _drain_interactive(self, sid: int | str) -> str:
        chunks: list[str] = []
        for _ in range(200):
            chunk = self._interactive_read(sid)
            if not chunk:
                break
            chunks.append(chunk)
        return "".join(chunks)

    def _run_single(self, sid: int | str, command: str) -> None:
        response = self._rpc.call("session.meterpreter_run_single", [sid, command])
        if isinstance(response, dict):
            result = response.get("result")
            if result not in (None, "", "success"):
                raise CallbackError(
                    f"Metasploit command {command!r} was not accepted: {result}"
                )

    def _sleep_step(self, remaining: float) -> None:
        delay = min(max(float(self.poll_interval_s), 0.01), 0.25, remaining)
        if delay > 0:
            time.sleep(delay)

    def _collect_until(
        self,
        sid: int | str,
        command: str,
        timeout_s: float,
        done,
        *,
        quiet_grace: float = 0.0,
    ) -> str:
        wait = max(float(timeout_s), 0.05)
        deadline = time.monotonic() + wait
        output = ""
        last_data_at = 0.0
        while True:
            chunk = self._interactive_read(sid)
            now = time.monotonic()
            if chunk:
                output += chunk
                last_data_at = now
            if done(output):
                if quiet_grace <= 0 or (last_data_at and now - last_data_at >= quiet_grace):
                    return output
            remaining = deadline - now
            if remaining <= 0:
                raise CallbackError(
                    f"Metasploit command {command!r} did not complete within {wait:g}s"
                )
            self._sleep_step(remaining)

    def _resolve_process_pid(
        self,
        sid: int | str,
        process_name: str,
        timeout_s: float,
    ) -> int:
        self._drain_interactive(sid)
        ps_command = f"ps -S {process_name} -x"
        self._run_single(sid, ps_command)
        text = self._collect_until(
            sid,
            ps_command,
            min(max(float(timeout_s), 1.0), 10.0),
            lambda value: bool(value.strip()),
            quiet_grace=min(max(float(self.poll_interval_s), 0.05), 0.25),
        )
        errors = _meterpreter_error_lines(text)
        if errors:
            raise CallbackError(
                f"Metasploit could not list processes to resolve {process_name!r}: "
                f"{'; '.join(errors)}"
            )
        entries = parse_ps_output(text)
        target = process_name.strip().lower()
        exact = [
            entry for entry in entries
            if str(entry.get("name", "")).strip().lower() == target
        ]
        if not exact:
            raise CallbackError(f"Metasploit process {process_name!r} not found")
        x64 = [
            entry for entry in exact
            if str(entry.get("arch", "")).strip().lower() in {"x64", "x86_64"}
        ]
        candidates = x64 or exact
        return int(candidates[0]["pid"])

    def _execute_meterpreter_command(
        self,
        sid: int | str,
        command: str,
        timeout_s: float,
        *,
        success_check,
        quiet_grace: float = 0.1,
    ) -> tuple[bool, str, str]:
        self._drain_interactive(sid)
        self._run_single(sid, command)
        error_re = re.compile(r"(?m)^\s*\[-\]")

        def done(text: str) -> bool:
            return bool(error_re.search(text)) or bool(success_check(text))

        output = self._collect_until(
            sid,
            command,
            timeout_s,
            done,
            quiet_grace=quiet_grace,
        )
        errors = _meterpreter_error_lines(output)
        if errors:
            return False, "", "\n".join(errors)
        return True, output, ""

    def _run_shell_command(
        self,
        sid: int | str,
        command: str,
        timeout_s: float,
        *,
        wait_for_output: bool = True,
    ) -> str:
        self._drain_interactive(sid)
        start_timeout = min(max(float(timeout_s), 1.0), 10.0)
        self._run_single(sid, "shell")
        deadline = time.monotonic() + start_timeout
        startup = ""
        while True:
            chunk = self._interactive_read(sid)
            now = time.monotonic()
            if chunk:
                startup += chunk
            if re.search(r"Channel\s+\d+\s+created\.", startup):
                break
            remaining = deadline - now
            if remaining <= 0:
                detail = startup.strip()
                errors = _meterpreter_error_lines(startup)
                if errors:
                    detail = "; ".join(errors)
                raise CallbackError(
                    "Metasploit could not start an interactive shell"
                    + (f": {detail}" if detail else "")
                )
            self._sleep_step(remaining)
        # Give the interactive channel loop a moment to enter its read loop.
        time.sleep(min(max(float(self.poll_interval_s), 0.01), 0.05))
        self._drain_interactive(sid)

        if not wait_for_output:
            try:
                self._rpc.call(
                    "session.interactive_write",
                    [sid, f"{command} & exit"],
                )
            except CallbackError:
                pass
            return ""

        marker = f"__MUTAGEN_DONE_{secrets.token_hex(8)}__"
        marker_re = re.compile(
            r"(?m)^[ \t]*" + re.escape(marker) + r"[ \t]*\r?$"
        )
        self._rpc.call(
            "session.interactive_write",
            [sid, f"{command} & echo {marker}"],
        )
        try:
            raw = self._collect_until(
                sid,
                command,
                timeout_s,
                lambda text: bool(marker_re.search(text)),
                quiet_grace=0.0,
            )
        finally:
            try:
                self._rpc.call("session.interactive_write", [sid, "exit"])
            except CallbackError:
                pass
            time.sleep(min(max(float(self.poll_interval_s), 0.01), 0.05))
            try:
                self._drain_interactive(sid)
            except CallbackError:
                pass

        lines = []
        for line in raw.splitlines():
            if marker in line:
                continue
            lines.append(line)
        return "\n".join(lines).strip()

    def execute_command(
        self,
        callback_id: str,
        command: str,
        timeout_s: float | None = None,
        wait_for_result: bool = True,
    ) -> dict:
        """Run a Meterpreter scenario command through ``msgrpc``.

        Scenario syntax: ``execute -f <file> [options]``, ``shell <command...>``
        and ``migrate <pid|process-name> [options]``. Output is collected from
        the session's interactive output buffer; ``shell`` spawns a Meterpreter
        shell channel and appends a unique completion marker.
        """
        parsed = parse_metasploit_command(command)
        sid = self._sid(callback_id)
        wait = self.timeout_s if timeout_s is None else float(timeout_s)
        verb = parsed["verb"]

        if verb == "execute":
            native = parsed["line"]
            base_details = {"verb": verb, "cmdline": native, "session_id": str(callback_id)}
            if not wait_for_result:
                self._run_single(sid, native)
                return self.command_result(
                    True, command, output="", dispatched=True, **base_details
                )
            ok, stdout, stderr = self._execute_meterpreter_command(
                sid,
                native,
                wait,
                success_check=lambda text: bool(
                    re.search(r"Process\s+\d+\s+created\.", text)
                ),
            )
            output = stdout or stderr
            return self.command_result(
                ok,
                command,
                stdout=stdout,
                stderr=stderr,
                message=stderr,
                output=output,
                **base_details,
            )

        if verb == "shell":
            base_details = {
                "verb": verb,
                "cmdline": parsed["command"],
                "session_id": str(callback_id),
            }
            if not wait_for_result:
                self._run_shell_command(
                    sid, parsed["command"], wait, wait_for_output=False
                )
                return self.command_result(
                    True, command, output="", dispatched=True, **base_details
                )
            output = self._run_shell_command(sid, parsed["command"], wait)
            return self.command_result(
                True,
                command,
                stdout=output,
                stderr="",
                message="",
                output=output,
                **base_details,
            )

        # migrate
        pid = parsed.get("pid")
        target = parsed.get("name")
        details: dict[str, Any] = {
            "verb": verb,
            "session_id": str(callback_id),
        }
        if pid is None and target:
            pid = self._resolve_process_pid(sid, str(target), wait)
            details["target"] = str(target)
        if pid is None:
            raise CallbackError("Metasploit migrate requires a target PID or process name")
        parts = ["migrate", str(pid)]
        if parsed.get("timeout") is not None:
            parts.extend(["-t", str(parsed["timeout"])])
        if parsed.get("writable_dir"):
            parts.extend(["-p", str(parsed["writable_dir"])])
        native = " ".join(parts)
        details.update({"pid": int(pid), "cmdline": native})
        if not wait_for_result:
            self._run_single(sid, native)
            return self.command_result(
                True, command, output="", dispatched=True, **details
            )
        ok, stdout, stderr = self._execute_meterpreter_command(
            sid,
            native,
            wait,
            success_check=lambda text: "Migration completed successfully." in text,
            quiet_grace=0.0,
        )
        return self.command_result(
            ok,
            command,
            stdout=stdout,
            stderr=stderr,
            message=stderr,
            output=stdout or stderr,
            **details,
        )

    def close(self) -> None:
        # Connections are per-request (Connection: close), nothing persistent.
        pass
