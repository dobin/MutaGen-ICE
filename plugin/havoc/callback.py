"""Havoc teamserver callback integration.

Havoc's teamserver exposes a WebSocket API (``wss://host:port/havoc/``). A
client authenticates with the operator's SHA3-256 password hash and then
receives session events: ``Event=Session`` / ``SubEvent=NewSession`` when a
Demon agent checks in, and ``SubEvent=MarkAsDead`` when it is marked dead.
Opening a connection also replays the server's event history and all currently
active agents, which gives us a snapshot of existing callbacks.

The integration keeps one authenticated WebSocket open while polling so a
``functionality_check`` snapshot + wait cycle does not reconnect (and spam chat
events) every second.
"""

from __future__ import annotations

import os
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

from mutagen_ice.callbacks import register_callback
from mutagen_ice.callbacks.base import CallbackError, CallbackIntegration

if TYPE_CHECKING:  # pragma: no cover
    from mutagen_ice.config import CallbackConfig

# Load the sibling protocol module even when this file is imported directly by
# the plugin loader (plugin.<name>.callback) rather than as a package.
_PLUGIN_DIR = Path(__file__).resolve().parent
if str(_PLUGIN_DIR) not in sys.path:
    sys.path.insert(0, str(_PLUGIN_DIR))

from havoc_protocol import (  # noqa: E402
    COMMAND_ID_CONSOLE_MESSAGE,
    EVENT_INIT_CONNECTION,
    EVENT_SESSION,
    INIT_ERROR,
    INIT_SUCCESS,
    SESSION_MARK_AS_DEAD,
    SESSION_NEW,
    SESSION_RECEIVE_COMMAND,
    SESSION_REMOVE,
    HavocConnectionClosed,
    HavocError,
    HavocWebSocket,
    decode_console_message,
    is_active_session,
    make_login_package,
    make_proc_grep_package,
    make_shell_command_package,
    make_shellcode_inject_package,
    make_task_id,
    packet_event,
    parse_havoc_command,
    parse_proc_grep_output,
    summarize_session,
)

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 40056
DEFAULT_PATH = "/havoc/"
DEFAULT_USERNAME = "5pider"
DEFAULT_PASSWORD = "password1234"


def _build_ws_url(host: str, port: int, path: str, secure: bool = True) -> str:
    scheme = "wss" if secure else "ws"
    if not path.startswith("/"):
        path = "/" + path
    return f"{scheme}://{host}:{int(port)}{path}"


def build_havoc_command(command: str) -> str:
    """Validate and normalize a Havoc scenario command line.

    Supported commands are ``shell <command...>`` and
    ``shellcode inject {x64|x86} <pid|process-name> <shellcode-file>``.
    """
    try:
        parsed = parse_havoc_command(command)
    except ValueError as exc:
        raise CallbackError(str(exc)) from exc
    return parsed["line"]


@dataclass
class HavocConfig:
    url: str
    username: str = DEFAULT_USERNAME
    password: str = DEFAULT_PASSWORD
    verify_tls: bool = False  # Havoc generates a self-signed certificate by default
    request_timeout_s: float = 10.0
    connect_timeout_s: float = 10.0
    sync_timeout_s: float = 0.75  # idle wait while initial event replay drains
    drain_timeout_s: float = 0.05  # idle wait for subsequent polls


@register_callback
class HavocIntegration(CallbackIntegration):
    """Detect new Demon sessions on a running Havoc teamserver."""

    type_name = "havoc"
    label = "Havoc Demon beacon"

    def __init__(self, settings: HavocConfig, timeout_s: float = 30.0, poll_interval_s: float = 1.0):
        super().__init__(timeout_s=timeout_s, poll_interval_s=poll_interval_s)
        self.settings = settings
        self.url = settings.url
        self._ws: HavocWebSocket | None = None
        self._sessions: dict[str, dict] = {}

    @classmethod
    def from_config(cls, config: "CallbackConfig") -> "HavocIntegration":
        opts = config.options
        raw_url = opts.get("url")
        endpoint = opts.get("endpoint")
        if not raw_url and isinstance(endpoint, str) and "://" in endpoint:
            raw_url = endpoint
        if raw_url:
            url = str(raw_url).strip()
        else:
            host = str(opts.get("host", DEFAULT_HOST))
            try:
                port = int(opts.get("port", DEFAULT_PORT))
            except (TypeError, ValueError) as exc:
                raise ValueError("callback.port must be an integer") from exc
            path_value = opts.get("path")
            if path_value in (None, ""):
                path_value = endpoint if isinstance(endpoint, str) and endpoint and "://" not in endpoint else DEFAULT_PATH
            path = str(path_value)
            secure = bool(opts.get("secure", True))
            url = _build_ws_url(host, port, path, secure=secure)
        username = str(opts.get("username", os.environ.get("HAVOC_USERNAME", DEFAULT_USERNAME)))
        password = str(opts.get("password", os.environ.get("HAVOC_PASSWORD", DEFAULT_PASSWORD)))
        settings = HavocConfig(
            url=url,
            username=username,
            password=password,
            verify_tls=bool(opts.get("verify_tls", False)),
            request_timeout_s=float(opts.get("request_timeout_s", 10.0)),
            connect_timeout_s=float(opts.get("connect_timeout_s", 10.0)),
            sync_timeout_s=float(opts.get("sync_timeout_s", 0.75)),
            drain_timeout_s=float(opts.get("drain_timeout_s", 0.05)),
        )
        return cls(settings, timeout_s=config.timeout_s, poll_interval_s=config.poll_interval_s)

    # -- connection management ------------------------------------------------

    def _drop_ws(self) -> None:
        ws = self._ws
        self._ws = None
        if ws is not None:
            try:
                ws.close()
            except Exception:
                pass

    def close(self) -> None:
        self._drop_ws()

    def __del__(self):  # pragma: no cover - best-effort cleanup
        try:
            self._drop_ws()
        except Exception:
            pass

    def _connect(self, sync_timeout_s: float) -> None:
        ws = HavocWebSocket(
            self.url,
            verify_tls=self.settings.verify_tls,
            timeout=self.settings.connect_timeout_s,
        )
        try:
            ws.connect()
        except (HavocError, OSError) as exc:
            raise CallbackError(f"Havoc teamserver {self.url}: {exc}") from exc
        self._ws = ws
        try:
            ws.send_json(make_login_package(self.settings.username, self.settings.password))
            deadline = time.monotonic() + self.settings.request_timeout_s
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise CallbackError(
                        f"timed out waiting for Havoc teamserver authentication at {self.url}"
                    )
                package = ws.recv_json(timeout=remaining)
                if package is None:
                    raise CallbackError(
                        f"timed out waiting for Havoc teamserver authentication at {self.url}"
                    )
                event, sub_event, info = packet_event(package)
                if event == EVENT_INIT_CONNECTION:
                    if sub_event == INIT_SUCCESS:
                        break
                    if sub_event == INIT_ERROR:
                        message = info.get("Message") or "authentication failed"
                        raise CallbackError(f"Havoc authentication failed: {message}")
                # Ignore any early events; the server sends a full replay after auth.
            self._sessions = {}
            # The teamserver replays its event history plus every active agent
            # after authentication, without an explicit end marker.
            self._drain(sync_timeout_s)
        except CallbackError:
            self._drop_ws()
            raise
        except HavocError as exc:
            self._drop_ws()
            raise CallbackError(f"Havoc teamserver {self.url}: {exc}") from exc
        except OSError as exc:
            self._drop_ws()
            raise CallbackError(f"Havoc teamserver {self.url}: {exc}") from exc

    def _drain(self, idle_timeout_s: float) -> None:
        assert self._ws is not None
        while True:
            package = self._ws.recv_json(timeout=idle_timeout_s)
            if package is None:
                return
            self._handle_package(package)

    def _handle_package(self, package: object) -> None:
        event, sub_event, info = packet_event(package)
        if event != EVENT_SESSION:
            return
        if sub_event == SESSION_NEW:
            summary = summarize_session(info)
            session_id = summary.get("id")
            if not session_id:
                return
            if is_active_session(info):
                self._sessions[str(session_id)] = summary
            else:
                self._sessions.pop(str(session_id), None)
        elif sub_event == SESSION_MARK_AS_DEAD:
            session_id = info.get("AgentID") or info.get("NameID") or info.get("id")
            if session_id is None:
                return
            session_id = str(session_id)
            marked = str(info.get("Marked", info.get("marked", ""))).strip().lower()
            if marked == "alive":
                existing = self._sessions.get(session_id)
                if existing is not None:
                    existing["active"] = True
            else:
                self._sessions.pop(session_id, None)
        elif sub_event == SESSION_REMOVE:
            session_id = info.get("AgentID") or info.get("NameID") or info.get("id")
            if session_id is not None:
                self._sessions.pop(str(session_id), None)

    # -- CallbackIntegration interface ----------------------------------------

    def _poll(self) -> list[dict]:
        try:
            if self._ws is None:
                self._connect(self.settings.sync_timeout_s)
            else:
                try:
                    self._drain(self.settings.drain_timeout_s)
                except HavocConnectionClosed:
                    # Reconnect once and rebuild the snapshot from the replay.
                    self._drop_ws()
                    self._connect(self.settings.sync_timeout_s)
                except HavocError as exc:
                    raise CallbackError(f"Havoc teamserver {self.url}: {exc}") from exc
        except CallbackError:
            raise
        except HavocError as exc:
            self._drop_ws()
            raise CallbackError(f"Havoc teamserver {self.url}: {exc}") from exc
        return sorted(self._sessions.values(), key=lambda item: str(item.get("id", "")))

    def list_callbacks(self) -> list[dict]:
        """One-shot snapshot; closes the connection so the operator login is free."""
        try:
            return self._poll()
        finally:
            self.close()

    # -- agent commands -------------------------------------------------------

    def _wait_for_command_output(
        self,
        callback_id: str,
        command: str,
        task_id: str,
        timeout_s: float,
        base_details: dict,
        *,
        expect_process_output: bool = True,
    ) -> dict:
        ws = self._ws
        if ws is None:
            raise CallbackError("Havoc WebSocket is not connected")
        wait = max(float(timeout_s), 0.05)
        deadline = time.monotonic() + wait
        quiet_grace = max(0.5, min(5.0, 2.0 * max(self.poll_interval_s, 0.05) + 1.5))
        stdout_parts: list[str] = []
        stderr_parts: list[str] = []
        messages: list[str] = []
        console: list[dict] = []
        saw_output = False
        saw_message = False
        saw_error = False
        completed = False
        last_activity = time.monotonic()

        while True:
            now = time.monotonic()
            remaining = deadline - now
            if remaining <= 0:
                break
            if (saw_output or saw_message or saw_error) and (now - last_activity) >= quiet_grace:
                break
            step = min(remaining, 0.25)
            started = time.monotonic()
            try:
                package = ws.recv_json(timeout=step)
            except HavocConnectionClosed as exc:
                self._drop_ws()
                raise CallbackError(f"Havoc teamserver {self.url}: {exc}") from exc
            except HavocError as exc:
                self._drop_ws()
                raise CallbackError(f"Havoc teamserver {self.url}: {exc}") from exc
            now = time.monotonic()
            if package is None:
                # Fake transports may return immediately; avoid a busy loop.
                if now - started < 0.01:
                    time.sleep(max(0.0, min(max(self.poll_interval_s, 0.01), 0.05, deadline - now)))
                continue

            event, sub_event, info = packet_event(package)
            self._handle_package(package)
            if event != EVENT_SESSION or sub_event != SESSION_RECEIVE_COMMAND:
                continue
            demon_id = info.get("DemonID") or info.get("AgentID") or info.get("NameID") or info.get("id")
            if demon_id is None or str(demon_id) != str(callback_id):
                continue
            command_id = info.get("CommandID")
            if command_id is None or str(command_id).strip() != str(COMMAND_ID_CONSOLE_MESSAGE):
                continue
            payload = decode_console_message(info)
            if payload is None:
                continue
            console.append(payload)
            if not payload and (saw_output or saw_message or saw_error):
                # The teamserver emits an empty console message for the
                # agent's DEMON_COMMAND_JOB_DIED completion notification.
                completed = True
                break
            kind = str(payload.get("Type") or "")
            kind_lower = kind.lower()
            message = str(payload.get("Message") or "")
            output = str(payload.get("Output") or "")
            is_error = kind_lower in {"error", "erro"}
            command_response = False
            if output:
                if is_error:
                    stderr_parts.append(output)
                    saw_error = True
                else:
                    stdout_parts.append(output)
                    saw_output = True
                command_response = True
                last_activity = time.monotonic()
            if message:
                # The teamserver interleaves transport status messages
                # ("Send Task to Agent [..]", "Received Output [..]:") around
                # the actual command result; keep them out of command output.
                is_transport_status = (
                    kind == "Good"
                    and message.startswith(("Received Output [", "Send Task to Agent ["))
                )
                if is_error:
                    stderr_parts.append(message)
                    saw_error = True
                    command_response = True
                    last_activity = time.monotonic()
                elif not is_transport_status:
                    messages.append(message)
                    saw_message = True
                    command_response = True
                    last_activity = time.monotonic()
            if not expect_process_output and command_response:
                completed = True
                break

        if not saw_output and not saw_message and not saw_error:
            raise CallbackError(
                f"Havoc command {command!r} did not complete within {wait:g}s"
            )
        stdout = "".join(stdout_parts)
        stderr = "\n".join(part for part in stderr_parts if part)
        info_text = "\n".join(part for part in messages if part)
        ok = not saw_error
        output = "\n".join(
            part for part in (stdout, info_text, stderr) if part
        )
        details = {
            **base_details,
            "completed": completed,
            "console": console,
        }
        if messages:
            details["messages"] = messages
        return self.command_result(
            ok,
            command,
            stdout=stdout,
            stderr=stderr,
            message=stderr if not ok else info_text,
            output=output,
            **details,
        )

    def _ensure_command_connection(self) -> None:
        try:
            if self._ws is None:
                self._connect(self.settings.sync_timeout_s)
            else:
                try:
                    self._drain(self.settings.drain_timeout_s)
                except HavocConnectionClosed:
                    self._drop_ws()
                    self._connect(self.settings.sync_timeout_s)
        except CallbackError:
            raise
        except HavocError as exc:
            self._drop_ws()
            raise CallbackError(f"Havoc teamserver {self.url}: {exc}") from exc

    def _send_package(self, package: dict) -> None:
        ws = self._ws
        if ws is None:
            raise CallbackError("Havoc WebSocket is not connected")
        try:
            ws.send_json(package)
        except HavocConnectionClosed as exc:
            self._drop_ws()
            raise CallbackError(f"Havoc teamserver {self.url}: {exc}") from exc
        except HavocError as exc:
            self._drop_ws()
            raise CallbackError(f"Havoc teamserver {self.url}: {exc}") from exc

    def _resolve_process_pid(
        self,
        callback_id: str,
        process_name: str,
        arch: str,
        timeout_s: float,
    ) -> int:
        task_id = make_task_id()
        try:
            package = make_proc_grep_package(
                self.settings.username, callback_id, process_name, task_id
            )
        except ValueError as exc:
            raise CallbackError(str(exc)) from exc
        cmdline = f"proc grep {process_name}"
        base_details = {
            "demon_id": callback_id,
            "command_line": cmdline,
            "cmdline": cmdline,
            "task_id": task_id,
        }
        self._send_package(package)
        result = self._wait_for_command_output(
            callback_id,
            cmdline,
            task_id,
            timeout_s,
            base_details,
            expect_process_output=False,
        )
        if not result.get("ok"):
            detail = result.get("stderr") or result.get("message") or "process not found"
            raise CallbackError(
                f"Havoc could not resolve process {process_name!r}: {detail}"
            )
        entries = parse_proc_grep_output(str(result.get("output") or ""))
        if not entries:
            entries = parse_proc_grep_output(str(result.get("stdout") or ""))
        if not entries:
            raise CallbackError(
                f"Havoc process {process_name!r} not found"
            )
        target_name = process_name.strip().lower()
        exact = [entry for entry in entries if str(entry.get("name", "")).strip().lower() == target_name]
        candidates = exact or entries
        wanted_arch = arch.lower()
        arch_matches = [
            entry for entry in candidates
            if wanted_arch in str(entry.get("arch", "")).lower()
        ]
        if arch_matches:
            candidates = arch_matches
        return int(candidates[0]["pid"])

    def execute_command(
        self,
        callback_id: str,
        command: str,
        timeout_s: float | None = None,
        wait_for_result: bool = True,
    ) -> dict:
        """Send a Havoc Demon console command and wait for its output.

        Scenario commands use Havoc's native console syntax:
        ``shell <command...>`` and
        ``shellcode inject {x64|x86} <pid|process-name> <shellcode-file>``.
        Process names are resolved to a PID with ``proc grep`` before injection.
        """
        try:
            parsed = parse_havoc_command(command)
        except ValueError as exc:
            raise CallbackError(str(exc)) from exc
        cmdline = parsed["line"]
        if not callback_id or not str(callback_id).strip():
            raise CallbackError("Havoc callback id is required")
        callback_id = str(callback_id)
        wait = self.timeout_s if timeout_s is None else float(timeout_s)
        task_id = make_task_id()
        base_details = {
            "demon_id": callback_id,
            "command_line": cmdline,
            "cmdline": cmdline,
            "task_id": task_id,
        }

        shellcode_bytes: bytes | None = None
        if parsed["verb"] == "shellcode":
            shellcode_path = Path(str(parsed["path"])).expanduser()
            if not shellcode_path.is_file():
                raise CallbackError(f"Havoc shellcode file not found: {parsed['path']}")
            try:
                shellcode_bytes = shellcode_path.read_bytes()
            except OSError as exc:
                raise CallbackError(
                    f"Havoc could not read shellcode file {shellcode_path}: {exc}"
                ) from exc
            if not shellcode_bytes:
                raise CallbackError(f"Havoc shellcode file is empty: {shellcode_path}")
            base_details.update({
                "shellcode_path": str(shellcode_path),
                "shellcode_size": len(shellcode_bytes),
                "arch": parsed["arch"],
                "target": parsed["target"],
            })

        package: dict | None = None
        if parsed["verb"] == "shell":
            try:
                package = make_shell_command_package(
                    self.settings.username, callback_id, cmdline, task_id
                )
            except ValueError as exc:
                raise CallbackError(str(exc)) from exc

        try:
            self._ensure_command_connection()
            if parsed["verb"] == "shellcode":
                assert shellcode_bytes is not None
                target = str(parsed["target"]).strip()
                if target.isdigit() and int(target) > 0:
                    pid = int(target)
                else:
                    pid = self._resolve_process_pid(
                        callback_id, target, parsed["arch"], wait
                    )
                base_details["pid"] = pid
                try:
                    package = make_shellcode_inject_package(
                        self.settings.username,
                        callback_id,
                        parsed["arch"],
                        pid,
                        shellcode_bytes,
                        cmdline,
                        task_id,
                    )
                except ValueError as exc:
                    raise CallbackError(str(exc)) from exc
            if package is None:
                raise CallbackError("Havoc command produced no package")
            self._send_package(package)
            if not wait_for_result:
                return self.command_result(
                    True,
                    cmdline,
                    output="",
                    dispatched=True,
                    **base_details,
                )
            return self._wait_for_command_output(
                callback_id,
                cmdline,
                task_id,
                wait,
                base_details,
                expect_process_output=parsed["verb"] == "shell",
            )
        finally:
            self._drop_ws()

    def wait_for_new_callback(
        self, before_ids: set[str], timeout_s: float | None = None
    ) -> dict | None:
        """Keep one WebSocket open while polling, then release the operator login."""
        wait = self.timeout_s if timeout_s is None else timeout_s
        deadline = time.monotonic() + wait
        try:
            while True:
                new_callbacks = [
                    cb
                    for cb in self._poll()
                    if self._callback_id(cb) and self._callback_id(cb) not in before_ids
                ]
                if new_callbacks:
                    return new_callbacks[0]
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return None
                time.sleep(min(max(self.poll_interval_s, 0.05), remaining))
        finally:
            self.close()
