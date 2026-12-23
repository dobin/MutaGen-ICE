"""Sliver callback integration.

Sliver's control plane is the authenticated multiplayer gRPC API. Rather than
depending on Python gRPC/protobuf packages, this plugin uses the Sliver
client's built-in stdio MCP bridge (``sliver-client mcp``) and calls its
``list_sessions_and_beacons`` tool. The MCP process is kept alive across
snapshot/poll cycles and returns structured JSON with active sessions and
beacons.
"""

from __future__ import annotations

import asyncio
import concurrent.futures
import json
import os
import re
import secrets
import shlex
import subprocess
import sys
import tempfile
import threading
import time
from contextlib import AsyncExitStack
from dataclasses import dataclass
from pathlib import Path
from typing import Any, TYPE_CHECKING

from mcp import ClientSession, StdioServerParameters, types
from mcp.client.stdio import stdio_client
from mcp.types import Implementation

from mutagen_ice.callbacks import register_callback
from mutagen_ice.callbacks.base import CallbackError, CallbackIntegration

if TYPE_CHECKING:  # pragma: no cover
    from mutagen_ice.config import CallbackConfig


DEFAULT_CONFIG_PATH = "~/.sliver-client/configs/mutagen.cfg"
DEFAULT_CLIENT_BINARY = "sliver-client"
DEFAULT_UPLOAD_DIR = r"C:\Windows\Temp"
DEFAULT_SHELL = "cmd.exe"
TOOL_NAME = "list_sessions_and_beacons"

ANSI_RE = re.compile(
    r"\x1b(?:\[[0-9;?]*[ -/]*[@-~]|\][^\x07]*(?:\x07|\x1b\\))"
)


@dataclass
class SliverConfig:
    client_binary: str = DEFAULT_CLIENT_BINARY
    config_path: str = DEFAULT_CONFIG_PATH
    client_root_dir: str | None = None
    request_timeout_s: float = 20.0
    upload_dir: str = DEFAULT_UPLOAD_DIR
    shell: str = DEFAULT_SHELL


class _MCPProcessError(RuntimeError):
    """The sliver-client MCP subprocess died or misbehaved."""


# ---------------------------------------------------------------------------
# Scenario command parsing and output helpers
# ---------------------------------------------------------------------------


def cleanup_output(text: str) -> str:
    """Strip ANSI styling and normalize carriage returns from Sliver output."""
    cleaned = ANSI_RE.sub("", str(text or ""))
    cleaned = cleaned.replace("\r\n", "\n").replace("\r", "\n")
    return cleaned.strip()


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
            f"unterminated quote in Sliver command: {command!r}"
        ) from exc


def _quote_sliver_arg(value: str) -> str:
    """Quote one argument for Sliver's shell-like console command parser."""
    text = str(value)
    if text == "":
        return "''"
    if re.search(r"""[\s'"]""", text):
        return shlex.quote(text)
    return text


_EXECUTE_FLAGS = {
    "-o", "--output", "-T", "--token", "-H", "--hidden", "--background",
    "-s", "--save", "-X", "--loot", "-S", "--ignore-stderr", "--env-inheritance",
}
_EXECUTE_VALUE_FLAGS = {
    "-n", "--name", "-O", "--stdout", "-E", "--stderr", "-P", "--ppid",
    "-t", "--timeout", "--env",
}


def parse_sliver_command(command_line: str) -> dict[str, Any]:
    """Parse a Sliver scenario command line.

    Supported verbs mirror the Sliver client console:
    ``shell <command...>``, ``execute <program> [options] [-- args...]``,
    ``run <local-file> [args...]`` (upload + execute) and
    ``migrate <pid|process-name> [options]``.
    """
    line = str(command_line).strip()
    if not line:
        raise CallbackError("empty Sliver scenario command")
    parts = line.split(None, 1)
    verb_raw = parts[0]
    verb = verb_raw.lower()
    rest = parts[1].strip() if len(parts) > 1 else ""

    if verb == "shell":
        if not rest:
            raise CallbackError("Sliver 'shell' requires a command argument")
        return {"verb": "shell", "line": line, "command": rest}

    if verb == "execute":
        if not rest:
            raise CallbackError(
                "Sliver 'execute' requires a program path "
                "(usage: execute <program> [options] [-- args...])"
            )
        tokens = _split_command_line(rest)
        options: list[str] = []
        path: str | None = None
        args: list[str] = []
        index = 0
        while index < len(tokens):
            token = tokens[index]
            if token == "--":
                args = tokens[index + 1 :]
                break
            if path is None and token in ("-f", "--file"):
                if index + 1 >= len(tokens):
                    raise CallbackError("Sliver 'execute' option -f requires a path")
                path = tokens[index + 1]
                index += 2
                continue
            if token in _EXECUTE_FLAGS:
                options.append(token)
                index += 1
                continue
            if token in _EXECUTE_VALUE_FLAGS:
                if index + 1 >= len(tokens):
                    raise CallbackError(
                        f"Sliver 'execute' option {token} requires a value"
                    )
                options.extend([token, tokens[index + 1]])
                index += 2
                continue
            if path is None:
                if token.startswith("-"):
                    raise CallbackError(
                        f"unsupported Sliver execute option {token!r}"
                    )
                path = token
                index += 1
                continue
            args.append(token)
            index += 1
        if not path:
            raise CallbackError("Sliver 'execute' requires a program path")
        return {
            "verb": "execute",
            "line": line,
            "path": path,
            "args": args,
            "options": options,
        }

    if verb == "run":
        if not rest:
            raise CallbackError(
                "Sliver 'run' requires a local program path "
                "(usage: run <local-file> [args...])"
            )
        tokens = _split_command_line(rest)
        if not tokens:
            raise CallbackError("Sliver 'run' requires a local program path")
        path = tokens[0]
        args = tokens[1:]
        if args and args[0] == "--":
            args = args[1:]
        return {"verb": "run", "line": line, "path": path, "args": args}

    if verb == "migrate":
        tokens = _split_command_line(rest)
        if not tokens:
            raise CallbackError(
                "Sliver 'migrate' requires a target PID or process name"
            )
        pid: int | None = None
        name: str | None = None
        timeout: int | None = None
        encoder: str | None = None
        positional: str | None = None
        index = 0
        while index < len(tokens):
            token = tokens[index]
            if token in (
                "-p", "--pid", "-n", "--process-name", "--name", "-N",
                "-t", "--timeout", "--shellcode-encoder",
            ):
                if index + 1 >= len(tokens):
                    raise CallbackError(
                        f"Sliver 'migrate' option {token} requires a value"
                    )
                value = tokens[index + 1]
                if token in ("-p", "--pid"):
                    if not str(value).isdigit() or int(value, 10) <= 0:
                        raise CallbackError(
                            f"Sliver migrate PID must be a positive integer: {value!r}"
                        )
                    pid = int(value, 10)
                elif token in ("-n", "--process-name", "--name", "-N"):
                    name = str(value).strip()
                    if not name:
                        raise CallbackError(
                            "Sliver 'migrate' requires a process name"
                        )
                elif token in ("-t", "--timeout"):
                    try:
                        timeout = int(value, 10)
                    except ValueError as exc:
                        raise CallbackError(
                            f"Sliver migrate timeout must be an integer: {value!r}"
                        ) from exc
                    if timeout <= 0:
                        raise CallbackError(
                            "Sliver migrate timeout must be positive"
                        )
                else:
                    encoder = str(value).strip()
                index += 2
                continue
            if token.startswith("-"):
                raise CallbackError(f"unsupported Sliver migrate option {token!r}")
            if positional is not None:
                raise CallbackError(
                    f"unexpected extra Sliver migrate argument {token!r}"
                )
            positional = token
            index += 1
        if positional is not None:
            if pid is not None or name is not None:
                raise CallbackError(
                    "Sliver migrate target specified both positionally and with flags"
                )
            if str(positional).isdigit():
                candidate = int(positional, 10)
                if candidate <= 0:
                    raise CallbackError(
                        f"Sliver migrate PID must be positive: {positional}"
                    )
                pid = candidate
            else:
                name = str(positional).strip()
        if pid is not None and name is not None:
            raise CallbackError(
                "Sliver migrate accepts either a PID or a process name, not both"
            )
        if pid is None and not name:
            raise CallbackError("Sliver 'migrate' requires a target PID or process name")
        return {
            "verb": "migrate",
            "line": line,
            "pid": pid,
            "name": name,
            "timeout": timeout,
            "encoder": encoder,
        }

    raise CallbackError(
        f"unsupported Sliver scenario command {verb_raw!r}; "
        "supported: shell, execute, run, migrate"
    )


def _first_error_line(text: str) -> str:
    for line in str(text).splitlines():
        stripped = line.strip()
        if (
            stripped.startswith("[!]")
            or stripped.startswith("[-]")
            or stripped.startswith("Error:")
            or stripped.startswith("root command:")
            or stripped.startswith("unknown command:")
        ):
            return stripped
    return ""


def _extract_command_output(cleaned: str) -> str:
    """Return the agent stdout portion of Sliver console output."""
    marker = "[*] Output:"
    index = cleaned.find(marker)
    if index < 0:
        return cleaned
    text = cleaned[index + len(marker) :]
    if text.startswith("\n"):
        text = text[1:]
    for stop in ("\n[*] Stderr:", "\n[!] Exited with status"):
        stop_index = text.find(stop)
        if stop_index >= 0:
            text = text[:stop_index]
    return text.strip()


def _parse_beacon_task_state(cleaned: str) -> str:
    match = re.search(r"\|\s*State\s*\|\s*([^|]+)", cleaned)
    if not match:
        return ""
    value = match.group(1).lower()
    for state in ("completed", "pending", "sent", "failed", "canceled"):
        if state in value:
            return state
    return ""


def extract_callback_list(result: Any) -> dict:
    """Extract the session/beacon payload from an MCP tool result."""
    if hasattr(result, "model_dump"):
        try:
            result = result.model_dump(by_alias=True, exclude_none=True)
        except Exception:
            pass
    if isinstance(result, dict):
        structured = result.get("structuredContent")
        if isinstance(structured, dict) and (
            "sessions" in structured or "beacons" in structured
        ):
            return structured
        content = result.get("content")
        if isinstance(content, list):
            for item in content:
                if not isinstance(item, dict):
                    continue
                if item.get("type") != "text":
                    continue
                text = item.get("text")
                if not isinstance(text, str) or not text.strip():
                    continue
                try:
                    parsed = json.loads(text)
                except ValueError:
                    continue
                if isinstance(parsed, dict) and (
                    "sessions" in parsed or "beacons" in parsed
                ):
                    return parsed
        if "sessions" in result or "beacons" in result:
            return result
    raise CallbackError(
        "Sliver MCP list_sessions_and_beacons returned an unexpected result"
    )


def summarize_list_payload(payload: dict) -> list[dict]:
    """Turn the MCP session/beacon payload into normalized callback summaries."""
    callbacks: list[dict] = []
    sessions = payload.get("sessions")
    if isinstance(sessions, list):
        for item in sessions:
            if not isinstance(item, dict):
                continue
            if item.get("is_dead") is True:
                continue
            summary = {k: v for k, v in item.items() if v is not None}
            raw_id = item.get("id")
            if raw_id in (None, ""):
                continue
            summary["id"] = str(raw_id)
            summary["kind"] = "session"
            callbacks.append(summary)
    beacons = payload.get("beacons")
    if isinstance(beacons, list):
        for item in beacons:
            if not isinstance(item, dict):
                continue
            if item.get("is_dead") is True:
                continue
            summary = {k: v for k, v in item.items() if v is not None}
            raw_id = item.get("id")
            if raw_id in (None, ""):
                continue
            summary["id"] = str(raw_id)
            summary["kind"] = "beacon"
            callbacks.append(summary)
    return callbacks


def _stderr_tail(stderr_file: Any, limit: int = 2000) -> str:
    if stderr_file is None:
        return ""
    try:
        stderr_file.flush()
        stderr_file.seek(0)
        data = stderr_file.read()
        if isinstance(data, bytes):
            text = data.decode("utf-8", errors="replace")
        else:
            text = str(data)
        text = text.strip()
        return text[-limit:]
    except Exception:
        return ""


def _tool_result_error_text(result: Any) -> str:
    if hasattr(result, "model_dump"):
        try:
            result = result.model_dump(by_alias=True, exclude_none=True)
        except Exception:
            pass
    if not isinstance(result, dict):
        return ""
    content = result.get("content")
    if not isinstance(content, list):
        return ""
    texts: list[str] = []
    for item in content:
        if isinstance(item, dict) and item.get("type") == "text":
            texts.append(str(item.get("text")))
    return " ".join(texts).strip()


class SliverMCPClient:
    """Persistent MCP client for ``sliver-client --config ... mcp``.

    The official MCP Python SDK is async, so requests are serialized through a
    dedicated event-loop thread. One stdio session is kept alive across
    polling cycles and recreated on process or protocol errors.
    """

    def __init__(self, settings: SliverConfig):
        self.settings = settings
        self._lock = threading.Lock()
        self._loop: asyncio.AbstractEventLoop | None = None
        self._queue: asyncio.Queue | None = None
        self._thread: threading.Thread | None = None
        self._stack: AsyncExitStack | None = None
        self._session: ClientSession | None = None
        self._stderr_file: Any = None

    def _env(self) -> dict[str, str]:
        env = os.environ.copy()
        if self.settings.client_root_dir:
            env["SLIVER_CLIENT_ROOT_DIR"] = str(
                Path(self.settings.client_root_dir).expanduser()
            )
        return env

    def _server_params(self) -> StdioServerParameters:
        cfg_path = Path(self.settings.config_path).expanduser()
        if not cfg_path.is_file():
            raise CallbackError(f"Sliver operator config not found: {cfg_path}")
        if not cfg_path.is_absolute():
            cfg_path = cfg_path.resolve()
        return StdioServerParameters(
            command=self.settings.client_binary,
            args=["--config", str(cfg_path), "mcp"],
            env=self._env(),
        )

    def _stderr_tail(self, limit: int = 2000) -> str:
        return _stderr_tail(self._stderr_file, limit)

    def _start_worker(self) -> None:
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return
            loop = asyncio.new_event_loop()
            ready = threading.Event()
            queue_holder: list[asyncio.Queue] = []

            def run() -> None:
                asyncio.set_event_loop(loop)
                queue = asyncio.Queue()
                queue_holder.append(queue)
                self._queue = queue
                loop.create_task(self._serve(queue))
                ready.set()
                try:
                    loop.run_forever()
                finally:
                    pending = [task for task in asyncio.all_tasks(loop) if not task.done()]
                    for task in pending:
                        task.cancel()
                    if pending:
                        loop.run_until_complete(
                            asyncio.gather(*pending, return_exceptions=True)
                        )
                    loop.run_until_complete(loop.shutdown_asyncgens())
                    loop.close()

            thread = threading.Thread(target=run, name="sliver-mcp", daemon=True)
            self._loop = loop
            self._thread = thread
            thread.start()
            ready.wait(timeout=5.0)
            if not queue_holder:
                self._loop = None
                self._thread = None
                raise CallbackError("failed to start Sliver MCP client worker")

    async def _close_session(self) -> None:
        stack = self._stack
        self._stack = None
        self._session = None
        if stack is not None:
            try:
                await stack.aclose()
            except Exception:
                pass
        stderr_file = self._stderr_file
        self._stderr_file = None
        if stderr_file is not None:
            try:
                stderr_file.close()
            except Exception:
                pass

    async def _ensure_session(self) -> ClientSession:
        if self._session is not None:
            return self._session
        params = self._server_params()
        stderr_file = tempfile.TemporaryFile(mode="w+", encoding="utf-8")
        stack = AsyncExitStack()
        try:
            read_stream, write_stream = await stack.enter_async_context(
                stdio_client(params, errlog=stderr_file)
            )
            session = await stack.enter_async_context(
                ClientSession(
                    read_stream,
                    write_stream,
                    client_info=Implementation(name="mutagen-ice", version="1.0"),
                )
            )
            await asyncio.wait_for(
                session.initialize(),
                timeout=max(float(self.settings.request_timeout_s), 0.05),
            )
        except CallbackError:
            await stack.aclose()
            stderr_file.close()
            raise
        except asyncio.TimeoutError as exc:
            await stack.aclose()
            stderr_file.close()
            raise CallbackError("timed out waiting for Sliver MCP initialize response") from exc
        except FileNotFoundError as exc:
            await stack.aclose()
            stderr_file.close()
            raise CallbackError(
                f"Sliver client binary not found: {self.settings.client_binary}"
            ) from exc
        except Exception as exc:
            detail = _stderr_tail(stderr_file)
            await stack.aclose()
            stderr_file.close()
            message = f"failed to initialize Sliver MCP client: {exc}"
            if detail:
                message += f": {detail}"
            raise CallbackError(message) from exc
        self._stack = stack
        self._session = session
        self._stderr_file = stderr_file
        return session

    async def _call_tool_async(self, name: str, arguments: dict) -> Any:
        session = await self._ensure_session()
        request = types.CallToolRequest(
            params=types.CallToolRequestParams(name=name, arguments=arguments)
        )
        try:
            return await asyncio.wait_for(
                session.send_request(request, types.CallToolResult),
                timeout=max(float(self.settings.request_timeout_s), 0.05),
            )
        except asyncio.TimeoutError as exc:
            await self._close_session()
            raise CallbackError(
                f"timed out waiting for Sliver MCP {name} response"
            ) from exc
        except Exception as exc:
            detail = self._stderr_tail()
            await self._close_session()
            message = f"Sliver MCP tools/call error: {exc}"
            if detail:
                message += f": {detail}"
            raise _MCPProcessError(message) from exc

    async def _serve(self, queue: asyncio.Queue) -> None:
        try:
            while True:
                item = await queue.get()
                if item is None:
                    break
                name, arguments, future = item
                if future.cancelled():
                    continue
                try:
                    result = await self._call_tool_async(name, arguments)
                except BaseException as exc:
                    if not future.done():
                        future.set_exception(exc)
                else:
                    if not future.done():
                        future.set_result(result)
        finally:
            await self._close_session()
            loop = asyncio.get_running_loop()
            loop.call_soon(loop.stop)

    def _drop(self) -> None:
        with self._lock:
            loop = self._loop
            queue = self._queue
            thread = self._thread
            self._loop = None
            self._queue = None
            self._thread = None
        if loop is not None and queue is not None:
            try:
                loop.call_soon_threadsafe(queue.put_nowait, None)
            except RuntimeError:
                pass
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=5.0)
            if thread.is_alive() and loop is not None:
                try:
                    loop.call_soon_threadsafe(loop.stop)
                except RuntimeError:
                    pass
                thread.join(timeout=1.0)

    def close(self) -> None:
        self._drop()

    def __del__(self):  # pragma: no cover - best effort cleanup
        try:
            self._drop()
        except Exception:
            pass

    def _call_tool(self, name: str, arguments: dict) -> Any:
        self._start_worker()
        loop = self._loop
        queue = self._queue
        if loop is None or queue is None:
            raise _MCPProcessError("Sliver MCP client is not running")
        future: concurrent.futures.Future[Any] = concurrent.futures.Future()
        try:
            loop.call_soon_threadsafe(queue.put_nowait, (name, arguments, future))
        except RuntimeError as exc:
            raise _MCPProcessError("Sliver MCP client is not running") from exc
        try:
            return future.result(timeout=max(float(self.settings.request_timeout_s), 0.05) + 5.0)
        except concurrent.futures.TimeoutError as exc:
            future.cancel()
            self._drop()
            raise CallbackError("timed out waiting for Sliver MCP response") from exc

    def call_list_callbacks(self) -> Any:
        result = self._call_tool(TOOL_NAME, {})
        if hasattr(result, "is_error"):
            is_error = bool(result.is_error)
        elif isinstance(result, dict):
            is_error = result.get("isError") is True
        else:
            is_error = False
        if is_error:
            detail = _tool_result_error_text(result)
            raise _MCPProcessError(
                "Sliver MCP list_sessions_and_beacons failed"
                + (f": {detail}" if detail else "")
            )
        return result

    def list_callbacks(self) -> list[dict]:
        last_error: Exception | None = None
        for attempt in range(2):
            try:
                result = self.call_list_callbacks()
                payload = extract_callback_list(result)
                return summarize_list_payload(payload)
            except _MCPProcessError as exc:
                last_error = exc
                self._drop()
                if attempt == 0:
                    continue
                raise CallbackError(str(exc)) from exc
            except CallbackError:
                raise
        raise CallbackError(
            str(last_error) if last_error else "Sliver MCP callback query failed"
        )


@register_callback
class SliverIntegration(CallbackIntegration):
    """Detect active Sliver sessions and beacons through the Sliver gRPC API."""

    type_name = "sliver"
    label = "Sliver beacon"

    def __init__(self, settings: SliverConfig, timeout_s: float = 30.0, poll_interval_s: float = 1.0):
        super().__init__(timeout_s=timeout_s, poll_interval_s=poll_interval_s)
        self.settings = settings
        self._mcp = SliverMCPClient(settings)

    @classmethod
    def from_config(cls, config: "CallbackConfig") -> "SliverIntegration":
        opts = config.options
        client_binary = str(
            opts.get("client_binary")
            or opts.get("binary")
            or os.environ.get("SLIVER_CLIENT_BINARY")
            or DEFAULT_CLIENT_BINARY
        )
        config_path = str(
            opts.get("config")
            or opts.get("config_path")
            or opts.get("operator_config")
            or os.environ.get("SLIVER_OPERATOR_CONFIG")
            or DEFAULT_CONFIG_PATH
        )
        root_dir = opts.get("client_root_dir") or os.environ.get("SLIVER_CLIENT_ROOT_DIR")
        settings = SliverConfig(
            client_binary=client_binary,
            config_path=config_path,
            client_root_dir=str(Path(root_dir).expanduser()) if root_dir else None,
            request_timeout_s=float(opts.get("request_timeout_s", 20.0)),
            upload_dir=str(
                opts.get("upload_dir")
                or opts.get("remote_upload_dir")
                or os.environ.get("SLIVER_UPLOAD_DIR")
                or DEFAULT_UPLOAD_DIR
            ),
            shell=str(
                opts.get("shell")
                or opts.get("shell_interpreter")
                or os.environ.get("SLIVER_SHELL")
                or DEFAULT_SHELL
            ),
        )
        return cls(settings, timeout_s=config.timeout_s, poll_interval_s=config.poll_interval_s)

    def list_callbacks(self) -> list[dict]:
        return self._mcp.list_callbacks()

    # -- agent commands -------------------------------------------------------

    def _cli_env(self) -> dict[str, str]:
        env = os.environ.copy()
        if self.settings.client_root_dir:
            env["SLIVER_CLIENT_ROOT_DIR"] = str(
                Path(self.settings.client_root_dir).expanduser()
            )
        return env

    def _operator_config_path(self) -> Path:
        cfg_path = Path(self.settings.config_path).expanduser()
        if not cfg_path.is_file():
            raise CallbackError(f"Sliver operator config not found: {cfg_path}")
        if not cfg_path.is_absolute():
            cfg_path = cfg_path.resolve()
        return cfg_path

    def _rc_script(
        self,
        lines: list[str],
        timeout_s: float,
        *,
        stdin_text: str | None = None,
    ) -> tuple[int, str]:
        """Run Sliver console commands from a temporary ``--rc`` script."""
        config_path = self._operator_config_path()
        binary = self.settings.client_binary
        rc_path: str | None = None
        try:
            with tempfile.NamedTemporaryFile(
                "w", encoding="utf-8", suffix=".rc", delete=False
            ) as handle:
                handle.write("\n".join(lines).strip() + "\n")
                rc_path = handle.name
            cmd = [
                binary,
                "--config",
                str(config_path),
                "console",
                "--rc",
                rc_path,
            ]
            kwargs: dict[str, Any] = {
                "stdout": subprocess.PIPE,
                "stderr": subprocess.STDOUT,
                "text": True,
                "encoding": "utf-8",
                "errors": "replace",
                "env": self._cli_env(),
            }
            if stdin_text is None:
                kwargs["stdin"] = subprocess.DEVNULL
            else:
                kwargs["input"] = stdin_text
            try:
                result = subprocess.run(
                    cmd,
                    timeout=max(float(timeout_s), 0.05),
                    **kwargs,
                )
            except FileNotFoundError as exc:
                raise CallbackError(
                    f"Sliver client binary not found: {binary}"
                ) from exc
            except subprocess.TimeoutExpired as exc:
                output = exc.stdout or ""
                if isinstance(output, bytes):
                    output = output.decode("utf-8", errors="replace")
                detail = cleanup_output(output)
                raise CallbackError(
                    f"Sliver command timed out after {timeout_s:g}s"
                    + (f": {detail[-500:]}" if detail else "")
                ) from exc
            except OSError as exc:
                raise CallbackError(
                    f"failed to run Sliver client {binary}: {exc}"
                ) from exc
            return result.returncode, cleanup_output(result.stdout or "")
        finally:
            if rc_path:
                try:
                    os.unlink(rc_path)
                except OSError:
                    pass

    def _run_console(
        self,
        callback_id: str,
        command_line: str,
        timeout_s: float,
    ) -> tuple[int, str, str]:
        lines = [f"use {callback_id}", command_line]
        returncode, output = self._rc_script(lines, timeout_s)
        error = _first_error_line(output)
        if not error and returncode != 0:
            error = output.strip() or f"Sliver client exited with status {returncode}"
        return returncode, output, error

    def _callback_kind(self, callback_id: str) -> str:
        try:
            for callback in self.list_callbacks():
                if str(callback.get("id", "")) == str(callback_id):
                    return str(callback.get("kind", ""))
        except Exception:
            pass
        return ""

    @staticmethod
    def _task_ref(output: str) -> str:
        match = re.search(r"Tasked beacon[^(\n]*\(([^)]+)\)", output)
        return match.group(1).strip() if match else ""

    def _wait_for_beacon_task(
        self,
        callback_id: str,
        task_ref: str,
        command: str,
        timeout_s: float,
    ) -> tuple[bool, str, str]:
        deadline = time.monotonic() + max(float(timeout_s), 0.05)
        last_output = ""
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise CallbackError(
                    f"Sliver command {command!r} did not complete within {timeout_s:g}s"
                )
            poll_timeout = min(max(float(self.poll_interval_s) * 2.0, 2.0), remaining)
            returncode, output = self._rc_script(
                [f"use {callback_id}", f"tasks fetch {task_ref}"],
                max(poll_timeout, 1.0),
            )
            last_output = output
            state = _parse_beacon_task_state(output)
            if not state:
                lowered = output.lower()
                if "no task response" in lowered:
                    state = "pending"
                elif re.search(r"\bcompleted\b", lowered):
                    state = "completed"
                elif re.search(r"\bfailed\b", lowered):
                    state = "failed"
            if state == "completed":
                return True, output, ""
            if state in ("failed", "canceled"):
                error = _first_error_line(output) or f"Sliver task {task_ref} {state}"
                return False, output, error
            if "No beacon task found" in output:
                return False, output, f"Sliver task {task_ref} not found"
            if not state and returncode != 0:
                error = _first_error_line(output) or (
                    output.strip() or f"Sliver client exited with status {returncode}"
                )
                return False, output, error
            if not state:
                error = _first_error_line(output)
                if error and "no task response" not in error.lower():
                    return False, output, error
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                detail = _first_error_line(last_output)
                raise CallbackError(
                    f"Sliver command {command!r} did not complete within {timeout_s:g}s"
                    + (f" (last task state: {detail})" if detail else "")
                )
            time.sleep(min(max(float(self.poll_interval_s), 0.05), remaining))

    def _wait_after_dispatch(
        self,
        callback_id: str,
        command: str,
        output: str,
        timeout_s: float,
    ) -> tuple[bool, str, str]:
        task_ref = self._task_ref(output)
        if not task_ref:
            return True, output, ""
        return self._wait_for_beacon_task(
            callback_id, task_ref, command, timeout_s
        )

    @staticmethod
    def _execute_rc_line(parsed: dict[str, Any]) -> str:
        tokens = ["execute"]
        options = list(parsed.get("options") or [])
        # Capture output unless the caller explicitly selected background mode.
        if "--background" not in options and not any(
            token in ("-o", "--output") for token in options
        ):
            options = ["-o", *options]
        tokens.extend(options)
        tokens.append(_quote_sliver_arg(str(parsed["path"])))
        args = list(parsed.get("args") or [])
        if args:
            tokens.append("--")
            tokens.extend(_quote_sliver_arg(str(arg)) for arg in args)
        return " ".join(tokens)

    def _execute_program(
        self,
        callback_id: str,
        parsed: dict[str, Any],
        command: str,
        timeout_s: float,
        wait_for_result: bool,
    ) -> dict:
        rc_line = self._execute_rc_line(parsed)
        returncode, output = self._rc_script(
            [f"use {callback_id}", rc_line], timeout_s
        )
        error = _first_error_line(output)
        if not error and returncode != 0:
            error = output.strip() or f"Sliver client exited with status {returncode}"
        details = {
            "verb": "execute",
            "callback_id": str(callback_id),
            "cmdline": rc_line,
            "path": parsed["path"],
            "args": list(parsed.get("args") or []),
        }
        task_ref = self._task_ref(output)
        if not wait_for_result:
            if task_ref:
                details["task_id"] = task_ref
            return self.command_result(
                not bool(error),
                command,
                stdout="",
                stderr=error,
                message=error,
                output="",
                dispatched=True,
                **details,
            )
        if error:
            return self.command_result(
                False,
                command,
                stdout="",
                stderr=error,
                message=error,
                output=output,
                **details,
            )
        if task_ref:
            details["task_id"] = task_ref
            ok, output, error = self._wait_for_beacon_task(
                callback_id, task_ref, rc_line, timeout_s
            )
            if not ok:
                return self.command_result(
                    False,
                    command,
                    stdout="",
                    stderr=error,
                    message=error,
                    output=output,
                    **details,
                )
            error = _first_error_line(output)
            if error:
                return self.command_result(
                    False,
                    command,
                    stdout="",
                    stderr=error,
                    message=error,
                    output=output,
                    **details,
                )
        stdout = _extract_command_output(output)
        return self.command_result(
            True,
            command,
            stdout=stdout,
            stderr="",
            message="",
            output=stdout or output,
            **details,
        )

    def _upload_file(
        self,
        callback_id: str,
        local_path: str,
        remote_path: str,
        command: str,
        timeout_s: float,
        wait_for_result: bool,
    ) -> tuple[bool, str, str]:
        rc_line = (
            f"upload -o {_quote_sliver_arg(local_path)} "
            f"{_quote_sliver_arg(remote_path)}"
        )
        returncode, output = self._rc_script(
            [f"use {callback_id}", rc_line], timeout_s
        )
        error = _first_error_line(output)
        if not error and returncode != 0:
            error = output.strip() or f"Sliver client exited with status {returncode}"
        if error:
            return False, output, error
        if not wait_for_result:
            return True, output, ""
        ok, task_output, task_error = self._wait_after_dispatch(
            callback_id, command, output, timeout_s
        )
        if not ok:
            return False, task_output, task_error
        error = _first_error_line(task_output)
        lowered = task_output.lower()
        if "could not write" in lowered:
            error = error or "Sliver upload failed: could not write file"
        return not bool(error), task_output, error

    def _run_local_program(
        self,
        callback_id: str,
        parsed: dict[str, Any],
        command: str,
        timeout_s: float,
        wait_for_result: bool,
    ) -> dict:
        local_path = Path(str(parsed["path"])).expanduser()
        if not local_path.is_file():
            raise CallbackError(f"Sliver run file not found: {parsed['path']}")
        local_path = local_path.resolve()
        upload_dir = str(self.settings.upload_dir).rstrip("\\/")
        separator = "\\" if ("\\" in upload_dir or ":" in upload_dir) else "/"
        remote_path = f"{upload_dir}{separator}{local_path.name}"
        ok, upload_output, upload_error = self._upload_file(
            callback_id,
            str(local_path),
            remote_path,
            command,
            timeout_s,
            wait_for_result,
        )
        details = {
            "verb": "run",
            "callback_id": str(callback_id),
            "local_path": str(local_path),
            "remote_path": remote_path,
            "upload_output": upload_output,
            "args": list(parsed.get("args") or []),
        }
        if not ok:
            return self.command_result(
                False,
                command,
                stdout="",
                stderr=upload_error,
                message=upload_error,
                output=upload_output,
                **details,
            )
        parsed_execute = {
            "verb": "execute",
            "path": remote_path,
            "args": list(parsed.get("args") or []),
            "options": [],
        }
        result = self._execute_program(
            callback_id,
            parsed_execute,
            command,
            timeout_s,
            wait_for_result,
        )
        result.update(details)
        result["command"] = command
        return result

    def _run_shell_command(
        self,
        callback_id: str,
        command: str,
        timeout_s: float,
        wait_for_result: bool,
    ) -> dict:
        kind = self._callback_kind(callback_id)
        if kind == "beacon":
            parsed = {
                "verb": "execute",
                "path": self.settings.shell,
                "args": ["/c", command],
                "options": [],
            }
            result = self._execute_program(
                callback_id, parsed, f"shell {command}", timeout_s, wait_for_result
            )
            result["verb"] = "shell"
            result["cmdline"] = f"{self.settings.shell} /c {command}"
            return result

        config_path = self._operator_config_path()
        binary = self.settings.client_binary
        marker = f"__MUTAGEN_DONE_{secrets.token_hex(8)}__"
        marker_re = re.compile(
            r"(?m)^[ \t]*" + re.escape(marker) + r"[ \t]*$"
        )
        rc_path: str | None = None
        proc: subprocess.Popen[bytes] | None = None
        try:
            with tempfile.NamedTemporaryFile(
                "w", encoding="utf-8", suffix=".rc", delete=False
            ) as handle:
                handle.write(f"use {callback_id}\nshell --no-pty\n")
                rc_path = handle.name
            cmd = [
                binary,
                "--config",
                str(config_path),
                "console",
                "--rc",
                rc_path,
            ]
            try:
                proc = subprocess.Popen(
                    cmd,
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    env=self._cli_env(),
                )
            except FileNotFoundError as exc:
                raise CallbackError(
                    f"Sliver client binary not found: {binary}"
                ) from exc
            except OSError as exc:
                raise CallbackError(
                    f"failed to run Sliver client {binary}: {exc}"
                ) from exc

            output = bytearray()
            lock = threading.Lock()
            reader_done = threading.Event()

            def _reader() -> None:
                assert proc is not None and proc.stdout is not None
                try:
                    fd = proc.stdout.fileno()
                    while True:
                        try:
                            chunk = os.read(fd, 65536)
                        except OSError:
                            break
                        if not chunk:
                            break
                        with lock:
                            output.extend(chunk)
                finally:
                    reader_done.set()

            thread = threading.Thread(target=_reader, daemon=True)
            thread.start()

            def _snapshot() -> str:
                with lock:
                    return bytes(output).decode("utf-8", errors="replace")

            assert proc.stdin is not None
            payload = f"{command} & echo {marker}\n".encode("utf-8")
            try:
                proc.stdin.write(payload)
                proc.stdin.flush()
            except (BrokenPipeError, OSError):
                pass

            deadline = time.monotonic() + max(float(timeout_s), 0.05)
            found_marker = False
            exited = False
            while True:
                text = cleanup_output(_snapshot())
                if marker_re.search(text):
                    found_marker = True
                    break
                if proc.poll() is not None:
                    exited = True
                    break
                if time.monotonic() >= deadline:
                    break
                time.sleep(min(max(float(self.poll_interval_s), 0.05), 0.25))

            if found_marker:
                try:
                    proc.stdin.write(b"exit\n")
                    proc.stdin.flush()
                    proc.stdin.close()
                except (BrokenPipeError, OSError, ValueError):
                    pass
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.terminate()
                    try:
                        proc.wait(timeout=2)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait(timeout=2)
            elif proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=2)
            if proc.stdout is not None:
                try:
                    proc.stdout.close()
                except Exception:
                    pass
            reader_done.wait(timeout=1.0)
            thread.join(timeout=1.0)

            cleaned = cleanup_output(_snapshot())
            error = _first_error_line(cleaned)
            retcode = proc.returncode if proc.returncode is not None else 1
            details = {
                "verb": "shell",
                "callback_id": str(callback_id),
                "cmdline": command,
                "shell": True,
            }
            if not found_marker and error:
                # A beacon/unknown target may reject the session-only shell
                # command; fall back to running the command via the shell
                # interpreter through Sliver's execute RPC.
                if "session" in error.lower() or "unavailable" in error.lower() or "unknown command" in error.lower():
                    parsed = {
                        "verb": "execute",
                        "path": self.settings.shell,
                        "args": ["/c", command],
                        "options": [],
                    }
                    result = self._execute_program(
                        callback_id,
                        parsed,
                        f"shell {command}",
                        timeout_s,
                        wait_for_result,
                    )
                    result["verb"] = "shell"
                    result["cmdline"] = f"{self.settings.shell} /c {command}"
                    return result
                return self.command_result(
                    False,
                    f"shell {command}",
                    stdout="",
                    stderr=error,
                    message=error,
                    output=cleaned,
                    **details,
                )
            if not found_marker and not exited and time.monotonic() >= deadline:
                raise CallbackError(
                    f"Sliver shell command {command!r} did not complete within {timeout_s:g}s"
                )
            if not found_marker and retcode != 0 and not cleaned:
                return self.command_result(
                    False,
                    f"shell {command}",
                    stdout="",
                    stderr=cleaned or f"Sliver client exited with status {retcode}",
                    message=cleaned,
                    output=cleaned,
                    **details,
                )
            lines = [line for line in cleaned.splitlines() if marker not in line]
            stdout = "\n".join(lines).strip()
            return self.command_result(
                True,
                f"shell {command}",
                stdout=stdout,
                stderr="",
                message="",
                output=stdout,
                **details,
            )
        finally:
            if proc is not None and proc.poll() is None:
                try:
                    proc.kill()
                    proc.wait(timeout=1)
                except Exception:
                    pass
            if rc_path:
                try:
                    os.unlink(rc_path)
                except OSError:
                    pass

    def _migrate_process(
        self,
        callback_id: str,
        parsed: dict[str, Any],
        command: str,
        timeout_s: float,
        wait_for_result: bool,
    ) -> dict:
        tokens = ["migrate"]
        if parsed.get("pid") is not None:
            tokens.extend(["-p", str(parsed["pid"])])
        else:
            tokens.extend(["-n", _quote_sliver_arg(str(parsed["name"]))])
        encoder = parsed.get("encoder")
        tokens.extend(["--shellcode-encoder", str(encoder or "none")])
        if parsed.get("timeout") is not None:
            tokens.extend(["-t", str(parsed["timeout"])])
        rc_line = " ".join(tokens)
        returncode, output = self._rc_script(
            [f"use {callback_id}", rc_line], timeout_s
        )
        error = _first_error_line(output)
        if not error and returncode != 0:
            error = output.strip() or f"Sliver client exited with status {returncode}"
        details = {
            "verb": "migrate",
            "callback_id": str(callback_id),
            "cmdline": rc_line,
            "pid": parsed.get("pid"),
            "name": parsed.get("name"),
        }
        task_ref = self._task_ref(output)
        if not wait_for_result:
            if task_ref:
                details["task_id"] = task_ref
            return self.command_result(
                not bool(error),
                command,
                stdout="",
                stderr=error,
                message=error,
                output="",
                dispatched=True,
                **details,
            )
        if error:
            return self.command_result(
                False,
                command,
                stdout="",
                stderr=error,
                message=error,
                output=output,
                **details,
            )
        if task_ref:
            details["task_id"] = task_ref
            ok, output, error = self._wait_for_beacon_task(
                callback_id, task_ref, rc_line, timeout_s
            )
            if not ok:
                return self.command_result(
                    False,
                    command,
                    stdout="",
                    stderr=error,
                    message=error,
                    output=output,
                    **details,
                )
            error = _first_error_line(output)
            if error and "Cannot render task response" not in error:
                return self.command_result(
                    False,
                    command,
                    stdout="",
                    stderr=error,
                    message=error,
                    output=output,
                    **details,
                )
            if "Successfully migrated" not in output and "Cannot render task response" in output:
                target = parsed.get("pid") if parsed.get("pid") is not None else parsed.get("name")
                output = f"Successfully migrated to {target}\n{output}"
        stdout = output.strip()
        return self.command_result(
            True,
            command,
            stdout=stdout,
            stderr="",
            message="",
            output=stdout,
            **details,
        )

    def execute_command(
        self,
        callback_id: str,
        command: str,
        timeout_s: float | None = None,
        wait_for_result: bool = True,
    ) -> dict:
        """Run a Sliver scenario command through the Sliver client console.

        Supported scenario verbs: ``shell <command...>``,
        ``execute <program> [options] [-- args...]``,
        ``run <local-file> [args...]`` (upload to the target then execute) and
        ``migrate <pid|process-name> [options]``.
        """
        parsed = parse_sliver_command(command)
        if not callback_id or not str(callback_id).strip():
            raise CallbackError("Sliver callback id is required")
        callback_id = str(callback_id).strip()
        wait = self.timeout_s if timeout_s is None else float(timeout_s)
        verb = parsed["verb"]
        if verb == "shell":
            return self._run_shell_command(
                callback_id, parsed["command"], wait, wait_for_result
            )
        if verb == "execute":
            return self._execute_program(
                callback_id, parsed, command, wait, wait_for_result
            )
        if verb == "run":
            return self._run_local_program(
                callback_id, parsed, command, wait, wait_for_result
            )
        if verb == "migrate":
            return self._migrate_process(
                callback_id, parsed, command, wait, wait_for_result
            )
        raise CallbackError(f"unsupported Sliver scenario command {command!r}")

    def close(self) -> None:
        self._mcp.close()

    def __del__(self):  # pragma: no cover - best effort cleanup
        try:
            self._mcp.close()
        except Exception:
            pass
