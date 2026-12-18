"""Sliver callback integration.

Sliver's control plane is the authenticated multiplayer gRPC API. Rather than
depending on Python gRPC/protobuf packages, this plugin uses the Sliver
client's built-in stdio MCP bridge (``sliver-client mcp``) and calls its
``list_sessions_and_beacons`` tool. The MCP process is kept alive across
snapshot/poll cycles and returns structured JSON with active sessions and
beacons.
"""

from __future__ import annotations

import json
import os
import select
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, TYPE_CHECKING

from mutagen_ice.callbacks import register_callback
from mutagen_ice.callbacks.base import CallbackError, CallbackIntegration

if TYPE_CHECKING:  # pragma: no cover
    from mutagen_ice.config import CallbackConfig


DEFAULT_CONFIG_PATH = "~/.sliver-client/configs/mutagen.cfg"
DEFAULT_CLIENT_BINARY = "sliver-client"
TOOL_NAME = "list_sessions_and_beacons"


@dataclass
class SliverConfig:
    client_binary: str = DEFAULT_CLIENT_BINARY
    config_path: str = DEFAULT_CONFIG_PATH
    client_root_dir: str | None = None
    request_timeout_s: float = 20.0


class _MCPProcessError(RuntimeError):
    """The sliver-client MCP subprocess died or misbehaved."""


def extract_callback_list(result: Any) -> dict:
    """Extract the session/beacon payload from an MCP tool result."""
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


class SliverMCPClient:
    """Persistent JSON-RPC client for ``sliver-client --config ... mcp``."""

    def __init__(self, settings: SliverConfig):
        self.settings = settings
        self._proc: subprocess.Popen[bytes] | None = None
        self._stderr_file: Any = None
        self._buffer = bytearray()
        self._next_id = 0
        self._initialized = False

    def _env(self) -> dict[str, str]:
        env = os.environ.copy()
        if self.settings.client_root_dir:
            env["SLIVER_CLIENT_ROOT_DIR"] = str(Path(self.settings.client_root_dir).expanduser())
        return env

    def _stderr_tail(self, limit: int = 2000) -> str:
        if self._stderr_file is None:
            return ""
        try:
            self._stderr_file.flush()
            self._stderr_file.seek(0)
            data = self._stderr_file.read()
            if isinstance(data, bytes):
                text = data.decode("utf-8", errors="replace")
            else:
                text = str(data)
            text = text.strip()
            return text[-limit:]
        except Exception:
            return ""

    def _start(self) -> None:
        self._drop()
        cfg_path = Path(self.settings.config_path).expanduser()
        if not cfg_path.is_file():
            raise CallbackError(f"Sliver operator config not found: {cfg_path}")
        if not cfg_path.is_absolute():
            cfg_path = cfg_path.resolve()
        binary = self.settings.client_binary
        stderr_file = tempfile.TemporaryFile()
        try:
            proc = subprocess.Popen(
                [binary, "--config", str(cfg_path), "mcp"],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=stderr_file,
                env=self._env(),
                bufsize=0,
            )
        except FileNotFoundError as exc:
            stderr_file.close()
            raise CallbackError(f"Sliver client binary not found: {binary}") from exc
        except OSError as exc:
            stderr_file.close()
            raise CallbackError(f"failed to start Sliver MCP client {binary}: {exc}") from exc
        self._proc = proc
        self._stderr_file = stderr_file
        self._buffer = bytearray()
        self._next_id = 0
        self._initialized = False

        try:
            response = self._request(
                "initialize",
                {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": "mutagen-ice", "version": "1.0"},
                },
                timeout=self.settings.request_timeout_s,
            )
            if "error" in response:
                raise CallbackError(
                    f"Sliver MCP initialize failed: {response['error']}"
                )
            self._send(
                {
                    "jsonrpc": "2.0",
                    "method": "notifications/initialized",
                    "params": {},
                }
            )
            self._initialized = True
        except Exception:
            self._drop()
            raise

    def _drop(self) -> None:
        proc = self._proc
        self._proc = None
        self._initialized = False
        if proc is not None:
            try:
                if proc.stdin is not None:
                    proc.stdin.close()
            except Exception:
                pass
            try:
                proc.wait(timeout=1.0)
            except Exception:
                try:
                    proc.terminate()
                    proc.wait(timeout=1.0)
                except Exception:
                    try:
                        proc.kill()
                        proc.wait(timeout=1.0)
                    except Exception:
                        pass
            for stream in (proc.stdout,):
                try:
                    if stream is not None:
                        stream.close()
                except Exception:
                    pass
        stderr_file = self._stderr_file
        self._stderr_file = None
        if stderr_file is not None:
            try:
                stderr_file.close()
            except Exception:
                pass
        self._buffer = bytearray()

    def close(self) -> None:
        self._drop()

    def __del__(self):  # pragma: no cover - best effort cleanup
        try:
            self._drop()
        except Exception:
            pass

    def _send(self, message: dict) -> None:
        proc = self._proc
        if proc is None or proc.stdin is None:
            raise _MCPProcessError("Sliver MCP client is not running")
        data = json.dumps(message, separators=(",", ":")).encode("utf-8") + b"\n"
        try:
            proc.stdin.write(data)
            proc.stdin.flush()
        except (BrokenPipeError, OSError, ValueError) as exc:
            raise _MCPProcessError(f"failed to write to Sliver MCP client: {exc}") from exc

    def _read_message(self, timeout: float) -> dict:
        proc = self._proc
        if proc is None or proc.stdout is None:
            raise _MCPProcessError("Sliver MCP client is not running")
        deadline = time.monotonic() + max(timeout, 0.05)
        while True:
            newline = self._buffer.find(b"\n")
            if newline >= 0:
                line = bytes(self._buffer[:newline]).strip()
                del self._buffer[: newline + 1]
                if not line:
                    continue
                try:
                    message = json.loads(line.decode("utf-8", errors="replace"))
                except ValueError as exc:
                    raise _MCPProcessError(
                        f"Sliver MCP returned invalid JSON: {line[:200]!r}"
                    ) from exc
                if isinstance(message, dict):
                    return message
                continue
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise CallbackError("timed out waiting for Sliver MCP response")
            try:
                ready, _, _ = select.select([proc.stdout], [], [], remaining)
            except (OSError, ValueError) as exc:
                raise _MCPProcessError(f"Sliver MCP stdout closed: {exc}") from exc
            if not ready:
                raise CallbackError("timed out waiting for Sliver MCP response")
            try:
                chunk = os.read(proc.stdout.fileno(), 65536)
            except OSError as exc:
                raise _MCPProcessError(f"failed to read from Sliver MCP client: {exc}") from exc
            if not chunk:
                detail = self._stderr_tail()
                raise _MCPProcessError(
                    "Sliver MCP client exited unexpectedly"
                    + (f": {detail}" if detail else "")
                )
            self._buffer.extend(chunk)

    def _request(self, method: str, params: dict, timeout: float | None = None) -> dict:
        self._next_id += 1
        req_id = self._next_id
        self._send(
            {"jsonrpc": "2.0", "id": req_id, "method": method, "params": params}
        )
        wait = self.settings.request_timeout_s if timeout is None else timeout
        deadline = time.monotonic() + max(wait, 0.05)
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise CallbackError(f"timed out waiting for Sliver MCP {method} response")
            message = self._read_message(remaining)
            if message.get("id") == req_id:
                return message
            # Ignore notifications or unrelated messages.

    def call_list_callbacks(self) -> dict:
        if self._proc is None or self._proc.poll() is not None or not self._initialized:
            self._start()
        response = self._request(
            "tools/call",
            {"name": TOOL_NAME, "arguments": {}},
            timeout=self.settings.request_timeout_s,
        )
        if "error" in response:
            raise _MCPProcessError(f"Sliver MCP tools/call error: {response['error']}")
        result = response.get("result")
        if not isinstance(result, dict):
            raise _MCPProcessError("Sliver MCP tools/call returned no result object")
        if result.get("isError") is True:
            detail = ""
            content = result.get("content")
            if isinstance(content, list):
                texts = [
                    str(item.get("text"))
                    for item in content
                    if isinstance(item, dict) and item.get("type") == "text"
                ]
                detail = " ".join(texts).strip()
            raise _MCPProcessError(
                "Sliver MCP list_sessions_and_beacons failed" + (f": {detail}" if detail else "")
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
        raise CallbackError(str(last_error) if last_error else "Sliver MCP callback query failed")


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
        )
        return cls(settings, timeout_s=config.timeout_s, poll_interval_s=config.poll_interval_s)

    def list_callbacks(self) -> list[dict]:
        return self._mcp.list_callbacks()

    def close(self) -> None:
        self._mcp.close()

    def __del__(self):  # pragma: no cover - best effort cleanup
        try:
            self._mcp.close()
        except Exception:
            pass
