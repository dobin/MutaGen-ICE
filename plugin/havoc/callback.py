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
    EVENT_INIT_CONNECTION,
    EVENT_SESSION,
    INIT_ERROR,
    INIT_SUCCESS,
    SESSION_MARK_AS_DEAD,
    SESSION_NEW,
    SESSION_REMOVE,
    HavocConnectionClosed,
    HavocError,
    HavocWebSocket,
    is_active_session,
    make_login_package,
    packet_event,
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
