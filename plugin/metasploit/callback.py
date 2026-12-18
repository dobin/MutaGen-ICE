"""Metasploit callback integration.

Metasploit's ``msgrpc`` plugin exposes the live framework instance over an
HTTP MessagePack RPC endpoint (default ``http://127.0.0.1:55552/api/``). Load
it inside the running msfconsole session that hosts the ``multi/handler``:

    load msgrpc User=msf Pass=mutagen ServerHost=127.0.0.1 ServerPort=55552

This plugin authenticates with ``auth.login`` and polls ``session.list`` to
detect new Meterpreter/shell sessions. Only the standard library is used; the
minimal MessagePack codec lives in ``msgpack_codec.py``.
"""

from __future__ import annotations

import http.client
import os
import ssl
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, TYPE_CHECKING

from mutagen_ice.callbacks import register_callback
from mutagen_ice.callbacks.base import CallbackError, CallbackIntegration

if TYPE_CHECKING:  # pragma: no cover
    from mutagen_ice.config import CallbackConfig

# Load the sibling codec even when this file is imported directly by the plugin
# loader (plugin.<name>.callback) rather than as a package.
_PLUGIN_DIR = Path(__file__).resolve().parent
if str(_PLUGIN_DIR) not in sys.path:
    sys.path.insert(0, str(_PLUGIN_DIR))

from msgpack_codec import MsgpackError, packb, unpackb  # noqa: E402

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
    Metasploit's RPC responses consist of textual fields. Our stdlib decoder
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


class MetasploitRPCClient:
    """Small MessagePack-over-HTTP client for the ``msgrpc`` plugin."""

    def __init__(self, settings: MetasploitConfig):
        self.settings = settings
        self._token: str | None = settings.token or None

    def _post(self, payload: list[Any]) -> Any:
        body = packb(payload)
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
            parsed = _decode_ruby_strings(unpackb(data))
        except MsgpackError as exc:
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

    def close(self) -> None:
        # Connections are per-request (Connection: close), nothing persistent.
        pass
