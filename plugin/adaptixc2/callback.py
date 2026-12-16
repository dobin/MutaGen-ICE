"""AdaptixC2 teamserver callback integration.

Uses the JWT-authenticated HTTP API: POST /login, then GET /agent/list.
"""

from __future__ import annotations

import json
import ssl
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any, TYPE_CHECKING

from mutagen_ice.callbacks import register_callback
from mutagen_ice.callbacks.base import CallbackError, CallbackIntegration

if TYPE_CHECKING:  # pragma: no cover
    from mutagen_ice.config import CallbackConfig


@dataclass
class AdaptixC2Config:
    endpoint: str
    username: str = "operator1"
    password: str = "pass"
    version: str = "v1.2"
    verify_tls: bool = False  # the teamserver uses a self-signed certificate by default
    request_timeout_s: float = 10.0


def _summarize_agent(agent: dict) -> dict:
    """Drop sensitive fields (session key) and keep the useful identity fields."""
    mapping = {
        "id": ("a_id", "id"),
        "name": ("a_name", "name"),
        "computer": ("a_computer", "computer"),
        "username": ("a_username", "username"),
        "domain": ("a_domain", "domain"),
        "process": ("a_process", "process"),
        "pid": ("a_pid", "pid"),
        "tid": ("a_tid", "tid"),
        "arch": ("a_arch", "arch"),
        "os_desc": ("a_os_desc", "os_desc"),
        "listener": ("a_listener", "listener"),
        "external_ip": ("a_external_ip", "external_ip"),
        "internal_ip": ("a_internal_ip", "internal_ip"),
        "create_time": ("a_create_time", "create_time"),
        "last_tick": ("a_last_tick", "last_tick"),
    }
    out = {}
    for name, keys in mapping.items():
        value = next((agent[k] for k in keys if k in agent), None)
        if value is not None:
            out[name] = value
    return out


@register_callback
class AdaptixC2Integration(CallbackIntegration):
    type_name = "adaptixc2"
    label = "AdaptixC2 beacon"

    def __init__(self, settings: AdaptixC2Config, timeout_s: float = 30.0, poll_interval_s: float = 1.0):
        super().__init__(timeout_s=timeout_s, poll_interval_s=poll_interval_s)
        self.settings = settings
        self.endpoint = settings.endpoint.rstrip("/")
        self._token: str | None = None
        self._ssl_context = (
            None if settings.verify_tls else ssl._create_unverified_context()
        )

    @classmethod
    def from_config(cls, config: "CallbackConfig") -> "AdaptixC2Integration":
        opts = config.options
        endpoint = opts.get("endpoint")
        if not endpoint:
            raise ValueError("callback.endpoint is required for adaptixc2")
        settings = AdaptixC2Config(
            endpoint=str(endpoint),
            username=str(opts.get("username", "operator1")),
            password=str(opts.get("password", "pass")),
            version=str(opts.get("version", "v1.2")),
            verify_tls=bool(opts.get("verify_tls", False)),
            request_timeout_s=float(opts.get("request_timeout_s", 10.0)),
        )
        return cls(settings, timeout_s=config.timeout_s, poll_interval_s=config.poll_interval_s)

    def _request_json(self, method: str, path: str, body: dict | None = None, auth: bool = False) -> Any:
        data = json.dumps(body).encode("utf-8") if body is not None else None
        headers = {"Accept": "application/json"}
        if body is not None:
            headers["Content-Type"] = "application/json"
        if auth and self._token:
            headers["Authorization"] = f"Bearer {self._token}"
        request = urllib.request.Request(
            f"{self.endpoint}{path}", data=data, headers=headers, method=method
        )
        context = self._ssl_context if self.endpoint.lower().startswith("https://") else None
        try:
            with urllib.request.urlopen(
                request, timeout=self.settings.request_timeout_s, context=context
            ) as response:
                raw = response.read().decode("utf-8")
        except urllib.error.HTTPError as e:
            detail = ""
            try:
                detail = e.read().decode("utf-8", errors="replace").strip()[:500]
            except Exception:
                pass
            raise CallbackError(
                f"AdaptixC2 {method} {path} failed: HTTP {e.code}"
                + (f" ({detail})" if detail else "")
            ) from e
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            raise CallbackError(f"AdaptixC2 {method} {self.endpoint}{path} failed: {e}") from e
        if not raw.strip():
            return None
        try:
            return json.loads(raw)
        except ValueError as e:
            raise CallbackError(f"AdaptixC2 {method} {path} returned invalid JSON: {e}") from e

    def login(self) -> str:
        payload = self._request_json(
            "POST",
            "/login",
            {
                "username": self.settings.username,
                "password": self.settings.password,
                "version": self.settings.version,
            },
        )
        token = payload.get("access_token") if isinstance(payload, dict) else None
        if not isinstance(token, str) or not token:
            raise CallbackError("AdaptixC2 login response did not include an access_token")
        self._token = token
        return token

    def list_callbacks(self) -> list[dict]:
        if not self._token:
            self.login()
        payload = self._request_json("GET", "/agent/list", auth=True)
        if payload is None:
            return []
        if isinstance(payload, dict):
            message = payload.get("message") or payload
            raise CallbackError(f"AdaptixC2 agent/list error: {message}")
        if not isinstance(payload, list):
            raise CallbackError(
                f"AdaptixC2 agent/list returned unexpected {type(payload).__name__}"
            )
        return [
            _summarize_agent(agent)
            for agent in payload
            if isinstance(agent, dict)
        ]
