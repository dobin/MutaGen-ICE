"""Mythic callback integration (NomadX payloads).

Polls Mythic's Hasura GraphQL API for callbacks so the MutaGen-ICE
functionality check can detect when a freshly built NomadX payload checks in.
Credentials are read from the plugin options, the environment, or Mythic's
``.env`` file (default ``~/repos/mythic/.env``).
"""

from __future__ import annotations

import json
import os
import ssl
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, TYPE_CHECKING

from mutagen_ice.callbacks import register_callback
from mutagen_ice.callbacks.base import CallbackError, CallbackIntegration

if TYPE_CHECKING:  # pragma: no cover
    from mutagen_ice.config import CallbackConfig


DEFAULT_BASE_URL = "https://127.0.0.1:7443"
DEFAULT_HASURA_URL = "http://127.0.0.1:8080/v1/graphql"
DEFAULT_MYTHIC_DIR = Path.home() / "repos" / "mythic"
DEFAULT_ENV_FILE = DEFAULT_MYTHIC_DIR / ".env"
DEFAULT_PAYLOAD_TYPE = "nomadx"


def load_dotenv(path: str | Path) -> dict[str, str]:
    """Parse a simple KEY=VALUE ``.env`` file without external dependencies."""
    values: dict[str, str] = {}
    env_path = Path(path).expanduser()
    if not env_path.is_file():
        return values
    try:
        text = env_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return values
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]
        values[key.strip()] = value
    return values


def _resolve_option(options: dict, key: str, env_name: str, default: str = "") -> str:
    value = options.get(key)
    if value not in (None, ""):
        return str(value)
    env_value = os.environ.get(env_name)
    if env_value:
        return env_value
    env_file = options.get("env_file") or os.environ.get("MYTHIC_ENV_FILE")
    candidates = [Path(env_file).expanduser()] if env_file else [DEFAULT_ENV_FILE]
    for candidate in candidates:
        dotenv = load_dotenv(candidate)
        if dotenv.get(env_name):
            return dotenv[env_name]
    return default


@dataclass
class MythicConfig:
    base_url: str = DEFAULT_BASE_URL
    hasura_url: str = DEFAULT_HASURA_URL
    hasura_secret: str = ""
    username: str = ""
    password: str = ""
    verify_tls: bool = False  # Mythic's nginx uses a self-signed cert by default
    request_timeout_s: float = 10.0
    operation_id: int | None = None
    payload_type: str | None = None


def _summarize_callback(callback: dict) -> dict:
    """Keep useful identity/telemetry fields and never expose crypto keys."""
    fields = (
        "id",
        "display_id",
        "agent_callback_id",
        "host",
        "user",
        "ip",
        "external_ip",
        "process_name",
        "pid",
        "active",
        "os",
        "architecture",
        "domain",
        "extra_info",
        "sleep_info",
        "description",
        "last_checkin",
        "init_callback",
        "operation_id",
        "integrity_level",
    )
    out: dict[str, Any] = {}
    for name in fields:
        if name in callback and callback[name] is not None:
            out[name] = callback[name]

    # The callback ID is what CallbackIntegration tracks. Prefer the integer
    # primary key (unique inside Mythic) and fall back to agent_callback_id.
    raw_id = callback.get("id", callback.get("agent_callback_id"))
    if raw_id is not None:
        out["id"] = str(raw_id)

    payload = callback.get("payload")
    if isinstance(payload, dict):
        if payload.get("uuid") is not None:
            out["payload_uuid"] = payload["uuid"]
        payload_type = payload.get("payloadtype")
        if isinstance(payload_type, dict) and payload_type.get("name") is not None:
            out["payload_type"] = payload_type["name"]
        elif isinstance(payload_type, str):
            out["payload_type"] = payload_type
    if callback.get("payload_type") is not None:
        out.setdefault("payload_type", callback["payload_type"])
    return out


CALLBACKS_QUERY = """
query MythicCallbacks {
  callback(order_by: {id: desc}) {
    id
    display_id
    agent_callback_id
    host
    user
    ip
    external_ip
    process_name
    pid
    active
    os
    architecture
    domain
    extra_info
    sleep_info
    description
    last_checkin
    init_callback
    operation_id
    integrity_level
    payload {
      uuid
      payloadtype {
        name
      }
    }
  }
}
"""


@register_callback
class MythicNomadXIntegration(CallbackIntegration):
    """Detect new NomadX callbacks in a running Mythic server via Hasura GraphQL."""

    type_name = "mythic-nomadx"
    label = "Mythic NomadX callback"

    def __init__(self, settings: MythicConfig, timeout_s: float = 30.0, poll_interval_s: float = 1.0):
        super().__init__(timeout_s=timeout_s, poll_interval_s=poll_interval_s)
        self.settings = settings
        self.hasura_url = settings.hasura_url.rstrip("/")
        self._ssl_context = (
            None if settings.verify_tls else ssl._create_unverified_context()
        )

    @classmethod
    def from_config(cls, config: "CallbackConfig") -> "MythicNomadXIntegration":
        opts = config.options
        base_url = str(
            opts.get("base_url")
            or opts.get("endpoint")
            or opts.get("api_url")
            or DEFAULT_BASE_URL
        )
        hasura_url = str(
            opts.get("hasura_url")
            or opts.get("graphql_url")
            or DEFAULT_HASURA_URL
        )
        hasura_secret = _resolve_option(opts, "hasura_secret", "HASURA_SECRET")
        username = _resolve_option(opts, "username", "MYTHIC_ADMIN_USER")
        password = _resolve_option(opts, "password", "MYTHIC_ADMIN_PASSWORD")
        operation_id = opts.get("operation_id")
        if operation_id not in (None, ""):
            operation_id = int(operation_id)
        else:
            operation_id = None
        # Default to NomadX callbacks; an explicit empty string disables the filter.
        payload_type = opts.get("payload_type", DEFAULT_PAYLOAD_TYPE)
        if payload_type in (None, ""):
            payload_type = None
        else:
            payload_type = str(payload_type)
        settings = MythicConfig(
            base_url=base_url,
            hasura_url=hasura_url,
            hasura_secret=hasura_secret,
            username=username,
            password=password,
            verify_tls=bool(opts.get("verify_tls", False)),
            request_timeout_s=float(opts.get("request_timeout_s", 10.0)),
            operation_id=operation_id,
            payload_type=payload_type,
        )
        return cls(settings, timeout_s=config.timeout_s, poll_interval_s=config.poll_interval_s)

    def _graphql(self, query: str, variables: dict | None = None) -> dict:
        if not self.settings.hasura_secret:
            raise CallbackError(
                "Mythic callback plugin needs hasura_secret (option or HASURA_SECRET "
                "environment variable / Mythic .env file)"
            )
        body = json.dumps({"query": query, "variables": variables or {}}).encode("utf-8")
        headers = {
            "Accept": "application/json",
            "Content-Type": "application/json",
            "x-hasura-admin-secret": self.settings.hasura_secret,
        }
        request = urllib.request.Request(
            self.hasura_url, data=body, headers=headers, method="POST"
        )
        context = (
            self._ssl_context if self.hasura_url.lower().startswith("https://") else None
        )
        try:
            with urllib.request.urlopen(
                request, timeout=self.settings.request_timeout_s, context=context
            ) as response:
                raw = response.read().decode("utf-8", errors="replace")
        except urllib.error.HTTPError as e:
            detail = ""
            try:
                detail = e.read().decode("utf-8", errors="replace").strip()[:500]
            except Exception:
                pass
            raise CallbackError(
                f"Mythic GraphQL request failed: HTTP {e.code}"
                + (f" ({detail})" if detail else "")
            ) from e
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            raise CallbackError(
                f"Mythic GraphQL request to {self.hasura_url} failed: {e}"
            ) from e
        if not raw.strip():
            raise CallbackError("Mythic GraphQL returned an empty response")
        try:
            payload = json.loads(raw)
        except ValueError as e:
            raise CallbackError(f"Mythic GraphQL returned invalid JSON: {e}") from e
        if not isinstance(payload, dict):
            raise CallbackError("Mythic GraphQL returned an unexpected response")
        errors = payload.get("errors")
        if errors:
            message = errors
            if isinstance(errors, list) and errors:
                first = errors[0]
                if isinstance(first, dict):
                    message = first.get("message") or errors
            raise CallbackError(f"Mythic GraphQL error: {message}")
        data = payload.get("data")
        if not isinstance(data, dict):
            raise CallbackError("Mythic GraphQL response did not contain a data object")
        return data

    def list_callbacks(self) -> list[dict]:
        data = self._graphql(CALLBACKS_QUERY)
        rows = data.get("callback")
        if rows is None:
            return []
        if not isinstance(rows, list):
            raise CallbackError(
                f"Mythic callback query returned unexpected {type(rows).__name__}"
            )
        callbacks: list[dict] = []
        for row in rows:
            if not isinstance(row, dict):
                continue
            item = _summarize_callback(row)
            if not item.get("id"):
                continue
            if self.settings.operation_id is not None:
                row_op = row.get("operation_id")
                if row_op is not None and str(row_op) != str(self.settings.operation_id):
                    continue
            if self.settings.payload_type:
                cb_type = item.get("payload_type")
                if cb_type is not None and str(cb_type).lower() != self.settings.payload_type.lower():
                    continue
            callbacks.append(item)
        return callbacks


@register_callback
class NomadXIntegration(MythicNomadXIntegration):
    """Short alias so configs can use ``"type": "nomadx"``."""

    type_name = "nomadx"
    label = "NomadX callback"
