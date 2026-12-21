"""AdaptixC2 teamserver callback integration.

Uses the JWT-authenticated HTTP API: POST /login, then GET /agent/list.
Scenario commands are sent with POST /agent/command/raw and their completed
results are collected from GET /agent/task/list.
"""

from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any, TYPE_CHECKING

from mutagen_ice.callbacks import register_callback
from mutagen_ice.callbacks.base import CallbackError, CallbackIntegration

if TYPE_CHECKING:  # pragma: no cover
    from mutagen_ice.config import CallbackConfig


# AdaptixC2 console message types treated as command failures:
# CONSOLE_OUT_LOCAL_ERROR (3) and MESSAGE_ERROR (6).
_ERROR_MESSAGE_TYPES = {3, 6}


def build_adaptix_command(command: str) -> str:
    """Validate and normalize an AdaptixC2 scenario command line.

    AdaptixC2's ``/agent/command/raw`` endpoint accepts AxScript command lines
    directly (for example ``ps run -o tasklist.exe``), so unlike Merlin's RPC
    API no translation into a method/argument pair is required.
    """
    cmdline = str(command).strip()
    if not cmdline:
        raise CallbackError("empty AdaptixC2 scenario command")
    return cmdline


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

    def _task_list(self, agent_id: str, limit: int = 200, offset: int = 0) -> list[dict]:
        if not self._token:
            self.login()
        query = urllib.parse.urlencode(
            {"agent_id": agent_id, "limit": int(limit), "offset": int(offset)}
        )
        payload = self._request_json("GET", f"/agent/task/list?{query}", auth=True)
        if payload is None:
            return []
        if isinstance(payload, dict):
            if payload.get("ok") is False or payload.get("message"):
                raise CallbackError(
                    f"AdaptixC2 agent/task/list error: {payload.get('message') or payload}"
                )
            raise CallbackError(
                f"AdaptixC2 agent/task/list returned unexpected {type(payload).__name__}"
            )
        if not isinstance(payload, list):
            raise CallbackError(
                f"AdaptixC2 agent/task/list returned unexpected {type(payload).__name__}"
            )
        return [task for task in payload if isinstance(task, dict)]

    def _wait_for_task(
        self,
        agent_id: str,
        command: str,
        before_ids: set[str],
        timeout_s: float,
    ) -> dict:
        """Poll ``/agent/task/list`` for the new completed task of ``command``."""
        wait = max(float(timeout_s), 0.05)
        deadline = time.monotonic() + wait
        wanted = command.strip()
        while True:
            tasks = self._task_list(agent_id)
            matches = [
                task
                for task in tasks
                if str(task.get("a_cmdline", "")).strip() == wanted
                and str(task.get("a_task_id", "")) not in before_ids
                and bool(task.get("a_completed", True))
            ]
            if matches:
                # Prefer the newest matching task if several appeared.
                return max(
                    matches,
                    key=lambda t: (
                        int(t.get("a_start_time") or 0),
                        int(t.get("a_finish_time") or 0),
                        str(t.get("a_task_id", "")),
                    ),
                )
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise CallbackError(
                    f"AdaptixC2 command {command!r} did not complete within {wait:g}s"
                )
            time.sleep(min(max(self.poll_interval_s, 0.05), remaining))

    def execute_command(
        self,
        callback_id: str,
        command: str,
        timeout_s: float | None = None,
        wait_for_result: bool = True,
    ) -> dict:
        """Queue an agent command via ``/agent/command/raw``.

        Commands use AdaptixC2's native command-line syntax (for example
        ``ps run -o tasklist.exe`` or ``shell whoami``). When
        ``wait_for_result`` is true, poll ``/agent/task/list`` until the new
        completed task for this command appears and return its output.
        """
        cmdline = build_adaptix_command(command)
        if not self._token:
            self.login()
        before_ids: set[str] = set()
        if wait_for_result:
            before_ids = {
                str(task.get("a_task_id"))
                for task in self._task_list(callback_id)
                if task.get("a_task_id") is not None
            }
        response = self._request_json(
            "POST",
            "/agent/command/raw",
            {"id": callback_id, "cmdline": cmdline},
            auth=True,
        )
        if isinstance(response, dict) and (
            response.get("ok") is False or response.get("error")
        ):
            raise CallbackError(
                "AdaptixC2 agent/command/raw failed: "
                + str(response.get("message") or response.get("error") or response)
            )
        base_details = {
            "endpoint": "/agent/command/raw",
            "cmdline": cmdline,
        }
        if not wait_for_result:
            return self.command_result(
                True,
                command,
                output="",
                dispatched=True,
                raw=response,
                **base_details,
            )

        wait = self.timeout_s if timeout_s is None else float(timeout_s)
        task = self._wait_for_task(callback_id, cmdline, before_ids, wait)
        text = str(task.get("a_text") or "")
        message = str(task.get("a_message") or "")
        output = text or message
        try:
            msg_type = int(task.get("a_msg_type") or 0)
        except (TypeError, ValueError):
            msg_type = 0
        ok = msg_type not in _ERROR_MESSAGE_TYPES
        return self.command_result(
            ok,
            command,
            stdout=output if ok else "",
            stderr=(message or text) if not ok else "",
            message=message,
            output=output,
            task=task,
            task_id=str(task.get("a_task_id", "")),
            **base_details,
        )
