"""Mythic callback integration (Xenon payloads).

Polls Mythic's Hasura GraphQL API for callbacks so the MutaGen-ICE
functionality check can detect when a freshly built Xenon payload checks in,
and drives Xenon agent commands for ``c2_scenarios`` through the Mythic tasking
API. Credentials are read from the plugin options, the environment, or Mythic's
``.env`` file (default ``~/repos/mythic/.env``).
"""

from __future__ import annotations

import base64
import json
import os
import shlex
import ssl
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, TYPE_CHECKING

import requests
from dotenv import dotenv_values

from mutagen_ice.callbacks import register_callback
from mutagen_ice.callbacks.base import CallbackError, CallbackIntegration

if TYPE_CHECKING:  # pragma: no cover
    from mutagen_ice.config import CallbackConfig


DEFAULT_BASE_URL = "https://127.0.0.1:7443"
DEFAULT_HASURA_URL = "http://127.0.0.1:8080/v1/graphql"
DEFAULT_MYTHIC_DIR = Path.home() / "repos" / "mythic"
DEFAULT_ENV_FILE = DEFAULT_MYTHIC_DIR / ".env"
DEFAULT_SPAWNTO = "svchost.exe"


def load_dotenv(path: str | Path) -> dict[str, str]:
    """Parse a ``.env`` file with python-dotenv."""
    env_path = Path(path).expanduser()
    if not env_path.is_file():
        return {}
    try:
        values = dotenv_values(env_path)
    except OSError:
        return {}
    return {key: value for key, value in values.items() if value is not None}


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


def _split_command_line(command: str) -> list[str]:
    """Split a scenario command line while preserving Windows backslashes."""
    lexer = shlex.shlex(str(command), posix=True)
    lexer.whitespace_split = True
    lexer.commenters = ""
    lexer.escape = ""
    try:
        return list(lexer)
    except ValueError as exc:
        raise CallbackError(
            f"unterminated quote in Xenon scenario command: {command!r}"
        ) from exc


def parse_xenon_command(command_line: str) -> dict[str, Any]:
    """Parse a Xenon scenario command line.

    Supported verbs mirror Xenon's Mythic commands:
    ``shell <command...>``, ``spawnto <process>`` (also ``-path/--path``) and
    ``inject <local-shellcode-file>`` (alias ``inject_shellcode``; optional
    ``-File/--file/-f``).
    """
    line = str(command_line).strip()
    if not line:
        raise CallbackError("empty Xenon scenario command")
    parts = line.split(None, 1)
    verb_raw = parts[0]
    verb = verb_raw.lower()
    rest = parts[1].strip() if len(parts) > 1 else ""

    if verb == "shell":
        if not rest:
            raise CallbackError("Xenon 'shell' requires a command argument")
        return {"verb": "shell", "line": line, "command": rest}

    if verb == "spawnto":
        if not rest:
            raise CallbackError(
                "Xenon 'spawnto' requires a process name or path"
            )
        tokens = _split_command_line(rest)
        if not tokens:
            raise CallbackError("Xenon 'spawnto' requires a process name or path")
        if tokens[0].lower() in ("-path", "--path", "-p"):
            path_tokens = tokens[1:]
            if not path_tokens:
                raise CallbackError("Xenon 'spawnto' -path requires a value")
        elif tokens[0].startswith("-"):
            raise CallbackError(
                f"unsupported Xenon spawnto option {tokens[0]!r}"
            )
        else:
            path_tokens = tokens
        path = " ".join(path_tokens).strip()
        if not path:
            raise CallbackError("Xenon 'spawnto' requires a process name or path")
        return {"verb": "spawnto", "line": line, "path": path}

    if verb in ("inject", "inject_shellcode"):
        if not rest:
            raise CallbackError(
                "Xenon 'inject' requires a local shellcode file "
                "(usage: inject <shellcode-file>)"
            )
        tokens = _split_command_line(rest)
        if tokens and tokens[0].lower() in ("-file", "--file", "-f"):
            path_tokens = tokens[1:]
        else:
            path_tokens = tokens
        if not path_tokens:
            raise CallbackError("Xenon 'inject' requires a local shellcode file")
        path = " ".join(path_tokens).strip()
        if not path:
            raise CallbackError("Xenon 'inject' requires a local shellcode file")
        return {
            "verb": "inject",
            "line": line,
            "path": path,
            "mythic_command": "inject_shellcode",
        }

    raise CallbackError(
        f"unsupported Xenon scenario command {verb_raw!r}; "
        "supported: shell, spawnto, inject"
    )


# Alias matching the plugin name and the Sliver/Merlin parser naming scheme.
parse_mythic_command = parse_xenon_command


def decode_response_text(value: Any) -> str:
    """Decode Mythic's base64 ``response_text`` field back to text.

    Mythic's Hasura ``response_text`` computed field returns base64-encoded
    bytes. Plain-text values (for example in tests or older servers) are
    returned unchanged.
    """
    text = "" if value is None else str(value)
    if not text:
        return ""
    compact = "".join(text.split())
    try:
        decoded = base64.b64decode(compact, validate=True)
    except Exception:
        return text
    if not decoded:
        return ""
    try:
        decoded_text = decoded.decode("utf-8")
    except UnicodeDecodeError:
        return text
    if all(ch.isprintable() or ch in "\r\n\t" for ch in decoded_text):
        return decoded_text
    return text


def extract_task_output(task: dict) -> tuple[str, str, bool]:
    """Return ``(stdout, stderr, had_error_response)`` for a Mythic task row."""
    response_parts: list[str] = []
    error_parts: list[str] = []
    had_error_response = False
    responses = task.get("responses")
    if isinstance(responses, list):
        for item in sorted(
            (entry for entry in responses if isinstance(entry, dict)),
            key=lambda entry: entry.get("id", 0),
        ):
            raw = item.get("response_text")
            if raw is None:
                raw = item.get("response")
            text = decode_response_text(raw)
            if not text:
                continue
            if item.get("is_error"):
                had_error_response = True
                error_parts.append(text)
            else:
                response_parts.append(text)

    stdout_parts: list[str] = []
    task_stdout = task.get("stdout")
    if task_stdout:
        stdout_parts.append(str(task_stdout))
    stdout_parts.extend(response_parts)
    stdout = "".join(stdout_parts)

    stderr_parts: list[str] = []
    task_stderr = task.get("stderr")
    if task_stderr:
        stderr_parts.append(str(task_stderr))
    stderr_parts.extend(error_parts)
    stderr = "\n".join(part for part in stderr_parts if part)
    return stdout, stderr, had_error_response


def _task_failed(task: dict, had_error_response: bool) -> bool:
    status = str(task.get("status") or "").strip().lower()
    if any(marker in status for marker in ("error", "fail", "blocked", "cancel")):
        return True
    if str(task.get("stderr") or "").strip():
        return True
    return had_error_response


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


CALLBACK_BY_ID_QUERY = """
query MythicCallbackById($callback_id: Int!) {
  callback(
    where: {_or: [{id: {_eq: $callback_id}}, {display_id: {_eq: $callback_id}}]}
    limit: 1
  ) {
    id
    display_id
  }
}
"""

TASK_QUERY = """
query MythicTask($task_id: Int!) {
  task(where: {id: {_eq: $task_id}}, limit: 1) {
    id
    display_id
    command_name
    status
    completed
    stdout
    stderr
    response_count
    responses(order_by: {id: asc}) {
      id
      response_text
      is_error
    }
  }
}
"""


@register_callback
class MythicXenonIntegration(CallbackIntegration):
    """Detect new callbacks in a running Mythic server via Hasura GraphQL."""

    type_name = "mythic-xenon"
    label = "Mythic Xenon callback"

    def __init__(self, settings: MythicConfig, timeout_s: float = 30.0, poll_interval_s: float = 1.0):
        super().__init__(timeout_s=timeout_s, poll_interval_s=poll_interval_s)
        self.settings = settings
        self.hasura_url = settings.hasura_url.rstrip("/")
        self._ssl_context = (
            None if settings.verify_tls else ssl._create_unverified_context()
        )
        self._token: str | None = None
        self._callback_display_ids: dict[str, int] = {}

    @classmethod
    def from_config(cls, config: "CallbackConfig") -> "MythicXenonIntegration":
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
        payload_type = opts.get("payload_type")
        if payload_type in (None, ""):
            payload_type = None
        settings = MythicConfig(
            base_url=base_url,
            hasura_url=hasura_url,
            hasura_secret=hasura_secret,
            username=username,
            password=password,
            verify_tls=bool(opts.get("verify_tls", False)),
            request_timeout_s=float(opts.get("request_timeout_s", 10.0)),
            operation_id=operation_id,
            payload_type=str(payload_type) if payload_type is not None else None,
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

    def _rest_json(
        self,
        method: str,
        path: str,
        *,
        headers: dict[str, str] | None = None,
        data: bytes | None = None,
    ) -> Any:
        url = f"{self.settings.base_url.rstrip('/')}{path}"
        request = urllib.request.Request(
            url, data=data, headers=headers or {}, method=method
        )
        context = (
            self._ssl_context if url.lower().startswith("https://") else None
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
                f"Mythic {method} {path} failed: HTTP {e.code}"
                + (f" ({detail})" if detail else "")
            ) from e
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            raise CallbackError(f"Mythic {method} {url} failed: {e}") from e
        if not raw.strip():
            return None
        try:
            return json.loads(raw)
        except ValueError as e:
            raise CallbackError(
                f"Mythic {method} {path} returned invalid JSON: {e}"
            ) from e

    def _login(self) -> str:
        if self._token:
            return self._token
        if not self.settings.username or not self.settings.password:
            raise CallbackError(
                "Mythic scenario execution needs username/password "
                "(options or MYTHIC_ADMIN_USER/MYTHIC_ADMIN_PASSWORD in the environment / Mythic .env file)"
            )
        payload = self._rest_json(
            "POST",
            "/auth",
            headers={
                "Accept": "application/json",
                "Content-Type": "application/json",
            },
            data=json.dumps({
                "username": self.settings.username,
                "password": self.settings.password,
            }).encode("utf-8"),
        )
        token = payload.get("access_token") if isinstance(payload, dict) else None
        if not token:
            detail = payload.get("error") if isinstance(payload, dict) else payload
            raise CallbackError(f"Mythic login failed: {detail}")
        self._token = str(token)
        return self._token

    def upload_file(self, path: str | Path, comment: str = "MutaGen-ICE scenario file") -> str:
        file_path = Path(path).expanduser()
        url = f"{self.settings.base_url.rstrip('/')}/api/v1.4/task_upload_file_webhook"
        try:
            response = requests.post(
                url,
                headers={
                    "Authorization": f"Bearer {self._login()}",
                    "Accept": "application/json",
                },
                data={"comment": comment},
                files={
                    "file": (
                        file_path.name,
                        file_path.read_bytes(),
                        "application/octet-stream",
                    )
                },
                timeout=self.settings.request_timeout_s,
                verify=self.settings.verify_tls,
            )
        except requests.RequestException as e:
            raise CallbackError(
                f"Mythic POST /api/v1.4/task_upload_file_webhook failed: {e}"
            ) from e
        if response.status_code >= 400:
            detail = response.text.strip()[:500]
            raise CallbackError(
                "Mythic POST /api/v1.4/task_upload_file_webhook failed: "
                f"HTTP {response.status_code}"
                + (f" ({detail})" if detail else "")
            )
        if not response.text.strip():
            payload = None
        else:
            try:
                payload = response.json()
            except ValueError as e:
                raise CallbackError(
                    "Mythic POST /api/v1.4/task_upload_file_webhook returned "
                    f"invalid JSON: {e}"
                ) from e
        file_id = payload.get("agent_file_id") if isinstance(payload, dict) else None
        if not file_id:
            raise CallbackError(f"Mythic file upload failed: {payload}")
        return str(file_id)

    def create_task(
        self,
        callback_display_id: int,
        command: str,
        params: dict | str | None = None,
        *,
        files: list[str] | None = None,
        parameter_group_name: str | None = None,
    ) -> dict:
        task_input: dict[str, Any] = {
            "callback_id": int(callback_display_id),
            "command": str(command),
            "tasking_location": "command_line",
        }
        if isinstance(params, dict):
            task_input["params"] = json.dumps(params)
        else:
            task_input["params"] = "" if params is None else str(params)
        if files:
            task_input["files"] = [str(item) for item in files]
        if parameter_group_name:
            task_input["parameter_group_name"] = str(parameter_group_name)
        response = self._rest_json(
            "POST",
            "/api/v1.4/create_task_webhook",
            headers={
                "Authorization": f"Bearer {self._login()}",
                "Content-Type": "application/json",
                "Accept": "application/json",
            },
            data=json.dumps({"input": task_input}).encode("utf-8"),
        )
        if not isinstance(response, dict):
            raise CallbackError(f"Mythic create_task_webhook failed: {response}")
        if str(response.get("status", "")).lower() != "success":
            detail = response.get("error") or response
            raise CallbackError(f"Mythic create_task_webhook failed: {detail}")
        if response.get("id") is None:
            raise CallbackError(
                f"Mythic create_task_webhook returned no task id: {response}"
            )
        return response

    def _resolve_callback_display_id(self, callback_id: str) -> int:
        key = str(callback_id).strip()
        if not key:
            raise CallbackError("Mythic callback id is required")
        cached = self._callback_display_ids.get(key)
        if cached is not None:
            return int(cached)
        if key.isdigit():
            cached = self._callback_display_ids.get(str(int(key)))
            if cached is not None:
                return int(cached)
            try:
                data = self._graphql(
                    CALLBACK_BY_ID_QUERY, {"callback_id": int(key)}
                )
            except CallbackError:
                return int(key)
            rows = data.get("callback")
            if isinstance(rows, list) and rows:
                row = rows[0]
                display_id = row.get("display_id") if isinstance(row, dict) else None
                if display_id is not None:
                    if row.get("id") is not None:
                        self._callback_display_ids[str(row["id"])] = int(display_id)
                    self._callback_display_ids[key] = int(display_id)
                    return int(display_id)
            # If the callback could not be looked up (for example a mocked
            # server), fall back to treating the numeric id as the display id.
            return int(key)
        raise CallbackError(f"Mythic callback {callback_id!r} not found")

    def _wait_for_task(
        self,
        task_id: int,
        command: str,
        timeout_s: float,
    ) -> tuple[dict, bool, str, str, str]:
        wait = max(float(timeout_s), 0.05)
        deadline = time.monotonic() + wait
        while True:
            data = self._graphql(TASK_QUERY, {"task_id": int(task_id)})
            rows = data.get("task")
            if not isinstance(rows, list) or not rows:
                raise CallbackError(
                    f"Mythic task {task_id} for command {command!r} was not found"
                )
            task = rows[0] if isinstance(rows[0], dict) else {}
            status = str(task.get("status") or "").strip().lower()
            completed = bool(task.get("completed")) or status in (
                "completed",
                "success",
                "error",
                "failed",
            )
            if completed:
                stdout, stderr, had_error_response = extract_task_output(task)
                failed = _task_failed(task, had_error_response)
                error = ""
                if failed:
                    error = (
                        stderr.strip()
                        or str(task.get("status") or "").strip()
                        or "Mythic task failed"
                    )
                return task, not failed, stdout, stderr, error
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise CallbackError(
                    f"Mythic command {command!r} did not complete within {wait:g}s"
                )
            time.sleep(min(max(float(self.poll_interval_s), 0.05), remaining))

    def _dispatch_task(
        self,
        callback_display_id: int,
        command: str,
        mythic_command: str,
        params: dict,
        *,
        timeout_s: float,
        wait_for_result: bool,
        files: list[str] | None = None,
        parameter_group_name: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> dict:
        response = self.create_task(
            callback_display_id,
            mythic_command,
            params,
            files=files,
            parameter_group_name=parameter_group_name,
        )
        task_id = int(response["id"])
        base_details: dict[str, Any] = {
            "mythic_callback_id": str(callback_display_id),
            "mythic_command": mythic_command,
            "params": params,
            "task_id": task_id,
        }
        if response.get("display_id") is not None:
            base_details["task_display_id"] = response["display_id"]
        if details:
            base_details.update(details)
        if not wait_for_result:
            return self.command_result(
                True,
                command,
                output="",
                dispatched=True,
                **base_details,
            )
        task, ok, stdout, stderr, error = self._wait_for_task(
            task_id, command, timeout_s
        )
        base_details.update({
            "task_status": task.get("status"),
            "task_completed": task.get("completed"),
        })
        return self.command_result(
            ok,
            command,
            stdout=stdout,
            stderr=stderr,
            message=error,
            **base_details,
        )

    def execute_command(
        self,
        callback_id: str,
        command: str,
        timeout_s: float | None = None,
        wait_for_result: bool = True,
    ) -> dict:
        """Run a Xenon scenario command through Mythic's tasking API.

        Supported scenario verbs: ``shell <command...>``,
        ``spawnto <process>`` and ``inject <local-shellcode-file>`` (alias
        ``inject_shellcode``). ``inject`` uploads the local file to Mythic and
        tasks Xenon's ``inject_shellcode`` command using the ``Existing``
        parameter group.
        """
        parsed = parse_xenon_command(command)
        callback_display_id = self._resolve_callback_display_id(callback_id)
        wait = self.timeout_s if timeout_s is None else float(timeout_s)
        verb = parsed["verb"]
        if verb == "shell":
            return self._dispatch_task(
                callback_display_id,
                command,
                "shell",
                {"command": parsed["command"]},
                timeout_s=wait,
                wait_for_result=wait_for_result,
                details={
                    "verb": "shell",
                    "callback_id": str(callback_id),
                    "cmdline": parsed["command"],
                },
            )
        if verb == "spawnto":
            return self._dispatch_task(
                callback_display_id,
                command,
                "spawnto",
                {"path": parsed["path"]},
                timeout_s=wait,
                wait_for_result=wait_for_result,
                details={
                    "verb": "spawnto",
                    "callback_id": str(callback_id),
                    "cmdline": parsed["path"],
                    "spawnto": parsed["path"],
                },
            )
        if verb == "inject":
            local_path = Path(str(parsed["path"])).expanduser()
            if not local_path.is_file():
                raise CallbackError(
                    f"Xenon inject shellcode file not found: {parsed['path']}"
                )
            local_path = local_path.resolve()
            file_id = self.upload_file(
                local_path, comment="MutaGen-ICE Xenon scenario shellcode"
            )
            return self._dispatch_task(
                callback_display_id,
                command,
                "inject_shellcode",
                {"shellcode_file": file_id},
                timeout_s=wait,
                wait_for_result=wait_for_result,
                files=[file_id],
                parameter_group_name="Existing",
                details={
                    "verb": "inject",
                    "callback_id": str(callback_id),
                    "shellcode_path": str(local_path),
                    "file_id": file_id,
                    "cmdline": f"inject_shellcode -File {file_id}",
                },
            )
        raise CallbackError(f"unsupported Xenon scenario command {command!r}")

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
            if item.get("display_id") is not None:
                self._callback_display_ids[str(item["id"])] = int(item["display_id"])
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
class MythicIntegration(MythicXenonIntegration):
    """Short alias so configs can use ``"type": "mythic"``."""

    type_name = "mythic"
    label = "Mythic callback"
