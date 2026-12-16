"""Optional functionality check: does the built program still execute and call back?

Detection evasions can easily break the program. When configured, the
orchestrator runs the executable through the detonation harness a second time,
dropped into a whitelisted directory (e.g. ``C:\\rededr\\data``) so the AV does
not block it before launch. A run passes when the program executed and, when a
callback integration is configured, a new beacon checked in with AdaptixC2.
"""

from __future__ import annotations

import json
import logging
import ssl
import subprocess
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .config import AdaptixC2Config, FunctionalityCheckConfig
from .oracle import _last_json_object
from .util import format_command

log = logging.getLogger("mutagen_ice")


class FunctionalityError(RuntimeError):
    """The functionality check could not be carried out (config/infrastructure issue)."""


class AdaptixC2Error(RuntimeError):
    """AdaptixC2 API request failed."""


def derive_functionality_command(
    oracle_command: list[str],
    droppath: str | None = None,
    runtime_s: int | None = None,
) -> list[str]:
    """Reuse the oracle command (detonate.py) with a whitelisted drop path."""
    cmd = list(oracle_command)
    if droppath is not None:
        cmd = _set_cli_option(cmd, "--droppath", droppath)
    if runtime_s is not None:
        cmd = _set_cli_option(cmd, "--runtime", str(runtime_s))
    return cmd


def _set_cli_option(command: list[str], flag: str, value: str) -> list[str]:
    out = list(command)
    for i, arg in enumerate(out):
        if arg == flag:
            if i + 1 < len(out):
                out[i + 1] = value
            else:
                out.append(value)
            return out
        if arg.startswith(flag + "="):
            out[i] = f"{flag}={value}"
            return out
    out.extend([flag, value])
    return out


@dataclass
class FunctionalityResult:
    ok: bool
    reason: str
    executed: bool = False
    callback: bool | None = None
    agent: dict | None = None
    metrics: dict = field(default_factory=dict)
    raw_path: str | None = None

    def to_dict(self) -> dict:
        return {
            "ok": self.ok,
            "reason": self.reason,
            "executed": self.executed,
            "callback": self.callback,
            "agent": self.agent,
            "metrics": self.metrics,
            "raw_path": self.raw_path,
        }


def _agent_id(agent: dict) -> str:
    value = agent.get("a_id", agent.get("id", ""))
    return "" if value is None else str(value)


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


class AdaptixC2Client:
    """Minimal AdaptixC2 teamserver API client (login + agent list)."""

    def __init__(
        self,
        endpoint: str,
        username: str = "operator1",
        password: str = "pass",
        version: str = "v1.2",
        verify_tls: bool = False,
        request_timeout_s: float = 10.0,
        timeout_s: float = 30.0,
        poll_interval_s: float = 1.0,
    ):
        self.endpoint = endpoint.rstrip("/")
        self.username = username
        self.password = password
        self.version = version
        self.verify_tls = verify_tls
        self.request_timeout_s = request_timeout_s
        self.timeout_s = timeout_s
        self.poll_interval_s = poll_interval_s
        self._token: str | None = None
        self._ssl_context = None if verify_tls else ssl._create_unverified_context()

    @classmethod
    def from_config(cls, cfg: AdaptixC2Config) -> "AdaptixC2Client":
        return cls(
            endpoint=cfg.endpoint,
            username=cfg.username,
            password=cfg.password,
            version=cfg.version,
            verify_tls=cfg.verify_tls,
            request_timeout_s=cfg.request_timeout_s,
            timeout_s=cfg.timeout_s,
            poll_interval_s=cfg.poll_interval_s,
        )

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
                request, timeout=self.request_timeout_s, context=context
            ) as response:
                raw = response.read().decode("utf-8")
        except urllib.error.HTTPError as e:
            detail = ""
            try:
                detail = e.read().decode("utf-8", errors="replace").strip()[:500]
            except Exception:
                pass
            raise AdaptixC2Error(
                f"AdaptixC2 {method} {path} failed: HTTP {e.code}"
                + (f" ({detail})" if detail else "")
            ) from e
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            raise AdaptixC2Error(f"AdaptixC2 {method} {self.endpoint}{path} failed: {e}") from e
        if not raw.strip():
            return None
        try:
            return json.loads(raw)
        except ValueError as e:
            raise AdaptixC2Error(f"AdaptixC2 {method} {path} returned invalid JSON: {e}") from e

    def login(self) -> str:
        payload = self._request_json(
            "POST",
            "/login",
            {"username": self.username, "password": self.password, "version": self.version},
        )
        token = payload.get("access_token") if isinstance(payload, dict) else None
        if not isinstance(token, str) or not token:
            raise AdaptixC2Error("AdaptixC2 login response did not include an access_token")
        self._token = token
        return token

    def list_agents(self) -> list[dict]:
        if not self._token:
            self.login()
        payload = self._request_json("GET", "/agent/list", auth=True)
        if payload is None:
            return []
        if isinstance(payload, dict):
            message = payload.get("message") or payload
            raise AdaptixC2Error(f"AdaptixC2 agent/list error: {message}")
        if not isinstance(payload, list):
            raise AdaptixC2Error(
                f"AdaptixC2 agent/list returned unexpected {type(payload).__name__}"
            )
        return [agent for agent in payload if isinstance(agent, dict)]

    def snapshot(self) -> set[str]:
        """Return the IDs of all beacons currently known to the teamserver."""
        return {_agent_id(agent) for agent in self.list_agents() if _agent_id(agent)}

    def wait_for_new_agent(
        self, before_ids: set[str], timeout_s: float | None = None
    ) -> dict | None:
        """Poll until a beacon with an ID not in ``before_ids`` checks in."""
        wait = self.timeout_s if timeout_s is None else timeout_s
        deadline = time.monotonic() + wait
        while True:
            new_agents = [
                agent
                for agent in self.list_agents()
                if _agent_id(agent) and _agent_id(agent) not in before_ids
            ]
            if new_agents:
                return _summarize_agent(new_agents[0])
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None
            time.sleep(min(max(self.poll_interval_s, 0.05), remaining))


def _program_executed(metrics: dict) -> bool:
    if metrics.get("status") == "error":
        return False
    started = metrics.get("executionStarted")
    if isinstance(started, bool):
        return started
    # Older detonate.py versions only report status.
    return metrics.get("status") == "ok"


class FunctionalityVerifier:
    """Runs a candidate in the whitelisted drop path and optionally waits for a beacon."""

    def __init__(
        self,
        cfg: FunctionalityCheckConfig,
        oracle_command: list[str],
        artifacts_dir: Path,
        exe_path: str | None = None,
        client: AdaptixC2Client | None = None,
    ):
        self.cfg = cfg
        self.command = (
            list(cfg.command)
            if cfg.command is not None
            else derive_functionality_command(oracle_command, cfg.droppath, cfg.runtime_s)
        )
        self.artifacts_dir = artifacts_dir
        self.exe_path = exe_path
        self.client = client
        if self.client is None and cfg.adaptixc2 is not None:
            self.client = AdaptixC2Client.from_config(cfg.adaptixc2)
        self.require_callback = bool(cfg.require_callback)

    def _callback_timeout(self) -> float:
        if self.cfg.adaptixc2 is not None:
            return self.cfg.adaptixc2.timeout_s
        return 30.0

    def check(self, commit: str, workdir: Path, run_type: str) -> FunctionalityResult:
        exe_path = workdir / self.exe_path if self.exe_path else None
        if exe_path is not None and not exe_path.is_file():
            raise FunctionalityError(
                f"exe not found: {exe_path} (check exe_path in config: {self.exe_path!r})"
            )
        exe = str(exe_path) if exe_path else ""

        before_ids: set[str] | None = None
        if self.require_callback:
            if self.client is None:
                raise FunctionalityError(
                    "functionality_check.require_callback is enabled but no AdaptixC2 client is configured"
                )
            try:
                before_ids = self.client.snapshot()
            except AdaptixC2Error as e:
                raise FunctionalityError(f"AdaptixC2 snapshot failed: {e}") from e
            log.info("functionality: AdaptixC2 has %d existing beacon(s)", len(before_ids))

        try:
            cmd = [
                arg.format(
                    workdir=str(workdir),
                    commit=commit,
                    run_type=run_type,
                    exe=exe,
                    droppath=self.cfg.droppath or "",
                )
                for arg in self.command
            ]
        except (KeyError, ValueError) as e:
            raise FunctionalityError(f"invalid functionality_check.command placeholder: {e}") from e

        try:
            r = subprocess.run(
                cmd,
                cwd=workdir,
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=self.cfg.timeout_s,
            )
        except subprocess.TimeoutExpired as e:
            raise FunctionalityError(
                f"functionality check timed out after {self.cfg.timeout_s}s\n"
                f"command: {format_command(cmd)}\ncwd: {workdir}"
            ) from e
        except FileNotFoundError as e:
            raise FunctionalityError(
                f"functionality command not found: {cmd[0]!r} (cwd: {workdir})"
            ) from e

        self.artifacts_dir.mkdir(parents=True, exist_ok=True)
        raw = self.artifacts_dir / f"functionality_{commit[:12]}_{run_type}.txt"
        raw.write_text(f"{r.stdout}\n--- stderr ---\n{r.stderr}", encoding="utf-8")

        if r.returncode != 0:
            raise FunctionalityError(
                f"functionality command exited {r.returncode}\n"
                f"command: {format_command(cmd)}\ncwd: {workdir}\n"
                f"artifact: {raw}\n{_failure_detail(r.stdout, r.stderr)}"
            )
        try:
            metrics = _last_json_object(r.stdout)
        except ValueError as e:
            raise FunctionalityError(
                f"functionality command output is not valid JSON: {e}\n"
                f"command: {format_command(cmd)}\ncwd: {workdir}\n"
                f"artifact: {raw}\n{_failure_detail(r.stdout, r.stderr)}"
            ) from e
        if not isinstance(metrics, dict):
            raise FunctionalityError(f"functionality command output is not a JSON object\nartifact: {raw}")
        if metrics.get("status") == "error":
            detail = metrics.get("error") or metrics.get("message") or "status=error"
            raise FunctionalityError(
                f"functionality detonation reported an error: {detail}\n"
                f"command: {format_command(cmd)}\ncwd: {workdir}\nartifact: {raw}"
            )

        executed = _program_executed(metrics)
        callback: bool | None = None
        agent: dict | None = None
        if self.require_callback:
            if executed and self.client is not None:
                try:
                    agent = self.client.wait_for_new_agent(
                        before_ids or set(), timeout_s=self._callback_timeout()
                    )
                except AdaptixC2Error as e:
                    raise FunctionalityError(f"AdaptixC2 callback check failed: {e}") from e
                callback = agent is not None
            else:
                callback = False

        reason = _result_reason(metrics, executed, callback, agent, self._callback_timeout())
        ok = executed and (callback is True if self.require_callback else True)
        return FunctionalityResult(
            ok=ok,
            reason=reason,
            executed=executed,
            callback=callback,
            agent=agent,
            metrics=metrics,
            raw_path=str(raw),
        )


def _result_reason(
    metrics: dict,
    executed: bool,
    callback: bool | None,
    agent: dict | None,
    callback_timeout_s: float,
) -> str:
    if not executed:
        bits = [f"status={metrics.get('status', '?')}"]
        for key in ("detectionStage", "detectionEvidence"):
            if metrics.get(key):
                bits.append(f"{key}={metrics[key]}")
        message = metrics.get("message") or metrics.get("error")
        if message:
            bits.append(f"message={message}")
        return f"program did not execute ({', '.join(bits)})"
    if callback is False:
        return (
            "program executed, but no new AdaptixC2 beacon checked in "
            f"within {callback_timeout_s:g}s"
        )
    if callback is True:
        agent_id = agent.get("id") if isinstance(agent, dict) else None
        return f"program executed and AdaptixC2 beacon {agent_id or '?'} checked in"
    return "program executed successfully"


def _failure_detail(stdout: str, stderr: str, limit: int = 2000) -> str:
    lines = []
    for label, text in (("stdout", stdout), ("stderr", stderr)):
        text = text.strip()
        if text:
            if len(text) > limit:
                text = "..." + text[-limit:]
            lines.append(f"{label}:\n{text}")
    return "\n".join(lines)
