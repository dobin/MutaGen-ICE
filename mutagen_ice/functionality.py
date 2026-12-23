"""Optional functionality check: does the built program still execute and call back?

Detection evasions can easily break the program. When configured, the
orchestrator runs the executable through the detonation harness a second time,
dropped into a whitelisted directory (e.g. ``C:\\rededr\\data``) so the AV does
not block it before launch. A run passes when the program executed and, when a
callback integration is configured, a new callback/session was observed.

C2-specific integrations live in ``plugin/<name>/callback.py``.
"""

from __future__ import annotations

import logging
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from .callbacks import CallbackError, CallbackIntegration, create_callback
from .config import (
    DEFAULT_FUNCTIONALITY_RUNTIME_S,
    FunctionalityCheckConfig,
    derive_detonation_timeout_s,
)
from .oracle import _last_json_object
from .util import format_command

log = logging.getLogger("mutagen_ice")


class FunctionalityError(RuntimeError):
    """The functionality check could not be carried out (config/infrastructure issue)."""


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
    callback_info: dict | None = None
    metrics: dict = field(default_factory=dict)
    raw_path: str | None = None

    def to_dict(self) -> dict:
        return {
            "ok": self.ok,
            "reason": self.reason,
            "executed": self.executed,
            "callback": self.callback,
            "callback_info": self.callback_info,
            "metrics": self.metrics,
            "raw_path": self.raw_path,
        }

    @property
    def detected(self) -> bool:
        """Whether the functionality run still triggered an AV detection.

        On the baseline this means the whitelisted path is not actually
        excluded by the AV, so the program can never execute there.
        """
        m = self.metrics
        if m.get("detected") is True:
            return True
        if str(m.get("status", "")).lower() in {"virus", "malicious", "detected"}:
            return True
        alerts = m.get("alerts")
        if isinstance(alerts, list) and alerts:
            return True
        alert_count = m.get("alert_count")
        if isinstance(alert_count, (int, float)) and alert_count > 0:
            return True
        return bool(m.get("detectionStage") or m.get("detectionEvidence"))


def _program_executed(metrics: dict) -> bool:
    if metrics.get("status") == "error":
        return False
    started = metrics.get("executionStarted")
    if isinstance(started, bool):
        return started
    # Older detonate.py versions only report status.
    return metrics.get("status") == "ok"


class FunctionalityVerifier:
    """Runs a candidate in the whitelisted drop path and optionally waits for a callback."""

    def __init__(
        self,
        cfg: FunctionalityCheckConfig,
        oracle_command: list[str],
        artifacts_dir: Path,
        exe_path: str | None = None,
        client: CallbackIntegration | None = None,
    ):
        self.cfg = cfg
        self.command = (
            list(cfg.command)
            if cfg.command is not None
            else derive_functionality_command(oracle_command, cfg.droppath, cfg.runtime_s)
        )
        self.timeout_s = (
            int(cfg.timeout_s)
            if cfg.timeout_s is not None
            else derive_detonation_timeout_s(
                cfg.runtime_s, default_runtime_s=DEFAULT_FUNCTIONALITY_RUNTIME_S
            )
        )
        self.artifacts_dir = artifacts_dir
        self.exe_path = exe_path
        self.client = client
        if self.client is None and cfg.callback is not None:
            try:
                self.client = create_callback(cfg.callback)
            except ValueError as e:
                raise FunctionalityError(f"invalid callback config: {e}") from e
        self.require_callback = bool(cfg.require_callback)

    def _callback_timeout(self) -> float:
        if self.cfg.callback is not None:
            return self.cfg.callback.timeout_s
        return float(getattr(self.client, "timeout_s", 30.0))

    def _callback_label(self) -> str:
        return str(getattr(self.client, "label", "C2 callback"))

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
                    "functionality_check.require_callback is enabled but no callback plugin is configured"
                )
            try:
                before_ids = self.client.snapshot()
            except CallbackError as e:
                raise FunctionalityError(f"{self._callback_label()} snapshot failed: {e}") from e
            log.info(
                "functionality: %s has %d existing callback(s)",
                self._callback_label(), len(before_ids),
            )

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
                timeout=self.timeout_s,
            )
        except subprocess.TimeoutExpired as e:
            raise FunctionalityError(
                f"functionality check timed out after {self.timeout_s}s\n"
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
        callback_info: dict | None = None
        if self.require_callback:
            if executed and self.client is not None:
                try:
                    callback_info = self.client.wait_for_new_callback(
                        before_ids or set(), timeout_s=self._callback_timeout()
                    )
                except CallbackError as e:
                    raise FunctionalityError(f"{self._callback_label()} callback check failed: {e}") from e
                callback = callback_info is not None
            else:
                callback = False

        reason = _result_reason(
            metrics, executed, callback, callback_info,
            self._callback_timeout(), self._callback_label(),
        )
        ok = executed and (callback is True if self.require_callback else True)
        return FunctionalityResult(
            ok=ok,
            reason=reason,
            executed=executed,
            callback=callback,
            callback_info=callback_info,
            metrics=metrics,
            raw_path=str(raw),
        )


def _result_reason(
    metrics: dict,
    executed: bool,
    callback: bool | None,
    callback_info: dict | None,
    callback_timeout_s: float,
    callback_label: str,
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
            "program executed, but no new "
            f"{callback_label} checked in within {callback_timeout_s:g}s"
        )
    if callback is True:
        callback_id = None
        if isinstance(callback_info, dict):
            callback_id = callback_info.get("id")
        return f"program executed and {callback_label} {callback_id or '?'} checked in"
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
