"""C2 scenarios against the last completed ``run`` result.

The optimisation loop records an immutable snapshot of its final accepted best
commit. ``c2_scenarios`` runs after a completed ``run`` and pins the
latest snapshot: it builds that commit in a separate worktree, launches the
beacon through the whitelisted functionality path, waits for a callback, then
executes the configured C2 agent commands / local helper commands against the
active agent. Each scenario is recorded independently and never changes the
project's best commit.
"""

from __future__ import annotations

import json
import logging
import re
import signal
import subprocess
import time
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Callable

from .callbacks import CallbackError, CallbackIntegration, create_callback
from .config import (
    Config,
    C2Scenario,
    C2ScenariosConfig,
    snapshot_config,
)
from .db import Database
from .functionality import (
    FunctionalityError,
    _failure_detail,
    derive_functionality_command,
)
from .gitmgr import GitManager
from .opencode import OpenCodeDriver
from .oracle import Oracle, OracleResult, _json_error_detail, _last_json_object
from .report import detection_summary
from .threat_intel import ThreatIntel
from .util import format_command

log = logging.getLogger("mutagen_ice")

# The detonation harness (and, for API backends, its server-side absorber)
# owns the real duration. This is only a last-resort guard against a hung
# local process; it must not be tied to runtime_s because cloud absorbers can
# take many minutes after the execution window has finished.
DETONATION_HANG_GUARD_S = 3600
DEFAULT_CALLBACK_TIMEOUT_S = 30.0
PROGRESS_LOG_INTERVAL_S = 5.0


class ScenarioError(RuntimeError):
    """The scenario run could not be carried out."""


@dataclass
class ScenarioResult:
    name: str
    ok: bool
    reason: str
    steps: list[dict]
    duration_s: float
    callback_id: str | None = None
    raw_path: str | None = None
    execution_ok: bool | None = None
    execution_reason: str | None = None
    detected: bool | None = None
    undetected: bool | None = None
    alerts: list[dict] = field(default_factory=list)
    alert_count: int | None = None

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "ok": self.ok,
            "reason": self.reason,
            "execution_ok": self.execution_ok,
            "execution_reason": self.execution_reason,
            "detected": self.detected,
            "undetected": self.undetected,
            "alerts": self.alerts,
            "alert_count": self.alert_count,
            "steps": self.steps,
            "duration_s": self.duration_s,
            "callback_id": self.callback_id,
            "raw_path": self.raw_path,
        }


def _truncate(text: str, limit: int = 8000) -> str:
    if len(text) <= limit:
        return text
    half = limit // 2
    omitted = len(text) - limit
    return f"{text[:half]}\n... [{omitted} chars omitted] ...\n{text[-half:]}"


def _single_line_preview(text: str, limit: int = 200) -> str:
    flat = " ".join(str(text).split())
    if len(flat) <= limit:
        return flat
    return f"{flat[: limit - 3]}..."


def _normalize_agent_response(response) -> tuple[bool, str, dict]:
    if response is None:
        return True, "", {}
    if isinstance(response, str):
        return True, response, {}
    if isinstance(response, dict):
        ok = bool(response.get("ok", True))
        parts: list[str] = []
        for key in ("output", "text", "message", "stdout"):
            value = response.get(key)
            if value is None or value == "":
                continue
            if isinstance(value, str):
                parts.append(value)
            else:
                parts.append(json.dumps(value, default=str))
        text = "\n".join(parts)
        if not text:
            text = json.dumps(response, default=str)
        return ok, text, response
    return True, str(response), {"value": response}


class ScenarioRunner:
    """Launch one beacon and drive the configured scenarios against its callback."""

    def __init__(
        self,
        cfg: C2ScenariosConfig,
        oracle_command: list[str],
        artifacts_dir: Path,
        exe_path: str | None = None,
        client: CallbackIntegration | None = None,
        threat_intel: ThreatIntel | None = None,
    ):
        self.cfg = cfg
        self.threat_intel = threat_intel
        self.command = (
            list(cfg.command)
            if cfg.command is not None
            else derive_functionality_command(
                oracle_command, cfg.droppath, cfg.runtime_s, keep_wait_absorber=True
            )
        )
        self.artifacts_dir = artifacts_dir
        self.exe_path = exe_path
        self.client = client
        if self.client is None and cfg.callback is not None:
            try:
                self.client = create_callback(cfg.callback)
            except ValueError as e:
                raise ScenarioError(f"invalid callback config: {e}") from e
        if self.client is None:
            raise ScenarioError("c2_scenarios requires a callback plugin")
        self.detonation_timeout_s = DETONATION_HANG_GUARD_S
        if cfg.callback is not None:
            self.callback_timeout_s = float(cfg.callback.timeout_s)
        else:
            self.callback_timeout_s = float(
                getattr(self.client, "timeout_s", DEFAULT_CALLBACK_TIMEOUT_S)
            )

    def _callback_label(self) -> str:
        return str(getattr(self.client, "label", "C2 callback"))

    @staticmethod
    def _details_suffix(details: dict) -> str:
        keys = ("job_id", "dispatched", "pid", "target", "verb")
        parts = [
            f"{key}={details[key]}"
            for key in keys
            if details.get(key) not in (None, "", False)
        ]
        return f" ({', '.join(parts)})" if parts else ""

    def _format_command(self, command: list[str], *, workdir: Path, commit: str, exe: str) -> list[str]:
        try:
            return [
                arg.format(
                    workdir=str(workdir),
                    commit=commit,
                    run_type="c2_scenarios",
                    exe=exe,
                    droppath=self.cfg.droppath or "",
                )
                for arg in command
            ]
        except (KeyError, ValueError) as e:
            raise ScenarioError(
                f"invalid c2_scenarios command placeholder: {e}"
            ) from e

    def _run_scenario(
        self,
        index: int,
        scenario: C2Scenario,
        *,
        callback_id: str,
        artifacts_dir: Path | None = None,
    ) -> ScenarioResult:
        start = time.monotonic()
        steps: list[dict] = []
        full_outputs: list[str] = []

        total_commands = len(scenario.commands)
        for command_index, command in enumerate(scenario.commands, 1):
            step = {"kind": "agent_command", "command": command, "ok": False}
            log.info(
                "scenario %s: sending command %d/%d to %s (timeout %gs, "
                "wait_for_result=%s): %s",
                scenario.name,
                command_index,
                total_commands,
                callback_id or "?",
                scenario.timeout_s,
                scenario.wait_for_result,
                _single_line_preview(command),
            )
            command_started = time.monotonic()
            try:
                response = self.client.execute_command(
                    callback_id,
                    command,
                    timeout_s=scenario.timeout_s,
                    wait_for_result=scenario.wait_for_result,
                )
                ok, output, details = _normalize_agent_response(response)
                full_outputs.append(output)
                step.update({
                    "ok": ok,
                    "output": _truncate(output),
                    "details": details,
                })
                elapsed = time.monotonic() - command_started
                if not scenario.wait_for_result or details.get("dispatched"):
                    log.info(
                        "scenario %s: command %d/%d dispatched in %.1fs%s",
                        scenario.name,
                        command_index,
                        total_commands,
                        elapsed,
                        self._details_suffix(details),
                    )
                else:
                    level = logging.INFO if ok else logging.WARNING
                    log.log(
                        level,
                        "scenario %s: command %d/%d result received in %.1fs: "
                        "ok=%s, %d char(s)%s%s",
                        scenario.name,
                        command_index,
                        total_commands,
                        elapsed,
                        ok,
                        len(output),
                        self._details_suffix(details),
                        f", output={_single_line_preview(output)!r}" if output else "",
                    )
                if not ok:
                    step["reason"] = (
                        f"agent command failed: "
                        f"{details.get('message') or details.get('error') or 'plugin reported failure'}"
                    )
            except (CallbackError, FunctionalityError, RuntimeError, OSError, TimeoutError) as e:
                log.warning(
                    "scenario %s: command %d/%d failed after %.1fs: %s",
                    scenario.name,
                    command_index,
                    total_commands,
                    time.monotonic() - command_started,
                    e,
                )
                step["reason"] = f"agent command failed: {e}"
                step["output"] = ""
                full_outputs.append("")
            steps.append(step)
            if not step["ok"]:
                break

        # Expectations are checked against the complete command output; the
        # step artifact only stores a head/tail preview.
        combined = "\n".join(full_outputs)
        reason = "passed"
        ok = all(step["ok"] for step in steps) and bool(steps)
        if not steps:
            ok = False
            reason = "no commands were run"
        elif not ok:
            failed = next((step for step in steps if not step["ok"]), steps[-1])
            reason = str(failed.get("reason") or "command failed")
        else:
            missing = [needle for needle in scenario.expect_contains if needle not in combined]
            if missing:
                ok = False
                reason = f"expected output to contain: {', '.join(repr(m) for m in missing)}"
            elif scenario.expect_regex is not None and re.search(scenario.expect_regex, combined) is None:
                ok = False
                reason = f"output did not match regex {scenario.expect_regex!r}"

        duration = time.monotonic() - start
        result = ScenarioResult(
            name=scenario.name,
            ok=ok,
            reason=reason,
            steps=steps,
            duration_s=duration,
            callback_id=callback_id,
        )
        self._write_scenario_artifact(index, result, artifacts_dir)
        return result

    def _write_scenario_artifact(
        self, index: int, result: ScenarioResult, artifacts_dir: Path | None = None
    ) -> None:
        out_dir = artifacts_dir or self.artifacts_dir
        out_dir.mkdir(parents=True, exist_ok=True)
        safe = re.sub(r"[^A-Za-z0-9_.-]+", "_", result.name) or "scenario"
        path = out_dir / f"scenario-{index + 1:02d}-{safe}.json"
        result.raw_path = str(path)
        path.write_text(json.dumps(result.to_dict(), indent=2), encoding="utf-8")

    def run(
        self,
        commit: str,
        workdir: Path,
        scenarios: list[C2Scenario],
        on_result: Callable[[int, C2Scenario, ScenarioResult], None] | None = None,
        artifacts_dir: Path | None = None,
    ) -> dict:
        out_dir = Path(artifacts_dir) if artifacts_dir is not None else self.artifacts_dir
        exe_path = workdir / self.exe_path if self.exe_path else None
        if exe_path is not None and not exe_path.is_file():
            raise ScenarioError(
                f"exe not found: {exe_path} (check exe_path in config: {self.exe_path!r})"
            )
        exe = str(exe_path) if exe_path else ""

        try:
            before_ids = self.client.snapshot()
        except CallbackError as e:
            raise ScenarioError(
                f"{self._callback_label()} snapshot failed: {e}"
            ) from e
        log.info(
            "scenarios: %s connection OK: %d existing callback(s)",
            self._callback_label(), len(before_ids),
        )

        cmd = self._format_command(self.command, workdir=workdir, commit=commit, exe=exe)
        out_dir.mkdir(parents=True, exist_ok=True)
        raw = out_dir / "detonation.txt"
        log_path = out_dir / "detonation.log"

        log.info("scenarios: launching %s ...", commit[:10])
        log.info("scenarios: detonation command: %s", format_command(cmd))
        log.info("scenarios: artifacts: %s", out_dir)
        callback_info: dict | None = None
        results: list[ScenarioResult] = []
        launch_started = time.monotonic()
        deadline = launch_started + self.detonation_timeout_s
        callback_deadline = min(
            deadline, launch_started + self.callback_timeout_s
        )
        log.info(
            "scenarios: waiting up to %gs for a new %s ...",
            max(callback_deadline - launch_started, 0.0),
            self._callback_label(),
        )
        with log_path.open("w", encoding="utf-8") as log_file:
            try:
                proc = subprocess.Popen(
                    cmd,
                    cwd=workdir,
                    stdout=log_file,
                    stderr=subprocess.STDOUT,
                    text=True,
                )
            except FileNotFoundError as e:
                raise ScenarioError(
                    f"scenarios command not found: {cmd[0]!r} (cwd: {workdir})"
                ) from e
            except OSError as e:
                raise ScenarioError(
                    f"failed to start scenarios command: {e}"
                ) from e

            try:
                try:
                    callback_info = self._wait_for_callback(proc, before_ids, callback_deadline)
                except CallbackError as e:
                    raise ScenarioError(
                        f"{self._callback_label()} callback check failed: {e}"
                    ) from e

                if callback_info is None:
                    self._finalize_artifact(log_path, raw)
                    if proc.poll() is not None:
                        detail = self._detonation_detail(raw)
                        suffix = f"\n{detail}" if detail else ""
                        raise ScenarioError(
                            f"detonation command exited {proc.returncode} before a new "
                            f"{self._callback_label()} appeared (artifact: {raw}){suffix}"
                        )
                    self._stop_process(proc, graceful=True)
                    self._finalize_artifact(log_path, raw)
                    detail = self._detonation_detail(raw)
                    suffix = f"\n{detail}" if detail else ""
                    raise ScenarioError(
                        "program did not produce a new "
                        f"{self._callback_label()} within {self.callback_timeout_s:g}s "
                        f"(artifact: {raw}){suffix}"
                    )
                callback_id = str(callback_info.get("id", ""))
                log.info(
                    "scenarios: new %s %s is active; running %d scenario(s)",
                    self._callback_label(), callback_id or "?", len(scenarios),
                )

                for index, scenario in enumerate(scenarios):
                    log.info("scenario %s: %s", scenario.name, scenario.description or "(no description)")
                    result = self._run_scenario(
                        index,
                        scenario,
                        callback_id=callback_id,
                        artifacts_dir=out_dir,
                    )
                    results.append(result)

                log.info(
                    "scenarios: all scenario command(s) finished; waiting for detonation "
                    "result (artifact: %s)",
                    raw,
                )
                detonation_error = self._wait_detonation(proc, log_path, raw, deadline)
                detonation = self._parse_detonation(raw, log_path)
                if detonation_error is None and isinstance(detonation, dict):
                    if detonation.get("status") == "error":
                        detonation_error = str(
                            detonation.get("error") or detonation.get("message") or "status=error"
                        )
                    elif detonation.get("executionStarted") is False:
                        detonation_error = "program did not execute"
                elif detonation_error is None and detonation is None:
                    detonation_error = (
                        f"detonation command output is not valid JSON (artifact: {raw})"
                    )
                if detonation_error:
                    log.warning("scenarios: detonation error: %s", detonation_error)

                alerts: list[dict] = []
                alert_count = 0
                detected = False
                undetected: bool | None = False
                if isinstance(detonation, dict):
                    raw_alerts = detonation.get("alerts")
                    if isinstance(raw_alerts, list):
                        alerts = [a for a in raw_alerts if isinstance(a, dict)]
                    alert_count = len(alerts)
                    count_raw = detonation.get("alert_count")
                    if isinstance(count_raw, (int, float)) and int(count_raw) > alert_count:
                        alert_count = int(count_raw)
                    if alerts and self.threat_intel is not None:
                        self.threat_intel.enrich_alerts(alerts)
                    detected = bool(detonation.get("detected")) or alert_count > 0
                    undetected = (
                        detonation_error is None
                        and detonation.get("detected") is False
                        and not detected
                    )
                    log.info(
                        "scenarios: detonation result: status=%s detected=%s alert_count=%d",
                        detonation.get("status", "?"),
                        detected,
                        alert_count,
                    )

                # Detection is only known after the detonation harness has
                # observed the full runtime window. Command success is a
                # precondition; an EDR alert still fails the scenario.
                for index, result in enumerate(results):
                    result.execution_ok = result.ok
                    result.execution_reason = result.reason
                    result.detected = detected if isinstance(detonation, dict) else None
                    result.undetected = undetected
                    result.alerts = alerts
                    result.alert_count = alert_count
                    if result.ok and isinstance(detonation, dict) and detected:
                        result.ok = False
                        result.reason = (
                            "commands succeeded, but EDR detected the execution: "
                            f"{detection_summary(detonation)}"
                        )
                    self._write_scenario_artifact(index, result, out_dir)
                    log.info(
                        "scenario %s: %s (%s)",
                        result.name, "PASS" if result.ok else "FAIL", result.reason,
                    )
                    if on_result is not None:
                        on_result(index, scenarios[index], result)
            except KeyboardInterrupt:
                log.warning(
                    "scenarios: interrupted by user (Ctrl-C); stopping detonation harness ..."
                )
                raise
            finally:
                # Always let the detonation harness shut down (and release its
                # lock / kill the remote process) even if a later step failed.
                if proc.poll() is None:
                    self._stop_process(proc, graceful=True)
                self._finalize_artifact(log_path, raw)

        summary = {
            "commit": commit,
            "callback": callback_info,
            "scenarios": [result.to_dict() for result in results],
            "detonation": detonation,
            "detonation_error": detonation_error,
            "detected": detected,
            "undetected": undetected,
            "alerts": alerts,
            "alert_count": alert_count,
            "detonation_artifact": str(raw),
            "detonation_log": str(log_path),
            "passed": sum(1 for r in results if r.ok),
            "failed": sum(1 for r in results if not r.ok),
        }
        if detonation_error:
            summary["ok"] = False
            summary["error"] = detonation_error
        elif detected:
            summary["ok"] = False
            summary["error"] = (
                "EDR detected the scenario execution: "
                f"{detection_summary(detonation)}"
            )
        else:
            summary["ok"] = all(result.ok for result in results)
        return summary

    def _wait_for_callback(
        self, proc: subprocess.Popen, before_ids: set[str], deadline: float
    ) -> dict | None:
        """Wait for a callback while also noticing an early detonation failure."""
        poll = float(getattr(self.client, "poll_interval_s", 0.5))
        started = time.monotonic()
        next_progress = started + PROGRESS_LOG_INTERVAL_S
        while True:
            if proc.poll() is not None:
                return None
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None
            step = min(max(poll, 0.05), 1.0, remaining)
            call_started = time.monotonic()
            callback = self.client.wait_for_new_callback(before_ids, timeout_s=step)
            if callback is not None:
                return callback
            # A plugin implementation may return early; avoid a busy loop.
            spent = time.monotonic() - call_started
            if spent < step:
                remaining = deadline - time.monotonic()
                if remaining > 0:
                    time.sleep(min(step - spent, remaining))
            now = time.monotonic()
            if now >= next_progress and deadline - now > 0:
                log.info(
                    "scenarios: still waiting for a new %s (%.0fs elapsed)",
                    self._callback_label(),
                    now - started,
                )
                next_progress = now + PROGRESS_LOG_INTERVAL_S

    def _finalize_artifact(self, log_path: Path, raw: Path) -> None:
        if log_path.exists():
            raw.write_text(log_path.read_text(encoding="utf-8", errors="replace"), encoding="utf-8")

    @staticmethod
    def _detonation_detail(raw: Path) -> str:
        if not raw.exists():
            return ""
        text = raw.read_text(encoding="utf-8", errors="replace")
        return _json_error_detail(text) or _failure_detail(text, "")

    def _stop_process(self, proc: subprocess.Popen, *, graceful: bool = False) -> None:
        if proc.poll() is not None:
            return
        if graceful:
            # SIGINT lets a cooperative detonation harness run its finally
            # block (kill remote process, release lock) instead of leaking it.
            try:
                proc.send_signal(signal.SIGINT)
                proc.wait(timeout=5)
                return
            except (OSError, ValueError, subprocess.TimeoutExpired):
                pass
        try:
            proc.terminate()
            proc.wait(timeout=5)
        except Exception:
            try:
                proc.kill()
                proc.wait(timeout=5)
            except Exception:
                pass

    @staticmethod
    def _log_tail_line(path: Path, limit: int = 200) -> str:
        try:
            with path.open("rb") as f:
                f.seek(0, 2)
                size = f.tell()
                f.seek(max(size - 4096, 0))
                text = f.read().decode("utf-8", errors="replace")
        except OSError:
            return ""
        lines = [line.strip() for line in text.splitlines() if line.strip()]
        return _single_line_preview(lines[-1], limit) if lines else ""

    def _wait_detonation(
        self, proc: subprocess.Popen, log_path: Path, raw: Path, deadline: float
    ) -> str | None:
        started = time.monotonic()
        next_progress = started + PROGRESS_LOG_INTERVAL_S
        while True:
            if proc.poll() is not None:
                returncode = proc.returncode
                break
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                self._stop_process(proc, graceful=True)
                self._finalize_artifact(log_path, raw)
                return (
                    f"detonation command timed out after {self.detonation_timeout_s}s "
                    f"(artifact: {raw})"
                )
            try:
                returncode = proc.wait(
                    timeout=min(remaining, PROGRESS_LOG_INTERVAL_S)
                )
                break
            except subprocess.TimeoutExpired:
                now = time.monotonic()
                if now >= next_progress:
                    tail = self._log_tail_line(log_path)
                    log.info(
                        "scenarios: waiting for detonation to finish "
                        "(%.0fs elapsed)%s",
                        now - started,
                        f": {tail}" if tail else "",
                    )
                    next_progress = now + PROGRESS_LOG_INTERVAL_S
        elapsed = time.monotonic() - started
        log.info(
            "scenarios: detonation command finished with exit code %d after %.1fs",
            returncode,
            elapsed,
        )
        self._finalize_artifact(log_path, raw)
        if returncode != 0:
            text = raw.read_text(encoding="utf-8", errors="replace") if raw.exists() else ""
            return (
                f"detonation command exited {returncode}\n"
                f"artifact: {raw}\n{_failure_detail(text, '')}"
            )
        return None

    def _parse_detonation(self, raw: Path, log_path: Path) -> dict | None:
        path = raw if raw.exists() else log_path
        if not path.exists():
            return None
        text = path.read_text(encoding="utf-8", errors="replace")
        try:
            metrics = _last_json_object(text)
        except ValueError:
            return None
        return metrics


def _scenario_definitions(scenarios: list[C2Scenario]) -> list[dict]:
    return [
        {
            "name": scenario.name,
            "description": scenario.description,
            "commands": list(scenario.commands),
            "expect_contains": list(scenario.expect_contains),
            "expect_regex": scenario.expect_regex,
            "timeout_s": scenario.timeout_s,
        }
        for scenario in scenarios
    ]


def _scenario_oracle_result(commit: str, summary: dict) -> OracleResult:
    """Turn a ScenarioRunner summary into the OracleResult consumed by evaluate()."""
    metrics = dict(summary.get("detonation") or {})
    if summary.get("detonation_error"):
        metrics["status"] = "error"
        metrics["error"] = str(summary.get("detonation_error"))
        metrics["correctness_passed"] = False
    else:
        metrics.setdefault("detected", bool(summary.get("detected")))
        metrics.setdefault("alerts", list(summary.get("alerts") or []))
        metrics.setdefault(
            "alert_count",
            summary.get("alert_count", len(metrics.get("alerts") or [])),
        )
        metrics.setdefault(
            "correctness_passed", metrics.get("status") != "error"
        )
    return OracleResult(
        commit=commit,
        metrics=metrics,
        raw_path=summary.get("detonation_artifact"),
    )


def _scenario_execution_ok(summary: dict) -> tuple[bool, str]:
    results = summary.get("scenarios") or []
    if not results:
        return False, "no scenario result recorded"
    failures = [
        str(result.get("execution_reason") or result.get("reason") or "failed")
        for result in results
        if not result.get("execution_ok")
    ]
    if failures:
        return False, "; ".join(failures)
    return True, ""


def _build_and_test(cfg: Config, workdir: Path):
    from .orchestrator import run_step

    build = run_step(cfg.build_command, workdir, cfg.step_timeout_s, msvc=cfg.msvc)
    if build.ok and cfg.exe_path and not (workdir / cfg.exe_path).is_file():
        build = type(build)(
            False,
            f"build succeeded but exe not produced: {cfg.exe_path}",
            build.duration_s,
        )
    if not build.ok:
        return build, type(build)(False, "(skipped: build failed)")
    tests = run_step(cfg.test_command, workdir, cfg.step_timeout_s, msvc=cfg.msvc)
    return build, tests


class ScenarioOracle(Oracle):
    """Expose a C2 scenario run through the normal Oracle interface.

    ``Orchestrator`` can then drive the exact same optimization loop as ``run``:
    each candidate is executed through the configured C2 scenario(s), and its
    detonation metrics are evaluated like any other oracle result. Scenario
    command failures mark the measurement as failed so the candidate is
    rejected rather than accepted for merely avoiding EDR alerts.
    """

    def __init__(
        self,
        runner: ScenarioRunner,
        scenarios: list[C2Scenario],
        artifacts_dir: Path,
        baseline_summaries: dict[str, dict] | None = None,
    ):
        self.runner = runner
        self.scenarios = list(scenarios)
        self.artifacts_dir = artifacts_dir
        self.summaries: dict[str, dict] = dict(baseline_summaries or {})
        self._run_no = 0

    def run(self, commit: str, workdir: Path, run_type: str) -> OracleResult:
        self._run_no += 1
        out_dir = self.artifacts_dir / f"iteration-{self._run_no:04d}"
        try:
            summary = self.runner.run(
                commit, workdir, self.scenarios, artifacts_dir=out_dir
            )
        except (ScenarioError, FunctionalityError) as e:
            out_dir.mkdir(parents=True, exist_ok=True)
            (out_dir / "error.txt").write_text(str(e), encoding="utf-8")
            metrics = {
                "status": "error",
                "error": str(e),
                "detected": False,
                "alerts": [],
                "correctness_passed": False,
            }
            return OracleResult(commit, metrics, raw_path=str(out_dir / "error.txt"))

        self.summaries[commit] = summary
        result = _scenario_oracle_result(commit, summary)
        commands_ok, commands_reason = _scenario_execution_ok(summary)
        if not commands_ok:
            metrics = dict(result.metrics)
            metrics["status"] = "error"
            metrics["error"] = f"scenario command failed: {commands_reason}"
            metrics["correctness_passed"] = False
            return OracleResult(commit, metrics, raw_path=result.raw_path)
        return result


def _scenario_error_summary(
    db: Database,
    scenario_run_id: int,
    inv_dir: Path,
    snapshot: dict,
    commit: str,
    reason: str,
) -> dict:
    summary = {
        "scenario_run_id": scenario_run_id,
        "snapshot_id": snapshot.get("id"),
        "seed_commit": commit,
        "commit": commit,
        "status": "error",
        "ok": False,
        "error": reason,
        "scenarios": [],
    }
    inv_dir.mkdir(parents=True, exist_ok=True)
    (inv_dir / "summary.json").write_text(
        json.dumps(summary, indent=2), encoding="utf-8"
    )
    db.finish_scenario_run(scenario_run_id, "error", summary)
    return summary


def _effective_config(cfg: Config, snapshot: dict) -> Config:
    meta = snapshot.get("config") or {}
    if not isinstance(meta, dict):
        return cfg
    updates = {}
    for key in (
        "base_ref", "build_command", "test_command", "oracle_command",
        "oracle_runtime_s", "exe_path", "msvc",
    ):
        if key in meta and meta[key] is not None:
            updates[key] = meta[key]
    return replace(cfg, **updates) if updates else cfg


def _resolve_run_snapshot(cfg: Config, db: Database, snapshot: dict | None) -> dict | None:
    if snapshot is not None:
        return snapshot
    snapshot = db.latest_run_snapshot(cfg.project_id)
    if snapshot is not None:
        return snapshot
    # Legacy projects created before run snapshots exist still have the last
    # accepted best commit in the projects table. Import it once as an
    # immutable snapshot so existing projects can run scenarios without redoing
    # the optimization loop.
    project = db.project(cfg.project_id)
    if not project or not project.get("best_commit"):
        return None
    meta = snapshot_config(cfg)
    meta["legacy_backfill"] = True
    if project.get("updated_at"):
        meta["legacy_project_updated_at"] = project["updated_at"]
    snapshot_id = db.record_run_snapshot(
        cfg.project_id, str(project["best_commit"]), meta
    )
    snapshot = db.run_snapshot(snapshot_id)
    log.warning(
        "project %s has no completed run snapshot; imported legacy best commit %s "
        "as snapshot %d",
        cfg.project_id, str(project["best_commit"])[:10], snapshot_id,
    )
    return snapshot


def run_scenarios(
    cfg: Config,
    db: Database,
    git: GitManager,
    selected_scenarios: list[str] | None = None,
    snapshot: dict | None = None,
    *,
    agent=None,
    threat_intel: ThreatIntel | None = None,
    max_iterations: int | None = None,
) -> dict:
    """Run configured C2 scenarios against the latest completed run.

    If the baseline scenario triggers EDR alerts, the same analyst/implementer
    loop as ``run`` is used to improve the code for the selected scenario(s)
    until the execution is undetected or the iteration budget is exhausted.
    """
    scenarios_cfg = cfg.c2_scenarios
    if scenarios_cfg is None or not scenarios_cfg.enabled:
        raise ScenarioError(
            "no c2_scenarios are configured (add an enabled 'c2_scenarios' section)"
        )
    snapshot = _resolve_run_snapshot(cfg, db, snapshot)
    if snapshot is None:
        raise ScenarioError(
            f"no completed run result for project {cfg.project_id!r}; "
            "run the optimization loop first (`run <config>`)"
        )
    scenarios = list(scenarios_cfg.scenarios)
    if selected_scenarios:
        wanted = set(selected_scenarios)
        available = {s.name for s in scenarios}
        unknown = sorted(wanted - available)
        if unknown:
            raise ScenarioError(
                f"unknown scenario(s): {', '.join(unknown)}; "
                f"available: {', '.join(sorted(available))}"
            )
        scenarios = [s for s in scenarios if s.name in wanted]
    if not scenarios:
        raise ScenarioError("no scenarios selected")

    seed_commit = str(snapshot["commit_sha"])
    effective = _effective_config(cfg, snapshot)
    scenario_run_id = db.create_scenario_run(
        cfg.project_id, int(snapshot["id"]), seed_commit
    )
    inv_dir = cfg.artifacts_dir / f"scenario-run-{scenario_run_id:04d}"
    inv_dir.mkdir(parents=True, exist_ok=True)
    log.info(
        "scenario run %d: snapshot %s, commit %s (%d scenario(s))",
        scenario_run_id, snapshot.get("id"), seed_commit[:10], len(scenarios),
    )

    client: CallbackIntegration | None = None
    best_commit = seed_commit
    best_summary: dict = {}
    experiment_ids: list[int] = []
    before_ids: set[int] = set()
    results_recorded = False
    try:
        wt = git.checkout_worktree("scenarios", seed_commit)
        build, tests_step = _build_and_test(effective, wt)
        if not build.ok or not tests_step.ok:
            if not build.ok:
                reason = f"build failed for {seed_commit[:10]}: {build.output}"
            else:
                reason = f"test_command failed for {seed_commit[:10]}: {tests_step.output}"
            return _scenario_error_summary(
                db, scenario_run_id, inv_dir, snapshot, seed_commit, reason
            )

        try:
            client = create_callback(scenarios_cfg.callback) if scenarios_cfg.callback else None
        except ValueError as e:
            raise ScenarioError(f"invalid callback config: {e}") from e
        runner = ScenarioRunner(
            scenarios_cfg,
            effective.oracle_command,
            inv_dir,
            effective.exe_path,
            client=client,
            threat_intel=threat_intel,
        )
        client = runner.client

        try:
            runner_summary = runner.run(seed_commit, wt, scenarios)
        except (ScenarioError, FunctionalityError) as e:
            return _scenario_error_summary(
                db, scenario_run_id, inv_dir, snapshot, seed_commit, str(e)
            )

        best_summary = runner_summary
        if runner_summary.get("detected"):
            from .orchestrator import Orchestrator

            limit = max_iterations
            if limit is None:
                limit = (
                    scenarios_cfg.max_iterations
                    if scenarios_cfg.max_iterations is not None
                    else cfg.max_iterations
                )
            if agent is None:
                agent = OpenCodeDriver(
                    effective.agent_timeout_s,
                    effective.opencode_model,
                    work_dir=effective.work_dir,
                    artifacts_dir=effective.artifacts_dir,
                )
            oracle = ScenarioOracle(
                runner, scenarios, inv_dir, {seed_commit: runner_summary}
            )
            scenario_cfg = replace(effective, functionality_check=None)
            before_ids = {
                row["id"] for row in db.experiment_records(cfg.project_id)
            }
            best_commit = Orchestrator(
                scenario_cfg,
                db,
                git,
                oracle,
                agent,
                worktree_name="scenarios",
                update_best=False,
                record_snapshot=False,
                context_extra={
                    "task": "c2_scenario",
                    "scenarios": _scenario_definitions(scenarios),
                },
            ).run(
                limit,
                start_commit=seed_commit,
                baseline=_scenario_oracle_result(seed_commit, runner_summary),
            )
            best_summary = oracle.summaries.get(best_commit, runner_summary)
            experiment_ids = [
                row["id"]
                for row in db.experiment_records(cfg.project_id)
                if row["id"] not in before_ids
            ]

        summary = {
            **best_summary,
            "scenario_run_id": scenario_run_id,
            "snapshot_id": snapshot.get("id"),
            "seed_commit": seed_commit,
            "commit": best_commit,
            "optimized": best_commit != seed_commit,
            "experiment_ids": experiment_ids,
        }
        status = "passed" if summary.get("ok") and summary.get("failed", 0) == 0 else "failed"
        summary["status"] = status
        for index, result in enumerate(summary.get("scenarios") or []):
            if not isinstance(result, dict):
                continue
            name = str(
                result.get("name")
                or (scenarios[index].name if index < len(scenarios) else f"scenario-{index + 1}")
            )
            db.record_scenario_result(
                scenario_run_id,
                name,
                index,
                "passed" if result.get("ok") else "failed",
                str(result.get("reason") or ""),
                result,
                float(result.get("duration_s") or 0.0),
            )
        results_recorded = True
        (inv_dir / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
        db.finish_scenario_run(
            scenario_run_id, status, summary, commit_sha=best_commit
        )
        return summary
    except KeyboardInterrupt:
        log.warning(
            "scenario run %d interrupted by user (Ctrl-C); recording partial result",
            scenario_run_id,
        )
        if before_ids:
            experiment_ids = [
                row["id"]
                for row in db.experiment_records(cfg.project_id)
                if row["id"] not in before_ids
            ]
        summary = {
            **best_summary,
            "scenario_run_id": scenario_run_id,
            "snapshot_id": snapshot.get("id"),
            "seed_commit": seed_commit,
            "commit": best_commit,
            "optimized": best_commit != seed_commit,
            "experiment_ids": experiment_ids,
            "status": "interrupted",
            "ok": False,
            "error": "interrupted by user (Ctrl-C)",
        }
        if not results_recorded:
            for index, result in enumerate(summary.get("scenarios") or []):
                if not isinstance(result, dict):
                    continue
                name = str(
                    result.get("name")
                    or (
                        scenarios[index].name
                        if index < len(scenarios)
                        else f"scenario-{index + 1}"
                    )
                )
                db.record_scenario_result(
                    scenario_run_id,
                    name,
                    index,
                    "passed" if result.get("ok") else "failed",
                    str(result.get("reason") or "interrupted by user (Ctrl-C)"),
                    result,
                    float(result.get("duration_s") or 0.0),
                )
        (inv_dir / "summary.json").write_text(
            json.dumps(summary, indent=2), encoding="utf-8"
        )
        db.finish_scenario_run(
            scenario_run_id, "interrupted", summary, commit_sha=best_commit
        )
        raise
    finally:
        if client is not None:
            close = getattr(client, "close", None)
            if callable(close):
                try:
                    close()
                except Exception:
                    pass


__all__ = [
    "ScenarioError",
    "ScenarioOracle",
    "ScenarioResult",
    "ScenarioRunner",
    "run_scenarios",
]
