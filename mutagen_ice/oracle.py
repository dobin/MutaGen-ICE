from __future__ import annotations

import json
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from .threat_intel import ThreatIntel
from .util import format_command


class OracleError(RuntimeError):
    pass


@dataclass
class OracleResult:
    """Structured DetonatorAgent oracle output.

    Metrics come from `detonate.py --json`: `detected`, `alerts`, optional
    `alert_count`, with `correctness_passed` derived from `status != "error"`.
    """

    commit: str
    metrics: dict
    raw_path: str | None = None
    environment: dict = field(default_factory=dict)

    @property
    def correctness_passed(self) -> bool:
        return bool(self.metrics.get("correctness_passed", True))

    @property
    def has_alert_metrics(self) -> bool:
        return any(k in self.metrics for k in ("detected", "alerts", "alert_count"))

    @property
    def undetected(self) -> bool:
        """A conclusive no-detection measurement: the goal is already met.

        Requires an explicit ``detected: false`` (plus a passing correctness
        check and no alerts), so missing or failed measurements never count as
        success.
        """
        return (
            self.correctness_passed
            and self.has_alert_metrics
            and self.metrics.get("detected") is False
            and not self.alerts
        )

    @property
    def alerts(self) -> list[dict]:
        alerts = self.metrics.get("alerts")
        return [a for a in alerts if isinstance(a, dict)] if isinstance(alerts, list) else []

    @property
    def alert_signatures(self) -> frozenset[tuple[str, ...]]:
        """Stable identity of the returned alerts, ignoring volatile IDs/timestamps."""
        return frozenset(_alert_signature(a) for a in self.alerts)


_ALERT_IDENTITY_FIELDS = (
    ("source",),
    ("title",),
    ("severity",),
    ("category",),
    ("detectionSource", "detection_source"),
)


def _alert_signature(alert: dict) -> tuple[str, ...]:
    parts = []
    for names in _ALERT_IDENTITY_FIELDS:
        value = next((alert[n] for n in names if n in alert), "")
        parts.append("" if value is None else str(value).strip().casefold())
    return tuple(parts)


class Oracle:
    def run(self, commit: str, workdir: Path, run_type: str) -> OracleResult:
        raise NotImplementedError


class CommandOracle(Oracle):
    """Adapter for an existing oracle/VM harness exposed as a command.

    The command is executed with placeholders {workdir}, {commit}, {run_type}
    ("exploration" | "verification") and {exe} substituted. It must print one
    JSON object on stdout in DetonatorAgent's format, e.g.
    {"status": "ok", "detected": false, "alerts": [], "runtime": 10}.
    """

    def __init__(
        self,
        command: list[str],
        artifacts_dir: Path,
        timeout_s: int = 3600,
        exe_path: str | None = None,
        threat_intel: ThreatIntel | None = None,
    ):
        self.command = command
        self.artifacts_dir = artifacts_dir
        self.timeout_s = timeout_s
        self.exe_path = exe_path
        self.threat_intel = threat_intel

    def run(self, commit: str, workdir: Path, run_type: str) -> OracleResult:
        exe_path = workdir / self.exe_path if self.exe_path else None
        if exe_path is not None and not exe_path.is_file():
            raise OracleError(
                f"exe not found: {exe_path}\n"
                f"the oracle would test a missing binary; build {workdir} first "
                f"or check exe_path in config (currently {self.exe_path!r})"
            )
        exe = str(exe_path) if exe_path else ""
        cmd = [
            a.format(workdir=str(workdir), commit=commit, run_type=run_type, exe=exe)
            for a in self.command
        ]
        try:
            r = subprocess.run(
                cmd, cwd=workdir, capture_output=True, text=True, encoding="utf-8", timeout=self.timeout_s
            )
        except subprocess.TimeoutExpired as e:
            raise OracleError(
                f"oracle timed out after {self.timeout_s}s\n"
                f"command: {format_command(cmd)}\ncwd: {workdir}"
            ) from e
        except FileNotFoundError as e:
            raise OracleError(
                f"oracle command not found: {cmd[0]!r} (cwd: {workdir}); "
                f"is it on PATH or is the path in oracle_command correct?"
            ) from e
        self.artifacts_dir.mkdir(parents=True, exist_ok=True)
        raw = self.artifacts_dir / f"oracle_{commit[:12]}_{run_type}.txt"
        raw.write_text(f"{r.stdout}\n--- stderr ---\n{r.stderr}", encoding="utf-8")

        if r.returncode != 0:
            raise OracleError(
                f"oracle exited {r.returncode}\n{self._failure_context(r, cmd, workdir, raw)}"
            )
        try:
            metrics = _normalize_metrics(_last_json_object(r.stdout))
        except (ValueError, TypeError) as e:
            raise OracleError(
                f"oracle output is not valid metrics JSON: {e}\n"
                f"{self._failure_context(r, cmd, workdir, raw)}"
            ) from e
        if metrics.get("status") == "error":
            raise OracleError(
                "oracle reported status=error\n"
                f"{self._failure_context(r, cmd, workdir, raw)}"
            )
        env = metrics.pop("environment", None)
        if self.threat_intel is not None:
            alerts = metrics.get("alerts")
            if isinstance(alerts, list):
                self.threat_intel.enrich_alerts([a for a in alerts if isinstance(a, dict)])
        return OracleResult(
            commit=commit, metrics=metrics, raw_path=str(raw), environment=env if isinstance(env, dict) else {}
        )

    @staticmethod
    def _failure_context(r: subprocess.CompletedProcess, cmd: list[str], workdir: Path, raw: Path) -> str:
        """Everything needed to debug a failed oracle run, including the JSON error field."""
        lines = [
            f"command: {format_command(cmd)}",
            f"cwd: {workdir}",
            f"exit code: {r.returncode}",
            f"artifact: {raw}",
        ]
        detail = _json_error_detail(r.stdout)
        if detail:
            lines.append(f"oracle error: {detail}")
        if r.stderr.strip():
            lines.append(f"stderr:\n{_tail(r.stderr)}")
        if r.stdout.strip():
            lines.append(f"stdout:\n{_tail(r.stdout)}")
        return "\n".join(lines)


def _json_error_detail(stdout: str) -> str:
    """Extract `error`/`message`/`status` from detonate.py JSON, if it printed any."""
    try:
        obj = _last_json_object(stdout)
    except ValueError:
        return ""
    found = [str(obj[k]) for k in ("error", "message") if obj.get(k)]
    if not found and obj.get("status"):
        found.append(f"status={obj['status']}")
    return "; ".join(found)


def _tail(text: str, limit: int = 2000) -> str:
    text = text.strip()
    return text if len(text) <= limit else "..." + text[-limit:]


def _normalize_metrics(metrics: dict) -> dict:
    """Validate DetonatorAgent metrics and fill in the detection defaults.

    `detected` or `alerts` is required; `alert_count` and `correctness_passed`
    are derived when missing. A detection (`status: "virus"`) is a valid
    measurement, so only `status: "error"` fails correctness.
    """
    if not any(k in metrics for k in ("detected", "alerts", "alert_count")):
        raise ValueError("expected detection metrics (detected/alerts/alert_count)")
    alerts = metrics.get("alerts")
    if "alert_count" not in metrics:
        metrics["alert_count"] = len(alerts) if isinstance(alerts, list) else 0
    if "correctness_passed" not in metrics and "status" in metrics:
        metrics["correctness_passed"] = metrics["status"] != "error"
    return metrics


def _last_json_object(text: str) -> dict:
    dec = json.JSONDecoder()
    found = None
    i = text.find("{")
    while i != -1:
        try:
            obj, end = dec.raw_decode(text, i)
            if isinstance(obj, dict):
                found = obj
            i = text.find("{", end)
        except ValueError:
            i = text.find("{", i + 1)
    if found is None:
        raise ValueError("no JSON object found")
    return found
