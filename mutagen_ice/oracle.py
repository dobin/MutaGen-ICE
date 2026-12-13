from __future__ import annotations

import json
import subprocess
from dataclasses import dataclass, field
from pathlib import Path


class OracleError(RuntimeError):
    pass


@dataclass
class OracleResult:
    """Structured oracle output. `metrics` must contain runtime_ms; the rest is optional."""

    commit: str
    metrics: dict
    raw_path: str | None = None
    environment: dict = field(default_factory=dict)

    @property
    def runtime_ms(self) -> float:
        return float(self.metrics["runtime_ms"])

    @property
    def memory_peak_mb(self) -> float | None:
        v = self.metrics.get("memory_peak_mb")
        return None if v is None else float(v)

    @property
    def correctness_passed(self) -> bool:
        return bool(self.metrics.get("correctness_passed", True))


class Oracle:
    def run(self, commit: str, workdir: Path, run_type: str) -> OracleResult:
        raise NotImplementedError


class CommandOracle(Oracle):
    """Adapter for an existing oracle/VM harness exposed as a command.

    The command is executed with placeholders {workdir}, {commit}, {run_type}
    ("exploration" | "verification") substituted. It must print a JSON object
    on stdout, e.g. {"runtime_ms": 1250, "memory_peak_mb": 240,
    "correctness_passed": true, "hotspots": [...], "environment": {...}}.
    """

    def __init__(
        self, command: list[str], artifacts_dir: Path, timeout_s: int = 3600, exe_path: str | None = None
    ):
        self.command = command
        self.artifacts_dir = artifacts_dir
        self.timeout_s = timeout_s
        self.exe_path = exe_path

    def run(self, commit: str, workdir: Path, run_type: str) -> OracleResult:
        exe = str(workdir / self.exe_path) if self.exe_path else ""
        cmd = [
            a.format(workdir=str(workdir), commit=commit, run_type=run_type, exe=exe)
            for a in self.command
        ]
        try:
            r = subprocess.run(
                cmd, cwd=workdir, capture_output=True, text=True, encoding="utf-8", timeout=self.timeout_s
            )
        except subprocess.TimeoutExpired as e:
            raise OracleError(f"oracle timed out after {self.timeout_s}s") from e
        self.artifacts_dir.mkdir(parents=True, exist_ok=True)
        raw = self.artifacts_dir / f"oracle_{commit[:12]}_{run_type}.txt"
        raw.write_text(f"{r.stdout}\n--- stderr ---\n{r.stderr}", encoding="utf-8")
        if r.returncode != 0:
            raise OracleError(f"oracle exited {r.returncode}: {r.stderr.strip()[-500:]}")
        try:
            metrics = _last_json_object(r.stdout)
            float(metrics["runtime_ms"])
        except (ValueError, KeyError, TypeError) as e:
            raise OracleError(f"oracle output is not valid metrics JSON with runtime_ms: {e}") from e
        env = metrics.pop("environment", None)
        return OracleResult(
            commit=commit, metrics=metrics, raw_path=str(raw), environment=env if isinstance(env, dict) else {}
        )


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
