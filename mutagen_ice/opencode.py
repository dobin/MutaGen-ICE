from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

from .oracle import _last_json_object

AGENTS_ROOT = Path(__file__).resolve().parent.parent  # contains agents/


class AgentError(RuntimeError):
    pass


class OpenCodeDriver:
    """Thin wrapper over `opencode run` (non-interactive)."""

    def __init__(self, timeout_s: int = 1800, model: str | None = None, executable: str = "opencode"):
        self.timeout_s = timeout_s
        self.model = model
        self.executable = shutil.which(executable) or executable

    def run(self, workdir: Path, agent: str, instruction: str, context_file: Path | None = None) -> str:
        cmd = [self.executable, "run", "--format", "json", "--agent", agent]
        if self.model:
            cmd += ["--model", self.model]
        if context_file:
            cmd += ["--file", str(context_file)]
        cmd += ["--", instruction]
        # Load agents/*.md from this repo instead of the target repo.
        env = {**os.environ, "OPENCODE_CONFIG_DIR": str(AGENTS_ROOT)}
        try:
            r = subprocess.run(
                cmd, cwd=workdir, capture_output=True, text=True, encoding="utf-8",
                timeout=self.timeout_s, env=env,
            )
        except subprocess.TimeoutExpired as e:
            raise AgentError(f"agent '{agent}' timed out after {self.timeout_s}s") from e
        except FileNotFoundError as e:
            raise AgentError(f"opencode executable not found: {self.executable}") from e
        if r.returncode != 0:
            raise AgentError(f"agent '{agent}' failed ({r.returncode}): {r.stderr.strip()[-500:]}")
        return extract_text(r.stdout)

    def run_json(self, workdir: Path, agent: str, instruction: str, context_file: Path | None = None) -> dict:
        text = self.run(workdir, agent, instruction, context_file)
        try:
            return _last_json_object(text)
        except ValueError as e:
            raise AgentError(f"agent '{agent}' returned no JSON object") from e


def extract_text(stdout: str) -> str:
    """Join text parts from `--format json` event lines; fall back to raw output."""
    parts = []
    for line in stdout.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            ev = json.loads(line)
        except ValueError:
            continue
        if ev.get("type") == "text":
            t = (ev.get("part") or {}).get("text") or ev.get("text")
            if t:
                parts.append(t)
    return "\n".join(parts) if parts else stdout
