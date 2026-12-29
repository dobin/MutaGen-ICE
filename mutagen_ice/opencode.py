from __future__ import annotations

import json
import shutil
import subprocess
import time
from pathlib import Path

from .oracle import _last_json_object, _tail
from .util import format_command

REPO_ROOT = Path(__file__).resolve().parent.parent  # contains data/prompts/
PROMPTS_DIR = REPO_ROOT / "data" / "prompts"


class AgentError(RuntimeError):
    pass


def install_agents(work_dir: Path) -> Path:
    """Copy data/prompts/*.md into <work_dir>/.opencode/agents.

    OpenCode discovers project `.opencode` directories from the working
    directory up to the filesystem root, so every worktree under
    <work_dir>/worktrees sees these agents. Putting them in the target repo
    itself would pollute the candidate commits.
    """
    target = work_dir / ".opencode" / "agents"
    target.mkdir(parents=True, exist_ok=True)
    for src in PROMPTS_DIR.glob("*.md"):
        dst = target / src.name
        if not dst.exists() or dst.read_bytes() != src.read_bytes():
            shutil.copy2(src, dst)
    return target


class OpenCodeDriver:
    """Thin wrapper over `opencode run` (non-interactive)."""

    def __init__(
        self,
        timeout_s: int = 1800,
        model: str | None = None,
        executable: str = "opencode",
        work_dir: Path | None = None,
        artifacts_dir: Path | None = None,
        standalone: bool = True,
    ):
        self.timeout_s = timeout_s
        self.model = model
        self.executable = shutil.which(executable) or executable
        self.work_dir = work_dir
        self.artifacts_dir = artifacts_dir
        # Run against a private server instead of the shared background service.
        # The shared service caches config per location (directory), so when
        # `.mutagen` is deleted and recreated at the same path, agents installed
        # afterwards are invisible until the service restarts.
        self.standalone = standalone
        self._run_no = 0

    def run(self, workdir: Path, agent: str, instruction: str, context_file: Path | None = None) -> str:
        if self.work_dir is not None:
            install_agents(self.work_dir)
        cmd = [self.executable]
        if self.standalone:
            cmd.append("--standalone")
        cmd += ["run", "--format", "json", "--agent", agent]
        if self.model:
            cmd += ["--model", self.model]
        if context_file:
            cmd += ["--file", str(context_file)]
        cmd += ["--", instruction]
        self._run_no += 1
        log_path = self._log_path(agent)
        try:
            r = subprocess.run(
                cmd, cwd=workdir, capture_output=True, text=True, encoding="utf-8",
                timeout=self.timeout_s,
            )
        except subprocess.TimeoutExpired as e:
            raise AgentError(
                f"agent '{agent}' timed out after {self.timeout_s}s\n"
                f"command: {format_command(cmd)}\ncwd: {workdir}"
            ) from e
        except FileNotFoundError as e:
            raise AgentError(
                f"opencode executable not found: {self.executable}\n"
                f"command: {format_command(cmd)}\ncwd: {workdir}"
            ) from e
        if log_path is not None:
            log_path.write_text(f"{r.stdout}\n--- stderr ---\n{r.stderr}", encoding="utf-8")
        if r.returncode != 0:
            raise AgentError(
                f"agent '{agent}' failed ({r.returncode})\n"
                f"{self._failure_context(r, cmd, workdir, log_path)}"
            )
        return extract_text(r.stdout)

    def run_json(self, workdir: Path, agent: str, instruction: str, context_file: Path | None = None) -> dict:
        text = self.run(workdir, agent, instruction, context_file)
        try:
            return _last_json_object(text)
        except ValueError as e:
            detail = _tail(text) if text.strip() else "(agent returned no text)"
            raise AgentError(f"agent '{agent}' returned no JSON object:\n{detail}") from e

    def _log_path(self, agent: str) -> Path | None:
        if self.artifacts_dir is None:
            return None
        self.artifacts_dir.mkdir(parents=True, exist_ok=True)
        stamp = time.strftime("%Y%m%d-%H%M%S")
        return self.artifacts_dir / f"agent_{agent}_{stamp}_{self._run_no:03d}.jsonl"

    @staticmethod
    def _failure_context(
        r: subprocess.CompletedProcess, cmd: list[str], workdir: Path, log_path: Path | None
    ) -> str:
        lines = [
            f"command: {format_command(cmd)}",
            f"cwd: {workdir}",
            f"exit code: {r.returncode}",
        ]
        if log_path is not None:
            lines.append(f"output: {log_path}")
        messages = _error_messages(r.stdout)
        if messages:
            lines.append(f"agent error: {'; '.join(messages)}")
        if r.stderr.strip():
            lines.append(f"stderr:\n{_tail(r.stderr)}")
        if r.stdout.strip():
            lines.append(f"stdout:\n{_tail(r.stdout)}")
        return "\n".join(lines)


def _error_messages(stdout: str) -> list[str]:
    """Extract error messages from `--format json` event lines (errors go to stdout)."""
    messages = []
    for line in stdout.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            ev = json.loads(line)
        except ValueError:
            continue
        if ev.get("type") not in ("error", "session.error"):
            continue
        err = ev.get("error") or ev.get("message")
        if isinstance(err, dict):
            err = err.get("message") or err.get("type")
        if err:
            messages.append(str(err))
    return messages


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
