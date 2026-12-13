from __future__ import annotations

import json
import logging
import subprocess
from dataclasses import dataclass
from pathlib import Path

from .config import Config
from .db import Database
from .evaluation import evaluate
from .gitmgr import GitManager
from .opencode import AgentError, OpenCodeDriver
from .oracle import Oracle, OracleError, OracleResult

log = logging.getLogger("mutagen_ice")

REQUIRED_HYPOTHESIS_KEYS = ("bottleneck", "hypothesis", "proposed_change", "falsification")


@dataclass
class StepResult:
    ok: bool
    output: str


def run_step(cmd: list[str] | None, cwd: Path, timeout_s: int) -> StepResult:
    if not cmd:
        return StepResult(True, "(skipped)")
    from .setup import resolve_tool

    cmd = resolve_tool(cmd)
    try:
        r = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, encoding="utf-8", timeout=timeout_s)
    except subprocess.TimeoutExpired:
        return StepResult(False, f"timed out after {timeout_s}s")
    except FileNotFoundError as e:
        return StepResult(False, str(e))
    return StepResult(r.returncode == 0, (r.stdout + r.stderr)[-4000:])


class Orchestrator:
    """State machine: READY -> BASELINE_MEASURED -> HYPOTHESIS_CREATED -> IMPLEMENTED
    -> BUILD_AND_TEST -> CANDIDATE_MEASURED -> ACCEPTED | REJECTED | FAILED -> READY.
    Python drives every transition; the AI only analyses and implements."""

    def __init__(self, cfg: Config, db: Database, git: GitManager, oracle: Oracle, agent: OpenCodeDriver):
        self.cfg, self.db, self.git, self.oracle, self.agent = cfg, db, git, oracle, agent

    def run(self, max_iterations: int | None = None) -> str:
        cfg = self.cfg
        start = self.git.resolve(cfg.base_ref)
        best = self.db.ensure_project(cfg.project_id, str(cfg.repo_path), start)
        baseline: OracleResult | None = None
        limit = max_iterations or cfg.max_iterations

        for _ in range(limit):
            iteration = self.db.next_iteration(cfg.project_id)
            exp_id = self.db.create_experiment(cfg.project_id, iteration, best)
            log.info("iteration %d: base %s", iteration, best[:10])
            try:
                outcome, baseline = self._iterate(exp_id, iteration, best, baseline)
            except (OracleError, AgentError, RuntimeError) as e:
                log.error("experiment %d failed: %s", exp_id, e)
                self.db.update_experiment(exp_id, state="FAILED", decision="failed", decision_reason=str(e))
                baseline = None  # re-measure; don't trust cached state after a failure
                continue
            if outcome is None:  # analyst concluded nothing worth trying
                break
            if outcome != best:
                best = outcome
                self.db.set_best_commit(cfg.project_id, best)
        return best

    def _build_and_test(self, workdir: Path) -> tuple[StepResult, StepResult]:
        cfg = self.cfg
        build = run_step(cfg.build_command, workdir, cfg.step_timeout_s)
        if build.ok and cfg.exe_path and not (workdir / cfg.exe_path).is_file():
            build = StepResult(False, f"build succeeded but exe not produced: {cfg.exe_path}")
        tests = run_step(cfg.test_command, workdir, cfg.step_timeout_s) if build.ok else StepResult(False, "")
        return build, tests

    def _iterate(
        self, exp_id: int, iteration: int, best: str, baseline: OracleResult | None
    ) -> tuple[str | None, OracleResult | None]:
        cfg, db = self.cfg, self.db
        exp_dir = cfg.artifacts_dir / f"experiment-{exp_id:04d}"
        exp_dir.mkdir(parents=True, exist_ok=True)

        # 1. Exploration (reuse accepted verification run as the new baseline)
        base_wt = self.git.create_worktree(f"base-{exp_id:04d}", best)
        try:
            if baseline is None:
                build, tests = self._build_and_test(base_wt)
                if not (build.ok and tests.ok):
                    raise RuntimeError(
                        f"baseline build/test failed for {best[:10]}:\n"
                        f"{build.output or tests.output}"
                    )
                baseline = self.oracle.run(best, base_wt, "exploration")
                db.record_oracle_run(
                    exp_id, best, "exploration", baseline.metrics,
                    environment=baseline.environment, artifact_location=baseline.raw_path,
                )
            db.update_experiment(exp_id, state="BASELINE_MEASURED", exploration_result=baseline.metrics)

            # 2. Analysis
            context = {
                "baseline_commit": best,
                "profile": baseline.metrics,
                "previous_experiments": db.history(cfg.project_id),
            }
            ctx_file = exp_dir / "analysis_context.json"
            ctx_file.write_text(json.dumps(context, indent=2), encoding="utf-8")
            hypothesis = self.agent.run_json(
                base_wt, cfg.analyst_agent,
                "Analyse the attached profile and previous experiments. Reply with ONE JSON object "
                "following your agent instructions. Set \"no_optimization\": true if nothing is justified.",
                ctx_file,
            )
        finally:
            self.git.remove_worktree(base_wt)

        (exp_dir / "hypothesis.json").write_text(json.dumps(hypothesis, indent=2), encoding="utf-8")
        db.update_experiment(exp_id, state="HYPOTHESIS_CREATED", hypothesis=hypothesis)
        if hypothesis.get("no_optimization"):
            db.update_experiment(
                exp_id, state="DONE", decision="no_optimization",
                decision_reason=str(hypothesis.get("reason", "analyst found nothing justified")),
            )
            return None, baseline
        missing = [k for k in REQUIRED_HYPOTHESIS_KEYS if not hypothesis.get(k)]
        if missing:
            raise RuntimeError(f"hypothesis missing required fields: {missing}")

        # 3. Implementation in an isolated worktree
        cand_wt = self.git.create_worktree(f"cand-{exp_id:04d}", best)
        try:
            impl_ctx = exp_dir / "implementation_context.json"
            impl_ctx.write_text(
                json.dumps({"hypothesis": hypothesis, "profile": baseline.metrics}, indent=2), encoding="utf-8"
            )
            summary = self.agent.run(
                cand_wt, cfg.implementer_agent,
                "Implement exactly the attached hypothesis and nothing else. Keep the change minimal, "
                "then summarise what you changed.",
                impl_ctx,
            )
            db.update_experiment(exp_id, state="IMPLEMENTED", implementation=summary)
            if not self.git.has_changes(cand_wt):
                raise RuntimeError("implementer made no changes")

            # 4. Build and test
            build, tests = self._build_and_test(cand_wt)
            db.update_experiment(exp_id, state="BUILD_AND_TEST")

            candidate_commit = self.git.commit_all(cand_wt, f"mutagen-ice experiment {exp_id}: {hypothesis['hypothesis'][:60]}")
            self.git.tag(f"experiment-{exp_id:04d}", candidate_commit)
            patch = exp_dir / "candidate.patch"
            patch.write_text(self.git.diff(best, candidate_commit), encoding="utf-8")
            db.update_experiment(exp_id, candidate_commit=candidate_commit, patch_reference=str(patch))

            # 5. Verification on the oracle (only if build+tests passed)
            candidate: OracleResult | None = None
            if build.ok and tests.ok:
                candidate = self.oracle.run(candidate_commit, cand_wt, "verification")
                db.record_oracle_run(
                    exp_id, candidate_commit, "verification", candidate.metrics,
                    environment=candidate.environment, artifact_location=candidate.raw_path,
                )
                db.update_experiment(exp_id, state="CANDIDATE_MEASURED")
        finally:
            self.git.remove_worktree(cand_wt)

        # 6. Decision (deterministic)
        ev = evaluate(baseline, candidate, build.ok, tests.ok)
        db.update_experiment(
            exp_id,
            state="ACCEPTED" if ev.accepted else "REJECTED",
            verification_result={
                "comparison": ev.to_dict(),
                "candidate": candidate.metrics if candidate else None,
                "build_output": None if build.ok else build.output,
                "test_output": None if tests.ok else tests.output,
            },
            decision="accepted" if ev.accepted else "rejected",
            decision_reason=ev.reason,
        )
        log.info("experiment %d %s: %s", exp_id, "ACCEPTED" if ev.accepted else "REJECTED", ev.reason)
        if not build.ok:
            log.error("experiment %d build failed:\n%s", exp_id, build.output)
        elif not tests.ok:
            log.error("experiment %d tests failed:\n%s", exp_id, tests.output)
        if ev.accepted:
            return candidate_commit, candidate  # verification run becomes the next baseline
        return best, baseline
