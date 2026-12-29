from __future__ import annotations

import json
import logging
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path

from .config import Config, snapshot_config
from .db import Database
from .evaluation import evaluate
from .functionality import FunctionalityResult, FunctionalityVerifier
from .gitmgr import GitManager
from .opencode import AgentError, OpenCodeDriver
from .oracle import Oracle, OracleError, OracleResult

log = logging.getLogger("mutagen_ice")

REQUIRED_HYPOTHESIS_KEYS = ("detection_trigger", "hypothesis", "proposed_change", "falsification")


class RunAborted(RuntimeError):
    """The run cannot continue because of a setup/configuration mistake."""


@dataclass
class StepResult:
    ok: bool
    output: str
    duration_s: float = 0.0


def run_step(cmd: list[str] | None, cwd: Path, timeout_s: int, msvc: bool = False) -> StepResult:
    if not cmd:
        return StepResult(True, "(skipped)")
    from .setup import resolve_tool

    cmd = resolve_tool(cmd, msvc)
    start = time.monotonic()
    try:
        r = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, encoding="utf-8", timeout=timeout_s)
    except subprocess.TimeoutExpired:
        return StepResult(False, f"timed out after {timeout_s}s", time.monotonic() - start)
    except FileNotFoundError as e:
        return StepResult(False, str(e), time.monotonic() - start)
    return StepResult(r.returncode == 0, (r.stdout + r.stderr)[-4000:], time.monotonic() - start)


def describe_result(result: OracleResult) -> str:
    """One-block, human-readable summary of a DetonatorAgent oracle result."""
    m = result.metrics
    bits = [
        f"status={m.get('status', '?')}",
        f"detected={m.get('detected', '?')}",
        f"alerts={len(result.alerts)}",
    ]
    for key in ("detectionStage", "runtime"):
        if m.get(key) is not None:
            bits.append(f"{key}={m[key]}")
    if not result.correctness_passed:
        bits.append("correctness=FAILED")
    lines = [", ".join(bits)]
    if result.alerts:
        titles = []
        for a in result.alerts:
            title = str(a.get("title") or a.get("category") or a.get("source") or "?")
            threat = a.get("threat")
            family = threat.get("family") if isinstance(threat, dict) else None
            titles.append(f"{title} ({family})" if family and family not in title else title)
        shown = "; ".join(titles[:10]) + (f"; ... (+{len(titles) - 10} more)" if len(titles) > 10 else "")
        lines.append(f"  alerts: {shown}")
    evidence = m.get("detectionEvidence")
    if evidence:
        lines.append(f"  evidence: {_short(evidence)}")
    message = m.get("message") or m.get("error")
    if message:
        lines.append(f"  message: {_short(message)}")
    return "\n".join(lines)


def describe_functionality(result: FunctionalityResult) -> str:
    bits = [f"ok={result.ok}", f"executed={result.executed}"]
    if result.callback is not None:
        bits.append(f"callback={result.callback}")
    return f"{', '.join(bits)}: {result.reason}"


LOG_VALUE_LIMIT = 120


def _short(value, limit: int = 300) -> str:
    text = value if isinstance(value, str) else json.dumps(value, default=str)
    text = " ".join(text.split())
    return text if len(text) <= limit else text[: limit - 3] + "..."


class Orchestrator:
    """State machine: READY -> BASELINE_MEASURED -> HYPOTHESIS_CREATED -> IMPLEMENTED
    -> BUILD_AND_TEST -> CANDIDATE_MEASURED -> ACCEPTED | REJECTED | FAILED -> READY.
    An undetected baseline or candidate ends the run with decision `goal_achieved`.
    Python drives every transition; the AI only analyses and implements."""

    def __init__(
        self,
        cfg: Config,
        db: Database,
        git: GitManager,
        oracle: Oracle,
        agent: OpenCodeDriver,
        functionality: FunctionalityVerifier | None = None,
        *,
        worktree_name: str = "build",
        update_best: bool = True,
        record_snapshot: bool = True,
        context_extra: dict | None = None,
    ):
        self.cfg, self.db, self.git, self.oracle, self.agent = cfg, db, git, oracle, agent
        self.worktree_name = worktree_name
        self.update_best = update_best
        self.record_snapshot = record_snapshot
        self.context_extra = context_extra or {}
        if functionality is None and cfg.functionality_check is not None and cfg.functionality_check.enabled:
            functionality = FunctionalityVerifier(
                cfg.functionality_check, cfg.oracle_command, cfg.artifacts_dir, cfg.exe_path
            )
        self.functionality = functionality

    def run(
        self,
        max_iterations: int | None = None,
        *,
        start_commit: str | None = None,
        baseline: OracleResult | None = None,
    ) -> str:
        cfg = self.cfg
        start = self.git.resolve(cfg.base_ref)
        best = self.db.ensure_project(cfg.project_id, str(cfg.repo_path), start)
        if start_commit is not None:
            best = start_commit
        limit = max_iterations or cfg.max_iterations
        log.info(
            "project %s: base %s (%s), up to %d iteration(s)",
            cfg.project_id, cfg.base_ref, best[:10], limit,
        )

        for _ in range(limit):
            iteration = self.db.next_iteration(cfg.project_id)
            exp_id = self.db.create_experiment(cfg.project_id, iteration, best)
            log.info("iteration %d (experiment %d): base %s", iteration, exp_id, best[:10])
            try:
                outcome, baseline = self._iterate(exp_id, iteration, best, baseline)
            except KeyboardInterrupt:
                log.warning(
                    "experiment %d interrupted by user (Ctrl-C); stopping", exp_id
                )
                self.db.update_experiment(
                    exp_id,
                    state="FAILED",
                    decision="interrupted",
                    decision_reason="interrupted by user (Ctrl-C)",
                )
                raise
            except RunAborted as e:
                log.error("experiment %d aborted: %s", exp_id, e)
                self.db.update_experiment(exp_id, state="FAILED", decision="failed", decision_reason=str(e))
                raise
            except (OracleError, AgentError, RuntimeError) as e:
                log.error("experiment %d failed: %s", exp_id, e)
                self.db.update_experiment(exp_id, state="FAILED", decision="failed", decision_reason=str(e))
                baseline = None  # re-measure; don't trust cached state after a failure
                continue
            if outcome is None:  # goal achieved or nothing left to try
                break
            if outcome != best:
                best = outcome
                if self.update_best:
                    self.db.set_best_commit(cfg.project_id, best)
                log.info("new best commit: %s", best[:10])
            if baseline is not None and baseline.undetected:
                log.info("goal achieved: best commit %s is undetected; stopping", best[:10])
                break
        if self.record_snapshot:
            snapshot_id = self.db.record_run_snapshot(cfg.project_id, best, snapshot_config(cfg))
            log.info("completed run snapshot %d: best commit %s", snapshot_id, best[:10])
        return best

    def _build_and_test(self, workdir: Path) -> tuple[StepResult, StepResult]:
        cfg = self.cfg
        build = run_step(cfg.build_command, workdir, cfg.step_timeout_s, msvc=cfg.msvc)
        if build.ok and cfg.exe_path and not (workdir / cfg.exe_path).is_file():
            build = StepResult(
                False, f"build succeeded but exe not produced: {cfg.exe_path}", build.duration_s
            )
        if not cfg.build_command:
            log.info("build: skipped (no build_command)")
        elif build.ok:
            log.info("build: OK (%.1fs)", build.duration_s)
        else:
            log.error("build: FAILED (%.1fs)\n%s", build.duration_s, build.output)
            return build, StepResult(False, "(skipped: build failed)")

        tests = run_step(cfg.test_command, workdir, cfg.step_timeout_s, msvc=cfg.msvc)
        if not cfg.test_command:
            log.info("tests: skipped (no test_command)")
        elif tests.ok:
            log.info("tests: OK (%.1fs)", tests.duration_s)
        else:
            log.error("tests: FAILED (%.1fs)\n%s", tests.duration_s, tests.output)
        return build, tests

    def _iterate(
        self, exp_id: int, iteration: int, best: str, baseline: OracleResult | None
    ) -> tuple[str | None, OracleResult | None]:
        cfg, db = self.cfg, self.db
        exp_dir = cfg.artifacts_dir / f"experiment-{exp_id:04d}"
        exp_dir.mkdir(parents=True, exist_ok=True)
        functionality_record: dict = {}

        # 1. Exploration (reuse accepted verification run as the new baseline)
        # A single persistent worktree is reused across experiments so ignored
        # build artifacts (object caches) survive between iterations.
        base_wt = self.git.checkout_worktree(self.worktree_name, best)
        if baseline is None:
            build, tests = self._build_and_test(base_wt)
            if not (build.ok and tests.ok):
                raise RuntimeError(
                    f"baseline build/test failed for {best[:10]}:\n"
                    f"{build.output or tests.output}"
                )
            if self.functionality is not None:
                log.info("functionality: checking baseline %s ...", best[:10])
                baseline_func = self.functionality.check(best, base_wt, "exploration")
                functionality_record["baseline"] = baseline_func.to_dict()
                db.update_experiment(exp_id, functionality_result=functionality_record)
                log.info("baseline functionality: %s", describe_functionality(baseline_func))
                if not baseline_func.ok:
                    if baseline_func.detected:
                        droppath = (
                            cfg.functionality_check.droppath
                            if cfg.functionality_check is not None
                            else None
                        )
                        where = (
                            f"the whitelisted drop path '{droppath}'"
                            if droppath
                            else "the whitelisted functionality drop path"
                        )
                        raise RunAborted(
                            f"baseline functionality check detected the program for {best[:10]} "
                            f"in {where}: {baseline_func.reason}. The AV is still blocking the "
                            "program, which usually means the exclusion/whitelist for that path is "
                            "missing or wrong. Configure the AV exclusion/whitelist for that path "
                            "(functionality_check.droppath) and retry; aborting run."
                        )
                    raise RuntimeError(
                        f"baseline functionality check failed for {best[:10]}: {baseline_func.reason}"
                    )
            log.info("oracle: exploring baseline %s ...", best[:10])
            baseline = self.oracle.run(best, base_wt, "exploration")
            db.record_oracle_run(
                exp_id, best, "exploration", baseline.metrics,
                environment=baseline.environment, artifact_location=baseline.raw_path,
            )
        db.update_experiment(exp_id, state="BASELINE_MEASURED", exploration_result=baseline.metrics)
        log.info("baseline detection:\n%s", describe_result(baseline))
        if baseline.undetected:
            reason = "baseline is undetected: no alerts, goal already achieved"
            log.info("oracle: baseline undetected - goal already achieved; skipping analysis")
            db.update_experiment(
                exp_id, state="DONE", decision="goal_achieved", decision_reason=reason
            )
            return None, baseline

        # 2. Analysis
        context = {
            "baseline_commit": best,
            "detonation_result": baseline.metrics,
            "previous_experiments": db.history(cfg.project_id),
            **self.context_extra,
        }
        ctx_file = exp_dir / "analysis_context.json"
        ctx_file.write_text(json.dumps(context, indent=2), encoding="utf-8")
        log.info("analyst: analysing baseline (%d previous experiment(s)) ...", len(context["previous_experiments"]))
        hypothesis = self.agent.run_json(
            base_wt, cfg.analyst_agent,
            "Analyse the attached EDR/AV detonation result and previous experiments. Reply with ONE JSON "
            "object following your agent instructions. Set \"no_optimization\": true if no evasion is "
            "justified.",
            ctx_file,
        )

        (exp_dir / "hypothesis.json").write_text(json.dumps(hypothesis, indent=2), encoding="utf-8")
        db.update_experiment(exp_id, state="HYPOTHESIS_CREATED", hypothesis=hypothesis)
        if hypothesis.get("no_optimization"):
            reason = str(hypothesis.get("reason", "analyst found nothing justified"))
            log.info("analyst: no optimization proposed: %s", _short(reason, LOG_VALUE_LIMIT))
            db.update_experiment(
                exp_id, state="DONE", decision="no_optimization",
                decision_reason=reason,
            )
            return None, baseline
        missing = [k for k in REQUIRED_HYPOTHESIS_KEYS if not hypothesis.get(k)]
        if missing:
            raise RuntimeError(f"hypothesis missing required fields: {missing}")
        log.info("analyst hypothesis:")
        for key in REQUIRED_HYPOTHESIS_KEYS:
            log.info("  %s: %s", key.replace("_", " "), _short(hypothesis[key], LOG_VALUE_LIMIT))
        for key, value in hypothesis.items():
            if key in REQUIRED_HYPOTHESIS_KEYS or key == "no_optimization":
                continue
            log.info("  %s: %s", key.replace("_", " "), _short(value, LOG_VALUE_LIMIT))

        # 3. Implementation in the same persistent worktree (clean checkout at best)
        cand_wt = self.git.checkout_worktree(self.worktree_name, best)
        impl_ctx = exp_dir / "implementation_context.json"
        impl_ctx.write_text(
            json.dumps({"hypothesis": hypothesis, "detonation_result": baseline.metrics}, indent=2),
            encoding="utf-8",
        )
        log.info("implementer: applying hypothesis ...")
        summary = self.agent.run(
            cand_wt, cfg.implementer_agent,
            "Implement exactly the attached hypothesis and nothing else. Preserve all existing "
            "functionality, targets and observable side effects; make no change that skips, redirects "
            "or fakes an operation. Keep the change minimal, then summarise what you changed.",
            impl_ctx,
        )
        db.update_experiment(exp_id, state="IMPLEMENTED", implementation=summary)
        log.info("implementer: %s", _short(summary, LOG_VALUE_LIMIT))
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

        # 5. Functionality check, then verification on the oracle (only if build+tests passed)
        candidate: OracleResult | None = None
        candidate_func: FunctionalityResult | None = None
        if build.ok and tests.ok and self.functionality is not None:
            log.info("functionality: checking candidate %s ...", candidate_commit[:10])
            candidate_func = self.functionality.check(candidate_commit, cand_wt, "verification")
            functionality_record["candidate"] = candidate_func.to_dict()
            db.update_experiment(exp_id, functionality_result=functionality_record)
            log.info("candidate functionality: %s", describe_functionality(candidate_func))
        if build.ok and tests.ok and (candidate_func is None or candidate_func.ok):
            log.info("oracle: verifying candidate %s ...", candidate_commit[:10])
            candidate = self.oracle.run(candidate_commit, cand_wt, "verification")
            db.record_oracle_run(
                exp_id, candidate_commit, "verification", candidate.metrics,
                environment=candidate.environment, artifact_location=candidate.raw_path,
            )
            db.update_experiment(exp_id, state="CANDIDATE_MEASURED")
            log.info("candidate detection:\n%s", describe_result(candidate))

        # 6. Decision (deterministic)
        ev = evaluate(
            baseline,
            candidate,
            build.ok,
            tests.ok,
            functionality_ok=None if candidate_func is None else candidate_func.ok,
            functionality_reason="" if candidate_func is None else candidate_func.reason,
        )
        db.update_experiment(
            exp_id,
            state="ACCEPTED" if ev.accepted else "REJECTED",
            verification_result={
                "comparison": ev.to_dict(),
                "candidate": candidate.metrics if candidate else None,
                "functionality": candidate_func.to_dict() if candidate_func else None,
                "build_output": None if build.ok else build.output,
                "test_output": None if tests.ok else tests.output,
            },
            decision="accepted" if ev.accepted else "rejected",
            decision_reason=ev.reason,
        )
        log.info("experiment %d %s: %s", exp_id, "ACCEPTED" if ev.accepted else "REJECTED", ev.reason)
        if ev.accepted:
            return candidate_commit, candidate  # verification run becomes the next baseline
        return best, baseline
