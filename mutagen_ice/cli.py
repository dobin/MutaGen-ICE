from __future__ import annotations

import argparse
import json
import logging
import sys
from pathlib import Path

from .config import load_config, register_project, resolve_config_path
from .db import Database
from .env import describe_oracle_command
from .gitmgr import GitManager
from .opencode import OpenCodeDriver
from .oracle import CommandOracle
from .orchestrator import Orchestrator, RunAborted, run_step
from .report import format_experiments_markdown, format_experiments_table
from .setup import delete_project, init_and_test, reset_project, reset_scenarios
from .threat_intel import ThreatIntel


def _print_table(text: str) -> None:
    """Print agent-authored text even if the console cannot encode every character."""
    encoding = sys.stdout.encoding or "utf-8"
    print(text.encode(encoding, errors="replace").decode(encoding))


def main(argv: list[str] | None = None) -> int:
    try:
        return _main(argv)
    except KeyboardInterrupt:
        logging.getLogger("mutagen_ice").warning(
            "interrupted by user (Ctrl-C); exiting"
        )
        return 130


def _main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="mutagen-ice")
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run", help="run the optimization loop")
    r.add_argument("config")
    r.add_argument("--iterations", type=int, help="override max_iterations")
    r.add_argument("--table", action="store_true", help="print a table overview of all experiments afterwards")
    sc = sub.add_parser(
        "scenario",
        help="run configured C2 scenarios against the last completed run result",
    )
    sc.add_argument("config")
    sc.add_argument(
        "--scenario", action="append", dest="selected_scenarios", metavar="NAME",
        help="run only this configured scenario (repeatable)",
    )
    sc.add_argument(
        "--iterations", type=int,
        help="override max iterations for scenario optimization",
    )
    h = sub.add_parser("history", help="print experiment history")
    h.add_argument("config")
    h.add_argument("--table", action="store_true", help="print an overview table instead of JSON lines")
    e = sub.add_parser(
        "report",
        help="write a Markdown report of run experiments, C2 scenarios and bypasses",
    )
    e.add_argument("config")
    e.add_argument(
        "-o", "--output", help="output Markdown file (default: <work_dir>/history.md)"
    )
    i = sub.add_parser("init", help="set up working copy + git, then test build and exe")
    i.add_argument("config")
    d = sub.add_parser("delete", help="delete a project: registered config + work_dir (working copy, db)")
    d.add_argument("config", help="project name or config file")
    d.add_argument("-y", "--yes", action="store_true", help="don't ask for confirmation")
    x = sub.add_parser(
        "reset", help="delete test artefacts (db, artifacts, worktrees, candidate refs), keep imported project"
    )
    x.add_argument("config", help="project name or config file")
    x.add_argument("-y", "--yes", action="store_true", help="don't ask for confirmation")
    sr = sub.add_parser(
        "scenario-reset",
        aliases=["reset-scenario"],
        help="delete C2 scenario runs, artifacts and the scenarios worktree, keep experiments",
    )
    sr.add_argument("config", help="project name or config file")
    sr.add_argument("-y", "--yes", action="store_true", help="don't ask for confirmation")
    args = p.parse_args(argv)

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    try:
        cfg = load_config(args.config)
    except FileNotFoundError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1

    if args.cmd == "delete":
        if not args.yes and input(f"Delete project '{cfg.project_id}' incl. {cfg.work_dir}? [y/N] ").lower() != "y":
            print("aborted")
            return 1
        for r in delete_project(cfg):
            print(f"deleted {r}")
        return 0

    if args.cmd == "reset":
        prompt = (
            f"Remove experiments, artifacts, worktrees and candidate refs for '{cfg.project_id}' "
            f"in {cfg.work_dir} (keeping {cfg.repo_path} and the project registration)? [y/N] "
        )
        if not args.yes and input(prompt).lower() != "y":
            print("aborted")
            return 1
        for r in reset_project(cfg, GitManager(cfg.repo_path, cfg.worktrees_dir, cfg.project_id)):
            print(f"removed {r}")
        print(f"reset OK: kept imported repo {cfg.repo_path} and project '{cfg.project_id}'")
        return 0

    if args.cmd in ("scenario-reset", "reset-scenario"):
        prompt = (
            f"Remove C2 scenario runs, artifacts and the scenarios worktree for '{cfg.project_id}' "
            f"in {cfg.work_dir} (keeping experiments and run snapshots)? [y/N] "
        )
        if not args.yes and input(prompt).lower() != "y":
            print("aborted")
            return 1
        for r in reset_scenarios(cfg, GitManager(cfg.repo_path, cfg.worktrees_dir, cfg.project_id)):
            print(f"removed {r}")
        print(f"scenario reset OK: kept experiments and run snapshots for project '{cfg.project_id}'")
        return 0

    if args.cmd == "init":
        def progress(msg: str) -> None:
            print(f"[init] {msg}", flush=True)
        checks = init_and_test(
            cfg, GitManager(cfg.repo_path, cfg.worktrees_dir, cfg.project_id), run_step, progress
        )
        for c in checks:
            print(f"[{'OK' if c.ok else 'FAIL'}] {c.name}: {c.detail}")
        ok = all(c.ok for c in checks)
        if ok:
            dest = register_project(resolve_config_path(args.config), cfg)
            print(f"[OK] registered project '{cfg.project_id}': {dest}")
        print("init OK" if ok else "init FAILED")
        return 0 if ok else 1

    db = Database(cfg.db_path)

    if args.cmd == "scenario":
        from .report import detection_summary
        from .scenarios import ScenarioError, run_scenarios

        threat_intel = (
            ThreatIntel(cfg.threat_intel_url, cfg.threat_intel_timeout_s, cfg.threat_intel_cache_path)
            if cfg.threat_intel
            else None
        )
        try:
            summary = run_scenarios(
                cfg, db, GitManager(cfg.repo_path, cfg.worktrees_dir, cfg.project_id),
                selected_scenarios=args.selected_scenarios,
                threat_intel=threat_intel,
                max_iterations=args.iterations,
            )
        except ScenarioError as e:
            print(f"error: {e}", file=sys.stderr)
            return 1
        for result in summary.get("scenarios", []):
            state = "PASS" if result.get("ok") else "FAIL"
            print(f"[{state}] {result.get('name')}: {result.get('reason')}")
            for step in result.get("steps", []):
                step_state = "OK" if step.get("ok") else "FAIL"
                line = f"    [{step_state}] {step.get('command')}"
                if step.get("reason"):
                    line += f" — {step['reason']}"
                print(line)
            if result.get("raw_path"):
                print(f"    artifact: {result.get('raw_path')}")
        detonation = summary.get("detonation")
        if isinstance(detonation, dict):
            print(f"detection: {detection_summary(detonation)}")
            alerts = summary.get("alerts") or []
            for alert in alerts:
                if not isinstance(alert, dict):
                    continue
                bits = []
                for key in (
                    "severity", "category", "source", "detectionSource", "detectedAt",
                ):
                    if alert.get(key):
                        bits.append(f"{key}={alert[key]}")
                title = alert.get("title") or alert.get("category") or alert.get("source") or "alert"
                print(f"    alert: {title}" + (f" ({', '.join(bits)})" if bits else ""))
        if summary.get("error"):
            print(f"error: {summary['error']}", file=sys.stderr)
        passed = summary.get("passed", 0)
        failed = summary.get("failed", 0)
        print(
            f"C2 scenarios {'OK' if summary.get('ok') else 'FAILED'} "
            f"on {str(summary.get('commit', ''))[:10]}: {passed} passed, {failed} failed"
        )
        return 0 if summary.get("ok") else 1

    if args.cmd == "history":
        if args.table:
            _print_table(format_experiments_table(db.experiments(cfg.project_id)))
        else:
            for row in db.conn.execute(
                "SELECT id, iteration, base_commit, candidate_commit, decision, decision_reason "
                "FROM experiments WHERE project_id=? ORDER BY id", (cfg.project_id,)
            ):
                print(json.dumps(dict(row)))
        return 0

    if args.cmd == "report":
        experiments = db.experiment_records(cfg.project_id)
        runs = {exp["id"]: db.oracle_runs(exp["id"]) for exp in experiments}
        scenario_runs = []
        for run in db.scenario_runs(cfg.project_id):
            results = db.scenario_results(run["id"])
            run["results"] = [item["result"] for item in results]
            scenario_runs.append(run)
        markdown = format_experiments_markdown(
            cfg.project_id,
            db.project(cfg.project_id),
            experiments,
            runs,
            scenario_runs=scenario_runs,
        )
        dest = Path(args.output) if args.output else cfg.work_dir / "history.md"
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(markdown, encoding="utf-8")
        print(dest)
        return 0

    git = GitManager(cfg.repo_path, cfg.worktrees_dir, cfg.project_id)
    threat_intel = (
        ThreatIntel(cfg.threat_intel_url, cfg.threat_intel_timeout_s, cfg.threat_intel_cache_path)
        if cfg.threat_intel
        else None
    )
    oracle = CommandOracle(
        cfg.oracle_command, cfg.artifacts_dir, cfg.oracle_timeout_s, cfg.exe_path, threat_intel
    )
    agent = OpenCodeDriver(
        cfg.agent_timeout_s, cfg.opencode_model, work_dir=cfg.work_dir, artifacts_dir=cfg.artifacts_dir
    )
    backend_line = (
        cfg.oracle_backend.describe()
        if cfg.oracle_backend is not None
        else describe_oracle_command(cfg.oracle_command)
    )
    print(backend_line, flush=True)
    try:
        best = Orchestrator(cfg, db, git, oracle, agent).run(args.iterations)
    except RunAborted:
        return 1
    print(f"best known commit: {best}")
    if args.table:
        print()
        _print_table(format_experiments_table(db.experiments(cfg.project_id)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
