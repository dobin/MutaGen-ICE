from __future__ import annotations

import os
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from .config import PROJECTS_DIR, Config
from .db import Database
from .gitmgr import GitManager

IS_WINDOWS = os.name == "nt"

# Progress callback used during `init` so the user sees what is happening
# while potentially slow steps (copy, build, tests) are running.
Progress = Callable[[str], None]


def _noop(message: str) -> None:
    pass


def resolve_tool(cmd: list[str], msvc: bool = False) -> list[str]:
    """Locate msbuild via vswhere for MSVC projects (no Developer Prompt needed).

    Non-Windows builds (make, mingw, zig, ...) are project-specific and already
    on PATH, so nothing is resolved there.
    """
    if not (msvc and IS_WINDOWS) or not cmd:
        return cmd
    if shutil.which(cmd[0]) or cmd[0].lower() not in ("msbuild", "msbuild.exe"):
        return cmd
    vswhere = Path(r"C:\Program Files (x86)\Microsoft Visual Studio\Installer\vswhere.exe")
    if vswhere.exists():
        r = subprocess.run(
            [str(vswhere), "-latest", "-requires", "Microsoft.Component.MSBuild",
             "-find", r"MSBuild\**\Bin\MSBuild.exe"],
            capture_output=True, text=True,
        )
        found = r.stdout.strip().splitlines()
        if found:
            return [found[0], *cmd[1:]]
    return cmd


def _rmtree(path: Path) -> None:
    """rmtree that copes with read-only files (git objects on Windows)."""
    import stat

    def _rw(func, p, _exc):
        os.chmod(p, stat.S_IWRITE)
        func(p)

    shutil.rmtree(path, onerror=_rw)


def delete_project(cfg: Config) -> list[str]:
    """Remove the registered config and the work_dir (working copy, db, artifacts). Never touches source_path."""
    work = cfg.work_dir.resolve()
    if cfg.source_path and (work == cfg.source_path.resolve() or work in cfg.source_path.resolve().parents):
        raise RuntimeError(f"refusing to delete {work}: it contains source_path")
    removed = []
    if work.exists():
        _rmtree(work)
        removed.append(str(work))
    reg = PROJECTS_DIR / cfg.project_id
    if reg.exists():
        _rmtree(reg)
        removed.append(str(reg))
    return removed


def reset_project(cfg: Config, git: GitManager) -> list[str]:
    """Delete experiment state so the loop starts fresh, keeping the imported working copy.

    Removes the experiments db, artifacts, worktrees and the candidate
    `refs/mutagen/*` refs. Keeps `<work_dir>/repo` and the registered project
    config, so `run <project>` works again without re-running `init`.
    """
    removed: list[str] = []
    has_repo = (cfg.repo_path / ".git").exists()

    if cfg.worktrees_dir.exists():
        if has_repo:
            for wt in sorted(cfg.worktrees_dir.iterdir()):
                if wt.is_dir():
                    git.remove_worktree(wt)
        _rmtree(cfg.worktrees_dir)
        removed.append(str(cfg.worktrees_dir))
    if cfg.artifacts_dir.exists():
        _rmtree(cfg.artifacts_dir)
        removed.append(str(cfg.artifacts_dir))
    for suffix in ("", "-wal", "-shm", "-journal"):
        db_file = Path(str(cfg.db_path) + suffix)
        if db_file.exists():
            db_file.unlink()
            removed.append(str(db_file))
    if has_repo:
        refs = git.mutagen_refs()
        for ref in refs:
            git.delete_ref(ref)
        if refs:
            removed.append(f"{len(refs)} ref(s) refs/mutagen/* in {cfg.repo_path}")
    return removed


def reset_scenarios(cfg: Config, git: GitManager) -> list[str]:
    """Delete C2 scenario state while keeping experiments, snapshots and the imported project.

    Removes the ``scenarios`` worktree, ``artifacts/scenario-run-*`` directories
    and the project's ``scenario_runs`` / ``scenario_results`` DB rows. The
    experiments DB, run snapshots, agent worktree and repo are preserved.
    """
    removed: list[str] = []
    has_repo = (cfg.repo_path / ".git").exists()
    scenario_wt = cfg.worktrees_dir / "scenarios"
    if has_repo:
        git.remove_worktree(scenario_wt)
    if scenario_wt.exists():
        _rmtree(scenario_wt)
        removed.append(str(scenario_wt))
    if cfg.artifacts_dir.exists():
        for path in sorted(cfg.artifacts_dir.glob("scenario-run-*")):
            if path.is_dir():
                _rmtree(path)
            elif path.exists():
                path.unlink()
            else:
                continue
            removed.append(str(path))
    if cfg.db_path.exists():
        db = Database(cfg.db_path)
        try:
            runs, results = db.clear_scenario_runs(cfg.project_id)
        finally:
            db.close()
        if runs or results:
            removed.append(
                f"{runs} scenario run(s) and {results} scenario result(s) from {cfg.db_path}"
            )
    return removed


@dataclass
class Check:
    name: str
    ok: bool
    detail: str = ""


def _gitignore_entries(cfg: Config) -> list[str]:
    return [p for p in cfg.copy_exclude if p != ".git"] + [".mutagen/"]


def prepare_repo(cfg: Config, git: GitManager, progress: Progress = _noop) -> list[Check]:
    """Copy source_path to repo_path (if needed) and make sure it is a git repo with a commit."""
    checks: list[Check] = []
    repo = cfg.repo_path
    if cfg.source_path:
        if not cfg.source_path.is_dir():
            return [Check("source", False, f"source_path not found: {cfg.source_path}")]
        if not repo.exists() or not any(repo.iterdir()):
            progress(f"copying {cfg.source_path} -> {repo} (this can take a while) ...")
            shutil.copytree(
                cfg.source_path, repo, dirs_exist_ok=True,
                ignore=shutil.ignore_patterns(*cfg.copy_exclude),
            )
            checks.append(Check("copy", True, f"{cfg.source_path} -> {repo}"))
        else:
            checks.append(Check("copy", True, f"working copy exists, kept: {repo}"))
    elif not repo.is_dir():
        return [Check("repo", False, f"repo_path not found: {repo}")]

    if not (repo / ".git").exists():
        progress(f"initializing git repository in {repo} ...")
        git._git("init", "-q")
        checks.append(Check("git init", True, str(repo)))
    try:
        head = git.resolve(cfg.base_ref)
    except Exception:
        # Only add a .gitignore when creating the initial import; an existing
        # repo (no-copy mode) must stay clean, so never modify its tree.
        progress("creating initial git commit ...")
        gi = repo / ".gitignore"
        if not gi.exists():
            gi.write_text("\n".join(_gitignore_entries(cfg)) + "\n", encoding="utf-8")
        git._git("add", "-A")
        git._git(
            "-c", "user.name=mutagen-ice", "-c", "user.email=mutagen-ice@localhost",
            "commit", "-qm", "mutagen-ice: initial import",
        )
        head = git.resolve(cfg.base_ref)
        checks.append(Check("git commit", True, f"initial import {head[:10]}"))
    else:
        checks.append(Check("git commit", True, f"{cfg.base_ref} = {head[:10]}"))
    if git.has_changes(repo):
        checks.append(Check("git clean", False, "working copy has uncommitted changes; commit or discard them"))
    return checks


def init_and_test(cfg: Config, git: GitManager, run_step, progress: Progress = _noop) -> list[Check]:
    """Prepare the repo, then build (and test) a pristine worktree exactly like the loop will."""
    checks = prepare_repo(cfg, git, progress)
    if not all(c.ok for c in checks):
        return checks
    if not cfg.build_command:
        return checks + [Check("build", False, "build_command is not set")]
    if not cfg.exe_path:
        checks.append(Check("exe_path", False, "exe_path is not set in config"))

    # Use the same persistent worktree the loop uses, so the build cache
    # (ignored object files) is warm for the first experiment.
    progress(f"preparing build worktree at {cfg.worktrees_dir / 'build'} ...")
    wt = git.checkout_worktree("build", git.resolve(cfg.base_ref))
    progress(f"running build: {' '.join(cfg.build_command)} ...")
    build = run_step(cfg.build_command, wt, cfg.step_timeout_s, msvc=cfg.msvc)
    checks.append(Check("build", build.ok, "" if build.ok else build.output))
    if build.ok and cfg.exe_path:
        exe = wt / cfg.exe_path
        checks.append(Check("exe", exe.is_file(), str(exe) if exe.is_file() else f"not produced: {cfg.exe_path}"))
    if build.ok and cfg.test_command:
        progress(f"running tests: {' '.join(cfg.test_command)} ...")
        t = run_step(cfg.test_command, wt, cfg.step_timeout_s, msvc=cfg.msvc)
        checks.append(Check("tests", t.ok, "" if t.ok else t.output))
    return checks
