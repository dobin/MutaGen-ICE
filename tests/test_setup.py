from __future__ import annotations

import subprocess
import sys

import pytest

from mutagen_ice import setup as setup_mod
from mutagen_ice.config import Config
from mutagen_ice.gitmgr import GitManager
from mutagen_ice import orchestrator


def test_delete_project_refuses_when_work_dir_contains_source(tmp_path, monkeypatch):
    monkeypatch.setattr(setup_mod, "PROJECTS_DIR", tmp_path / "projects")
    work = tmp_path / "work"
    source = work / "source"
    source.mkdir(parents=True)
    (source / "keep.txt").write_text("keep", encoding="utf-8")
    (work / "other.txt").write_text("other", encoding="utf-8")
    cfg = Config(
        project_id="p",
        repo_path=work / "repo",
        work_dir=work,
        oracle_command=[],
        source_path=source,
    )
    with pytest.raises(RuntimeError, match="refusing to delete"):
        setup_mod.delete_project(cfg)
    assert (source / "keep.txt").is_file()
    assert (work / "other.txt").is_file()


def test_delete_project_removes_work_and_registration_only(tmp_path, monkeypatch):
    projects = tmp_path / "projects"
    monkeypatch.setattr(setup_mod, "PROJECTS_DIR", projects)
    work = tmp_path / "work"
    work.mkdir()
    (work / "state.txt").write_text("state", encoding="utf-8")
    source = tmp_path / "source"
    source.mkdir()
    (source / "keep.txt").write_text("keep", encoding="utf-8")
    registration = projects / "p"
    registration.mkdir(parents=True)
    (registration / "config.json").write_text("{}", encoding="utf-8")
    cfg = Config(
        project_id="p",
        repo_path=work / "repo",
        work_dir=work,
        oracle_command=[],
        source_path=source,
    )

    removed = setup_mod.delete_project(cfg)
    assert len(removed) == 2
    assert not work.exists()
    assert not registration.exists()
    assert (source / "keep.txt").is_file()


def test_prepare_repo_copies_source_ignores_build_dirs_and_initializes_git(tmp_path):
    source = tmp_path / "source"
    source.mkdir()
    (source / "app.c").write_text("int main(){return 0;}", encoding="utf-8")
    (source / "local.user").write_text("user", encoding="utf-8")
    (source / "x64").mkdir()
    (source / "x64" / "obj.obj").write_text("object", encoding="utf-8")
    work = tmp_path / "work"
    cfg = Config(
        project_id="p",
        repo_path=work / "repo",
        work_dir=work,
        oracle_command=[],
        source_path=source,
        copy_exclude=[".git", "x64", "*.user"],
    )
    git = GitManager(cfg.repo_path, cfg.worktrees_dir)

    checks = setup_mod.prepare_repo(cfg, git)
    assert all(check.ok for check in checks), [(c.name, c.detail) for c in checks]
    assert [check.name for check in checks] == ["copy", "git init", "git commit"]
    assert (cfg.repo_path / "app.c").is_file()
    assert not (cfg.repo_path / "x64").exists()
    assert not (cfg.repo_path / "local.user").exists()
    gitignore = (cfg.repo_path / ".gitignore").read_text(encoding="utf-8")
    assert ".mutagen/" in gitignore
    assert "x64" in gitignore
    assert "*.user" in gitignore
    assert git.resolve("HEAD")


def test_run_step_handles_skip_success_failure_and_missing_command(tmp_path, monkeypatch):
    skipped = orchestrator.run_step(None, tmp_path, 5)
    assert skipped.ok and "skipped" in skipped.output

    ok = orchestrator.run_step([sys.executable, "-c", "print('hello')"], tmp_path, 5)
    assert ok.ok and "hello" in ok.output

    failed = orchestrator.run_step(
        [sys.executable, "-c", "import sys; print('broken'); sys.exit(3)"], tmp_path, 5
    )
    assert not failed.ok and "broken" in failed.output

    missing = orchestrator.run_step(["definitely-not-a-real-command-xyz"], tmp_path, 5)
    assert not missing.ok
    assert "no such file" in missing.output.lower()

    def fake_run(*args, **kwargs):
        raise subprocess.TimeoutExpired(args[0], kwargs["timeout"])

    monkeypatch.setattr(orchestrator.subprocess, "run", fake_run)
    timed_out = orchestrator.run_step([sys.executable, "-c", "pass"], tmp_path, 1)
    assert not timed_out.ok
    assert "timed out after 1s" in timed_out.output


def test_git_refs_are_scoped_per_project(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    (repo / "x.txt").write_text("x", encoding="utf-8")
    subprocess.run(["git", "add", "-A"], cwd=repo, check=True)
    subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "init"],
        cwd=repo, check=True,
    )
    ga = GitManager(repo, tmp_path / "wa", "proj_a")
    gb = GitManager(repo, tmp_path / "wb", "proj_b")
    commit = ga.resolve("HEAD")
    ga.tag("experiment-0001", commit)
    gb.tag("experiment-0001", commit)
    assert ga.mutagen_refs() == ["refs/mutagen/proj_a/experiment-0001"]
    assert gb.mutagen_refs() == ["refs/mutagen/proj_b/experiment-0001"]
