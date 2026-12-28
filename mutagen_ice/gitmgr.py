from __future__ import annotations

import shutil
import subprocess
from pathlib import Path


class GitError(RuntimeError):
    pass


class GitManager:
    """Never touches the original working tree: all candidates live in worktrees."""

    def __init__(self, repo: Path, worktrees_dir: Path, project_id: str | None = None):
        self.repo = repo
        self.worktrees_dir = worktrees_dir
        # Scope candidate refs per project so several project_ids can share an
        # existing repo (no-copy mode) without overwriting each other's history.
        self.ref_prefix = f"refs/mutagen/{project_id}" if project_id else "refs/mutagen"

    def _git(self, *args: str, cwd: Path | None = None) -> str:
        r = subprocess.run(
            ["git", *args], cwd=cwd or self.repo, capture_output=True, text=True, encoding="utf-8"
        )
        if r.returncode != 0:
            raise GitError(f"git {' '.join(args)} failed: {r.stderr.strip()}")
        return r.stdout.strip()

    def resolve(self, ref: str) -> str:
        return self._git("rev-parse", "--verify", f"{ref}^{{commit}}")

    def create_worktree(self, name: str, base_commit: str) -> Path:
        self.worktrees_dir.mkdir(parents=True, exist_ok=True)
        path = self.worktrees_dir / name
        if path.exists():
            self.remove_worktree(path)
        self._git("worktree", "add", "--detach", str(path), base_commit)
        return path

    def checkout_worktree(self, name: str, base_commit: str) -> Path:
        """Create or reuse a persistent worktree checked out at base_commit.

        Reusing the same worktree keeps ignored build artifacts (object caches)
        between experiments: `git reset --hard` restores tracked files and
        `git clean -fd` removes untracked files, but both leave ignored files
        alone. Unchanged files keep their mtime, so incremental builds only
        recompile what actually changed.
        """
        self.worktrees_dir.mkdir(parents=True, exist_ok=True)
        path = self.worktrees_dir / name
        if (path / ".git").exists():
            self._git("reset", "--hard", base_commit, cwd=path)
            self._git("clean", "-fd", cwd=path)
        else:
            if path.exists():
                self.remove_worktree(path)
                if path.exists():
                    shutil.rmtree(path)
            self._git("worktree", "add", "--detach", str(path), base_commit)
        return path

    def remove_worktree(self, path: Path) -> None:
        try:
            self._git("worktree", "remove", "--force", str(path))
        except GitError:
            pass
        self._git("worktree", "prune")

    def prune_worktrees(self) -> None:
        self._git("worktree", "prune")

    def has_changes(self, workdir: Path) -> bool:
        return bool(self._git("status", "--porcelain", cwd=workdir))

    def commit_all(self, workdir: Path, message: str) -> str:
        self._git("add", "-A", cwd=workdir)
        self._git(
            "-c", "user.name=mutagen-ice", "-c", "user.email=mutagen-ice@localhost",
            "commit", "-m", message, cwd=workdir,
        )
        return self._git("rev-parse", "HEAD", cwd=workdir)

    def tag(self, name: str, commit: str) -> None:
        """Keep a ref so candidate commits survive worktree removal and gc."""
        self._git("update-ref", f"{self.ref_prefix}/{name}", commit)

    def delete_ref(self, ref: str) -> None:
        self._git("update-ref", "-d", ref)

    def mutagen_refs(self) -> list[str]:
        out = self._git("for-each-ref", "--format=%(refname)", f"{self.ref_prefix}/")
        return [r for r in out.splitlines() if r.strip()]

    def diff(self, base: str, head: str) -> str:
        return self._git("diff", base, head)
