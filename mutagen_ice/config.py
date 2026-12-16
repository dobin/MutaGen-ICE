from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class Config:
    project_id: str
    repo_path: Path
    work_dir: Path
    oracle_command: list[str]
    build_command: list[str] | None = None
    test_command: list[str] | None = None
    base_ref: str = "HEAD"
    source_path: Path | None = None  # original project; `init` copies it to repo_path
    exe_path: str | None = None  # built executable, relative to the repo root
    msvc: bool = False  # MSVC project (Windows): locate msbuild via vswhere when not on PATH
    copy_exclude: list[str] = field(
        default_factory=lambda: [".git", ".vs", "x64", "Debug", "Release", "*.user"]
    )
    oracle_timeout_s: int = 3600
    step_timeout_s: int = 1800
    agent_timeout_s: int = 1800
    max_iterations: int = 5
    analyst_agent: str = "analyst"
    implementer_agent: str = "implementer"
    opencode_model: str | None = None
    threat_intel: bool = True  # look up Defender threat names in the defendersearch API
    threat_intel_url: str = "https://defendersearch.r00ted.ch/api/threat"
    threat_intel_timeout_s: float = 10.0

    @property
    def db_path(self) -> Path:
        return self.work_dir / "experiments.db"

    @property
    def worktrees_dir(self) -> Path:
        return self.work_dir / "worktrees"

    @property
    def artifacts_dir(self) -> Path:
        return self.work_dir / "artifacts"

    @property
    def threat_intel_cache_path(self) -> Path:
        return self.work_dir / "threat_intel_cache.json"


PROJECTS_DIR = Path(__file__).resolve().parent.parent / "projects"


def resolve_config_path(arg: str | Path) -> Path:
    """Accept a config file path or a registered project name (projects/<name>/config.json)."""
    p = Path(arg)
    if p.is_file():
        return p.resolve()
    registered = PROJECTS_DIR / str(arg) / "config.json"
    if registered.is_file():
        return registered
    raise FileNotFoundError(f"no config file or registered project named {str(arg)!r}")


def register_project(config_file: str | Path, cfg: Config) -> Path:
    """Copy the config to projects/<project_id>/config.json with all paths made absolute."""
    raw = json.loads(Path(config_file).read_text(encoding="utf-8"))
    raw["repo_path"] = str(cfg.repo_path)
    raw["work_dir"] = str(cfg.work_dir)
    if cfg.source_path:
        raw["source_path"] = str(cfg.source_path)
    dest = PROJECTS_DIR / cfg.project_id / "config.json"
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(json.dumps(raw, indent=2) + "\n", encoding="utf-8")
    return dest


def load_config(path: str | Path) -> Config:
    path = resolve_config_path(path)
    raw = json.loads(path.read_text(encoding="utf-8"))
    base = path.parent

    def resolve(p: str) -> Path:
        q = Path(p)
        return q if q.is_absolute() else (base / q).resolve()

    raw.pop("acceptance", None)  # obsolete: success is defined by alert changes
    work = resolve(raw.pop("work_dir", ".mutagen"))
    src_raw = raw.pop("source_path", None)
    source = resolve(src_raw) if src_raw else None
    repo_raw = raw.pop("repo_path", None)
    if repo_raw:
        repo = resolve(repo_raw)
    elif source:
        repo = work / "repo"  # local working copy
    else:
        raise ValueError("config needs repo_path or source_path")
    return Config(repo_path=repo, work_dir=work, source_path=source, **raw)
