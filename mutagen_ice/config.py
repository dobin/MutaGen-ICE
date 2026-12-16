from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class AdaptixC2Config:
    """Connection settings for the AdaptixC2 teamserver HTTP API."""

    endpoint: str
    username: str = "operator1"
    password: str = "pass"
    version: str = "v1.2"
    verify_tls: bool = False  # the teamserver uses a self-signed certificate by default
    request_timeout_s: float = 10.0
    timeout_s: float = 30.0  # how long to wait for a new beacon after execution
    poll_interval_s: float = 1.0


@dataclass
class FunctionalityCheckConfig:
    """Optional post-build check that the program still executes / calls back."""

    enabled: bool = True
    command: list[str] | None = None  # None: derive from oracle_command + droppath/runtime_s
    droppath: str | None = None  # e.g. C:\rededr\data (whitelisted drop directory)
    runtime_s: int | None = None  # override detonate.py --runtime
    timeout_s: int = 120
    require_callback: bool | None = None  # default: true when adaptixc2 is configured
    adaptixc2: AdaptixC2Config | None = None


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
    functionality_check: FunctionalityCheckConfig | None = None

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


def parse_functionality_check(raw) -> FunctionalityCheckConfig | None:
    """Parse the optional ``functionality_check`` config section.

    Accepted forms: absent/false (disabled), true (execution check only, command
    derived from oracle_command), or an object with ``enabled``, ``command``,
    ``droppath``, ``runtime_s``, ``timeout_s``, ``require_callback`` and
    ``adaptixc2`` settings.
    """
    if raw is None or raw is False:
        return None
    if raw is True:
        return FunctionalityCheckConfig(enabled=True, require_callback=False)
    if not isinstance(raw, dict):
        raise ValueError("functionality_check must be a boolean or an object")
    if not raw.get("enabled", True):
        return None

    adapter_raw = raw.get("adaptixc2")
    if adapter_raw is None and isinstance(raw.get("callback"), dict):
        callback = raw["callback"]
        if callback.get("type") == "adaptixc2":
            adapter_raw = callback
    adaptix = None
    if adapter_raw is not None:
        if not isinstance(adapter_raw, dict):
            raise ValueError("functionality_check.adaptixc2 must be an object")
        endpoint = adapter_raw.get("endpoint")
        if not endpoint:
            raise ValueError("functionality_check.adaptixc2.endpoint is required")
        adaptix = AdaptixC2Config(
            endpoint=str(endpoint),
            username=str(adapter_raw.get("username", "operator1")),
            password=str(adapter_raw.get("password", "pass")),
            version=str(adapter_raw.get("version", "v1.2")),
            verify_tls=bool(adapter_raw.get("verify_tls", False)),
            request_timeout_s=float(adapter_raw.get("request_timeout_s", 10.0)),
            timeout_s=float(adapter_raw.get("timeout_s", 30.0)),
            poll_interval_s=float(adapter_raw.get("poll_interval_s", 1.0)),
        )

    command = raw.get("command")
    if command is not None:
        if not isinstance(command, list) or not all(isinstance(x, str) for x in command):
            raise ValueError("functionality_check.command must be a list of strings")
        command = list(command)
    droppath = raw.get("droppath")
    if droppath is not None:
        droppath = str(droppath)
    runtime_raw = raw.get("runtime_s", raw.get("runtime"))
    runtime_s = int(runtime_raw) if runtime_raw is not None else None

    require = raw.get("require_callback")
    if require is None:
        require = adaptix is not None
    require = bool(require)
    if require and adaptix is None:
        raise ValueError(
            "functionality_check.require_callback is true but functionality_check.adaptixc2 is not configured"
        )
    return FunctionalityCheckConfig(
        enabled=True,
        command=command,
        droppath=droppath,
        runtime_s=runtime_s,
        timeout_s=int(raw.get("timeout_s", 120)),
        require_callback=require,
        adaptixc2=adaptix,
    )


def load_config(path: str | Path) -> Config:
    path = resolve_config_path(path)
    raw = json.loads(path.read_text(encoding="utf-8"))
    base = path.parent

    def resolve(p: str) -> Path:
        q = Path(p)
        return q if q.is_absolute() else (base / q).resolve()

    raw.pop("acceptance", None)  # obsolete: success is defined by alert changes
    functionality_check = parse_functionality_check(raw.pop("functionality_check", None))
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
    return Config(
        repo_path=repo,
        work_dir=work,
        source_path=source,
        functionality_check=functionality_check,
        **raw,
    )
