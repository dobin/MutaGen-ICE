from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class CallbackConfig:
    """Generic C2 callback plugin settings.

    ``type`` selects a plugin registered from ``plugin/<name>/callback.py``; the
    remaining C2-specific fields are passed through in ``options`` and validated
    by the plugin itself.
    """

    type: str
    timeout_s: float = 30.0  # how long to wait for a new callback after execution
    poll_interval_s: float = 1.0
    options: dict = field(default_factory=dict)


@dataclass
class FunctionalityCheckConfig:
    """Optional post-build check that the program still executes / calls back."""

    enabled: bool = True
    command: list[str] | None = None  # None: derive from oracle_command + droppath/runtime_s
    droppath: str | None = None  # e.g. C:\rededr\data (whitelisted drop directory)
    runtime_s: int | None = None  # override detonate.py --runtime
    timeout_s: int = 120
    require_callback: bool | None = None  # default: true when callback is configured
    callback: CallbackConfig | None = None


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


_FUNCTIONALITY_KEYS = {
    "enabled", "command", "droppath", "runtime_s", "runtime", "timeout_s",
    "require_callback", "callback",
}
_CALLBACK_COMMON_KEYS = {"type", "timeout_s", "poll_interval_s"}


def parse_callback_config(raw) -> CallbackConfig | None:
    """Parse a generic plugin callback section, e.g. ``{"type": "adaptixc2", ...}``."""
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise ValueError("functionality_check.callback must be an object")
    cb_type = raw.get("type")
    if not isinstance(cb_type, str) or not cb_type.strip():
        raise ValueError("functionality_check.callback.type is required")
    options = {k: v for k, v in raw.items() if k not in _CALLBACK_COMMON_KEYS}
    return CallbackConfig(
        type=cb_type.strip(),
        timeout_s=float(raw.get("timeout_s", 30.0)),
        poll_interval_s=float(raw.get("poll_interval_s", 1.0)),
        options=options,
    )


def parse_functionality_check(raw) -> FunctionalityCheckConfig | None:
    """Parse the optional ``functionality_check`` config section.

    Accepted forms: absent/false (disabled), true (execution check only, command
    derived from oracle_command), or an object with ``enabled``, ``command``,
    ``droppath``, ``runtime_s``, ``timeout_s``, ``require_callback`` and a
    pluggable ``callback`` object (``type`` + C2-specific fields).
    """
    if raw is None or raw is False:
        return None
    if raw is True:
        return FunctionalityCheckConfig(enabled=True, require_callback=False)
    if not isinstance(raw, dict):
        raise ValueError("functionality_check must be a boolean or an object")
    if not raw.get("enabled", True):
        return None

    callback_raw = raw.get("callback")
    if callback_raw is None:
        # Backwards-compatible shorthand: a single top-level plugin dict,
        # e.g. {"adaptixc2": {"endpoint": ...}}.
        plugin_dicts = {
            k: v for k, v in raw.items()
            if k not in _FUNCTIONALITY_KEYS and isinstance(v, dict)
        }
        if len(plugin_dicts) == 1:
            cb_type, options = next(iter(plugin_dicts.items()))
            callback_raw = {"type": cb_type, **options}
        elif plugin_dicts:
            raise ValueError(
                "functionality_check has multiple callback blocks; use a single "
                "functionality_check.callback object with a 'type' field"
            )
    callback = parse_callback_config(callback_raw)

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
        require = callback is not None
    require = bool(require)
    if require and callback is None:
        raise ValueError(
            "functionality_check.require_callback is true but no callback is configured"
        )
    return FunctionalityCheckConfig(
        enabled=True,
        command=command,
        droppath=droppath,
        runtime_s=runtime_s,
        timeout_s=int(raw.get("timeout_s", 120)),
        require_callback=require,
        callback=callback,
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
