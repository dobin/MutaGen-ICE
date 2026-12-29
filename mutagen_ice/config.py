from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

from .env import (
    OracleBackend,
    default_oracle_command,
    expand_env,
    load_env,
    oracle_backend,
)

# Functionality checks strip cloud-absorber waiting, so their harness is
# bounded by runtime_s plus a fixed startup/upload margin. Scenario runs wait
# for the absorber, whose duration is configured server-side, so they use a
# separate fixed hang guard instead of deriving a deadline from runtime_s.
FUNCTIONALITY_STARTUP_MARGIN_S = 30
DEFAULT_ORACLE_RUNTIME_S = 10
DEFAULT_FUNCTIONALITY_RUNTIME_S = 10


def derive_functionality_timeout_s(
    runtime_s: int | None,
    default_runtime_s: int = DEFAULT_FUNCTIONALITY_RUNTIME_S,
) -> int:
    runtime = default_runtime_s if runtime_s is None else int(runtime_s)
    return max(30, runtime + FUNCTIONALITY_STARTUP_MARGIN_S)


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
    require_callback: bool | None = None  # default: true when callback is configured
    callback: CallbackConfig | None = None


@dataclass
class C2Scenario:
    """One C2 scenario (e.g. start a program or inject into a process).

    ``commands`` are C2 agent commands sent through the callback plugin.
    """

    name: str
    commands: list[str] = field(default_factory=list)
    description: str = ""
    enabled: bool = True
    timeout_s: float = 30.0
    wait_for_result: bool = True
    expect_contains: list[str] = field(default_factory=list)
    expect_regex: str | None = None


@dataclass
class C2ScenariosConfig:
    """Configuration for post-run C2 scenarios."""

    enabled: bool = True
    scenarios: list[C2Scenario] = field(default_factory=list)
    command: list[str] | None = None  # detonation command; None derives from oracle_command
    droppath: str | None = None
    runtime_s: int | None = None
    callback: CallbackConfig | None = None
    max_iterations: int | None = None  # None: fall back to top-level max_iterations


@dataclass
class Config:
    project_id: str
    repo_path: Path
    work_dir: Path
    oracle_command: list[str]
    oracle_backend: OracleBackend | None = None
    oracle_runtime_s: int = DEFAULT_ORACLE_RUNTIME_S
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
    c2_scenarios: C2ScenariosConfig | None = None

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


def validate_project_id(project_id: str) -> str:
    if not isinstance(project_id, str) or not project_id.strip():
        raise ValueError("project_id is required")
    project_id = project_id.strip()
    if project_id in (".", "..") or Path(project_id).name != project_id:
        raise ValueError(f"project_id must be a single directory name, got {project_id!r}")
    if not all(ch.isalnum() or ch in "._-" for ch in project_id):
        raise ValueError(
            "project_id may only contain letters, digits, '_', '.', and '-'"
        )
    return project_id


def default_work_dir(project_id: str) -> Path:
    """Central per-project state directory: projects/<project_id>/."""
    return (PROJECTS_DIR / validate_project_id(project_id)).resolve()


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
    """Copy the config to projects/<project_id>/config.json.

    Explicitly configured paths are made absolute because the registered config
    lives in a different directory than the plugin config it came from. Paths
    derived from ``project_id`` (central ``work_dir``, ``repo_path`` under it)
    are intentionally left out so they keep following ``project_id``.
    """
    raw = json.loads(Path(config_file).read_text(encoding="utf-8"))
    if cfg.source_path:
        raw["source_path"] = str(cfg.source_path)
    if "repo_path" in raw:
        raw["repo_path"] = str(cfg.repo_path)
    if "work_dir" in raw:
        raw["work_dir"] = str(cfg.work_dir)
    dest = PROJECTS_DIR / cfg.project_id / "config.json"
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(json.dumps(raw, indent=2) + "\n", encoding="utf-8")
    return dest


_FUNCTIONALITY_KEYS = {
    "enabled", "command", "droppath", "runtime_s", "runtime",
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


def parse_functionality_check(
    raw, default_runtime_s: int | None = None
) -> FunctionalityCheckConfig | None:
    """Parse the optional ``functionality_check`` config section.

    Accepted forms: absent/false (disabled), true (execution check only, command
    derived from oracle_command), or an object with ``enabled``, ``command``,
    ``droppath``, ``runtime_s``, ``require_callback`` and a pluggable
    ``callback`` object (``type`` + C2-specific fields).
    """
    if raw is None or raw is False:
        return None
    if raw is True:
        return FunctionalityCheckConfig(
            enabled=True, runtime_s=default_runtime_s, require_callback=False
        )
    if not isinstance(raw, dict):
        raise ValueError("functionality_check must be a boolean or an object")
    if not raw.get("enabled", True):
        return None
    unknown = {
        key for key, value in raw.items()
        if key not in _FUNCTIONALITY_KEYS and not isinstance(value, dict)
    }
    if unknown:
        raise ValueError(
            "functionality_check has unknown field(s): " + ", ".join(sorted(unknown))
        )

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
    runtime_s = (
        int(runtime_raw) if runtime_raw is not None else default_runtime_s
    )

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
        require_callback=require,
        callback=callback,
    )


_C2_SCENARIO_KEYS = {
    "name", "description", "enabled", "commands", "agent_commands", "timeout_s",
    "wait_for_result", "expect_contains", "expect_regex",
}
_C2_SCENARIOS_KEYS = {
    "enabled", "scenarios", "command", "droppath", "runtime_s", "runtime",
    "callback", "max_iterations",
}


def _string_list(value, field_name: str, *, allow_string: bool = False) -> list[str]:
    if allow_string and isinstance(value, str):
        return [value]
    if not isinstance(value, list) or not all(isinstance(x, str) for x in value):
        expected = "a string or a list of strings" if allow_string else "a list of strings"
        raise ValueError(f"{field_name} must be {expected}")
    return list(value)


def _command_list(value, field_name: str) -> list[str]:
    if not isinstance(value, list) or not value or not all(isinstance(x, str) for x in value):
        raise ValueError(f"{field_name} must be a non-empty list of strings")
    return list(value)


def parse_c2_scenario(raw, index: int) -> C2Scenario:
    where = f"c2_scenarios.scenarios[{index}]"
    if not isinstance(raw, dict):
        raise ValueError(f"{where} must be an object")
    unknown = set(raw) - _C2_SCENARIO_KEYS
    if unknown:
        raise ValueError(f"{where} has unknown field(s): {', '.join(sorted(unknown))}")
    name = raw.get("name")
    if not isinstance(name, str) or not name.strip():
        raise ValueError(f"{where}.name is required")
    name = name.strip()

    commands_raw = raw.get("commands", raw.get("agent_commands", []))
    commands = _string_list(commands_raw, f"{where}.commands", allow_string=True)
    commands = [c for c in commands if c.strip()]
    if not commands:
        raise ValueError(f"{where} must configure at least one agent command in 'commands'")

    timeout_raw = raw.get("timeout_s", 30.0)
    try:
        timeout_s = float(timeout_raw)
    except (TypeError, ValueError) as e:
        raise ValueError(f"{where}.timeout_s must be a positive number") from e
    if timeout_s <= 0:
        raise ValueError(f"{where}.timeout_s must be a positive number")

    expect_contains_raw = raw.get("expect_contains", [])
    expect_contains = _string_list(
        expect_contains_raw, f"{where}.expect_contains", allow_string=True
    )
    expect_regex = raw.get("expect_regex")
    if expect_regex is not None:
        if not isinstance(expect_regex, str) or not expect_regex:
            raise ValueError(f"{where}.expect_regex must be a non-empty string")
        try:
            import re

            re.compile(expect_regex)
        except re.error as e:
            raise ValueError(f"{where}.expect_regex is invalid: {e}") from e

    return C2Scenario(
        name=name,
        commands=commands,
        description=str(raw.get("description", "")),
        enabled=bool(raw.get("enabled", True)),
        timeout_s=timeout_s,
        wait_for_result=bool(raw.get("wait_for_result", True)),
        expect_contains=expect_contains,
        expect_regex=expect_regex,
    )


def parse_c2_scenarios(
    raw,
    fallback: FunctionalityCheckConfig | None = None,
    default_runtime_s: int | None = None,
) -> C2ScenariosConfig | None:
    """Parse the optional ``c2_scenarios`` config section.

    The detonation settings and callback plugin may be inherited from
    ``functionality_check`` when omitted here, so a project can reuse the
    existing whitelisted-drop-path/callback setup.
    """
    if raw is None or raw is False:
        return None
    if isinstance(raw, list):
        raw = {"scenarios": raw}
    if not isinstance(raw, dict):
        raise ValueError("c2_scenarios must be an object or a list of scenarios")
    if not raw.get("enabled", True):
        return None
    unknown = set(raw) - _C2_SCENARIOS_KEYS
    if unknown:
        raise ValueError(
            "c2_scenarios has unknown field(s): " + ", ".join(sorted(unknown))
        )
    scenarios_raw = raw.get("scenarios")
    if not isinstance(scenarios_raw, list) or not scenarios_raw:
        raise ValueError("c2_scenarios.scenarios must be a non-empty list")
    scenarios = [parse_c2_scenario(item, i) for i, item in enumerate(scenarios_raw)]
    seen: set[str] = set()
    for scenario in scenarios:
        if scenario.name in seen:
            raise ValueError(f"c2_scenarios has duplicate scenario name {scenario.name!r}")
        seen.add(scenario.name)
    enabled_scenarios = [s for s in scenarios if s.enabled]
    if not enabled_scenarios:
        raise ValueError("c2_scenarios has no enabled scenarios")

    callback_raw = raw.get("callback")
    if callback_raw is not None:
        callback = parse_callback_config(callback_raw)
    else:
        callback = fallback.callback if fallback is not None else None

    command = raw.get("command")
    if command is not None:
        command = _command_list(command, "c2_scenarios.command")
    elif fallback is not None and fallback.command is not None:
        command = list(fallback.command)

    droppath = raw.get("droppath")
    if droppath is None and fallback is not None:
        droppath = fallback.droppath
    if droppath is not None:
        droppath = str(droppath)

    runtime_raw = raw.get("runtime_s", raw.get("runtime"))
    if runtime_raw is not None:
        runtime_s = int(runtime_raw)
    elif default_runtime_s is not None:
        runtime_s = int(default_runtime_s)
    else:
        runtime_s = DEFAULT_ORACLE_RUNTIME_S

    max_iterations_raw = raw.get("max_iterations")
    max_iterations = None
    if max_iterations_raw is not None:
        if isinstance(max_iterations_raw, bool):
            raise ValueError("c2_scenarios.max_iterations must be a positive integer")
        try:
            max_iterations = int(max_iterations_raw)
        except (TypeError, ValueError) as e:
            raise ValueError("c2_scenarios.max_iterations must be a positive integer") from e
        if max_iterations <= 0:
            raise ValueError("c2_scenarios.max_iterations must be a positive integer")

    if callback is None:
        raise ValueError(
            "c2_scenarios requires a callback plugin (set c2_scenarios.callback "
            "or functionality_check.callback) to detect the running agent"
        )
    return C2ScenariosConfig(
        enabled=True,
        scenarios=enabled_scenarios,
        command=command,
        droppath=droppath,
        runtime_s=runtime_s,
        callback=callback,
        max_iterations=max_iterations,
    )


def snapshot_config(cfg: "Config") -> dict:
    """Settings pinned with a completed ``run`` snapshot.

    Later scenario phases use the snapshot commit and these settings so changing
    the project config does not silently alter the frozen seed behaviour.
    """
    data = {
        "base_ref": cfg.base_ref,
        "build_command": cfg.build_command,
        "test_command": cfg.test_command,
        "oracle_command": cfg.oracle_command,
        "oracle_runtime_s": cfg.oracle_runtime_s,
        "exe_path": cfg.exe_path,
        "msvc": cfg.msvc,
    }
    if cfg.functionality_check is not None:
        data["functionality_check"] = {
            "droppath": cfg.functionality_check.droppath,
            "runtime_s": cfg.functionality_check.runtime_s,
            "require_callback": cfg.functionality_check.require_callback,
            "callback_type": (
                cfg.functionality_check.callback.type
                if cfg.functionality_check.callback is not None
                else None
            ),
        }
    return data


def load_config(path: str | Path) -> Config:
    path = resolve_config_path(path)
    raw = json.loads(path.read_text(encoding="utf-8"))
    base = path.parent
    env = load_env(base)
    raw = expand_env(raw, env)
    runtime_raw = raw.pop("oracle_runtime_s", None)
    if runtime_raw is None:
        oracle_runtime_s = DEFAULT_ORACLE_RUNTIME_S
    else:
        if isinstance(runtime_raw, bool):
            raise ValueError("oracle_runtime_s must be a positive integer")
        try:
            oracle_runtime_s = int(runtime_raw)
        except (TypeError, ValueError) as e:
            raise ValueError("oracle_runtime_s must be a positive integer") from e
        if oracle_runtime_s <= 0:
            raise ValueError("oracle_runtime_s must be a positive integer")
    backend = None
    if "oracle_command" not in raw:
        backend = oracle_backend(env)
        raw["oracle_command"] = expand_env(
            default_oracle_command(env, runtime_s=oracle_runtime_s), env
        )

    def resolve(p: str) -> Path:
        q = Path(p)
        return q if q.is_absolute() else (base / q).resolve()

    raw.pop("acceptance", None)  # obsolete: success is defined by alert changes
    functionality_check = parse_functionality_check(
        raw.pop("functionality_check", None), default_runtime_s=oracle_runtime_s
    )
    c2_scenarios = parse_c2_scenarios(
        raw.pop("c2_scenarios", None),
        fallback=functionality_check,
        default_runtime_s=oracle_runtime_s,
    )
    if backend is not None:
        # Backend-specific CLI options: e.g. detonatecmd.py waits for cloud
        # absorption on oracle/scenario runs but not for the functionality check.
        if functionality_check is not None and functionality_check.command is None:
            functionality_check.command = expand_env(
                backend.functionality_command(
                    functionality_check.droppath, functionality_check.runtime_s
                ),
                env,
            )
        if c2_scenarios is not None and c2_scenarios.command is None:
            c2_scenarios.command = expand_env(
                backend.scenario_command(c2_scenarios.droppath, c2_scenarios.runtime_s),
                env,
            )
    project_id = raw.get("project_id")
    if not isinstance(project_id, str) or not project_id.strip():
        raise ValueError("config needs project_id")
    project_id = validate_project_id(project_id)
    raw["project_id"] = project_id
    work_raw = raw.pop("work_dir", None)
    if work_raw is None:
        # Central default: each project_id gets its own directory under projects/.
        work = default_work_dir(project_id)
    else:
        work = resolve(str(work_raw))
    src_raw = raw.pop("source_path", None)
    source = resolve(src_raw) if src_raw else None
    repo_raw = raw.pop("repo_path", None)
    if repo_raw:
        repo = resolve(str(repo_raw))
    elif source:
        repo = work / "repo"  # local working copy
    else:
        raise ValueError("config needs repo_path or source_path")
    return Config(
        repo_path=repo,
        work_dir=work,
        source_path=source,
        oracle_backend=backend,
        oracle_runtime_s=oracle_runtime_s,
        functionality_check=functionality_check,
        c2_scenarios=c2_scenarios,
        **raw,
    )
