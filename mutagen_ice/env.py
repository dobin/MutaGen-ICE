"""Shared lab environment (``.env``) loading and config placeholder expansion.

All plugins can use the same lab-specific values (DetonatorAgent oracle,
callback IP, drop path, ...) without duplicating them in every ``config.json``.
Plugin-specific settings stay in the plugin config itself.

Values are read from ``.env`` in the repository root (and optionally next to the
config file); variables already present in the process environment win.
Strings in config files may reference them as ``${VAR}`` or ``${VAR:-default}``.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path

from .util import set_cli_option

REPO_ROOT = Path(__file__).resolve().parent.parent

DEFAULT_DETONATE_PY = "/home/dobin/repos/detonate.py"
DEFAULT_DETONATE_CMD = "/home/dobin/repos/detonatecmd.py"
DEFAULT_DETONATOR_SERVER = "http://windev.lan:8080"
DEFAULT_DETONATOR_URL = "http://localhost:8000"
DEFAULT_CALLBACK_IP = "192.168.88.13"
DEFAULT_DROPPATH = r"C:\rededr\data"

_ENV_REF = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}")


def _parse_env_line(line: str) -> tuple[str, str] | None:
    stripped = line.strip()
    if not stripped or stripped.startswith("#"):
        return None
    if stripped.startswith("export "):
        stripped = stripped[len("export "):].strip()
    if "=" not in stripped:
        return None
    key, value = stripped.split("=", 1)
    key = key.strip()
    value = value.strip()
    if not key:
        return None
    if value and value[0] in ("'", '"'):
        quote = value[0]
        # Find the matching closing quote (honouring backslash escapes in
        # double-quoted values) and ignore any trailing comment.
        chars: list[str] = []
        escaped = False
        for ch in value[1:]:
            if escaped:
                chars.append(ch)
                escaped = False
            elif ch == "\\" and quote == '"':
                escaped = True
            elif ch == quote:
                break
            else:
                chars.append(ch)
        value = "".join(chars)
    else:
        value = re.split(r"\s+#", value, maxsplit=1)[0].rstrip()
    return key, value


def parse_env_file(path: str | Path) -> dict[str, str]:
    """Parse a simple KEY=VALUE ``.env`` file."""
    env: dict[str, str] = {}
    try:
        text = Path(path).expanduser().read_text(encoding="utf-8")
    except OSError:
        return env
    for line in text.splitlines():
        parsed = _parse_env_line(line)
        if parsed is not None:
            key, value = parsed
            env[key] = value
    return env


def load_env(config_dir: str | Path | None = None) -> dict[str, str]:
    """Return the merged shared environment (process env overrides ``.env``)."""
    env: dict[str, str] = {}
    override = os.environ.get("MUTAGEN_ENV_FILE")
    if override is not None:
        if override.strip():
            env.update(parse_env_file(override))
    else:
        paths = [REPO_ROOT / ".env"]
        if config_dir is not None:
            config_env = Path(config_dir).resolve() / ".env"
            if config_env not in paths:
                paths.append(config_env)
        for path in paths:
            env.update(parse_env_file(path))
    env.update(os.environ)
    return env


def env_value(name: str, default: str | None = None, config_dir: str | Path | None = None) -> str | None:
    value = load_env(config_dir).get(name)
    if value is None or value == "":
        return default
    return value


def expand_env(value, env: dict[str, str]):
    """Recursively replace ``${VAR}`` / ``${VAR:-default}`` in config values."""
    if isinstance(value, str):
        def replace(match: re.Match[str]) -> str:
            name, default = match.group(1), match.group(2)
            if env.get(name) not in (None, ""):
                return str(env[name])
            if default is not None:
                return default
            raise ValueError(
                f"environment variable {name!r} referenced in config is not set; "
                "add it to .env or export it"
            )

        return _ENV_REF.sub(replace, value)
    if isinstance(value, list):
        return [expand_env(item, env) for item in value]
    if isinstance(value, dict):
        return {key: expand_env(item, env) for key, item in value.items()}
    return value


def _with_run_options(
    command: list[str], droppath: str | None, runtime_s: int | None
) -> list[str]:
    cmd = list(command)
    if droppath is not None:
        cmd = set_cli_option(cmd, "--droppath", droppath)
    if runtime_s is not None:
        cmd = set_cli_option(cmd, "--runtime", str(runtime_s))
    return cmd


@dataclass(frozen=True)
class DetonateAgentBackend:
    """DetonatorAgent direct: ``detonate.py --server ... --file ... --json``."""

    python: str
    script: str
    server: str
    name: str = field(default="detonate", init=False)

    def oracle_command(self, runtime_s: int | None = None) -> list[str]:
        return _with_run_options(
            [
                self.python,
                self.script,
                "--file", "{exe}",
                "--server", self.server,
                "--json",
            ],
            None,
            runtime_s,
        )

    def functionality_command(
        self, droppath: str | None = None, runtime_s: int | None = None
    ) -> list[str]:
        # detonate.py's runtime includes EDR event absorption.
        return _with_run_options(self.oracle_command(), droppath, runtime_s)

    def scenario_command(
        self, droppath: str | None = None, runtime_s: int | None = None
    ) -> list[str]:
        return self.functionality_command(droppath, runtime_s)

    def describe(self) -> str:
        return (
            f"oracle backend: {self.name} "
            f"script={self.script} server={self.server}"
        )


@dataclass(frozen=True)
class DetonatorApiBackend:
    """Detonator API/router: ``detonatecmd.py --url ... --profile ...``."""

    python: str
    script: str
    url: str
    profile: str
    name: str = field(default="detonatecmd", init=False)

    def _command(self, *, wait_absorber: bool) -> list[str]:
        cmd = [
            self.python,
            self.script,
            "--url", self.url,
            "--profile", self.profile,
        ]
        if wait_absorber:
            cmd.append("--wait-absorber")
        cmd.extend(["--json", "{exe}"])
        return cmd

    def oracle_command(self, runtime_s: int | None = None) -> list[str]:
        # Oracle runs need the cloud-EDR absorber result (e.g. MDE).
        return _with_run_options(
            self._command(wait_absorber=True), None, runtime_s
        )

    def functionality_command(
        self, droppath: str | None = None, runtime_s: int | None = None
    ) -> list[str]:
        # Functionality only needs execution/callback, not delayed cloud alerts.
        return _with_run_options(
            self._command(wait_absorber=False), droppath, runtime_s
        )

    def scenario_command(
        self, droppath: str | None = None, runtime_s: int | None = None
    ) -> list[str]:
        return _with_run_options(
            self._command(wait_absorber=True), droppath, runtime_s
        )

    def describe(self) -> str:
        return (
            f"oracle backend: {self.name} "
            f"script={self.script} server={self.url} profile={self.profile}"
        )


OracleBackend = DetonateAgentBackend | DetonatorApiBackend

_DETONATE_AGENT_NAMES = {"detonate", "detonate.py", "detonatoragent", "agent"}
_DETONATOR_API_NAMES = {
    "detonatecmd", "detonatecmd.py", "detonator", "detonatorcmd", "detonatorcmd.py",
}


def oracle_backend(env: dict[str, str]) -> OracleBackend:
    """Select the oracle backend from ``.env``.

    ``MUTAGEN_ORACLE_BACKEND`` explicitly selects ``detonate`` (detonate.py,
    direct DetonatorAgent) or ``detonatecmd`` (detonatecmd.py, Detonator API).
    When omitted, the basename of ``DETONATE_PY`` is used, preserving the
    previous detonate.py default.
    """
    python = "python3"
    detonate_py = env.get("DETONATE_PY") or DEFAULT_DETONATE_PY
    kind = (env.get("MUTAGEN_ORACLE_BACKEND") or "").strip().lower()
    if not kind:
        kind = (
            "detonatecmd"
            if Path(detonate_py).name.lower().startswith("detonatecmd")
            else "detonate"
        )
    if kind in _DETONATE_AGENT_NAMES:
        return DetonateAgentBackend(
            python=python,
            script=detonate_py,
            server=env.get("DETONATOR_SERVER") or DEFAULT_DETONATOR_SERVER,
        )
    if kind in _DETONATOR_API_NAMES:
        script = env.get("DETONATE_CMD")
        if not script:
            script = (
                detonate_py
                if Path(detonate_py).name.lower().startswith("detonatecmd")
                else DEFAULT_DETONATE_CMD
            )
        profile = (env.get("DETONATOR_PROFILE") or "").strip()
        if not profile:
            raise ValueError(
                "DETONATOR_PROFILE is required for the detonatecmd oracle backend "
                "(MUTAGEN_ORACLE_BACKEND=detonatecmd)"
            )
        return DetonatorApiBackend(
            python=python,
            script=script,
            url=(
                env.get("DETONATOR_URL")
                or env.get("DETONATOR_SERVER")
                or DEFAULT_DETONATOR_URL
            ),
            profile=profile,
        )
    raise ValueError(
        f"unknown MUTAGEN_ORACLE_BACKEND {kind!r}; "
        "expected 'detonate' or 'detonatecmd'"
    )


def default_oracle_command(
    env: dict[str, str], runtime_s: int | None = None
) -> list[str]:
    """Build the shared oracle command from ``.env``.

    A plugin config can still set its own ``oracle_command`` to override this.
    """
    return oracle_backend(env).oracle_command(runtime_s=runtime_s)


def describe_oracle_command(command: list[str]) -> str:
    """Summarize an explicit oracle command (script, server/url, profile)."""
    if not command:
        return "oracle command: <empty>"
    script = command[0]
    rest = list(command[1:])
    if Path(script).name.lower().startswith("python") and rest:
        script = rest.pop(0)

    def option(*names: str) -> str | None:
        for index, arg in enumerate(rest[:-1]):
            if arg in names:
                return rest[index + 1]
        return None

    name = (
        "detonatecmd"
        if Path(script).name.lower().startswith("detonatecmd")
        else "detonate"
        if Path(script).name.lower().startswith("detonate")
        else "custom"
    )
    parts = [f"oracle backend: {name}", f"script={script}"]
    server = option("--server", "--url")
    if server is not None:
        parts.append(f"server={server}")
    profile = option("--profile")
    if profile is not None:
        parts.append(f"profile={profile}")
    return " ".join(parts)
