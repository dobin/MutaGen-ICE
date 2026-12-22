"""Shared lab environment (``.env``) loading and config placeholder expansion.

All plugins can use the same lab-specific values (DetonatorAgent oracle,
callback IP, drop path, ...) without duplicating them in every ``config.json``.
Plugin-specific settings stay in the plugin config itself.

Values are read from ``.env`` in the repository root (and optionally next to the
config file); variables already present in the process environment win.
Strings in config files may reference them as ``${VAR}`` or ``${VAR:-default}``.
"""

from __future__ import annotations

import json
import os
import re
import shlex
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

DEFAULT_DETONATE_PY = "/home/dobin/repos/detonate.py"
DEFAULT_DETONATOR_SERVER = "http://windev.lan:8080"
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


def default_oracle_command(env: dict[str, str]) -> list[str]:
    """Build the shared DetonatorAgent oracle command from ``.env``.

    A plugin config can still set its own ``oracle_command`` to override this.
    """
    override = env.get("MUTAGEN_ORACLE_COMMAND")
    if override:
        text = override.strip()
        if text.startswith("["):
            try:
                command = json.loads(text)
            except ValueError as exc:
                raise ValueError(f"MUTAGEN_ORACLE_COMMAND is not valid JSON: {exc}") from exc
            if not isinstance(command, list) or not all(isinstance(item, str) for item in command):
                raise ValueError("MUTAGEN_ORACLE_COMMAND JSON must be a list of strings")
            return command
        command = shlex.split(text)
        if not command:
            raise ValueError("MUTAGEN_ORACLE_COMMAND is empty")
        return command
    python = env.get("DETONATE_PYTHON") or "python3"
    detonate_py = env.get("DETONATE_PY") or DEFAULT_DETONATE_PY
    server = env.get("DETONATOR_SERVER") or DEFAULT_DETONATOR_SERVER
    return [
        python,
        detonate_py,
        "--file", "{exe}",
        "--server", server,
        "--json",
    ]
