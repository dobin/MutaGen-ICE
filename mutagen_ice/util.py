from __future__ import annotations

import os
import shlex
import subprocess


def format_command(cmd: list[str]) -> str:
    """Render a command line for logs/errors using the host platform's quoting."""
    return subprocess.list2cmdline(cmd) if os.name == "nt" else shlex.join(cmd)


def set_cli_option(command: list[str], flag: str, value: str) -> list[str]:
    """Set or append a ``--flag value`` / ``--flag=value`` CLI option."""
    out = list(command)
    for i, arg in enumerate(out):
        if arg == flag:
            if i + 1 < len(out):
                out[i + 1] = value
            else:
                out.append(value)
            return out
        if arg.startswith(flag + "="):
            out[i] = f"{flag}={value}"
            return out
    out.extend([flag, value])
    return out


def remove_cli_flag(command: list[str], flag: str) -> list[str]:
    """Remove a boolean CLI flag (``--flag`` or ``--flag=...``) from a command."""
    return [arg for arg in command if arg != flag and not arg.startswith(flag + "=")]
