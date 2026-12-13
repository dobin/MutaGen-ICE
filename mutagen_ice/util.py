from __future__ import annotations

import os
import shlex
import subprocess


def format_command(cmd: list[str]) -> str:
    """Render a command line for logs/errors using the host platform's quoting."""
    return subprocess.list2cmdline(cmd) if os.name == "nt" else shlex.join(cmd)
