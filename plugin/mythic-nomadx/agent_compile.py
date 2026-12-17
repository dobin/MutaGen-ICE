#!/usr/bin/env python3
"""Compatibility wrapper for the Mythic NomadX payload build tool.

Mirrors the AdaptixC2/Xenon plugins' ``agent_compile.py`` entry point. All
arguments are forwarded to ``build_mythic_payload.py`` in this plugin directory.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from build_mythic_payload import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
