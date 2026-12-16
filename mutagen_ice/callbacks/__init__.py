"""C2 callback plugin registry.

Adding a new C2 integration: create ``plugin/<name>/callback.py``, subclass
``CallbackIntegration``, decorate it with ``@register_callback`` and implement
``from_config`` + ``list_callbacks``. The module is imported automatically.
"""

from __future__ import annotations

import importlib
import importlib.util
import pkgutil
import sys
from pathlib import Path
from typing import TYPE_CHECKING

from .base import CallbackError, CallbackIntegration

if TYPE_CHECKING:  # pragma: no cover
    from ..config import CallbackConfig

_REGISTRY: dict[str, type[CallbackIntegration]] = {}
_LOADED = False
_PLUGIN_DIR = Path(__file__).resolve().parents[2] / "plugin"


def register_callback(cls: type[CallbackIntegration]) -> type[CallbackIntegration]:
    name = (cls.type_name or cls.__name__).lower()
    if not name:
        raise ValueError("callback plugin must define type_name")
    _REGISTRY[name] = cls
    return cls


def available_callbacks() -> list[str]:
    _load_builtin_callbacks()
    return sorted(_REGISTRY)


def _load_plugin_module(name: str, path: Path) -> None:
    module_name = f"plugin.{name}.callback"
    if module_name in sys.modules:
        return
    spec = importlib.util.spec_from_file_location(module_name, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load callback plugin {name!r} from {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    try:
        spec.loader.exec_module(module)
    except Exception:
        sys.modules.pop(module_name, None)
        raise


def _load_builtin_callbacks() -> None:
    global _LOADED
    if _LOADED:
        return
    _LOADED = True
    # Legacy single-file plugins kept inside the callbacks package.
    for info in pkgutil.iter_modules(__path__):
        if info.name.startswith("_") or info.name == "base":
            continue
        importlib.import_module(f"{__name__}.{info.name}")
    # Per-C2 plugins under <repo>/plugin/<name>/callback.py.
    if _PLUGIN_DIR.is_dir():
        for entry in sorted(_PLUGIN_DIR.iterdir()):
            if not entry.is_dir() or entry.name.startswith((".", "_")):
                continue
            callback = entry / "callback.py"
            if callback.is_file():
                _load_plugin_module(entry.name, callback)


def create_callback(config: "CallbackConfig") -> CallbackIntegration:
    _load_builtin_callbacks()
    plugin = _REGISTRY.get(config.type.lower())
    if plugin is None:
        names = ", ".join(sorted(_REGISTRY)) or "(none)"
        raise ValueError(
            f"unknown callback type {config.type!r}; available: {names}"
        )
    return plugin.from_config(config)


__all__ = [
    "CallbackError",
    "CallbackIntegration",
    "available_callbacks",
    "create_callback",
    "register_callback",
]
