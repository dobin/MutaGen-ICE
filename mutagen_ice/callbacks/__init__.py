"""C2 callback plugin registry.

Adding a new C2 integration: create ``callbacks/<name>.py``, subclass
``CallbackIntegration``, decorate it with ``@register_callback`` and implement
``from_config`` + ``list_callbacks``. The module is imported automatically.
"""

from __future__ import annotations

import importlib
import pkgutil
from typing import TYPE_CHECKING

from .base import CallbackError, CallbackIntegration

if TYPE_CHECKING:  # pragma: no cover
    from ..config import CallbackConfig

_REGISTRY: dict[str, type[CallbackIntegration]] = {}
_LOADED = False


def register_callback(cls: type[CallbackIntegration]) -> type[CallbackIntegration]:
    name = (cls.type_name or cls.__name__).lower()
    if not name:
        raise ValueError("callback plugin must define type_name")
    _REGISTRY[name] = cls
    return cls


def available_callbacks() -> list[str]:
    _load_builtin_callbacks()
    return sorted(_REGISTRY)


def _load_builtin_callbacks() -> None:
    global _LOADED
    if _LOADED:
        return
    _LOADED = True
    for info in pkgutil.iter_modules(__path__):
        if info.name.startswith("_") or info.name == "base":
            continue
        importlib.import_module(f"{__name__}.{info.name}")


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
