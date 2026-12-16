"""Generic C2 callback integration interface.

A callback plugin observes a C2 server and reports active sessions. The
functionality check snapshots the existing IDs before execution and polls for a
new one after execution. C2-specific details (API endpoints, auth, response
parsing) live in the plugin modules next to this file.
"""

from __future__ import annotations

import time
from abc import ABC, abstractmethod
from typing import TYPE_CHECKING

if TYPE_CHECKING:  # pragma: no cover
    from ..config import CallbackConfig


class CallbackError(RuntimeError):
    """A callback integration request failed."""


class CallbackIntegration(ABC):
    """Base class for C2 callback plugins."""

    type_name: str = ""
    label: str = "C2 callback"

    def __init__(self, timeout_s: float = 30.0, poll_interval_s: float = 1.0):
        self.timeout_s = timeout_s
        self.poll_interval_s = poll_interval_s

    @classmethod
    @abstractmethod
    def from_config(cls, config: "CallbackConfig") -> "CallbackIntegration":
        """Build a plugin instance from its generic config section."""

    @abstractmethod
    def list_callbacks(self) -> list[dict]:
        """Return active callbacks/beacons, each with a unique ``id`` field."""

    @staticmethod
    def _callback_id(callback: dict) -> str:
        value = callback.get("id", callback.get("a_id", ""))
        return "" if value is None else str(value)

    def snapshot(self) -> set[str]:
        """Return the IDs of all callbacks currently known to the C2 server."""
        return {self._callback_id(cb) for cb in self.list_callbacks() if self._callback_id(cb)}

    def wait_for_new_callback(
        self, before_ids: set[str], timeout_s: float | None = None
    ) -> dict | None:
        """Poll until a callback with an ID not in ``before_ids`` appears."""
        wait = self.timeout_s if timeout_s is None else timeout_s
        deadline = time.monotonic() + wait
        while True:
            new_callbacks = [
                cb
                for cb in self.list_callbacks()
                if self._callback_id(cb) and self._callback_id(cb) not in before_ids
            ]
            if new_callbacks:
                return new_callbacks[0]
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None
            time.sleep(min(max(self.poll_interval_s, 0.05), remaining))
