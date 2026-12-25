from __future__ import annotations

import pytest

from mutagen_ice.callbacks.base import CallbackError, CallbackIntegration
from mutagen_ice.config import CallbackConfig


class _SequenceClient(CallbackIntegration):
    type_name = "sequence"

    def __init__(self, responses, timeout_s=0.05, poll_interval_s=0.05):
        super().__init__(timeout_s=timeout_s, poll_interval_s=poll_interval_s)
        self.responses = list(responses)
        self.calls = 0

    @classmethod
    def from_config(cls, config: CallbackConfig) -> "_SequenceClient":
        return cls([])

    def list_callbacks(self):
        self.calls += 1
        return self.responses.pop(0) if len(self.responses) > 1 else self.responses[0]


def test_snapshot_normalizes_ids_and_ignores_incomplete_callbacks():
    client = _SequenceClient([
        [{"id": "a"}, {"a_id": "b"}, {"id": ""}, {"name": "no-id"}, {"a_id": None}],
    ])
    assert client.snapshot() == {"a", "b"}


def test_wait_for_new_callback_ignores_existing_and_returns_new():
    client = _SequenceClient([
        [{"id": "old"}],
        [{"id": "old"}, {"id": "new", "computer": "win11"}],
    ])
    found = client.wait_for_new_callback({"old"}, timeout_s=0.2)
    assert found is not None
    assert found["id"] == "new"
    assert found["computer"] == "win11"
    assert client.calls == 2


def test_wait_for_new_callback_times_out():
    client = _SequenceClient([[{"id": "old"}]], timeout_s=0.05, poll_interval_s=0.05)
    assert client.wait_for_new_callback({"old"}, timeout_s=0.05) is None
    assert client.calls >= 1


def test_callback_base_helpers_and_unsupported_command():
    result = CallbackIntegration.command_result(
        False,
        "shell whoami",
        stdout="out",
        stderr="err",
        message="failed",
        task_id="t1",
    )
    assert result == {
        "ok": False,
        "command": "shell whoami",
        "output": "out\nerr",
        "stdout": "out",
        "stderr": "err",
        "message": "failed",
        "task_id": "t1",
    }

    client = _SequenceClient([[]])
    with pytest.raises(CallbackError, match="does not support executing agent commands"):
        client.execute_command("cb", "shell whoami")
