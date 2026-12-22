from __future__ import annotations

import pytest


@pytest.fixture(autouse=True)
def _isolate_shared_dotenv(monkeypatch, tmp_path):
    """Keep tests independent of the developer's local repository .env."""
    empty = tmp_path / ".env.test-empty"
    empty.write_text("", encoding="utf-8")
    monkeypatch.setenv("MUTAGEN_ENV_FILE", str(empty))
