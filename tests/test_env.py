from __future__ import annotations

import json

import pytest

from mutagen_ice.config import load_config
from mutagen_ice.env import default_oracle_command, expand_env, load_env, parse_env_file


def test_parse_env_file_handles_quotes_comments_and_export(tmp_path):
    env_file = tmp_path / ".env"
    env_file.write_text(
        "# comment\n"
        "export FOO=\"hello world\"\n"
        "BAR='single quoted'\n"
        "BAZ=plain # trailing comment\n"
        "EMPTY=\n",
        encoding="utf-8",
    )
    values = parse_env_file(env_file)
    assert values["FOO"] == "hello world"
    assert values["BAR"] == "single quoted"
    assert values["BAZ"] == "plain"
    assert values["EMPTY"] == ""
    assert parse_env_file(tmp_path / "missing.env") == {}


def test_load_env_prefers_process_env(tmp_path, monkeypatch):
    env_file = tmp_path / ".env"
    env_file.write_text("FOO=from-file\nBAR=bar\n", encoding="utf-8")
    monkeypatch.setenv("MUTAGEN_ENV_FILE", str(env_file))
    monkeypatch.setenv("FOO", "from-process")
    env = load_env()
    assert env["FOO"] == "from-process"
    assert env["BAR"] == "bar"


def test_expand_env_supports_defaults_and_missing_error():
    env = {"CALLBACK_IP": "10.0.0.5", "DROPPATH": r"C:\drop"}
    value = {
        "url": "http://${CALLBACK_IP}:8080",
        "path": "${DROPPATH}",
        "fallback": "${MISSING:-default}",
        "list": ["${CALLBACK_IP}"],
    }
    assert expand_env(value, env) == {
        "url": "http://10.0.0.5:8080",
        "path": r"C:\drop",
        "fallback": "default",
        "list": ["10.0.0.5"],
    }
    with pytest.raises(ValueError, match="MISSING"):
        expand_env("${MISSING}", env)


def test_default_oracle_command_uses_shared_env():
    env = {
        "DETONATE_PY": "/opt/detonate.py",
        "DETONATOR_SERVER": "http://10.0.0.2:8080",
    }
    assert default_oracle_command(env) == [
        "python3",
        "/opt/detonate.py",
        "--file",
        "{exe}",
        "--server",
        "http://10.0.0.2:8080",
        "--json",
    ]
    env["DETONATE_PYTHON"] = "/usr/bin/python3"
    assert default_oracle_command(env)[0] == "/usr/bin/python3"
    env["MUTAGEN_ORACLE_COMMAND"] = '["python3", "/x/detonate.py", "--file", "{exe}"]'
    assert default_oracle_command(env) == ["python3", "/x/detonate.py", "--file", "{exe}"]
    env["MUTAGEN_ORACLE_COMMAND"] = "/usr/bin/python3 /x/detonate.py --json"
    assert default_oracle_command(env) == ["/usr/bin/python3", "/x/detonate.py", "--json"]


@pytest.mark.parametrize(
    ("value", "message"),
    [
        ("[not-json", "not valid JSON"),
        ('["python3", 1]', "list of strings"),
        ("   ", "empty"),
    ],
)
def test_default_oracle_command_rejects_invalid_override(value, message):
    with pytest.raises(ValueError, match=message):
        default_oracle_command({"MUTAGEN_ORACLE_COMMAND": value})


def test_load_env_reads_dotenv_next_to_config(tmp_path, monkeypatch):
    monkeypatch.delenv("MUTAGEN_ENV_FILE", raising=False)
    cfg_dir = tmp_path / "project"
    cfg_dir.mkdir()
    (cfg_dir / ".env").write_text("MUTAGEN_TEST_LOCAL=local-value\n", encoding="utf-8")
    monkeypatch.delenv("MUTAGEN_TEST_LOCAL", raising=False)
    assert load_env(cfg_dir)["MUTAGEN_TEST_LOCAL"] == "local-value"


def test_load_config_expands_shared_env_and_defaults_oracle(tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    repo.mkdir()
    env_file = tmp_path / ".env"
    env_file.write_text(
        "DETONATE_PY=/opt/detonate.py\n"
        "DETONATOR_SERVER=http://detonator:8080\n"
        "CALLBACK_IP=10.1.2.3\n"
        "DROPPATH=C:\\whitelist\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("MUTAGEN_ENV_FILE", str(env_file))
    cfg_file = tmp_path / "config.json"
    cfg_file.write_text(json.dumps({
        "project_id": "p",
        "repo_path": str(repo),
        "work_dir": str(tmp_path / "work"),
        "build_command": ["build", "--host", "${CALLBACK_IP}:8080"],
        "functionality_check": {
            "enabled": True,
            "droppath": "${DROPPATH}",
            "require_callback": False,
        },
    }), encoding="utf-8")

    cfg = load_config(cfg_file)
    assert cfg.build_command == ["build", "--host", "10.1.2.3:8080"]
    assert cfg.functionality_check.droppath == r"C:\whitelist"
    assert cfg.oracle_command == [
        "python3",
        "/opt/detonate.py",
        "--file",
        "{exe}",
        "--server",
        "http://detonator:8080",
        "--json",
    ]


def test_load_config_keeps_explicit_oracle_override(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    cfg_file = tmp_path / "config.json"
    cfg_file.write_text(json.dumps({
        "project_id": "p",
        "repo_path": str(repo),
        "work_dir": str(tmp_path / "work"),
        "oracle_command": ["custom-oracle", "--file", "{exe}"],
    }), encoding="utf-8")
    cfg = load_config(cfg_file)
    assert cfg.oracle_command == ["custom-oracle", "--file", "{exe}"]


def test_plugin_configs_use_shared_env(monkeypatch):
    from pathlib import Path

    from mutagen_ice.config import resolve_config_path

    repo_root = Path(__file__).resolve().parent.parent
    monkeypatch.setenv("CALLBACK_IP", "10.9.8.7")
    monkeypatch.setenv("DROPPATH", r"D:\custom-drop")
    monkeypatch.setenv("DETONATOR_SERVER", "http://oracle:9999")
    for name in ("adaptixc2", "havoc", "merlin", "metasploit", "mythic-nomadx", "mythic-xenon", "sliver"):
        cfg = load_config(resolve_config_path(repo_root / "plugin" / name / "config.json"))
        assert cfg.oracle_command[cfg.oracle_command.index("--server") + 1] == "http://oracle:9999"
        assert cfg.functionality_check.droppath == r"D:\custom-drop"
        assert cfg.functionality_check.timeout_s is None
