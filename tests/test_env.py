from __future__ import annotations

import json

import pytest

from mutagen_ice.config import load_config
from mutagen_ice.env import (
    default_oracle_command,
    expand_env,
    load_env,
    oracle_backend,
    parse_env_file,
)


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
    env = {"CALLBACK_IP": "10.0.0.5", "WHITELISTED_DROPPATH": r"C:\drop"}
    value = {
        "url": "http://${CALLBACK_IP}:8080",
        "path": "${WHITELISTED_DROPPATH}",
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
    assert default_oracle_command(env)[0] == "python3"
    assert default_oracle_command(env, runtime_s=45)[-2:] == ["--runtime", "45"]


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
        "WHITELISTED_DROPPATH=C:\\whitelist\n",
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
            "droppath": "${WHITELISTED_DROPPATH}",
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
        "--runtime",
        "10",
    ]
    assert cfg.oracle_runtime_s == 10
    assert cfg.functionality_check.runtime_s == 10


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


def test_oracle_backend_detonatecmd_builds_commands():
    env = {
        "MUTAGEN_ORACLE_BACKEND": "detonatecmd",
        "DETONATE_CMD": "/opt/detonatecmd.py",
        "DETONATOR_URL": "http://detonator:8000",
        "DETONATOR_PROFILE": "mde",
    }
    backend = oracle_backend(env)
    assert backend.name == "detonatecmd"
    assert backend.describe() == (
        "oracle backend: detonatecmd script=/opt/detonatecmd.py "
        "server=http://detonator:8000 profile=mde"
    )
    assert default_oracle_command(env) == [
        "python3", "/opt/detonatecmd.py",
        "--url", "http://detonator:8000", "--profile", "mde",
        "--wait-absorber", "--json", "{exe}",
    ]
    assert backend.functionality_command(r"C:\drop", 10) == [
        "python3", "/opt/detonatecmd.py",
        "--url", "http://detonator:8000", "--profile", "mde",
        "--json", "{exe}", "--droppath", r"C:\drop", "--runtime", "10",
    ]
    assert default_oracle_command(env, runtime_s=30) == [
        "python3", "/opt/detonatecmd.py",
        "--url", "http://detonator:8000", "--profile", "mde",
        "--wait-absorber", "--json", "{exe}", "--runtime", "30",
    ]


def test_oracle_backend_infers_detonatecmd_from_script_and_requires_profile():
    env = {"DETONATE_PY": "/opt/detonatecmd.py", "DETONATOR_URL": "http://x:8000"}
    with pytest.raises(ValueError, match="DETONATOR_PROFILE"):
        oracle_backend(env)
    env["DETONATOR_PROFILE"] = "mde"
    assert default_oracle_command(env)[1:4] == [
        "/opt/detonatecmd.py", "--url", "http://x:8000",
    ]


def test_load_config_derives_backend_functionality_without_absent_wait(tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    repo.mkdir()
    env_file = tmp_path / ".env"
    env_file.write_text(
        "MUTAGEN_ORACLE_BACKEND=detonatecmd\n"
        "DETONATE_CMD=/opt/detonatecmd.py\n"
        "DETONATOR_URL=http://detonator:8000\n"
        "DETONATOR_PROFILE=mde\n"
        "WHITELISTED_DROPPATH=C:\\drop\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("MUTAGEN_ENV_FILE", str(env_file))
    cfg_file = tmp_path / "config.json"
    cfg_file.write_text(json.dumps({
        "project_id": "p",
        "repo_path": str(repo),
        "work_dir": str(tmp_path / "work"),
        "functionality_check": {
            "enabled": True,
            "droppath": "${WHITELISTED_DROPPATH}",
            "runtime_s": 10,
            "require_callback": False,
        },
        "c2_scenarios": {
            "scenarios": [{"name": "x", "commands": ["whoami"]}],
            "callback": {"type": "adaptixc2"},
        },
    }), encoding="utf-8")

    cfg = load_config(cfg_file)
    assert cfg.oracle_command == [
        "python3", "/opt/detonatecmd.py",
        "--url", "http://detonator:8000", "--profile", "mde",
        "--wait-absorber", "--json", "{exe}", "--runtime", "10",
    ]
    func = cfg.functionality_check.command
    assert "--wait-absorber" not in func
    assert func[func.index("--droppath") + 1] == r"C:\drop"
    assert func[func.index("--runtime") + 1] == "10"
    scenario = cfg.c2_scenarios.command
    assert "--wait-absorber" in scenario
    assert scenario[scenario.index("--runtime") + 1] == "10"


def test_load_config_oracle_runtime_is_default_for_functionality_and_scenarios(
    tmp_path, monkeypatch
):
    repo = tmp_path / "repo"
    repo.mkdir()
    env_file = tmp_path / ".env"
    env_file.write_text(
        "MUTAGEN_ORACLE_BACKEND=detonatecmd\n"
        "DETONATE_CMD=/opt/detonatecmd.py\n"
        "DETONATOR_URL=http://detonator:8000\n"
        "DETONATOR_PROFILE=mde\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("MUTAGEN_ENV_FILE", str(env_file))

    def write_cfg(name, runtime=None, extra=None):
        cfg = {
            "project_id": "p",
            "repo_path": str(repo),
            "work_dir": str(tmp_path / "work"),
            "functionality_check": {"enabled": True, "require_callback": False},
            "c2_scenarios": {
                "scenarios": [{"name": "x", "commands": ["whoami"]}],
                "callback": {"type": "adaptixc2"},
            },
        }
        if runtime is not None:
            cfg["oracle_runtime_s"] = runtime
        if extra:
            cfg.update(extra)
        path = tmp_path / name
        path.write_text(json.dumps(cfg), encoding="utf-8")
        return load_config(path)

    cfg = write_cfg("config.json", runtime=45)
    assert cfg.oracle_runtime_s == 45
    assert cfg.oracle_command[cfg.oracle_command.index("--runtime") + 1] == "45"
    func = cfg.functionality_check.command
    assert func[func.index("--runtime") + 1] == "45"
    scenario = cfg.c2_scenarios.command
    assert scenario[scenario.index("--runtime") + 1] == "45"

    # Explicit per-mode runtime values still override the top-level default.
    override = write_cfg("override.json", runtime=45, extra={
        "functionality_check": {
            "enabled": True, "runtime_s": 12, "require_callback": False,
        },
        "c2_scenarios": {
            "runtime_s": 75,
            "scenarios": [{"name": "x", "commands": ["whoami"]}],
            "callback": {"type": "adaptixc2"},
        },
    })
    assert override.functionality_check.runtime_s == 12
    assert override.c2_scenarios.runtime_s == 75
    assert override.functionality_check.command[-2:] == ["--runtime", "12"]
    assert override.c2_scenarios.command[-2:] == ["--runtime", "75"]

    with pytest.raises(ValueError, match="oracle_runtime_s"):
        write_cfg("bad.json", runtime=0)


def test_load_config_defaults_to_central_project_work_dir(tmp_path, monkeypatch):
    import mutagen_ice.config as config_mod

    projects = tmp_path / "projects"
    monkeypatch.setattr(config_mod, "PROJECTS_DIR", projects)
    source = tmp_path / "source"
    source.mkdir()
    cfg_file = tmp_path / "config.json"
    cfg_file.write_text(json.dumps({
        "project_id": "my_proj",
        "source_path": str(source),
    }), encoding="utf-8")

    cfg = load_config(cfg_file)
    assert cfg.project_id == "my_proj"
    assert cfg.work_dir == (projects / "my_proj").resolve()
    assert cfg.repo_path == (projects / "my_proj" / "repo").resolve()
    assert cfg.source_path == source.resolve()


def test_load_config_keeps_distinct_project_ids_in_distinct_dirs(tmp_path, monkeypatch):
    import mutagen_ice.config as config_mod

    projects = tmp_path / "projects"
    monkeypatch.setattr(config_mod, "PROJECTS_DIR", projects)
    source = tmp_path / "source"
    source.mkdir()
    configs = []
    for project_id in ("test_a", "test_b"):
        path = tmp_path / f"{project_id}.json"
        path.write_text(json.dumps({
            "project_id": project_id,
            "source_path": str(source),
        }), encoding="utf-8")
        configs.append(load_config(path))
    a, b = configs
    assert a.work_dir != b.work_dir
    assert a.repo_path != b.repo_path
    assert a.work_dir == (projects / "test_a").resolve()
    assert b.work_dir == (projects / "test_b").resolve()


def test_register_project_keeps_derived_paths_following_project_id(tmp_path, monkeypatch):
    import mutagen_ice.config as config_mod
    from mutagen_ice.config import register_project

    projects = tmp_path / "projects"
    monkeypatch.setattr(config_mod, "PROJECTS_DIR", projects)
    source = tmp_path / "source"
    source.mkdir()
    cfg_file = tmp_path / "config.json"
    cfg_file.write_text(json.dumps({
        "project_id": "proj",
        "source_path": str(source),
    }), encoding="utf-8")
    cfg = load_config(cfg_file)

    dest = register_project(cfg_file, cfg)
    assert dest == projects / "proj" / "config.json"
    raw = json.loads(dest.read_text(encoding="utf-8"))
    assert raw["source_path"] == str(source.resolve())
    assert "work_dir" not in raw
    assert "repo_path" not in raw
    reloaded = load_config(dest)
    assert reloaded.work_dir == cfg.work_dir
    assert reloaded.repo_path == cfg.repo_path


def test_load_config_rejects_unsafe_project_id(tmp_path, monkeypatch):
    import mutagen_ice.config as config_mod

    monkeypatch.setattr(config_mod, "PROJECTS_DIR", tmp_path / "projects")
    cfg_file = tmp_path / "config.json"
    cfg_file.write_text(json.dumps({
        "project_id": "../escape",
        "source_path": str(tmp_path),
    }), encoding="utf-8")
    with pytest.raises(ValueError, match="project_id"):
        load_config(cfg_file)


def test_plugin_configs_use_shared_env(monkeypatch):
    from pathlib import Path

    from mutagen_ice.config import resolve_config_path

    repo_root = Path(__file__).resolve().parent.parent
    monkeypatch.setenv("CALLBACK_IP", "10.9.8.7")
    monkeypatch.setenv("WHITELISTED_DROPPATH", r"D:\custom-drop")
    monkeypatch.setenv("DETONATOR_SERVER", "http://oracle:9999")
    for name in ("adaptixc2", "havoc", "merlin", "metasploit", "mythic-nomadx", "mythic-xenon", "sliver"):
        cfg = load_config(resolve_config_path(repo_root / "plugin" / name / "config.json"))
        assert cfg.oracle_command[cfg.oracle_command.index("--server") + 1] == "http://oracle:9999"
        assert cfg.functionality_check.droppath == r"D:\custom-drop"
