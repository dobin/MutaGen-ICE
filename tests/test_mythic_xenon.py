from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import pytest

from mutagen_ice.callbacks import available_callbacks, create_callback
from mutagen_ice.config import CallbackConfig, load_config

REPO_ROOT = Path(__file__).resolve().parents[1]
PLUGIN_DIR = REPO_ROOT / "plugin" / "mythic-xenon"


class _FakeResponse:
    def __init__(self, payload):
        self._body = payload if isinstance(payload, bytes) else json.dumps(payload).encode("utf-8")

    def read(self):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def _plugin_module():
    create_callback(
        CallbackConfig(type="mythic-xenon", options={"hasura_secret": "secret"})
    )
    return sys.modules["plugin.mythic-xenon.callback"]


def _load_build_module():
    name = "test_mythic_xenon_build_payload"
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, PLUGIN_DIR / "build_mythic_payload.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def test_mythic_callback_registered_and_config_example_loads():
    callbacks = available_callbacks()
    assert "mythic-xenon" in callbacks
    assert "mythic" in callbacks
    cfg = load_config(PLUGIN_DIR / "config.json")
    check = cfg.functionality_check
    assert check is not None and check.callback is not None
    assert check.callback.type == "mythic-xenon"
    assert check.callback.options["payload_type"] == "xenon"
    assert cfg.build_command and cfg.build_command[0].endswith("agent_compile.py")


def test_mythic_callback_queries_graphql_and_hides_keys(monkeypatch):
    module = _plugin_module()
    calls = []

    def fake_urlopen(request, timeout=None, context=None):
        calls.append(request)
        return _FakeResponse({
            "data": {
                "callback": [
                    {
                        "id": 7,
                        "display_id": 3,
                        "agent_callback_id": "agent-7",
                        "host": "WIN11",
                        "user": "dobin",
                        "process_name": "C:\\xenon.exe",
                        "pid": 1234,
                        "active": True,
                        "os": "Windows",
                        "architecture": "x64",
                        "operation_id": 1,
                        "enc_key": "c2VjcmV0",
                        "dec_key": "c2VjcmV0",
                        "payload": {"uuid": "p-1", "payloadtype": {"name": "xenon"}},
                    },
                    {
                        "id": 8,
                        "display_id": 4,
                        "agent_callback_id": "agent-8",
                        "host": "WIN10",
                        "operation_id": 1,
                        "payload": {"uuid": "p-2", "payloadtype": {"name": "other"}},
                    },
                ]
            }
        })

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)
    client = create_callback(CallbackConfig(
        type="mythic",
        timeout_s=1,
        poll_interval_s=0.01,
        options={
            "hasura_url": "http://127.0.0.1:8080/v1/graphql",
            "hasura_secret": "s3cret",
            "payload_type": "xenon",
        },
    ))
    callbacks = client.list_callbacks()
    assert [c["id"] for c in callbacks] == ["7"]
    assert callbacks[0]["host"] == "WIN11"
    assert callbacks[0]["payload_type"] == "xenon"
    assert "enc_key" not in callbacks[0] and "dec_key" not in callbacks[0]
    assert "session_key" not in callbacks[0]
    assert client.snapshot() == {"7"}

    request = calls[0]
    assert request.method == "POST"
    assert request.full_url == "http://127.0.0.1:8080/v1/graphql"
    assert request.get_header("X-hasura-admin-secret") == "s3cret"
    body = json.loads(request.data.decode())
    assert "MythicCallbacks" in body["query"]


def test_mythic_callback_reports_graphql_errors(monkeypatch):
    module = _plugin_module()

    def fake_urlopen(request, timeout=None, context=None):
        return _FakeResponse({"errors": [{"message": "bad secret"}]})

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)
    client = create_callback(CallbackConfig(
        type="mythic-xenon",
        options={
            "hasura_url": "http://127.0.0.1:8080/v1/graphql",
            "hasura_secret": "wrong",
        },
    ))
    from mutagen_ice.callbacks import CallbackError
    with pytest.raises(CallbackError, match="bad secret"):
        client.list_callbacks()


def test_build_payload_definition_and_create_payload(monkeypatch):
    module = _load_build_module()
    args = module.build_parser().parse_args([
        "--config", "/tmp/agent_config.json",
        "--callback-domain", "http://192.168.88.13:82",
        "--output-type", "exe",
        "--commands", "whoami,ls",
    ])
    definition = module.make_payload_definition(args)
    assert definition["selected_os"] == "Windows"
    assert definition["payload_type"] == "xenon"
    assert definition["commands"] == ["whoami", "ls"]
    assert definition["callback_domains"] == ["http://192.168.88.13:82"]
    params = {p["name"]: p["value"] for p in definition["build_parameters"]}
    assert params["output_type"] == "exe"

    captured = {}

    def fake_urlopen(request, timeout=None, context=None):
        captured["request"] = request
        return _FakeResponse({"uuid": "payload-uuid"})

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)
    payload_uuid = module.create_payload(
        "https://127.0.0.1:7443", "tok", definition, "file-id-123"
    )
    assert payload_uuid == "payload-uuid"
    request = captured["request"]
    assert request.full_url.endswith("/api/v1.4/createpayload_webhook")
    assert request.get_header("Authorization") == "Bearer tok"
    body = json.loads(request.data.decode())
    inner = json.loads(body["input"]["payloadDefinition"])
    assert inner["c2_profiles"][0]["c2_profile"] == "httpx"
    assert inner["c2_profiles"][0]["c2_profile_parameters"]["raw_c2_config"] == "file-id-123"


def test_multipart_upload_encoding(tmp_path, monkeypatch):
    module = _load_build_module()
    config = tmp_path / "agent_config.json"
    config.write_bytes(b'{"name":"x"}')
    captured = {}

    def fake_urlopen(request, timeout=None, context=None):
        captured["request"] = request
        return _FakeResponse({"agent_file_id": "file-id-123"})

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)
    file_id = module.upload_file(
        "https://127.0.0.1:7443", "tok", config, "raw_c2_config"
    )
    assert file_id == "file-id-123"
    request = captured["request"]
    assert request.full_url.endswith("/api/v1.4/task_upload_file_webhook")
    assert request.get_header("Authorization") == "Bearer tok"
    content_type = request.get_header("Content-type")
    assert content_type.startswith("multipart/form-data; boundary=")
    boundary = content_type.split("boundary=", 1)[1]
    body = request.data
    assert f"--{boundary}".encode() in body
    assert b'name="comment"' in body
    assert b'name="file"; filename="agent_config.json"' in body
    assert b'{"name":"x"}' in body


def test_load_dotenv_parses_env_file(tmp_path):
    module = _load_build_module()
    env_file = tmp_path / ".env"
    env_file.write_text(
        '# Mythic credentials\n'
        'export MYTHIC_ADMIN_USER="dobin"\n'
        "MYTHIC_ADMIN_PASSWORD='pa ss'\n"
        'HASURA_SECRET=s3cret # trailing comment\n',
        encoding="utf-8",
    )
    values = module.load_dotenv(env_file)
    assert values["MYTHIC_ADMIN_USER"] == "dobin"
    assert values["MYTHIC_ADMIN_PASSWORD"] == "pa ss"
    assert values["HASURA_SECRET"] == "s3cret"
    assert module.load_dotenv(tmp_path / "missing.env") == {}


def test_synced_source_round_trip(tmp_path):
    module = _load_build_module()
    src = tmp_path / "src"
    dst = tmp_path / "dst"
    src.mkdir()
    dst.mkdir()
    (src / "new.c").write_text("new")
    (dst / "old.c").write_text("old")
    with module.synced_source(src, dst):
        assert (dst / "new.c").read_text() == "new"
        assert not (dst / "old.c").exists()
    assert (dst / "old.c").read_text() == "old"
    assert not (dst / "new.c").exists()
