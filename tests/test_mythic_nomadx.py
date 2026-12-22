from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import pytest

from mutagen_ice.callbacks import available_callbacks, create_callback
from mutagen_ice.config import CallbackConfig, load_config

REPO_ROOT = Path(__file__).resolve().parents[1]
PLUGIN_DIR = REPO_ROOT / "plugin" / "mythic-nomadx"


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
        CallbackConfig(type="mythic-nomadx", options={"hasura_secret": "secret"})
    )
    return sys.modules["plugin.mythic-nomadx.callback"]


def _load_build_module():
    name = "test_mythic_nomadx_build_payload"
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, PLUGIN_DIR / "build_mythic_payload.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def test_mythic_nomadx_callback_registered_and_config_example_loads():
    callbacks = available_callbacks()
    assert "mythic-nomadx" in callbacks
    assert "nomadx" in callbacks
    cfg = load_config(PLUGIN_DIR / "config.json")
    check = cfg.functionality_check
    assert check is not None and check.callback is not None
    assert check.callback.type == "mythic-nomadx"
    assert check.callback.options["payload_type"] == "nomadx"
    assert cfg.build_command and cfg.build_command[0].endswith("agent_compile.py")
    assert "--callback-host" in cfg.build_command
    assert "--install-dir" in cfg.build_command
    # The example config's build command must parse with the plugin's CLI.
    build_module = _load_build_module()
    parsed = build_module.build_parser().parse_args(cfg.build_command[1:])
    definition = build_module.make_payload_definition(parsed)
    params = {p["name"]: p["value"] for p in definition["build_parameters"]}
    assert params["output_type"] == "exe"
    assert params["use_direct_syscalls"] is False
    assert definition["c2_profile_parameters"]["callback_port"] == 80


def test_mythic_nomadx_callback_queries_graphql_filters_nomadx_and_hides_keys(monkeypatch):
    _plugin_module()
    calls = []

    def fake_urlopen(request, timeout=None, context=None):
        calls.append(request)
        return _FakeResponse({
            "data": {
                "callback": [
                    {
                        "id": 17,
                        "display_id": 9,
                        "agent_callback_id": "agent-17",
                        "host": "WIN11",
                        "user": "dobin",
                        "process_name": "C:\\x\\nomadx.exe",
                        "pid": 4321,
                        "active": True,
                        "os": "Windows",
                        "architecture": "x64",
                        "operation_id": 1,
                        "enc_key": "c2VjcmV0",
                        "dec_key": "c2VjcmV0",
                        "payload": {"uuid": "p-1", "payloadtype": {"name": "nomadx"}},
                    },
                    {
                        "id": 18,
                        "display_id": 10,
                        "agent_callback_id": "agent-18",
                        "host": "WIN10",
                        "user": "dobin",
                        "operation_id": 1,
                        "payload": {"uuid": "p-2", "payloadtype": {"name": "xenon"}},
                    },
                ]
            }
        })

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)
    client = create_callback(CallbackConfig(
        type="mythic-nomadx",
        timeout_s=1,
        poll_interval_s=0.01,
        options={
            "hasura_url": "http://127.0.0.1:8080/v1/graphql",
            "hasura_secret": "s3cret",
        },
    ))
    callbacks = client.list_callbacks()
    assert [c["id"] for c in callbacks] == ["17"]
    assert callbacks[0]["host"] == "WIN11"
    assert callbacks[0]["payload_type"] == "nomadx"
    assert "enc_key" not in callbacks[0] and "dec_key" not in callbacks[0]
    assert client.snapshot() == {"17"}

    request = calls[0]
    assert request.method == "POST"
    assert request.full_url == "http://127.0.0.1:8080/v1/graphql"
    assert request.get_header("X-hasura-admin-secret") == "s3cret"
    body = json.loads(request.data.decode())
    assert "MythicCallbacks" in body["query"]


def test_mythic_nomadx_callback_alias_and_payload_type_disable(monkeypatch):
    _plugin_module()

    def fake_urlopen(request, timeout=None, context=None):
        return _FakeResponse({
            "data": {
                "callback": [
                    {
                        "id": 1,
                        "payload": {"uuid": "p-1", "payloadtype": {"name": "xenon"}},
                    }
                ]
            }
        })

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)
    client = create_callback(CallbackConfig(
        type="nomadx",
        options={
            "hasura_secret": "s3cret",
            "payload_type": "",
        },
    ))
    callbacks = client.list_callbacks()
    assert [c["id"] for c in callbacks] == ["1"]


def test_mythic_nomadx_callback_reports_graphql_errors(monkeypatch):
    _plugin_module()

    def fake_urlopen(request, timeout=None, context=None):
        return _FakeResponse({"errors": [{"message": "bad secret"}]})

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)
    client = create_callback(CallbackConfig(
        type="mythic-nomadx",
        options={
            "hasura_url": "http://127.0.0.1:8080/v1/graphql",
            "hasura_secret": "wrong",
        },
    ))
    from mutagen_ice.callbacks import CallbackError
    with pytest.raises(CallbackError, match="bad secret"):
        client.list_callbacks()


def test_build_payload_definition_uses_http_profile_and_nomadx_params():
    module = _load_build_module()
    args = module.build_parser().parse_args([
        "--callback-host", "http://192.168.88.13",
        "--callback-port", "80",
        "--callback-interval", "2",
        "--callback-jitter", "15",
        "--output-type", "shellcode",
        "--sleep-mask", "none",
        "--no-use-direct-syscalls",
        "--syscall-mode", "none",
        "--pe-company", "Test Co",
        "--pe-product", "Test Product",
        "--no-enable-anti-sandbox",
        "--commands", "whoami,ls",
    ])
    definition = module.make_payload_definition(args)
    assert definition["selected_os"] == "Windows"
    assert definition["payload_type"] == "nomadx"
    assert definition["commands"] == ["whoami", "ls"]
    assert definition["c2_profile"] == "http"
    c2 = definition["c2_profile_parameters"]
    assert "raw_c2_config" not in c2
    assert c2["callback_host"] == "http://192.168.88.13"
    assert c2["callback_port"] == 80
    assert c2["get_uri"] == "index"
    assert c2["post_uri"] == "data"
    assert c2["query_path_name"] == "q"
    assert c2["AESPSK"] == "aes256_hmac"
    assert c2["encrypted_exchange_check"] is True
    assert c2["callback_interval"] == 2
    assert c2["callback_jitter"] == 15
    assert "User-Agent" in c2["headers"]
    params = {p["name"]: p["value"] for p in definition["build_parameters"]}
    assert params["output_type"] == "shellcode"
    assert params["sleep_mask"] == "none"
    assert params["use_direct_syscalls"] is False
    assert params["syscall_mode"] == "none"
    assert params["pe_company"] == "Test Co"
    assert params["pe_product"] == "Test Product"
    assert params["enable_anti_sandbox"] is False
    assert params["alloc_strategy"] == "memory_hole"
    assert params["enable_pe_metadata"] is True
    assert params["verify_tls"] is True
    assert params["enable_dllmain_start"] is False


def test_build_payload_leading_slash_uris_are_stripped():
    module = _load_build_module()
    args = module.build_parser().parse_args([
        "--get-uri", "/custom_get",
        "--post-uri", "/custom_post",
    ])
    c2 = module.make_payload_definition(args)["c2_profile_parameters"]
    assert c2["get_uri"] == "custom_get"
    assert c2["post_uri"] == "custom_post"


def test_create_payload_request_shape(monkeypatch):
    module = _load_build_module()
    args = module.build_parser().parse_args([
        "--callback-host", "http://192.168.88.13",
        "--callback-port", "80",
    ])
    definition = module.make_payload_definition(args)
    captured = {}

    def fake_urlopen(request, timeout=None, context=None):
        captured["request"] = request
        return _FakeResponse({"uuid": "payload-uuid"})

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)
    payload_uuid = module.create_payload("https://127.0.0.1:7443", "tok", definition)
    assert payload_uuid == "payload-uuid"
    request = captured["request"]
    assert request.full_url.endswith("/api/v1.4/createpayload_webhook")
    assert request.get_header("Authorization") == "Bearer tok"
    body = json.loads(request.data.decode())
    inner = json.loads(body["input"]["payloadDefinition"])
    assert inner["payload_type"] == "nomadx"
    profile = inner["c2_profiles"][0]
    assert profile["c2_profile"] == "http"
    assert "raw_c2_config" not in profile["c2_profile_parameters"]
    assert profile["c2_profile_parameters"]["callback_host"] == "http://192.168.88.13"
    assert profile["c2_profile_parameters"]["callback_port"] == 80
    assert any(p["name"] == "sleep_mask" for p in inner["build_parameters"])


def test_synced_source_replaces_only_agent_entries_and_restores(tmp_path):
    module = _load_build_module()
    src = tmp_path / "src"
    dst = tmp_path / "dst"
    (src / "src").mkdir(parents=True)
    (src / "nomadx" / "custom-donut").mkdir(parents=True)
    (src / "build.zig").write_text("new build")
    (src / "build.zig.zon").write_text("new zon")
    (src / "src" / "new.zig").write_text("new")
    (src / "nomadx" / "custom-donut" / "donut.c").write_text("new donut")

    (dst / "src").mkdir(parents=True)
    (dst / "tools").mkdir()
    (dst / "nomadx" / "mythic").mkdir(parents=True)
    (dst / "nomadx" / "custom-donut").mkdir(parents=True)
    (dst / "build.zig").write_text("old build")
    (dst / "build.zig.zon").write_text("old zon")
    (dst / "src" / "old.zig").write_text("old")
    (dst / "main.py").write_text("service")
    (dst / "tools" / "pe_fix.py").write_text("tools")
    (dst / "nomadx" / "mythic" / "cmd.py").write_text("commands")
    (dst / "nomadx" / "custom-donut" / "old.c").write_text("old donut")

    with module.synced_source(src, dst):
        assert (dst / "build.zig").read_text() == "new build"
        assert (dst / "build.zig.zon").read_text() == "new zon"
        assert (dst / "src" / "new.zig").read_text() == "new"
        assert not (dst / "src" / "old.zig").exists()
        assert (dst / "nomadx" / "custom-donut" / "donut.c").read_text() == "new donut"
        assert not (dst / "nomadx" / "custom-donut" / "old.c").exists()
        # Service files are not touched by the sync.
        assert (dst / "main.py").read_text() == "service"
        assert (dst / "tools" / "pe_fix.py").read_text() == "tools"
        assert (dst / "nomadx" / "mythic" / "cmd.py").read_text() == "commands"

    assert (dst / "build.zig").read_text() == "old build"
    assert (dst / "build.zig.zon").read_text() == "old zon"
    assert (dst / "src" / "old.zig").read_text() == "old"
    assert not (dst / "src" / "new.zig").exists()
    assert (dst / "nomadx" / "custom-donut" / "old.c").read_text() == "old donut"
    assert not (dst / "nomadx" / "custom-donut" / "donut.c").exists()
    assert (dst / "main.py").read_text() == "service"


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


def test_synced_source_rejects_incomplete_source(tmp_path):
    module = _load_build_module()
    src = tmp_path / "src"
    src.mkdir()
    with pytest.raises(RuntimeError, match="incomplete"):
        with module.synced_source(src, tmp_path / "dst"):
            pass
