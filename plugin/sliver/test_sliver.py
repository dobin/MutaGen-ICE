from __future__ import annotations

import importlib.util
import json
import os
import platform
import sys
from pathlib import Path

import pytest

from mutagen_ice.callbacks import CallbackError, available_callbacks, create_callback
from mutagen_ice.config import CallbackConfig, load_config

REPO_ROOT = Path(__file__).resolve().parents[2]
PLUGIN_DIR = Path(__file__).resolve().parent

FAKE_MCP_SCRIPT = '''#!/usr/bin/env python3
import json
import sys

state_path = None
for index, arg in enumerate(sys.argv):
    if arg == "--config" and index + 1 < len(sys.argv):
        state_path = sys.argv[index + 1] + ".state"

for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    message = json.loads(line)
    method = message.get("method")
    if "id" not in message:
        continue
    if method == "initialize":
        result = {
            "protocolVersion": "2024-11-05",
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "fake-sliver", "version": "1.0"},
        }
    elif method == "tools/call":
        try:
            with open(state_path, "r", encoding="utf-8") as handle:
                state = json.load(handle)
        except Exception:
            state = {"sessions": [], "sessions_count": 0, "beacons": [], "beacons_count": 0}
        result = {
            "content": [{"type": "text", "text": json.dumps(state)}],
            "structuredContent": state,
        }
    else:
        result = {}
    print(json.dumps({"jsonrpc": "2.0", "id": message["id"], "result": result}), flush=True)
'''


def _load_agent_compile():
    name = "test_sliver_agent_compile"
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, PLUGIN_DIR / "agent_compile.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def _callback_module():
    create_callback(
        CallbackConfig(
            type="sliver",
            options={"client_binary": "sliver-client", "config": "/tmp/cfg"},
        )
    )
    return sys.modules["plugin.sliver.callback"]


def test_sliver_callback_registered_and_example_config_loads():
    assert "sliver" in available_callbacks()
    cfg = load_config(PLUGIN_DIR / "config.json")
    assert cfg.project_id == "sliver"
    assert cfg.repo_path == Path("/home/dobin/repos/sliver")
    assert cfg.source_path is None
    assert cfg.exe_path == "dist/beacon.exe"
    assert cfg.build_command and cfg.build_command[0].endswith("agent_compile.py")
    check = cfg.functionality_check
    assert check is not None and check.callback is not None
    assert check.callback.type == "sliver"
    assert check.callback.options["client_binary"] == "/home/dobin/repos/sliver/sliver-client"
    assert check.callback.options["config"] == "/home/dobin/.sliver-client/configs/mutagen.cfg"
    assert check.callback.timeout_s == 60

    module = _load_agent_compile()
    parsed = module.parse_args(cfg.build_command[1:])
    assert parsed.os == "windows"
    assert parsed.arch == "amd64"
    assert parsed.seconds == 5
    assert parsed.jitter == 30
    assert parsed.http == "192.168.88.13:8080?force-http=true"
    assert parsed.out == "dist/beacon.exe"
    assert parsed.config == "/home/dobin/.sliver-client/configs/mutagen.cfg"


def test_sliver_callback_extracts_and_summarizes_payload():
    module = _callback_module()
    state = {
        "sessions": [
            {"id": "sess-1", "name": "alpha", "is_dead": False},
            {"id": "sess-dead", "name": "dead", "is_dead": True},
        ],
        "beacons": [
            {"id": "beacon-1", "name": "beta", "hostname": "WIN11", "is_dead": False},
            {"id": "beacon-dead", "name": "gone", "is_dead": True},
        ],
    }
    # structuredContent takes priority
    extracted = module.extract_callback_list({"structuredContent": state})
    assert extracted is state
    # content text fallback
    extracted_text = module.extract_callback_list(
        {"content": [{"type": "text", "text": json.dumps(state)}]}
    )
    assert extracted_text == state
    callbacks = module.summarize_list_payload(extracted)
    assert [(c["id"], c["kind"]) for c in callbacks] == [
        ("sess-1", "session"),
        ("beacon-1", "beacon"),
    ]
    assert callbacks[1]["hostname"] == "WIN11"
    with pytest.raises(CallbackError):
        module.extract_callback_list({"content": [{"type": "text", "text": "not json"}]})


def test_sliver_callback_mcp_subprocess_and_wait(tmp_path):
    module = _callback_module()
    config = tmp_path / "operator.cfg"
    config.write_text("{}", encoding="utf-8")
    script = tmp_path / "fake-sliver-client"
    script.write_text(FAKE_MCP_SCRIPT, encoding="utf-8")
    script.chmod(0o755)
    state_file = Path(str(config) + ".state")
    state_file.write_text(
        json.dumps(
            {
                "sessions": [],
                "sessions_count": 0,
                "beacons": [
                    {"id": "beacon-old", "name": "old", "hostname": "OLD", "is_dead": False}
                ],
                "beacons_count": 1,
            }
        ),
        encoding="utf-8",
    )

    client = create_callback(
        CallbackConfig(
            type="sliver",
            timeout_s=2,
            poll_interval_s=0.05,
            options={
                "client_binary": str(script),
                "config": str(config),
                "request_timeout_s": 5,
            },
        )
    )
    try:
        before = client.snapshot()
        assert before == {"beacon-old"}
        state_file.write_text(
            json.dumps(
                {
                    "sessions": [],
                    "sessions_count": 0,
                    "beacons": [
                        {"id": "beacon-old", "name": "old", "is_dead": True},
                        {
                            "id": "beacon-new",
                            "name": "new",
                            "hostname": "WIN11",
                            "is_dead": False,
                        },
                    ],
                    "beacons_count": 2,
                }
            ),
            encoding="utf-8",
        )
        new_callback = client.wait_for_new_callback(before, timeout_s=2)
        assert new_callback is not None
        assert new_callback["id"] == "beacon-new"
        assert new_callback["kind"] == "beacon"
        assert new_callback["hostname"] == "WIN11"
    finally:
        client.close()


def test_sliver_callback_missing_config_is_reported(tmp_path):
    client = create_callback(
        CallbackConfig(
            type="sliver",
            options={
                "client_binary": str(tmp_path / "sliver-client"),
                "config": str(tmp_path / "does-not-exist.cfg"),
            },
        )
    )
    try:
        with pytest.raises(CallbackError, match="operator config not found"):
            client.list_callbacks()
    finally:
        client.close()


def test_sliver_agent_compile_provisions_assets_and_builder_links(tmp_path):
    module = _load_agent_compile()
    root = tmp_path / "candidate"
    (root / "implant").mkdir(parents=True)
    (root / "server" / "assets" / "fs").mkdir(parents=True)
    (root / "go.mod").write_text("module example\n", encoding="utf-8")

    host_os, host_arch = module.host_target()
    assets = tmp_path / "source-assets"
    (assets / host_os / host_arch).mkdir(parents=True)
    (assets / "src.zip").write_bytes(b"zip-bytes")
    (assets / host_os / host_arch / "go.zip").write_bytes(b"go-bytes")
    (assets / host_os / host_arch / "garble").write_bytes(b"garble-bytes")

    module.provision_assets(root, assets)
    dest = root / "server" / "assets" / "fs"
    assert (dest / "src.zip").read_bytes() == b"zip-bytes"
    assert (dest / host_os / host_arch / "go.zip").read_bytes() == b"go-bytes"
    assert (dest / host_os / host_arch / "garble").read_bytes() == b"garble-bytes"

    server_root = tmp_path / "server-root"
    (server_root / "go").mkdir(parents=True)
    (server_root / "zig").mkdir(parents=True)
    builder_root = tmp_path / "builder-root"
    module.prepare_builder_root(server_root, builder_root)
    assert (builder_root / "go").is_symlink()
    assert (builder_root / "zig").is_symlink()
    assert (builder_root / "configs").is_dir()

    module.write_builder_source(root)
    copied = root / "dist" / "mutagen_builder" / "main.go"
    assert copied.read_bytes() == (PLUGIN_DIR / "sliver_builder.go").read_bytes()
