from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

from mutagen_ice.config import load_config

REPO_ROOT = Path(__file__).resolve().parents[1]
PLUGIN_DIR = REPO_ROOT / "plugin" / "adaptixc2"


def _load_agent_compile():
    name = "test_adaptixc2_agent_compile"
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, PLUGIN_DIR / "agent_compile.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def test_example_config_loads_with_local_program_execution_scenario():
    cfg = load_config(PLUGIN_DIR / "config.json")
    assert cfg.project_id == "adaptixc2_verify"
    assert cfg.c2_scenarios is not None
    assert cfg.c2_scenarios.callback.type == "adaptixc2"
    assert [s.name for s in cfg.c2_scenarios.scenarios] == ["local_program_execution"]
    local = cfg.c2_scenarios.scenarios[0]
    assert local.commands == ["ps run -o tasklist.exe"]
    assert local.expect_contains == ["Image Name", "tasklist.exe"]
    assert local.timeout_s == 30


def test_parse_server_profile_reads_teamserver_fields(tmp_path):
    agent_compile = _load_agent_compile()
    profile = tmp_path / "profile.yaml"
    profile.write_text(
        """
Teamserver:
  interface: "0.0.0.0"
  port: 4321
  endpoint: "/endpoint"
  password: "pass"
  operators:
    operator1: "pass1"
  extenders:
    - "extenders/beacon_agent/config.yaml"
  axscripts:
#    - "Extension-Kit/extension-kit.axs"
HttpServer:
  tls:
    min_version: "TLS1.2"
""",
        encoding="utf-8",
    )

    assert agent_compile.parse_server_profile(profile) == {
        "port": 4321,
        "endpoint": "/endpoint",
        "password": "pass",
    }


def test_parse_server_profile_handles_missing_or_invalid_yaml(tmp_path):
    agent_compile = _load_agent_compile()

    assert agent_compile.parse_server_profile(tmp_path / "missing.yaml") == {}

    other = tmp_path / "other.yaml"
    other.write_text("HttpServer:\n  error:\n    status: 404\n", encoding="utf-8")
    assert agent_compile.parse_server_profile(other) == {}

    broken = tmp_path / "broken.yaml"
    broken.write_text("Teamserver: [unterminated\n", encoding="utf-8")
    assert agent_compile.parse_server_profile(broken) == {}


def test_read_agent_watermark_reads_yaml_and_defaults(tmp_path, monkeypatch):
    agent_compile = _load_agent_compile()
    monkeypatch.setattr(agent_compile, "BEACON_DIR", tmp_path)

    assert agent_compile.read_agent_watermark() == "be4c0149"

    config = tmp_path / "config.yaml"
    config.write_text(
        'extender_type: "agent"\nagent_watermark: "deadbeef"\nlisteners:\n  - "BeaconHTTP"\n',
        encoding="utf-8",
    )
    assert agent_compile.read_agent_watermark() == "deadbeef"

    config.write_text('agent_watermark: "not-hex"\n', encoding="utf-8")
    assert agent_compile.read_agent_watermark() == "be4c0149"

    config.write_text("agent_watermark: [unterminated\n", encoding="utf-8")
    assert agent_compile.read_agent_watermark() == "be4c0149"
