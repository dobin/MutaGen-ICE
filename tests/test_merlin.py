from __future__ import annotations

import importlib.util
import json
import struct
import subprocess
import sys
from pathlib import Path

import pytest

from mutagen_ice.callbacks import CallbackError, available_callbacks, create_callback
from mutagen_ice.config import CallbackConfig, load_config

REPO_ROOT = Path(__file__).resolve().parents[1]
PLUGIN_DIR = REPO_ROOT / "plugin" / "merlin"


def _load_agent_compile():
    name = "test_merlin_agent_compile"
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
            type="merlin",
            options={"host": "127.0.0.1", "port": 50051, "password": "merlin"},
        )
    )
    return sys.modules["plugin.merlin.callback"]


def _pb_varint(value: int) -> bytes:
    out = bytearray()
    while value >= 0x80:
        out.append((value & 0x7F) | 0x80)
        value >>= 7
    out.append(value)
    return bytes(out)


def _pb_string(field: int, value: str) -> bytes:
    raw = value.encode("utf-8")
    return _pb_varint((field << 3) | 2) + _pb_varint(len(raw)) + raw


def _pb_message(field: int, payload: bytes) -> bytes:
    return _pb_varint((field << 3) | 2) + _pb_varint(len(payload)) + payload


def _table_data(headers: list[str], rows: list[list[str]]) -> bytes:
    out = b"".join(_pb_string(1, h) for h in headers)
    for row in rows:
        out += _pb_message(2, b"".join(_pb_string(1, cell) for cell in row))
    return out


HEADERS = [
    "Agent GUID",
    "Transport",
    "Platform",
    "Host",
    "User",
    "Process",
    "Status",
    "Last Checkin",
    "Note",
]


def test_merlin_callback_registered_and_example_config_loads():
    assert "merlin" in available_callbacks()
    cfg = load_config(PLUGIN_DIR / "config.json")
    assert cfg.project_id == "merlin"
    assert cfg.source_path == Path("/home/dobin/repos/merlin-agent")
    assert cfg.repo_path == Path("/home/dobin/repos/Mutagen-ICE/.mutagen/merlin/repo")
    assert cfg.work_dir == Path("/home/dobin/repos/Mutagen-ICE/.mutagen/merlin")
    assert cfg.exe_path == "bin/merlinAgent-Windows-x64.exe"
    assert cfg.build_command and cfg.build_command[0].endswith("agent_compile.py")
    check = cfg.functionality_check
    assert check is not None and check.callback is not None
    assert check.callback.type == "merlin"
    assert check.callback.options["host"] == "127.0.0.1"
    assert check.callback.options["port"] == 50051
    assert check.callback.options["password"] == "merlin"
    assert check.callback.options["verify_tls"] is False
    assert check.callback.timeout_s == 60

    module = _load_agent_compile()
    parsed = module.parse_args(cfg.build_command[1:])
    assert parsed.root == "."
    assert parsed.proto == "h2c"
    assert parsed.url == "http://192.168.88.13:8443/"
    assert parsed.psk == "notmerlin"
    assert parsed.target == "windows"
    assert parsed.out == "bin/merlinAgent-Windows-x64.exe"


def test_merlin_callback_decodes_protobuf_and_summarizes_agents():
    module = _callback_module()
    payload = _table_data(
        HEADERS,
        [
            [
                "a5822f49-3d7b-4da1-9aab-8a42058349ba",
                "h2c",
                "windows/amd64",
                "WIN11",
                "SIMON\\dobin",
                "merlinAgent.exe(4321)",
                "Init",
                "0:00:05 ago",
                "lab",
            ],
            ["", "", "", "", "", "", "", "", ""],
        ],
    )
    headers, rows = module.decode_table_data(payload)
    assert headers == HEADERS
    assert rows[0][0] == "a5822f49-3d7b-4da1-9aab-8a42058349ba"
    agents = module.summarize_agent_rows(headers, rows)
    assert len(agents) == 1
    agent = agents[0]
    assert agent["id"] == "a5822f49-3d7b-4da1-9aab-8a42058349ba"
    assert agent["kind"] == "agent"
    assert agent["transport"] == "h2c"
    assert agent["platform"] == "windows/amd64"
    assert agent["host"] == "WIN11"
    assert agent["user"] == "SIMON\\dobin"
    assert agent["process"] == "merlinAgent.exe(4321)"
    assert agent["status"] == "Init"
    assert agent["last_checkin"] == "0:00:05 ago"
    assert agent["note"] == "lab"


def test_merlin_callback_protobuf_errors_are_reported():
    module = _callback_module()
    with pytest.raises(module.ProtoError):
        module.decode_table_data(b"\x08\x80")
    with pytest.raises(module.ProtoError):
        module.decode_table_data(b"\x0a\x05ab")


def test_merlin_callback_snapshot_and_wait(monkeypatch):
    module = _callback_module()
    responses = [
        _table_data(
            HEADERS,
            [["old-agent", "h2c", "windows/amd64", "OLD", "", "", "Init", "1m ago", ""]],
        ),
        _table_data(
            HEADERS,
            [["old-agent", "h2c", "windows/amd64", "OLD", "", "", "Init", "1m ago", ""]],
        ),
        _table_data(
            HEADERS,
            [
                ["old-agent", "h2c", "windows/amd64", "OLD", "", "", "Init", "1m ago", ""],
                ["new-agent", "h2c", "windows/amd64", "WIN11", "", "", "Init", "now", ""],
            ],
        ),
    ]

    def fake_grpc_unary(settings, method_path, request=b""):
        assert method_path == "/rpc.Merlin/GetAgentRows"
        assert settings.password == "merlin"
        return responses.pop(0)

    monkeypatch.setattr(module, "grpc_unary", fake_grpc_unary)
    client = create_callback(
        CallbackConfig(
            type="merlin",
            timeout_s=2,
            poll_interval_s=0.05,
            options={"host": "127.0.0.1", "port": 50051, "password": "merlin"},
        )
    )
    before = client.snapshot()
    assert before == {"old-agent"}
    new_callback = client.wait_for_new_callback(before, timeout_s=2)
    assert new_callback is not None
    assert new_callback["id"] == "new-agent"
    assert new_callback["host"] == "WIN11"


def test_merlin_callback_wraps_transport_and_decode_errors(monkeypatch):
    module = _callback_module()
    client = create_callback(
        CallbackConfig(
            type="merlin",
            options={"host": "127.0.0.1", "port": 50051, "password": "merlin"},
        )
    )

    def refused(settings):
        raise OSError("connection refused")

    monkeypatch.setattr(module, "_wrap_socket", refused)
    with pytest.raises(CallbackError, match="connection refused"):
        client.list_callbacks()

    monkeypatch.setattr(module, "grpc_unary", lambda settings, method_path, request=b"": b"\xff")
    with pytest.raises(CallbackError, match="invalid protobuf"):
        client.list_callbacks()


def test_merlin_callback_accepts_addr_and_env(monkeypatch):
    module = _callback_module()
    monkeypatch.setenv("MERLIN_RPC_PASSWORD", "envpass")
    client = create_callback(
        CallbackConfig(
            type="merlin",
            options={"addr": "192.168.88.13:50052", "request_timeout_s": 5},
        )
    )
    assert client.settings.host == "192.168.88.13"
    assert client.settings.port == 50052
    assert client.settings.password == "envpass"
    assert client.settings.request_timeout_s == 5


def test_merlin_callback_grpc_frame_roundtrip_and_hpack():
    module = _callback_module()
    msg = _table_data(HEADERS, [["agent-1"]])
    framed = b"\x00" + struct.pack(">I", len(msg)) + msg
    assert module._parse_grpc_messages(framed) == msg
    with pytest.raises(CallbackError, match="no response data"):
        module._parse_grpc_messages(b"")
    with pytest.raises(CallbackError, match="compressed"):
        module._parse_grpc_messages(b"\x01" + struct.pack(">I", 0))
    encoded = module.encode_hpack_headers([(":method", "POST"), ("authorization", "merlin")])
    assert b"POST" in encoded and b"merlin" in encoded


def test_merlin_agent_compile_builds_make_command(tmp_path):
    module = _load_agent_compile()
    root = tmp_path / "agent"
    root.mkdir()
    args = module.parse_args(
        [
            "--root", str(root),
            "--target", "windows",
            "--proto", "h2c",
            "--url", "http://192.168.88.13:8443/",
            "--psk", "notmerlin",
            "--sleep", "5s",
            "--make-var", "DEBUG=1",
            "--out", "out.exe",
        ]
    )
    cmd = module.build_make_command(args, root)
    assert cmd == [
        "make",
        "windows",
        "PROTO=h2c",
        "URL=http://192.168.88.13:8443/",
        "PSK=notmerlin",
        "SLEEP=5s",
        "DEBUG=1",
    ]


def test_merlin_agent_compile_runs_make_and_copies_output(tmp_path, capsys):
    module = _load_agent_compile()
    root = tmp_path / "agent"
    (root / "core").mkdir(parents=True)
    (root / "Makefile").write_text("windows:\n", encoding="utf-8")
    (root / "main.go").write_text("package main\n", encoding="utf-8")
    (root / "core" / "core.go").write_text(
        'package core\nvar Version = "2.5.1"\n', encoding="utf-8"
    )
    subprocess.run(["git", "init", "-q"], cwd=root, check=True)
    subprocess.run(["git", "add", "-A"], cwd=root, check=True)
    subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "init"],
        cwd=root,
        check=True,
    )
    build_sha = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=root, check=True, capture_output=True, text=True
    ).stdout.strip()

    fake_make = tmp_path / "fake-make"
    fake_make.write_text(
        "#!/bin/sh\n"
        "set -eu\n"
        "build=$(git rev-parse HEAD)\n"
        'mkdir -p "bin/v2.5.1/$build"\n'
        'printf "MZ-fake-agent" > "bin/v2.5.1/$build/merlinAgent-Windows-x64.exe"\n'
        'printf "%s\\n" "$@" > make_args.txt\n',
        encoding="utf-8",
    )
    fake_make.chmod(0o755)
    out = tmp_path / "dist" / "merlinAgent.exe"

    rc = module.main(
        [
            "--root", str(root),
            "--make", str(fake_make),
            "--target", "windows",
            "--proto", "h2c",
            "--url", "http://192.168.88.13:8443/",
            "--psk", "notmerlin",
            "--out", str(out),
        ]
    )
    assert rc == 0
    assert out.read_bytes() == b"MZ-fake-agent"
    assert (root / "bin" / "v2.5.1" / build_sha / "merlinAgent-Windows-x64.exe").is_file()
    make_args = (root / "make_args.txt").read_text(encoding="utf-8").splitlines()
    assert make_args == [
        "windows",
        "PROTO=h2c",
        "URL=http://192.168.88.13:8443/",
        "PSK=notmerlin",
    ]
    captured = capsys.readouterr()
    assert str(out) in captured.out
