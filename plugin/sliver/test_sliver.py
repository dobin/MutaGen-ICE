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
    assert parsed.seconds == 1
    assert parsed.jitter == 1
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


FAKE_CONSOLE_SCRIPT = '''#!/usr/bin/env python3
import json
import re
import sys
from pathlib import Path

sys.stdout.reconfigure(line_buffering=True)
args = sys.argv[1:]
config = None
for index, arg in enumerate(args):
    if arg == "--config" and index + 1 < len(args):
        config = args[index + 1]
if config is None:
    config = "/tmp/fake-sliver.cfg"
state_path = Path(config + ".state")
tasks_path = Path(config + ".tasks")
log_path = Path(config + ".commands")

if "mcp" in args:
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
                state = json.loads(state_path.read_text(encoding="utf-8"))
            except Exception:
                state = {"sessions": [], "sessions_count": 0, "beacons": [], "beacons_count": 0}
            result = {
                "content": [{"type": "text", "text": json.dumps(state)}],
                "structuredContent": state,
            }
        else:
            result = {}
        print(json.dumps({"jsonrpc": "2.0", "id": message["id"], "result": result}), flush=True)
    sys.exit(0)

rc_path = None
for index, arg in enumerate(args):
    if arg == "--rc" and index + 1 < len(args):
        rc_path = args[index + 1]
if "console" in args and rc_path:
    lines = [line.strip() for line in Path(rc_path).read_text(encoding="utf-8").splitlines() if line.strip()]
    try:
        tasks = json.loads(tasks_path.read_text(encoding="utf-8"))
    except Exception:
        tasks = {}
    with log_path.open("a", encoding="utf-8") as log:
        for line in lines:
            log.write(line + "\\n")
    for line in lines:
        if line.startswith("use "):
            print("[*] Active beacon FAKE (beacon-1)")
            continue
        if line.startswith("tasks fetch "):
            task_id = line.split()[2]
            task = tasks.get(task_id)
            if not task:
                print("[!] No beacon task found with id " + task_id)
                continue
            print("+------------------------------------------------------+")
            print("| Beacon Task | " + task_id + " |")
            print("+-------------+----------------------------------------+")
            print("| State       | Completed |")
            print("| Description | " + task.get("description", "Task") + " |")
            print("+------------------------------------------------------+")
            if task.get("error"):
                print(task["error"])
            if task.get("output"):
                print("[*] Output:")
                print(task["output"])
            continue
        if line.startswith("shell"):
            print("[*] Started remote shell [1] with pid 1234")
            for stdin_line in sys.stdin:
                text = stdin_line.rstrip("\\r\\n")
                if text.lower() in ("exit", "logout"):
                    break
                if "& echo " in text:
                    command, marker = text.rsplit("& echo ", 1)
                    if "tasklist" in command:
                        print("Image Name   PID Session Name")
                        print("tasklist.exe 4321 Console")
                    print(marker)
            continue
        task_id = "task%04d" % (len(tasks) + 1)
        if line.startswith("execute"):
            tasks[task_id] = {
                "description": "ExecuteReq",
                "output": (
                    "Image Name   PID Session Name\\n"
                    "tasklist.exe 4321 Console"
                    if "tasklist" in line
                    else "hello world from mingw"
                ),
            }
            print("[*] Tasked beacon FAKE (" + task_id + ")")
        elif line.startswith("upload"):
            tasks[task_id] = {
                "description": "UploadReq",
                "output": "[*] Wrote 1 file successfully to C:\\\\Windows\\\\Temp\\\\hello.exe",
            }
            print("[*] Tasked beacon FAKE (" + task_id + ")")
        elif line.startswith("migrate"):
            tasks[task_id] = {
                "description": "InvokeMigrateReq",
                "error": "[!] Cannot render task response for msg type 37",
            }
            print("[*] Tasked beacon FAKE (" + task_id + ")")
        else:
            print("[!] unknown command: " + line)
    tasks_path.write_text(json.dumps(tasks), encoding="utf-8")
'''


def test_sliver_example_config_defines_scenarios():
    cfg = load_config(PLUGIN_DIR / "config.json")
    assert cfg.c2_scenarios is not None
    assert cfg.c2_scenarios.callback.type == "sliver"
    assert [s.name for s in cfg.c2_scenarios.scenarios] == [
        "local_program_execution",
        "remote_program_execution",
        "migrate",
    ]
    local, remote, migrate = cfg.c2_scenarios.scenarios
    assert local.commands == ["shell tasklist.exe", "execute tasklist.exe"]
    assert local.expect_contains == ["Image Name", "tasklist.exe"]
    assert remote.commands == [
        "run /home/dobin/repos/Mutagen-ICE/data/exe/hello.exe",
    ]
    assert remote.expect_contains == ["hello world from mingw"]
    assert migrate.commands == ["migrate StartMenuExperienceHost.exe"]
    assert migrate.expect_contains == ["Successfully migrated to"]
    assert local.timeout_s == 90
    assert remote.timeout_s == 120
    assert migrate.timeout_s == 120
    assert cfg.c2_scenarios.runtime_s == 120


def test_sliver_command_parser():
    module = _callback_module()
    assert module.parse_sliver_command("shell tasklist.exe") == {
        "verb": "shell",
        "line": "shell tasklist.exe",
        "command": "tasklist.exe",
    }
    execute = module.parse_sliver_command("execute tasklist.exe")
    assert execute["verb"] == "execute"
    assert execute["path"] == "tasklist.exe"
    assert execute["args"] == []
    execute_args = module.parse_sliver_command(
        "execute cmd.exe --hidden -- /c whoami /all"
    )
    assert execute_args["path"] == "cmd.exe"
    assert execute_args["options"] == ["--hidden"]
    assert execute_args["args"] == ["/c", "whoami", "/all"]
    execute_f = module.parse_sliver_command("execute -f tasklist.exe")
    assert execute_f["path"] == "tasklist.exe"

    run = module.parse_sliver_command("run /tmp/hello.exe arg1 arg2")
    assert run["verb"] == "run"
    assert run["path"] == "/tmp/hello.exe"
    assert run["args"] == ["arg1", "arg2"]

    migrate = module.parse_sliver_command("migrate StartMenuExperienceHost.exe")
    assert migrate["verb"] == "migrate"
    assert migrate["name"] == "StartMenuExperienceHost.exe"
    assert migrate["pid"] is None
    assert module.parse_sliver_command("migrate -p 4321 -t 60")["pid"] == 4321
    assert module.parse_sliver_command(
        "migrate -n StartMenuExperienceHost.exe"
    )["name"] == "StartMenuExperienceHost.exe"

    with pytest.raises(CallbackError, match="empty Sliver scenario command"):
        module.parse_sliver_command("   ")
    with pytest.raises(CallbackError, match="requires a command argument"):
        module.parse_sliver_command("shell")
    with pytest.raises(CallbackError, match="requires a program path"):
        module.parse_sliver_command("execute")
    with pytest.raises(CallbackError, match="requires a target"):
        module.parse_sliver_command("migrate")
    with pytest.raises(CallbackError, match="positive integer"):
        module.parse_sliver_command("migrate -p zero")
    with pytest.raises(CallbackError, match="unsupported Sliver scenario command"):
        module.parse_sliver_command("ls /")


def _console_client(tmp_path, monkeypatch, *, kind="beacon"):
    module = _callback_module()
    config = tmp_path / "operator.cfg"
    config.write_text("{}", encoding="utf-8")
    state_file = Path(str(config) + ".state")
    if kind == "beacon":
        state = {
            "sessions": [],
            "sessions_count": 0,
            "beacons": [
                {"id": "beacon-1", "name": "FAKE", "is_dead": False}
            ],
            "beacons_count": 1,
        }
    else:
        state = {
            "sessions": [
                {"id": "sess-1", "name": "FAKE", "is_dead": False}
            ],
            "sessions_count": 1,
            "beacons": [],
            "beacons_count": 0,
        }
    state_file.write_text(json.dumps(state), encoding="utf-8")
    script = tmp_path / "fake-sliver-client"
    script.write_text(FAKE_CONSOLE_SCRIPT, encoding="utf-8")
    script.chmod(0o755)
    client = create_callback(
        CallbackConfig(
            type="sliver",
            timeout_s=5,
            poll_interval_s=0.05,
            options={
                "client_binary": str(script),
                "config": str(config),
                "request_timeout_s": 5,
            },
        )
    )
    monkeypatch.setattr(module, "cleanup_output", module.cleanup_output)
    return client, config, script, module


def test_sliver_execute_shell_run_and_migrate_commands(tmp_path, monkeypatch):
    client, config, script, module = _console_client(tmp_path, monkeypatch)
    try:
        result = client.execute_command(
            "beacon-1", "execute tasklist.exe", timeout_s=2
        )
        assert result["ok"] is True
        assert result["verb"] == "execute"
        assert result["cmdline"] == "execute -o tasklist.exe"
        assert "Image Name" in result["output"]
        assert "tasklist.exe" in result["output"]

        shell = client.execute_command(
            "beacon-1", "shell tasklist.exe", timeout_s=2
        )
        assert shell["ok"] is True
        assert shell["verb"] == "shell"
        assert "Image Name" in shell["output"]
        assert "tasklist.exe" in shell["output"]

        hello = tmp_path / "hello.exe"
        hello.write_bytes(b"MZ-fake")
        run = client.execute_command(
            "beacon-1", f"run {hello}", timeout_s=2
        )
        assert run["ok"] is True
        assert run["verb"] == "run"
        assert run["local_path"] == str(hello)
        assert run["remote_path"].endswith("hello.exe")
        assert "hello world from mingw" in run["output"]

        migrate = client.execute_command(
            "beacon-1", "migrate StartMenuExperienceHost.exe", timeout_s=2
        )
        assert migrate["ok"] is True
        assert migrate["verb"] == "migrate"
        assert migrate["cmdline"] == (
            "migrate -n StartMenuExperienceHost.exe --shellcode-encoder none"
        )
        assert "Successfully migrated to" in migrate["output"]

        log = Path(str(config) + ".commands").read_text(encoding="utf-8")
        assert "upload -o" in log
        assert "execute -o" in log
        assert "tasks fetch" in log
        assert "migrate -n StartMenuExperienceHost.exe --shellcode-encoder none" in log
    finally:
        client.close()


def test_sliver_session_shell_uses_interactive_tunnel(tmp_path, monkeypatch):
    client, config, script, module = _console_client(
        tmp_path, monkeypatch, kind="session"
    )
    try:
        result = client.execute_command(
            "sess-1", "shell tasklist.exe", timeout_s=5
        )
        assert result["ok"] is True
        assert "Image Name" in result["output"]
        assert "tasklist.exe" in result["output"]
        assert "__MUTAGEN_DONE_" not in result["output"]
    finally:
        client.close()


def test_sliver_run_missing_local_file_is_reported(tmp_path, monkeypatch):
    client, config, script, module = _console_client(tmp_path, monkeypatch)
    try:
        with pytest.raises(CallbackError, match="run file not found"):
            client.execute_command(
                "beacon-1", f"run {tmp_path / 'missing.exe'}", timeout_s=2
            )
    finally:
        client.close()
