from __future__ import annotations

import asyncio
import base64
import contextlib
import importlib.util
import json
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from mutagen_ice.callbacks import CallbackError, available_callbacks, create_callback
from mutagen_ice.config import CallbackConfig, load_config
from plugin.merlin import merlin_rpc_pb2 as rpc_pb2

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


class _FakeMerlinHandler:
    def __init__(self):
        self.authorization: list[str | None] = []
        self.requests: list[object] = []
        self.listen_messages: list[rpc_pb2.Message] = []
        self.listen_hold_s = 0.0
        self.reply = rpc_pb2.Message(
            level=rpc_pb2.MessageLevel.SUCCESS,
            message="ok",
            timestamp="2026-12-21T00:00:00Z",
        )

    def __mapping__(self):
        from grpclib.const import Cardinality, Handler

        return {
            "/rpc.Merlin/ExecutePE": Handler(
                self.execute_pe,
                Cardinality.UNARY_UNARY,
                rpc_pb2.AgentCMD,
                rpc_pb2.Message,
            ),
            "/rpc.Merlin/Listen": Handler(
                self.listen,
                Cardinality.UNARY_STREAM,
                rpc_pb2.ID,
                rpc_pb2.Message,
            ),
        }

    def _record(self, stream, request):
        self.requests.append(request)
        self.authorization.append(stream.metadata.get("authorization"))

    async def execute_pe(self, stream):
        request = await stream.recv_message()
        self._record(stream, request)
        await stream.send_message(self.reply)

    async def listen(self, stream):
        request = await stream.recv_message()
        self._record(stream, request)
        for message in self.listen_messages:
            await stream.send_message(message)
        if self.listen_hold_s:
            await asyncio.sleep(self.listen_hold_s)


@contextlib.contextmanager
def _fake_merlin_server(handler):
    from grpclib.server import Server

    ready = threading.Event()
    state = {}

    async def serve():
        loop = asyncio.get_running_loop()
        server = Server([handler])
        await server.start("127.0.0.1", 0)
        state["loop"] = loop
        state["server"] = server
        state["port"] = server._server.sockets[0].getsockname()[1]
        ready.set()
        await server.wait_closed()

    thread = threading.Thread(target=lambda: asyncio.run(serve()), daemon=True)
    thread.start()
    assert ready.wait(5), "fake Merlin gRPC server did not start"
    try:
        yield state["port"]
    finally:
        async def shutdown():
            state["server"].close()
            await state["server"].wait_closed()

        try:
            asyncio.run_coroutine_threadsafe(shutdown(), state["loop"]).result(timeout=5)
        finally:
            thread.join(timeout=5)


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
    assert cfg.c2_scenarios is not None
    assert [s.name for s in cfg.c2_scenarios.scenarios] == [
        "local_program_execution",
        "remote_program_execution",
        "shellcode_injection",
    ]
    local, remote, inject = cfg.c2_scenarios.scenarios
    assert local.commands == ["shell tasklist.exe", "run tasklist.exe"]
    assert local.expect_contains == ["Image Name", "tasklist.exe"]
    assert remote.commands == [
        "execute-pe /home/dobin/repos/Mutagen-ICE/tests/testdata/hello.exe",
    ]
    assert remote.expect_contains == ["hello world from mingw"]
    assert inject.commands == [
        "execute-shellcode remote StartMenuExperienceHost.exe "
        "/home/dobin/repos/Mutagen-ICE/data/shellcodes/print_message.bin",
    ]
    assert inject.expect_contains == ["Shellcode remote method successfully executed"]
    assert inject.timeout_s == 30
    assert (REPO_ROOT / "data" / "shellcodes" / "print_message.bin").is_file()
    assert cfg.c2_scenarios.callback.type == "merlin"

    testdata = REPO_ROOT / "tests" / "testdata"
    hello = testdata / "hello.exe"
    assert hello.is_file()
    assert hello.read_bytes()[:2] == b"MZ"
    assert "hello world from mingw" in (testdata / "hello.c").read_text(encoding="utf-8")

    module = _load_agent_compile()
    parsed = module.parse_args(cfg.build_command[1:])
    assert parsed.root == "."
    assert parsed.proto == "h2c"
    assert parsed.url == "http://192.168.88.13:8443/"
    assert parsed.psk == "notmerlin"
    assert parsed.sleep == "1s"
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

    monkeypatch.setattr(module, "_ssl_context", refused)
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


def test_merlin_callback_generated_protobuf_helpers_roundtrip():
    module = _callback_module()
    payload = _table_data(HEADERS, [["agent-1"]])
    headers, rows = module.decode_table_data(payload)
    assert headers == HEADERS
    assert rows == [["agent-1"]]

    assert module.decode_pb_id(module.encode_pb_id("id-1")) == "id-1"
    command = module.encode_agent_cmd("agent-1", ["shell", "whoami"])
    assert module.decode_agent_cmd(command) == ("agent-1", ["shell", "whoami"])

    message = module.decode_pb_message(_rpc_message(2, "hello"))
    assert message == {
        "level": 2,
        "message": "hello",
        "timestamp": "2026-12-21T00:00:00Z",
        "error": False,
    }
    jobs = module.decode_pb_jobs(_rpc_jobs(_rpc_job("Job1", "agent-1", "shell whoami")))
    assert jobs == [
        {
            "id": "Job1",
            "agent_id": "agent-1",
            "command": "shell whoami",
            "created": "2026-12-21T00:00:00Z",
            "completed": "2026-12-21T00:00:01Z",
            "status": "Complete",
        }
    ]
    assert module._split_command_line(r'run C:\Windows\System32\cmd.exe /c whoami') == [
        "run",
        r"C:\Windows\System32\cmd.exe",
        "/c",
        "whoami",
    ]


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


def _pb_int(field: int, value: int) -> bytes:
    return _pb_varint((field << 3) | 0) + _pb_varint(value)


def _rpc_message(level: int, message: str, error: bool = False) -> bytes:
    data = _pb_int(1, level) + _pb_string(2, message) + _pb_string(3, "2026-12-21T00:00:00Z")
    if error:
        data += _pb_int(4, 1)
    return data


def _rpc_job(job_id: str, agent_id: str, command: str, status: str = "Complete") -> bytes:
    return (
        _pb_string(1, job_id)
        + _pb_string(2, agent_id)
        + _pb_string(3, command)
        + _pb_string(4, "2026-12-21T00:00:00Z")
        + (_pb_string(5, "2026-12-21T00:00:01Z") if status == "Complete" else b"")
        + _pb_string(6, status)
    )


def _rpc_jobs(*jobs: bytes) -> bytes:
    return b"".join(_pb_message(1, job) for job in jobs)


def test_merlin_build_command_maps_execution_and_injection(tmp_path):
    module = _callback_module()

    endpoint, args, details = module.build_merlin_command("shell echo merlin-ok")
    assert endpoint == module.CMD_ENDPOINT
    assert args == ["shell", "echo", "merlin-ok"]
    assert details["verb"] == "shell"

    endpoint, args, details = module.build_merlin_command(
        r"run C:\Windows\System32\cmd.exe /c whoami"
    )
    assert endpoint == module.CMD_ENDPOINT
    assert args == ["run", r"C:\Windows\System32\cmd.exe", "/c", "whoami"]
    assert details["verb"] == "run"

    expected_shellcode = "kJA="  # bytes 0x90 0x90
    endpoint, args, details = module.build_merlin_command(
        "execute-shellcode remote 4321 0x90,0x90"
    )
    assert endpoint == module.EXECUTE_SHELLCODE_ENDPOINT
    assert args == [expected_shellcode, "remote", "4321"]
    assert details["method"] == "remote" and details["pid"] == 4321

    endpoint, args, details = module.build_merlin_command(
        "execute-shellcode remote StartMenuExperienceHost.exe 0x90,0x90"
    )
    assert endpoint == module.EXECUTE_SHELLCODE_ENDPOINT
    assert args == [expected_shellcode, "remote", "StartMenuExperienceHost.exe"]
    assert details["method"] == "remote"
    assert details["target"] == "StartMenuExperienceHost.exe"
    assert "pid" not in details

    endpoint, args, _ = module.build_merlin_command(
        "execute-shellcode RtlCreateUserThread 777 \\x90\\x91"
    )
    assert endpoint == module.EXECUTE_SHELLCODE_ENDPOINT
    assert args == ["kJE=", "rtlcreateuserthread", "777"]

    endpoint, args, _ = module.build_merlin_command("execute-shellcode UserAPC 99 AQID")
    assert endpoint == module.EXECUTE_SHELLCODE_ENDPOINT
    assert args == ["AQID", "userapc", "99"]

    shellcode_file = tmp_path / "stage.bin"
    shellcode_file.write_bytes(b"\x01\x02\x03")
    endpoint, args, _ = module.build_merlin_command(
        f'execute-shellcode self "{shellcode_file}"'
    )
    assert endpoint == module.EXECUTE_SHELLCODE_ENDPOINT
    assert args == ["AQID", "self"]

    assembly = tmp_path / "tool.exe"
    assembly.write_bytes(b"MZ-assembly")
    endpoint, args, _ = module.build_merlin_command(
        f'execute-assembly "{assembly}" "Asm Args" "C:\\Windows\\System32\\notepad.exe" "/x y"'
    )
    assert endpoint == module.EXECUTE_ASSEMBLY_ENDPOINT
    assert args == [
        "TVotYXNzZW1ibHk=",
        "Asm Args",
        r"C:\Windows\System32\notepad.exe",
        "/x y",
    ]
    endpoint, args, _ = module.build_merlin_command(f'execute-pe "{assembly}"')
    assert endpoint == module.EXECUTE_PE_ENDPOINT
    assert args == ["TVotYXNzZW1ibHk=", "", module.DEFAULT_SPAWNTO, ""]

    with pytest.raises(CallbackError, match="unsupported Merlin scenario command"):
        module.build_merlin_command("inject 1234")
    with pytest.raises(CallbackError, match="unsupported Merlin execute-shellcode method"):
        module.build_merlin_command("execute-shellcode userthread 1 9090")
    with pytest.raises(CallbackError, match="PID must be positive"):
        module.build_merlin_command("execute-shellcode remote 0 9090")
    with pytest.raises(CallbackError, match="requires PID and shellcode"):
        module.build_merlin_command("execute-shellcode remote 123")
    with pytest.raises(CallbackError, match="file not found"):
        module.build_merlin_command("execute-assembly /no/such/file.exe")


def test_merlin_execute_command_dispatches_cmd_waits_and_returns_output(monkeypatch):
    module = _callback_module()
    calls = []

    def fake_unary(settings, method_path, request=b""):
        calls.append((method_path, request))
        if method_path == module.REGISTER_ENDPOINT:
            assert request == b""
            return _pb_string(1, "rpc-client-1")
        if method_path == module.CMD_ENDPOINT:
            assert module.decode_agent_cmd(request) == ("agent-1", ["shell", "whoami"])
            return _rpc_message(2, "Created job Job123 for agent agent-1 at 2026-12-21T00:00:00Z")
        if method_path == module.GET_ALL_JOBS_ENDPOINT:
            return _rpc_jobs(_rpc_job("Job123", "agent-1", "shell whoami"))
        raise AssertionError(method_path)

    listen_calls = []

    def fake_listen(settings, client_id, quiet_timeout_s=0.25, timeout_s=2.0):
        listen_calls.append((client_id, quiet_timeout_s, timeout_s))
        return [
            _rpc_message(2, "Results of job Job123 for agent agent-1 at time"),
            _rpc_message(5, "SIMON\\dobin"),
        ]

    monkeypatch.setattr(module, "grpc_unary", fake_unary)
    monkeypatch.setattr(module, "grpc_listen_messages", fake_listen)
    client = create_callback(
        CallbackConfig(
            type="merlin",
            timeout_s=2,
            poll_interval_s=0.05,
            options={"host": "127.0.0.1", "port": 50051, "password": "merlin"},
        )
    )
    result = client.execute_command("agent-1", "shell whoami", timeout_s=1)
    assert result["ok"] is True
    assert result["output"] == "SIMON\\dobin"
    assert result["stdout"] == "SIMON\\dobin"
    assert result["stderr"] == ""
    assert result["job_id"] == "Job123"
    assert result["endpoint"] == module.CMD_ENDPOINT
    assert result["rpc_arguments"] == ["shell", "whoami"]
    assert result["job"]["status"] == "Complete"
    assert listen_calls and listen_calls[0][0] == "rpc-client-1"
    assert [path for path, _ in calls] == [
        module.REGISTER_ENDPOINT,
        module.CMD_ENDPOINT,
        module.GET_ALL_JOBS_ENDPOINT,
    ]

    # A second command reuses the registered RPC client ID.
    calls.clear()
    result = client.execute_command("agent-1", "shell whoami", timeout_s=1)
    assert result["ok"] is True
    assert [path for path, _ in calls] == [
        module.CMD_ENDPOINT,
        module.GET_ALL_JOBS_ENDPOINT,
    ]


def test_merlin_execute_command_maps_shellcode_injection_and_stderr(monkeypatch):
    module = _callback_module()
    seen = []

    def fake_unary(settings, method_path, request=b""):
        seen.append((method_path, module.decode_agent_cmd(request) if request else None))
        if method_path == module.REGISTER_ENDPOINT:
            return _pb_string(1, "rpc-client-2")
        if method_path == module.EXECUTE_SHELLCODE_ENDPOINT:
            return _rpc_message(2, "Created job InjectJob for agent agent-2 at time")
        if method_path == module.GET_ALL_JOBS_ENDPOINT:
            return _rpc_jobs(_rpc_job("InjectJob", "agent-2", "shellcode"))
        raise AssertionError(method_path)

    monkeypatch.setattr(module, "grpc_unary", fake_unary)
    monkeypatch.setattr(
        module,
        "grpc_listen_messages",
        lambda settings, client_id, **kwargs: [
            _rpc_message(2, "Results of job InjectJob for agent agent-2 at time"),
            _rpc_message(3, "there was an error executing shellcode"),
        ],
    )
    client = create_callback(
        CallbackConfig(
            type="merlin",
            timeout_s=2,
            poll_interval_s=0.05,
            options={"host": "127.0.0.1", "port": 50051, "password": "merlin"},
        )
    )
    result = client.execute_command(
        "agent-2", "execute-shellcode remote 4321 0x90,0x90", timeout_s=1
    )
    assert result["ok"] is False
    assert result["stderr"] == "there was an error executing shellcode"
    assert "there was an error" in result["output"]
    assert result["job_id"] == "InjectJob"
    assert result["method"] == "remote" and result["pid"] == 4321
    method, decoded = seen[1]
    assert method == module.EXECUTE_SHELLCODE_ENDPOINT
    assert decoded == ("agent-2", ["kJA=", "remote", "4321"])


def test_merlin_execute_command_resolves_process_name_and_injects(monkeypatch):
    module = _callback_module()
    seen = []
    listen_calls = []

    def fake_unary(settings, method_path, request=b""):
        if method_path == module.REGISTER_ENDPOINT:
            seen.append((method_path, None))
            return _pb_string(1, "rpc-client-ps")
        if method_path == module.PS_ENDPOINT:
            seen.append((method_path, module.decode_pb_id(request)))
            return _rpc_message(2, "Created job PsJob for agent agent-ps at time")
        if method_path == module.EXECUTE_SHELLCODE_ENDPOINT:
            seen.append((method_path, module.decode_agent_cmd(request)))
            return _rpc_message(2, "Created job InjectJob for agent agent-ps at time")
        if method_path == module.GET_ALL_JOBS_ENDPOINT:
            jobs = [
                _rpc_job("PsJob", "agent-ps", "ps"),
                _rpc_job("InjectJob", "agent-ps", "shellcode"),
            ]
            return _rpc_jobs(*jobs)
        raise AssertionError(method_path)

    def fake_listen(settings, client_id, quiet_timeout_s=0.25, timeout_s=2.0):
        listen_calls.append(client_id)
        if len(listen_calls) == 1:
            return [
                _rpc_message(2, "Results of job PsJob for agent agent-ps at time"),
                _rpc_message(
                    5,
                    "\nPID\tPPID\tARCH\tOWNER\tEXE\n"
                    "999\t1\tx86\tLAB\\user\tStartMenuExperienceHost.exe\n"
                    "6164\t5460\tx64\tLAB\\user\tStartMenuExperienceHost.exe\n"
                    "700\t1\tx64\tLAB\\user\tnotepad.exe\n",
                ),
            ]
        return [
            _rpc_message(2, "Results of job InjectJob for agent agent-ps at time"),
            _rpc_message(5, "Shellcode remote method successfully executed"),
        ]

    monkeypatch.setattr(module, "grpc_unary", fake_unary)
    monkeypatch.setattr(module, "grpc_listen_messages", fake_listen)
    client = create_callback(
        CallbackConfig(
            type="merlin",
            timeout_s=2,
            poll_interval_s=0.05,
            options={"host": "127.0.0.1", "port": 50051, "password": "merlin"},
        )
    )
    shellcode_path = REPO_ROOT / "data" / "shellcodes" / "print_message.bin"
    result = client.execute_command(
        "agent-ps",
        f"execute-shellcode remote StartMenuExperienceHost.exe {shellcode_path}",
        timeout_s=1,
    )
    assert result["ok"] is True
    assert result["output"] == "Shellcode remote method successfully executed"
    assert result["endpoint"] == module.EXECUTE_SHELLCODE_ENDPOINT
    assert result["method"] == "remote"
    assert result["target"] == "StartMenuExperienceHost.exe"
    assert result["pid"] == 6164
    assert result["rpc_arguments"] == [
        base64.b64encode(shellcode_path.read_bytes()).decode("ascii"),
        "remote",
        "6164",
    ]
    assert listen_calls == ["rpc-client-ps", "rpc-client-ps"]
    assert seen[1] == (module.PS_ENDPOINT, "agent-ps")
    method, decoded = seen[2]
    assert method == module.EXECUTE_SHELLCODE_ENDPOINT
    assert decoded == (
        "agent-ps",
        [
            base64.b64encode(shellcode_path.read_bytes()).decode("ascii"),
            "remote",
            "6164",
        ],
    )


def test_merlin_execute_command_process_name_not_found(monkeypatch):
    module = _callback_module()

    def fake_unary(settings, method_path, request=b""):
        if method_path == module.REGISTER_ENDPOINT:
            return _pb_string(1, "rpc-client-missing")
        if method_path == module.PS_ENDPOINT:
            return _rpc_message(2, "Created job PsJob for agent agent-missing at time")
        if method_path == module.GET_ALL_JOBS_ENDPOINT:
            return _rpc_jobs(_rpc_job("PsJob", "agent-missing", "ps"))
        raise AssertionError(method_path)

    monkeypatch.setattr(module, "grpc_unary", fake_unary)
    monkeypatch.setattr(
        module,
        "grpc_listen_messages",
        lambda settings, client_id, **kwargs: [
            _rpc_message(2, "Results of job PsJob for agent agent-missing at time"),
            _rpc_message(5, "PID\tPPID\tARCH\tOWNER\tEXE\n1\t0\tx64\tSYSTEM\tnotepad.exe\n"),
        ],
    )
    client = create_callback(
        CallbackConfig(
            type="merlin",
            timeout_s=2,
            poll_interval_s=0.05,
            options={"host": "127.0.0.1", "port": 50051, "password": "merlin"},
        )
    )
    with pytest.raises(CallbackError, match="not found"):
        client.execute_command(
            "agent-missing",
            "execute-shellcode remote StartMenuExperienceHost.exe 0x90",
            timeout_s=1,
        )


def test_merlin_parse_ps_output():
    module = _callback_module()
    entries = module.parse_ps_output(
        "\nPID\tPPID\tARCH\tOWNER\tEXE\n"
        "6164\t5460\tx64\tLAB\\user\tStartMenuExperienceHost.exe\n"
        "700\t1\tx86\tLAB\\user\tnotepad.exe\n"
        "not-a-row\n"
    )
    assert entries == [
        {
            "pid": 6164,
            "ppid": 5460,
            "arch": "x64",
            "owner": "LAB\\user",
            "exe": "StartMenuExperienceHost.exe",
        },
        {
            "pid": 700,
            "ppid": 1,
            "arch": "x86",
            "owner": "LAB\\user",
            "exe": "notepad.exe",
        },
    ]


def test_merlin_execute_command_no_wait_and_rpc_error(monkeypatch):
    module = _callback_module()
    calls = []

    def fake_unary(settings, method_path, request=b""):
        calls.append(method_path)
        if method_path == module.REGISTER_ENDPOINT:
            return _pb_string(1, "rpc-client-3")
        if method_path == module.CMD_ENDPOINT:
            return _rpc_message(2, "Created job JobNoWait for agent agent-3 at time")
        raise AssertionError(method_path)

    monkeypatch.setattr(module, "grpc_unary", fake_unary)
    monkeypatch.setattr(
        module,
        "grpc_listen_messages",
        lambda *a, **k: (_ for _ in ()).throw(AssertionError("must not listen")),
    )
    client = create_callback(
        CallbackConfig(type="merlin", options={"host": "127.0.0.1", "port": 50051})
    )
    result = client.execute_command(
        "agent-3", "run cmd.exe /c whoami", wait_for_result=False
    )
    assert result["ok"] is True and result["dispatched"] is True
    assert result["job_id"] == "JobNoWait"
    assert calls == [module.REGISTER_ENDPOINT, module.CMD_ENDPOINT]

    def error_unary(settings, method_path, request=b""):
        if method_path == module.CMD_ENDPOINT:
            return _rpc_message(3, "agent is not valid", error=True)
        raise AssertionError(method_path)

    monkeypatch.setattr(module, "grpc_unary", error_unary)
    with pytest.raises(CallbackError, match="agent is not valid"):
        client.execute_command("agent-3", "shell whoami", timeout_s=1)


def test_merlin_listen_stream_returns_messages_until_quiet_timeout(monkeypatch):
    module = _callback_module()
    handler = _FakeMerlinHandler()
    handler.listen_messages = [
        rpc_pb2.Message(level=2, message="Results of job J1 for agent A at time"),
        rpc_pb2.Message(level=5, message="hello stream"),
    ]
    handler.listen_hold_s = 1.0
    with _fake_merlin_server(handler) as port:
        monkeypatch.setattr(module, "_ssl_context", lambda settings: None)
        settings = module.MerlinConfig(host="127.0.0.1", port=port, password="merlin")
        started = time.monotonic()
        messages = module.grpc_listen_messages(
            settings, "rpc-client", quiet_timeout_s=0.05, timeout_s=0.5
        )
        elapsed = time.monotonic() - started
    assert messages == [message.SerializeToString() for message in handler.listen_messages]
    assert elapsed < 0.5
    assert handler.authorization == ["merlin"]
    assert handler.requests[0].id == "rpc-client"


def test_callback_base_normalizes_command_result():
    from mutagen_ice.callbacks.base import CallbackIntegration

    result = CallbackIntegration.command_result(
        False,
        "shell whoami",
        stdout="out",
        stderr="err",
        message="failed",
        job_id="J1",
    )
    assert result == {
        "ok": False,
        "command": "shell whoami",
        "output": "out\nerr",
        "stdout": "out",
        "stderr": "err",
        "message": "failed",
        "job_id": "J1",
    }


def test_merlin_unary_large_request_roundtrips(monkeypatch):
    module = _callback_module()
    handler = _FakeMerlinHandler()
    with _fake_merlin_server(handler) as port:
        monkeypatch.setattr(module, "_ssl_context", lambda settings: None)
        settings = module.MerlinConfig(host="127.0.0.1", port=port, password="merlin")
        payload = "A" * 200000
        request = rpc_pb2.AgentCMD(
            ID="agent-1", arguments=["execute-pe", payload]
        ).SerializeToString()
        response = module.grpc_unary(settings, module.EXECUTE_PE_ENDPOINT, request)
    assert module.decode_pb_message(response)["message"] == "ok"
    assert handler.authorization == ["merlin"]
    assert handler.requests[0].ID == "agent-1"
    assert handler.requests[0].arguments == ["execute-pe", payload]
