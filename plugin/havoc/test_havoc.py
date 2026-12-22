from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
import socket
import struct
import sys
import threading
import time
from pathlib import Path

import pytest

from mutagen_ice.callbacks import CallbackError, available_callbacks, create_callback
from mutagen_ice.config import CallbackConfig, load_config

REPO_ROOT = Path(__file__).resolve().parents[2]
PLUGIN_DIR = Path(__file__).resolve().parent


def _callback_module():
    create_callback(
        CallbackConfig(
            type="havoc",
            options={
                "host": "127.0.0.1",
                "port": 40056,
                "username": "5pider",
                "password": "password1234",
            },
        )
    )
    return sys.modules["plugin.havoc.callback"]


def _load_agent_compile():
    name = "test_havoc_agent_compile"
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, PLUGIN_DIR / "agent_compile.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def _pkg(event: int, sub: int, info: dict | None = None, head: dict | None = None):
    return {
        "Head": {"Event": event, "User": "", "Time": "", "OneTime": "", **(head or {})},
        "Body": {"SubEvent": sub, "Info": info or {}},
    }


def _login_ok():
    return _pkg(1, 1, {"Message": "Successful Authenticated"})


def _session(info: dict):
    return _pkg(7, 1, info)


def _is_login(package: dict) -> bool:
    head = package.get("Head", {})
    body = package.get("Body", {})
    return head.get("Event") == 1 and body.get("SubEvent") == 3


class FakeWebSocket:
    """In-memory stand-in for HavocWebSocket used by callback unit tests."""

    def __init__(self, url, verify_tls=False, timeout=10.0):
        self.url = url
        self.verify_tls = verify_tls
        self.timeout = timeout
        self.queue: list[dict] = []
        self.sent: list[dict] = []
        self.closed = False
        self.connect_error: Exception | None = None
        self.on_login = None

    def connect(self):
        if self.connect_error is not None:
            raise self.connect_error
        return self

    def send_json(self, package):
        self.sent.append(package)
        if _is_login(package) and self.on_login is not None:
            self.on_login(self, package)

    def recv_json(self, timeout=None):
        if self.queue:
            return self.queue.pop(0)
        return None

    def close(self):
        self.closed = True


def _install_fake_ws(monkeypatch, module, websockets):
    pending = list(websockets)
    created: list[FakeWebSocket] = []

    def factory(url, verify_tls=False, timeout=10.0):
        if pending:
            ws = pending.pop(0)
        else:
            ws = FakeWebSocket(url, verify_tls=verify_tls, timeout=timeout)
        ws.url = url
        ws.verify_tls = verify_tls
        ws.timeout = timeout
        created.append(ws)
        return ws

    monkeypatch.setattr(module, "HavocWebSocket", factory)
    return created


def test_havoc_callback_registered_and_example_config_loads():
    callbacks = available_callbacks()
    assert "havoc" in callbacks
    cfg = load_config(PLUGIN_DIR / "config.json")
    check = cfg.functionality_check
    assert check is not None and check.callback is not None
    assert check.callback.type == "havoc"
    assert check.callback.options["host"] == "127.0.0.1"
    assert check.callback.options["port"] == 40056
    assert check.callback.options["username"] == "5pider"
    assert check.callback.options["password"] == "password1234"
    assert check.callback.options["path"] == "/havoc/"
    assert cfg.exe_path == "dist/demon.x64.exe"
    assert cfg.c2_scenarios is not None
    assert cfg.c2_scenarios.callback.type == "havoc"
    assert [s.name for s in cfg.c2_scenarios.scenarios] == [
        "local_program_execution",
        "shellcode_injection",
    ]
    local, inject = cfg.c2_scenarios.scenarios
    assert local.commands == ["shell tasklist.exe"]
    assert local.expect_contains == ["Image Name", "tasklist.exe"]
    assert local.timeout_s == 30
    assert inject.commands == [
        "shellcode inject x64 StartMenuExperienceHost.exe "
        "/home/dobin/repos/Mutagen-ICE/data/shellcodes/print_message.bin"
    ]
    assert inject.expect_contains == ["Successful injected shellcode"]
    assert inject.timeout_s == 30
    assert (REPO_ROOT / "data" / "shellcodes" / "print_message.bin").is_file()
    assert cfg.build_command and cfg.build_command[0].endswith("agent_compile.py")
    assert "--listener" in cfg.build_command
    assert cfg.build_command[cfg.build_command.index("--listener") + 1] == "testing"
    assert "--root" in cfg.build_command
    assert "--source" in cfg.build_command
    # The example config's build command must parse with the plugin's CLI.
    module = _load_agent_compile()
    parsed = module.build_parser().parse_args(cfg.build_command[1:])
    assert parsed.listener == "testing"
    assert parsed.root == "/home/dobin/repos/Havoc"
    assert parsed.source == "."
    assert parsed.out == "dist/demon.x64.exe"


def test_havoc_callback_login_snapshot_and_hides_encryption(monkeypatch):
    module = _callback_module()
    ws = FakeWebSocket("")
    ws.queue = [
        _login_ok(),
        _session({
            "NameID": "deadbeef",
            "Active": "true",
            "Hostname": "WIN11",
            "Username": "alice",
            "DomainName": "LAB",
            "ExternalIP": "192.168.88.14",
            "InternalIP": "192.168.88.14",
            "ProcessName": "demon.exe",
            "ProcessPID": "4321",
            "ProcessArch": "x64",
            "OSVersion": "Windows 10",
            "OSArch": "x64/AMD64",
            "SleepDelay": 2,
            "SleepJitter": 0,
            "Encryption": {"AESKey": "c2VjcmV0", "AESIv": "aXY="},
        }),
        _session({"NameID": "inactive", "Active": "false", "Hostname": "OLD"}),
        _session({"NameID": "goner", "Active": "true", "Hostname": "DEAD"}),
        _pkg(7, 5, {"AgentID": "goner", "Marked": "Dead"}),
    ]
    _install_fake_ws(monkeypatch, module, [ws])
    client = create_callback(CallbackConfig(
        type="havoc",
        timeout_s=1,
        poll_interval_s=0.05,
        options={
            "host": "127.0.0.1",
            "port": 40056,
            "path": "/havoc/",
            "username": "5pider",
            "password": "password1234",
            "sync_timeout_s": 0.01,
            "drain_timeout_s": 0.01,
        },
    ))
    callbacks = client.list_callbacks()

    assert [c["id"] for c in callbacks] == ["deadbeef"]
    summary = callbacks[0]
    assert summary["computer"] == "WIN11"
    assert summary["username"] == "alice"
    assert summary["process"] == "demon.exe"
    assert summary["pid"] == "4321"
    assert summary["os_desc"] == "Windows 10"
    assert summary["sleep_delay"] == 2
    assert "Encryption" not in summary
    assert "AESKey" not in json.dumps(summary)
    assert "AESIv" not in json.dumps(summary)

    assert ws.url == "wss://127.0.0.1:40056/havoc/"
    assert ws.verify_tls is False
    assert len(ws.sent) == 1
    login = ws.sent[0]
    assert login["Head"]["Event"] == 1
    assert login["Head"]["User"] == "5pider"
    assert login["Body"]["SubEvent"] == 3
    assert login["Body"]["Info"]["User"] == "5pider"
    assert login["Body"]["Info"]["Password"] == hashlib.sha3_256(b"password1234").hexdigest()
    # One-shot snapshots release the operator username before the next login.
    assert ws.closed is True


def test_havoc_callback_accepts_full_url_and_authentication_error(monkeypatch):
    module = _callback_module()
    ws = FakeWebSocket("")
    ws.queue = [_pkg(1, 2, {"Message": "Wrong Password"})]
    _install_fake_ws(monkeypatch, module, [ws])
    client = create_callback(CallbackConfig(
        type="havoc",
        timeout_s=1,
        options={
            "url": "wss://127.0.0.1:40056/havoc/",
            "username": "Neo",
            "password": "bad",
            "sync_timeout_s": 0.01,
        },
    ))
    with pytest.raises(CallbackError, match="Wrong Password"):
        client.list_callbacks()
    assert ws.sent[0]["Body"]["Info"]["Password"] == hashlib.sha3_256(b"bad").hexdigest()
    assert ws.closed is True


def test_havoc_callback_detects_new_session_while_polling(monkeypatch):
    module = _callback_module()
    snapshot_ws = FakeWebSocket("")
    snapshot_ws.queue = [
        _login_ok(),
        _session({"NameID": "old", "Active": "true", "Hostname": "OLD"}),
    ]
    wait_ws = FakeWebSocket("")
    wait_ws.queue = [
        _login_ok(),
        _session({"NameID": "old", "Active": "true", "Hostname": "OLD"}),
    ]
    _install_fake_ws(monkeypatch, module, [snapshot_ws, wait_ws])
    client = create_callback(CallbackConfig(
        type="havoc",
        timeout_s=2,
        poll_interval_s=0.05,
        options={
            "host": "127.0.0.1",
            "port": 40056,
            "username": "5pider",
            "password": "password1234",
            "sync_timeout_s": 0.01,
            "drain_timeout_s": 0.01,
        },
    ))

    before = client.snapshot()
    assert before == {"old"}
    assert snapshot_ws.closed is True

    timer = threading.Timer(
        0.12,
        lambda: wait_ws.queue.append(_session({
            "NameID": "newbeef",
            "Active": "true",
            "Hostname": "WIN11",
            "Encryption": {"AESKey": "c2VjcmV0"},
        })),
    )
    timer.start()
    try:
        found = client.wait_for_new_callback(before, timeout_s=2)
    finally:
        timer.cancel()
    assert found is not None
    assert found["id"] == "newbeef"
    assert found["computer"] == "WIN11"
    assert "AESKey" not in json.dumps(found)
    assert wait_ws.closed is True


def test_havoc_websocket_framing_and_handshake_end_to_end():
    module = _callback_module()
    received: list[tuple[int, bytes]] = []
    pongs: list[bytes] = []
    errors: list[str] = []
    server_done = threading.Event()

    def recv_exact(conn: socket.socket, n: int) -> bytes:
        data = b""
        while len(data) < n:
            chunk = conn.recv(n - len(data))
            if not chunk:
                raise EOFError("socket closed")
            data += chunk
        return data

    def read_client_frame(conn: socket.socket):
        b1, b2 = recv_exact(conn, 2)
        opcode = b1 & 0x0F
        masked = bool(b2 & 0x80)
        length = b2 & 0x7F
        if length == 126:
            length = struct.unpack("!H", recv_exact(conn, 2))[0]
        elif length == 127:
            length = struct.unpack("!Q", recv_exact(conn, 8))[0]
        assert masked is True
        mask = recv_exact(conn, 4)
        payload = recv_exact(conn, length)
        unmasked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        return opcode, unmasked

    def send_server_frame(conn: socket.socket, opcode: int, payload: bytes):
        header = bytearray([0x80 | opcode])
        if len(payload) < 126:
            header.append(len(payload))
        elif len(payload) < 65536:
            header.append(126)
            header.extend(struct.pack("!H", len(payload)))
        else:
            header.append(127)
            header.extend(struct.pack("!Q", len(payload)))
        conn.sendall(bytes(header) + payload)

    def server():
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(5)
        port_holder.append(listener.getsockname()[1])
        try:
            conn, _addr = listener.accept()
            with conn:
                conn.settimeout(3)
                request = b""
                while b"\r\n\r\n" not in request:
                    request += conn.recv(4096)
                text = request.decode("ascii")
                assert text.startswith("GET /havoc/ HTTP/1.1\r\n")
                headers = {}
                for line in text.split("\r\n")[1:]:
                    if ":" in line:
                        key, value = line.split(":", 1)
                        headers[key.strip().lower()] = value.strip()
                key = headers["sec-websocket-key"]
                accept = base64.b64encode(
                    hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode("ascii")).digest()
                ).decode("ascii")
                conn.sendall(
                    (
                        "HTTP/1.1 101 Switching Protocols\r\n"
                        "Upgrade: websocket\r\n"
                        "Connection: Upgrade\r\n"
                        f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
                    ).encode("ascii")
                )
                received.append(read_client_frame(conn))
                send_server_frame(conn, 0x9, b"ping")
                send_server_frame(
                    conn, 0x2, json.dumps(_pkg(1, 1, {"Message": "ok"})).encode()
                )
                pongs.append(read_client_frame(conn)[1])
                # Drain the client's close frame if it arrives.
                try:
                    read_client_frame(conn)
                except Exception:
                    pass
        except Exception as exc:  # pragma: no cover - surfaced by assertion
            errors.append(f"{type(exc).__name__}: {exc}")
        finally:
            listener.close()
            server_done.set()

    port_holder: list[int] = []
    thread = threading.Thread(target=server, daemon=True)
    thread.start()
    deadline = time.monotonic() + 2
    while not port_holder and time.monotonic() < deadline:
        time.sleep(0.01)
    assert port_holder
    port = port_holder[0]
    ws = module.HavocWebSocket.build_url("127.0.0.1", port, "/havoc/", secure=False)
    client = module.HavocWebSocket(ws, timeout=2.0)
    client.connect()
    client.send_json({"Head": {"Event": 1}, "Body": {"SubEvent": 3, "Info": {}}})
    package = client.recv_json(timeout=2.0)
    assert package is not None
    assert package["Head"]["Event"] == 1
    assert client.recv_json(timeout=0.05) is None  # idle timeout
    client.close()
    thread.join(timeout=3)
    assert server_done.is_set()
    assert errors == []
    assert received
    assert b'"SubEvent":3' in received[0][1]
    assert received[0][0] == 0x2
    assert pongs == [b"ping"]


def test_havoc_login_and_build_packages():
    module = _load_agent_compile()
    login = module.make_login_package("5pider", "password1234")
    assert login["Head"]["Event"] == 1
    assert login["Body"]["SubEvent"] == 3
    assert login["Body"]["Info"]["Password"] == hashlib.sha3_256(b"password1234").hexdigest()

    config = module.default_demon_config(sleep=5, jitter=10, sleep_technique="Ekko")
    assert config["Sleep"] == "5"
    assert config["Jitter"] == "10"
    assert config["Sleep Technique"] == "Ekko"
    assert config["Injection"]["Alloc"] == "Native/Syscall"
    assert config["Injection"]["Spawn64"].endswith("notepad.exe")

    build = module.make_build_package(
        "5pider", "testing", config, arch="x64", payload_format="Windows Exe"
    )
    assert build["Head"]["Event"] == 5
    assert build["Head"]["OneTime"] == "true"
    assert build["Body"]["SubEvent"] == 2
    info = build["Body"]["Info"]
    assert info["AgentType"] == "Demon"
    assert info["Listener"] == "testing"
    assert info["Arch"] == "x64"
    assert info["Format"] == "Windows Exe"
    assert json.loads(info["Config"])["Sleep"] == "5"
    assert module.normalize_format("exe") == "Windows Exe"
    assert module.normalize_format("shellcode") == "Windows Shellcode"


def test_havoc_build_payload_request_and_output(monkeypatch, tmp_path):
    module = _load_agent_compile()
    root = tmp_path / "Havoc"
    (root / "payloads" / "Demon" / "src").mkdir(parents=True)
    (root / "payloads" / "Demon" / "src" / "Demon.c").write_text("// old")
    out = tmp_path / "dist" / "demon.x64.exe"

    class BuildFakeWS(FakeWebSocket):
        def send_json(self, package):
            self.sent.append(package)
            if package["Head"]["Event"] == 5:
                self.queue.extend([
                    _pkg(5, 2, {"MessageType": "Info", "Message": "compiling source"}),
                    _pkg(5, 2, {
                        "PayloadArray": base64.b64encode(b"MZ-PAYLOAD").decode(),
                        "Format": "demon.x64.exe",
                        "FileName": "demon.x64.exe",
                    }),
                ])

    ws = BuildFakeWS("")
    ws.closed = False
    listeners = {"testing": {"Name": "testing", "Protocol": "Http", "Status": "Online"}}
    monkeypatch.setattr(module, "connect_teamserver", lambda args: (ws, listeners))
    # Avoid the post-close sleep slowing the test suite.
    monkeypatch.setattr(module.time, "sleep", lambda _s: None)

    args = module.build_parser().parse_args([
        "--root", str(root),
        "--listener", "testing",
        "--sleep", "7",
        "--jitter", "15",
        "--out", str(out),
    ])
    out_path, data = module.build_payload(args)
    assert out_path == out.resolve()
    assert data == b"MZ-PAYLOAD"
    assert out.read_bytes() == b"MZ-PAYLOAD"
    assert ws.closed is True
    assert len(ws.sent) == 1
    build = ws.sent[0]
    assert build["Head"]["Event"] == 5
    assert build["Body"]["SubEvent"] == 2
    info = build["Body"]["Info"]
    assert info["Listener"] == "testing"
    assert info["Format"] == "Windows Exe"
    config = json.loads(info["Config"])
    assert config["Sleep"] == "7"
    assert config["Jitter"] == "15"


def test_havoc_build_payload_rejects_missing_or_offline_listener(monkeypatch, tmp_path):
    module = _load_agent_compile()
    root = tmp_path / "Havoc"
    (root / "payloads" / "Demon" / "src").mkdir(parents=True)
    ws = FakeWebSocket("")
    monkeypatch.setattr(module, "connect_teamserver", lambda args: (ws, {}))
    monkeypatch.setattr(module.time, "sleep", lambda _s: None)
    args = module.build_parser().parse_args([
        "--root", str(root), "--listener", "missing", "--out", str(tmp_path / "x.exe"),
    ])
    with pytest.raises(module.HavocError, match="not found.*available"):
        module.build_payload(args)
    assert ws.closed is True

    offline = {"testing": {"Name": "testing", "Status": "Offline", "Error": "bind failed"}}
    ws2 = FakeWebSocket("")
    monkeypatch.setattr(module, "connect_teamserver", lambda args: (ws2, offline))
    args = module.build_parser().parse_args([
        "--root", str(root), "--listener", "testing", "--out", str(tmp_path / "x.exe"),
    ])
    with pytest.raises(module.HavocError, match="not online"):
        module.build_payload(args)


def test_havoc_synced_source_round_trip(tmp_path):
    module = _load_agent_compile()
    source = tmp_path / "candidate" / "payloads" / "Demon"
    target = tmp_path / "server" / "payloads" / "Demon"
    (source / "src").mkdir(parents=True)
    (target / "src").mkdir(parents=True)
    (source / "src" / "Demon.c").write_text("// candidate")
    (source / "new.txt").write_text("new")
    (target / "src" / "Demon.c").write_text("// original")
    (target / "old.txt").write_text("old")

    with module.synced_source(source, target):
        assert (target / "src" / "Demon.c").read_text() == "// candidate"
        assert (target / "new.txt").read_text() == "new"
        assert not (target / "old.txt").exists()
    assert (target / "src" / "Demon.c").read_text() == "// original"
    assert (target / "old.txt").read_text() == "old"
    assert not (target / "new.txt").exists()

    with module.synced_source(source, target, keep=True):
        assert (target / "src" / "Demon.c").read_text() == "// candidate"
    # keep=True leaves the synced source in place
    assert (target / "src" / "Demon.c").read_text() == "// candidate"


def _console_package(demon_id: str, payload) -> dict:
    encoded = base64.b64encode(json.dumps(payload).encode()).decode()
    return _pkg(7, 4, {
        "DemonID": demon_id,
        "CommandID": "128",
        "Output": encoded,
    })


def test_havoc_shell_command_package_matches_client_protocol():
    callback = _callback_module()

    assert callback.build_havoc_command("  shell tasklist.exe /FO CSV ") == "shell tasklist.exe /FO CSV"
    with pytest.raises(CallbackError, match="empty Havoc scenario command"):
        callback.build_havoc_command("   ")
    with pytest.raises(CallbackError, match="requires a command argument"):
        callback.build_havoc_command("shell")
    with pytest.raises(CallbackError, match="unsupported Havoc scenario command"):
        callback.build_havoc_command("ls /")

    package = callback.make_shell_command_package(
        "5pider", "deadbeef", "shell tasklist.exe", "A1B2C3D4"
    )
    assert package["Head"]["Event"] == 7
    assert package["Head"]["User"] == "5pider"
    assert package["Body"]["SubEvent"] == 3
    info = package["Body"]["Info"]
    assert info["TaskID"] == "A1B2C3D4"
    assert info["CommandLine"] == "shell tasklist.exe"
    assert info["DemonID"] == "deadbeef"
    assert info["CommandID"] == str(0x1010)
    assert info["ProcCommand"] == "4"
    fields = info["Args"].split(";")
    assert fields[:4] == ["0", "FALSE", "TRUE", r"c:\windows\system32\cmd.exe"]
    assert base64.b64decode(fields[4]).decode() == "/c tasklist.exe"


def test_havoc_execute_command_shell_waits_and_returns_output(monkeypatch):
    module = _callback_module()

    class ShellFakeWS(FakeWebSocket):
        def send_json(self, package):
            super().send_json(package)
            if _is_login(package):
                self.queue.append(_login_ok())
            elif package["Head"]["Event"] == 7 and package["Body"]["SubEvent"] == 3:
                info = package["Body"]["Info"]
                demon_id = info["DemonID"]
                self.queue.append(_console_package(demon_id, {
                    "Type": "Good",
                    "Message": "Received Output [35 bytes]:",
                    "Output": "Image Name    PID Session Name\n" + "tasklist.exe  123 Console\n",
                }))
                self.queue.append(_console_package(demon_id, {}))

    ws = ShellFakeWS("")
    _install_fake_ws(monkeypatch, module, [ws])
    client = create_callback(CallbackConfig(
        type="havoc",
        timeout_s=1,
        poll_interval_s=0.01,
        options={
            "host": "127.0.0.1",
            "port": 40056,
            "username": "5pider",
            "password": "password1234",
            "sync_timeout_s": 0.01,
            "drain_timeout_s": 0.01,
        },
    ))
    result = client.execute_command("deadbeef", "shell tasklist.exe", timeout_s=1)
    assert result["ok"] is True
    assert "Image Name" in result["output"]
    assert "tasklist.exe" in result["output"]
    assert result["stdout"] == result["output"]
    assert result["stderr"] == ""
    assert result["completed"] is True
    assert result["task_id"]

    shell_packages = [
        p for p in ws.sent
        if p["Head"]["Event"] == 7 and p["Body"]["SubEvent"] == 3
    ]
    assert len(shell_packages) == 1
    info = shell_packages[0]["Body"]["Info"]
    assert info["TaskID"] == result["task_id"]
    assert info["DemonID"] == "deadbeef"
    assert info["CommandLine"] == "shell tasklist.exe"
    assert ws.closed is True


def test_havoc_shellcode_inject_resolves_process_name_and_sends_payload(monkeypatch):
    module = _callback_module()

    class InjectFakeWS(FakeWebSocket):
        def send_json(self, package):
            super().send_json(package)
            if _is_login(package):
                self.queue.append(_login_ok())
                return
            if package["Head"]["Event"] != 7 or package["Body"]["SubEvent"] != 3:
                return
            info = package["Body"]["Info"]
            demon_id = info["DemonID"]
            self.queue.append(_console_package(demon_id, {
                "Type": "Good",
                "Message": "Send Task to Agent [42 bytes]",
            }))
            if info.get("CommandID") == str(0x1010):
                assert info["ProcCommand"] == "3"
                assert info["Args"] == "StartMenuExperienceHost.exe"
                self.queue.append(_console_package(demon_id, {
                    "Type": "Info",
                    "Message": "Found one or more processes:",
                    "Output": (
                        "\n   Process Name : notepad.exe\n"
                        "   Process ID   : 999\n"
                        "   Parent PID   : 1\n"
                        "   Process User : LAB\\user\n"
                        "   Process Arch : x64\n"
                        "\n   Process Name : StartMenuExperienceHost.exe\n"
                        "   Process ID   : 4321\n"
                        "   Parent PID   : 100\n"
                        "   Process User : LAB\\user\n"
                        "   Process Arch : x64\n"
                    ),
                }))
            elif info.get("CommandID") == "24":
                assert info["Way"] == "Inject"
                assert info["Technique"] == "default"
                assert info["PID"] == "4321"
                assert info["Arch"] == "x64"
                self.queue.append(_console_package(demon_id, {
                    "Type": "Good",
                    "Message": "Successful injected shellcode",
                }))

    ws = InjectFakeWS("")
    _install_fake_ws(monkeypatch, module, [ws])
    client = create_callback(CallbackConfig(
        type="havoc",
        timeout_s=1,
        poll_interval_s=0.01,
        options={
            "host": "127.0.0.1",
            "port": 40056,
            "username": "5pider",
            "password": "password1234",
            "sync_timeout_s": 0.01,
            "drain_timeout_s": 0.01,
        },
    ))
    shellcode_path = REPO_ROOT / "data" / "shellcodes" / "print_message.bin"
    command = f"shellcode inject x64 StartMenuExperienceHost.exe {shellcode_path}"
    result = client.execute_command("deadbeef", command, timeout_s=1)
    assert result["ok"] is True
    assert "Successful injected shellcode" in result["output"]
    assert result["message"] == "Successful injected shellcode"
    assert result["pid"] == 4321
    assert result["arch"] == "x64"
    assert result["target"] == "StartMenuExperienceHost.exe"
    assert result["shellcode_size"] == shellcode_path.stat().st_size

    command_packages = [
        p for p in ws.sent
        if p["Head"]["Event"] == 7 and p["Body"]["SubEvent"] == 3
    ]
    assert len(command_packages) == 2
    grep_info = command_packages[0]["Body"]["Info"]
    inject_info = command_packages[1]["Body"]["Info"]
    assert grep_info["CommandLine"] == "proc grep StartMenuExperienceHost.exe"
    assert inject_info["CommandLine"] == command
    assert inject_info["Binary"] == base64.b64encode(shellcode_path.read_bytes()).decode()
    assert inject_info["PID"] == "4321"
    assert ws.closed is True


def test_havoc_shellcode_inject_numeric_pid_skips_process_lookup(monkeypatch):
    module = _callback_module()

    class DirectInjectWS(FakeWebSocket):
        def send_json(self, package):
            super().send_json(package)
            if _is_login(package):
                self.queue.append(_login_ok())
                return
            if package["Head"]["Event"] == 7 and package["Body"]["SubEvent"] == 3:
                info = package["Body"]["Info"]
                self.queue.append(_console_package(info["DemonID"], {
                    "Type": "Good",
                    "Message": "Send Task to Agent [42 bytes]",
                }))
                self.queue.append(_console_package(info["DemonID"], {
                    "Type": "Good",
                    "Message": "Successful injected shellcode",
                }))

    ws = DirectInjectWS("")
    _install_fake_ws(monkeypatch, module, [ws])
    client = create_callback(CallbackConfig(
        type="havoc",
        timeout_s=1,
        poll_interval_s=0.01,
        options={
            "host": "127.0.0.1",
            "port": 40056,
            "username": "5pider",
            "password": "password1234",
            "sync_timeout_s": 0.01,
            "drain_timeout_s": 0.01,
        },
    ))
    shellcode_path = REPO_ROOT / "data" / "shellcodes" / "print_message.bin"
    result = client.execute_command(
        "deadbeef",
        f"shellcode inject x64 1337 {shellcode_path}",
        timeout_s=1,
    )
    assert result["ok"] is True
    assert result["pid"] == 1337
    command_packages = [
        p for p in ws.sent
        if p["Head"]["Event"] == 7 and p["Body"]["SubEvent"] == 3
    ]
    assert len(command_packages) == 1
    assert command_packages[0]["Body"]["Info"]["PID"] == "1337"


def test_havoc_command_parser_and_proc_grep_output_parser():
    callback = _callback_module()

    with pytest.raises(CallbackError, match="empty Havoc scenario command"):
        callback.build_havoc_command("   ")
    with pytest.raises(CallbackError, match="requires a subcommand"):
        callback.build_havoc_command("shellcode")
    with pytest.raises(CallbackError, match="supported: inject"):
        callback.build_havoc_command("shellcode spawn x64 /tmp/x.bin")
    with pytest.raises(CallbackError, match="shellcode inject usage"):
        callback.build_havoc_command("shellcode inject x64 StartMenuExperienceHost.exe")
    with pytest.raises(CallbackError, match="arch must be x64 or x86"):
        callback.build_havoc_command("shellcode inject arm64 123 /tmp/x.bin")

    entries = callback.parse_proc_grep_output(
        "\n   Process Name : StartMenuExperienceHost.exe\n"
        "   Process ID   : 4321\n"
        "   Parent PID   : 100\n"
        "   Process User : LAB\\user\n"
        "   Process Arch : x64\n"
    )
    assert entries == [{
        "name": "StartMenuExperienceHost.exe",
        "pid": 4321,
        "ppid": 100,
        "user": "LAB\\user",
        "arch": "x64",
    }]
