from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import pytest

from mutagen_ice.callbacks import CallbackError, available_callbacks, create_callback
from mutagen_ice.config import CallbackConfig, load_config

REPO_ROOT = Path(__file__).resolve().parents[2]
PLUGIN_DIR = Path(__file__).resolve().parent


class _FakeResponse:
    def __init__(self, payload):
        self._body = payload if isinstance(payload, bytes) else json.dumps(payload).encode("utf-8")

    def read(self):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class _FakeRequestsResponse(_FakeResponse):
    def __init__(self, payload, status_code=200):
        super().__init__(payload)
        self.status_code = status_code
        self.text = self._body.decode("utf-8", errors="replace")

    def json(self):
        return json.loads(self._body.decode("utf-8"))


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
    default_args = module.build_parser().parse_args([])
    assert default_args.commands == "shell,spawnto,inject_shellcode"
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

    def fake_post(url, **kwargs):
        captured["url"] = url
        captured["kwargs"] = kwargs
        return _FakeRequestsResponse({"agent_file_id": "file-id-123"})

    monkeypatch.setattr("requests.post", fake_post)
    file_id = module.upload_file(
        "https://127.0.0.1:7443", "tok", config, "raw_c2_config"
    )
    assert file_id == "file-id-123"
    assert captured["url"].endswith("/api/v1.4/task_upload_file_webhook")
    kwargs = captured["kwargs"]
    assert kwargs["headers"]["Authorization"] == "Bearer tok"
    assert "Content-Type" not in kwargs["headers"]
    assert kwargs["data"] == {"comment": "raw_c2_config"}
    filename, contents, content_type = kwargs["files"]["file"]
    assert filename == "agent_config.json"
    assert contents == b'{"name":"x"}'
    assert content_type == "application/json"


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


def test_mythic_example_config_defines_scenarios():
    cfg = load_config(PLUGIN_DIR / "config.json")
    assert cfg.c2_scenarios is not None
    assert cfg.c2_scenarios.callback.type == "mythic-xenon"
    assert [s.name for s in cfg.c2_scenarios.scenarios] == [
        "local_program_execution",
        "inject",
    ]
    local, inject = cfg.c2_scenarios.scenarios
    assert "--commands" in cfg.build_command
    commands_arg = cfg.build_command[cfg.build_command.index("--commands") + 1]
    assert {"shell", "spawnto", "inject_shellcode"} <= set(commands_arg.split(","))
    assert local.commands == ["shell tasklist.exe"]
    assert local.expect_contains == ["Image Name", "tasklist.exe"]
    assert inject.commands[0] == "spawnto StartMenuExperience.exe"
    assert inject.commands[1] == (
        "inject /home/dobin/repos/Mutagen-ICE/data/shellcodes/print_message.bin"
    )
    assert inject.expect_contains == ["MutaGen-ICE"]
    assert (REPO_ROOT / "data" / "shellcodes" / "print_message.bin").is_file()
    assert cfg.c2_scenarios.runtime_s == 120


def test_xenon_command_parser():
    module = _plugin_module()
    assert module.parse_xenon_command("shell tasklist.exe") == {
        "verb": "shell",
        "line": "shell tasklist.exe",
        "command": "tasklist.exe",
    }
    assert module.parse_xenon_command("spawnto svchost.exe") == {
        "verb": "spawnto",
        "line": "spawnto svchost.exe",
        "path": "svchost.exe",
    }
    assert module.parse_xenon_command(r"spawnto -path C:\Windows\System32\svchost.exe") == {
        "verb": "spawnto",
        "line": r"spawnto -path C:\Windows\System32\svchost.exe",
        "path": r"C:\Windows\System32\svchost.exe",
    }
    inject = module.parse_xenon_command("inject /tmp/print_message.bin")
    assert inject["verb"] == "inject"
    assert inject["path"] == "/tmp/print_message.bin"
    assert inject["mythic_command"] == "inject_shellcode"
    assert module.parse_xenon_command(
        "inject_shellcode -File '/tmp/print message.bin'"
    )["path"] == "/tmp/print message.bin"

    with pytest.raises(CallbackError, match="empty Xenon scenario command"):
        module.parse_xenon_command("   ")
    with pytest.raises(CallbackError, match="requires a command argument"):
        module.parse_xenon_command("shell")
    with pytest.raises(CallbackError, match="requires a process"):
        module.parse_xenon_command("spawnto")
    with pytest.raises(CallbackError, match="requires a local shellcode file"):
        module.parse_xenon_command("inject")
    with pytest.raises(CallbackError, match="unsupported Xenon scenario command"):
        module.parse_xenon_command("ps")


def test_decode_response_text_and_extract_task_output():
    module = _plugin_module()
    assert module.decode_response_text("TXV0YUdlbi1JQ0UK") == "MutaGen-ICE\n"
    assert module.decode_response_text("Image Name   PID") == "Image Name   PID"
    stdout, stderr, had_error = module.extract_task_output({
        "stdout": "",
        "stderr": "",
        "responses": [
            {
                "id": 1,
                "is_error": False,
                "response_text": "SW1hZ2UgTmFtZSAgIFBJRAp0YXNrbGlzdC5leGUgNDMyMQo=",
            },
            {
                "id": 2,
                "is_error": True,
                "response_text": "ZXJyb3I=",
            },
        ],
    })
    assert "Image Name   PID" in stdout
    assert "tasklist.exe 4321" in stdout
    assert stderr == "error"
    assert had_error is True


class _FakeMythicServer:
    def __init__(self):
        self.requests = []
        self.uploads = []
        self.tasks = {}
        self.next_task_id = 42
        self.callback_query_result = [{"id": 7, "display_id": 3}]

    def set_task_result(self, task_id, *, stdout="", stderr="", status="completed", completed=True, responses=None):
        self.tasks[task_id] = {
            "id": task_id,
            "display_id": task_id,
            "command_name": "shell",
            "status": status,
            "completed": completed,
            "stdout": stdout,
            "stderr": stderr,
            "response_count": len(responses or []),
            "responses": responses or [],
        }

    def urlopen(self, request, timeout=None, context=None):
        url = request.full_url
        body = request.data or b""
        self.requests.append((request, body))
        if url.endswith("/auth"):
            assert request.method == "POST"
            data = json.loads(body.decode())
            assert data["username"] == "admin"
            assert data["password"] == "pass"
            return _FakeResponse({"access_token": "jwt-token"})
        if url.endswith("/api/v1.4/create_task_webhook"):
            assert request.get_header("Authorization") == "Bearer jwt-token"
            payload = json.loads(body.decode())
            task_input = payload["input"]
            task_id = self.next_task_id
            self.next_task_id += 1
            if task_id not in self.tasks:
                self.set_task_result(task_id, responses=[])
            return _FakeResponse({
                "status": "success",
                "id": task_id,
                "display_id": task_id,
            })
        if url.endswith("/v1/graphql"):
            payload = json.loads(body.decode())
            query = payload["query"]
            if "MythicCallbackById" in query:
                return _FakeResponse({"data": {"callback": self.callback_query_result}})
            if "MythicTask" in query:
                task_id = int(payload["variables"]["task_id"])
                return _FakeResponse({"data": {"task": [self.tasks[task_id]]}})
            raise AssertionError(f"unexpected GraphQL query: {query}")
        raise AssertionError(f"unexpected request: {request.method} {url}")

    def post(self, url, **kwargs):
        if url.endswith("/api/v1.4/task_upload_file_webhook"):
            assert kwargs["headers"]["Authorization"] == "Bearer jwt-token"
            filename, contents, content_type = kwargs["files"]["file"]
            self.uploads.append((filename, contents, kwargs["data"]))
            return _FakeRequestsResponse(
                {"status": "success", "agent_file_id": "file-uuid-1"}
            )
        raise AssertionError(f"unexpected POST: {url}")

    def create_task_inputs(self):
        out = []
        for request, body in self.requests:
            if request.full_url.endswith("/api/v1.4/create_task_webhook"):
                out.append(json.loads(body.decode())["input"])
        return out


def _scenario_client(monkeypatch, server):
    monkeypatch.setattr("urllib.request.urlopen", server.urlopen)
    monkeypatch.setattr("requests.post", server.post)
    return create_callback(CallbackConfig(
        type="mythic-xenon",
        timeout_s=1,
        poll_interval_s=0.01,
        options={
            "base_url": "https://127.0.0.1:7443",
            "hasura_url": "http://127.0.0.1:8080/v1/graphql",
            "hasura_secret": "s3cret",
            "username": "admin",
            "password": "pass",
            "verify_tls": False,
        },
    ))


def test_mythic_execute_shell_and_spawnto_tasks(monkeypatch):
    server = _FakeMythicServer()
    server.set_task_result(
        42,
        responses=[{
            "id": 1,
            "is_error": False,
            "response_text": "SW1hZ2UgTmFtZSAgIFBJRAp0YXNrbGlzdC5leGUgNDMyMQo=",
        }],
    )
    server.set_task_result(
        43,
        status="completed",
        completed=True,
        responses=[],
    )
    client = _scenario_client(monkeypatch, server)

    shell = client.execute_command("7", "shell tasklist.exe", timeout_s=1)
    assert shell["ok"] is True
    assert "Image Name" in shell["output"]
    assert "tasklist.exe" in shell["output"]
    assert shell["verb"] == "shell"
    assert shell["mythic_command"] == "shell"
    assert shell["mythic_callback_id"] == "3"
    assert shell["task_id"] == 42

    spawnto = client.execute_command("7", "spawnto svchost.exe", timeout_s=1)
    assert spawnto["ok"] is True
    assert spawnto["verb"] == "spawnto"
    assert spawnto["mythic_command"] == "spawnto"
    assert spawnto["spawnto"] == "svchost.exe"

    inputs = server.create_task_inputs()
    assert inputs[0]["callback_id"] == 3
    assert inputs[0]["command"] == "shell"
    assert json.loads(inputs[0]["params"]) == {"command": "tasklist.exe"}
    assert inputs[1]["callback_id"] == 3
    assert inputs[1]["command"] == "spawnto"
    assert json.loads(inputs[1]["params"]) == {"path": "svchost.exe"}
    # Login happened only once for both tasks.
    auth_count = sum(1 for r, _ in server.requests if r.full_url.endswith("/auth"))
    assert auth_count == 1


def test_mythic_execute_inject_uploads_shellcode_and_tasks(tmp_path, monkeypatch):
    server = _FakeMythicServer()
    server.set_task_result(
        42,
        responses=[{
            "id": 1,
            "is_error": False,
            "response_text": "TXV0YUdlbi1JQ0UK",
        }],
    )
    client = _scenario_client(monkeypatch, server)
    shellcode = tmp_path / "print_message.bin"
    shellcode.write_bytes(b"\x90\xc3")

    result = client.execute_command(
        "7", f"inject {shellcode}", timeout_s=1
    )
    assert result["ok"] is True
    assert result["verb"] == "inject"
    assert result["mythic_command"] == "inject_shellcode"
    assert result["file_id"] == "file-uuid-1"
    assert result["shellcode_path"] == str(shellcode.resolve())
    assert "MutaGen-ICE" in result["output"]

    assert len(server.uploads) == 1
    filename, contents, data = server.uploads[0]
    assert filename == "print_message.bin"
    assert contents == b"\x90\xc3"
    assert data == {"comment": "MutaGen-ICE Xenon scenario shellcode"}

    task_input = server.create_task_inputs()[0]
    assert task_input["callback_id"] == 3
    assert task_input["command"] == "inject_shellcode"
    assert json.loads(task_input["params"]) == {"shellcode_file": "file-uuid-1"}
    assert task_input["files"] == ["file-uuid-1"]
    assert task_input["parameter_group_name"] == "Existing"


def test_mythic_execute_inject_missing_file_and_task_error(tmp_path, monkeypatch):
    server = _FakeMythicServer()
    server.set_task_result(
        42,
        status="error",
        completed=True,
        stderr="injection failed",
        responses=[],
    )
    client = _scenario_client(monkeypatch, server)
    with pytest.raises(CallbackError, match="shellcode file not found"):
        client.execute_command("7", f"inject {tmp_path / 'missing.bin'}", timeout_s=1)

    shellcode = tmp_path / "print_message.bin"
    shellcode.write_bytes(b"\x90\xc3")
    failed = client.execute_command("7", f"inject {shellcode}", timeout_s=1)
    assert failed["ok"] is False
    assert failed["message"] == "injection failed"
    assert failed["stderr"] == "injection failed"
    assert failed["task_status"] == "error"


def test_mythic_execute_command_no_wait(monkeypatch):
    server = _FakeMythicServer()
    client = _scenario_client(monkeypatch, server)
    result = client.execute_command(
        "7", "shell tasklist.exe", timeout_s=1, wait_for_result=False
    )
    assert result["ok"] is True
    assert result["dispatched"] is True
    assert result["task_id"] == 42
    # No task GraphQL polling should have happened.
    assert not any(
        "MythicTask" in (body.decode() if body else "")
        for r, body in server.requests
        if r.full_url.endswith("/v1/graphql")
    )
