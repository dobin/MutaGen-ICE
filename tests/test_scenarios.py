from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from mutagen_ice.callbacks.base import CallbackError, CallbackIntegration
from mutagen_ice.config import (
    CallbackConfig,
    Config,
    FunctionalityCheckConfig,
    C2Scenario,
    C2ScenariosConfig,
    load_config,
    parse_c2_scenarios,
)
from mutagen_ice.db import Database
from mutagen_ice.scenarios import (
    ScenarioError,
    ScenarioRunner,
    run_scenarios,
)
from mutagen_ice.gitmgr import GitManager
from mutagen_ice.oracle import OracleResult
from mutagen_ice.orchestrator import Orchestrator
from plugin.adaptixc2.callback import AdaptixC2Integration, build_adaptix_command


def _git(cwd, *args):
    subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True)


def _make_repo(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q")
    (repo / "x.txt").write_text("orig")
    _git(repo, "add", "-A")
    _git(repo, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "init")
    return repo


def _detonate_script():
    return (
        "import json, time; "
        "print(json.dumps(dict(status='ok', executionStarted=True, detected=False, alerts=[])), flush=True); "
        "time.sleep(0.1)"
    )


class _FakeClient(CallbackIntegration):
    type_name = "fake"
    label = "FakeC2 beacon"

    def __init__(self, responses=None):
        super().__init__(timeout_s=1.0, poll_interval_s=0.01)
        self.responses = list(responses or [{"ok": True, "output": "new-beacon-ok"}])
        self.sent = []
        self.closed = False

    @classmethod
    def from_config(cls, config: CallbackConfig) -> "_FakeClient":
        return cls()

    def list_callbacks(self):
        return [{"id": "new"}]

    def snapshot(self):
        return {"old"}

    def wait_for_new_callback(self, before_ids, timeout_s=None):
        assert before_ids == {"old"}
        return {"id": "new", "computer": "win11"}

    def execute_command(self, callback_id, command, timeout_s=None, wait_for_result=True):
        self.sent.append((callback_id, command, timeout_s, wait_for_result))
        return self.responses.pop(0) if self.responses else {"ok": True, "output": "ok"}

    def close(self):
        self.closed = True


def test_parse_c2_scenarios_and_validation():
    check = FunctionalityCheckConfig(
        enabled=True,
        droppath=r"C:\rededr\data",
        runtime_s=15,
        callback=CallbackConfig(type="fake", timeout_s=12),
    )
    cfg = parse_c2_scenarios(
        {
            "scenarios": [
                {
                    "name": "start_program",
                    "description": "Start notepad",
                    "commands": ["shell notepad.exe"],
                    "expect_contains": ["started"],
                    "expect_regex": r"started",
                },
                {
                    "name": "process_injection",
                    "commands": ["inject 42"],
                    "timeout_s": 5,
                },
            ]
        },
        fallback=check,
        default_runtime_s=22,
    )
    assert cfg is not None and cfg.enabled
    assert cfg.droppath == r"C:\rededr\data"
    assert cfg.runtime_s == 22
    assert cfg.callback is check.callback
    assert [t.name for t in cfg.scenarios] == ["start_program", "process_injection"]
    assert cfg.scenarios[0].commands == ["shell notepad.exe"]
    assert cfg.scenarios[1].commands == ["inject 42"]
    assert cfg.scenarios[0].expect_contains == ["started"]

    # A bare list is accepted; omitted runtime defaults to a usable beacon window.
    bare = parse_c2_scenarios(
        [{"name": "only", "commands": "shell whoami"}],
        fallback=FunctionalityCheckConfig(callback=CallbackConfig(type="fake")),
    )
    assert bare is not None and bare.scenarios[0].commands == ["shell whoami"]
    assert bare.runtime_s == 10

    assert parse_c2_scenarios({"enabled": False, "scenarios": []}) is None
    with pytest.raises(ValueError, match="non-empty list"):
        parse_c2_scenarios({"scenarios": []}, fallback=check)
    with pytest.raises(ValueError, match="duplicate scenario name"):
        parse_c2_scenarios(
            {"scenarios": [{"name": "a", "commands": ["x"]}, {"name": "a", "commands": ["y"]}]},
            fallback=check,
        )
    with pytest.raises(ValueError, match="at least one agent command"):
        parse_c2_scenarios({"scenarios": [{"name": "empty"}]}, fallback=check)
    with pytest.raises(ValueError, match="requires a callback plugin"):
        parse_c2_scenarios({"scenarios": [{"name": "a", "commands": ["x"]}]})
    with pytest.raises(ValueError, match="expect_regex is invalid"):
        parse_c2_scenarios(
            {"scenarios": [{"name": "a", "commands": ["x"], "expect_regex": "("}]},
            fallback=check,
        )
    with pytest.raises(ValueError, match="unknown field"):
        parse_c2_scenarios(
            {"scenarios": [{"name": "a", "commands": ["x"], "bogus": 1}]},
            fallback=check,
        )
    with pytest.raises(ValueError, match="unknown field.*timeout_s"):
        parse_c2_scenarios(
            {"timeout_s": 360, "scenarios": [{"name": "a", "commands": ["x"]}]},
            fallback=check,
        )
    with pytest.raises(ValueError, match="unknown field.*callback_timeout_s"):
        parse_c2_scenarios(
            {"callback_timeout_s": 10, "scenarios": [{"name": "a", "commands": ["x"]}]},
            fallback=check,
        )


def test_runner_enforces_total_detonation_deadline_from_launch(tmp_path, monkeypatch):
    import mutagen_ice.scenarios as scenarios_module

    monkeypatch.setattr(scenarios_module, "DETONATION_HANG_GUARD_S", 1)
    workdir = tmp_path / "wt"
    workdir.mkdir()
    script = tmp_path / "slow_detonate.py"
    script.write_text(
        "import json, time\n"
        "print(json.dumps({'status': 'ok', 'executionStarted': True, "
        "'detected': False, 'alerts': []}), flush=True)\n"
        "time.sleep(30)\n",
        encoding="utf-8",
    )
    cfg = C2ScenariosConfig(
        command=[sys.executable, str(script)],
        callback=CallbackConfig(type="fake"),
    )
    client = _FakeClient([{"ok": True, "output": "Image Name PID\ntasklist.exe 1"}])
    runner = ScenarioRunner(
        cfg, [], tmp_path / "artifacts", exe_path=None, client=client
    )
    summary = runner.run(
        "deadbeef",
        workdir,
        [C2Scenario(name="x", commands=["shell tasklist.exe"], expect_contains=["Image Name"])],
    )
    assert summary["ok"] is False
    assert "timed out after 1s" in summary["error"]

def test_havoc_shellcode_scenario_verifies_remote_target_side_effect():
    repo_root = Path(__file__).resolve().parent.parent
    raw = json.loads((repo_root / "plugin" / "havoc" / "config.json").read_text())
    scenarios = {
        item["name"]: item for item in raw["c2_scenarios"]["scenarios"]
    }
    injection = scenarios["shellcode_injection"]
    commands = "\n".join(injection["commands"])
    assert "create_temp_file.bin" in commands
    assert "TARGET_INJECTION_OK" in commands
    assert "Successful injected shellcode" in injection["expect_contains"]
    assert "TARGET_INJECTION_OK" in injection["expect_contains"]


def test_load_config_parses_c2_scenarios(tmp_path):
    cfg_file = tmp_path / "config.json"
    cfg_file.write_text(json.dumps({
        "project_id": "p",
        "repo_path": str(tmp_path / "repo"),
        "work_dir": str(tmp_path / "work"),
        "oracle_command": ["detonate.py", "--file", "{exe}", "--json"],
        "functionality_check": {
            "enabled": True,
            "droppath": r"C:\rededr\data",
            "callback": {"type": "fake", "timeout_s": 20},
        },
        "c2_scenarios": {
            "runtime_s": 45,
            "scenarios": [
                {"name": "start_program", "commands": ["shell notepad.exe"]},
            ],
        },
    }))
    cfg = load_config(cfg_file)
    assert cfg.c2_scenarios is not None
    assert cfg.c2_scenarios.runtime_s == 45
    assert cfg.c2_scenarios.callback.type == "fake"
    assert cfg.c2_scenarios.droppath == r"C:\rededr\data"


class _SnapshotOracle:
    def __init__(self, alert_sets):
        self.alert_sets = list(alert_sets)

    def run(self, commit, workdir, run_type):
        alerts = self.alert_sets.pop(0)
        return OracleResult(commit, {"detected": bool(alerts), "alerts": alerts})


class _SnapshotAgent:
    def __init__(self):
        self.n = 0

    def run_json(self, workdir, agent, instruction, context_file=None):
        self.n += 1
        return {
            "detection_trigger": "b",
            "hypothesis": "h",
            "proposed_change": "c",
            "falsification": "f",
        }

    def run(self, workdir, agent, instruction, context_file=None):
        (Path(workdir) / "x.txt").write_text("changed by snapshot test")
        return "changed"


def test_orchestrator_records_completed_run_snapshot_with_best_commit(tmp_path):
    repo = _make_repo(tmp_path)
    cfg = Config(
        project_id="p",
        repo_path=repo,
        work_dir=tmp_path / "work",
        oracle_command=["detonate.py"],
        build_command=[sys.executable, "-c", "pass"],
        max_iterations=1,
    )
    db = Database(cfg.db_path)
    g = GitManager(repo, cfg.worktrees_dir)
    start = g.resolve("HEAD")
    best = Orchestrator(
        cfg,
        db,
        g,
        _SnapshotOracle([[{"title": "A"}], [{"title": "B"}]]),
        _SnapshotAgent(),
    ).run()
    assert best != start
    snapshot = db.latest_run_snapshot("p")
    assert snapshot is not None
    assert snapshot["commit_sha"] == best
    assert snapshot["config"]["build_command"] == [sys.executable, "-c", "pass"]
    assert snapshot["config"]["oracle_command"] == ["detonate.py"]
    assert len(db.run_snapshots("p")) == 1
    db.close()


def test_runner_executes_agent_commands_and_checks_expectations(tmp_path):
    workdir = tmp_path / "wt"
    workdir.mkdir()
    client = _FakeClient([
        {"ok": True, "output": "started notepad pid=42"},
        {"ok": True, "output": "whoami: vm\\user"},
    ])
    cfg = C2ScenariosConfig(
        command=[sys.executable, "-c", _detonate_script()],
        callback=CallbackConfig(type="fake"),
    )
    scenarios = [
        C2Scenario(
            name="start_program",
            commands=["shell notepad.exe"],
            expect_contains=["started notepad"],
            expect_regex=r"pid=\d+",
        ),
        C2Scenario(
            name="process_injection",
            commands=["inject 42"],
            expect_contains=["success"],
        ),
    ]
    runner = ScenarioRunner(
        cfg,
        [],
        tmp_path / "artifacts",
        exe_path=None,
        client=client,
    )
    summary = runner.run("deadbeef", workdir, scenarios)
    assert summary["ok"] is False  # second scenario's expectation fails
    assert summary["passed"] == 1 and summary["failed"] == 1
    assert summary["scenarios"][0]["ok"] is True
    assert summary["scenarios"][1]["ok"] is False
    assert "expected output to contain" in summary["scenarios"][1]["reason"]
    assert client.sent == [
        ("new", "shell notepad.exe", 30.0, True),
        ("new", "inject 42", 30.0, True),
    ]
    assert Path(summary["scenarios"][0]["raw_path"]).is_file()
    assert Path(summary["detonation_artifact"]).is_file()
    assert json.loads(Path(summary["detonation_artifact"]).read_text())["status"] == "ok"


def test_coordinator_pins_snapshot_and_persists_independent_results(tmp_path, monkeypatch):
    import mutagen_ice.scenarios as ft

    repo = _make_repo(tmp_path)
    cfg = Config(
        project_id="p",
        repo_path=repo,
        work_dir=tmp_path / "work",
        oracle_command=[sys.executable, "-c", "print('oracle')"],
        build_command=[sys.executable, "-c", "print('built')"],
        c2_scenarios=C2ScenariosConfig(
            command=[sys.executable, "-c", _detonate_script()],
            callback=CallbackConfig(type="fake"),
            scenarios=[
                C2Scenario(
                    name="start_program",
                    commands=["shell notepad.exe"],
                    expect_contains=["started"],
                ),
                C2Scenario(
                    name="process_injection",
                    commands=["inject 42"],
                    expect_contains=["not-returned"],
                ),
            ],
        ),
    )
    db = Database(cfg.db_path)
    g = GitManager(repo, cfg.worktrees_dir)
    start = g.resolve("HEAD")
    db.ensure_project("p", str(repo), start)
    snapshot_id = db.record_run_snapshot(
        "p", start, {"build_command": cfg.build_command, "oracle_command": cfg.oracle_command}
    )
    clients = []

    def fake_create_callback(cb_cfg):
        client = _FakeClient([
            {"ok": True, "output": "started notepad"},
            {"ok": True, "output": "injected"},
        ])
        clients.append(client)
        return client

    monkeypatch.setattr(ft, "create_callback", fake_create_callback)

    summary = run_scenarios(cfg, db, g)
    assert summary["status"] == "failed"
    assert summary["snapshot_id"] == snapshot_id
    assert summary["commit"] == start
    assert summary["passed"] == 1 and summary["failed"] == 1
    assert db.project("p")["best_commit"] == start  # best commit is untouched
    rows = db.scenario_runs("p")
    assert len(rows) == 1 and rows[0]["status"] == "failed"
    result_rows = db.scenario_results(rows[0]["id"])
    assert [(r["scenario_name"], r["status"]) for r in result_rows] == [
        ("start_program", "passed"),
        ("process_injection", "failed"),
    ]
    assert clients[0].closed is True

    # A new completed run creates a new latest snapshot; old invocation stays bound to its own.
    other = g.commit_all  # noqa: F841 (kept simple: same commit, distinct snapshot row)
    new_snapshot_id = db.record_run_snapshot(
        "p", start, {"build_command": cfg.build_command, "oracle_command": cfg.oracle_command}
    )
    assert new_snapshot_id != snapshot_id
    assert db.latest_run_snapshot("p")["id"] == new_snapshot_id
    assert db.scenario_runs("p")[0]["run_snapshot_id"] == snapshot_id
    db.close()


def test_coordinator_fails_clearly_without_completed_run_snapshot(tmp_path):
    repo = _make_repo(tmp_path)
    cfg = Config(
        project_id="p",
        repo_path=repo,
        work_dir=tmp_path / "work",
        oracle_command=[],
        c2_scenarios=C2ScenariosConfig(
            callback=CallbackConfig(type="fake"),
            scenarios=[C2Scenario(name="x", commands=["shell whoami"])],
        ),
    )
    db = Database(cfg.db_path)
    with pytest.raises(ScenarioError, match="no completed run result"):
        run_scenarios(cfg, db, GitManager(repo, cfg.worktrees_dir))
    db.close()


def test_selected_scenarios_and_unknown_name(tmp_path, monkeypatch):
    import mutagen_ice.scenarios as ft

    repo = _make_repo(tmp_path)
    cfg = Config(
        project_id="p",
        repo_path=repo,
        work_dir=tmp_path / "work",
        oracle_command=[],
        build_command=[sys.executable, "-c", "pass"],
        c2_scenarios=C2ScenariosConfig(
            command=[sys.executable, "-c", _detonate_script()],
            callback=CallbackConfig(type="fake"),
            scenarios=[
                C2Scenario(name="a", commands=["shell a"], expect_contains=["x"]),
                C2Scenario(name="b", commands=["shell b"], expect_contains=["y"]),
            ],
        ),
    )
    db = Database(cfg.db_path)
    g = GitManager(repo, cfg.worktrees_dir)
    start = g.resolve("HEAD")
    db.ensure_project("p", str(repo), start)
    db.record_run_snapshot("p", start, {})
    monkeypatch.setattr(ft, "create_callback", lambda cb: _FakeClient([{"ok": True, "output": "x"}]))

    with pytest.raises(ScenarioError, match="unknown scenario"):
        run_scenarios(cfg, db, g, selected_scenarios=["nope"])

    summary = run_scenarios(cfg, db, g, selected_scenarios=["a"])
    assert summary["status"] == "passed"
    assert [r["name"] for r in summary["scenarios"]] == ["a"]
    assert [r["scenario_name"] for r in db.scenario_results(summary["scenario_run_id"])] == ["a"]
    db.close()


class _FakeResponse:
    def __init__(self, payload):
        self._body = json.dumps(payload).encode("utf-8")

    def read(self):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def test_adaptix_execute_command_queues_and_polls_task_result(monkeypatch):
    calls = []

    def fake_urlopen(request, timeout=None, context=None):
        calls.append((request.method, request.full_url))
        url = request.full_url
        if url.endswith("/login"):
            return _FakeResponse({"access_token": "tok"})
        if "/agent/task/list" in url:
            # First list is the baseline snapshot, second returns the completed task.
            if sum(1 for _, u in calls if "/agent/task/list" in u) == 1:
                return _FakeResponse([
                    {"a_task_id": "old", "a_cmdline": "shell whoami", "a_text": "old"},
                ])
            return _FakeResponse([
                {"a_task_id": "old", "a_cmdline": "shell whoami", "a_text": "old"},
                {
                    "a_task_id": "t1",
                    "a_cmdline": "shell notepad.exe",
                    "a_text": "started",
                    "a_msg_type": 0,
                    "a_start_time": 1,
                    "a_finish_time": 2,
                },
            ])
        if url.endswith("/agent/command/raw"):
            assert json.loads(request.data.decode()) == {
                "id": "beef", "cmdline": "shell notepad.exe",
            }
            return _FakeResponse({"ok": True, "message": ""})
        raise AssertionError(url)

    monkeypatch.setattr("plugin.adaptixc2.callback.urllib.request.urlopen", fake_urlopen)
    client = AdaptixC2Integration.from_config(CallbackConfig(
        type="adaptixc2",
        timeout_s=1,
        poll_interval_s=0.01,
        options={"endpoint": "https://127.0.0.1:4321/endpoint"},
    ))
    result = client.execute_command("beef", "shell notepad.exe", timeout_s=1)
    assert result["ok"] is True
    assert result["output"] == "started"
    assert result["task"]["a_task_id"] == "t1"
    assert calls[0][1].endswith("/login")
    assert any(url.endswith("/agent/command/raw") for _, url in calls)


def test_adaptix_ps_run_scenario_command_and_error_task(monkeypatch):
    assert build_adaptix_command("  ps run -o tasklist.exe  ") == "ps run -o tasklist.exe"
    with pytest.raises(CallbackError, match="empty AdaptixC2 scenario command"):
        build_adaptix_command("   ")

    calls = []

    def fake_urlopen(request, timeout=None, context=None):
        calls.append((request.method, request.full_url, request.data))
        url = request.full_url
        if url.endswith("/login"):
            return _FakeResponse({"access_token": "tok"})
        if "/agent/task/list" in url:
            lists = sum(1 for _, u, _ in calls if "/agent/task/list" in u)
            if lists == 1:
                return _FakeResponse([])
            if lists == 2:
                return _FakeResponse([
                    {
                        "a_task_id": "job1",
                        "a_cmdline": "ps run -o tasklist.exe",
                        "a_text": "Image Name\n...\ntasklist.exe",
                        "a_msg_type": 7,
                        "a_completed": True,
                        "a_start_time": 10,
                        "a_finish_time": 11,
                    },
                ])
            if lists == 3:
                return _FakeResponse([
                    {
                        "a_task_id": "job1",
                        "a_cmdline": "ps run -o tasklist.exe",
                        "a_text": "Image Name\n...\ntasklist.exe",
                        "a_msg_type": 7,
                        "a_completed": True,
                        "a_start_time": 10,
                        "a_finish_time": 11,
                    },
                ])
            return _FakeResponse([
                {
                    "a_task_id": "job1",
                    "a_cmdline": "ps run -o tasklist.exe",
                    "a_text": "Image Name\n...\ntasklist.exe",
                    "a_msg_type": 7,
                    "a_completed": True,
                    "a_start_time": 10,
                    "a_finish_time": 11,
                },
                {
                    "a_task_id": "bad1",
                    "a_cmdline": "ps run -o missing.exe",
                    "a_text": "start failed",
                    "a_message": "The system cannot find the file",
                    "a_msg_type": 6,
                    "a_completed": True,
                    "a_start_time": 20,
                    "a_finish_time": 21,
                },
            ])
        if url.endswith("/agent/command/raw"):
            payload = json.loads(request.data.decode())
            assert payload["id"] == "beef"
            assert payload["cmdline"] in {
                "ps run -o tasklist.exe",
                "ps run -o missing.exe",
            }
            return _FakeResponse({"ok": True, "message": ""})
        raise AssertionError(url)

    monkeypatch.setattr("plugin.adaptixc2.callback.urllib.request.urlopen", fake_urlopen)
    client = AdaptixC2Integration.from_config(CallbackConfig(
        type="adaptixc2",
        timeout_s=1,
        poll_interval_s=0.01,
        options={"endpoint": "https://127.0.0.1:4321/endpoint"},
    ))

    result = client.execute_command("beef", "ps run -o tasklist.exe", timeout_s=1)
    assert result["ok"] is True
    assert result["stdout"] == "Image Name\n...\ntasklist.exe"
    assert result["task_id"] == "job1"
    assert result["cmdline"] == "ps run -o tasklist.exe"

    failed = client.execute_command("beef", "ps run -o missing.exe", timeout_s=1)
    assert failed["ok"] is False
    assert failed["stdout"] == ""
    assert failed["stderr"] == "The system cannot find the file"
    assert failed["message"] == "The system cannot find the file"


def test_coordinator_imports_legacy_best_commit_snapshot_once(tmp_path, monkeypatch):
    import mutagen_ice.scenarios as ft

    repo = _make_repo(tmp_path)
    cfg = Config(
        project_id="p",
        repo_path=repo,
        work_dir=tmp_path / "work",
        oracle_command=[sys.executable, "-c", "print('oracle')"],
        build_command=[sys.executable, "-c", "print('built')"],
        c2_scenarios=C2ScenariosConfig(
            command=[sys.executable, "-c", _detonate_script()],
            callback=CallbackConfig(type="fake"),
            scenarios=[
                C2Scenario(name="legacy", commands=["shell echo ok"], expect_contains=["ok"]),
            ],
        ),
    )
    db = Database(cfg.db_path)
    g = GitManager(repo, cfg.worktrees_dir)
    start = g.resolve("HEAD")
    db.ensure_project("p", str(repo), start)
    # Simulate an old project database: project + finished experiments, no run_snapshots.
    exp_id = db.create_experiment("p", 1, start)
    db.update_experiment(exp_id, state="DONE", decision="goal_achieved", decision_reason="no alerts")
    assert db.latest_run_snapshot("p") is None
    monkeypatch.setattr(
        ft,
        "create_callback",
        lambda cb: _FakeClient([{"ok": True, "output": "ok"}]),
    )

    summary = run_scenarios(cfg, db, g)
    assert summary["status"] == "passed"
    assert summary["commit"] == start
    snapshot = db.latest_run_snapshot("p")
    assert snapshot is not None
    assert snapshot["commit_sha"] == start
    assert snapshot["config"]["legacy_backfill"] is True
    assert db.project("p")["best_commit"] == start

    # The converted snapshot is reused; it is not recreated on the next run.
    snapshot_count = len(db.run_snapshots("p"))
    summary = run_scenarios(cfg, db, g)
    assert summary["status"] == "passed"
    assert len(db.run_snapshots("p")) == snapshot_count
    db.close()


class _SilentClient(_FakeClient):
    def __init__(self):
        super().__init__()
        self.snapshot_calls = 0

    def wait_for_new_callback(self, before_ids, timeout_s=None):
        import time

        time.sleep(min(float(timeout_s or 0.05), 0.05))
        return None


def test_runner_reports_early_detonation_failure_instead_of_callback_timeout(tmp_path):
    workdir = tmp_path / "wt"
    workdir.mkdir()
    script_path = tmp_path / "fail.py"
    script_path.write_text(
        "import json, sys\n"
        "print(json.dumps({'status': 'error', 'error': 'Resource is already in use'}), flush=True)\n"
        "sys.exit(1)\n",
        encoding="utf-8",
    )
    cfg = C2ScenariosConfig(
        command=[sys.executable, str(script_path)],
        callback=CallbackConfig(type="fake"),
    )
    runner = ScenarioRunner(
        cfg, [], tmp_path / "artifacts", exe_path=None, client=_SilentClient()
    )
    start = __import__("time").monotonic()
    with pytest.raises(ScenarioError, match="Resource is already in use"):
        runner.run("deadbeef", workdir, [C2Scenario(name="x", commands=["shell x"])])
    assert __import__("time").monotonic() - start < 5
    raw = tmp_path / "artifacts" / "detonation.txt"
    assert raw.is_file() and "Resource is already in use" in raw.read_text()


def test_runner_stops_detonation_gracefully_on_callback_timeout(tmp_path):
    workdir = tmp_path / "wt"
    workdir.mkdir()
    marker = workdir / "stopped"
    script_path = tmp_path / "cleanup.py"
    script_path.write_text(
        "import json, pathlib, signal, sys, time\n"
        f"marker = pathlib.Path({str(marker)!r})\n"
        "def stop(sig, frame):\n"
        "    marker.write_text('cleaned')\n"
        "    print(json.dumps({'status': 'ok', 'executionStarted': True, 'detected': False, 'alerts': []}), flush=True)\n"
        "    sys.exit(0)\n"
        "signal.signal(signal.SIGINT, stop)\n"
        "while True:\n"
        "    time.sleep(0.05)\n",
        encoding="utf-8",
    )
    cfg = C2ScenariosConfig(
        command=[sys.executable, str(script_path)],
        callback=CallbackConfig(type="fake", timeout_s=0.1),
    )
    runner = ScenarioRunner(
        cfg, [], tmp_path / "artifacts", exe_path=None, client=_SilentClient()
    )
    with pytest.raises(ScenarioError, match="did not produce a new"):
        runner.run("deadbeef", workdir, [C2Scenario(name="x", commands=["shell x"])])
    assert marker.is_file() and marker.read_text() == "cleaned"
    assert (tmp_path / "artifacts" / "detonation.txt").is_file()


def test_runner_stops_detonation_gracefully_on_keyboard_interrupt(tmp_path):
    workdir = tmp_path / "wt"
    workdir.mkdir()
    marker = workdir / "stopped"
    ready = workdir / "ready"
    script_path = tmp_path / "cleanup_interrupt.py"
    script_path.write_text(
        "import json, pathlib, signal, sys, time\n"
        f"marker = pathlib.Path({str(marker)!r})\n"
        f"ready = pathlib.Path({str(ready)!r})\n"
        "def stop(sig, frame):\n"
        "    marker.write_text('cleaned')\n"
        "    print(json.dumps({'status': 'ok', 'executionStarted': True, "
        "'detected': False, 'alerts': []}), flush=True)\n"
        "    sys.exit(0)\n"
        "signal.signal(signal.SIGINT, stop)\n"
        "ready.write_text('ready')\n"
        "while True:\n"
        "    time.sleep(0.05)\n",
        encoding="utf-8",
    )

    class _InterruptClient(_FakeClient):
        def wait_for_new_callback(self, before_ids, timeout_s=None):
            import time

            deadline = time.monotonic() + 5
            while not ready.exists() and time.monotonic() < deadline:
                time.sleep(0.01)
            raise KeyboardInterrupt

    cfg = C2ScenariosConfig(
        command=[sys.executable, str(script_path)],
        callback=CallbackConfig(type="fake", timeout_s=1),
    )
    runner = ScenarioRunner(
        cfg, [], tmp_path / "artifacts", exe_path=None, client=_InterruptClient()
    )
    with pytest.raises(KeyboardInterrupt):
        runner.run("deadbeef", workdir, [C2Scenario(name="x", commands=["shell x"])])
    assert marker.is_file() and marker.read_text() == "cleaned"
    assert (tmp_path / "artifacts" / "detonation.txt").is_file()


def test_runner_checks_expectations_against_untruncated_output(tmp_path):
    workdir = tmp_path / "wt"
    workdir.mkdir()
    long_output = (
        "Image Name  PID  Session Name\n"
        "tasklist.exe 9999 Console 1 9,000 K\n"
        + ("svchost.exe 1234 Services 0 1 K\n" * 1000)
    )
    client = _FakeClient([{"ok": True, "output": long_output}])
    cfg = C2ScenariosConfig(
        command=[sys.executable, "-c", _detonate_script()],
        callback=CallbackConfig(type="fake"),
    )
    scenario = C2Scenario(
        name="long_output",
        commands=["shell tasklist.exe"],
        expect_contains=["Image Name", "tasklist.exe"],
    )
    runner = ScenarioRunner(
        cfg, [], tmp_path / "artifacts", exe_path=None, client=client
    )
    summary = runner.run("deadbeef", workdir, [scenario])
    assert summary["ok"] is True
    stored = summary["scenarios"][0]["steps"][0]["output"]
    assert "chars omitted" in stored
    assert "Image Name" in stored


def test_runner_fails_scenario_when_edr_alerts_detected(tmp_path):
    workdir = tmp_path / "wt"
    workdir.mkdir()
    script = tmp_path / "detected.py"
    script.write_text(
        "import json, time\n"
        "print(json.dumps({\n"
        "  'status': 'ok',\n"
        "  'executionStarted': True,\n"
        "  'detected': True,\n"
        "  'alerts': [{'title': 'Backdoor:Win64/Test', 'severity': 'high', 'category': 'malware'}],\n"
        "}), flush=True)\n"
        "time.sleep(0.1)\n",
        encoding="utf-8",
    )
    client = _FakeClient([{"ok": True, "output": "Image Name  PID\ntasklist.exe 1"}])
    cfg = C2ScenariosConfig(
        command=[sys.executable, str(script)],
        callback=CallbackConfig(type="fake"),
    )
    runner = ScenarioRunner(
        cfg, [], tmp_path / "artifacts", exe_path=None, client=client
    )
    scenario = C2Scenario(
        name="local_program_execution",
        commands=["shell tasklist.exe"],
        expect_contains=["Image Name"],
    )
    summary = runner.run("deadbeef", workdir, [scenario])
    assert summary["ok"] is False
    assert summary["detected"] is True
    assert summary["undetected"] is False
    assert summary["alert_count"] == 1
    assert summary["alerts"][0]["title"] == "Backdoor:Win64/Test"
    assert "EDR detected" in summary["error"]
    result = summary["scenarios"][0]
    assert result["execution_ok"] is True
    assert result["ok"] is False
    assert result["execution_reason"] == "passed"
    assert result["detected"] is True
    assert result["undetected"] is False
    assert "commands succeeded, but EDR detected" in result["reason"]
    assert result["alerts"][0]["title"] == "Backdoor:Win64/Test"


def test_runner_records_undetected_success(tmp_path):
    workdir = tmp_path / "wt"
    workdir.mkdir()
    client = _FakeClient([{"ok": True, "output": "Image Name  PID\ntasklist.exe 1"}])
    cfg = C2ScenariosConfig(
        command=[sys.executable, "-c", _detonate_script()],
        callback=CallbackConfig(type="fake"),
    )
    runner = ScenarioRunner(
        cfg, [], tmp_path / "artifacts", exe_path=None, client=client
    )
    summary = runner.run(
        "deadbeef",
        workdir,
        [C2Scenario(name="x", commands=["shell tasklist.exe"], expect_contains=["Image Name"])],
    )
    assert summary["ok"] is True
    assert summary["detected"] is False
    assert summary["undetected"] is True
    assert summary["alert_count"] == 0
    assert summary["scenarios"][0]["undetected"] is True


def test_effective_config_applies_snapshot_overrides_without_mutating_config(tmp_path):
    from mutagen_ice.scenarios import _effective_config

    cfg = Config(
        project_id="p",
        repo_path=tmp_path / "repo",
        work_dir=tmp_path / "work",
        oracle_command=["current-oracle"],
        build_command=["current-build"],
        exe_path="current.exe",
    )
    effective = _effective_config(cfg, {
        "config": {
            "oracle_command": ["frozen-oracle"],
            "build_command": ["frozen-build"],
            "exe_path": "frozen.exe",
            "base_ref": "frozen-ref",
        }
    })
    assert effective.oracle_command == ["frozen-oracle"]
    assert effective.build_command == ["frozen-build"]
    assert effective.exe_path == "frozen.exe"
    assert effective.base_ref == "frozen-ref"
    assert cfg.oracle_command == ["current-oracle"]
    assert cfg.build_command == ["current-build"]


def test_scenario_runner_rejects_missing_exe_and_invalid_placeholder(tmp_path):
    workdir = tmp_path / "wt"
    workdir.mkdir()
    cfg = C2ScenariosConfig(callback=CallbackConfig(type="fake"))
    missing_exe = ScenarioRunner(
        cfg, [], tmp_path / "artifacts", exe_path="missing.exe", client=_FakeClient()
    )
    with pytest.raises(ScenarioError, match="exe not found"):
        missing_exe.run("deadbeef", workdir, [C2Scenario(name="x", commands=["shell x"])])

    bad_cmd_cfg = C2ScenariosConfig(
        command=["echo", "{bogus}"], callback=CallbackConfig(type="fake")
    )
    bad_placeholder = ScenarioRunner(
        bad_cmd_cfg, [], tmp_path / "artifacts", exe_path=None, client=_FakeClient()
    )
    with pytest.raises(ScenarioError, match="placeholder"):
        bad_placeholder.run(
            "deadbeef", workdir, [C2Scenario(name="x", commands=["shell x"])]
        )


def test_runner_stops_and_reports_agent_command_failure(tmp_path):
    workdir = tmp_path / "wt"
    workdir.mkdir()
    client = _FakeClient([
        {"ok": False, "message": "agent rejected command"},
        {"ok": True, "output": "must not be requested"},
    ])
    cfg = C2ScenariosConfig(
        command=[sys.executable, "-c", _detonate_script()],
        callback=CallbackConfig(type="fake"),
    )
    runner = ScenarioRunner(
        cfg, [], tmp_path / "artifacts", exe_path=None, client=client
    )
    summary = runner.run(
        "deadbeef",
        workdir,
        [
            C2Scenario(
                name="shell",
                commands=["shell whoami", "shell hostname"],
                expect_contains=["must not be requested"],
            )
        ],
    )
    assert summary["ok"] is False
    assert summary["failed"] == 1
    assert len(client.sent) == 1  # remaining commands are skipped after a failure
    result = summary["scenarios"][0]
    assert result["ok"] is False
    assert len(result["steps"]) == 1
    assert result["steps"][0]["ok"] is False
    assert "agent rejected command" in result["reason"]


@pytest.mark.parametrize(
    ("detonation", "expected_error"),
    [
        (
            'import json, time; print(json.dumps({"status": "error", '
            '"error": "harness exploded"}), flush=True); time.sleep(0.15)',
            "harness exploded",
        ),
        (
            "import time; print('broken output', flush=True); time.sleep(0.15)",
            "not valid JSON",
        ),
        (
            'import json, time; print(json.dumps({"status": "ok", '
            '"executionStarted": False, "detected": False, "alerts": []}), '
            "flush=True); time.sleep(0.15)",
            "did not execute",
        ),
    ],
)
def test_runner_reports_detonation_errors(tmp_path, detonation, expected_error):
    workdir = tmp_path / "wt"
    workdir.mkdir()
    script = tmp_path / "detonate_case.py"
    script.write_text(detonation, encoding="utf-8")
    client = _FakeClient([{"ok": True, "output": "ok"}])
    cfg = C2ScenariosConfig(
        command=[sys.executable, str(script)],
        callback=CallbackConfig(type="fake"),
    )
    runner = ScenarioRunner(
        cfg, [], tmp_path / "artifacts", exe_path=None, client=client
    )
    summary = runner.run(
        "deadbeef",
        workdir,
        [C2Scenario(name="x", commands=["shell whoami"], expect_contains=["ok"])],
    )
    assert summary["ok"] is False
    assert expected_error in summary["error"]


def test_coordinator_reports_build_failure_as_error(tmp_path, monkeypatch):
    import mutagen_ice.scenarios as ft

    repo = _make_repo(tmp_path)
    failing_build = [sys.executable, "-c", "import sys; print('compile exploded'); sys.exit(1)"]
    cfg = Config(
        project_id="p",
        repo_path=repo,
        work_dir=tmp_path / "work",
        oracle_command=[sys.executable, "-c", "print('oracle')"],
        build_command=failing_build,
        c2_scenarios=C2ScenariosConfig(
            command=[sys.executable, "-c", _detonate_script()],
            callback=CallbackConfig(type="fake"),
            scenarios=[C2Scenario(name="x", commands=["shell whoami"])],
        ),
    )
    db = Database(cfg.db_path)
    g = GitManager(repo, cfg.worktrees_dir)
    start = g.resolve("HEAD")
    db.ensure_project("p", str(repo), start)
    snapshot_id = db.record_run_snapshot("p", start, {"build_command": failing_build})
    monkeypatch.setattr(
        ft, "create_callback", lambda cb: pytest.fail("callback must not be created")
    )

    summary = run_scenarios(cfg, db, g)
    assert summary["status"] == "error"
    assert summary["snapshot_id"] == snapshot_id
    assert "build failed" in summary["error"]
    assert "compile exploded" in summary["error"]
    rows = db.scenario_runs("p")
    assert len(rows) == 1
    assert rows[0]["status"] == "error"
    assert db.scenario_results(rows[0]["id"]) == []
    assert json.loads(
        (cfg.artifacts_dir / "scenario-run-0001" / "summary.json").read_text()
    )["error"] == summary["error"]
    db.close()


def test_coordinator_records_callback_snapshot_failure_as_error(tmp_path, monkeypatch):
    import mutagen_ice.scenarios as ft

    repo = _make_repo(tmp_path)
    cfg = Config(
        project_id="p",
        repo_path=repo,
        work_dir=tmp_path / "work",
        oracle_command=[sys.executable, "-c", "print('oracle')"],
        build_command=[sys.executable, "-c", "pass"],
        c2_scenarios=C2ScenariosConfig(
            command=[sys.executable, "-c", _detonate_script()],
            callback=CallbackConfig(type="fake"),
            scenarios=[C2Scenario(name="x", commands=["shell whoami"])],
        ),
    )
    db = Database(cfg.db_path)
    g = GitManager(repo, cfg.worktrees_dir)
    start = g.resolve("HEAD")
    db.ensure_project("p", str(repo), start)
    db.record_run_snapshot("p", start, {"build_command": [sys.executable, "-c", "pass"]})

    class _BrokenSnapshot(_FakeClient):
        def snapshot(self):
            raise CallbackError("login failed")

    client = _BrokenSnapshot()
    monkeypatch.setattr(ft, "create_callback", lambda cb: client)

    summary = run_scenarios(cfg, db, g)
    assert summary["status"] == "error"
    assert "login failed" in summary["error"]
    assert client.closed is True
    rows = db.scenario_runs("p")
    assert len(rows) == 1 and rows[0]["status"] == "error"
    db.close()


def test_format_experiments_markdown_includes_only_passed_scenario_runs():
    from mutagen_ice.report import format_experiments_markdown

    db = Database(":memory:")
    db.ensure_project("p", "/repo", "a" * 40)
    sid = db.record_run_snapshot("p", "a" * 40, {})
    failed_id = db.create_scenario_run("p", sid, "a" * 40)
    failed_result = {
        "name": "local_program_execution",
        "ok": False,
        "reason": "commands succeeded, but EDR detected the execution: detected=True, 1 alert(s): Backdoor:Win64/Test",
        "execution_ok": True,
        "execution_reason": "passed",
        "detected": True,
        "undetected": False,
        "alerts": [{"title": "Backdoor:Win64/Test", "severity": "high"}],
        "alert_count": 1,
        "steps": [
            {
                "kind": "agent_command",
                "command": "shell tasklist.exe",
                "ok": True,
                "output": "Image Name PID\ntasklist.exe 1",
                "details": {"output": "Image Name PID\ntasklist.exe 1"},
            }
        ],
        "duration_s": 5.5,
        "callback_id": "agent-1",
        "raw_path": "/tmp/scenario-01.json",
    }
    db.record_scenario_result(
        failed_id, "local_program_execution", 0, "failed", failed_result["reason"],
        failed_result, 5.5,
    )
    failed_summary = {
        "scenario_run_id": failed_id,
        "snapshot_id": sid,
        "commit": "a" * 40,
        "status": "failed",
        "ok": False,
        "detected": True,
        "undetected": False,
        "alerts": failed_result["alerts"],
        "alert_count": 1,
        "detonation": {
            "status": "ok",
            "executionStarted": True,
            "detected": True,
            "alerts": failed_result["alerts"],
            "alert_count": 1,
        },
        "scenarios": [failed_result],
        "error": "EDR detected the scenario execution: detected=True, 1 alert(s): Backdoor:Win64/Test",
    }
    db.finish_scenario_run(failed_id, "failed", failed_summary)

    passed_id = db.create_scenario_run("p", sid, "a" * 40)
    passed_result = {
        "name": "local_program_execution",
        "ok": True,
        "reason": "passed",
        "execution_ok": True,
        "execution_reason": "passed",
        "detected": False,
        "undetected": True,
        "alerts": [],
        "alert_count": 0,
        "steps": [
            {
                "kind": "agent_command",
                "command": "shell whoami",
                "ok": True,
                "output": "user",
                "details": {"output": "user"},
            }
        ],
        "duration_s": 2.5,
        "callback_id": "agent-2",
        "raw_path": "/tmp/scenario-02.json",
    }
    db.record_scenario_result(
        passed_id, "local_program_execution", 0, "passed", "passed", passed_result, 2.5
    )
    passed_summary = {
        "scenario_run_id": passed_id,
        "snapshot_id": sid,
        "commit": "a" * 40,
        "status": "passed",
        "ok": True,
        "detected": False,
        "undetected": True,
        "alerts": [],
        "alert_count": 0,
        "detonation": {
            "status": "ok",
            "executionStarted": True,
            "detected": False,
            "alerts": [],
            "alert_count": 0,
        },
        "scenarios": [passed_result],
    }
    db.finish_scenario_run(passed_id, "passed", passed_summary)

    runs = db.scenario_runs("p")
    md = format_experiments_markdown(
        "p", db.project("p"), [], {}, scenario_runs=runs
    )
    assert "## C2 scenario runs" in md
    assert f"### Scenario run {failed_id} — failed" not in md
    assert "Backdoor:Win64/Test" not in md
    assert "shell tasklist.exe" not in md
    assert f"### Scenario run {passed_id} — passed" in md
    assert "#### Scenario: local_program_execution — PASS" in md
    assert "shell whoami" in md
    assert "Commands executed:** True" in md
    db.close()


def test_report_includes_scenario_bypass_table_and_experiment_details():
    from mutagen_ice.report import format_experiments_markdown

    db = Database(":memory:")
    db.ensure_project("p", "/repo", "a" * 40)
    sid = db.record_run_snapshot("p", "a" * 40, {})
    run_id = db.create_scenario_run("p", sid, "a" * 40)
    exp_id = db.create_experiment("p", 1, "a" * 40)
    db.update_experiment(
        exp_id,
        state="ACCEPTED",
        decision="accepted",
        decision_reason="alerts changed (1 -> 0)",
        exploration_result={"detected": True, "alerts": [{"title": "Injected code"}]},
        hypothesis={
            "detection_trigger": "injection API",
            "hypothesis": "use indirect syscalls for injection",
            "proposed_change": "swap injection implementation",
        },
        implementation="Switched to indirect syscalls.",
        verification_result={
            "comparison": {"accepted": True, "reason": "alerts changed (1 -> 0)"},
            "candidate": {"detected": False, "alerts": []},
        },
        candidate_commit="b" * 40,
    )
    db.record_scenario_result(
        run_id, "shellcode_injection", 0, "passed", "passed",
        {"name": "shellcode_injection", "ok": True, "reason": "passed", "steps": []}, 1.0,
    )
    summary = {
        "scenario_run_id": run_id,
        "snapshot_id": sid,
        "seed_commit": "a" * 40,
        "commit": "b" * 40,
        "status": "passed",
        "ok": True,
        "detected": False,
        "experiment_ids": [exp_id],
        "detonation": {"detected": False, "alerts": [], "status": "ok"},
        "scenarios": [{"name": "shellcode_injection", "ok": True, "reason": "passed", "steps": []}],
    }
    db.finish_scenario_run(run_id, "passed", summary, commit_sha="b" * 40)
    experiments = db.experiment_records("p")
    runs = {exp["id"]: db.oracle_runs(exp["id"]) for exp in experiments}
    md = format_experiments_markdown(
        "p", db.project("p"), experiments, runs, scenario_runs=db.scenario_runs("p")
    )
    # Scenario-linked experiments are grouped under the scenario run, not the initial run.
    assert "No experiments recorded yet." in md
    assert "#### Bypass attempts" in md
    assert "| 1 | Injected code | injection API | use indirect syscalls for injection | alerts changed (1 -> 0) |" in md
    assert "use indirect syscalls for injection" in md
    assert "Switched to indirect syscalls." in md
    assert "#### Experiment 1 — ACCEPTED" in md
    db.close()


class _ScenarioOptAgent:
    def __init__(self):
        self.hypotheses = []

    def run_json(self, workdir, agent, instruction, context_file=None):
        if context_file is not None:
            self.hypotheses.append(json.loads(Path(context_file).read_text()))
        return {
            "detection_trigger": "process injection bypasses",
            "hypothesis": "use a stealthier injection technique",
            "proposed_change": "replace the injection API",
            "falsification": "same alert still fires",
        }

    def run(self, workdir, agent, instruction, context_file=None):
        (Path(workdir) / "x.txt").write_text("stealthier injection", encoding="utf-8")
        return "changed injection"


class _InterruptAgent:
    def run_json(self, workdir, agent, instruction, context_file=None):
        raise KeyboardInterrupt


def test_coordinator_records_interrupted_scenario_run_and_experiment(tmp_path, monkeypatch):
    import mutagen_ice.scenarios as ft

    repo = _make_repo(tmp_path)
    script = tmp_path / "detected_detonate.py"
    script.write_text(
        "import json, time\n"
        "print(json.dumps({'status': 'virus', 'executionStarted': True, 'detected': True, "
        "'alerts': [{'title': 'Test alert', 'severity': 'medium'}]}), flush=True)\n"
        "time.sleep(0.05)\n",
        encoding="utf-8",
    )
    cfg = Config(
        project_id="p",
        repo_path=repo,
        work_dir=tmp_path / "work",
        oracle_command=[sys.executable, "-c", "print('oracle')"],
        build_command=[sys.executable, "-c", "pass"],
        max_iterations=2,
        c2_scenarios=C2ScenariosConfig(
            command=[sys.executable, str(script)],
            callback=CallbackConfig(type="fake"),
            scenarios=[
                C2Scenario(name="shellcode_injection", commands=["inject"])
            ],
        ),
    )
    db = Database(cfg.db_path)
    g = GitManager(repo, cfg.worktrees_dir)
    start = g.resolve("HEAD")
    db.ensure_project("p", str(repo), start)
    snapshot_id = db.record_run_snapshot(
        "p", start, {"build_command": cfg.build_command, "oracle_command": cfg.oracle_command}
    )
    client = _FakeClient([{"ok": True, "output": "injected"}])
    monkeypatch.setattr(ft, "create_callback", lambda cb: client)

    with pytest.raises(KeyboardInterrupt):
        run_scenarios(cfg, db, g, agent=_InterruptAgent())

    runs = db.scenario_runs("p")
    assert len(runs) == 1
    assert runs[0]["status"] == "interrupted"
    summary = runs[0]["summary"]
    assert summary["error"] == "interrupted by user (Ctrl-C)"
    assert summary["snapshot_id"] == snapshot_id
    assert client.closed is True
    experiments = db.experiment_records("p")
    assert len(experiments) == 1
    assert experiments[0]["decision"] == "interrupted"
    assert experiments[0]["state"] == "FAILED"
    assert "interrupted" in experiments[0]["decision_reason"]
    artifacts = cfg.artifacts_dir / f"scenario-run-{runs[0]['id']:04d}"
    assert json.loads((artifacts / "summary.json").read_text())["status"] == "interrupted"
    db.close()


def test_coordinator_optimizes_detected_scenario_until_undetected(tmp_path, monkeypatch):
    import mutagen_ice.scenarios as ft

    repo = _make_repo(tmp_path)
    counter = tmp_path / "detonation-count"
    script = tmp_path / "toggle_detonate.py"
    script.write_text(
        "import json, pathlib, time\n"
        f"counter = pathlib.Path({str(counter)!r})\n"
        "count = int(counter.read_text()) if counter.exists() else 0\n"
        "count += 1\n"
        "counter.write_text(str(count))\n"
        "if count == 1:\n"
        "    payload = {'status': 'virus', 'executionStarted': True, 'detected': True, "
        "'alerts': [{'title': 'A process was injected with potentially malicious code', "
        "'severity': 'medium'}]}\n"
        "else:\n"
        "    payload = {'status': 'ok', 'executionStarted': True, 'detected': False, 'alerts': []}\n"
        "print(json.dumps(payload), flush=True)\n"
        "time.sleep(0.1)\n",
        encoding="utf-8",
    )
    cfg = Config(
        project_id="p",
        repo_path=repo,
        work_dir=tmp_path / "work",
        oracle_command=[sys.executable, "-c", "print('oracle')"],
        build_command=[sys.executable, "-c", "pass"],
        max_iterations=3,
        c2_scenarios=C2ScenariosConfig(
            command=[sys.executable, str(script)],
            callback=CallbackConfig(type="fake"),
            scenarios=[
                C2Scenario(
                    name="shellcode_injection",
                    commands=["inject"],
                    expect_contains=["injected"],
                )
            ],
        ),
    )
    db = Database(cfg.db_path)
    g = GitManager(repo, cfg.worktrees_dir)
    start = g.resolve("HEAD")
    db.ensure_project("p", str(repo), start)
    snapshot_id = db.record_run_snapshot(
        "p", start, {"build_command": cfg.build_command, "oracle_command": cfg.oracle_command}
    )
    client = _FakeClient([
        {"ok": True, "output": "injected"},
        {"ok": True, "output": "injected"},
    ])
    monkeypatch.setattr(ft, "create_callback", lambda cb: client)
    agent = _ScenarioOptAgent()

    summary = run_scenarios(cfg, db, g, agent=agent)

    assert summary["ok"] is True
    assert summary["status"] == "passed"
    assert summary["seed_commit"] == start
    assert summary["commit"] != start
    assert summary["optimized"] is True
    assert summary["detected"] is False
    assert summary["scenarios"][0]["ok"] is True
    experiments = db.experiment_records("p")
    assert len(experiments) == 1
    assert summary["experiment_ids"] == [experiments[0]["id"]]
    assert experiments[0]["decision"] == "accepted"
    attempt_hypothesis = json.loads(experiments[0]["hypothesis"])
    assert attempt_hypothesis["hypothesis"] == "use a stealthier injection technique"
    assert agent.hypotheses[0]["task"] == "c2_scenario"
    assert agent.hypotheses[0]["scenarios"][0]["name"] == "shellcode_injection"
    # Project best and snapshot seed stay untouched by scenario optimization.
    assert db.project("p")["best_commit"] == start
    assert db.run_snapshot(snapshot_id)["commit_sha"] == start
    rows = db.scenario_runs("p")
    assert rows[0]["status"] == "passed"
    assert rows[0]["commit_sha"] == summary["commit"]
    result_rows = db.scenario_results(rows[0]["id"])
    assert [(r["scenario_name"], r["status"]) for r in result_rows] == [
        ("shellcode_injection", "passed")
    ]
    assert Path(summary["detonation_artifact"]).is_file()
    assert (cfg.artifacts_dir / "experiment-0001" / "hypothesis.json").is_file()
    assert (cfg.artifacts_dir / "scenario-run-0001" / "iteration-0001" / "detonation.txt").is_file()
    assert any(r.endswith("/experiment-0001") for r in g.mutagen_refs())
    db.close()

