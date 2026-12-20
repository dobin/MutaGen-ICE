from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from mutagen_ice.callbacks.base import CallbackIntegration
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
from plugin.adaptixc2.callback import AdaptixC2Integration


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
    )
    assert cfg is not None and cfg.enabled
    assert cfg.droppath == r"C:\rededr\data"
    assert cfg.runtime_s == 15
    assert cfg.callback is check.callback
    assert cfg.callback_timeout_s == 12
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
    assert bare.runtime_s == 60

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
        timeout_s=10,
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
            timeout_s=10,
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
            timeout_s=10,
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
