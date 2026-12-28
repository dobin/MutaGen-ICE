from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from mutagen_ice.callbacks import CallbackError, available_callbacks, create_callback
from plugin.adaptixc2.callback import AdaptixC2Integration
from mutagen_ice.config import (
    CallbackConfig,
    Config,
    FunctionalityCheckConfig,
    load_config,
    parse_functionality_check,
)
from mutagen_ice.db import Database
from mutagen_ice.evaluation import evaluate
from mutagen_ice.functionality import (
    FunctionalityError,
    FunctionalityResult,
    FunctionalityVerifier,
    derive_functionality_command,
)
from mutagen_ice.gitmgr import GitManager
from mutagen_ice.oracle import Oracle, OracleResult
from mutagen_ice.orchestrator import Orchestrator, RunAborted


def A(title, severity="High", category="process", source="test"):
    return {"source": source, "title": title, "severity": severity, "category": category}


def D(alerts=(), ok=True):
    return OracleResult("c", {"alerts": list(alerts), "correctness_passed": ok})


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


class _FakeResponse:
    def __init__(self, payload):
        self._body = json.dumps(payload).encode("utf-8")

    def read(self):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def _adaptix_client(**options):
    opts = {"endpoint": "https://127.0.0.1:4321/endpoint", **options}
    return AdaptixC2Integration.from_config(CallbackConfig(type="adaptixc2", options=opts))


def test_callback_registry_has_adaptixc2_and_reports_unknown_types():
    assert "adaptixc2" in available_callbacks()
    with pytest.raises(ValueError, match="unknown callback type 'nope'.*adaptixc2"):
        create_callback(CallbackConfig(type="nope"))


def test_adaptix_client_login_and_list_agents(monkeypatch):
    calls = []

    def fake_urlopen(request, timeout=None, context=None):
        calls.append((request.method, request.full_url, request.get_header("Authorization")))
        if request.full_url.endswith("/login"):
            assert json.loads(request.data.decode())["username"] == "operator1"
            return _FakeResponse({"access_token": "tok", "refresh_token": "ref"})
        assert request.full_url.endswith("/agent/list")
        assert request.get_header("Authorization") == "Bearer tok"
        return _FakeResponse([
            {"a_id": "beef", "a_computer": "vm", "a_session_key": "c2VjcmV0"},
        ])

    monkeypatch.setattr("plugin.adaptixc2.callback.urllib.request.urlopen", fake_urlopen)
    client = _adaptix_client(password="pass")
    agents = client.list_callbacks()
    assert [a["id"] for a in agents] == ["beef"]
    assert agents[0]["computer"] == "vm"
    assert "session_key" not in agents[0]
    assert client.snapshot() == {"beef"}
    assert calls[0][0] == "POST"
    assert calls[0][1].endswith("/endpoint/login")
    assert calls[1][0] == "GET"
    assert calls[1][2] == "Bearer tok"


def test_adaptix_client_handles_null_agent_list(monkeypatch):
    def fake_urlopen(request, timeout=None, context=None):
        if request.full_url.endswith("/login"):
            return _FakeResponse({"access_token": "tok"})
        return _FakeResponse(None)

    monkeypatch.setattr("plugin.adaptixc2.callback.urllib.request.urlopen", fake_urlopen)
    assert _adaptix_client().list_callbacks() == []


def test_adaptix_client_detects_new_agent_and_omits_session_key(monkeypatch):
    responses = [
        {"access_token": "tok"},
        [{"a_id": "old", "a_computer": "vm"}],
        [{"a_id": "old"}, {"a_id": "new", "a_computer": "win11", "a_session_key": "c2VjcmV0"}],
    ]

    def fake_urlopen(request, timeout=None, context=None):
        return _FakeResponse(responses.pop(0))

    monkeypatch.setattr("plugin.adaptixc2.callback.urllib.request.urlopen", fake_urlopen)
    client = AdaptixC2Integration.from_config(CallbackConfig(
        type="adaptixc2",
        timeout_s=1,
        poll_interval_s=0.01,
        options={"endpoint": "https://127.0.0.1:4321/endpoint"},
    ))
    before = client.snapshot()
    agent = client.wait_for_new_callback(before)
    assert agent is not None
    assert agent["id"] == "new"
    assert agent["computer"] == "win11"
    assert "a_session_key" not in agent
    assert "session_key" not in agent


def test_adaptix_client_login_error_is_reported(monkeypatch):
    def fake_urlopen(request, timeout=None, context=None):
        raise OSError("connection refused")

    monkeypatch.setattr("plugin.adaptixc2.callback.urllib.request.urlopen", fake_urlopen)
    with pytest.raises(CallbackError, match="connection refused"):
        _adaptix_client().login()


def test_derive_functionality_command_adds_droppath_and_runtime():
    base = ["python3", "detonate.py", "--file", "{exe}", "--json"]
    cmd = derive_functionality_command(base, droppath=r"C:\rededr\data", runtime_s=15)
    assert cmd == [
        "python3", "detonate.py", "--file", "{exe}", "--json",
        "--droppath", r"C:\rededr\data", "--runtime", "15",
    ]
    replaced = derive_functionality_command(
        ["detonate.py", "--droppath", "old", "--runtime=5"], droppath="new", runtime_s=20
    )
    assert replaced == ["detonate.py", "--droppath", "new", "--runtime=20"]
    no_wait = derive_functionality_command(
        ["detonatecmd.py", "--wait-absorber", "--json", "{exe}"],
        droppath=r"C:\drop", runtime_s=10,
    )
    assert "--wait-absorber" not in no_wait
    with_wait = derive_functionality_command(
        ["detonatecmd.py", "--wait-absorber", "--json", "{exe}"],
        droppath=r"C:\drop", runtime_s=10, keep_wait_absorber=True,
    )
    assert "--wait-absorber" in with_wait


def test_functionality_execution_only(tmp_path):
    workdir = tmp_path / "wt"
    workdir.mkdir()
    exe = workdir / "app.exe"
    exe.write_text("x")
    script = (
        "import json; print(json.dumps(dict(status='ok', executionStarted=True, "
        "detected=False, alerts=[], dropPath='C:/rededr/data')))"
    )
    cfg = FunctionalityCheckConfig(command=[sys.executable, "-c", script], require_callback=False)
    verifier = FunctionalityVerifier(cfg, [], tmp_path / "artifacts", exe_path="app.exe")
    result = verifier.check("deadbeef", workdir, "verification")
    assert result.ok
    assert result.executed
    assert result.callback is None
    assert "executed successfully" in result.reason
    assert result.raw_path and Path(result.raw_path).is_file()


def test_functionality_blocks_passed_if_not_executed(tmp_path):
    workdir = tmp_path / "wt"
    workdir.mkdir()
    (workdir / "app.exe").write_text("x")
    script = (
        "import json; print(json.dumps(dict(status='virus', executionStarted=False, "
        "detectionStage='write', detectionEvidence='defender_file_alert')))"
    )
    cfg = FunctionalityCheckConfig(command=[sys.executable, "-c", script], require_callback=False)
    verifier = FunctionalityVerifier(cfg, [], tmp_path / "artifacts", exe_path="app.exe")
    result = verifier.check("deadbeef", workdir, "verification")
    assert not result.ok
    assert not result.executed
    assert "did not execute" in result.reason
    assert "detectionStage=write" in result.reason


class _FakeAdaptix:
    label = "AdaptixC2 beacon"

    def __init__(self, new_agent):
        self.new_agent = new_agent
        self.snapshots = 0

    def snapshot(self):
        self.snapshots += 1
        return {"old"}

    def wait_for_new_callback(self, before_ids, timeout_s=None):
        assert before_ids == {"old"}
        return self.new_agent


def _exec_ok_script():
    return (
        "import json; print(json.dumps(dict(status='ok', executionStarted=True, "
        "detected=False, alerts=[])))"
    )


def test_functionality_requires_new_beacon(tmp_path):
    workdir = tmp_path / "wt"
    workdir.mkdir()
    (workdir / "app.exe").write_text("x")
    cfg = FunctionalityCheckConfig(
        command=[sys.executable, "-c", _exec_ok_script()], require_callback=True
    )
    client = _FakeAdaptix(None)
    verifier = FunctionalityVerifier(
        cfg, [], tmp_path / "artifacts", exe_path="app.exe", client=client
    )
    result = verifier.check("deadbeef", workdir, "verification")
    assert not result.ok
    assert result.executed
    assert result.callback is False
    assert "no new AdaptixC2 beacon" in result.reason
    assert client.snapshots == 1


def test_functionality_callback_success(tmp_path):
    workdir = tmp_path / "wt"
    workdir.mkdir()
    (workdir / "app.exe").write_text("x")
    cfg = FunctionalityCheckConfig(
        command=[sys.executable, "-c", _exec_ok_script()], require_callback=True
    )
    client = _FakeAdaptix({"id": "new-id", "computer": "win11"})
    verifier = FunctionalityVerifier(
        cfg, [], tmp_path / "artifacts", exe_path="app.exe", client=client
    )
    result = verifier.check("deadbeef", workdir, "verification")
    assert result.ok
    assert result.callback is True
    assert result.callback_info["id"] == "new-id"
    assert "new-id" in result.reason


def test_functionality_unknown_callback_plugin_is_config_error(tmp_path):
    workdir = tmp_path / "wt"
    workdir.mkdir()
    (workdir / "app.exe").write_text("x")
    cfg = FunctionalityCheckConfig(
        command=[sys.executable, "-c", _exec_ok_script()],
        require_callback=True,
        callback=CallbackConfig(type="not-a-c2"),
    )
    with pytest.raises(FunctionalityError, match="unknown callback type"):
        FunctionalityVerifier(cfg, [], tmp_path / "artifacts", exe_path="app.exe")


def test_functionality_snapshot_failure_is_check_error(tmp_path):
    workdir = tmp_path / "wt"
    workdir.mkdir()
    (workdir / "app.exe").write_text("x")

    class _BrokenAdaptix:
        label = "AdaptixC2 beacon"

        def snapshot(self):
            raise CallbackError("login failed")

    cfg = FunctionalityCheckConfig(
        command=[sys.executable, "-c", _exec_ok_script()], require_callback=True
    )
    verifier = FunctionalityVerifier(
        cfg, [], tmp_path / "artifacts", exe_path="app.exe", client=_BrokenAdaptix()
    )
    with pytest.raises(FunctionalityError, match="login failed"):
        verifier.check("deadbeef", workdir, "verification")


def test_functionality_missing_exe_is_config_error(tmp_path):
    workdir = tmp_path / "wt"
    workdir.mkdir()
    cfg = FunctionalityCheckConfig(
        command=[sys.executable, "-c", _exec_ok_script()], require_callback=False
    )
    verifier = FunctionalityVerifier(cfg, [], tmp_path / "artifacts", exe_path="missing.exe")
    with pytest.raises(FunctionalityError, match="exe not found"):
        verifier.check("deadbeef", workdir, "verification")


@pytest.mark.parametrize(
    ("script", "message"),
    [
        ("import sys; print('compile exploded'); sys.exit(2)", "exited 2"),
        ("print('not json')", "not valid JSON"),
        (
            "import json; print(json.dumps(dict(status='error', error='harness offline')))",
            "harness offline",
        ),
    ],
)
def test_functionality_command_failures_raise_config_error(tmp_path, script, message):
    workdir = tmp_path / "wt"
    workdir.mkdir()
    cfg = FunctionalityCheckConfig(
        command=[sys.executable, "-c", script], require_callback=False
    )
    verifier = FunctionalityVerifier(cfg, [], tmp_path / "artifacts")
    with pytest.raises(FunctionalityError, match=message) as err:
        verifier.check("deadbeef", workdir, "verification")
    assert "artifact:" in str(err.value)


def test_functionality_invalid_placeholder_is_config_error(tmp_path):
    workdir = tmp_path / "wt"
    workdir.mkdir()
    cfg = FunctionalityCheckConfig(command=["echo", "{unknown}"], require_callback=False)
    verifier = FunctionalityVerifier(cfg, [], tmp_path / "artifacts")
    with pytest.raises(FunctionalityError, match="placeholder"):
        verifier.check("deadbeef", workdir, "verification")


def test_functionality_timeout_reports_command_and_workdir(tmp_path, monkeypatch):
    import mutagen_ice.functionality as fn

    workdir = tmp_path / "wt"
    workdir.mkdir()
    cfg = FunctionalityCheckConfig(
        command=[sys.executable, "-c", _exec_ok_script()],
        runtime_s=5,
        require_callback=False,
    )
    verifier = FunctionalityVerifier(cfg, [], tmp_path / "artifacts")

    def fake_run(cmd, **kwargs):
        raise subprocess.TimeoutExpired(cmd, kwargs["timeout"])

    monkeypatch.setattr(fn.subprocess, "run", fake_run)
    with pytest.raises(FunctionalityError, match="timed out after 35s"):
        verifier.check("deadbeef", workdir, "verification")


def test_functionality_callback_poll_failure_is_check_error(tmp_path):
    workdir = tmp_path / "wt"
    workdir.mkdir()
    (workdir / "app.exe").write_text("x")

    class _BrokenWait:
        label = "AdaptixC2 beacon"

        def snapshot(self):
            return set()

        def wait_for_new_callback(self, before_ids, timeout_s=None):
            raise CallbackError("session expired")

    cfg = FunctionalityCheckConfig(
        command=[sys.executable, "-c", _exec_ok_script()], require_callback=True
    )
    verifier = FunctionalityVerifier(
        cfg, [], tmp_path / "artifacts", exe_path="app.exe", client=_BrokenWait()
    )
    with pytest.raises(FunctionalityError, match="callback check failed: session expired"):
        verifier.check("deadbeef", workdir, "verification")


def test_functionality_result_detected_flag():
    detected = FunctionalityResult(
        False,
        "program did not execute",
        executed=False,
        metrics={"status": "virus", "detectionStage": "write"},
    )
    assert detected.detected
    assert FunctionalityResult(
        False, "blocked", executed=False, metrics={"alerts": [{"title": "Alert"}]}
    ).detected
    assert FunctionalityResult(
        True, "ok", executed=True, metrics={"status": "ok", "detected": False, "alerts": []}
    ).detected is False


def test_evaluate_rejects_failed_functionality():
    a = A("A")
    b = A("B")
    assert evaluate(D([a]), D([b]), True, True, functionality_ok=True).accepted
    ev = evaluate(
        D([a]), D([b]), True, True,
        functionality_ok=False, functionality_reason="program executed, but no new callback",
    )
    assert not ev.accepted
    assert "functionality check failed" in ev.reason
    assert "no new callback" in ev.reason


def test_parse_functionality_check_config():
    assert parse_functionality_check(None) is None
    assert parse_functionality_check(False) is None
    enabled = parse_functionality_check({
        "enabled": True,
        "droppath": r"C:\rededr\data",
        "callback": {
            "type": "adaptixc2",
            "timeout_s": 20,
            "poll_interval_s": 0.5,
            "endpoint": "https://127.0.0.1:4321/endpoint",
        },
    })
    assert enabled is not None and enabled.enabled
    assert enabled.droppath == r"C:\rededr\data"
    assert enabled.require_callback is True
    assert enabled.callback.type == "adaptixc2"
    assert enabled.callback.timeout_s == 20
    assert enabled.callback.poll_interval_s == 0.5
    assert enabled.callback.options["endpoint"] == "https://127.0.0.1:4321/endpoint"

    legacy = parse_functionality_check({
        "enabled": True,
        "adaptixc2": {"endpoint": "https://127.0.0.1:4321/endpoint"},
    })
    assert legacy.callback.type == "adaptixc2"
    assert legacy.callback.options["endpoint"] == "https://127.0.0.1:4321/endpoint"

    assert parse_functionality_check({"enabled": False}) is None
    execution_only = parse_functionality_check(True)
    assert execution_only is not None
    assert execution_only.require_callback is False
    with pytest.raises(ValueError, match="no callback"):
        parse_functionality_check({"require_callback": True})
    with pytest.raises(ValueError, match="timeout_s"):
        parse_functionality_check({
            "timeout_s": 120,
            "require_callback": False,
        })



def test_functionality_timeout_derived_from_runtime(tmp_path):
    cfg = FunctionalityCheckConfig(
        command=[sys.executable, "-c", _exec_ok_script()],
        runtime_s=10,
        require_callback=False,
    )
    verifier = FunctionalityVerifier(cfg, [], tmp_path / "artifacts")
    assert verifier.timeout_s == 40

    default = FunctionalityVerifier(
        FunctionalityCheckConfig(
            command=[sys.executable, "-c", _exec_ok_script()],
            require_callback=False,
        ),
        [],
        tmp_path / "artifacts",
    )
    assert default.timeout_s == 40

def test_load_config_parses_functionality_check(tmp_path):
    cfg_file = tmp_path / "config.json"
    cfg_file.write_text(json.dumps({
        "project_id": "p",
        "repo_path": str(tmp_path / "repo"),
        "work_dir": str(tmp_path / "work"),
        "oracle_command": ["detonate.py"],
        "functionality_check": {
            "enabled": True,
            "droppath": r"C:\rededr\data",
            "callback": {
                "type": "adaptixc2",
                "timeout_s": 25,
                "endpoint": "https://127.0.0.1:4321/endpoint",
                "password": "secret",
            },
        },
    }))
    cfg = load_config(cfg_file)
    assert cfg.functionality_check is not None
    assert cfg.functionality_check.callback.type == "adaptixc2"
    assert cfg.functionality_check.callback.options["password"] == "secret"
    assert cfg.functionality_check.callback.timeout_s == 25
    assert cfg.functionality_check.require_callback is True


class _FakeOracle(Oracle):
    def __init__(self, alert_sets):
        self.alert_sets = list(alert_sets)
        self.runs = 0

    def run(self, commit, workdir, run_type):
        self.runs += 1
        alerts = self.alert_sets.pop(0)
        return OracleResult(commit, {"detected": bool(alerts), "alerts": alerts})


class _FakeAgent:
    def __init__(self):
        self.n = 0

    def run_json(self, workdir, agent, instruction, context_file=None):
        self.n += 1
        if self.n > 1:
            return {"no_optimization": True, "reason": "done"}
        return {
            "detection_trigger": "b",
            "hypothesis": "h",
            "proposed_change": "c",
            "falsification": "f",
        }

    def run(self, workdir, agent, instruction, context_file=None):
        (Path(workdir) / "x.txt").write_text(f"change {self.n}")
        return "changed"


class _ScriptedFunctionality:
    def __init__(self, results):
        self.results = list(results)
        self.runs = 0
        self.calls = []

    def check(self, commit, workdir, run_type):
        self.runs += 1
        self.calls.append((commit, run_type))
        return self.results.pop(0)


def test_orchestrator_rejects_candidate_when_functionality_fails(tmp_path):
    repo = _make_repo(tmp_path)
    cfg = Config(
        project_id="p", repo_path=repo, work_dir=tmp_path / "work",
        oracle_command=[], max_iterations=1,
    )
    db = Database(cfg.db_path)
    g = GitManager(repo, cfg.worktrees_dir)
    start = g.resolve("HEAD")
    oracle = _FakeOracle([[A("A")], [A("B")]])
    functionality = _ScriptedFunctionality([
        FunctionalityResult(True, "program executed and AdaptixC2 beacon old checked in",
                            executed=True, callback=True, callback_info={"id": "old"}),
        FunctionalityResult(False, "program executed, but no new AdaptixC2 beacon checked in",
                            executed=True, callback=False),
    ])
    best = Orchestrator(
        cfg, db, g, oracle, _FakeAgent(), functionality=functionality
    ).run()
    assert best == start
    assert oracle.runs == 1  # candidate skipped the detection oracle
    assert functionality.runs == 2
    row = db.get_experiment(1)
    assert row["decision"] == "rejected"
    assert "functionality check failed" in row["decision_reason"]
    functionality_db = json.loads(row["functionality_result"])
    assert functionality_db["baseline"]["ok"] is True
    assert functionality_db["candidate"]["ok"] is False
    verification = json.loads(row["verification_result"])
    assert verification["functionality"]["callback"] is False
    db.close()


def test_orchestrator_aborts_when_baseline_functionality_still_detected(tmp_path):
    repo = _make_repo(tmp_path)
    cfg = Config(
        project_id="p", repo_path=repo, work_dir=tmp_path / "work",
        oracle_command=[], max_iterations=5,
        functionality_check=FunctionalityCheckConfig(
            droppath=r"C:\rededr\data", require_callback=False
        ),
    )
    db = Database(cfg.db_path)
    g = GitManager(repo, cfg.worktrees_dir)
    oracle = _FakeOracle([[A("A")]])
    functionality = _ScriptedFunctionality([
        FunctionalityResult(
            False,
            "program did not execute (status=virus, detectionStage=write, "
            "detectionEvidence=defender_file_alert)",
            executed=False,
            metrics={"status": "virus", "detectionStage": "write",
                     "detectionEvidence": "defender_file_alert"},
        ),
    ])
    with pytest.raises(RunAborted) as err:
        Orchestrator(
            cfg, db, g, oracle, _FakeAgent(), functionality=functionality
        ).run()
    assert "exclusion" in str(err.value)
    assert r"C:\rededr\data" in str(err.value)
    assert functionality.runs == 1  # no retry of the same failing baseline
    assert oracle.runs == 0
    rows = db.experiments("p")
    assert len(rows) == 1
    assert rows[0]["decision"] == "failed"
    db.close()


def test_orchestrator_rejects_candidate_when_build_fails_without_oracle(tmp_path):
    repo = _make_repo(tmp_path)
    build_script = (
        "import pathlib, sys; "
        "changed = pathlib.Path('x.txt').read_text() != 'orig'; "
        "print('build failed' if changed else 'build ok'); "
        "sys.exit(1 if changed else 0)"
    )
    cfg = Config(
        project_id="p", repo_path=repo, work_dir=tmp_path / "work",
        oracle_command=[], build_command=[sys.executable, "-c", build_script],
        max_iterations=1,
    )
    db = Database(cfg.db_path)
    g = GitManager(repo, cfg.worktrees_dir)
    start = g.resolve("HEAD")
    oracle = _FakeOracle([[A("A")], [A("B")]])
    best = Orchestrator(cfg, db, g, oracle, _FakeAgent()).run()
    assert best == start
    assert oracle.runs == 1  # candidate build failed, so verification was skipped
    row = db.get_experiment(1)
    assert row["decision"] == "rejected"
    assert row["decision_reason"] == "build failed"
    verification = json.loads(row["verification_result"])
    assert verification["candidate"] is None
    assert "build failed" in verification["build_output"]
    db.close()


def test_orchestrator_rejects_incomplete_hypothesis(tmp_path):
    repo = _make_repo(tmp_path)
    cfg = Config(
        project_id="p", repo_path=repo, work_dir=tmp_path / "work",
        oracle_command=[], max_iterations=1,
    )
    db = Database(cfg.db_path)
    g = GitManager(repo, cfg.worktrees_dir)
    oracle = _FakeOracle([[A("A")]])

    class _IncompleteAnalyst:
        def __init__(self):
            self.implemented = False

        def run_json(self, workdir, agent, instruction, context_file=None):
            return {"hypothesis": "missing required fields"}

        def run(self, *args, **kwargs):
            self.implemented = True
            return "should not run"

    agent = _IncompleteAnalyst()
    Orchestrator(cfg, db, g, oracle, agent).run()
    assert oracle.runs == 1
    assert agent.implemented is False
    row = db.get_experiment(1)
    assert row["state"] == "FAILED"
    assert row["decision"] == "failed"
    assert "missing required fields" in row["decision_reason"]
    db.close()


def test_orchestrator_accepts_candidate_after_functionality_passes(tmp_path):
    repo = _make_repo(tmp_path)
    cfg = Config(
        project_id="p", repo_path=repo, work_dir=tmp_path / "work",
        oracle_command=[], max_iterations=1,
    )
    db = Database(cfg.db_path)
    g = GitManager(repo, cfg.worktrees_dir)
    start = g.resolve("HEAD")
    oracle = _FakeOracle([[A("A")], [A("B")]])
    functionality = _ScriptedFunctionality([
        FunctionalityResult(True, "baseline ok", executed=True, callback=True),
        FunctionalityResult(True, "candidate ok", executed=True, callback=True),
    ])
    best = Orchestrator(
        cfg, db, g, oracle, _FakeAgent(), functionality=functionality
    ).run()
    assert best != start
    assert oracle.runs == 2
    row = db.get_experiment(1)
    assert row["decision"] == "accepted"
    db.close()
