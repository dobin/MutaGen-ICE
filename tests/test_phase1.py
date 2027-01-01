from __future__ import annotations

import json
import logging
import subprocess
import sys
from pathlib import Path

import pytest

from mutagen_ice.config import Config
from mutagen_ice.db import Database
from mutagen_ice.evaluation import evaluate
from mutagen_ice.gitmgr import GitManager
from mutagen_ice.opencode import AgentError, OpenCodeDriver, _error_messages, extract_text, install_agents
from mutagen_ice.oracle import CommandOracle, Oracle, OracleError, OracleResult, _normalize_metrics
from mutagen_ice.orchestrator import Orchestrator, describe_result
from mutagen_ice.report import detection_summary, format_experiments_table
from mutagen_ice import setup as setup_mod
from mutagen_ice.setup import reset_project, reset_scenarios, resolve_tool
from mutagen_ice.threat_intel import ThreatIntel


def A(title, severity="High", category="process", source="test"):
    return {"source": source, "title": title, "severity": severity, "category": category}


def D(alerts=(), ok=True):
    return OracleResult("c", {"alerts": list(alerts), "correctness_passed": ok})


def test_evaluate_alert_rules():
    a, b = A("A"), A("B")
    assert evaluate(D([a]), D([]), True, True).accepted  # candidate has no alerts
    assert evaluate(D([a]), D([b]), True, True).accepted  # different alerts
    assert not evaluate(D([a]), D([a]), True, True).accepted  # same alerts
    assert not evaluate(D([a]), D([a], ok=False), True, True).accepted
    assert not evaluate(D([a]), D([b]), False, True).accepted
    assert not evaluate(D([a]), D([b]), True, False).accepted
    assert not evaluate(D([a]), OracleResult("c", {"status": "ok"}), True, True).accepted
    assert not evaluate(D([a]), None, True, True).accepted


def test_normalize_detection_metrics():
    m = _normalize_metrics({"status": "ok", "detected": False, "alerts": [1, 2]})
    assert m["alert_count"] == 2
    assert m["correctness_passed"] is True
    m = _normalize_metrics({"status": "virus", "detected": True, "alerts": []})
    assert m["alert_count"] == 0
    assert m["correctness_passed"] is True  # detections are valid measurements
    with pytest.raises(ValueError):
        _normalize_metrics({"runtime_ms": 1000})


def test_command_oracle_accepts_detonate_json(tmp_path):
    script = (
        "import json; print(json.dumps(dict(status='ok', detected=False, "
        "alerts=[], runtime=10)))"
    )
    oracle = CommandOracle([sys.executable, "-c", script], tmp_path / "artifacts")
    result = oracle.run("deadbeef", tmp_path, "exploration")
    assert result.alerts == []
    assert result.alert_signatures == frozenset()
    assert result.correctness_passed


def test_command_oracle_reports_stdout_json_error(tmp_path):
    script = (
        "import json, sys; print(json.dumps(dict(status='error', detected=False, "
        "alerts=[], error='File not found: C:/x/app.exe'))); sys.exit(1)"
    )
    oracle = CommandOracle([sys.executable, "-c", script], tmp_path / "artifacts")
    with pytest.raises(OracleError) as err:
        oracle.run("deadbeef", tmp_path, "exploration")
    msg = str(err.value)
    assert "oracle exited 1" in msg
    assert "File not found: C:/x/app.exe" in msg  # the real reason from stdout
    assert "artifact:" in msg


def test_command_oracle_fails_on_status_error_even_with_exit_zero(tmp_path):
    script = (
        "import json; print(json.dumps(dict(status='error', detected=False, "
        "alerts=[], error='server unreachable')))"
    )
    oracle = CommandOracle([sys.executable, "-c", script], tmp_path / "artifacts")
    with pytest.raises(OracleError, match="status=error") as err:
        oracle.run("deadbeef", tmp_path, "exploration")
    assert "server unreachable" in str(err.value)


def test_command_oracle_preflights_missing_exe(tmp_path):
    oracle = CommandOracle(
        [sys.executable, "-c", "print('should not run')"],
        tmp_path / "artifacts",
        exe_path="x64/Release/app.exe",
    )
    with pytest.raises(OracleError, match="exe not found"):
        oracle.run("deadbeef", tmp_path, "exploration")


class _FakeResponse:
    def __init__(self, payload: bytes):
        self._payload = payload

    def read(self) -> bytes:
        return self._payload

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def _threat_payload(name="Backdoor:Win64/AdaptixC2.MKA!MTB"):
    return {
        "name": name,
        "family": "AdaptixC2",
        "type": "Backdoor",
        "platform": "Win64",
        "severity": "Critical",
        "variant": "MKA",
        "signature_count": 2,
        "generated": {"yara": {"status": "generated", "items": ["rule X { condition: true }"]}},
    }


def test_threat_intel_enriches_alerts(monkeypatch, tmp_path):
    import mutagen_ice.threat_intel as ti

    calls = []

    def fake_urlopen(request, timeout=None):
        calls.append(request.full_url)
        return _FakeResponse(json.dumps(_threat_payload()).encode())

    monkeypatch.setattr(ti.urllib.request, "urlopen", fake_urlopen)
    intel = ThreatIntel(cache_path=tmp_path / "cache.json")
    alerts = [A("Backdoor:Win64/AdaptixC2.MKA!MTB"), A("RegAsr")]
    intel.enrich_alerts(alerts)

    assert alerts[0]["threat"]["family"] == "AdaptixC2"
    assert alerts[0]["threat"]["yara"] == ["rule X { condition: true }"]
    assert "threat_name=Backdoor%3AWin64%2FAdaptixC2.MKA%21MTB" in calls[0]
    assert "threat" not in alerts[1]  # non-threat titles are not looked up
    assert len(calls) == 1


def test_threat_intel_enriches_mde_cloud_alerts_from_raw_threat_name(monkeypatch, tmp_path):
    import mutagen_ice.threat_intel as ti

    calls = []
    payload = _threat_payload("Trojan:Win32/Bearfoos.B!ml")
    payload["family"] = "Bearfoos"

    def fake_urlopen(request, timeout=None):
        calls.append(request.full_url)
        return _FakeResponse(json.dumps(payload).encode())

    monkeypatch.setattr(ti.urllib.request, "urlopen", fake_urlopen)
    intel = ThreatIntel(cache_path=tmp_path / "cache.json")
    alerts = [{
        "source": "MDE Cloud Plugin",
        "title": "An active 'Bearfoos' malware was blocked",
        "raw": json.dumps({"threatDisplayName": "Trojan:Win32/Bearfoos.B!ml"}),
    }]
    intel.enrich_alerts(alerts)

    assert alerts[0]["title"] == "Trojan:Win32/Bearfoos.B!ml"
    assert alerts[0]["threat"]["name"] == "Trojan:Win32/Bearfoos.B!ml"
    assert alerts[0]["threat"]["family"] == "Bearfoos"
    assert "threat_name=Trojan%3AWin32%2FBearfoos.B%21ml" in calls[0]


def test_threat_intel_caches_and_persists(monkeypatch, tmp_path):
    import mutagen_ice.threat_intel as ti

    calls = []

    def fake_urlopen(request, timeout=None):
        calls.append(request.full_url)
        return _FakeResponse(json.dumps(_threat_payload()).encode())

    monkeypatch.setattr(ti.urllib.request, "urlopen", fake_urlopen)
    cache = tmp_path / "cache.json"
    ThreatIntel(cache_path=cache).lookup("Backdoor:Win64/AdaptixC2.MKA!MTB")
    ThreatIntel(cache_path=cache).lookup("Backdoor:Win64/AdaptixC2.MKA!MTB")
    assert len(calls) == 1  # second lookup served from the persisted cache


def test_threat_intel_404_is_not_an_error(monkeypatch, tmp_path):
    import mutagen_ice.threat_intel as ti

    def fake_urlopen(request, timeout=None):
        raise ti.urllib.error.HTTPError(request.full_url, 404, "Not Found", {}, None)

    monkeypatch.setattr(ti.urllib.request, "urlopen", fake_urlopen)
    intel = ThreatIntel(cache_path=tmp_path / "cache.json")
    alerts = [A("Backdoor:Win64/Unknown!MTB")]
    intel.enrich_alerts(alerts)
    assert "threat" not in alerts[0]


def test_threat_intel_network_error_is_not_an_error(monkeypatch, tmp_path):
    import mutagen_ice.threat_intel as ti

    def fake_urlopen(request, timeout=None):
        raise ti.urllib.error.URLError("unreachable")

    monkeypatch.setattr(ti.urllib.request, "urlopen", fake_urlopen)
    intel = ThreatIntel(cache_path=tmp_path / "cache.json")
    alerts = [A("Backdoor:Win64/AdaptixC2.MKA!MTB")]
    intel.enrich_alerts(alerts)  # must not raise
    assert "threat" not in alerts[0]


def test_command_oracle_enriches_alerts_with_threat_intel(tmp_path, monkeypatch):
    import mutagen_ice.threat_intel as ti

    def fake_urlopen(request, timeout=None):
        return _FakeResponse(json.dumps(_threat_payload()).encode())

    monkeypatch.setattr(ti.urllib.request, "urlopen", fake_urlopen)
    script = (
        "import json; print(json.dumps(dict(status='virus', detected=True, "
        "alerts=[{{'title': 'Backdoor:Win64/AdaptixC2.MKA!MTB', 'severity': 'Critical'}}])))"
    )
    oracle = CommandOracle(
        [sys.executable, "-c", script],
        tmp_path / "artifacts",
        threat_intel=ThreatIntel(cache_path=tmp_path / "cache.json"),
    )
    result = oracle.run("deadbeef", tmp_path, "exploration")
    assert result.alerts[0]["threat"]["family"] == "AdaptixC2"
    # Threat info must not change the alert identity used for accept/reject.
    assert result.alert_signatures == frozenset({("", "backdoor:win64/adaptixc2.mka!mtb", "critical", "", "")})


def test_resolve_tool_skips_vswhere_without_msvc(monkeypatch):
    monkeypatch.setattr(setup_mod, "IS_WINDOWS", True)
    monkeypatch.setattr(setup_mod.subprocess, "run", _must_not_run)
    assert resolve_tool(["msbuild", "app.sln"]) == ["msbuild", "app.sln"]


def test_resolve_tool_skips_vswhere_on_linux(monkeypatch):
    monkeypatch.setattr(setup_mod, "IS_WINDOWS", False)
    monkeypatch.setattr(setup_mod.subprocess, "run", _must_not_run)
    assert resolve_tool(["msbuild", "app.sln"], msvc=True) == ["msbuild", "app.sln"]


def test_resolve_tool_leaves_non_msvc_builds_alone(monkeypatch):
    monkeypatch.setattr(setup_mod, "IS_WINDOWS", True)
    monkeypatch.setattr(setup_mod.subprocess, "run", _must_not_run)
    for cmd in (["make", "-j8"], ["zig", "build"], ["x86_64-w64-mingw32-gcc", "app.c"]):
        assert resolve_tool(cmd, msvc=True) == cmd


def _must_not_run(*args, **kwargs):
    raise AssertionError("resolve_tool must not invoke vswhere here")


def test_extract_text():
    out = '{"type":"text","part":{"text":"hello"}}\nnoise\n{"type":"step"}'
    assert extract_text(out) == "hello"
    assert extract_text("plain") == "plain"


def test_error_messages_from_stdout_events():
    out = (
        '{"type":"text","part":{"text":"working"}}\n'
        '{"type":"error","error":{"type":"unknown","message":"Agent not found: \\"analyst\\""}}\n'
    )
    assert _error_messages(out) == ['Agent not found: "analyst"']


def test_driver_reports_agent_error_from_stdout(tmp_path, monkeypatch):
    import mutagen_ice.opencode as oc

    commands = []

    def fake_run(cmd, **kwargs):
        commands.append(cmd)
        stdout = '{"type":"error","error":{"message":"Agent not found: \\"analyst\\""}}\n'
        return subprocess.CompletedProcess(cmd, 1, stdout=stdout, stderr="")

    monkeypatch.setattr(oc.subprocess, "run", fake_run)
    driver = OpenCodeDriver(work_dir=tmp_path, artifacts_dir=tmp_path / "artifacts")
    with pytest.raises(AgentError) as err:
        driver.run(tmp_path, "analyst", "analyse")
    msg = str(err.value)
    assert "agent 'analyst' failed (1)" in msg
    assert 'Agent not found: "analyst"' in msg
    assert "output:" in msg
    assert list((tmp_path / "artifacts").glob("agent_analyst_*.jsonl"))
    # A private server per run avoids the shared service's stale per-location
    # config cache after `.mutagen` has been deleted and recreated.
    assert commands == [[driver.executable, "--standalone", "run", "--format", "json", "--agent", "analyst",
                         "--", "analyse"]]


def test_install_agents_into_work_dir(tmp_path):
    target = install_agents(tmp_path)
    assert (target / "analyst.md").is_file()
    assert (target / "implementer.md").is_file()
    assert target.parent.name == ".opencode"
    # Installed agents are kept in sync with the repository copies.
    source = Path(__file__).resolve().parent.parent / "data" / "prompts" / "analyst.md"
    installed = target / "analyst.md"
    assert installed.read_bytes() == source.read_bytes()
    installed.write_text("stale", encoding="utf-8")
    install_agents(tmp_path)
    assert installed.read_bytes() == source.read_bytes()


def test_describe_result_includes_detection_details():
    r = OracleResult(
        "c",
        {
            "status": "ok",
            "detected": True,
            "alerts": [A("RegAsr")],
            "detectionStage": "execution",
            "runtime": 10,
            "message": "No pid aquired",
        },
    )
    text = describe_result(r)
    assert "status=ok" in text
    assert "detected=True" in text
    assert "alerts=1" in text
    assert "RegAsr" in text
    assert "detectionStage=execution" in text
    assert "No pid aquired" in text


def test_detection_summary():
    assert detection_summary(None) == "-"
    assert detection_summary({"error": "server unreachable"}) == "error: server unreachable"
    assert (
        detection_summary({"detected": True, "alerts": [A("Trojan:Win32/Meterpreter.O")]})
        == "detected=True, 1 alert(s): Trojan:Win32/Meterpreter.O"
    )
    assert detection_summary({"detected": False, "alerts": []}) == "detected=False, 0 alert(s)"


def test_format_experiments_table_shows_pipeline(monkeypatch):
    monkeypatch.setenv("COLUMNS", "200")  # keep preferred widths, independent of the terminal
    experiment = {
        "iteration": 1,
        "exploration_result": json.dumps({"detected": True, "alerts": [A("Bad")]}),
        "hypothesis": json.dumps({"detection_trigger": "payload blob", "hypothesis": "encrypt it"}),
        "implementation": "RC4-encrypt the shellcode",
        "verification_result": json.dumps({"candidate": {"detected": False, "alerts": []}}),
        "decision": "accepted",
        "decision_reason": "no alerts",
    }
    out = format_experiments_table([experiment])
    for text in ("iter", "detection", "detection trigger", "hypothesis", "verification", "Bad", "ACCEPTED"):
        assert text in out
    assert "encrypt it" in out
    assert "RC4-encrypt the shellcode" in out
    assert "detected=False" in out
    assert format_experiments_table([]) == "no experiments yet"


def test_scenario_reset_clears_scenario_state_keeps_experiments_and_snapshot(tmp_path):
    repo = make_repo(tmp_path)
    cfg = Config(project_id="p", repo_path=repo, work_dir=tmp_path / "work", oracle_command=[])
    g = GitManager(repo, cfg.worktrees_dir)
    start = g.resolve("HEAD")
    g.create_worktree("build", start)
    g.create_worktree("scenarios", start)

    db = Database(cfg.db_path)
    db.ensure_project("p", str(repo), start)
    exp_id = db.create_experiment("p", 1, start)
    db.update_experiment(exp_id, state="DONE", decision="goal_achieved", decision_reason="no alerts")
    sid = db.record_run_snapshot("p", start, {"base_ref": "HEAD"})
    rid = db.create_scenario_run("p", sid, start)
    db.record_scenario_result(rid, "local_program_execution", 0, "passed", "passed", {"name": "local_program_execution"}, 1.0)
    db.finish_scenario_run(rid, "passed", {"ok": True, "scenarios": []})
    db.close()

    cfg.artifacts_dir.mkdir(parents=True)
    scenario_dir = cfg.artifacts_dir / "scenario-run-0001"
    scenario_dir.mkdir()
    (scenario_dir / "summary.json").write_text("{}")
    kept = cfg.artifacts_dir / "functionality_keep.txt"
    kept.write_text("keep")

    removed = reset_scenarios(cfg, g)

    assert removed
    assert not scenario_dir.exists()
    assert kept.is_file()
    assert not (cfg.worktrees_dir / "scenarios").exists()
    assert (cfg.worktrees_dir / "build").is_dir()
    db = Database(cfg.db_path)
    assert db.scenario_runs("p") == []
    assert db.conn.execute("SELECT COUNT(*) FROM scenario_results").fetchone()[0] == 0
    assert len(db.experiment_records("p")) == 1
    assert len(db.run_snapshots("p")) == 1
    assert db.project("p") is not None
    db.close()


def test_reset_keeps_imported_repo_and_clears_state(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    git(repo, "init", "-q")
    (repo / "x.txt").write_text("orig")
    git(repo, "add", "-A")
    git(repo, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "init")

    cfg = Config(project_id="p", repo_path=repo, work_dir=tmp_path / "work", oracle_command=[])
    g = GitManager(repo, cfg.worktrees_dir)
    start = g.resolve("HEAD")
    g.create_worktree("base-0001", start)
    g.tag("experiment-0001", start)
    Database(cfg.db_path).close()
    cfg.artifacts_dir.mkdir(parents=True)
    (cfg.artifacts_dir / "a.txt").write_text("a")

    removed = reset_project(cfg, g)

    assert removed
    assert not cfg.worktrees_dir.exists()
    assert not cfg.artifacts_dir.exists()
    assert not cfg.db_path.exists()
    assert g.mutagen_refs() == []
    assert g.resolve("HEAD") == start  # imported repo kept, base commit intact
    assert (repo / "x.txt").read_text() == "orig"


class FakeOracle(Oracle):
    def __init__(self, alert_sets):
        self.alert_sets = list(alert_sets)
        self.runs = 0

    def run(self, commit, workdir, run_type):
        self.runs += 1
        alerts = self.alert_sets.pop(0)
        return OracleResult(commit, {"detected": bool(alerts), "alerts": alerts})


class FakeAgent:
    def __init__(self, repo_file="x.txt"):
        self.n = 0

    def run_json(self, workdir, agent, instruction, context_file=None):
        self.n += 1
        if self.n > 2:
            return {"no_optimization": True, "reason": "done"}
        return {"detection_trigger": "b", "hypothesis": f"h{self.n}", "proposed_change": "c", "falsification": "f"}

    def run(self, workdir, agent, instruction, context_file=None):
        (Path(workdir) / "x.txt").write_text(f"change {self.n}")
        return "changed"


def git(cwd, *a):
    subprocess.run(["git", *a], cwd=cwd, check=True, capture_output=True)


def make_repo(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    git(repo, "init", "-q")
    (repo / "x.txt").write_text("orig")
    git(repo, "add", "-A")
    git(repo, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "init")
    return repo


def test_undetected_requires_conclusive_no_detection():
    assert OracleResult("c", {"detected": False, "alerts": []}).undetected
    assert not OracleResult("c", {"detected": True, "alerts": []}).undetected
    assert not OracleResult("c", {"detected": False, "alerts": [A("x")]}).undetected
    assert not OracleResult(
        "c", {"detected": False, "alerts": [], "correctness_passed": False}
    ).undetected
    # A missing `detected` flag is not proof of no detection.
    assert not OracleResult("c", {"alerts": []}).undetected


def test_loop_stops_when_baseline_undetected(tmp_path, caplog):
    caplog.set_level(logging.INFO, logger="mutagen_ice")
    repo = make_repo(tmp_path)
    cfg = Config(
        project_id="p", repo_path=repo, work_dir=tmp_path / "work", oracle_command=[], max_iterations=3
    )
    db = Database(cfg.db_path)
    g = GitManager(repo, cfg.worktrees_dir)
    start = g.resolve("HEAD")
    oracle, agent = FakeOracle([[]]), FakeAgent()
    best = Orchestrator(cfg, db, g, oracle, agent).run()

    assert best == start
    assert oracle.runs == 1
    assert agent.n == 0  # no analyst and no implementer run
    rows = db.conn.execute("SELECT decision, state FROM experiments ORDER BY id").fetchall()
    assert [(r["decision"], r["state"]) for r in rows] == [("goal_achieved", "DONE")]
    assert "goal already achieved" in caplog.text
    db.close()


def test_loop_stops_after_candidate_removes_all_detections(tmp_path, caplog):
    caplog.set_level(logging.INFO, logger="mutagen_ice")
    repo = make_repo(tmp_path)
    cfg = Config(
        project_id="p", repo_path=repo, work_dir=tmp_path / "work", oracle_command=[], max_iterations=3
    )
    db = Database(cfg.db_path)
    g = GitManager(repo, cfg.worktrees_dir)
    start = g.resolve("HEAD")
    oracle, agent = FakeOracle([[A("A")], []]), FakeAgent()
    best = Orchestrator(cfg, db, g, oracle, agent).run()

    assert best != start
    assert oracle.runs == 2  # baseline + one verification, no extra exploration
    assert agent.n == 1
    rows = db.conn.execute("SELECT decision FROM experiments ORDER BY id").fetchall()
    assert [r["decision"] for r in rows] == ["accepted"]
    assert "goal achieved" in caplog.text
    db.close()


def test_loop_accepts_then_rejects(tmp_path, caplog):
    caplog.set_level(logging.INFO, logger="mutagen_ice")
    repo = tmp_path / "repo"
    repo.mkdir()
    git(repo, "init", "-q")
    (repo / "x.txt").write_text("orig")
    git(repo, "add", "-A")
    git(repo, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "init")

    cfg = Config(
        project_id="p", repo_path=repo, work_dir=tmp_path / "work", oracle_command=[], max_iterations=3
    )
    db = Database(cfg.db_path)
    g = GitManager(repo, cfg.worktrees_dir)
    # baseline alert A; cand1 alert B (different -> accept); cand2 alert B (same -> reject)
    orch = Orchestrator(
        cfg, db, g, FakeOracle([[A("A")], [A("B")], [A("B")]]), FakeAgent()
    )
    start = g.resolve("HEAD")
    best = orch.run()

    assert best != start
    rows = db.conn.execute("SELECT decision FROM experiments ORDER BY id").fetchall()
    assert [r["decision"] for r in rows] == ["accepted", "rejected", "no_optimization"]
    assert db.conn.execute("SELECT best_commit FROM projects").fetchone()[0] == best
    assert (repo / "x.txt").read_text() == "orig"  # original working tree untouched
    assert json.loads(db.get_experiment(1)["verification_result"])["comparison"]["accepted"]
    assert "baseline detection:" in caplog.text
    assert "analyst hypothesis:" in caplog.text
    assert "implementer: changed" in caplog.text
    assert "REJECTED: same alerts as baseline" in caplog.text
    assert "no optimization proposed: done" in caplog.text
    db.close()


def test_checkout_worktree_reuses_path_and_preserves_ignored_cache(tmp_path):
    repo = make_repo(tmp_path)
    (repo / ".gitignore").write_text("objects/\n")
    git(repo, "add", "-A")
    git(repo, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "ignore")
    g = GitManager(repo, tmp_path / "work" / "worktrees")
    start = g.resolve("HEAD")

    wt = g.checkout_worktree("build", start)
    (wt / "objects").mkdir()
    (wt / "objects" / "a.o").write_text("cached")
    (wt / "x.txt").write_text("dirty")  # untracked change from an experiment

    # Re-checkout at the same commit: same path, tracked files restored, ignored cache kept.
    wt2 = g.checkout_worktree("build", start)
    assert wt2 == wt
    assert (wt / "x.txt").read_text() == "orig"
    assert (wt / "objects" / "a.o").read_text() == "cached"
    assert not g.has_changes(wt)


def test_checkout_worktree_moves_to_new_commit_and_keeps_cache(tmp_path):
    repo = make_repo(tmp_path)
    (repo / ".gitignore").write_text("objects/\n")
    git(repo, "add", "-A")
    git(repo, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "ignore")
    g = GitManager(repo, tmp_path / "work" / "worktrees")
    start = g.resolve("HEAD")

    wt = g.checkout_worktree("build", start)
    (wt / "objects").mkdir()
    (wt / "objects" / "a.o").write_text("cached")

    (repo / "x.txt").write_text("v2")
    git(repo, "add", "-A")
    git(repo, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "v2")
    v2 = g.resolve("HEAD")

    g.checkout_worktree("build", v2)
    assert (wt / "x.txt").read_text() == "v2"
    assert (wt / "objects" / "a.o").read_text() == "cached"


def test_prepare_repo_no_copy_mode_leaves_existing_repo_clean(tmp_path):
    repo = make_repo(tmp_path)
    cfg = Config(project_id="p", repo_path=repo, work_dir=tmp_path / "work", oracle_command=[])
    checks = setup_mod.prepare_repo(cfg, GitManager(repo, cfg.worktrees_dir))
    assert all(c.ok for c in checks), [(c.name, c.detail) for c in checks]
    assert not (repo / ".gitignore").exists()  # existing repo tree is not modified
    assert not (tmp_path / "work" / "repo").exists()  # nothing copied


def test_loop_recovers_after_transient_oracle_error(tmp_path):
    repo = make_repo(tmp_path)
    cfg = Config(
        project_id="p", repo_path=repo, work_dir=tmp_path / "work",
        oracle_command=[], max_iterations=2,
    )
    db = Database(cfg.db_path)
    g = GitManager(repo, cfg.worktrees_dir)

    class _FlakyOracle(Oracle):
        def __init__(self):
            self.calls = 0

        def run(self, commit, workdir, run_type):
            self.calls += 1
            if self.calls == 1:
                raise OracleError("transient oracle failure")
            return OracleResult(commit, {"detected": True, "alerts": [A("A")]})

    class _DoneAgent:
        def run_json(self, workdir, agent, instruction, context_file=None):
            return {"no_optimization": True, "reason": "nothing left"}

        def run(self, *args, **kwargs):
            raise AssertionError("implementer must not run")

    oracle = _FlakyOracle()
    Orchestrator(cfg, db, g, oracle, _DoneAgent()).run()
    assert oracle.calls == 2  # baseline was re-measured on the next iteration
    rows = db.conn.execute("SELECT decision FROM experiments ORDER BY id").fetchall()
    assert [r["decision"] for r in rows] == ["failed", "no_optimization"]
    assert "transient oracle failure" in db.get_experiment(1)["decision_reason"]
    db.close()


def test_loop_reuses_single_worktree_across_experiments(tmp_path):
    repo = make_repo(tmp_path)
    cfg = Config(
        project_id="p", repo_path=repo, work_dir=tmp_path / "work", oracle_command=[], max_iterations=3
    )
    db = Database(cfg.db_path)
    g = GitManager(repo, cfg.worktrees_dir)
    orch = Orchestrator(cfg, db, g, FakeOracle([[A("A")], [A("B")], [A("B")]]), FakeAgent())
    orch.run()
    # Only the persistent "build" worktree exists; no per-experiment worktrees left behind.
    assert [p.name for p in cfg.worktrees_dir.iterdir()] == ["build"]
    db.close()


def test_format_experiments_markdown_includes_all_phases():
    from mutagen_ice.report import format_experiments_markdown

    db = Database(Path(":memory:"))
    db.ensure_project("p", "/repo", "a" * 40)
    exp_id = db.create_experiment("p", 1, "a" * 40)
    db.update_experiment(
        exp_id,
        state="ACCEPTED",
        exploration_result={"detected": True, "alerts": [A("Old")]},
        hypothesis={"detection_trigger": "trigger", "hypothesis": "idea", "proposed_change": "fix"},
        implementation="Changed `foo`.",
        verification_result={"comparison": {"accepted": True, "reason": "no alerts"}, "candidate": {"detected": False, "alerts": []}},
        functionality_result={"candidate": {"ok": True, "reason": "beacon checked in", "executed": True}},
        decision="accepted",
        decision_reason="no alerts",
    )
    db.record_oracle_run(exp_id, "b" * 40, "verification", {"detected": False, "alerts": []})
    exps = db.experiment_records("p")
    md = format_experiments_markdown(
        "p", db.project("p"), exps, {e["id"]: db.oracle_runs(e["id"]) for e in exps}
    )
    assert "# Mutagen-ICE experiment history: p" in md
    assert "## Overview" in md
    assert "| Iter | Defender detection string | Trigger | Hypothesis | Reason |" in md
    assert "| 1 | Old | trigger | idea | no alerts |" in md
    assert "| Iter | State | Decision | Base | Candidate | Hypothesis | Reason |" not in md
    assert "Raw metrics" not in md
    for heading in (
        "### Phase 1 — Exploration (baseline detection)",
        "### Phase 2 — Analysis (hypothesis)",
        "### Phase 3 — Implementation",
        "### Phase 4 — Build, functionality and verification",
        "### Phase 5 — Decision",
        "### Oracle runs",
    ):
        assert heading in md
    assert "**detection trigger:** trigger" in md
    assert "Changed `foo`." in md
    assert "no alerts" in md
    assert "beacon checked in" in md
    db.close()
