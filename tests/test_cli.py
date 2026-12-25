from __future__ import annotations

import json

from mutagen_ice.cli import main
from mutagen_ice.db import Database


def _write_config(tmp_path, extra=None):
    repo = tmp_path / "repo"
    repo.mkdir(exist_ok=True)
    work = tmp_path / "work"
    raw = {
        "project_id": "p",
        "repo_path": str(repo),
        "work_dir": str(work),
        "oracle_command": ["oracle", "--file", "{exe}"],
    }
    raw.update(extra or {})
    path = tmp_path / "config.json"
    path.write_text(json.dumps(raw), encoding="utf-8")
    return path, repo, work


def test_cli_export_and_history_commands(tmp_path, capsys):
    cfg_path, repo, work = _write_config(tmp_path)
    db = Database(work / "experiments.db")
    db.ensure_project("p", str(repo), "a" * 40)
    exp_id = db.create_experiment("p", 1, "a" * 40)
    db.update_experiment(
        exp_id,
        state="DONE",
        decision="accepted",
        decision_reason="no alerts",
        exploration_result={"detected": True, "alerts": [{"title": "Bad"}]},
        hypothesis={"detection_trigger": "trigger", "hypothesis": "hide it"},
        implementation="changed source",
        verification_result={
            "comparison": {"accepted": True, "reason": "no alerts"},
            "candidate": {"detected": False, "alerts": []},
        },
    )
    db.close()

    out_file = tmp_path / "history.md"
    assert main(["export", str(cfg_path), "-o", str(out_file)]) == 0
    markdown = out_file.read_text(encoding="utf-8")
    assert "# Mutagen-ICE experiment history: p" in markdown
    assert "Bad" in markdown
    assert "changed source" in markdown
    capsys.readouterr()

    assert main(["history", str(cfg_path), "--table"]) == 0
    table = capsys.readouterr().out
    assert "ACCEPTED" in table
    assert "hide it" in table

    assert main(["history", str(cfg_path)]) == 0
    lines = [json.loads(line) for line in capsys.readouterr().out.splitlines() if line.strip()]
    assert len(lines) == 1
    assert lines[0]["iteration"] == 1
    assert lines[0]["decision"] == "accepted"


def test_cli_scenario_requires_completed_run(tmp_path, capsys):
    cfg_path, _repo, _work = _write_config(
        tmp_path,
        {
            "c2_scenarios": {
                "callback": {"type": "fake"},
                "scenarios": [{"name": "x", "commands": ["shell whoami"]}],
            }
        },
    )
    assert main(["scenario", str(cfg_path)]) == 1
    captured = capsys.readouterr()
    assert "no completed run result" in captured.err
    assert "Traceback" not in captured.err


def test_cli_reset_requires_confirmation_and_removes_state(tmp_path, monkeypatch, capsys):
    cfg_path, _repo, work = _write_config(tmp_path)
    artifacts = work / "artifacts"
    artifacts.mkdir(parents=True)
    (artifacts / "a.txt").write_text("a", encoding="utf-8")

    monkeypatch.setattr("builtins.input", lambda _prompt: "n")
    assert main(["reset", str(cfg_path)]) == 1
    assert (artifacts / "a.txt").is_file()

    assert main(["reset", str(cfg_path), "--yes"]) == 0
    assert not artifacts.exists()
    assert not (work / "experiments.db").exists()
    assert "reset OK" in capsys.readouterr().out
