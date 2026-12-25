from __future__ import annotations

import sqlite3

from mutagen_ice.db import Database


def test_database_migrates_old_experiments_table_preserving_data(tmp_path):
    path = tmp_path / "old.db"
    conn = sqlite3.connect(path)
    conn.executescript(
        """
        CREATE TABLE experiments (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            project_id TEXT NOT NULL,
            iteration INTEGER NOT NULL,
            base_commit TEXT NOT NULL,
            candidate_commit TEXT,
            state TEXT NOT NULL DEFAULT 'READY',
            exploration_result TEXT,
            hypothesis TEXT,
            implementation TEXT,
            patch_reference TEXT,
            verification_result TEXT,
            decision TEXT,
            decision_reason TEXT,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        );
        INSERT INTO experiments (project_id, iteration, base_commit, state, decision)
        VALUES ('p', 1, 'abc123', 'DONE', 'accepted');
        """
    )
    conn.commit()
    conn.close()

    db = Database(path)
    columns = {row[1] for row in db.conn.execute("PRAGMA table_info(experiments)")}
    assert "functionality_result" in columns
    existing = db.get_experiment(1)
    assert existing["iteration"] == 1
    assert existing["decision"] == "accepted"

    db.update_experiment(1, functionality_result={"baseline": {"ok": True}})
    assert '"baseline"' in db.get_experiment(1)["functionality_result"]
    db.close()


def test_history_returns_latest_decided_experiments_chronologically():
    db = Database(":memory:")
    db.ensure_project("p", "/repo", "a" * 40)
    for iteration, decision in enumerate(("accepted", "rejected", "no_optimization"), start=1):
        exp_id = db.create_experiment("p", iteration, "a" * 40)
        db.update_experiment(
            exp_id,
            hypothesis={"hypothesis": f"idea {iteration}"},
            decision=decision,
            decision_reason=f"reason {iteration}",
        )
    pending = db.create_experiment("p", 4, "a" * 40)
    db.update_experiment(pending, hypothesis={"hypothesis": "pending idea"})

    history = db.history("p", limit=2)
    assert history == [
        {"iteration": 2, "hypothesis": "idea 2", "decision": "rejected", "reason": "reason 2"},
        {"iteration": 3, "hypothesis": "idea 3", "decision": "no_optimization", "reason": "reason 3"},
    ]
    db.close()


def test_clear_scenario_runs_is_scoped_to_one_project():
    db = Database(":memory:")
    run_ids = {}
    for project in ("p1", "p2"):
        db.ensure_project(project, f"/repo/{project}", "a" * 40)
        snapshot_id = db.record_run_snapshot(project, "a" * 40, {})
        run_id = db.create_scenario_run(project, snapshot_id, "a" * 40)
        db.record_scenario_result(
            run_id, "local_program_execution", 0, "passed", "passed", {"ok": True}, 1.0
        )
        db.finish_scenario_run(run_id, "passed", {"ok": True})
        run_ids[project] = run_id

    runs, results = db.clear_scenario_runs("p1")
    assert (runs, results) == (1, 1)
    assert db.scenario_runs("p1") == []
    assert db.scenario_results(run_ids["p1"]) == []
    assert len(db.scenario_runs("p2")) == 1
    assert len(db.scenario_results(run_ids["p2"])) == 1
    db.close()
