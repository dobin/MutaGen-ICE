from __future__ import annotations

import json
import sqlite3
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS projects (
    id TEXT PRIMARY KEY,
    repo_path TEXT NOT NULL,
    original_commit TEXT NOT NULL,
    best_commit TEXT NOT NULL,
    updated_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS experiments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id TEXT NOT NULL REFERENCES projects(id),
    iteration INTEGER NOT NULL,
    base_commit TEXT NOT NULL,
    candidate_commit TEXT,
    state TEXT NOT NULL DEFAULT 'READY',
    exploration_result TEXT,
    hypothesis TEXT,
    implementation TEXT,
    patch_reference TEXT,
    verification_result TEXT,
    functionality_result TEXT,
    decision TEXT,
    decision_reason TEXT,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS oracle_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    experiment_id INTEGER REFERENCES experiments(id),
    commit_sha TEXT NOT NULL,
    run_type TEXT NOT NULL,
    benchmark_config TEXT,
    metrics TEXT,
    environment TEXT,
    artifact_location TEXT,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS run_snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id TEXT NOT NULL REFERENCES projects(id),
    commit_sha TEXT NOT NULL,
    config_json TEXT NOT NULL,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS scenario_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id TEXT NOT NULL REFERENCES projects(id),
    run_snapshot_id INTEGER NOT NULL REFERENCES run_snapshots(id),
    commit_sha TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'running',
    summary TEXT,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
    completed_at TEXT
);
CREATE TABLE IF NOT EXISTS scenario_results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scenario_run_id INTEGER NOT NULL REFERENCES scenario_runs(id),
    scenario_name TEXT NOT NULL,
    position INTEGER NOT NULL,
    status TEXT NOT NULL,
    reason TEXT,
    result TEXT,
    duration_s REAL,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
"""

_JSON_COLS = {"exploration_result", "hypothesis", "verification_result", "functionality_result"}


class Database:
    def __init__(self, path: Path | str):
        if str(path) != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(path))
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(SCHEMA)
        self._migrate()

    def _migrate(self) -> None:
        columns = {r[1] for r in self.conn.execute("PRAGMA table_info(experiments)")}
        if "functionality_result" not in columns:
            self.conn.execute("ALTER TABLE experiments ADD COLUMN functionality_result TEXT")
            self.conn.commit()

    def close(self) -> None:
        self.conn.close()

    # projects
    def ensure_project(self, project_id: str, repo_path: str, commit: str) -> str:
        """Create the project if new; return its current best-known commit."""
        row = self.conn.execute("SELECT best_commit FROM projects WHERE id=?", (project_id,)).fetchone()
        if row:
            return row["best_commit"]
        self.conn.execute(
            "INSERT INTO projects (id, repo_path, original_commit, best_commit) VALUES (?,?,?,?)",
            (project_id, repo_path, commit, commit),
        )
        self.conn.commit()
        return commit

    def set_best_commit(self, project_id: str, commit: str) -> None:
        self.conn.execute(
            "UPDATE projects SET best_commit=?, updated_at=CURRENT_TIMESTAMP WHERE id=?", (commit, project_id)
        )
        self.conn.commit()

    def project(self, project_id: str) -> dict | None:
        row = self.conn.execute("SELECT * FROM projects WHERE id=?", (project_id,)).fetchone()
        return dict(row) if row else None

    # experiments
    def next_iteration(self, project_id: str) -> int:
        row = self.conn.execute(
            "SELECT COALESCE(MAX(iteration),0)+1 AS n FROM experiments WHERE project_id=?", (project_id,)
        ).fetchone()
        return row["n"]

    def create_experiment(self, project_id: str, iteration: int, base_commit: str) -> int:
        cur = self.conn.execute(
            "INSERT INTO experiments (project_id, iteration, base_commit) VALUES (?,?,?)",
            (project_id, iteration, base_commit),
        )
        self.conn.commit()
        return cur.lastrowid

    def update_experiment(self, exp_id: int, **fields) -> None:
        for k in list(fields):
            if k in _JSON_COLS and not isinstance(fields[k], str):
                fields[k] = json.dumps(fields[k])
        cols = ", ".join(f"{k}=?" for k in fields)
        self.conn.execute(f"UPDATE experiments SET {cols} WHERE id=?", (*fields.values(), exp_id))
        self.conn.commit()

    def get_experiment(self, exp_id: int) -> sqlite3.Row:
        return self.conn.execute("SELECT * FROM experiments WHERE id=?", (exp_id,)).fetchone()

    def experiments(self, project_id: str) -> list[dict]:
        """All experiments of a project, oldest first, for reporting."""
        rows = self.conn.execute(
            "SELECT iteration, base_commit, candidate_commit, state, exploration_result, "
            "hypothesis, implementation, verification_result, functionality_result, decision, decision_reason "
            "FROM experiments WHERE project_id=? ORDER BY id",
            (project_id,),
        ).fetchall()
        return [dict(r) for r in rows]

    def experiment_records(self, project_id: str) -> list[dict]:
        """All columns of every experiment of a project, oldest first, for exports."""
        rows = self.conn.execute(
            "SELECT * FROM experiments WHERE project_id=? ORDER BY id", (project_id,)
        ).fetchall()
        return [dict(r) for r in rows]

    def history(self, project_id: str, limit: int = 20) -> list[dict]:
        """Compact summaries of past experiments, oldest first, for the analyst."""
        rows = self.conn.execute(
            "SELECT iteration, hypothesis, decision, decision_reason "
            "FROM experiments WHERE project_id=? AND decision IS NOT NULL "
            "ORDER BY id DESC LIMIT ?",
            (project_id, limit),
        ).fetchall()
        out = []
        for r in reversed(rows):
            hyp = json.loads(r["hypothesis"]) if r["hypothesis"] else None
            out.append(
                {
                    "iteration": r["iteration"],
                    "hypothesis": hyp.get("hypothesis") if isinstance(hyp, dict) else hyp,
                    "decision": r["decision"],
                    "reason": r["decision_reason"],
                }
            )
        return out

    # oracle runs
    def oracle_runs(self, experiment_id: int) -> list[dict]:
        """All oracle runs recorded for an experiment, oldest first."""
        rows = self.conn.execute(
            "SELECT * FROM oracle_runs WHERE experiment_id=? ORDER BY id", (experiment_id,)
        ).fetchall()
        return [dict(r) for r in rows]

    def record_oracle_run(
        self,
        experiment_id: int,
        commit: str,
        run_type: str,
        metrics: dict,
        benchmark_config: dict | None = None,
        environment: dict | None = None,
        artifact_location: str | None = None,
    ) -> int:
        cur = self.conn.execute(
            "INSERT INTO oracle_runs (experiment_id, commit_sha, run_type, benchmark_config, metrics, "
            "environment, artifact_location) VALUES (?,?,?,?,?,?,?)",
            (
                experiment_id,
                commit,
                run_type,
                json.dumps(benchmark_config or {}),
                json.dumps(metrics),
                json.dumps(environment or {}),
                artifact_location,
            ),
        )
        self.conn.commit()
        return cur.lastrowid

    # completed run snapshots (immutable seeds for C2 scenarios / later phases)
    def record_run_snapshot(self, project_id: str, commit: str, config: dict) -> int:
        cur = self.conn.execute(
            "INSERT INTO run_snapshots (project_id, commit_sha, config_json) VALUES (?,?,?)",
            (project_id, commit, json.dumps(config)),
        )
        self.conn.commit()
        return cur.lastrowid

    def latest_run_snapshot(self, project_id: str) -> dict | None:
        row = self.conn.execute(
            "SELECT * FROM run_snapshots WHERE project_id=? ORDER BY id DESC LIMIT 1",
            (project_id,),
        ).fetchone()
        if row is None:
            return None
        out = dict(row)
        out["config"] = _decode_json(out.pop("config_json"))
        return out

    def run_snapshot(self, snapshot_id: int) -> dict | None:
        row = self.conn.execute(
            "SELECT * FROM run_snapshots WHERE id=?", (snapshot_id,)
        ).fetchone()
        if row is None:
            return None
        out = dict(row)
        out["config"] = _decode_json(out.pop("config_json"))
        return out

    def run_snapshots(self, project_id: str) -> list[dict]:
        rows = self.conn.execute(
            "SELECT * FROM run_snapshots WHERE project_id=? ORDER BY id", (project_id,)
        ).fetchall()
        out = []
        for row in rows:
            item = dict(row)
            item["config"] = _decode_json(item.pop("config_json"))
            out.append(item)
        return out

    # C2 scenario runs and per-scenario results
    def create_scenario_run(
        self, project_id: str, snapshot_id: int, commit: str
    ) -> int:
        cur = self.conn.execute(
            "INSERT INTO scenario_runs (project_id, run_snapshot_id, commit_sha) "
            "VALUES (?,?,?)",
            (project_id, snapshot_id, commit),
        )
        self.conn.commit()
        return cur.lastrowid

    def finish_scenario_run(
        self,
        scenario_run_id: int,
        status: str,
        summary: dict,
        commit_sha: str | None = None,
    ) -> None:
        if commit_sha is None:
            self.conn.execute(
                "UPDATE scenario_runs SET status=?, summary=?, completed_at=CURRENT_TIMESTAMP "
                "WHERE id=?",
                (status, json.dumps(summary), scenario_run_id),
            )
        else:
            self.conn.execute(
                "UPDATE scenario_runs SET status=?, summary=?, commit_sha=?, "
                "completed_at=CURRENT_TIMESTAMP WHERE id=?",
                (status, json.dumps(summary), commit_sha, scenario_run_id),
            )
        self.conn.commit()

    def record_scenario_result(
        self,
        scenario_run_id: int,
        scenario_name: str,
        position: int,
        status: str,
        reason: str,
        result: dict,
        duration_s: float,
    ) -> int:
        cur = self.conn.execute(
            "INSERT INTO scenario_results (scenario_run_id, scenario_name, position, status, reason, "
            "result, duration_s) VALUES (?,?,?,?,?,?,?)",
            (
                scenario_run_id,
                scenario_name,
                position,
                status,
                reason,
                json.dumps(result),
                duration_s,
            ),
        )
        self.conn.commit()
        return cur.lastrowid

    def clear_scenario_runs(self, project_id: str) -> tuple[int, int]:
        """Delete all scenario runs/results for a project; returns (runs, results)."""
        cur = self.conn.execute(
            "DELETE FROM scenario_results WHERE scenario_run_id IN "
            "(SELECT id FROM scenario_runs WHERE project_id=?)",
            (project_id,),
        )
        results = max(cur.rowcount, 0)
        cur = self.conn.execute(
            "DELETE FROM scenario_runs WHERE project_id=?", (project_id,)
        )
        runs = max(cur.rowcount, 0)
        self.conn.commit()
        return runs, results

    def scenario_runs(self, project_id: str) -> list[dict]:
        rows = self.conn.execute(
            "SELECT * FROM scenario_runs WHERE project_id=? ORDER BY id", (project_id,)
        ).fetchall()
        out = []
        for row in rows:
            item = dict(row)
            item["summary"] = _decode_json(item.get("summary"))
            out.append(item)
        return out

    def scenario_results(self, scenario_run_id: int) -> list[dict]:
        rows = self.conn.execute(
            "SELECT * FROM scenario_results WHERE scenario_run_id=? ORDER BY position, id",
            (scenario_run_id,),
        ).fetchall()
        out = []
        for row in rows:
            item = dict(row)
            item["result"] = _decode_json(item.get("result"))
            out.append(item)
        return out


def _decode_json(value):
    if value is None:
        return None
    if isinstance(value, (dict, list)):
        return value
    try:
        return json.loads(value)
    except (TypeError, ValueError):
        return value
