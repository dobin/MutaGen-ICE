
# Details

Nothing needs to be copied for the agents: `data/prompts/*.md` stay in this repo. On each agent run MutaGen-ICE copies them to `<work_dir>/.opencode/agents/`, where `opencode` (started in a worktree below `<work_dir>`) discovers them. Agent runs use `opencode --standalone` (a private server per run) so config is always read fresh; the shared background service caches config per directory and would otherwise miss the agents after `<work_dir>` is deleted and recreated.

### C2 scenarios after `run`

The optimization loop saves an immutable snapshot of the final accepted best commit each time `run` completes. The `scenario` command pins the latest snapshot (so only a new completed `run` changes the seed) and runs C2 scenarios against a freshly launched beacon from that commit, without changing the project best commit. Projects created before snapshots existed are migrated automatically on the first `scenario` run: their existing `projects.best_commit` is imported once as a legacy snapshot (marked `legacy_backfill` in its metadata), so there is no need to redo `run`.

When a scenario baseline triggers EDR alerts, the `scenario` command does not stop there: it reuses the same `Orchestrator` loop as `run`, with a `ScenarioOracle` adapter that launches the beacon and runs the selected scenario(s) instead of detonating the executable directly. The analyst gets the scenario detonation result plus the scenario command definitions, the implementer edits the code in the `scenarios` worktree, and each candidate is built, tested and re-executed through the scenario. A candidate is accepted when the scenario commands still pass and its alerts are gone or different from the current best scenario run; the loop stops when the scenario is undetected or `c2_scenarios.max_iterations` (default: top-level `max_iterations`) is reached. Accepted candidates are recorded as normal experiments (`refs/mutagen/<project_id>/experiment-*`) and stored as the scenario run's best commit/summary; they never change the project best commit or run snapshot. Experiment artifacts live under `artifacts/experiment-*`; candidate scenario detonations live under `artifacts/scenario-run-*/iteration-*`.

Configure scenarios in `config.json` under `c2_scenarios`. Detonation settings (`droppath`, `runtime_s`, `command`) and the callback plugin are inherited from `functionality_check` unless overridden:

```json
"c2_scenarios": {
  "enabled": true,
  "runtime_s": 60,
  "scenarios": [
    {
      "name": "start_program",
      "description": "Start notepad on the agent",
      "commands": ["shell cmd /c start notepad.exe"],
      "expect_contains": ["started"],
      "timeout_s": 30
    },
    {
      "name": "process_injection",
      "description": "Inject shellcode into a process",
      "commands": ["inject 1234"],
      "expect_contains": ["ok"],
      "timeout_s": 60
    }
  ]
}
```

- `runtime_s` is passed to `detonate.py --runtime` and controls how long the beacon runs. If omitted it defaults to the top-level `oracle_runtime_s` (default `10`). Scenario detonations wait for the server-side EDR absorber to finish, so their duration cannot be derived from `runtime_s`; MutaGen-ICE only applies a fixed internal hang guard to the local detonation process. Each scenario's `timeout_s` is the per-command C2 execution timeout. The callback wait uses the callback plugin's `timeout_s` (from `callback` / inherited from `functionality_check.callback`).
- `commands` are C2 agent commands sent through the callback plugin's `execute_command()` (for example AdaptixC2 `/agent/command/raw`, which also polls `/agent/task/list` for the result). `wait_for_result` (default `true`) controls whether the runner waits for a completed task result.
- `expect_contains` (every string) and `expect_regex` are checked against the complete combined command output. Command execution is only a precondition. Because these expectations are also the functionality gate during scenario optimization, make them verify the intended target-side effect, not just a success message returned by the agent. For example, an injection scenario should use a shellcode that leaves an observable marker in the target process and add a follow-up command that checks the marker belongs to that target, so changing the code to run the payload in the beacon process or skipping the injection fails the scenario. Detection evasions must preserve functionality; the analyst/implementer prompts explicitly forbid changing an operation's target, side effects or semantics.
- The scenario run is only successful when DetonatorAgent also reports `detected: false` / `0 alerts` after the full `runtime_s` observation window (so delayed alerts are included). A detected baseline starts the scenario optimization loop (analyst/implementer/build/test/scenario verification) until it becomes undetected or reaches `max_iterations`; if it is still detected, the scenario run fails and exposes the alert list in the CLI output, DB summary and artifacts.
- Scenarios are independent and persisted per run (`scenario_runs` / `scenario_results` tables); `scenario <project>` prints each result, concise per-command status and the EDR detection summary/alerts, exits non-zero if any fail, and accepts `--scenario NAME` (repeatable) to run a subset. Full command output remains in the scenario result artifact JSON.
- `report <project>` also includes a "C2 scenario runs" section with detonation metrics, alerts, per-scenario command status for passed scenarios and a "Bypass attempts" overview table plus detailed experiment phases for the optimization experiments that belong to each scenario run (without dumping scenario command output; see the artifacts for full output). Failed scenarios are omitted.

In `config.json`, `source_path` is your original project and `init` copies it to `projects/<project_id>/repo` (the working copy). `exe_path` is the built executable relative to the repo root. By default everything for a project lives centrally in `projects/<project_id>/`: `config.json`, `repo/` (with candidate commits and `refs/mutagen/<project_id>/*`), `experiments.db`, `artifacts/`, `worktrees/` and `c2/`. `work_dir` and `repo_path` are optional overrides; when omitted they derive from `project_id` (and `repo_path` defaults to `<work_dir>/repo` when `source_path` is set). Changing `project_id` in a plugin config therefore creates a fresh project directory while preserving all previous results and commits. Builds are project-specific: use whatever `build_command` your project needs (`make`, mingw, zig, ...). For an MSVC project on Windows set `"msvc": true`; `msbuild` is then found via vswhere when it is not on PATH. This lookup is skipped on Linux (and when `msvc` is false), where tools are expected on PATH.

`oracle_command` is your existing harness; it is run in the worktree with `{workdir}`, `{commit}`, `{run_type}` (`exploration`|`verification`) and `{exe}` substituted, and must print one JSON object in DetonatorAgent's format (`detonate.py --json`: `status`, `detected`, `alerts`, ...). If a config omits `oracle_command`, the shared default from `.env` is built by the selected backend adapter with `--runtime` set from the top-level `oracle_runtime_s` (default `10`): `MUTAGEN_ORACLE_BACKEND=detonate` uses `python3 $DETONATE_PY --file {exe} --server $DETONATOR_SERVER --json`; `MUTAGEN_ORACLE_BACKEND=detonatecmd` uses `python3 $DETONATE_CMD --url $DETONATOR_URL --profile $DETONATOR_PROFILE --wait-absorber --json {exe}`. A candidate is accepted when it produces no alerts, or when its alerts differ from the baseline's alerts (compared by source/title/severity/category/detection source). `status: "error"` counts as a failed run. If the baseline is already undetected (`detected: false`, no alerts), the goal is met: the run stops immediately without invoking the analyst, and the same happens right after a candidate reaches an undetected state.

### Shared `.env`

Copy `.env.example` to `.env` in the repository root (or point `MUTAGEN_ENV_FILE` at another file). Shared lab values live there: `MUTAGEN_ORACLE_BACKEND`, `DETONATE_PY`, `DETONATOR_SERVER`, `DETONATE_CMD`, `DETONATOR_URL`, `DETONATOR_PROFILE`, `CALLBACK_IP`, `WHITELISTED_DROPPATH`, plus any other non-plugin-specific variables you want. Process environment variables take precedence over `.env`. Config JSON strings are expanded recursively with `${VAR}` or `${VAR:-default}` before parsing, so plugin configs can use e.g. `"${CALLBACK_IP}:8080"` and `"${WHITELISTED_DROPPATH:-C:\\rededr\\data}"`. Plugin-specific settings (credentials, C2 paths, RPC ports, etc.) stay in the plugin's `config.json`. A config can still set its own `oracle_command` to override the shared default.

Existing registered projects under `projects/<project_id>/config.json` keep the config copied at `init` time. If such a config still contains a hardcoded `oracle_command` or literal IP/drop-path values, re-run `init` for that project (or update its registered config) so it picks up the shared `.env` values.

When an alert title is a Defender threat name (e.g. `Backdoor:Win64/AdaptixC2.MKA!MTB`), MutaGen-ICE looks it up in the [defendersearch](https://defendersearch.r00ted.ch) threat database and attaches a `threat` object (`family`, `type`, `platform`, `severity`, `variant`, and the generated `yara` rules describing the exact detection) to the alert before it reaches the analyst. This is best-effort: network errors, timeouts and 404s never fail a run, and results are cached in `<work_dir>/threat_intel_cache.json`. Disable with `"threat_intel": false`, or point `threat_intel_url` at a different instance.

### Optional functionality check

Detection evasions can break the program, so `functionality_check` is an optional post-build gate. It runs the executable through the same `detonate.py` harness again, but with `--droppath` set to a whitelisted directory (e.g. `C:\rededr\data`) so the AV does not block it before launch. A candidate is rejected when it did not execute, or when no new beacon checks in, before the detection oracle is even consulted. Disable it by omitting `functionality_check` or setting `"enabled": false`.

```json
"functionality_check": {
  "enabled": true,
  "droppath": "C:\\rededr\\data",
  "runtime_s": 10,
  "require_callback": true,
  "callback": {
    "type": "adaptixc2",
    "timeout_s": 30,
    "poll_interval_s": 1,
    "endpoint": "https://127.0.0.1:4321/endpoint",
    "username": "operator1",
    "password": "pass",
    "version": "v1.2",
    "verify_tls": false
  }
}
```

If `command` is omitted, it is derived from the selected oracle backend with `--droppath` and `--runtime` added; `runtime_s` defaults to `oracle_runtime_s` when omitted. For `detonatecmd.py`, `--wait-absorber` is intentionally omitted so the functionality check does not wait for cloud EDR absorption. The Python process timeout is an internal hang guard (`runtime_s + 30s`, not configurable). For a callback check, the plugin selected by `callback.type` snapshots the active callbacks before execution and polls for a new callback ID afterwards. The built-in `adaptixc2` plugin logs in to the teamserver HTTP endpoint, reads `/agent/list`, and detects a new `a_id`. Set `"require_callback": false` to only check that the program executed (`status: "ok"` / `executionStarted: true`).

C2 integrations live in `plugin/<name>/`. The AdaptixC2 plugin is `plugin/adaptixc2/` and contains the callback implementation (`callback.py`), an example config (`config.json`), and the beacon build/payload tool (`agent_compile.py`). To add another C2, create `plugin/<name>/callback.py`, subclass `CallbackIntegration`, decorate it with `@register_callback`, and implement `from_config` plus `list_callbacks` (returning dicts with a unique `id` field, plus any useful summary fields). Put any C2-specific config and build tools in the same folder. Callback modules are discovered automatically; no changes to the functionality check are needed. Both the baseline and each candidate are checked; a failed candidate is rejected. If the baseline is still detected in the whitelisted drop path (typically because the AV exclusion for that path is missing or wrong), the run aborts with an error instead of retrying the same baseline. Other baseline functionality failures fail the experiment. Results are stored in the experiment DB (`functionality_result`) and shown in the history table.

After a successful `init` the config is copied to `projects/<project_id>/config.json` (explicit paths made absolute; derived paths are left derived from `project_id`), so you can use the project name instead of the file: `python -m mutagen_ice.cli run SimpleTestApp` · `... history SimpleTestApp`. Any command also still accepts a config file path. `... history <project> --table` prints an overview table of all experiments (baseline detection, detection trigger, hypothesis, implementation, candidate verification); `... run <project> --table` prints the same table after the loop finishes. `... report <project> [-o file.md]` writes a Markdown report of all experiment phases (baseline detection, analysis/hypothesis, implementation incl. patch, functionality/verification, decision and recorded oracle runs) and each passed C2 scenario run with its own bypass attempts table and experiment details to `<work_dir>/history.md` by default and prints the output path. `... delete SimpleTestApp [-y]` removes the project directory (registered config, working copy, db); the original `source_path` is never touched. `... reset SimpleTestApp [-y]` deletes the experiment db, artifacts, worktrees and candidate refs but keeps the imported working copy and registration, so the next `run` starts from a clean slate. `... scenario-reset SimpleTestApp [-y]` (alias `reset-scenario`) only clears C2 scenario state: `scenario_runs`/`scenario_results` rows, `artifacts/scenario-run-*` and the `scenarios` worktree; experiments, run snapshots and the project remain.

State lives in `<work_dir>` (default `projects/<project_id>/`): `config.json`, `repo/` (imported working copy), `experiments.db` (projects, experiments, oracle_runs), `artifacts/` (oracle raw output, hypotheses, patches), `worktrees/build` (one persistent worktree reused across experiments) and `c2/` (C2 runtime files). Each candidate commit is kept under `refs/mutagen/<project_id>/experiment-NNNN` in the target repo; the original working tree is never modified. The best-known commit only advances on accepted experiments.


The persistent worktree is reset to the target commit between experiments (`git reset --hard` + `git clean -fd`), which leaves gitignored build artifacts (object caches, `dist/`) in place. Unchanged files keep their mtime, so incremental builds only recompile what actually changed — a full rebuild happens once, then each experiment is fast.

To work directly on an existing git repository without copying it, omit `source_path` and point `repo_path` at that repository. The working tree must be clean (commit or discard changes first); `init` never modifies it.

Tests: `python -m pytest tests`
