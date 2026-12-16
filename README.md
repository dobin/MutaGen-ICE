# MutaGen-ICE

Oracle-driven optimization loop (Phase 1, see `docs/IDEA.md`). Python controls the
state machine; OpenCode analyses (read-only) and implements; the oracle measures;
deterministic code decides.

```
best commit -> oracle (exploration) -> analyst hypothesis -> implementer in git worktree
            -> build + tests -> oracle (verification) -> accept/reject -> repeat
```

## Setup

To try MutaGen-ICE on your project, copy `config.example.json` to `config.json` and edit it. Point `source_path` at your original project (or `repo_path` at an existing git repository), then set `build_command`, `test_command`, `exe_path` and `oracle_command` to match your project and harness.

Then initialize the project with:

```
python -m mutagen_ice.cli init config.json
```

This copies your sources into a working copy under `<work_dir>/repo`, initializes git if needed, and builds the persistent worktree to verify that the executable and tests are produced (and to warm the build cache). Once initialization succeeds, start the optimization loop:

```
python -m mutagen_ice.cli run config.json
```

After a successful `init` the project is also registered by `project_id`, so later commands can use the project name instead of the config file.

See [Details](#details) for configuration options, oracle output format, project management and where state is stored.

## Details

Nothing needs to be copied for the agents: `agents/*.md` stay in this repo. On each agent run MutaGen-ICE copies them to `<work_dir>/.opencode/agents/`, where `opencode` (started in a worktree below `<work_dir>`) discovers them. Agent runs use `opencode --standalone` (a private server per run) so config is always read fresh; the shared background service caches config per directory and would otherwise miss the agents after `.mutagen` is deleted and recreated.

In `config.json`, `source_path` is your original project and `init` copies it to `<work_dir>/repo` (the working copy). `exe_path` is the built executable relative to the repo root. Builds are project-specific: use whatever `build_command` your project needs (`make`, mingw, zig, ...). For an MSVC project on Windows set `"msvc": true`; `msbuild` is then found via vswhere when it is not on PATH. This lookup is skipped on Linux (and when `msvc` is false), where tools are expected on PATH.

`oracle_command` is your existing harness; it is run in the worktree with `{workdir}`, `{commit}`, `{run_type}` (`exploration`|`verification`) and `{exe}` substituted, and must print one JSON object in DetonatorAgent's format (`detonate.py --json`: `status`, `detected`, `alerts`, ...). A candidate is accepted when it produces no alerts, or when its alerts differ from the baseline's alerts (compared by source/title/severity/category/detection source). `status: "error"` counts as a failed run. If the baseline is already undetected (`detected: false`, no alerts), the goal is met: the run stops immediately without invoking the analyst, and the same happens right after a candidate reaches an undetected state.

When an alert title is a Defender threat name (e.g. `Backdoor:Win64/AdaptixC2.MKA!MTB`), MutaGen-ICE looks it up in the [defendersearch](https://defendersearch.r00ted.ch) threat database and attaches a `threat` object (`family`, `type`, `platform`, `severity`, `variant`, and the generated `yara` rules describing the exact detection) to the alert before it reaches the analyst. This is best-effort: network errors, timeouts and 404s never fail a run, and results are cached in `<work_dir>/threat_intel_cache.json`. Disable with `"threat_intel": false`, or point `threat_intel_url` at a different instance.

### Optional functionality check

Detection evasions can break the program, so `functionality_check` is an optional post-build gate. It runs the executable through the same `detonate.py` harness again, but with `--droppath` set to a whitelisted directory (e.g. `C:\rededr\data`) so the AV does not block it before launch. A candidate is rejected when it did not execute, or when no new beacon checks in, before the detection oracle is even consulted. Disable it by omitting `functionality_check` or setting `"enabled": false`.

```json
"functionality_check": {
  "enabled": true,
  "droppath": "C:\\rededr\\data",
  "runtime_s": 10,
  "timeout_s": 120,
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

If `command` is omitted, it is derived from `oracle_command` with `--droppath` and `--runtime` added. For a callback check, the plugin selected by `callback.type` snapshots the active callbacks before execution and polls for a new callback ID afterwards. The built-in `adaptixc2` plugin logs in to the teamserver HTTP endpoint, reads `/agent/list`, and detects a new `a_id`. Set `"require_callback": false` to only check that the program executed (`status: "ok"` / `executionStarted: true`).

Callback plugins live in `mutagen_ice/callbacks/`. To add another C2, create `mutagen_ice/callbacks/<name>.py`, subclass `CallbackIntegration`, decorate it with `@register_callback`, and implement `from_config` plus `list_callbacks` (returning dicts with a unique `id` field, plus any useful summary fields). Modules are discovered automatically; no changes to the functionality check are needed. Both the baseline and each candidate are checked; a failed candidate is rejected. If the baseline is still detected in the whitelisted drop path (typically because the AV exclusion for that path is missing or wrong), the run aborts with an error instead of retrying the same baseline. Other baseline functionality failures fail the experiment. Results are stored in the experiment DB (`functionality_result`) and shown in the history table.

After a successful `init` the config is copied to `projects/<project_id>/config.json` (paths made absolute), so you can use the project name instead of the file: `python -m mutagen_ice.cli run SimpleTestApp` · `... history SimpleTestApp`. Any command also still accepts a config file path. `... history <project> --table` prints an overview table of all experiments (baseline detection, detection trigger, hypothesis, implementation, candidate verification); `... run <project> --table` prints the same table after the loop finishes. `... export <project> [-o file.md]` writes a Markdown report of all experiment phases (baseline detection, analysis/hypothesis, implementation incl. patch, functionality/verification, decision and recorded oracle runs) to `<work_dir>/history.md` by default and prints the output path. `... delete SimpleTestApp [-y]` removes the registered config and the work_dir (working copy, db); the original `source_path` is never touched. `... reset SimpleTestApp [-y]` deletes the experiment db, artifacts, worktrees and candidate refs but keeps the imported working copy and registration, so the next `run` starts from a clean slate.

State lives in `<work_dir>`: `experiments.db` (projects, experiments, oracle_runs), `artifacts/` (oracle raw output, hypotheses, patches), `worktrees/build` (one persistent worktree reused across experiments). Each candidate commit is kept under `refs/mutagen/experiment-NNNN` in the target repo; the original working tree is never modified. The best-known commit only advances on accepted experiments.

The persistent worktree is reset to the target commit between experiments (`git reset --hard` + `git clean -fd`), which leaves gitignored build artifacts (object caches, `dist/`) in place. Unchanged files keep their mtime, so incremental builds only recompile what actually changed — a full rebuild happens once, then each experiment is fast.

To work directly on an existing git repository without copying it, omit `source_path` and point `repo_path` at that repository. The working tree must be clean (commit or discard changes first); `init` never modifies it.

Tests: `python -m pytest tests`
