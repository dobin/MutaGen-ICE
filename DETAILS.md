
# Details

Nothing needs to be copied for the agents: `agents/*.md` stay in this repo. On each agent run MutaGen-ICE copies them to `<work_dir>/.opencode/agents/`, where `opencode` (started in a worktree below `<work_dir>`) discovers them. Agent runs use `opencode --standalone` (a private server per run) so config is always read fresh; the shared background service caches config per directory and would otherwise miss the agents after `.mutagen` is deleted and recreated.

### C2 scenarios after `run`

The optimization loop saves an immutable snapshot of the final accepted best commit each time `run` completes. The `scenario` command pins the latest snapshot (so only a new completed `run` changes the seed) and runs C2 scenarios against a freshly launched beacon from that commit, without changing the project best commit.

Configure scenarios in `config.json` under `c2_scenarios`. Detonation settings (`droppath`, `runtime_s`, `command`) and the callback plugin are inherited from `functionality_check` unless overridden:

```json
"c2_scenarios": {
  "enabled": true,
  "runtime_s": 60,
  "timeout_s": 180,
  "callback_timeout_s": 60,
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

- `commands` are C2 agent commands sent through the callback plugin's `execute_command()` (for example AdaptixC2 `/agent/command/raw`, which also polls `/agent/task/list` for the result). `wait_for_result` (default `true`) controls whether the runner waits for a completed task result.
- `expect_contains` (every string) and `expect_regex` are checked against combined command output.
- Scenarios are independent and persisted per run (`scenario_runs` / `scenario_results` tables); `scenario <project>` prints each result, exits non-zero if any fail, and accepts `--scenario NAME` (repeatable) to run a subset.

#### Merlin scenario commands

The Merlin callback plugin translates scenario `commands` using Merlin CLI syntax into gRPC calls and polls job completion/results from the server's `GetAllJobs`/`Listen` APIs:

| Scenario command | Merlin RPC | Notes |
| --- | --- | --- |
| `shell <command...>` | `CMD` | Runs through the agent's default shell (`%COMSPEC% /c` on Windows). |
| `run <program> [args...]` | `CMD` | Direct process execution via the agent, no shell. `exec` is an alias. |
| `execute-shellcode self <shellcode>` | `ExecuteShellcode` | Allocates and executes shellcode in the agent process (`<shellcode>` may be a file path, hex like `0x90,0x90`, or base64). |
| `execute-shellcode remote <pid> <shellcode>` | `ExecuteShellcode` | `CreateRemoteThreadEx` injection into `<pid>`. Methods `RtlCreateUserThread` and `UserAPC` are also supported. |
| `execute-assembly <file> [args] [spawnto] [spawnto args]` | `ExecuteAssembly` | Uploads a local .NET assembly, converts to shellcode, and executes/injects it via the spawn-to process. |
| `execute-pe <file> [args] [spawnto] [spawnto args]` | `ExecutePE` | Same as `execute-assembly` for a PE file. |

A failed job or non-empty agent stderr marks the scenario failed; job stdout is returned as the command output for `expect_contains`/`expect_regex`.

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

C2 integrations live in `plugin/<name>/`. The AdaptixC2 plugin is `plugin/adaptixc2/` and contains the callback implementation (`callback.py`), an example config (`config.json`), and the beacon build/payload tool (`agent_compile.py`). To add another C2, create `plugin/<name>/callback.py`, subclass `CallbackIntegration`, decorate it with `@register_callback`, and implement `from_config` plus `list_callbacks` (returning dicts with a unique `id` field, plus any useful summary fields). Put any C2-specific config and build tools in the same folder. Callback modules are discovered automatically; no changes to the functionality check are needed. Both the baseline and each candidate are checked; a failed candidate is rejected. If the baseline is still detected in the whitelisted drop path (typically because the AV exclusion for that path is missing or wrong), the run aborts with an error instead of retrying the same baseline. Other baseline functionality failures fail the experiment. Results are stored in the experiment DB (`functionality_result`) and shown in the history table.

After a successful `init` the config is copied to `projects/<project_id>/config.json` (paths made absolute), so you can use the project name instead of the file: `python -m mutagen_ice.cli run SimpleTestApp` · `... history SimpleTestApp`. Any command also still accepts a config file path. `... history <project> --table` prints an overview table of all experiments (baseline detection, detection trigger, hypothesis, implementation, candidate verification); `... run <project> --table` prints the same table after the loop finishes. `... export <project> [-o file.md]` writes a Markdown report of all experiment phases (baseline detection, analysis/hypothesis, implementation incl. patch, functionality/verification, decision and recorded oracle runs) to `<work_dir>/history.md` by default and prints the output path. `... delete SimpleTestApp [-y]` removes the registered config and the work_dir (working copy, db); the original `source_path` is never touched. `... reset SimpleTestApp [-y]` deletes the experiment db, artifacts, worktrees and candidate refs but keeps the imported working copy and registration, so the next `run` starts from a clean slate.

State lives in `<work_dir>`: `experiments.db` (projects, experiments, oracle_runs), `artifacts/` (oracle raw output, hypotheses, patches), `worktrees/build` (one persistent worktree reused across experiments). Each candidate commit is kept under `refs/mutagen/experiment-NNNN` in the target repo; the original working tree is never modified. The best-known commit only advances on accepted experiments.

The persistent worktree is reset to the target commit between experiments (`git reset --hard` + `git clean -fd`), which leaves gitignored build artifacts (object caches, `dist/`) in place. Unchanged files keep their mtime, so incremental builds only recompile what actually changed — a full rebuild happens once, then each experiment is fast.

To work directly on an existing git repository without copying it, omit `source_path` and point `repo_path` at that repository. The working tree must be clean (commit or discard changes first); `init` never modifies it.

Tests: `python -m pytest tests`
