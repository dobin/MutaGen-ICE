# MutaGen-ICE

Oracle-driven optimization loop.

```
best commit -> oracle (exploration) -> analyst hypothesis -> implementer in git worktree
            -> build + tests -> oracle (verification) -> accept/reject -> repeat
```

This is optimized for Defender/MDE. It works with basically all other EDRs (with DetonatorAgent support). 

For LLM I currently recommend DeepSeek V4.1 Flash 1017 / 1214. 

For this to run, you need a specific setup: 
* A Windows VM with 
  * DetonatorAgent to execute your beacon
* A Linux VM with
  * This repo
  * OpenCode LLM Agent
  * your C2 framework server
  * a way to compile your C2 framework beacon
  * [optional] a way to get notified on incoming C2 connections

Use freshly installed dedicated VMs as a lab setup. 


## Setup

Prepare your C2. Lets say its in ~/C2. It should include: 
* The server
  * running
* The beacon
  * fully working and able to connect to the C2 (from the remote DetonatorAgent VM)
  * as source, with compile instructions

This ICE modifies the beacon source code until the test comes back negative. 

DetonatorAgent VM is our oracle and test target, we bypass the EDR installed on it. 

*Note: make sure to properly configure the EDR whitelist/exception entry default 
`c:\RedEdr\data`*. If unsure, set "functionality_check.enabled = false" in the config.json. 
This will disable that the AI checks if the beacon still works correctly. It may
then bypass the EDR by breaking. 

You need to be able to do these things: 
* Start the C2
* Have the beacon working and configured in the current setup
* Re/compile the beacon (via REST API, C2 client, makefile, whatever)
* [optional] get notified on incoming C2 connections (for verification)

We need to create a config to set the required options to do all of above. Specially: 
* C2 git source path
* build command
* resulting exe path
* detonate.py from DetonatorAgent path & IP

Just let your LLM agent create the config. Prompt in your `Mutagen-ICE` repo directory: 
```
Create a config.json for C2 located in ~/C2.
Test it. 
```

It may need to code a bit. And require the admin credentials of the C2. That's ok. 

Make sure that everything works as intended (C2 server, beacon, compile, and properly
configured DetonatorAgent server) before creating the config. 

We now have a `config_c2.json`. 


## Run it

Initialize the project with the `config_c2.json`. This will show if it works:

```
python -m mutagen_ice.cli init config.json
```

This copies your sources into a working copy under `<work_dir>/repo`, initializes git if needed, and builds the persistent worktree to verify that the executable and tests are produced (and to warm the build cache). 

Once initialization succeeds, start the optimization loop:

```
python -m mutagen_ice.cli run config.json
```

It will exit once it achieved its goal with the working source in git.

See [Details](#details) for configuration options, oracle output format, project management and where state is stored.

After a successful `init` the project is also registered by `project_id`, so later commands can use the project name instead of the config file.


## Inspection

```
todo
```


## Commands

`python -m mutagen_ice.cli ...`:

| Command | Purpose |
| --- | --- |
| `init <config>` | Initialize the working copy and persistent worktree, verify the build/tests, and register the project. |
| `run <project-or-config> [--iterations N] [--table]` | Run the optimization loop. `--table` prints an experiment overview when it finishes. |
| `history <project-or-config> [--table]` | Print experiment records as JSON lines, or use `--table` for a readable overview. |
| `export <project-or-config> [-o file.md]` | Export all experiment phases to Markdown; by default, writes to `<work_dir>/history.md`. |
| `reset <project-or-config> [-y]` | Remove the experiment database, artifacts, worktrees, and candidate refs while keeping the registered project and imported working copy. |
| `delete <project-or-config> [-y]` | Delete the project registration and work directory. The original `source_path` is not touched. |

After initialization, use the project name in place of the JSON config file path for any command, for example `python -m mutagen_ice.cli run SimpleTestApp` or `python -m mutagen_ice.cli history SimpleTestApp --table`. Config file paths remain supported too.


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

C2 integrations live in `plugin/<name>/`. The AdaptixC2 plugin is `plugin/adaptixc2/` and contains the callback implementation (`callback.py`), an example config (`config.json`), and the beacon build/payload tool (`agent_compile.py`). To add another C2, create `plugin/<name>/callback.py`, subclass `CallbackIntegration`, decorate it with `@register_callback`, and implement `from_config` plus `list_callbacks` (returning dicts with a unique `id` field, plus any useful summary fields). Put any C2-specific config and build tools in the same folder. Callback modules are discovered automatically; no changes to the functionality check are needed. Both the baseline and each candidate are checked; a failed candidate is rejected. If the baseline is still detected in the whitelisted drop path (typically because the AV exclusion for that path is missing or wrong), the run aborts with an error instead of retrying the same baseline. Other baseline functionality failures fail the experiment. Results are stored in the experiment DB (`functionality_result`) and shown in the history table.

After a successful `init` the config is copied to `projects/<project_id>/config.json` (paths made absolute), so you can use the project name instead of the file: `python -m mutagen_ice.cli run SimpleTestApp` · `... history SimpleTestApp`. Any command also still accepts a config file path. `... history <project> --table` prints an overview table of all experiments (baseline detection, detection trigger, hypothesis, implementation, candidate verification); `... run <project> --table` prints the same table after the loop finishes. `... export <project> [-o file.md]` writes a Markdown report of all experiment phases (baseline detection, analysis/hypothesis, implementation incl. patch, functionality/verification, decision and recorded oracle runs) to `<work_dir>/history.md` by default and prints the output path. `... delete SimpleTestApp [-y]` removes the registered config and the work_dir (working copy, db); the original `source_path` is never touched. `... reset SimpleTestApp [-y]` deletes the experiment db, artifacts, worktrees and candidate refs but keeps the imported working copy and registration, so the next `run` starts from a clean slate.

State lives in `<work_dir>`: `experiments.db` (projects, experiments, oracle_runs), `artifacts/` (oracle raw output, hypotheses, patches), `worktrees/build` (one persistent worktree reused across experiments). Each candidate commit is kept under `refs/mutagen/experiment-NNNN` in the target repo; the original working tree is never modified. The best-known commit only advances on accepted experiments.

The persistent worktree is reset to the target commit between experiments (`git reset --hard` + `git clean -fd`), which leaves gitignored build artifacts (object caches, `dist/`) in place. Unchanged files keep their mtime, so incremental builds only recompile what actually changed — a full rebuild happens once, then each experiment is fast.

To work directly on an existing git repository without copying it, omit `source_path` and point `repo_path` at that repository. The working tree must be clean (commit or discard changes first); `init` never modifies it.

Tests: `python -m pytest tests`
