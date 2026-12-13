# MutaGen-ICE

Oracle-driven optimization loop (Phase 1, see `docs/IDEA.md`). Python controls the
state machine; OpenCode analyses (read-only) and implements; the oracle measures;
deterministic code decides.

```
best commit -> oracle (exploration) -> analyst hypothesis -> implementer in git worktree
            -> build + tests -> oracle (verification) -> accept/reject -> repeat
```

## Setup
1. Nothing to copy for the agents: `agents/*.md` stay in this repo. On each agent run MutaGen-ICE copies
   them to `<work_dir>/.opencode/agents/`, where `opencode` (started in a worktree below `<work_dir>`)
   discovers them. Agent runs use `opencode --standalone` (a private server per run) so config is always
   read fresh; the shared background service caches config per directory and would otherwise miss the
   agents after `.mutagen` is deleted and recreated.
2. Copy `config.example.json` to `config.json`, edit it. `source_path` is your original project; `init`
   copies it to `<work_dir>/repo` (the working copy), and `exe_path` is the built exe relative to the repo root.
   Builds are project-specific: use whatever `build_command` your project needs (`make`, mingw, zig, ...). For
   an MSVC project on Windows set `"msvc": true`; `msbuild` is then found via vswhere when it is not on PATH.
   This lookup is skipped on Linux (and when `msvc` is false), where tools are expected on PATH.
   `oracle_command` is your existing harness; it is run
   in the worktree with `{workdir}`, `{commit}`, `{run_type}` (`exploration`|`verification`), `{exe}`
   substituted and must print one JSON object in DetonatorAgent's format (`detonate.py --json`: `status`,
   `detected`, `alerts`, ...). A candidate is accepted when it produces no alerts, or when its alerts differ
   from the baseline's alerts (compared by source/title/severity/category/detection source). `status: "error"`
   counts as a failed run. If the baseline is already undetected (`detected: false`, no alerts), the goal is
   met: the run stops immediately without invoking the analyst, and the same happens right after a candidate
   reaches an undetected state.
3. `python -m mutagen_ice.cli init config.json` copies the source, runs `git init` + initial commit, then builds
   a pristine worktree and checks the exe (and `test_command`) is produced.
4. After a successful `init` the config is copied to `projects/<project_id>/config.json` (paths made absolute), so
   you can use the project name instead of the file: `python -m mutagen_ice.cli run SimpleTestApp` ·
   `... history SimpleTestApp`. Any command also still accepts a config file path.
   `... history <project> --table` prints an overview table of all experiments (baseline detection,
   detection trigger, hypothesis, implementation, candidate verification); `... run <project> --table` prints
   the same table after the loop finishes.
   `... delete SimpleTestApp [-y]` removes the registered config and the work_dir (working copy, db); the
   original `source_path` is never touched. `... reset SimpleTestApp [-y]` deletes the experiment db,
   artifacts, worktrees and candidate refs but keeps the imported working copy and registration, so the
   next `run` starts from a clean slate.

State lives in `<work_dir>`: `experiments.db` (projects, experiments, oracle_runs),
`artifacts/` (oracle raw output, hypotheses, patches), `worktrees/` (temporary). Each candidate
commit is kept under `refs/mutagen/experiment-NNNN` in the target repo; the original working
tree is never modified. The best-known commit only advances on accepted experiments.

Tests: `python -m pytest tests`
