# Architecture

MutaGen-ICE is an **oracle-driven optimization loop**. It repeatedly asks an AI to
propose a change to a program, implements it, and lets a *detonation oracle* decide
whether the change actually helped. The AI never decides success — deterministic
Python does.

The concrete goal in this project: make a program (e.g. a C2 beacon) stop being
detected by an endpoint-protection oracle, or at least produce a *different* set of
alerts than the current best version.

## The one rule

> **The AI proposes. The oracle decides. Python drives.**

Every transition in the loop is controlled by Python. The AI only ever *analyses*
(read-only) or *implements* (write, in an isolated worktree). It cannot accept its
own work.

## Components

| Component | File | Role |
|-----------|------|------|
| Orchestrator | `orchestrator.py` | The state machine. Owns the loop and every transition. |
| Oracle client | `oracle.py` | Runs the external detonation harness, parses its JSON. |
| Functionality check | `functionality.py` | Optional re-execution in a whitelisted drop path. |
| C2 plugins | `plugin/<name>/` | Per-C2 callback detection (`callback.py`), config and build tools (`adaptixc2`, ...). |
| Evaluation | `evaluation.py` | Deterministic accept/reject decision. |
| Git manager | `gitmgr.py` | Worktrees, commits, candidate refs. Never touches the original tree. |
| OpenCode driver | `opencode.py` | Runs the analyst/implementer agents non-interactively. |
| Database | `db.py` | SQLite history: projects, experiments, oracle runs. |
| Threat intel | `threat_intel.py` | Enriches alerts with YARA rules from the defendersearch DB. |
| Setup | `setup.py` | `init`: copy sources, init git, verify build/exe/tests. |
| CLI | `cli.py` | `init` / `run` / `scenario` / `history` / `report` / `delete` / `reset`. |

## The loop

```
best commit ──▶ oracle (exploration) ──▶ analyst hypothesis
     ▲                                          │
     │                                          ▼
     │                          implementer in isolated git worktree
     │                                          │
     │                                          ▼
     │                                   build + tests
     │                                          │
     │                                          ▼
     │                          oracle (verification) ──▶ evaluate
     │                                          │
     └──────────── accept (new best) ◀──────────┴──────▶ reject (keep best)
```

Each pass through the loop is one **experiment**, recorded in the database.

### Stage 1 — Exploration (baseline)

The current best commit is checked out into the persistent `build` worktree, built, and tested.
The oracle then *detonates* it and returns structured JSON: `status`, `detected`,
`alerts[]`, detection stage/evidence. This is the baseline.

- If the baseline is already **undetected** (`detected: false`, no alerts), the goal
  is met and the run stops immediately — no analysis needed.
- The verification run of an *accepted* candidate is reused as the next baseline, so
  exploration is not repeated needlessly.

### Stage 2 — Analysis (analyst agent)

The analyst agent (read-only) receives the baseline detonation result plus a summary
of previous experiments (so it does not repeat failed ideas). Each alert may carry a
`threat` object with the exact YARA rules that triggered detection.

It must reply with **one** JSON hypothesis:

```json
{
  "detection_trigger": "what exactly triggers detection",
  "evidence": ["facts from the detonation result"],
  "why_detected": "why the current code is detected",
  "hypothesis": "one single evasion hypothesis",
  "proposed_change": "specific change to make",
  "expected_effect": {"detections": "decrease"},
  "falsification": "result that would prove the hypothesis wrong",
  "risks": ["..."],
  "confidence": "low|medium|high"
}
```

It may also answer `{"no_optimization": true, "reason": "..."}`, which ends the run
cleanly. A hypothesis missing required fields fails the experiment.

### Stage 3 — Implementation (implementer agent)

The same persistent worktree is reset to the best commit. The implementer agent
(write-enabled) is told to implement *exactly* the hypothesis and nothing else. It
must not commit — the orchestrator does that. If it makes no changes, the experiment
fails.

Detection evasion must preserve functionality and observable semantics. Both agents
are instructed not to skip, disable, redirect, stub or fake an operation, or change
its target (for example, shellcode injection must still target the requested remote
PID, not the beacon's own process). Scenario expectations should verify the intended
target-side effect rather than only a success message.

### Stage 4 — Build and test

The orchestrator runs `build_command` and `test_command` in the candidate worktree.
A build that does not produce `exe_path`, or failing tests, rejects the candidate
before it ever reaches the oracle.

If `functionality_check` is configured, the executable is also detonated with a
whitelisted drop path (`--droppath`, e.g. `C:\rededr\data`) so it can run without
being blocked at write time. The check passes when the program executed and, if
a callback plugin is configured, a new callback/session ID appears. C2-specific
logic (such as AdaptixC2's `/login` + `/agent/list` polling) lives in
`plugin/<name>/callback.py` behind the `CallbackIntegration` interface. A failed
functionality check rejects the candidate without running the detection oracle.
If the baseline is still detected in the whitelisted path, the run aborts and
tells the user to check the AV exclusion; other baseline failures fail the
experiment.

### Stage 5 — Verification

The candidate is committed, tagged under `refs/mutagen/experiment-NNNN`, and its diff
against the baseline is saved as a patch artifact. The oracle detonates the candidate
and returns its own alert set.

### Stage 6 — Decision (deterministic)

`evaluation.py` compares baseline vs. candidate. A candidate is **accepted** when:

- build and tests passed, and
- the oracle run did not error, and
- it produces **no alerts**, or its alerts **differ** from the baseline's.

Alerts are compared by a stable signature (source / title / severity / category /
detection source), ignoring volatile IDs and timestamps. "Same alerts as baseline"
means reject. On acceptance the candidate becomes the new best commit; on rejection
the best commit is unchanged and the loop tries a new hypothesis from the same base.

## How the pieces interact

- **Python owns state.** The orchestrator is a state machine:
  `READY → BASELINE_MEASURED → HYPOTHESIS_CREATED → IMPLEMENTED → BUILD_AND_TEST →
  CANDIDATE_MEASURED → ACCEPTED | REJECTED | FAILED → READY`.
- **The oracle is the source of truth.** It is an external command
  (`oracle_command`) run with `{workdir}`, `{commit}`, `{run_type}`, `{exe}`
  substituted. It must print one JSON object in DetonatorAgent's format. The AI's
  reasoning is never evidence of success.
- **Git isolates everything.** All work happens in the persistent worktree
  `<work_dir>/worktrees/build`, reset to the target commit between experiments.
  The original working tree is never modified; candidate commits survive as
  `refs/mutagen/*` refs. Reusing one worktree keeps gitignored build artifacts
  (object caches) between experiments, so builds are incremental.
- **The database is the memory.** Every experiment, hypothesis, oracle run and
  decision is stored in `<work_dir>/experiments.db`, and fed back to the analyst as
  context on the next iteration.

## Where state lives

```
projects/<project_id>/          (default work_dir; central per-project state)
  config.json           registered config
  repo/                 working copy (from source_path)
  experiments.db        SQLite history
  artifacts/            oracle raw output, hypotheses, patches, agent logs
  worktrees/            persistent build + temporary scenario checkouts
  threat_intel_cache.json
  c2/                   C2 plugin runtime files
```

Projects are isolated by `project_id`: changing `project_id` in a plugin config gives a new `projects/<project_id>/` directory with its own repo, DB and history, leaving earlier project state untouched. Candidate refs are namespaced as `refs/mutagen/<project_id>/experiment-NNNN`.

## Configuration

`config.json` (see `config.example.json`) points at the project and the harness:

- `source_path` / `repo_path` — original project and working copy. Omit
  `source_path` to work directly on an existing git repo at `repo_path` (no copy).
  If `work_dir`/`repo_path` are omitted, they default to
  `projects/<project_id>/` and `<work_dir>/repo`.
- `build_command`, `test_command`, `exe_path` — how to build and verify.
- `oracle_command` — the detonation harness (the source of truth). Optional: if
  omitted, the backend selected by `MUTAGEN_ORACLE_BACKEND` builds it from
  `.env` (`detonate`: `DETONATE_PY` / `DETONATOR_SERVER`; `detonatecmd`:
  `DETONATE_CMD` / `DETONATOR_URL` / `DETONATOR_PROFILE`).
- `oracle_runtime_s` — default execution runtime for oracle runs (default `10`);
  also the default for `functionality_check.runtime_s` and
  `c2_scenarios.runtime_s` when they do not override it.
- Shared `.env` — lab-wide values (`CALLBACK_IP`, `WHITELISTED_DROPPATH`, ...) expanded in
  configs via `${VAR}` / `${VAR:-default}`; plugin-specific settings stay in
  each plugin's config.
- `functionality_check` — optional post-build execution + callback gate
  (`enabled`, `command`, `droppath`, `runtime_s`, `require_callback`, `callback: {type, ...}`).
- `c2_scenarios` — optional post-`run` C2 scenarios against the
  last completed run's best commit (`scenarios: [{name, commands, command, ...}]`,
  optional `max_iterations`). Detected scenario runs reuse the `Orchestrator`
  loop with a scenario oracle until the scenario is undetected, without changing
  the project best commit.
- `max_iterations`, `base_ref`, agent names, `threat_intel`, timeouts.

`init` copies the sources, initializes git, and verifies that the persistent
worktree builds and produces the executable (warming the build cache). `run` then
starts the loop.

## Design principles

- Python owns the workflow; the AI only analyses and implements.
- The oracle decides; the AI never grades its own work.
- One hypothesis per experiment.
- A failed experiment never overwrites the best-known commit.
- "Nothing worth doing" is a valid, clean outcome.
