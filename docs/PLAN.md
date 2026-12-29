# Implementation plan: Phases 2–4

Phase 1 (done): Python state machine (`orchestrator.py`), SQLite history (`db.py`), git worktrees (`gitmgr.py`),
oracle client (`oracle.py`), OpenCode driver (`opencode.py`), single-shot accept/reject (`evaluation.py`),
`init`/`run`/`history`/`delete` CLI, analyst + implementer agents.

Principles carried over from `IDEA.md`: Python owns the workflow; the oracle decides; one hypothesis per
experiment; the best-known commit is never overwritten by a failed experiment; allow "nothing worth doing".

Each step lists the change, the files touched, and a done-criterion. Steps are ordered so every one leaves the
system working. Add tests in `tests/test_phase1.py` (or `test_phaseN.py`) with a fake oracle/agent, as today.

---

## Phase 2 — Better analysis

### 2.1 Structured, falsifiable hypothesis schema
- Define a `Hypothesis` dataclass/JSON schema in a new `mutagen_ice/hypothesis.py`: `detection_trigger`, `evidence[]`,
  `why_detected`, `proposed_change`, `expected_effect{runtime,memory,...}` (with numeric `expected_runtime_gain_pct`),
  `confidence`, `risks[]`, `falsification` (measurable "proves wrong" criterion), `no_optimization`/`reason`.
- Replace `REQUIRED_HYPOTHESIS_KEYS` in `orchestrator.py` with `validate_hypothesis()`; on invalid output re-prompt the
  analyst once (feed validation errors back) before failing the experiment.
- Update `data/prompts/analyst.md` to emit the schema.
- Done: invalid/vague hypotheses are rejected or retried deterministically; unit tests cover validation.

### 2.2 Prediction vs. outcome tracking
- Store `expected_runtime_gain_pct` and compare with measured gain in `verification_result`
  (`prediction_error`). Add a `hypothesis_outcome` column: `confirmed | refuted | inconclusive`
  (refuted when falsification criterion met, i.e. measured gain below threshold).
- Surface in `history` output and in the analyst's `previous_experiments` context.
- Done: every finished experiment records whether the prediction held.

### 2.3 Better analyst context
- Build the context file in a new `context.py`: summarised hotspots (top-N, trimmed), diff of the last accepted
  change, compact table of previous experiments (hypothesis, outcome, gain), list of already-refuted
  hypotheses ("do not repeat"). Keep raw artifacts referenced by path only.
- Done: context size is bounded (configurable `context_max_chars`) and deterministic.

### 2.4 MCP context gathering (optional, targeted)
- Config: `mcp` section (servers list) rendered into an `opencode.json` that `OpenCodeDriver` points to via
  `OPENCODE_CONFIG_CONTENT` / `OPENCODE_CONFIG_DIR` (already used for agents).
- Add a separate read-only `researcher` agent (`data/prompts/researcher.md`) invoked only when the analyst returns
  `needs_context: ["<question>", ...]` (e.g. 3rd-party library behaviour). Researcher output is stored as an
  artifact and fed back to a second analyst pass. Mark as information only, never evidence of detection.
- Done: with no MCP configured nothing changes; with it, researcher notes appear in the analyst context.

### 2.5 Independent reviewer agent
- `data/prompts/reviewer.md` (read-only). After implementation and before build, run reviewer with hypothesis + diff;
  it returns `{matches_hypothesis, scope_creep, concerns[]}`.
- Policy (deterministic, config `review.mode`: `off|warn|block`): `block` rejects experiments where
  `matches_hypothesis` is false or `scope_creep` is true (one retry of the implementer with the feedback).
- Done: reviewer verdict stored in DB; scope-creeping candidates are not measured when `block`.

**Phase 2 exit:** hypotheses are structured and falsifiable, outcomes are scored against predictions, and the
analyst sees what already failed.

---

## Phase 3 — Better experimentation (statistics)

### 3.1 Repeated measurements
- Config `oracle.repetitions` (separate for `exploration` and `verification`), plus `warmup_runs`.
  `Oracle.run` becomes `Oracle.run_many(...) -> list[OracleResult]`, storing each run in `oracle_runs`
  (add `repetition` and `group_id` columns; migrate in `db.py`).
- Separate profiling runs (hotspots, overhead allowed) from benchmark runs (clean timing, no profiler).
  `run_type`: `exploration` (profile) | `benchmark_baseline` | `benchmark_candidate`.
- Done: N runs per commit are persisted and aggregated.

### 3.2 Interleaved A/B/A/B execution
- New `ab_runner.py`: executes baseline and candidate alternately on the same machine (both builds available as
  worktrees/exes), N pairs. Controls for machine drift.
- Done: baseline and candidate samples are interleaved; order recorded.

### 3.3 Statistical evaluation
- Extend `evaluation.py`: median per side, relative change, bootstrap 95% CI (or Mann–Whitney U) on the paired
  samples, MAD-based noise estimate. Accept only if the CI of the improvement excludes `min_improvement_pct`
  (configurable) and correctness/memory guards pass. Return `inconclusive` when the CI straddles the threshold;
  optionally auto-increase repetitions once (`adaptive_repetitions`) before deciding.
- Pure-Python (`statistics`, small bootstrap) to avoid heavy dependencies; tests with synthetic samples.
- Done: a 0.5% delta on noisy data is not accepted; a clear 10% gain is.

### 3.4 Multiple workloads and regression detection
- Config `benchmarks: [{name, args/inputs, weight}]`; `{benchmark}` placeholder in `oracle_command`; oracle runs
  every workload. Store per-workload metrics.
- Acceptance: improvement on weighted aggregate **and** no workload regresses more than `max_regression_pct`.
- Done: a candidate that speeds up one workload but regresses another is rejected with a clear reason.

### 3.5 Hypothesis ranking (single-agent)
- Allow the analyst to return up to K ranked hypotheses (`hypotheses[]`, each with expected gain, confidence,
  effort/risk). Python scores them (`expected_gain * confidence / risk`, plus penalty for similarity to refuted
  ones) and picks the top one; the rest are stored in the DB as a backlog.
- Done: backlog persisted; chosen hypothesis is selected by deterministic scoring.

**Phase 3 exit:** accept/reject decisions are statistically defensible, multi-workload, and regression-aware.

---

## Phase 4 — Autonomous optimization

### 4.1 Hypothesis backlog and prioritisation
- Table `hypotheses` (id, project, experiment_id nullable, text, score, status `queued|tried|refuted|confirmed|
  stale`). After each accepted commit mark queued items `stale` and re-analyse (code changed); on rejection pick the
  next queued item without a fresh exploration.
- Done: loop consumes the backlog instead of calling the analyst every iteration.

### 4.2 Stopping criteria
- Config: `max_iterations`, `max_consecutive_rejections`, `min_cumulative_gain_pct`, `max_wall_time`,
  `max_agent_cost` (if reported). Analyst's `no_optimization` also stops the loop. Run summary printed at end.
- Done: the loop terminates for a reason that is logged and stored.

### 4.3 Knowledge base from past experiments
- `knowledge.py`: generates a compact summary (successful patterns, failed hypotheses with causes, known detection
  triggers such as "payload encryption") from DB; injected into analyst context. Persist to
  `<work_dir>/knowledge.md` so it is human-readable/editable; optional cross-project reuse via a shared file.
- Done: analyst stops proposing already-refuted ideas (verified by a test with a fake agent receiving the context).

### 4.4 Parallel candidate testing
- Run K candidates (distinct hypotheses from the backlog) concurrently, each in its own worktree
  (`concurrent.futures`; implementer calls are I/O bound).
- Measurement stays serial (or on dedicated oracle slots) to avoid noisy neighbours: build/test in parallel,
  oracle runs queued via a lock/semaphore (`oracle.max_parallel`, default 1).
- Choose the best accepted candidate by gain; rebase/skip the others (they were based on the old best). Rejected
  or non-chosen candidates stay as refs for history. Optionally try merging non-conflicting accepted patches
  and re-verify the combination as a new experiment.
- Done: K candidates per round; exactly one (or one verified merge) advances `best`.

### 4.5 Operational hardening
- Resume after crash: on startup mark `RUNNING` experiments as `FAILED(interrupted)`, clean stale worktrees.
- Sandboxing: agent/build run with restricted env, no credentials, per-step resource/time limits; worktrees
  outside the original repo (already true).
- Reporting: `report <project>` command producing markdown (timeline, cumulative gain chart data, accepted patches,
  refuted hypotheses).
- Done: killing the process mid-run and restarting continues cleanly.

---

## Suggested order and sizing

| # | Step | Size | Depends on |
|---|------|------|-----------|
| 1 | 2.1 hypothesis schema + retry | S | – |
| 2 | 2.2 prediction tracking | S | 2.1 |
| 3 | 2.3 analyst context | S | 2.2 |
| 4 | 3.1 repeated runs (+DB migration) | M | – |
| 5 | 3.3 statistical evaluation | M | 3.1 |
| 6 | 3.2 A/B interleaving | M | 3.1 |
| 7 | 2.5 reviewer | S | 2.1 |
| 8 | 3.4 multi-workload | M | 3.1, 3.3 |
| 9 | 2.4 MCP researcher | M | 2.1 |
| 10 | 3.5 ranking + 4.1 backlog | M | 2.1, 2.2 |
| 11 | 4.2 stopping criteria | S | – |
| 12 | 4.3 knowledge base | M | 2.2, 4.1 |
| 13 | 4.5 hardening/report | M | – |
| 14 | 4.4 parallel candidates | L | 3.x, 4.1 |

Statistics (Phase 3) is deliberately pulled ahead of the Phase 2 extras: noisy accept/reject decisions would
undermine everything the knowledge base and backlog learn from them.

## Open questions
- Oracle capabilities: can it run a benchmark without the profiler, run multiple workloads, and run two exes
  interleaved on one VM? (Determines 3.1/3.2/3.4 shape.)
- Is agent cost/token usage available from `opencode run --format json` for budgeting (4.2)?
- Parallel oracle slots available (multiple VMs) or strictly one (4.4)?
