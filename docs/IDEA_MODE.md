# Independent mode phases from the final `run` result

**Goal:** find the fastest verified **(source commit, option)** for each named mode type independently. Keep the [original rule](IDEA.md): agents propose optimizations; the oracle measures them; Python decides. Unlike [PLAN.md](PLAN.md) §3.4, this compares alternative configurations, not multiple required workloads.

## 1. Select one phase explicitly

Proposed CLI, with three separate invocations:

```powershell
python -m mutagen_ice.cli run SimpleTestApp
python -m mutagen_ice.cli --mode mode_search SimpleTestApp
python -m mutagen_ice.cli --mode mode_kernel SimpleTestApp
```

In `cli.py`, dispatch `--mode <type> <project>` to a new `mode_search.py` coordinator instead of the ordinary `run` command. Reject mixed selectors and unknown types. `run` never launches a mode automatically. Either mode phase can run first, alone or repeatedly.

A **type** selects the question to test; its **options** are the alternatives. Proposed project configuration:

```json
{
  "mode_types": {
    "mode_search": {
      "apply_at": "oracle",
      "options": ["linkedlist", "array"],
      "iterations_per_option": 5,
      "final_rounds": 5
    },
    "mode_kernel": {
      "apply_at": "build",
      "options": ["compile_flags_1", "compile_flags_2"],
      "iterations_per_option": 5,
      "final_rounds": 5
    }
  }
}
```

- `config.py`: validate nonempty unique IDs within each type, supported application stages and positive budgets. New types using existing stages require configuration only. Projects without `mode_types` retain ordinary `run` behavior.
- Pass `{mode_type}` and `{mode_option}` to the selected harness. The oracle harness selects and confirms the server setting and resets session state. The build harness maps each preset ID to fixed compiler flags and records effective flags. Use clean, option-specific builds. Apply the selected option consistently during baseline, exploration, verification and finals. Agents may optimize source, not change the selected settings.
- Pin a replayable dataset or equivalent fixed jobs. Require matching workload ID, completed work and correctness evidence alongside `runtime_ms`. Reject mismatched runs; do not rank incomparable workloads.

## 2. Freeze the seed and measure the selected type

On successful completion of `run`, persist an immutable result ID with the final accepted best commit **S**, original build and server settings, and workload identity. Never use the last attempted commit or a mode winner. Each `--mode` invocation pins the latest completed `run` result at startup; fail clearly if none exists. Only a new completed `run` can establish a new seed for future phases.

| Phase | Starts from | Varies | Held at `run` settings |
|---|---|---|---|
| `mode_search` | S | `linkedlist`, `array` | Compiler flags |
| `mode_kernel` | S | `compile_flags_1`, `compile_flags_2` | Server search option |

Measure the untouched `run` configuration on S as the control. Then build, test and measure S for **every option of the selected type** before editing source. Reuse the control baseline if an option is identical. A failed baseline is not a slow score: allow retry and mark the phase incomplete until all baselines are valid. Never combine types, test their Cartesian product or feed one winner into another phase.

## 3. Reuse Phase 1 independently per option

Extract the single-experiment operation in `orchestrator.py` so its caller supplies the local best, measurement context and history scope. Use `gitmgr.py` worktrees and existing experiment refs. Run serially initially.

1. Initialize each option's local best to S. Profile with that option active. Give both agents the type, option and workload constraints; give the analyst only this option's history within this invocation.
2. Implement one hypothesis in a clean worktree from the local best. Build and test as in Phase 1. Compare with that local best under identical settings using the acceptance thresholds and guards in `evaluation.py`.
3. Acceptance advances only this option's best. Rejection or failure retains it. Count each attempt against the option's budget. On budget exhaustion or `no_optimization`, continue to the next option.
4. Never prune a slow starter. An option with no accepted changes still enters the final with S.

Example for `mode_search` (illustrative runtimes, lower is better):

| Option | S baseline | Local finalist | Final median |
|---|---:|---|---:|
| `linkedlist` (original) | 100 ms | A | 95 ms |
| `array` | 120 ms | B | 70 ms |

`array` wins despite starting slower. Both `mode_kernel` presets still start from S with `linkedlist`, not B with `array`.

## 4. Verify and publish the result

- Rebuild and test the finalists and control. Deduplicate identical pairs, not identical commits. Remeasure each pair once per round on the same oracle, rotating the starting order. Use the same warmup policy and exclude profiling overhead. Persist every sample.
- Require complete valid rounds, correctness and existing resource guards. Rank by median `runtime_ms`. For exact ties prefer the control, then configured order. Retain the control unless the fastest pair clears the configured minimum improvement against its fresh median. Flag close results for repeat testing; medians alone do not establish statistical confidence. Reuse [PLAN.md](PLAN.md) §3.1–3.3 when available.
- Report each option's baseline, best commit, attempts, stop reason, final samples and median. Show gains over its own baseline and the fresh control. Rank only within the selected type.
- Persist the winning commit and effective settings together under the pinned `run` result, mode type and invocation ID. An option can win without source changes. Never overwrite the ordinary project best, defaults or another phase's result. Incomplete phases record the failure, not a winner.

## 5. Implementation order and acceptance tests

1. **CLI and config:** test both example invocations, unknown types, mixed selectors, invalid options, missing seed and unchanged Phase 1 commands.
2. **Persistence:** in `db.py`, store completed `run` snapshots, phase invocations and per-option progress. Scope experiments, oracle samples, artifacts and `history` by invocation and option. Record measurement stage and round. Keep legacy rows readable.
3. **Harnesses:** use fake build and oracle commands to verify only the selected setting varies. Reject ignored switches, stale binaries, unequal work and missing correctness evidence.
4. **Optimization:** verify all baselines precede edits, every option starts at S, rejection rolls back locally and early stopping does not skip the next option. Test a slower starter winning, an option-only win, noisy samples, no improvement and interrupted finals.
5. **Independence:** run both types in either order and repeat one. Verify all four options start at S, results remain separate and the project best is untouched. Complete a new `run` and verify future phases use its snapshot without changing historical results.

**Exit criterion:** each `--mode` command evaluates only its named type and records a reproducible winner or reason to retain the control, independently of every other mode phase.
