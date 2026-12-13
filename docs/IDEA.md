# **1. The approach is reasonable — and it's a great use case for AI agents**

What you're describing is essentially an **autonomous performance optimization system**. The AI isn't just asked to make code faster. It has to work scientifically:

1. Observe actual performance.
2. Identify a bottleneck.
3. Formulate an explanation.
4. Propose a change based on that explanation.
5. Implement the change.
6. Experimentally verify whether the change worked.
7. Learn from the result and repeat.

I particularly like that you want to make the VM/oracle the primary source of truth. That's important because an AI can produce very convincing explanations for performance problems that don't actually exist.

I'd make one architectural decision early:

**The AI proposes optimizations. The oracle decides whether they are improvements.**

Don't let the AI decide that its own optimization was successful based on code inspection or its reasoning.

# **2. Resolving your step 8 question**

I think your intuition is right: the two operations should be conceptually separate.

There are actually two different types of profiling in your system:

- **Exploration:** Find out where the current version is slow.
- **Verification:** Determine whether a particular optimization improved performance.

These should be treated as different stages of an experiment.

Consider this example:

## **One optimization iteration**

1\. Exploration

**Current version: Commit A**

Run the software on the oracle. Get profiling information.

Result: Function `calculate_routes()` consumes 42% of CPU time.

2\. Analysis

**Hypothesis**

The function repeatedly recalculates distances that could be cached.

Expected result: Lower CPU time and fewer calculations.

3\. Implementation

**Create Commit B**

The coding agent implements caching, compiles the project and executes the relevant tests.

4\. Verification

**Run Commit B on the same oracle**

Compare its performance against Commit A.

Result: Runtime improved by 12%, correctness tests pass.

5\. Decision

**Accept Commit B**

It becomes the new best-known version.

The next exploration starts from Commit B.

The next iteration then looks like this:

```
Iteration 1:
  A -> Profile -> Hypothesis 1 -> Optimize -> B
  B -> Verify against A -> Accept B

Iteration 2:
  B -> Profile -> Hypothesis 2 -> Optimize -> C
  C -> Verify against B -> Reject C

Iteration 3:
  B -> Profile -> Hypothesis 3 -> Optimize -> D
  D -> Verify against B -> Accept D

Iteration 4:
  D -> Profile -> ...
```

Notice something important: **when an optimization fails, you don't move forward with the failed version.**

You return to the best-known version and try another hypothesis.

This solves the problem you described. Step 8 isn't the beginning of an unrelated iteration. It is the validation stage of the current iteration, and its results become the starting information for the next one if the candidate is accepted.

You also don't need to repeat a full exploration run immediately after verification. The verification measurements can serve as the new baseline measurements, provided they contain the profiling information you need.

# **3. Architecture I'd implement**

I would use Python as the central orchestrator and OpenCode as the coding/reasoning engine.

I would deliberately avoid making the AI itself responsible for managing the entire optimization loop. That should be deterministic Python code.

## **Python Orchestrator**

Controls the complete experiment lifecycle

**Experiment DB**

History, metrics, hypotheses

**Git Manager**

Commits, branches, worktrees

**Oracle Client**

Execution, profiling, comparison

**OpenCode Driver**

Analysis and implementation

**External integrations**

Oracle VM / profiling infrastructure

MCP servers / external information

Original software repository

I see six main components.

### **A. Python orchestrator**

This is the most important component.

It controls:

- Which commit is currently considered the best.
- When profiling should happen.
- Which information goes to the AI.
- Whether a hypothesis is sufficiently specific.
- When OpenCode should implement something.
- When the candidate is sent to the oracle.
- Whether the candidate is accepted or rejected.

Think of it as a state machine rather than an autonomous agent.

For example:

```
READY
  |
  v
BASELINE_MEASURED
  |
  v
HYPOTHESIS_CREATED
  |
  v
IMPLEMENTATION_STARTED
  |
  v
BUILD_AND_TEST
  |
  v
CANDIDATE_MEASURED
  |
  v
EVALUATION
  |
  +---- ACCEPTED ----> READY
  |
  +---- REJECTED ----> READY
```

Every transition is controlled by Python.

### **B. Oracle client**

Since your execution and profiling infrastructure already exists, I'd make a small Python interface around it.

Something like:

```
class Oracle:    def run(self, commit, benchmark_config):        ...    def compare(self, baseline, candidate, benchmark_config):        ...    def get_profile(self, run_id):        ...
```

The output should be structured data rather than just a text report.

For example:

```
{
  "runtime_ms": 1250,
  "cpu_time_ms": 980,
  "memory_peak_mb": 240,
  "allocations": 12000,
  "hotspots": [
    {
      "function": "calculate_routes",
      "cpu_percentage": 42.3,
      "calls": 15000
    },
    {
      "function": "parse_input",
      "cpu_percentage": 18.2,
      "calls": 1
    }
  ]
}
```

Naturally, the actual format depends on your profiler.

I'd preserve both the raw profiling data and a summarized version for the AI.

### **C. Context gathering through MCP**

Your step 4 is useful, but I'd make it optional and targeted.

For example, imagine the profiler reveals that a third-party database library consumes a lot of execution time.

The AI could use MCP to investigate:

- The library's documentation.
- Known performance issues.
- Recommended configuration.
- Related GitHub issues.
- The actual version used by the project.

This provides additional evidence before formulating a hypothesis.

One important distinction: **MCP is a source of information, not a source of truth about performance.** The oracle should always have the final say.

OpenCode supports local MCP servers through stdio and remote servers through Streamable HTTP, so you can expose your contextual integrations directly to the agents.&#x20;

[image](https://www.google.com/s2/favicons?domain=https://opencode.ai\&sz=32)

OpenCode+1



### **D. Analysis agent**

I'd have one specialized OpenCode agent responsible for understanding the profiling data and creating optimization hypotheses.

Its output should be structured.

For example:

```
{
  "bottleneck": "calculate_routes",
  "evidence": [
    "Consumes 42.3% of CPU time",
    "Called 15000 times",
    "Repeated distance calculations identified"
  ],
  "hypothesis": "Repeated distance calculations can be cached.",
  "proposed_change": "Introduce a cache for identical distance calculations.",
  "expected_effect": {
    "runtime": "decrease",
    "cpu_usage": "decrease",
    "memory": "slight increase"
  },
  "confidence": "medium",
  "risks": [
    "Cache invalidation",
    "Increased memory consumption"
  ],
  "verification": [
    "Compare runtime",
    "Compare allocation count",
    "Run existing correctness tests"
  ]
}
```

I would explicitly require the agent to explain:

1. What exactly is slow?
2. What evidence supports that?
3. Why is it slow?
4. What specific change should fix it?
5. What result would prove the hypothesis wrong?

That last question is particularly important.

You don't just want an AI that proposes optimizations. You want one that makes falsifiable predictions.

### **E. Implementation agent**

This is where OpenCode's coding capabilities come in.

I'd give it:

- The original source code.
- The hypothesis.
- The relevant profiling information.
- The expected change.
- The constraints and tests.

Its job is to implement the hypothesis, not independently invent another optimization strategy.

The implementation should happen in a separate Git worktree.

For example:

```
repository/
  original repository

worktrees/
  experiment-001/
  experiment-002/
  experiment-003/
```

Each experiment starts from the current best-known commit. This makes reverting failed changes very easy.

### **F. Evaluation component**

This should be ordinary Python, not an AI agent.

It compares the oracle results and applies predefined acceptance rules.

For example:

```
def should_accept(result):    if not result.correctness_passed:        return False    if not result.build_passed:        return False    if result.runtime_improvement_pct < 2.0:        return False    if result.memory_regression_pct > 10.0:        return False    return True
```

These thresholds are illustrative. You'd eventually want to account for measurement noise, but the principle is important:

The AI can recommend acceptance. The evaluation component makes the decision.

# **4. How I would organize the experiment history**

I would use SQLite initially.

You don't need a complicated database, but I would slightly extend your proposed table so that you can distinguish between the original software, each experiment, and each oracle run.

My suggested structure:

### **Main table:&#x20;**`experiments`

| Column                | Description                       |
| --------------------- | --------------------------------- |
| `id`                  | Experiment ID                     |
| `project_id`          | Software project                  |
| `iteration`           | Iteration number                  |
| `base_commit`         | Commit being optimized            |
| `candidate_commit`    | Resulting commit                  |
| `exploration_result`  | Initial profiling results         |
| `hypothesis`          | AI's explanation                  |
| `implementation`      | What was changed                  |
| `patch_reference`     | Location/hash of the diff         |
| `verification_result` | Oracle results after optimization |
| `decision`            | Accepted / rejected / failed      |
| `created_at`          | Timestamp                         |

### **Supporting table:&#x20;**`oracle_runs`

| Column              | Description                    |
| ------------------- | ------------------------------ |
| `id`                | Run ID                         |
| `experiment_id`     | Associated experiment          |
| `commit`            | Exact commit tested            |
| `run_type`          | Exploration / verification     |
| `benchmark_config`  | Exact benchmark configuration  |
| `metrics`           | Structured performance results |
| `environment`       | VM and environment information |
| `artifact_location` | Raw profiler output            |

Why separate these?

Because one experiment may require multiple oracle runs. For example, you may need to repeat a benchmark five times to determine whether a small improvement is real.

Also, you should preserve the actual artifacts, such as flamegraphs, profiling reports, logs and patches, outside the database. Store references to them in SQLite.

I'd also keep a `projects` table containing the repository URL, original commit and current best-known commit.

**One particularly useful addition:** record the parent commit of every candidate. This gives you a complete optimization history that you can reconstruct later.

# **5. Integrating OpenCode and Python**

I would not build a custom agent framework from scratch. OpenCode already provides most of the coding-agent functionality you need.

Its CLI has a non-interactive `opencode run` command intended for scripts and CI, including JSON output and the ability to select a specific agent.&#x20;

[image](https://www.google.com/s2/favicons?domain=https://opencode.ai\&sz=32)

OpenCode+1



This is particularly useful for your project.

For example, your Python code could invoke OpenCode like this:

```
import subprocessfrom pathlib import Pathdef run_agent(    repository: Path,    agent: str,    context_file: Path,    instruction: str,):    command = [        "opencode",        "run",        "--format", "json",        "--agent", agent,        "--file", str(context_file),        instruction,    ]    result = subprocess.run(        command,        cwd=repository,        capture_output=True,        text=True,        timeout=1800,        check=False,    )    if result.returncode != 0:        raise RuntimeError(            f"OpenCode failed: {result.stderr}"        )    return result.stdout
```

You can then have different agents for different jobs.

| Agent       | Responsibility                                  | Permissions                |
| ----------- | ----------------------------------------------- | -------------------------- |
| Analyst     | Analyze profiling data and formulate hypotheses | Read-only                  |
| Implementer | Implement the optimization                      | Read, edit, build and test |
| Reviewer    | Check whether implementation matches hypothesis | Read-only                  |

I'd start with only Analyst and Implementer. Add Reviewer when you notice that implementation quality needs additional independent checking.

OpenCode supports specialized agents and configurable permissions, which makes this separation practical.&#x20;

[image](https://www.google.com/s2/favicons?domain=https://opencode.ai\&sz=32)

OpenCode+1



**My recommendation:** Keep Python in charge of the workflow, and let OpenCode concentrate on understanding and modifying the software.

Don't give the AI unrestricted control over the entire experiment.

# **6. The actual Python optimization loop**

Here is approximately how I would implement the central orchestration.

```
def optimization_loop(project):    best_commit = project.best_commit    while True:        # 1. Explore current version        profile = oracle.run(            commit=best_commit,            benchmark_config=project.benchmark        )        # 2. Gather additional information        context = gather_context(            profile=profile,            project=project        )        # 3. Formulate hypothesis        hypothesis = analyze(            profile=profile,            context=context,            commit=best_commit        )        database.save_hypothesis(hypothesis)        # 4. Create isolated workspace        workspace = git.create_worktree(            base_commit=best_commit        )        # 5. Implement hypothesis        implementation = implement(            workspace=workspace,            hypothesis=hypothesis
```

This is intentionally straightforward.

You can later add:

- Retry mechanisms.
- Multiple hypotheses.
- More sophisticated evaluation.
- AI-generated benchmark scenarios.
- Parallel experiments.

But I wouldn't add these initially.

# **7. A few important things I'd implement from the beginning**

There are some experimental-design issues worth considering.

### **A. Make performance measurements statistically meaningful**

Imagine the original version takes 1,000 ms and the optimized version takes 995 ms.

Is that actually an improvement?

Maybe not. It could just be measurement noise.

I'd start with several repetitions of the same benchmark, using the same VM configuration, inputs and software environment.

Compare medians and, preferably, confidence intervals. An A/B/A/B execution order can also help reduce bias from changing machine conditions.

Also, distinguish between:

- Profiling runs, used to understand where time is spent.
- Benchmark runs, used to measure actual performance.

Profilers can introduce overhead, so don't necessarily use instrumented runtime as your final performance metric.

### **B. Only one hypothesis per experiment**

This is extremely important.

Suppose an agent changes:

- A caching mechanism.
- An algorithm.
- A memory allocation strategy.
- A threading implementation.

And performance improves by 15%.

What caused the improvement?

You don't know.

I'd enforce one primary optimization hypothesis per experiment. This makes the results useful for future experiments too.

### **C. Keep the original software safe**

Never directly modify your original repository.

I'd use:

- Git worktrees for individual candidates.
- Isolated build environments.
- Disposable VM executions.
- No access to production credentials.
- Resource and execution-time limits.

Remember that open-source code should still be treated as potentially untrusted code.

### **D. Keep the best-known version, not just the latest version**

This sounds obvious, but it matters.

Maintain two separate concepts:

`current_experiment`: The version currently being modified.

`best_known_commit`: The best version that has passed your acceptance criteria.

The latter should never be overwritten by an unsuccessful experiment.

# **8. What I'd build first (MVP)**

I'd resist the temptation to build a sophisticated multi-agent system immediately.

Instead, I'd build this in four stages.

**Phase 1 — Basic optimization loop**

Start here

Goal: Prove that the complete cycle works.

- Python orchestration.
- Git worktree management.
- Oracle integration.
- SQLite experiment history.
- One OpenCode analyst.
- One OpenCode implementer.
- Automatic compilation and verification.

**Phase 2 — Better analysis**

- MCP context gathering.
- Structured hypotheses.
- Evidence-based analysis.
- Explicit predictions and falsification criteria.
- Independent code review.

**Phase 3 — Better experimentation**

- Repeated benchmark runs.
- Statistical comparisons.
- Multiple benchmark workloads.
- Regression detection.
- Ranking optimization hypotheses.

**Phase 4 — Autonomous optimization**

- Multiple candidate hypotheses.
- Experiment prioritization.
- More sophisticated agent coordination.
- Potentially parallel candidate testing.
- Learning from previous successful and unsuccessful experiments.

# **9. One additional idea: Make the system learn from its own experiments**

This is something I'd particularly like to explore in your architecture.

Your experiment database shouldn't just be a historical log.

It could become an important information source for subsequent AI decisions.

For example:

**Experiment 001**

Hypothesis: Caching database queries will improve performance.

Result: 12% improvement.

**Experiment 002**

Hypothesis: Introducing multithreading will improve performance.

Result: 4% regression due to synchronization overhead.

**Experiment 003**

Hypothesis: Reducing object allocations will improve performance.

Result: 18% improvement.

When the next iteration starts, the Analyst receives not only the latest profiling information but also a summary of previous experiments.

It might learn that this software is allocation-bound rather than CPU-algorithm-bound.

This is where the system starts becoming more interesting than a simple AI coding agent.

I'd eventually have it build an optimization knowledge base containing:

- Previously attempted optimizations.
- Successful optimization patterns.
- Failed hypotheses.
- Known architectural bottlenecks.
- Performance characteristics of individual components.

This also prevents the AI from repeatedly attempting the same unsuccessful optimization.

# **My final recommendation**

I'd build this as a **Python-controlled, oracle-driven experimental framework with OpenCode as the reasoning and implementation engine**.

The most important design principle is this:

# **Measure → Hypothesize → Change → Measure → Decide**

Every optimization is an experiment with:

- An explicit hypothesis.
- A reproducible implementation.
- An objective measurement.
- An acceptance or rejection decision.
- A persistent record of what was learned.

One final architectural thought: don't make the system optimize for the sake of making changes. Give it permission to conclude that the current implementation is already good enough, or that no promising optimization can currently be justified by the available evidence.

That makes it a much more useful experimental system.

**A good next step would be to implement the Python orchestrator, SQLite schema, Oracle interface and OpenCode driver first, with a single real open-source project as the test case.** Once that works end-to-end, adding MCP and more intelligent hypothesis generation becomes much easier.