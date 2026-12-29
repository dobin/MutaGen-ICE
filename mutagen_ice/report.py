from __future__ import annotations

import json
import shutil
import textwrap
from pathlib import Path
from typing import Any, Sequence

# (header, preferred width). Widths are scaled down to fit the terminal.
_COLUMNS: tuple[tuple[str, int], ...] = (
    ("iter", 4),
    ("detection", 30),
    ("detection trigger", 32),
    ("hypothesis", 42),
    ("implementation", 32),
    ("verification", 32),
)


def _load(value: Any) -> Any:
    """JSON columns are stored as text; accept text or already-decoded values."""
    if isinstance(value, str):
        try:
            return json.loads(value)
        except (TypeError, ValueError):
            return value
    return value


def _one_line(value: Any, limit: int | None = None) -> str:
    text = " ".join(str(value).split())
    if limit is not None and len(text) > limit:
        text = text[: limit - 3].rstrip() + "..."
    return text


def _alerts(metrics: dict) -> list[dict]:
    return [a for a in (metrics.get("alerts") or []) if isinstance(a, dict)]


def detection_summary(metrics: Any) -> str:
    """Compact one-line description of a DetonatorAgent result."""
    metrics = _load(metrics)
    if not isinstance(metrics, dict):
        return "-"
    if metrics.get("error"):
        return f"error: {_one_line(metrics['error'])}"

    alerts = _alerts(metrics)
    count = metrics.get("alert_count")
    if count is None:
        count = len(alerts)
    text = f"detected={metrics.get('detected')}, {count} alert(s)"
    titles = []
    for alert in alerts:
        title = alert.get("title") or alert.get("category") or alert.get("source")
        if not title:
            continue
        threat = alert.get("threat")
        family = threat.get("family") if isinstance(threat, dict) else None
        label = f"{title} ({family})" if family and family not in str(title) else str(title)
        if label not in titles:
            titles.append(label)
    if titles:
        text += ": " + ", ".join(titles)
    return text


def _hypothesis(experiment: dict) -> dict | None:
    value = _load(experiment.get("hypothesis"))
    return value if isinstance(value, dict) else None


def detection_string(metrics: Any) -> str:
    """Alert title(s) from a DetonatorAgent result, e.g. the Defender threat name."""
    metrics = _load(metrics)
    if not isinstance(metrics, dict):
        return "-"
    if metrics.get("error"):
        return f"error: {_one_line(metrics['error'])}"
    titles: list[str] = []
    for alert in _alerts(metrics):
        title = alert.get("title") or alert.get("category") or alert.get("source")
        if title and str(title) not in titles:
            titles.append(str(title))
    return ", ".join(titles) if titles else "-"


def _detection_trigger_cell(experiment: dict) -> str:
    hyp = _hypothesis(experiment)
    if not hyp:
        return "-"
    return _one_line(hyp.get("detection_trigger") or "-", limit=200)


def _hypothesis_cell(experiment: dict) -> str:
    hyp = _hypothesis(experiment)
    if not hyp:
        return "-"
    if hyp.get("no_optimization"):
        return "no optimization: " + _one_line(hyp.get("reason", ""), limit=240)
    return _one_line(hyp.get("hypothesis") or "-", limit=280)


def _implementation_cell(experiment: dict) -> str:
    return _one_line(experiment.get("implementation") or "-", limit=160)


def _verification_cell(experiment: dict) -> str:
    decision = str(experiment.get("decision") or experiment.get("state") or "?").upper()
    reason = _one_line(experiment.get("decision_reason") or "")
    lines = [f"{decision}: {reason}" if reason else decision]

    verification = _load(experiment.get("verification_result"))
    if isinstance(verification, dict):
        lines.append("candidate: " + detection_summary(verification.get("candidate")))
        functionality = verification.get("functionality")
        if isinstance(functionality, dict):
            state = "OK" if functionality.get("ok") else "FAILED"
            lines.append(f"functionality: {state}: {_one_line(functionality.get('reason', ''))}")
        if verification.get("build_output"):
            lines.append("build failed")
        if verification.get("test_output"):
            lines.append("tests failed")
    else:
        lines.append("candidate: -")
    return "\n".join(lines)


def _fit_widths(widths: Sequence[int]) -> list[int]:
    """Scale preferred widths down so the table fits the terminal."""
    columns = len(widths)
    terminals = shutil.get_terminal_size(fallback=(170, 24)).columns
    available = max(terminals - 3 * (columns - 1), 40)
    total = sum(widths)
    if total <= available:
        return list(widths)
    scale = available / total
    return [max(8, int(w * scale)) for w in widths]


def _wrap(text: str, width: int) -> list[str]:
    lines: list[str] = []
    for paragraph in str(text).split("\n"):
        paragraph = " ".join(paragraph.split())
        if not paragraph:
            lines.append("")
            continue
        lines.extend(
            textwrap.wrap(paragraph, width=width, break_long_words=True, break_on_hyphens=False)
            or [""]
        )
    return lines or [""]


def format_table(
    headers: Sequence[str],
    rows: Sequence[Sequence[Any]],
    widths: Sequence[int],
) -> str:
    widths = _fit_widths(widths)
    wrapped = [
        [_wrap("" if cell is None else cell, width) for cell, width in zip(row, widths)]
        for row in rows
    ]

    separator = " | "
    header_cells = [_wrap(header, width) for header, width in zip(headers, widths)]
    out = []
    for i in range(max(len(cell) for cell in header_cells)):
        out.append(
            separator.join(
                (header_cells[col][i] if i < len(header_cells[col]) else "").ljust(widths[col])
                for col in range(len(widths))
            ).rstrip()
        )
    out.append("-+-".join("-" * width for width in widths))
    for cells in wrapped:
        height = max(len(cell) for cell in cells)
        for i in range(height):
            out.append(
                separator.join(
                    (cells[col][i] if i < len(cells[col]) else "").ljust(widths[col])
                    for col in range(len(widths))
                ).rstrip()
            )
        out.append("")
    if out[-1] == "":
        out.pop()
    return "\n".join(out)


def format_experiments_table(experiments: Sequence[dict]) -> str:
    """Overview table: baseline detection -> hypothesis -> candidate verification."""
    if not experiments:
        return "no experiments yet"
    rows = [
        [
            str(experiment.get("iteration")),
            detection_summary(experiment.get("exploration_result")),
            _detection_trigger_cell(experiment),
            _hypothesis_cell(experiment),
            _implementation_cell(experiment),
            _verification_cell(experiment),
        ]
        for experiment in experiments
    ]
    return format_table([header for header, _ in _COLUMNS], rows, [width for _, width in _COLUMNS])


# --- Markdown export -------------------------------------------------------


def _md_cell(value: Any) -> str:
    """Make a value safe for a single markdown table cell."""
    return _one_line(value).replace("|", "\\|") or "-"


def _fenced(text: Any, language: str = "") -> list[str]:
    body = str(text).rstrip("\n")
    fence = "```"
    while fence in body:
        fence += "`"
    return [f"{fence}{language}", body, fence]


def _render_value_lines(name: str, value: Any, indent: int = 0) -> list[str]:
    """Render a hypothesis field as markdown, preserving arbitrary JSON values."""
    pad = " " * indent
    label = str(name).replace("_", " ")
    if isinstance(value, dict):
        lines = [f"{pad}- **{label}:**"]
        for key, item in value.items():
            lines.extend(_render_value_lines(key, item, indent + 2))
        return lines
    if isinstance(value, list):
        if not value:
            return [f"{pad}- **{label}:** (none)"]
        lines = [f"{pad}- **{label}:**"]
        for item in value:
            if isinstance(item, (dict, list)):
                lines.append(f"{pad}  - ```json")
                lines.extend(f"{pad}    {line}" for line in json.dumps(item, indent=2, default=str).splitlines())
                lines.append(f"{pad}    ```")
            else:
                lines.append(f"{pad}  - {_one_line(item)}")
        return lines
    text = "" if value is None else str(value)
    if "\n" in text:
        lines = [f"{pad}- **{label}:**", ""]
        lines.extend(_fenced(text))
        lines.append("")
        return lines
    return [f"{pad}- **{label}:** {text or '-'}"]


def _render_metrics(metrics: Any) -> list[str]:
    """Render oracle metrics (detection summary, alerts, key fields, raw JSON)."""
    metrics = _load(metrics)
    if not isinstance(metrics, dict):
        return [f"- {_one_line(metrics) if metrics else 'no result recorded'}"]
    lines = [f"- **Summary:** {detection_summary(metrics)}"]
    for key, label in (
        ("status", "Status"),
        ("detected", "Detected"),
        ("alert_count", "Alerts"),
        ("detectionStage", "Detection stage"),
        ("runtime", "Runtime"),
        ("detectionEvidence", "Detection evidence"),
        ("executionStarted", "Execution started"),
        ("message", "Message"),
        ("error", "Error"),
    ):
        if metrics.get(key) is not None:
            lines.append(f"- **{label}:** {_one_line(metrics[key])}")
    alerts = _alerts(metrics)
    if alerts:
        lines.append("- **Alert details:**")
        for alert in alerts:
            title = alert.get("title") or alert.get("category") or alert.get("source") or "alert"
            bits = []
            for key, label in (
                ("severity", "severity"),
                ("category", "category"),
                ("source", "source"),
                ("detectionSource", "detection source"),
                ("detectedAt", "detected at"),
            ):
                if alert.get(key):
                    bits.append(f"{label}: {_one_line(alert[key])}")
            threat = alert.get("threat")
            if isinstance(threat, dict):
                family = threat.get("family")
                name = threat.get("name")
                if family or name:
                    bits.append(f"threat: {_one_line(' / '.join(x for x in (name, family) if x))}")
            lines.append(f"  - **{_one_line(title)}**" + (f" — {', '.join(bits)}" if bits else ""))
    return lines


def _render_functionality(result: Any) -> list[str]:
    result = _load(result)
    if not isinstance(result, dict):
        return ["- no functionality check recorded"]
    lines = [
        f"- **Result:** {'OK' if result.get('ok') else 'FAILED'} — {_one_line(result.get('reason') or '-')}",
        f"- **Executed:** {result.get('executed')}",
    ]
    if result.get("callback") is not None:
        lines.append(f"- **Callback received:** {result.get('callback')}")
    info = result.get("callback_info")
    if isinstance(info, dict):
        fields = ", ".join(
            f"{k}={_one_line(info[k])}"
            for k in ("id", "name", "computer", "username", "process", "pid", "listener")
            if info.get(k) not in (None, "")
        )
        if fields:
            lines.append(f"- **Callback:** {fields}")
    if result.get("raw_path"):
        lines.append(f"- **Raw output:** `{result['raw_path']}`")
    return lines


def _render_hypothesis(hypothesis: Any) -> list[str]:
    hypothesis = _load(hypothesis)
    if not hypothesis:
        return ["No hypothesis recorded."]
    if not isinstance(hypothesis, dict):
        return [str(hypothesis)]
    if hypothesis.get("no_optimization"):
        return [f"**No optimization proposed:** {_one_line(hypothesis.get('reason') or '-')}"]
    ordered = (
        "detection_trigger",
        "hypothesis",
        "evidence",
        "why_detected",
        "proposed_change",
        "expected_effect",
        "confidence",
        "risks",
        "falsification",
    )
    lines: list[str] = []
    for key in ordered:
        if key in hypothesis and hypothesis[key] not in (None, "", []):
            lines.extend(_render_value_lines(key, hypothesis[key]))
    for key, value in hypothesis.items():
        if key in ordered or key == "no_optimization":
            continue
        lines.extend(_render_value_lines(key, value))
    return lines or ["No hypothesis recorded."]


def _render_patch(patch_reference: Any) -> list[str]:
    if not patch_reference:
        return []
    lines = [f"- **Patch reference:** `{patch_reference}`"]
    try:
        path = Path(str(patch_reference))
        if path.is_file():
            lines.extend(["", "<details><summary>Candidate patch</summary>", ""])
            lines.extend(_fenced(path.read_text(encoding="utf-8", errors="replace"), "diff"))
            lines.extend(["", "</details>"])
    except OSError:
        pass
    return lines


def _render_oracle_runs(runs: Sequence[dict]) -> list[str]:
    if not runs:
        return []
    lines = ["### Oracle runs", ""]
    for run in runs:
        lines.append(
            f"#### {run.get('run_type') or 'run'} — `{_short_sha(run.get('commit_sha'))}`"
        )
        lines.append("")
        if run.get("created_at"):
            lines.append(f"- **Recorded:** {run['created_at']}")
        if run.get("artifact_location"):
            lines.append(f"- **Raw output:** `{run['artifact_location']}`")
        environment = _load(run.get("environment"))
        if environment:
            lines.append(
                "- **Environment:** `" + _one_line(json.dumps(environment, default=str)) + "`"
            )
        lines.append("")
        lines.extend(_render_metrics(run.get("metrics")))
        lines.append("")
    return lines


def _short_sha(commit: Any) -> str:
    return str(commit)[:12] if commit else "-"


def _render_scenario_step(step: Any) -> list[str]:
    step = _load(step)
    if not isinstance(step, dict):
        return [f"- {_one_line(step)}"]
    state = "OK" if step.get("ok") else "FAILED"
    lines = [f"- **`{_one_line(step.get('command') or '-')}`** — {state}"]
    if step.get("reason"):
        lines.append(f"  - Reason: {_one_line(step['reason'])}")
    return lines


def _render_scenario_result(result: Any) -> list[str]:
    result = _load(result)
    if not isinstance(result, dict):
        return []
    state = "PASS" if result.get("ok") else "FAIL"
    lines = [f"#### Scenario: {result.get('name') or '-'} — {state}", ""]
    lines.append(f"- **Reason:** {_one_line(result.get('reason') or '-')}")
    if result.get("execution_ok") is not None:
        lines.append(f"- **Commands executed:** {result.get('execution_ok')}")
    if result.get("detected") is not None:
        lines.append(
            f"- **EDR detection:** detected={result.get('detected')}, "
            f"{result.get('alert_count', len(result.get('alerts') or []))} alert(s)"
        )
    if result.get("undetected") is not None:
        lines.append(f"- **Undetected:** {result.get('undetected')}")
    if result.get("duration_s") is not None:
        lines.append(f"- **Duration:** {float(result['duration_s']):.2f}s")
    if result.get("raw_path"):
        lines.append(f"- **Result artifact:** `{result['raw_path']}`")
    alerts = _alerts(result)
    if alerts:
        lines.append("- **Alert details:**")
        for alert in alerts:
            title = alert.get("title") or alert.get("category") or alert.get("source") or "alert"
            bits = []
            for key, label in (
                ("severity", "severity"),
                ("category", "category"),
                ("source", "source"),
                ("detectionSource", "detection source"),
                ("detectedAt", "detected at"),
            ):
                if alert.get(key):
                    bits.append(f"{label}: {_one_line(alert[key])}")
            lines.append(f"  - **{_one_line(title)}**" + (f" — {', '.join(bits)}" if bits else ""))
    steps = result.get("steps") or []
    if steps:
        lines.extend(["", "**Commands:**", ""])
        for step in steps:
            lines.extend(_render_scenario_step(step))
    lines.append("")
    return lines


def _overview_table_lines(experiments: Sequence[dict]) -> list[str]:
    lines = [
        "| Iter | Defender detection string | Trigger | Hypothesis | Reason |",
        "| --- | --- | --- | --- | --- |",
    ]
    for exp in experiments:
        lines.append(
            "| "
            + " | ".join(
                [
                    _md_cell(exp.get("iteration")),
                    _md_cell(detection_string(exp.get("exploration_result"))),
                    _md_cell(_detection_trigger_cell(exp)),
                    _md_cell(_hypothesis_cell(exp)),
                    _md_cell(exp.get("decision_reason") or "-"),
                ]
            )
            + " |"
        )
    return lines


def _render_experiment_details(
    exp: dict, runs: Sequence[dict] | None = None, *, level: int = 2
) -> list[str]:
    heading = "#" * level
    phase = "#" * (level + 1)
    decision = str(exp.get("decision") or exp.get("state") or "pending").upper()
    lines = [f"{heading} Experiment {exp.get('iteration')} — {decision}", ""]
    lines.append(f"- **Created:** {exp.get('created_at') or '-'}")
    lines.append(f"- **State:** {exp.get('state') or '-'}")
    lines.append(f"- **Base commit:** `{exp.get('base_commit') or '-'}`")
    lines.append(f"- **Candidate commit:** `{exp.get('candidate_commit') or '-'}`")
    lines.append(f"- **Decision:** {exp.get('decision') or '-'}")
    lines.append(f"- **Decision reason:** {_one_line(exp.get('decision_reason') or '-')}")
    lines.append("")

    lines.extend([f"{phase} Phase 1 — Exploration (baseline detection)", ""])
    if exp.get("exploration_result"):
        lines.extend(_render_metrics(exp.get("exploration_result")))
    else:
        lines.append("No baseline result recorded.")
    lines.append("")

    lines.extend([f"{phase} Phase 2 — Analysis (hypothesis)", ""])
    lines.extend(_render_hypothesis(exp.get("hypothesis")))
    lines.append("")

    lines.extend([f"{phase} Phase 3 — Implementation", ""])
    implementation = str(exp.get("implementation") or "").strip()
    if implementation:
        lines.append(implementation)
    else:
        lines.append("No implementation recorded.")
    patch_lines = _render_patch(exp.get("patch_reference"))
    if patch_lines:
        lines.append("")
        lines.extend(patch_lines)
    lines.append("")

    lines.extend([f"{phase} Phase 4 — Build, functionality and verification", ""])
    verification = _load(exp.get("verification_result"))
    functionality = _load(exp.get("functionality_result"))
    if isinstance(functionality, dict) and functionality:
        for side in ("baseline", "candidate"):
            if functionality.get(side):
                lines.extend([f"**{side.capitalize()} functionality check:**", ""])
                lines.extend(_render_functionality(functionality[side]))
                lines.append("")
    if isinstance(verification, dict):
        if verification.get("comparison"):
            comp = verification["comparison"]
            accepted = comp.get("accepted")
            lines.append(
                f"- **Comparison:** {'accepted' if accepted else 'rejected'} — "
                f"{_one_line(comp.get('reason') or '-')}"
            )
        candidate_func = verification.get("functionality")
        if candidate_func:
            lines.extend(["", "**Candidate functionality check:**", ""])
            lines.extend(_render_functionality(candidate_func))
        if verification.get("build_output"):
            lines.extend(["", "**Build failed:**", ""])
            lines.extend(_fenced(verification["build_output"], "text"))
        if verification.get("test_output"):
            lines.extend(["", "**Tests failed:**", ""])
            lines.extend(_fenced(verification["test_output"], "text"))
        if verification.get("candidate") is not None:
            lines.extend(["", "**Candidate detection:**", ""])
            lines.extend(_render_metrics(verification.get("candidate")))
    else:
        lines.append("No verification recorded.")
    lines.append("")

    lines.extend([f"{phase} Phase 5 — Decision", ""])
    lines.append(f"- **Final state:** {exp.get('state') or '-'}")
    lines.append(f"- **Decision:** {exp.get('decision') or '-'}")
    lines.append(f"- **Reason:** {_one_line(exp.get('decision_reason') or '-')}")
    lines.append("")

    if runs:
        lines.extend(_render_oracle_runs(runs))
        lines.append("")
    return lines


def _scenario_experiment_links(
    scenario_runs: Sequence[dict], experiments: Sequence[dict]
) -> dict[int, list[dict]]:
    """Map each scenario run to the optimization experiments it recorded."""
    by_id = {str(exp.get("id")): exp for exp in experiments if exp.get("id") is not None}
    assigned: set[str] = set()
    links: dict[int, list[dict]] = {}
    for index, run in enumerate(scenario_runs):
        summary = _load(run.get("summary"))
        if not isinstance(summary, dict):
            summary = {}
        raw_ids = summary.get("experiment_ids")
        if raw_ids is None:
            raw_ids = run.get("experiment_ids") or []
        linked = []
        for exp_id in raw_ids:
            key = str(exp_id)
            exp = by_id.get(key)
            if exp is not None and key not in assigned:
                linked.append(exp)
                assigned.add(key)
        links[index] = linked
    return links


def _scenario_run_scenarios(run: dict) -> list[dict]:
    summary = _load(run.get("summary"))
    if not isinstance(summary, dict):
        summary = {}
    scenarios = summary.get("scenarios")
    if not scenarios:
        scenarios = run.get("results") or []
    results = []
    for result in scenarios:
        result = _load(result)
        if isinstance(result, dict) and result.get("ok"):
            results.append(result)
    return results


def _reportable_scenario_runs(scenario_runs: Sequence[dict]) -> list[dict]:
    return [run for run in scenario_runs if _scenario_run_scenarios(run)]


def format_scenarios_markdown(
    scenario_runs: Sequence[dict],
    experiments: Sequence[dict] = (),
    oracle_runs: dict[int, list[dict]] | None = None,
) -> str:
    """Human-readable Markdown report of recorded C2 scenario runs."""
    scenario_runs = _reportable_scenario_runs(scenario_runs)
    if not scenario_runs:
        return ""
    oracle_runs = oracle_runs or {}
    links = _scenario_experiment_links(scenario_runs, experiments)
    lines = ["## C2 scenario runs", ""]
    for run_index, run in enumerate(scenario_runs):
        summary = _load(run.get("summary"))
        if not isinstance(summary, dict):
            summary = {}
        run_id = run.get("id", summary.get("scenario_run_id", "?"))
        status = summary.get("status") or run.get("status") or "-"
        lines.extend([f"### Scenario run {run_id} — {status}", ""])
        commit = run.get("commit_sha") or summary.get("commit")
        if commit:
            lines.append(f"- **Commit:** `{commit}`")
        if summary.get("seed_commit") and summary.get("seed_commit") != commit:
            lines.append(f"- **Seed commit:** `{summary['seed_commit']}`")
        if run.get("run_snapshot_id") is not None or summary.get("snapshot_id") is not None:
            lines.append(
                f"- **Snapshot:** {run.get('run_snapshot_id', summary.get('snapshot_id'))}"
            )
        if run.get("created_at"):
            lines.append(f"- **Started:** {run['created_at']}")
        if run.get("completed_at"):
            lines.append(f"- **Completed:** {run['completed_at']}")
        if summary.get("detected") is not None:
            lines.append(
                f"- **EDR detection:** detected={summary.get('detected')}, "
                f"{summary.get('alert_count', len(summary.get('alerts') or []))} alert(s)"
            )
        if summary.get("undetected") is not None:
            lines.append(f"- **Undetected:** {summary.get('undetected')}")
        if summary.get("error"):
            lines.append(f"- **Error:** {_one_line(summary['error'])}")
        if summary.get("detonation_artifact"):
            lines.append(f"- **Detonation artifact:** `{summary['detonation_artifact']}`")
        lines.append("")
        detonation = summary.get("detonation")
        if isinstance(detonation, dict):
            lines.extend(["**Detonation metrics:**", ""])
            lines.extend(_render_metrics(detonation))
            lines.append("")
        linked = links.get(run_index, [])
        if linked:
            lines.extend(["#### Bypass attempts", ""])
            lines.extend(_overview_table_lines(linked))
            lines.append("")
        for result in _scenario_run_scenarios(run):
            lines.extend(_render_scenario_result(result))
        for exp in linked:
            runs = oracle_runs.get(exp.get("id"))
            lines.extend(_render_experiment_details(exp, runs, level=4))
    return "\n".join(lines).rstrip() + "\n"


def format_experiments_markdown(
    project_id: str,
    project: dict | None = None,
    experiments: Sequence[dict] = (),
    oracle_runs: dict[int, list[dict]] | None = None,
    scenario_runs: Sequence[dict] = (),
) -> str:
    """Full human-readable Markdown report of every experiment and its phases."""
    oracle_runs = oracle_runs or {}
    lines = [f"# Mutagen-ICE experiment history: {project_id}", ""]
    if project:
        lines.extend(
            [
                f"- **Project:** `{project.get('id', project_id)}`",
                f"- **Repository:** `{project.get('repo_path', '-')}`",
                f"- **Original commit:** `{project.get('original_commit', '-')}`",
                f"- **Best commit:** `{project.get('best_commit', '-')}`",
            ]
        )
        if project.get("updated_at"):
            lines.append(f"- **Last updated:** {project['updated_at']}")
        lines.append("")

    links = _scenario_experiment_links(_reportable_scenario_runs(scenario_runs), experiments)
    scenario_experiment_ids = {
        str(exp.get("id"))
        for linked in links.values()
        for exp in linked
    }
    run_experiments = [
        exp
        for exp in experiments
        if str(exp.get("id")) not in scenario_experiment_ids
    ]

    if not run_experiments:
        lines.append("No experiments recorded yet.")
        lines.append("")
    else:
        lines.extend(["## Overview", ""])
        lines.extend(_overview_table_lines(run_experiments))
        lines.append("")
        for exp in run_experiments:
            runs = oracle_runs.get(exp.get("id")) if exp.get("id") is not None else None
            lines.extend(_render_experiment_details(exp, runs, level=2))

    scenario_md = format_scenarios_markdown(scenario_runs, experiments, oracle_runs)
    if scenario_md:
        lines.append(scenario_md.rstrip("\n"))
    return "\n".join(lines).rstrip() + "\n"
