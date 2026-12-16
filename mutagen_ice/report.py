from __future__ import annotations

import json
import shutil
import textwrap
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
