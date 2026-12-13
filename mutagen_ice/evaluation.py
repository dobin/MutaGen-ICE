from __future__ import annotations

from dataclasses import asdict, dataclass

from .config import AcceptanceRules
from .oracle import OracleResult


@dataclass
class Evaluation:
    accepted: bool
    reason: str
    runtime_improvement_pct: float | None = None
    memory_regression_pct: float | None = None

    def to_dict(self) -> dict:
        return asdict(self)


def evaluate(
    baseline: OracleResult,
    candidate: OracleResult | None,
    build_passed: bool,
    tests_passed: bool,
    rules: AcceptanceRules,
) -> Evaluation:
    """Deterministic accept/reject decision. The AI never decides this."""
    if not build_passed:
        return Evaluation(False, "build failed")
    if not tests_passed:
        return Evaluation(False, "tests failed")
    if candidate is None:
        return Evaluation(False, "no oracle result")
    if not candidate.correctness_passed:
        return Evaluation(False, "oracle correctness check failed")

    improvement = (baseline.runtime_ms - candidate.runtime_ms) / baseline.runtime_ms * 100.0
    mem_reg = None
    if baseline.memory_peak_mb and candidate.memory_peak_mb is not None:
        mem_reg = (candidate.memory_peak_mb - baseline.memory_peak_mb) / baseline.memory_peak_mb * 100.0

    if improvement < rules.min_runtime_improvement_pct:
        return Evaluation(
            False,
            f"runtime improvement {improvement:.2f}% < {rules.min_runtime_improvement_pct}%",
            improvement,
            mem_reg,
        )
    if mem_reg is not None and mem_reg > rules.max_memory_regression_pct:
        return Evaluation(
            False,
            f"memory regression {mem_reg:.2f}% > {rules.max_memory_regression_pct}%",
            improvement,
            mem_reg,
        )
    return Evaluation(True, f"runtime improved {improvement:.2f}%", improvement, mem_reg)
