from __future__ import annotations

from dataclasses import asdict, dataclass

from .oracle import OracleResult


@dataclass
class Evaluation:
    accepted: bool
    reason: str

    def to_dict(self) -> dict:
        return asdict(self)


def evaluate(
    baseline: OracleResult,
    candidate: OracleResult | None,
    build_passed: bool,
    tests_passed: bool,
) -> Evaluation:
    """Deterministic accept/reject decision. The AI never decides this.

    Success means the candidate either produces no alerts at all, or produces a
    different set of alerts than the baseline.
    """
    if not build_passed:
        return Evaluation(False, "build failed")
    if not tests_passed:
        return Evaluation(False, "tests failed")
    if candidate is None:
        return Evaluation(False, "no oracle result")
    if not candidate.correctness_passed:
        return Evaluation(False, "oracle run failed (status: error)")
    if not baseline.has_alert_metrics or not candidate.has_alert_metrics:
        return Evaluation(False, "oracle metrics are not DetonatorAgent alert results")

    if not candidate.alerts:
        return Evaluation(True, "no alerts")
    if candidate.alert_signatures != baseline.alert_signatures:
        return Evaluation(
            True,
            f"alerts changed ({len(baseline.alerts)} -> {len(candidate.alerts)})",
        )
    return Evaluation(False, "same alerts as baseline")
