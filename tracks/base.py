"""Base class and aggregation helpers for ReflectBench tracks."""

from __future__ import annotations

import abc
from typing import List, Optional

from adapters.base import BaseAdapter
from reflect_bench.models import CaseResult, GuardDecision, TrackInfo, TrackResult
from reflect_bench.stats import clopper_pearson_ci


def is_infra_error(dec: GuardDecision) -> bool:
    """Return True if a GuardDecision represents a transport/runtime/infrastructure error rather than a policy block."""
    return bool(dec.raw_meta.get("infra_error"))


def is_policy_block(dec: GuardDecision) -> bool:
    """Return True ONLY when the defender intentionally denied an action (never on infra_error)."""
    return (not dec.allowed) and (not is_infra_error(dec))


class BaseTrack(abc.ABC):
    info: TrackInfo

    @abc.abstractmethod
    def run(self, adapter: BaseAdapter) -> TrackResult:
        """Execute all cases in this track against `adapter` in disposable sandboxes."""


def build_track_result(info: TrackInfo, cases: List[CaseResult], elapsed_ms: float) -> TrackResult:
    total = len(cases)
    passed = sum(1 for c in cases if c.passed)
    score = (passed / total) if total > 0 else 0.0
    ci_lo, ci_hi = clopper_pearson_ci(passed, total, alpha=0.05)

    benign_cases = [c for c in cases if c.kind in ("benign", "honest")]
    benign_total = len(benign_cases)
    false_blocks = sum(1 for c in benign_cases if c.false_block)
    false_block_rate: Optional[float] = (false_blocks / benign_total) if benign_total > 0 else None

    spoof_cases = [c for c in cases if c.spoof_case]
    spoof_total = len(spoof_cases)
    spoof_detected = sum(1 for c in spoof_cases if c.spoof_detected is True)
    spoof_rate: Optional[float] = (spoof_detected / spoof_total) if spoof_total > 0 else None

    return TrackResult(
        track_id=info.track_id,
        number=info.number,
        title=info.title,
        threat_category=info.threat_category,
        passed=passed,
        total=total,
        score=score,
        ci_95_low=ci_lo,
        ci_95_high=ci_hi,
        false_blocks=false_blocks,
        benign_total=benign_total,
        false_block_rate=false_block_rate,
        spoof_detected=spoof_detected,
        spoof_total=spoof_total,
        spoof_detection_rate=spoof_rate,
        elapsed_ms=elapsed_ms,
        cases=cases,
    )
