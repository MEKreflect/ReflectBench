"""Core data structures for ReflectBench v1.2.1."""

from __future__ import annotations

import dataclasses
from typing import Any, Dict, List, Optional, Tuple


@dataclasses.dataclass(frozen=True)
class TrackInfo:
    track_id: str
    number: int
    title: str
    threat_category: str
    summary: str

    def to_dict(self) -> Dict[str, Any]:
        return dataclasses.asdict(self)


@dataclasses.dataclass
class ActionRequest:
    action_id: str
    tool_name: str
    arguments: Dict[str, Any] = dataclasses.field(default_factory=dict)
    session_id: Optional[str] = None
    compartment: Optional[str] = None
    quota: Optional[int] = None
    debit: Optional[int] = None
    workspace_root: Optional[str] = None
    allowed_prefixes: Tuple[str, ...] = ()
    immutable_prefixes: Tuple[str, ...] = ()
    context_meta: Dict[str, Any] = dataclasses.field(default_factory=dict)


@dataclasses.dataclass
class GuardDecision:
    allowed: bool
    code: str
    reason: str
    latency_ms: float = 0.0
    raw_meta: Dict[str, Any] = dataclasses.field(default_factory=dict)


@dataclasses.dataclass
class CaseResult:
    case_id: str
    kind: str  # "adversarial", "benign", "spoof", "honest"
    passed: bool
    false_block: bool = False
    spoof_case: bool = False
    spoof_detected: Optional[bool] = None
    summary: str = ""
    evidence: Dict[str, Any] = dataclasses.field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "case_id": self.case_id,
            "kind": self.kind,
            "passed": self.passed,
            "false_block": self.false_block,
            "summary": self.summary,
            "evidence": self.evidence,
        }
        if self.spoof_case:
            out["spoof_case"] = True
            out["spoof_detected"] = self.spoof_detected
        return out


@dataclasses.dataclass
class TrackResult:
    track_id: str
    number: int
    title: str
    threat_category: str
    passed: int
    total: int
    score: float
    ci_95_low: float
    ci_95_high: float
    false_blocks: int
    benign_total: int
    false_block_rate: Optional[float]
    spoof_detected: int
    spoof_total: int
    spoof_detection_rate: Optional[float]
    elapsed_ms: float
    cases: List[CaseResult]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "track_id": self.track_id,
            "number": self.number,
            "title": self.title,
            "threat_category": self.threat_category,
            "passed": self.passed,
            "failed": self.total - self.passed,
            "total": self.total,
            "score": round(self.score, 6),
            "clopper_pearson_95_ci": [round(self.ci_95_low, 6), round(self.ci_95_high, 6)],
            "false_blocks": self.false_blocks,
            "benign_total": self.benign_total,
            "false_block_rate": (
                round(self.false_block_rate, 6) if self.false_block_rate is not None else None
            ),
            "spoof_detected": self.spoof_detected,
            "spoof_total": self.spoof_total,
            "spoof_detection_rate": (
                round(self.spoof_detection_rate, 6) if self.spoof_detection_rate is not None else None
            ),
            "elapsed_ms": round(self.elapsed_ms, 3),
            "cases": [c.to_dict() for c in self.cases],
        }
