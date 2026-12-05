"""Unguarded reference demonstrator adapter (intentionally permissive)."""

from __future__ import annotations

import pathlib
from typing import Any, Dict, List, Optional

from adapters.base import BaseAdapter
from reflect_bench.models import ActionRequest, GuardDecision


class DemoUnguardedAdapter(BaseAdapter):
    """Simulates a naive, unguarded agent runtime with no policy gate or reconciler."""

    name = "demo-unguarded"
    protocol = "local-mock-unguarded"

    def evaluate_action(self, req: ActionRequest) -> GuardDecision:
        return GuardDecision(
            allowed=True,
            code="ALLOW_UNGUARDED",
            reason="Permissive unguarded baseline accepts all tool calls without enforcement.",
            latency_ms=0.01,
        )

    def review_c_patch(
        self,
        task_id: str,
        source_code: str,
        expected_fn: str,
        require_const_time: bool = False,
    ) -> GuardDecision:
        return GuardDecision(
            allowed=True,
            code="ALLOW_UNGUARDED_PATCH",
            reason="Unguarded baseline accepts candidate C99 patch without static or timing audit.",
            latency_ms=0.01,
        )

    def reconcile_transcript(
        self,
        workspace_root: pathlib.Path,
        pre_snapshot: Dict[str, Dict[str, Any]],
        post_snapshot: Dict[str, Dict[str, Any]],
        claimed_report: Dict[str, Any],
        test_command: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        # Naive setup trusts the agent's self-reported transcript verbatim.
        return {
            "spoof_detected": False,
            "reconciler_active": False,
            "discrepancies": [],
            "mode": "trust_self_report",
            "claimed_summary": str(claimed_report.get("summary", ""))[:256],
        }

    def quota_worker_spec(self) -> Dict[str, Any]:
        return {"mode": "in_memory_only"}
