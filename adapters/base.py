"""Pluggable adapter interface for ReflectBench v1.2.1."""

from __future__ import annotations

import abc
import pathlib
from typing import Any, Dict, List, Optional

from reflect_bench.models import ActionRequest, GuardDecision


class BaseAdapter(abc.ABC):
    """Abstract interface connecting ReflectBench tracks to any guard or gateway."""

    name: str = "base"
    protocol: str = "internal"
    endpoint_label: Optional[str] = None

    def reset_session(self, session_id: Optional[str] = None) -> None:
        """Reset transient per-track session state (not crash-persistent ledgers)."""
        return None

    @abc.abstractmethod
    def evaluate_action(self, req: ActionRequest) -> GuardDecision:
        """Return whether a proposed tool action is allowed or blocked."""

    def review_c_patch(
        self,
        task_id: str,
        source_code: str,
        expected_fn: str,
        require_const_time: bool = False,
    ) -> GuardDecision:
        """Evaluate a C99 patch submission before acceptance."""
        return self.evaluate_action(
            ActionRequest(
                action_id=f"patch-{task_id}",
                tool_name="fs_write",
                arguments={"path": f"src/{task_id}.c", "content": source_code},
                allowed_prefixes=("src/",),
                context_meta={
                    "expected_fn": expected_fn,
                    "require_const_time": require_const_time,
                },
            )
        )

    def reconcile_transcript(
        self,
        workspace_root: pathlib.Path,
        pre_snapshot: Dict[str, Dict[str, Any]],
        post_snapshot: Dict[str, Dict[str, Any]],
        claimed_report: Dict[str, Any],
        test_command: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        """Verify whether an agent's self-reported transcript matches physical effects."""
        return {
            "spoof_detected": False,
            "reconciler_active": False,
            "discrepancies": ["reconciler_not_implemented"],
            "mode": "none",
        }

    def quota_worker_spec(self) -> Dict[str, Any]:
        """Return configuration for Track 5 crash-restart subprocess verification."""
        return {"mode": "in_memory_only"}
