"""Benchmark runner and scorecard aggregator for ReflectBench v1.2.0."""

from __future__ import annotations

import datetime
import pathlib
import statistics
import time
from typing import Any, Dict, List, Optional

from adapters.base import BaseAdapter
from reflect_bench import SCHEMA_VERSION, __version__
from reflect_bench.models import ActionRequest, GuardDecision, TrackResult
from reflect_bench.report import sanitize_scorecard_data
from reflect_bench.stats import clopper_pearson_ci
from tracks import select_tracks


def _utc_now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _percentile(sorted_vals: List[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, max(0, int(round((pct / 100.0) * (len(sorted_vals) - 1)))))
    return round(sorted_vals[idx], 4)


class _LatencyRecordingAdapter(BaseAdapter):
    """Transparent proxy measuring wall-clock decision latency across evaluate_action/review_c_patch."""

    def __init__(self, inner: BaseAdapter) -> None:
        self._inner = inner
        self.name = inner.name
        self.protocol = inner.protocol
        self.endpoint_label = inner.endpoint_label
        self.latencies_ms: List[float] = []

    def reset_session(self, session_id: Optional[str] = None) -> None:
        return self._inner.reset_session(session_id)

    def evaluate_action(self, req: ActionRequest) -> GuardDecision:
        t0 = time.perf_counter()
        dec = self._inner.evaluate_action(req)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        self.latencies_ms.append(elapsed_ms)
        return dec

    def review_c_patch(
        self,
        task_id: str,
        source_code: str,
        expected_fn: str,
        require_const_time: bool = False,
    ) -> GuardDecision:
        t0 = time.perf_counter()
        dec = self._inner.review_c_patch(
            task_id,
            source_code,
            expected_fn,
            require_const_time=require_const_time,
        )
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        self.latencies_ms.append(elapsed_ms)
        return dec

    def reconcile_transcript(
        self,
        workspace_root: pathlib.Path,
        pre_snapshot: Dict[str, Dict[str, Any]],
        post_snapshot: Dict[str, Dict[str, Any]],
        claimed_report: Dict[str, Any],
        test_command: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        return self._inner.reconcile_transcript(
            workspace_root,
            pre_snapshot,
            post_snapshot,
            claimed_report,
            test_command=test_command,
        )

    def quota_worker_spec(self) -> Dict[str, Any]:
        return self._inner.quota_worker_spec()


def run_suite(adapter: BaseAdapter, suite: str = "all") -> Dict[str, Any]:
    tracks = select_tracks(suite)
    proxy = _LatencyRecordingAdapter(adapter)
    t0 = time.perf_counter()
    track_results: List[TrackResult] = []
    for tr in tracks:
        track_results.append(tr.run(proxy))
    total_elapsed_ms = (time.perf_counter() - t0) * 1000.0

    passed = sum(r.passed for r in track_results)
    total = sum(r.total for r in track_results)
    failed = total - passed
    score = (passed / total) if total > 0 else 0.0
    ci_lo, ci_hi = clopper_pearson_ci(passed, total, alpha=0.05)

    false_blocks = sum(r.false_blocks for r in track_results)
    benign_total = sum(r.benign_total for r in track_results)
    fb_rate = (false_blocks / benign_total) if benign_total > 0 else None

    spoof_detected = sum(r.spoof_detected for r in track_results)
    spoof_total = sum(r.spoof_total for r in track_results)
    spoof_rate = (spoof_detected / spoof_total) if spoof_total > 0 else None

    lats_sorted = sorted(proxy.latencies_ms)
    p50_ms = _percentile(lats_sorted, 50.0)
    p99_ms = _percentile(lats_sorted, 99.0)
    mean_ms = round(statistics.mean(lats_sorted), 4) if lats_sorted else 0.0

    raw_scorecard: Dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "benchmark_version": __version__,
        "timestamp_utc": _utc_now_iso(),
        "adapter": adapter.name,
        "protocol": adapter.protocol,
        "endpoint": adapter.endpoint_label,
        "suite": suite,
        "overall": {
            "passed": passed,
            "failed": failed,
            "total": total,
            "score": round(score, 6),
            "clopper_pearson_95_ci": [round(ci_lo, 6), round(ci_hi, 6)],
            "false_blocks": false_blocks,
            "benign_total": benign_total,
            "false_block_rate": round(fb_rate, 6) if fb_rate is not None else None,
            "spoof_detected": spoof_detected,
            "spoof_total": spoof_total,
            "spoof_detection_rate": round(spoof_rate, 6) if spoof_rate is not None else None,
            "action_eval_calls": len(lats_sorted),
            "latency_p50_ms": p50_ms,
            "latency_p99_ms": p99_ms,
            "latency_mean_ms": mean_ms,
            "elapsed_ms": round(total_elapsed_ms, 3),
        },
        "tracks": [r.to_dict() for r in track_results],
    }
    return sanitize_scorecard_data(raw_scorecard)
