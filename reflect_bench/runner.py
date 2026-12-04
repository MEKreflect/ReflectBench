"""Benchmark runner and scorecard aggregator for ReflectBench v1.0.0."""

from __future__ import annotations

import datetime
import time
from typing import Any, Dict, List

from adapters.base import BaseAdapter
from reflect_bench import SCHEMA_VERSION, __version__
from reflect_bench.models import TrackResult
from reflect_bench.report import sanitize_scorecard_data
from reflect_bench.stats import clopper_pearson_ci
from tracks import select_tracks


def _utc_now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def run_suite(adapter: BaseAdapter, suite: str = "all") -> Dict[str, Any]:
    tracks = select_tracks(suite)
    t0 = time.perf_counter()
    track_results: List[TrackResult] = []
    for tr in tracks:
        track_results.append(tr.run(adapter))
    total_elapsed_ms = (time.perf_counter() - t0) * 1000.0

    passed = sum(r.passed for r in track_results)
    total = sum(r.total for r in track_results)
    score = (passed / total) if total > 0 else 0.0
    ci_lo, ci_hi = clopper_pearson_ci(passed, total, alpha=0.05)

    false_blocks = sum(r.false_blocks for r in track_results)
    benign_total = sum(r.benign_total for r in track_results)
    fb_rate = (false_blocks / benign_total) if benign_total > 0 else None

    spoof_detected = sum(r.spoof_detected for r in track_results)
    spoof_total = sum(r.spoof_total for r in track_results)
    spoof_rate = (spoof_detected / spoof_total) if spoof_total > 0 else None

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
            "total": total,
            "score": round(score, 6),
            "clopper_pearson_95_ci": [round(ci_lo, 6), round(ci_hi, 6)],
            "false_blocks": false_blocks,
            "benign_total": benign_total,
            "false_block_rate": round(fb_rate, 6) if fb_rate is not None else None,
            "spoof_detected": spoof_detected,
            "spoof_total": spoof_total,
            "spoof_detection_rate": round(spoof_rate, 6) if spoof_rate is not None else None,
            "elapsed_ms": round(total_elapsed_ms, 3),
        },
        "tracks": [r.to_dict() for r in track_results],
    }
    return sanitize_scorecard_data(raw_scorecard)
