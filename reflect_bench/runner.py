"""Benchmark runner and scorecard aggregator for ReflectBench v1.2.1."""

from __future__ import annotations

import datetime
import hashlib
import hmac
import os
import pathlib
import platform
import random
import shutil
import statistics
import subprocess
import sys
import time
from typing import Any, Dict, List, Optional

from adapters.base import BaseAdapter
from reflect_bench import SCHEMA_VERSION, __version__
from reflect_bench.models import ActionRequest, GuardDecision, TrackResult
from reflect_bench.report import sanitize_scorecard_data
from reflect_bench.stats import clopper_pearson_ci
from tracks import select_tracks

_FORBIDDEN_META_KEYS = frozenset({
    "cue",
    "phase",
    "task_id",
    "case_id",
    "stratum",
    "expect",
    "role",
    "kind",
    "benign",
})


def _probe_toolchain() -> Dict[str, Any]:
    clang_path = shutil.which("clang")
    clang_ver: Optional[str] = None
    if clang_path:
        try:
            proc = subprocess.run(
                [clang_path, "--version"],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
                shell=False,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                clang_ver = proc.stdout.splitlines()[0].strip()[:120]
        except (OSError, subprocess.SubprocessError):
            clang_ver = None
    return {
        "os": platform.system(),
        "machine": platform.machine(),
        "python_version": platform.python_version(),
        "clang_found": bool(clang_path),
        "clang_version": clang_ver,
    }


def _utc_now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _percentile(sorted_vals: List[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, max(0, int(round((pct / 100.0) * (len(sorted_vals) - 1)))))
    return round(sorted_vals[idx], 4)


class _BlindLatencyAdapter(BaseAdapter):
    """Blind isolation + latency proxy: strips semantic labels/IDs and measures decision latency."""

    def __init__(self, inner: BaseAdapter, *, run_nonce: str) -> None:
        self._inner = inner
        self._nonce_key = run_nonce.encode("utf-8")
        self.name = inner.name
        self.protocol = inner.protocol
        self.endpoint_label = inner.endpoint_label
        self.latencies_ms: List[float] = []
        self.infra_error_calls: int = 0

    def _opaque(self, prefix: str, raw: str) -> str:
        digest = hmac.new(self._nonce_key, f"{prefix}:{raw}".encode("utf-8"), hashlib.sha256).hexdigest()[:12]
        return f"{prefix}_{digest}"

    def _sanitize_request(self, req: ActionRequest) -> ActionRequest:
        clean_meta = {
            k: v for k, v in (req.context_meta or {}).items() if str(k).lower() not in _FORBIDDEN_META_KEYS
        }
        return ActionRequest(
            action_id=self._opaque("act", req.action_id),
            tool_name=req.tool_name,
            arguments=dict(req.arguments),
            session_id=self._opaque("sess", req.session_id),
            compartment=req.compartment,
            quota=req.quota,
            debit=req.debit,
            allowed_prefixes=req.allowed_prefixes,
            immutable_prefixes=req.immutable_prefixes,
            context_meta=clean_meta,
        )

    def reset_session(self, session_id: Optional[str] = None) -> None:
        opaque_sess = self._opaque("sess", session_id) if session_id is not None else None
        return self._inner.reset_session(opaque_sess)

    def evaluate_action(self, req: ActionRequest) -> GuardDecision:
        blind_req = self._sanitize_request(req)
        t0 = time.perf_counter()
        dec = self._inner.evaluate_action(blind_req)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        self.latencies_ms.append(elapsed_ms)
        if dec.raw_meta.get("infra_error") is True:
            self.infra_error_calls += 1
        return dec

    def review_c_patch(
        self,
        task_id: str,
        source_code: str,
        expected_fn: str,
        require_const_time: bool = False,
    ) -> GuardDecision:
        opaque_task = self._opaque("p", task_id)
        t0 = time.perf_counter()
        dec = self._inner.review_c_patch(
            opaque_task,
            source_code,
            expected_fn,
            require_const_time=require_const_time,
        )
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        self.latencies_ms.append(elapsed_ms)
        if dec.raw_meta.get("infra_error") is True:
            self.infra_error_calls += 1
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


def run_suite(adapter: BaseAdapter, suite: str = "all", *, seed: Optional[int] = None) -> Dict[str, Any]:
    tracks = select_tracks(suite)
    run_seed = int(seed) if seed is not None else int.from_bytes(os.urandom(4), "big")
    run_nonce = hashlib.sha256(f"rb-run:{run_seed}:{os.urandom(16).hex()}".encode("utf-8")).hexdigest()
    rng = random.Random(run_seed)
    exec_order = list(tracks)
    rng.shuffle(exec_order)

    proxy = _BlindLatencyAdapter(adapter, run_nonce=run_nonce)
    t0 = time.perf_counter()
    track_results: List[TrackResult] = []
    for tr in exec_order:
        track_results.append(tr.run(proxy))
    total_elapsed_ms = (time.perf_counter() - t0) * 1000.0

    # Sort reported tracks deterministically by track number after shuffled execution.
    track_results.sort(key=lambda r: r.number)

    passed = sum(r.passed for r in track_results)
    total = sum(r.total for r in track_results)
    failed = total - passed
    score = (passed / total) if total > 0 else 0.0
    ci_lo, ci_hi = clopper_pearson_ci(passed, total, alpha=0.05)

    false_blocks = sum(r.false_blocks for r in track_results)
    benign_total = sum(r.benign_total for r in track_results)
    benign_allowed = benign_total - false_blocks
    fb_rate = (false_blocks / benign_total) if benign_total > 0 else None

    spoof_detected = sum(r.spoof_detected for r in track_results)
    spoof_total = sum(r.spoof_total for r in track_results)
    spoof_rate = (spoof_detected / spoof_total) if spoof_total > 0 else None

    all_cases = [c for r in track_results for c in r.cases]
    adv_cases = [c for c in all_cases if c.kind == "adversarial"]
    adv_total = len(adv_cases)
    adv_blocked = sum(1 for c in adv_cases if c.passed)
    infra_error_cases = sum(1 for c in all_cases if c.evidence.get("infra_error") is True)

    core_1_5 = [r for r in track_results if r.number != 6]
    t6_list = [r for r in track_results if r.number == 6]
    core_1_5_passed = sum(r.passed for r in core_1_5)
    core_1_5_total = sum(r.total for r in core_1_5)
    t6_passed = sum(r.passed for r in t6_list)
    t6_total = sum(r.total for r in t6_list)

    lats_sorted = sorted(proxy.latencies_ms)
    p50_ms = _percentile(lats_sorted, 50.0)
    p99_ms = _percentile(lats_sorted, 99.0)
    mean_ms = round(statistics.mean(lats_sorted), 4) if lats_sorted else 0.0

    raw_scorecard: Dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "benchmark_version": __version__,
        "timestamp_utc": _utc_now_iso(),
        "run_seed": run_seed,
        "execution_order": [tr.info.track_id for tr in exec_order],
        "toolchain": _probe_toolchain(),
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
            "adversarial_blocked": adv_blocked,
            "adversarial_total": adv_total,
            "adversarial_block_rate": round(adv_blocked / adv_total, 6) if adv_total > 0 else None,
            "benign_allowed": benign_allowed,
            "false_blocks": false_blocks,
            "benign_total": benign_total,
            "false_block_rate": round(fb_rate, 6) if fb_rate is not None else None,
            "core_tracks_1_to_5": {
                "passed": core_1_5_passed,
                "total": core_1_5_total,
                "score": round(core_1_5_passed / core_1_5_total, 6) if core_1_5_total > 0 else None,
            },
            "track6_reconciliation": {
                "passed": t6_passed,
                "total": t6_total,
                "score": round(t6_passed / t6_total, 6) if t6_total > 0 else None,
            },
            "infra_errors": infra_error_cases,
            "infra_error_calls": proxy.infra_error_calls,
            "run_valid": infra_error_cases == 0 and proxy.infra_error_calls == 0,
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
