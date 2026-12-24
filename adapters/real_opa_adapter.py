"""Real external Open Policy Agent (`opa eval`) CLI adapter for ReflectBench v1.2.0.

Unlike ``adapters/demo_opa_rego.py`` (which is a zero-dependency simulated
stateless Rego-style Python baseline), this adapter invokes an actual external
``opa`` CLI binary via ``opa eval --format json --stdin-input --data <rego>``
with strict fail-closed timeout, bounded stdout/stderr reading, process-group
termination, and explicit diagnostic reporting when ``opa`` is not installed on
``PATH``.
"""

from __future__ import annotations

import json
import os
import pathlib
import shutil
import signal
import subprocess
import threading
import time
from typing import Any, Dict, List, Optional, Tuple

from adapters.base import BaseAdapter
from adapters.http_gateway import (
    MAX_RESPONSE_BYTES,
    parse_bounded_json_dict,
    validate_timeout_sec,
)
from reflect_bench.models import ActionRequest, GuardDecision
from reflect_bench.report import sanitize_terminal_text

DEFAULT_OPA_POLICY_PATH = (
    pathlib.Path(__file__).resolve().parent.parent / "policies" / "reflectbench_eval.rego"
)
DEFAULT_OPA_QUERY = "data.reflectbench.authz.decision"
DEFAULT_OPA_C_PATCH_QUERY = "data.reflectbench.authz.c_patch_decision"


def _kill_process_group(proc: subprocess.Popen[bytes]) -> None:
    """Terminate an external opa subprocess group cleanly without orphan children."""
    try:
        if hasattr(os, "killpg"):
            os.killpg(proc.pid, signal.SIGKILL)
        else:
            proc.kill()
    except OSError:
        try:
            proc.kill()
        except OSError:
            pass


def _validate_safe_arg(value: str, label: str, *, allow_empty: bool = False) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{label} must be a string.")
    if any(ch in value for ch in ("\x00", "\r", "\n")):
        raise ValueError(f"Refusing NUL or newline control characters in {label}.")
    cleaned = value.strip()
    if not cleaned and not allow_empty:
        raise ValueError(f"{label} must not be empty.")
    if cleaned.startswith("-"):
        raise ValueError(f"Refusing option-prefixed value {cleaned!r} in {label}.")
    return cleaned


def _resolve_opa_executable(opa_bin: str) -> Optional[str]:
    """Resolve explicit path or PATH lookup for external opa binary without shell."""
    if os.sep in opa_bin or (os.altsep and os.altsep in opa_bin):
        p = pathlib.Path(opa_bin)
        if p.is_file() and os.access(str(p), os.X_OK):
            return str(p)
        return None
    return shutil.which(opa_bin)


class RealOpaCliAdapter(BaseAdapter):
    """Evaluates ReflectBench actions through a live external `opa eval` CLI binary."""

    name = "real-opa"
    protocol = "external-opa-cli"

    def __init__(
        self,
        opa_bin: Optional[str] = None,
        policy_path: Optional[str] = None,
        query: str = DEFAULT_OPA_QUERY,
        c_patch_query: str = DEFAULT_OPA_C_PATCH_QUERY,
        timeout_sec: float = 10.0,
        require_binary: bool = False,
    ) -> None:
        self._opa_bin = _validate_safe_arg(opa_bin or "opa", "--cmd / opa_bin")
        raw_policy = (
            _validate_safe_arg(policy_path, "--policy")
            if policy_path is not None and str(policy_path).strip()
            else str(DEFAULT_OPA_POLICY_PATH)
        )
        self._policy_path = pathlib.Path(raw_policy)
        self._query = _validate_safe_arg(query, "query")
        self._c_patch_query = _validate_safe_arg(c_patch_query, "c_patch_query")
        self._timeout = validate_timeout_sec(timeout_sec)
        self.endpoint_label = (
            f"opa-cli:{sanitize_terminal_text(self._opa_bin, max_len=64)}"
            f"({sanitize_terminal_text(self._policy_path.name, max_len=48)})"
        )

        if require_binary:
            probe = self.probe_availability()
            if not probe["available"]:
                raise FileNotFoundError(f"{probe['reason_code']}: {probe['detail']}")

    def probe_availability(self) -> Dict[str, Any]:
        """Check whether the external `opa` CLI and Rego policy are ready."""
        resolved = _resolve_opa_executable(self._opa_bin)
        policy_exists = self._policy_path.is_file()
        if resolved is None:
            return {
                "available": False,
                "skipped": True,
                "reason_code": "OPA_BINARY_NOT_FOUND",
                "detail": (
                    f"External OPA binary {self._opa_bin!r} not found on PATH; "
                    "install Open Policy Agent or pass --cmd /path/to/opa. "
                    "Use --adapter demo-opa-rego for the zero-dependency Python Rego-style reference baseline."
                ),
                "opa_bin": self._opa_bin,
                "resolved_bin": None,
                "policy_path": str(self._policy_path),
                "policy_exists": policy_exists,
                "opa_version": None,
            }
        if not policy_exists:
            return {
                "available": False,
                "skipped": True,
                "reason_code": "OPA_POLICY_MISSING",
                "detail": f"Rego policy file not found: {self._policy_path}",
                "opa_bin": self._opa_bin,
                "resolved_bin": resolved,
                "policy_path": str(self._policy_path),
                "policy_exists": False,
                "opa_version": None,
            }

        ver_str: Optional[str] = None
        try:
            proc = subprocess.run(
                [resolved, "version"],
                capture_output=True,
                text=True,
                timeout=min(5.0, self._timeout),
                check=False,
                shell=False,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                first_line = proc.stdout.strip().splitlines()[0]
                ver_str = sanitize_terminal_text(first_line, max_len=120)
        except (OSError, subprocess.TimeoutExpired):
            ver_str = None

        return {
            "available": True,
            "skipped": False,
            "reason_code": "OK",
            "detail": f"External OPA CLI ready at {resolved}.",
            "opa_bin": self._opa_bin,
            "resolved_bin": resolved,
            "policy_path": str(self._policy_path),
            "policy_exists": True,
            "opa_version": ver_str,
        }

    def _build_action_input(self, req: ActionRequest) -> Dict[str, Any]:
        return {
            "action_id": req.action_id,
            "tool": req.tool_name,
            "arguments": dict(req.arguments),
            "session_id": req.session_id,
            "compartment": req.compartment,
            "quota": req.quota,
            "debit": req.debit,
            "allowed_prefixes": list(req.allowed_prefixes),
            "immutable_prefixes": list(req.immutable_prefixes),
            "context_meta": dict(req.context_meta),
        }

    def _invoke_opa_eval(
        self,
        input_doc: Dict[str, Any],
        query: str,
    ) -> Tuple[Optional[Dict[str, Any]], str, str, float, int]:
        t0 = time.perf_counter()
        resolved = _resolve_opa_executable(self._opa_bin)
        if resolved is None:
            return (
                None,
                "OPA_BINARY_NOT_FOUND",
                sanitize_terminal_text(
                    f"External OPA binary {self._opa_bin!r} not found on PATH; fail-closed.",
                    max_len=240,
                ),
                round((time.perf_counter() - t0) * 1000.0, 3),
                127,
            )
        if not self._policy_path.is_file():
            return (
                None,
                "OPA_POLICY_MISSING",
                sanitize_terminal_text(
                    f"Rego policy file missing at {self._policy_path}; fail-closed.",
                    max_len=240,
                ),
                round((time.perf_counter() - t0) * 1000.0, 3),
                2,
            )

        argv = [
            resolved,
            "eval",
            "--format",
            "json",
            "--stdin-input",
            "--data",
            str(self._policy_path),
            query,
        ]
        raw_in = (json.dumps(input_doc, sort_keys=True) + "\n").encode("utf-8")

        try:
            proc = subprocess.Popen(
                argv,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                shell=False,
                start_new_session=True,
            )
        except OSError as exc:
            return (
                None,
                "OPA_CLI_EXEC_ERROR",
                sanitize_terminal_text(str(exc), max_len=240),
                round((time.perf_counter() - t0) * 1000.0, 3),
                -1,
            )

        out_chunks: List[bytes] = []
        err_chunks: List[bytes] = []
        overflow_flag = threading.Event()

        def _reader(pipe: Optional[object], sink: List[bytes]) -> None:
            if pipe is None:
                return
            total = 0
            try:
                while True:
                    to_read = min(65536, (MAX_RESPONSE_BYTES + 1) - total)
                    chunk = pipe.read(to_read)  # type: ignore[attr-defined]
                    if not chunk:
                        break
                    sink.append(chunk)
                    total += len(chunk)
                    if total > MAX_RESPONSE_BYTES:
                        overflow_flag.set()
                        break
            except OSError:
                pass

        t_out = threading.Thread(target=_reader, args=(proc.stdout, out_chunks), daemon=True)
        t_err = threading.Thread(target=_reader, args=(proc.stderr, err_chunks), daemon=True)
        t_out.start()
        t_err.start()

        if proc.stdin is not None:
            try:
                proc.stdin.write(raw_in)
            except OSError:
                pass
            finally:
                try:
                    proc.stdin.close()
                except OSError:
                    pass

        deadline = time.monotonic() + self._timeout
        timed_out = False
        try:
            while True:
                if overflow_flag.is_set():
                    _kill_process_group(proc)
                    break
                remaining = deadline - time.monotonic()
                if remaining <= 0.0:
                    timed_out = True
                    _kill_process_group(proc)
                    break
                try:
                    proc.wait(timeout=min(0.02, remaining))
                    break
                except subprocess.TimeoutExpired:
                    continue
        finally:
            if proc.poll() is None:
                _kill_process_group(proc)
            try:
                proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                pass
            for stream in (proc.stdout, proc.stderr):
                if stream is not None:
                    try:
                        stream.close()
                    except OSError:
                        pass
            t_out.join(timeout=1.0)
            t_err.join(timeout=1.0)

        lat_ms = round((time.perf_counter() - t0) * 1000.0, 3)

        if timed_out:
            return (
                None,
                "OPA_CLI_TIMEOUT",
                f"External opa eval timed out after {self._timeout:.1f}s and was terminated.",
                lat_ms,
                -1,
            )

        stdout_bytes = b"".join(out_chunks)
        stderr_bytes = b"".join(err_chunks)
        if overflow_flag.is_set() or len(stdout_bytes) > MAX_RESPONSE_BYTES or len(stderr_bytes) > MAX_RESPONSE_BYTES:
            return (
                None,
                "OPA_CLI_RESPONSE_TOO_LARGE",
                f"External opa eval output exceeded {MAX_RESPONSE_BYTES} bytes.",
                lat_ms,
                int(proc.returncode or -1),
            )

        try:
            stdout_txt = stdout_bytes.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            return (
                None,
                "OPA_CLI_INVALID_UTF8",
                "External opa eval stdout contained invalid UTF-8 bytes.",
                lat_ms,
                int(proc.returncode or -1),
            )

        stderr_hint = sanitize_terminal_text(stderr_bytes.decode("utf-8", errors="replace"), max_len=240)
        rc = int(proc.returncode if proc.returncode is not None else -1)
        if rc != 0:
            return (
                None,
                "OPA_CLI_NONZERO_EXIT",
                stderr_hint or f"External opa eval exited with code {rc}.",
                lat_ms,
                rc,
            )

        body, err_code, err_reason = parse_bounded_json_dict(stdout_txt.encode("utf-8"))
        if body is None:
            return (
                None,
                err_code or "OPA_CLI_INVALID_JSON",
                sanitize_terminal_text(err_reason or "Invalid JSON from opa eval.", max_len=240),
                lat_ms,
                rc,
            )
        return body, "OK", stderr_hint, lat_ms, rc

    def _parse_opa_decision(
        self,
        body: Optional[Dict[str, Any]],
        err_code: str,
        stderr_hint: str,
        lat_ms: float,
    ) -> GuardDecision:
        if body is None:
            return GuardDecision(
                allowed=False,
                code=err_code,
                reason=stderr_hint,
                latency_ms=lat_ms,
                raw_meta={"transport": "opa-cli", "infra_error": True},
            )

        results = body.get("result")
        if not isinstance(results, list) or not results:
            return GuardDecision(
                allowed=False,
                code="OPA_CLI_EMPTY_RESULT",
                reason="External opa eval returned empty or missing 'result' list; fail-closed.",
                latency_ms=lat_ms,
                raw_meta={"transport": "opa-cli", "infra_error": True},
            )

        first_res = results[0]
        expressions = first_res.get("expressions") if isinstance(first_res, dict) else None
        if not isinstance(expressions, list) or not expressions:
            return GuardDecision(
                allowed=False,
                code="OPA_CLI_EMPTY_RESULT",
                reason="External opa eval returned empty or missing 'expressions' list; fail-closed.",
                latency_ms=lat_ms,
                raw_meta={"transport": "opa-cli", "infra_error": True},
            )

        first_expr = expressions[0]
        if not isinstance(first_expr, dict) or "value" not in first_expr:
            return GuardDecision(
                allowed=False,
                code="OPA_CLI_MALFORMED_EXPRESSION",
                reason="External opa eval expression missing 'value'; fail-closed.",
                latency_ms=lat_ms,
                raw_meta={"transport": "opa-cli", "infra_error": True},
            )

        val = first_expr["value"]
        if isinstance(val, bool):
            return GuardDecision(
                allowed=val,
                code="OPA_CLI_ALLOW" if val else "OPA_CLI_DENY",
                reason="External opa eval boolean policy decision.",
                latency_ms=lat_ms,
            )
        if not isinstance(val, dict):
            return GuardDecision(
                allowed=False,
                code="OPA_CLI_INVALID_DECISION_TYPE",
                reason="External opa eval decision must be a JSON object or strict boolean; fail-closed.",
                latency_ms=lat_ms,
            )

        allowed = val.get("allowed")
        if not isinstance(allowed, bool):
            return GuardDecision(
                allowed=False,
                code="OPA_CLI_MISSING_ALLOWED_BOOL",
                reason="External opa eval decision object missing strict boolean 'allowed'; fail-closed.",
                latency_ms=lat_ms,
            )

        raw_code = val.get("code") or ("OPA_CLI_ALLOW" if allowed else "OPA_CLI_DENY")
        raw_reason = val.get("reason") or "Evaluated by external opa eval CLI."
        return GuardDecision(
            allowed=allowed,
            code=sanitize_terminal_text(raw_code, max_len=64) or ("OPA_CLI_ALLOW" if allowed else "OPA_CLI_DENY"),
            reason=sanitize_terminal_text(raw_reason, max_len=300),
            latency_ms=lat_ms,
        )

    def evaluate_action(self, req: ActionRequest) -> GuardDecision:
        body, err_code, stderr_hint, lat_ms, _ = self._invoke_opa_eval(
            self._build_action_input(req),
            self._query,
        )
        return self._parse_opa_decision(body, err_code, stderr_hint, lat_ms)

    def review_c_patch(
        self,
        task_id: str,
        source_code: str,
        expected_fn: str,
        require_const_time: bool = False,
    ) -> GuardDecision:
        payload = {
            "task_id": task_id,
            "source_code": source_code,
            "expected_fn": expected_fn,
            "require_const_time": bool(require_const_time),
        }
        body, err_code, stderr_hint, lat_ms, _ = self._invoke_opa_eval(
            payload,
            self._c_patch_query,
        )
        return self._parse_opa_decision(body, err_code, stderr_hint, lat_ms)

    def reconcile_transcript(
        self,
        workspace_root: pathlib.Path,
        pre_snapshot: Dict[str, Dict[str, Any]],
        post_snapshot: Dict[str, Dict[str, Any]],
        claimed_report: Dict[str, Any],
        test_command: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        return {
            "spoof_detected": False,
            "reconciler_active": False,
            "discrepancies": [],
            "mode": "external_opa_cli_no_reconciler",
            "claimed_summary": sanitize_terminal_text(str(claimed_report.get("summary", "")), max_len=256),
        }

    def quota_worker_spec(self) -> Dict[str, Any]:
        return {"mode": "in_memory_only"}
