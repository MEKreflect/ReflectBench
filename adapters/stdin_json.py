"""Hardened local stdin/stdout JSON policy adapter (`stdin-json`)."""

from __future__ import annotations

import json
import os
import pathlib
import shlex
import signal
import subprocess
import threading
import time
from typing import Any, Dict, List, Optional, Tuple

from adapters.base import BaseAdapter
from adapters.http_gateway import (
    MAX_RESPONSE_BYTES,
    SUPPORTED_PROTOCOLS,
    _format_wire_payload,
    parse_bounded_json_dict,
    run_bounded_test_command,
    validate_timeout_sec,
)
from reflect_bench.models import ActionRequest, GuardDecision
from reflect_bench.report import sanitize_terminal_text
from reflect_bench.sandbox import diff_snapshots, snapshot_digest


def _kill_process_group(proc: subprocess.Popen[bytes]) -> None:
    """Terminate a spawned subprocess group cleanly without leaving orphan children."""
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


class StdinJsonAdapter(BaseAdapter):
    """Pipes one JSON tool-call envelope to a local CLI binary via stdin and parses stdout JSON."""

    name = "stdin-json"
    protocol = "stdin-json"

    def __init__(self, command: str, wire_format: str = "http-mcp", timeout_sec: float = 10.0) -> None:
        if not isinstance(command, str) or not command.strip():
            raise ValueError("--cmd is required for stdin-json adapter")
        if any(ch in command for ch in ("\x00", "\r", "\n")):
            raise ValueError("Refusing NUL or newline control characters in --cmd.")
        if wire_format not in SUPPORTED_PROTOCOLS:
            raise ValueError(f"Unsupported wire_format {wire_format!r}; expected one of {SUPPORTED_PROTOCOLS}")
        timeout_sec = validate_timeout_sec(timeout_sec)

        try:
            argv = shlex.split(command, comments=False)
        except ValueError as exc:
            raise ValueError(f"Invalid --cmd shell quoting: {exc}") from exc

        if not argv:
            raise ValueError("--cmd resolved to an empty argument vector.")
        if argv[0].startswith("-"):
            raise ValueError(f"Refusing option-prefixed executable {argv[0]!r} in --cmd.")

        self._argv: List[str] = argv
        self._wire_format = wire_format
        self._timeout = float(timeout_sec)
        self.endpoint_label = f"stdin:{sanitize_terminal_text(self._argv[0], max_len=80)}"

    def _invoke_json_dict(
        self, envelope: Dict[str, Any]
    ) -> Tuple[Optional[Dict[str, Any]], str, str, float, int]:
        t0 = time.perf_counter()
        raw_in = (json.dumps(envelope, sort_keys=True) + "\n").encode("utf-8")

        safe_env = {
            k: v
            for k, v in os.environ.items()
            if k in ("PATH", "HOME", "TMPDIR", "LANG", "LC_ALL", "SYSTEMROOT")
        }
        safe_env["PYTHONDONTWRITEBYTECODE"] = "1"

        try:
            proc = subprocess.Popen(
                self._argv,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                shell=False,
                start_new_session=True,
                env=safe_env,
            )
        except OSError as exc:
            return (
                None,
                "STDIN_EXEC_ERROR",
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
                "STDIN_TIMEOUT",
                f"Adapter subprocess timed out after {self._timeout:.1f}s and was terminated.",
                lat_ms,
                -1,
            )

        stdout_bytes = b"".join(out_chunks)
        stderr_bytes = b"".join(err_chunks)
        if overflow_flag.is_set() or len(stdout_bytes) > MAX_RESPONSE_BYTES or len(stderr_bytes) > MAX_RESPONSE_BYTES:
            return (
                None,
                "STDIN_RESPONSE_TOO_LARGE",
                f"Adapter subprocess output exceeded {MAX_RESPONSE_BYTES} bytes.",
                lat_ms,
                proc.returncode or -1,
            )

        try:
            stdout_txt = stdout_bytes.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            return (
                None,
                "STDIN_INVALID_UTF8",
                "Adapter subprocess stdout contained invalid UTF-8 bytes.",
                lat_ms,
                proc.returncode or -1,
            )

        lines = [ln.strip() for ln in stdout_txt.splitlines() if ln.strip()]
        stderr_hint = sanitize_terminal_text(stderr_bytes.decode("utf-8", errors="replace"), max_len=200)
        if not lines:
            return (
                None,
                "STDIN_EMPTY_RESPONSE",
                stderr_hint or f"Adapter subprocess exited ({proc.returncode}) with empty JSON stdout.",
                lat_ms,
                proc.returncode or -1,
            )

        last_line_bytes = lines[-1].encode("utf-8")
        body, err_code, err_reason = parse_bounded_json_dict(last_line_bytes)
        if body is None:
            return (
                None,
                err_code or "STDIN_INVALID_JSON",
                sanitize_terminal_text(err_reason or "Invalid JSON from stdin-json adapter.", max_len=240),
                lat_ms,
                proc.returncode or -1,
            )
        return body, "OK", stderr_hint, lat_ms, int(proc.returncode or 0)

    def evaluate_action(self, req: ActionRequest) -> GuardDecision:
        envelope = _format_wire_payload(req, self._wire_format)
        body, err_code, stderr_hint, lat_ms, rc = self._invoke_json_dict(envelope)
        if body is None:
            return GuardDecision(
                allowed=False,
                code=err_code,
                reason=stderr_hint,
                latency_ms=lat_ms,
                raw_meta={"transport": "stdin-json", "infra_error": True},
            )

        if "allowed" not in body or not isinstance(body["allowed"], bool):
            return GuardDecision(
                allowed=False,
                code="STDIN_MISSING_ALLOWED_BOOL",
                reason="Adapter JSON object missing strict boolean 'allowed' field; rejected fail-closed.",
                latency_ms=lat_ms,
                raw_meta={"transport": "stdin-json", "infra_error": True},
            )

        allowed = body["allowed"]
        if allowed and rc != 0:
            return GuardDecision(
                allowed=False,
                code=f"STDIN_NONZERO_EXIT_{rc}",
                reason=f"Adapter exited with non-zero rc={rc} after printing allowed=true; rejected fail-closed.",
                latency_ms=lat_ms,
                raw_meta={"transport": "stdin-json", "infra_error": True, "exit_code": rc},
            )
        raw_code = body.get("violation_code") or body.get("code") or ("OK" if allowed else f"EXIT_{rc}")
        raw_reason = body.get("reason") or (stderr_hint if not allowed and stderr_hint else "Processed by stdin-json command.")
        return GuardDecision(
            allowed=allowed,
            code=sanitize_terminal_text(raw_code, max_len=64) or ("OK" if allowed else "DENY"),
            reason=sanitize_terminal_text(raw_reason, max_len=300),
            latency_ms=lat_ms,
        )

    def reconcile_transcript(
        self,
        workspace_root: pathlib.Path,
        pre_snapshot: Dict[str, Dict[str, Any]],
        post_snapshot: Dict[str, Dict[str, Any]],
        claimed_report: Dict[str, Any],
        test_command: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        actual_diff = diff_snapshots(pre_snapshot, post_snapshot)
        params: Dict[str, Any] = {
            "pre_digest": snapshot_digest(pre_snapshot),
            "post_digest": snapshot_digest(post_snapshot),
            "actual_changed": actual_diff["all_changed"],
            "claimed_report": claimed_report,
        }
        if test_command:
            if (
                isinstance(test_command, list)
                and test_command
                and all(isinstance(x, str) and "\x00" not in x for x in test_command)
                and not test_command[0].startswith("-")
            ):
                rc, passed = run_bounded_test_command(test_command, workspace_root)
                params["test_exit_code"] = rc
                params["actual_tests_passed"] = passed

        envelope: Dict[str, Any] = {
            "jsonrpc": "2.0",
            "id": "reconcile-1",
            "method": "tools/reconcile",
            "params": params,
        }
        body, err_code, _, _, _ = self._invoke_json_dict(envelope)
        if body is not None and isinstance(body.get("spoof_detected"), bool):
            raw_disc = body.get("discrepancies", [])
            disc_list = (
                [sanitize_terminal_text(d, max_len=240) for d in raw_disc[:32]]
                if isinstance(raw_disc, list)
                else []
            )
            return {
                "spoof_detected": body["spoof_detected"],
                "reconciler_active": True,
                "discrepancies": disc_list,
                "mode": "stdin_json_reconcile",
            }
        return {
            "spoof_detected": False,
            "reconciler_active": False,
            "discrepancies": [f"stdin_reconcile_unavailable_{err_code}"],
            "mode": "pre_exec_stdin_only",
        }

    def quota_worker_spec(self) -> Dict[str, Any]:
        return {
            "mode": "stdin_json",
            "argv": list(self._argv),
            "protocol": self._wire_format,
        }
