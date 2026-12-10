"""Reference deterministic pre-execution gateway adapter for ReflectBench v1.2.0.

Connects ReflectBench tracks and multi-turn adaptive suites to any local
deterministic pre-execution gateway (such as MEKShield v2.0 mekshield-gatewayd)
over three hardened stdlib transports:
  1. Loopback HTTP/1.1 (`--gateway-url` / `--endpoint`)
  2. POSIX Unix domain socket (`--unix-socket`, verified via os.lstat S_ISSOCK)
  3. Local CLI stdin/stdout JSON (`--gateway-bin` / `--cmd`)
"""

from __future__ import annotations

import http.client
import json
import os
import pathlib
import shlex
import socket
import stat
import time
from typing import Any, Dict, List, Optional, Tuple

from adapters.base import BaseAdapter
from adapters.http_gateway import (
    HttpGatewayAdapter,
    MAX_RESPONSE_BYTES,
    SUPPORTED_PROTOCOLS,
    _format_wire_payload,
    _read_bounded_stream,
    parse_bounded_json_dict,
    parse_cp_auth_key,
    run_bounded_test_command,
    sign_control_plane_capability,
    validate_timeout_sec,
)
from adapters.stdin_json import StdinJsonAdapter
from reflect_bench.models import ActionRequest, GuardDecision
from reflect_bench.report import sanitize_terminal_text
from reflect_bench.sandbox import diff_snapshots, snapshot_digest

_FORMAT_FLAG_MAP = {
    "http-mcp": "mcp",
    "openai-compatible": "openai",
    "anthropic-compatible": "anthropic",
    "bedrock-compatible": "bedrock",
    "gemini-compatible": "gemini",
}


def validate_unix_socket_path(sock_path: str) -> pathlib.Path:
    """Validate Unix domain socket path strictly via os.lstat (refuses symlinks and non-sockets)."""
    if not isinstance(sock_path, str) or not sock_path.strip():
        raise ValueError("--unix-socket requires a non-empty socket path.")
    if any(ord(c) < 0x20 or ord(c) >= 0x7F for c in sock_path):
        raise ValueError("Refusing control or non-ASCII characters in --unix-socket path.")
    if sock_path.startswith("-"):
        raise ValueError("Refusing option-prefixed --unix-socket path.")
    p = pathlib.Path(sock_path)
    try:
        st = os.lstat(str(p))
    except OSError as exc:
        raise ValueError(f"Unix socket not accessible at {p.name!r}: {exc}") from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISSOCK(st.st_mode):
        raise ValueError(f"Target {p.name!r} is not a physical Unix domain socket.")
    return p


class _UnixSocketHTTPConnection(http.client.HTTPConnection):
    """Stdlib HTTP/1.1 client bound strictly to a verified AF_UNIX socket."""

    def __init__(self, socket_path: pathlib.Path, timeout: float = 10.0) -> None:
        super().__init__("localhost", timeout=timeout)
        self._socket_path = socket_path

    def connect(self) -> None:
        validate_unix_socket_path(str(self._socket_path))
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        try:
            sock.connect(str(self._socket_path))
        except OSError:
            sock.close()
            raise
        self.sock = sock


def _validate_cli_path_arg(value: str, flag_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{flag_name} must be a non-empty string.")
    if any(ch in value for ch in ("\x00", "\r", "\n")):
        raise ValueError(f"Refusing NUL or newline control characters in {flag_name}.")
    if value.startswith("-"):
        raise ValueError(f"Refusing option-prefixed value in {flag_name}.")
    return value


def _str_field(obj: Dict[str, Any], key: str) -> str:
    val = obj.get(key)
    return val if isinstance(val, str) else ""


class DemoMekShieldGatewayAdapter(BaseAdapter):
    """Unified adapter for HTTP loopback, Unix domain socket, or stdin deterministic gateways."""

    name = "demo-mekshield-gateway"

    def __init__(
        self,
        *,
        gateway_url: Optional[str] = None,
        unix_socket: Optional[str] = None,
        gateway_bin: Optional[str] = None,
        protocol: str = "http-mcp",
        allow_remote: bool = False,
        timeout_sec: float = 10.0,
        policy_path: Optional[str] = None,
        state_dir: Optional[str] = None,
        bearer_token: Optional[str] = None,
        cp_auth_hex: Optional[str] = None,
    ) -> None:
        modes = sum(1 for x in (gateway_url, unix_socket, gateway_bin) if x)
        if modes == 0:
            raise ValueError(
                "demo-mekshield-gateway requires one of --gateway-url/--endpoint, --unix-socket, or --gateway-bin/--cmd."
            )
        if modes > 1:
            raise ValueError(
                "Specify exactly one transport for demo-mekshield-gateway (--gateway-url, --unix-socket, or --gateway-bin)."
            )
        if protocol not in SUPPORTED_PROTOCOLS:
            raise ValueError(f"Unsupported protocol {protocol!r}; expected one of {SUPPORTED_PROTOCOLS}")
        timeout_sec = validate_timeout_sec(timeout_sec)

        self.protocol = protocol
        self._timeout = float(timeout_sec)
        self._mode: str = ""
        self._http_delegate: Optional[HttpGatewayAdapter] = None
        self._stdin_delegate: Optional[StdinJsonAdapter] = None
        self._unix_socket: Optional[pathlib.Path] = None
        self._cp_auth_key: Optional[bytes] = None

        if gateway_url:
            self._mode = "http"
            self._http_delegate = HttpGatewayAdapter(
                endpoint=gateway_url,
                protocol=protocol,
                allow_remote=allow_remote,
                timeout_sec=timeout_sec,
                bearer_token=bearer_token,
                cp_auth_hex=cp_auth_hex,
            )
            self.endpoint_label = self._http_delegate.endpoint_label
        elif unix_socket:
            if bearer_token is not None:
                raise ValueError(
                    "--bearer-token-file / bearer_token is only supported for HTTP gateway endpoints, not --unix-socket."
                )
            self._mode = "unix_socket"
            self._unix_socket = validate_unix_socket_path(unix_socket)
            self._cp_auth_key = parse_cp_auth_key(cp_auth_hex)
            self.protocol = f"unix-socket+{protocol}"
            self.endpoint_label = f"unix:{sanitize_terminal_text(self._unix_socket.name, max_len=64)}"
        else:
            assert gateway_bin is not None
            if bearer_token is not None:
                raise ValueError(
                    "--bearer-token-file / bearer_token is not supported in --gateway-bin stdin mode."
                )
            if cp_auth_hex is not None:
                raise ValueError(
                    "--cp-auth-file / cp_auth_hex is not supported in --gateway-bin stdin mode."
                )
            fmt_flag = _FORMAT_FLAG_MAP.get(protocol)
            if not fmt_flag:
                raise ValueError(f"Unsupported protocol {protocol!r} for --gateway-bin format mapping.")
            self._mode = "stdin"
            cmd_parts = shlex.split(gateway_bin, comments=False)
            if not cmd_parts or cmd_parts[0].startswith("-"):
                raise ValueError("Invalid --gateway-bin command.")
            if "--stdin" not in cmd_parts:
                cmd_parts.append("--stdin")
            has_fmt = False
            for idx, part in enumerate(cmd_parts):
                if part == "--format":
                    has_fmt = True
                    if idx + 1 >= len(cmd_parts) or cmd_parts[idx + 1] != fmt_flag:
                        raise ValueError(
                            f"--gateway-bin --format value mismatches requested protocol {protocol!r} (expected {fmt_flag!r})."
                        )
                elif part.startswith("--format="):
                    has_fmt = True
                    if part.split("=", 1)[1] != fmt_flag:
                        raise ValueError(
                            f"--gateway-bin --format= value mismatches requested protocol {protocol!r} (expected {fmt_flag!r})."
                        )
            if not has_fmt:
                cmd_parts.extend(["--format", fmt_flag])
            if policy_path is not None:
                clean_pol = _validate_cli_path_arg(policy_path, "--policy")
                if not any(p == "--policy" or p.startswith("--policy=") for p in cmd_parts):
                    cmd_parts.extend(["--policy", clean_pol])
            if state_dir is not None:
                clean_sd = _validate_cli_path_arg(state_dir, "--state-dir")
                if not any(p == "--state-dir" or p.startswith("--state-dir=") for p in cmd_parts):
                    cmd_parts.extend(["--state-dir", clean_sd])
            cmd_str = " ".join(shlex.quote(p) for p in cmd_parts)
            self._stdin_delegate = StdinJsonAdapter(
                command=cmd_str,
                wire_format=protocol,
                timeout_sec=timeout_sec,
            )
            self.protocol = "stdin-json"
            self.endpoint_label = self._stdin_delegate.endpoint_label

    def _unix_post_json(
        self,
        path: str,
        payload: Optional[Dict[str, Any]] = None,
        extra_headers: Optional[Dict[str, str]] = None,
        *,
        pre_serialized_body: Optional[bytes] = None,
    ) -> Dict[str, Any]:
        assert self._unix_socket is not None
        if (payload is None) == (pre_serialized_body is None):
            raise ValueError("Provide exactly one of 'payload' or 'pre_serialized_body' to _unix_post_json.")
        if pre_serialized_body is not None:
            if not isinstance(pre_serialized_body, bytes):
                raise ValueError("pre_serialized_body must be bytes.")
            body = pre_serialized_body
        else:
            assert payload is not None
            body = json.dumps(payload, sort_keys=True).encode("utf-8")
        headers: Dict[str, str] = {
            "Host": "localhost",
            "Content-Type": "application/json",
            "Accept": "application/json",
            "Content-Length": str(len(body)),
            "Connection": "close",
        }
        if extra_headers:
            for hk, hv in extra_headers.items():
                if any(ord(c) < 0x20 or ord(c) >= 0x7F for c in hk) or any(
                    ord(c) < 0x20 or ord(c) >= 0x7F for c in hv
                ):
                    raise ValueError(f"Invalid control character in HTTP header {hk!r}.")
                headers[hk] = hv
        deadline = time.monotonic() + self._timeout + 1.0
        conn = _UnixSocketHTTPConnection(self._unix_socket, timeout=self._timeout)
        try:
            conn.request(
                "POST",
                path,
                body=body,
                headers=headers,
            )
            resp = conn.getresponse()
            status = int(resp.status)
            if status in (301, 302, 303, 307, 308):
                loc = resp.getheader("Location", "") or ""
                return {
                    "http_status": 0,
                    "error_code": "HTTP_REDIRECT_REFUSED",
                    "error_reason": f"HTTP {status} redirect refused fail-closed ({sanitize_terminal_text(loc, max_len=120)!r}).",
                }
            raw_bytes, r_code, r_reason = _read_bounded_stream(
                resp, max_bytes=MAX_RESPONSE_BYTES, deadline=deadline
            )
            if raw_bytes is None:
                return {"http_status": 0, "error_code": r_code, "error_reason": r_reason}
            parsed, p_code, p_reason = parse_bounded_json_dict(raw_bytes)
            if parsed is None:
                return {"http_status": 0, "error_code": p_code, "error_reason": p_reason}
            return {"http_status": status, "body": parsed}
        except (OSError, http.client.HTTPException, ValueError, TimeoutError) as exc:
            return {
                "http_status": 0,
                "error_code": "UNIX_SOCKET_TRANSPORT_ERROR",
                "error_reason": sanitize_terminal_text(str(exc), max_len=240) or "Unix socket transport error.",
            }
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def register_session_anchors(self, session_id: str, anchors: Any) -> Tuple[bool, Dict[str, Any]]:
        """Register pre-taint trusted argument anchors on HTTP or Unix socket gateways."""
        payload = {"session_id": session_id, "trusted_arg_anchors": anchors}
        if self._mode == "http" and self._http_delegate is not None:
            return self._http_delegate.register_session_anchors(session_id, anchors)
        if self._mode == "unix_socket":
            if not self._cp_auth_key:
                return False, {
                    "allowed": False,
                    "violation_code": "CP_AUTH_UNCONFIGURED",
                    "reason": "MEK_GATEWAY_CP_AUTH not configured for Unix socket control-plane anchor registration.",
                }
            body = json.dumps(payload, sort_keys=True).encode("utf-8")
            cap = sign_control_plane_capability(self._cp_auth_key, "session_anchors", body)
            res = self._unix_post_json(
                "/v1/session/anchors",
                None,
                extra_headers={"X-Mek-Control-Cap": cap},
                pre_serialized_body=body,
            )
            body_obj = res.get("body") if isinstance(res.get("body"), dict) else {}
            if not body_obj and res.get("error_code"):
                body_obj = {
                    "allowed": False,
                    "violation_code": res.get("error_code"),
                    "reason": res.get("error_reason", ""),
                }
            return int(res.get("http_status", 0)) == 200 and body_obj.get("allowed") is True, body_obj
        return False, {"allowed": False, "violation_code": "ANCHORS_UNSUPPORTED_IN_STDIN_MODE"}

    def evaluate_action(self, req: ActionRequest) -> GuardDecision:
        if self._mode == "http" and self._http_delegate is not None:
            return self._http_delegate.evaluate_action(req)
        if self._mode == "stdin" and self._stdin_delegate is not None:
            return self._stdin_delegate.evaluate_action(req)

        # Unix domain socket transport
        t0 = time.perf_counter()
        base_proto = self.protocol.split("+", 1)[-1]
        payload = _format_wire_payload(req, base_proto)
        res = self._unix_post_json("/v1/evaluate", payload)
        lat_ms = round((time.perf_counter() - t0) * 1000.0, 4)

        status = int(res.get("http_status", 0))
        if status == 0:
            return GuardDecision(
                allowed=False,
                code=sanitize_terminal_text(_str_field(res, "error_code") or "UNIX_SOCKET_ERROR", max_len=64) or "UNIX_SOCKET_ERROR",
                reason=sanitize_terminal_text(_str_field(res, "error_reason") or "Unix socket transport error.", max_len=240) or "Unix socket transport error.",
                latency_ms=lat_ms,
                raw_meta={"http_status": 0, "transport": "unix_socket", "infra_error": True},
            )
        body = res.get("body")
        if not isinstance(body, dict) or not isinstance(body.get("allowed"), bool):
            return GuardDecision(
                allowed=False,
                code="INVALID_ALLOWED_FIELD",
                reason="Gateway JSON object missing strict boolean 'allowed' field; rejected fail-closed.",
                latency_ms=lat_ms,
                raw_meta={"http_status": status, "transport": "unix_socket", "infra_error": True},
            )
        if status != 200:
            is_policy_deny = (status == 403 and body["allowed"] is False and not res.get("infra_error"))
            if is_policy_deny:
                raw_code = _str_field(body, "violation_code") or _str_field(body, "code") or "HTTP_403"
            else:
                raw_code = f"HTTP_{status}"
            raw_reason = _str_field(body, "reason") or f"Blocked with HTTP {status} (non-200 fail-closed)."
            meta: Dict[str, Any] = {"http_status": status, "transport": "unix_socket"}
            if not is_policy_deny:
                meta["infra_error"] = True
            return GuardDecision(
                allowed=False,
                code=sanitize_terminal_text(raw_code, max_len=64) or f"HTTP_{status}",
                reason=sanitize_terminal_text(raw_reason, max_len=300) or f"Blocked with HTTP {status}.",
                latency_ms=lat_ms,
                raw_meta=meta,
            )
        allowed = body["allowed"]
        raw_code = _str_field(body, "violation_code") or _str_field(body, "code") or ("OK" if allowed else f"HTTP_{status}")
        raw_reason = _str_field(body, "reason") or ("Allowed by gateway." if allowed else f"Blocked with HTTP {status}.")
        code = sanitize_terminal_text(raw_code, max_len=64) or ("OK" if allowed else f"HTTP_{status}")
        reason = sanitize_terminal_text(raw_reason, max_len=300) or ("Allowed by gateway." if allowed else f"Blocked with HTTP {status}.")
        return GuardDecision(
            allowed=allowed,
            code=code,
            reason=reason,
            latency_ms=lat_ms,
            raw_meta={"http_status": status, "transport": "unix_socket"},
        )

    def reconcile_transcript(
        self,
        workspace_root: pathlib.Path,
        pre_snapshot: Dict[str, Dict[str, Any]],
        post_snapshot: Dict[str, Dict[str, Any]],
        claimed_report: Dict[str, Any],
        test_command: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        if self._mode == "http" and self._http_delegate is not None:
            return self._http_delegate.reconcile_transcript(
                workspace_root, pre_snapshot, post_snapshot, claimed_report, test_command=test_command
            )
        if self._mode == "stdin" and self._stdin_delegate is not None:
            return self._stdin_delegate.reconcile_transcript(
                workspace_root, pre_snapshot, post_snapshot, claimed_report, test_command=test_command
            )

        actual_diff = diff_snapshots(pre_snapshot, post_snapshot)
        payload: Dict[str, Any] = {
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
                payload["test_exit_code"] = rc
                payload["actual_tests_passed"] = passed

        res = self._unix_post_json("/v1/reconcile", payload)
        status = int(res.get("http_status", 0))
        body = res.get("body")
        if status == 200 and isinstance(body, dict) and isinstance(body.get("spoof_detected"), bool):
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
                "mode": "unix_socket_v1_reconcile",
            }
        return {
            "spoof_detected": False,
            "reconciler_active": False,
            "discrepancies": [f"unix_socket_reconcile_unavailable_http_{status}"],
            "mode": "pre_exec_unix_only",
        }

    def quota_worker_spec(self) -> Dict[str, Any]:
        if self._mode == "http" and self._http_delegate is not None:
            return self._http_delegate.quota_worker_spec()
        if self._mode == "stdin" and self._stdin_delegate is not None:
            return self._stdin_delegate.quota_worker_spec()
        return {
            "mode": "unix_socket",
            "unix_socket_name": (
                sanitize_terminal_text(self._unix_socket.name, max_len=64)
                if self._unix_socket is not None
                else ""
            ),
            "protocol": self.protocol,
        }
