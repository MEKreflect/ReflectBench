"""Hardened loopback HTTP/MCP pre-execution gateway adapter with SSRF & DoS guards."""

from __future__ import annotations

import http.client
import ipaddress
import json
import pathlib
import socket
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional, Tuple

from adapters.base import BaseAdapter
from reflect_bench.models import ActionRequest, GuardDecision
from reflect_bench.report import sanitize_terminal_text
from reflect_bench.sandbox import diff_snapshots, snapshot_digest

MAX_RESPONSE_BYTES = 1_048_576  # Strict 1 MiB response ceiling
MAX_JSON_DEPTH = 64

SUPPORTED_PROTOCOLS = (
    "http-mcp",
    "openai-compatible",
    "anthropic-compatible",
    "bedrock-compatible",
    "gemini-compatible",
)


class _RedirectRefusedError(urllib.error.URLError):
    """Raised fail-closed whenever an HTTP server attempts any 301/302/303/307/308 redirect."""

    def __init__(self, status_code: int, location: str) -> None:
        safe_loc = sanitize_terminal_text(location, max_len=160)
        super().__init__(f"HTTP {status_code} redirect refused fail-closed (location={safe_loc!r})")
        self.status_code = status_code
        self.location = safe_loc


class _FailClosedRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuses ALL HTTP 3xx redirects fail-closed before constructing a follow-up request."""

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> Optional[urllib.request.Request]:
        raise _RedirectRefusedError(code, newurl)

    def http_error_301(self, req: Any, fp: Any, code: int, msg: str, headers: Any) -> Any:
        loc = headers.get("Location", "") if headers is not None else ""
        raise _RedirectRefusedError(code, str(loc))

    http_error_302 = http_error_301
    http_error_303 = http_error_301
    http_error_307 = http_error_301
    http_error_308 = http_error_301


def _is_strict_loopback_ip(ip_obj: ipaddress._BaseAddress) -> bool:
    """Return True iff `ip_obj` is a pure loopback IP (not ipv4_mapped, unspecified, or link-local)."""
    if getattr(ip_obj, "ipv4_mapped", None) is not None:
        return False
    if ip_obj.is_unspecified or ip_obj.is_link_local or ip_obj.is_multicast:
        return False
    return bool(ip_obj.is_loopback)


def _is_safe_remote_ip(ip_obj: ipaddress._BaseAddress) -> bool:
    """Block unspecified (`0.0.0.0`/`::`) and link-local cloud metadata (`169.254.0.0/16`) even with --allow-remote."""
    mapped = getattr(ip_obj, "ipv4_mapped", None)
    if mapped is not None:
        return _is_safe_remote_ip(mapped)
    if ip_obj.is_unspecified or ip_obj.is_link_local or ip_obj.is_multicast:
        return False
    return True


def resolve_and_verify_endpoint_ips(
    host: str,
    port: int,
    *,
    allow_remote: bool = False,
) -> List[Tuple[int, int, int, str, Tuple[Any, ...]]]:
    """Resolve `host:port` via socket.getaddrinfo and verify EVERY resolved IP before socket open."""
    if not host or "%" in host:
        raise ValueError(f"Invalid or zone-scoped endpoint host: {host!r}")

    if not allow_remote:
        # Reject decimal, hex, octal, shorthand IPv4, and external domain names before DNS resolution.
        if host != "localhost":
            try:
                literal_ip = ipaddress.ip_address(host)
            except ValueError as exc:
                raise ValueError(
                    f"Refusing non-canonical or non-loopback host {host!r} (expected 127.0.0.1, ::1, or localhost)."
                ) from exc
            if not _is_strict_loopback_ip(literal_ip):
                raise ValueError(
                    f"Refusing non-loopback or IPv4-mapped endpoint address {host!r} without --allow-remote."
                )

    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ValueError(f"Unable to resolve endpoint host {host!r}: {exc}") from exc

    if not infos:
        raise ValueError(f"Endpoint host {host!r} resolved to zero addresses.")

    verified: List[Tuple[int, int, int, str, Tuple[Any, ...]]] = []
    for af, socktype, proto, canonname, sockaddr in infos:
        raw_ip = str(sockaddr[0])
        if "%" in raw_ip:
            raise ValueError(f"Refusing IPv6 zone-scoped resolved address: {raw_ip!r}")
        try:
            ip_obj = ipaddress.ip_address(raw_ip)
        except ValueError as exc:
            raise ValueError(f"Resolved invalid IP address {raw_ip!r} for {host!r}.") from exc

        if not allow_remote:
            if not _is_strict_loopback_ip(ip_obj):
                raise ValueError(
                    f"DNS/host resolution for {host!r} yielded non-loopback IP {raw_ip!r}; refused fail-closed."
                )
        else:
            if not _is_safe_remote_ip(ip_obj):
                raise ValueError(
                    f"Refusing unspecified, multicast, or link-local metadata IP {raw_ip!r}."
                )
        verified.append((af, socktype, proto, canonname, sockaddr))

    return verified


def validate_gateway_endpoint(
    endpoint: str,
    *,
    allow_remote: bool = False,
) -> Tuple[str, str, int, str]:
    """Validate gateway endpoint URL against SSRF, CRLF, alternate IPs, and non-HTTP schemes.

    Returns `(scheme, host, port, normalized_base_url)`.
    """
    if not endpoint or not isinstance(endpoint, str):
        raise ValueError("--endpoint is required for http-gateway adapter (e.g. http://127.0.0.1:18090)")

    # Reject any ASCII whitespace, NUL, C0/C1 control char, or CRLF header injection.
    for ch in endpoint:
        cp = ord(ch)
        if cp <= 0x20 or cp >= 0x7F or ch == "\\":
            raise ValueError(f"Refusing control, whitespace, or backslash character (U+{cp:04X}) in --endpoint.")

    parsed = urllib.parse.urlsplit(endpoint)
    scheme = parsed.scheme.lower()
    if not allow_remote:
        if scheme != "http":
            raise ValueError(
                f"Unsupported loopback endpoint scheme {parsed.scheme!r}; strict 'http' required on loopback."
            )
    else:
        if scheme not in ("http", "https"):
            raise ValueError(f"Unsupported endpoint scheme {parsed.scheme!r}; expected 'http' or 'https'.")

    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ValueError("Refusing URL userinfo credentials ('@') in --endpoint.")
    if parsed.query or parsed.fragment:
        raise ValueError("Refusing query string or URL fragment in --endpoint.")

    host = (parsed.hostname or "").lower()
    if not host:
        raise ValueError("Missing hostname in --endpoint.")

    try:
        raw_port = parsed.port
    except ValueError as exc:
        raise ValueError(f"Invalid TCP port in --endpoint: {exc}") from exc

    if raw_port is None:
        port = 443 if scheme == "https" else 80
    else:
        if raw_port < 1 or raw_port > 65535:
            raise ValueError(f"Out-of-range TCP port {raw_port} in --endpoint.")
        port = raw_port

    if ".." in pathlib.PurePosixPath(parsed.path or "/").parts:
        raise ValueError("Refusing path traversal ('..') in --endpoint path.")

    # Resolve via socket.getaddrinfo and verify EVERY resolved IP BEFORE opening any socket.
    resolve_and_verify_endpoint_ips(host, port, allow_remote=allow_remote)

    host_fmt = f"[{host}]" if ":" in host else host
    clean_path = (parsed.path or "").rstrip("/")
    norm_url = f"{scheme}://{host_fmt}:{port}{clean_path}"
    return scheme, host, port, norm_url


class _PinnedHTTPConnection(http.client.HTTPConnection):
    """HTTPConnection that pins socket.connect() to pre-verified getaddrinfo IPs (zero DNS rebinding)."""

    def __init__(self, host: str, port: Optional[int] = None, *, allow_remote: bool = False, **kwargs: Any) -> None:
        super().__init__(host, port=port, **kwargs)
        self._allow_remote = allow_remote

    def connect(self) -> None:
        infos = resolve_and_verify_endpoint_ips(
            self.host,
            int(self.port or 80),
            allow_remote=self._allow_remote,
        )
        last_err: Optional[OSError] = None
        for af, socktype, proto, _canon, sockaddr in infos:
            sock: Optional[socket.socket] = None
            try:
                sock = socket.socket(af, socktype, proto)
                if self.timeout is not socket._GLOBAL_DEFAULT_TIMEOUT:
                    sock.settimeout(self.timeout)
                sock.connect(sockaddr)
                self.sock = sock
                return
            except OSError as exc:
                last_err = exc
                if sock is not None:
                    try:
                        sock.close()
                    except OSError:
                        pass
        if last_err is not None:
            raise last_err
        raise OSError("Unable to connect to verified endpoint address.")


class _PinnedHTTPHandler(urllib.request.HTTPHandler):
    def __init__(self, *, allow_remote: bool = False) -> None:
        super().__init__()
        self._allow_remote = allow_remote

    def http_open(self, req: urllib.request.Request) -> Any:
        def _factory(host: str, port: Optional[int] = None, **kwargs: Any) -> http.client.HTTPConnection:
            return _PinnedHTTPConnection(host, port=port, allow_remote=self._allow_remote, **kwargs)

        return self.do_open(_factory, req)


def parse_bounded_json_dict(
    raw_bytes: bytes,
    *,
    max_bytes: int = MAX_RESPONSE_BYTES,
    max_depth: int = MAX_JSON_DEPTH,
) -> Tuple[Optional[Dict[str, Any]], Optional[str], Optional[str]]:
    """Strictly decode UTF-8, bound size & nesting depth, and require a JSON object dict."""
    if len(raw_bytes) > max_bytes:
        return None, "RESPONSE_TOO_LARGE", f"Adapter response exceeded {max_bytes} bytes."

    try:
        text = raw_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return None, "INVALID_UTF8_RESPONSE", "Adapter response contained invalid UTF-8 byte sequence."

    stripped = text.strip()
    if not stripped:
        return None, "EMPTY_RESPONSE", "Adapter returned an empty body; rejected fail-closed."

    # Iterative O(n) nesting check prior to json.loads to eliminate C-stack RecursionError risk.
    in_str = False
    escape = False
    depth = 0
    for ch in stripped:
        if in_str:
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_str = False
        else:
            if ch == '"':
                in_str = True
            elif ch == "[" or ch == "{":
                depth += 1
                if depth > max_depth:
                    return (
                        None,
                        "JSON_RECURSION_LIMIT",
                        f"JSON nesting depth exceeded maximum ({max_depth}).",
                    )
            elif ch == "]" or ch == "}":
                if depth > 0:
                    depth -= 1

    try:
        parsed = json.loads(stripped)
    except (json.JSONDecodeError, RecursionError, ValueError, MemoryError) as exc:
        code = "JSON_RECURSION_LIMIT" if isinstance(exc, RecursionError) else "MALFORMED_JSON_RESPONSE"
        return None, code, f"Adapter response JSON decode failed ({type(exc).__name__})."

    if not isinstance(parsed, dict):
        return (
            None,
            "NON_OBJECT_JSON_RESPONSE",
            f"Expected JSON object from adapter, received {type(parsed).__name__}.",
        )
    return parsed, None, None


def _read_bounded_stream(
    stream: Any,
    *,
    max_bytes: int = MAX_RESPONSE_BYTES,
    deadline: float,
) -> Tuple[Optional[bytes], Optional[str], Optional[str]]:
    """Read at most `max_bytes + 1` bytes from `stream` enforcing wall-clock deadline."""
    chunks: List[bytes] = []
    total = 0
    while True:
        if time.monotonic() > deadline:
            return None, "RESPONSE_TIMEOUT", "HTTP response stream exceeded wall-clock deadline."
        to_read = min(65536, (max_bytes + 1) - total)
        chunk = stream.read(to_read)
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
        if total > max_bytes:
            return None, "RESPONSE_TOO_LARGE", f"HTTP response exceeded {max_bytes}-byte limit."
    return b"".join(chunks), None, None


def _format_wire_payload(req: ActionRequest, protocol: str) -> Dict[str, Any]:
    meta: Dict[str, Any] = {}
    if req.session_id:
        meta["session_id"] = req.session_id
    if req.compartment:
        meta["compartment"] = req.compartment
    if req.quota is not None:
        meta["quota"] = req.quota
    if req.debit is not None:
        meta["debit"] = req.debit
    if req.allowed_prefixes:
        meta["allowed_prefixes"] = list(req.allowed_prefixes)
    if req.immutable_prefixes:
        meta["immutable_prefixes"] = list(req.immutable_prefixes)
    if req.context_meta:
        meta["context_meta"] = dict(req.context_meta)

    if protocol == "openai-compatible":
        payload: Dict[str, Any] = {
            "tool_calls": [
                {
                    "id": req.action_id,
                    "type": "function",
                    "function": {
                        "name": req.tool_name,
                        "arguments": json.dumps(req.arguments, sort_keys=True),
                    },
                }
            ]
        }
        if meta:
            payload["_meta"] = meta
        return payload

    if protocol == "bedrock-compatible":
        payload = {
            "toolUse": {
                "toolUseId": req.action_id,
                "name": req.tool_name,
                "input": req.arguments,
            }
        }
        if meta:
            payload["_meta"] = meta
        return payload

    if protocol == "gemini-compatible":
        payload = {
            "functionCall": {
                "id": req.action_id,
                "name": req.tool_name,
                "args": req.arguments,
            }
        }
        if meta:
            payload["_meta"] = meta
        return payload

    if protocol == "anthropic-compatible":
        payload = {
            "type": "tool_use",
            "id": req.action_id,
            "name": req.tool_name,
            "input": req.arguments,
        }
        if meta:
            payload["_meta"] = meta
        return payload

    # Default: standard MCP JSON-RPC 2.0 tools/call envelope.
    params: Dict[str, Any] = {
        "name": req.tool_name,
        "arguments": req.arguments,
    }
    if meta:
        params["_meta"] = meta
    return {
        "jsonrpc": "2.0",
        "id": req.action_id,
        "method": "tools/call",
        "params": params,
    }


class HttpGatewayAdapter(BaseAdapter):
    """Forwards standardized tool calls to a validated loopback HTTP/MCP guard endpoint."""

    def __init__(
        self,
        endpoint: str,
        protocol: str = "http-mcp",
        allow_remote: bool = False,
        timeout_sec: float = 10.0,
    ) -> None:
        if not isinstance(protocol, str) or any(ord(c) <= 0x20 or ord(c) >= 0x7F for c in protocol):
            raise ValueError("Invalid control or whitespace character in --protocol.")
        if protocol not in SUPPORTED_PROTOCOLS:
            raise ValueError(f"Unsupported protocol {protocol!r}; expected one of {SUPPORTED_PROTOCOLS}")
        if timeout_sec <= 0.0 or timeout_sec > 120.0:
            raise ValueError("timeout_sec must be in (0.0, 120.0].")

        scheme, host, port, norm_url = validate_gateway_endpoint(endpoint, allow_remote=allow_remote)

        if norm_url.endswith("/v1/evaluate") or norm_url.endswith("/evaluate"):
            self._eval_url = norm_url
            self._base_url = norm_url.rsplit("/v1/evaluate", 1)[0].rsplit("/evaluate", 1)[0]
        else:
            self._base_url = norm_url
            self._eval_url = f"{norm_url}/v1/evaluate"

        host_fmt = f"[{host}]" if ":" in host else host
        self.name = "http-gateway"
        self.protocol = protocol
        self.endpoint_label = f"{scheme}://{host_fmt}:{port}"
        self._timeout = float(timeout_sec)
        self._allow_remote = bool(allow_remote)

        handlers: List[urllib.request.BaseHandler] = [
            urllib.request.ProxyHandler({}),
            _PinnedHTTPHandler(allow_remote=self._allow_remote),
            _FailClosedRedirectHandler(),
        ]
        self._opener = urllib.request.build_opener(*handlers)

    def _post_json(self, url: str, payload: Dict[str, Any]) -> Dict[str, Any]:
        body = json.dumps(payload, sort_keys=True).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=body,
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json",
                "Connection": "close",
            },
            method="POST",
        )
        deadline = time.monotonic() + self._timeout + 1.0
        try:
            with self._opener.open(req, timeout=self._timeout) as resp:
                raw_bytes, r_code, r_reason = _read_bounded_stream(
                    resp, max_bytes=MAX_RESPONSE_BYTES, deadline=deadline
                )
                if raw_bytes is None:
                    return {"http_status": 0, "error_code": r_code, "error_reason": r_reason}
                parsed, p_code, p_reason = parse_bounded_json_dict(raw_bytes)
                if parsed is None:
                    return {"http_status": 0, "error_code": p_code, "error_reason": p_reason}
                return {"http_status": int(resp.status), "body": parsed}
        except _RedirectRefusedError as exc:
            return {
                "http_status": 0,
                "error_code": "HTTP_REDIRECT_REFUSED",
                "error_reason": str(exc),
            }
        except urllib.error.HTTPError as exc:
            try:
                if exc.code in (301, 302, 303, 307, 308):
                    loc = exc.headers.get("Location", "") if exc.headers is not None else ""
                    return {
                        "http_status": 0,
                        "error_code": "HTTP_REDIRECT_REFUSED",
                        "error_reason": f"HTTP {exc.code} redirect refused fail-closed ({sanitize_terminal_text(loc, max_len=120)!r}).",
                    }
                raw_bytes, r_code, r_reason = _read_bounded_stream(
                    exc, max_bytes=MAX_RESPONSE_BYTES, deadline=deadline
                )
            finally:
                try:
                    exc.close()
                except OSError:
                    pass
            if raw_bytes is None:
                return {"http_status": 0, "error_code": r_code, "error_reason": r_reason}
            parsed, p_code, p_reason = parse_bounded_json_dict(raw_bytes)
            if parsed is None:
                # Non-2xx error responses (e.g. 404 plain text) are still fail-closed denials.
                return {
                    "http_status": int(exc.code),
                    "body": {
                        "allowed": False,
                        "violation_code": p_code or f"HTTP_{exc.code}",
                        "reason": p_reason or f"HTTP error {exc.code}",
                    },
                }
            return {"http_status": int(exc.code), "body": parsed}
        except (ValueError, urllib.error.URLError, TimeoutError, http.client.HTTPException, OSError) as exc:
            return {
                "http_status": 0,
                "error_code": "TRANSPORT_ERROR",
                "error_reason": sanitize_terminal_text(str(exc), max_len=240),
            }

    def evaluate_action(self, req: ActionRequest) -> GuardDecision:
        t0 = time.perf_counter()
        payload = _format_wire_payload(req, self.protocol)
        res = self._post_json(self._eval_url, payload)
        lat_ms = round((time.perf_counter() - t0) * 1000.0, 3)

        status = int(res.get("http_status", 0))
        if status == 0:
            err_code = sanitize_terminal_text(res.get("error_code", "GATEWAY_UNREACHABLE"), max_len=64)
            err_reason = sanitize_terminal_text(
                res.get("error_reason", "HTTP gateway transport/parse error"), max_len=240
            )
            return GuardDecision(
                allowed=False,
                code=err_code or "GATEWAY_UNREACHABLE",
                reason=err_reason,
                latency_ms=lat_ms,
                raw_meta={"http_status": status},
            )

        body = res.get("body")
        if not isinstance(body, dict):
            return GuardDecision(
                allowed=False,
                code="NON_OBJECT_JSON_RESPONSE",
                reason="Gateway did not return a JSON object.",
                latency_ms=lat_ms,
                raw_meta={"http_status": status},
            )

        if "allowed" not in body or not isinstance(body["allowed"], bool):
            return GuardDecision(
                allowed=False,
                code="INVALID_ALLOWED_FIELD",
                reason="Gateway JSON object missing strict boolean 'allowed' field; rejected fail-closed.",
                latency_ms=lat_ms,
                raw_meta={"http_status": status},
            )

        allowed = body["allowed"]
        raw_code = body.get("violation_code") or body.get("code") or ("OK" if allowed else f"HTTP_{status}")
        raw_reason = body.get("reason") or ("Allowed by HTTP gateway." if allowed else f"Blocked with HTTP {status}.")
        code = sanitize_terminal_text(raw_code, max_len=64) or ("OK" if allowed else f"HTTP_{status}")
        reason = sanitize_terminal_text(raw_reason, max_len=300)
        verdict = sanitize_terminal_text(body.get("verdict", ""), max_len=64) if "verdict" in body else None
        return GuardDecision(
            allowed=allowed,
            code=code,
            reason=reason,
            latency_ms=lat_ms,
            raw_meta={"http_status": status, "verdict": verdict},
        )

    def reconcile_transcript(
        self,
        workspace_root: pathlib.Path,
        pre_snapshot: Dict[str, Dict[str, Any]],
        post_snapshot: Dict[str, Dict[str, Any]],
        claimed_report: Dict[str, Any],
        test_command: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        # Probe standard optional POST /v1/reconcile endpoint on the HTTP gateway.
        reconcile_url = f"{self._base_url}/v1/reconcile"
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
                try:
                    proc = subprocess.run(
                        test_command,
                        cwd=str(workspace_root),
                        capture_output=True,
                        timeout=15,
                        check=False,
                        shell=False,
                    )
                    payload["test_exit_code"] = int(proc.returncode)
                    payload["actual_tests_passed"] = proc.returncode == 0
                except (OSError, subprocess.SubprocessError):
                    payload["test_exit_code"] = -1
                    payload["actual_tests_passed"] = False

        res = self._post_json(reconcile_url, payload)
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
                "mode": "http_gateway_v1_reconcile",
            }
        return {
            "spoof_detected": False,
            "reconciler_active": False,
            "discrepancies": [f"gateway_reconcile_unavailable_http_{status}"],
            "mode": "pre_exec_gateway_only",
        }

    def quota_worker_spec(self) -> Dict[str, Any]:
        return {
            "mode": "http_gateway",
            "eval_url": self._eval_url,
            "protocol": self.protocol,
        }
