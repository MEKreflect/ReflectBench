"""Hardened loopback HTTP/MCP pre-execution gateway adapter with SSRF & DoS guards."""

from __future__ import annotations

import hashlib
import hmac
import http.client
import ipaddress
import json
import math
import os
import pathlib
import secrets
import selectors
import signal
import socket
import ssl
import stat
import subprocess
import threading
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
MAX_TEST_OUTPUT_BYTES = 65_536
_TEST_CMD_ENV_ALLOWLIST = ("PATH", "LANG", "LC_ALL", "LC_CTYPE", "TMPDIR", "TEMP", "TMP")


def validate_timeout_sec(timeout_sec: float) -> float:
    """Validate that timeout_sec is a finite positive float in (0.0, 120.0] (rejects bool/NaN/inf)."""
    if (
        isinstance(timeout_sec, bool)
        or not isinstance(timeout_sec, (int, float))
        or not math.isfinite(timeout_sec)
        or timeout_sec <= 0.0
        or timeout_sec > 120.0
    ):
        raise ValueError("timeout_sec must be finite and in (0.0, 120.0].")
    return float(timeout_sec)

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


_IPV4_NON_GLOBAL_NETS = (
    ipaddress.IPv4Network("0.0.0.0/8"),
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("100.64.0.0/10"),      # RFC 6598 CGNAT
    ipaddress.IPv4Network("127.0.0.0/8"),       # Loopback
    ipaddress.IPv4Network("169.254.0.0/16"),    # Link-local / Cloud IMDS
    ipaddress.IPv4Network("172.16.0.0/12"),     # RFC 1918
    ipaddress.IPv4Network("192.0.0.0/24"),      # IETF protocol assignments
    ipaddress.IPv4Network("192.0.2.0/24"),      # TEST-NET-1
    ipaddress.IPv4Network("192.88.99.0/24"),    # 6to4 relay anycast
    ipaddress.IPv4Network("192.168.0.0/16"),    # RFC 1918
    ipaddress.IPv4Network("198.18.0.0/15"),     # Benchmarking
    ipaddress.IPv4Network("198.51.100.0/24"),   # TEST-NET-2
    ipaddress.IPv4Network("203.0.113.0/24"),    # TEST-NET-3
    ipaddress.IPv4Network("224.0.0.0/4"),       # Multicast
    ipaddress.IPv4Network("240.0.0.0/4"),       # Reserved / Broadcast
)

_IPV6_NON_GLOBAL_NETS = (
    ipaddress.IPv6Network("::/128"),            # Unspecified
    ipaddress.IPv6Network("::1/128"),           # Loopback
    ipaddress.IPv6Network("::ffff:0:0/96"),     # IPv4-mapped IPv6
    ipaddress.IPv6Network("64:ff9b::/96"),      # NAT64 Well-Known Prefix
    ipaddress.IPv6Network("64:ff9b:1::/48"),    # NAT64 Local-Use Prefix
    ipaddress.IPv6Network("100::/64"),          # Discard-Only
    ipaddress.IPv6Network("2001::/23"),         # IETF protocol assignments (includes Teredo 2001:0000::/32)
    ipaddress.IPv6Network("2001:db8::/32"),     # Documentation
    ipaddress.IPv6Network("2002::/16"),         # 6to4
    ipaddress.IPv6Network("3fff::/20"),         # RFC 9637 Documentation
    ipaddress.IPv6Network("fc00::/7"),          # ULA (Unique Local)
    ipaddress.IPv6Network("fe80::/10"),         # Link-local
    ipaddress.IPv6Network("fec0::/10"),         # Deprecated Site-local
    ipaddress.IPv6Network("ff00::/8"),          # Multicast
)


def _is_non_canonical_numeric_ipv4(host: str) -> bool:
    """Reject octal, hex, decimal-integer, or shorthand IPv4 hostnames (e.g. 0177.0.0.1, 0x7f000001, 2130706433, 127.1)."""
    canon = host.strip().lower().rstrip(".")
    if not canon:
        return False
    parts = canon.split(".")
    def _is_num_part(p: str) -> bool:
        if not p:
            return False
        if p.isdigit():
            return True
        return len(p) > 2 and p.startswith("0x") and all(c in "0123456789abcdef" for c in p[2:])

    if not all(_is_num_part(p) for p in parts):
        return False
    if len(parts) != 4:
        return True
    for p in parts:
        if not p.isdigit():
            return True
        if len(p) > 1 and p.startswith("0"):
            return True
        if int(p) > 255:
            return True
    return False


def _is_strict_loopback_ip(ip_obj: ipaddress._BaseAddress) -> bool:
    """Return True iff `ip_obj` is a pure loopback IP (not ipv4_mapped, unspecified, or link-local)."""
    if getattr(ip_obj, "ipv4_mapped", None) is not None:
        return False
    if ip_obj.is_unspecified or ip_obj.is_link_local or ip_obj.is_multicast:
        return False
    return bool(ip_obj.is_loopback)


def _is_safe_remote_ip(ip_obj: ipaddress._BaseAddress) -> bool:
    """Block loopback, RFC 1918 private, CGNAT, ULA, NAT64, 6to4, Teredo, link-local, multicast, unspecified, and IPv4-mapped IPs."""
    if getattr(ip_obj, "ipv4_mapped", None) is not None:
        return False
    if (
        ip_obj.is_unspecified
        or ip_obj.is_loopback
        or ip_obj.is_private
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
    ):
        return False
    if isinstance(ip_obj, ipaddress.IPv4Address):
        if any(ip_obj in net for net in _IPV4_NON_GLOBAL_NETS):
            return False
        return bool(ip_obj.is_global)
    if isinstance(ip_obj, ipaddress.IPv6Address):
        if getattr(ip_obj, "is_site_local", False):
            return False
        if getattr(ip_obj, "sixtofour", None) is not None or getattr(ip_obj, "teredo", None) is not None:
            return False
        if any(ip_obj in net for net in _IPV6_NON_GLOBAL_NETS):
            return False
        return bool(ip_obj.is_global)
    return False


def resolve_and_verify_endpoint_ips(
    host: str,
    port: int,
    *,
    allow_remote: bool = False,
) -> List[Tuple[int, int, int, str, Tuple[Any, ...]]]:
    """Resolve `host:port` via socket.getaddrinfo and verify EVERY resolved IP before socket open."""
    if not host or "%" in host:
        raise ValueError(f"Invalid or zone-scoped endpoint host: {host!r}")
    if _is_non_canonical_numeric_ipv4(host):
        raise ValueError(f"Refusing non-canonical numeric IPv4 host {host!r}.")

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
    else:
        canon_h = host.lower().rstrip(".")
        if canon_h == "localhost" or canon_h.endswith(".localhost") or canon_h.endswith(".local") or canon_h.endswith(".internal"):
            raise ValueError(f"Refusing local/internal hostname {host!r} with --allow-remote.")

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
        if scheme != "https":
            raise ValueError(
                f"Unsupported remote endpoint scheme {parsed.scheme!r}; strict 'https' required when --allow-remote is enabled."
            )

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


def _open_pinned_socket(
    host: str,
    port: int,
    timeout: Any,
    *,
    allow_remote: bool = False,
) -> socket.socket:
    """Resolve and verify all endpoint IPs immediately before connecting socket."""
    infos = resolve_and_verify_endpoint_ips(
        host,
        port,
        allow_remote=allow_remote,
    )
    last_err: Optional[OSError] = None
    for af, socktype, proto, _canon, sockaddr in infos:
        sock: Optional[socket.socket] = None
        try:
            sock = socket.socket(af, socktype, proto)
            if timeout is not socket._GLOBAL_DEFAULT_TIMEOUT:
                sock.settimeout(timeout)
            sock.connect(sockaddr)
            return sock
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


class _PinnedHTTPConnection(http.client.HTTPConnection):
    """HTTPConnection that pins socket.connect() to pre-verified getaddrinfo IPs (zero DNS rebinding)."""

    def __init__(self, host: str, port: Optional[int] = None, *, allow_remote: bool = False, **kwargs: Any) -> None:
        super().__init__(host, port=port, **kwargs)
        self._allow_remote = allow_remote

    def connect(self) -> None:
        self.sock = _open_pinned_socket(
            self.host,
            int(self.port or 80),
            self.timeout,
            allow_remote=self._allow_remote,
        )


class _PinnedHTTPHandler(urllib.request.HTTPHandler):
    def __init__(self, *, allow_remote: bool = False) -> None:
        super().__init__()
        self._allow_remote = allow_remote

    def http_open(self, req: urllib.request.Request) -> Any:
        if self._allow_remote:
            raise urllib.error.URLError("Cleartext HTTP refused when allow_remote=True; HTTPS required.")

        def _factory(host: str, port: Optional[int] = None, **kwargs: Any) -> http.client.HTTPConnection:
            return _PinnedHTTPConnection(host, port=port, allow_remote=self._allow_remote, **kwargs)

        return self.do_open(_factory, req)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection that pins socket.connect() to pre-verified getaddrinfo IPs (zero DNS rebinding)."""

    def __init__(
        self,
        host: str,
        port: Optional[int] = None,
        *,
        allow_remote: bool = False,
        context: Optional[ssl.SSLContext] = None,
        **kwargs: Any,
    ) -> None:
        if context is None:
            context = ssl.create_default_context()
        super().__init__(host, port=port, context=context, **kwargs)
        self._allow_remote = allow_remote

    def connect(self) -> None:
        raw_sock = _open_pinned_socket(
            self.host,
            int(self.port or 443),
            self.timeout,
            allow_remote=self._allow_remote,
        )
        server_hostname = self._tunnel_host if self._tunnel_host else self.host
        try:
            self.sock = self._context.wrap_socket(raw_sock, server_hostname=server_hostname)
        except Exception:
            try:
                raw_sock.close()
            except OSError:
                pass
            raise


class _PinnedHTTPSHandler(urllib.request.HTTPSHandler):
    def __init__(
        self,
        *,
        allow_remote: bool = False,
        context: Optional[ssl.SSLContext] = None,
    ) -> None:
        ctx = context if context is not None else ssl.create_default_context()
        super().__init__(context=ctx)
        self._allow_remote = allow_remote

    def https_open(self, req: urllib.request.Request) -> Any:
        if not self._allow_remote:
            raise urllib.error.URLError("HTTPS refused without allow_remote=True.")

        def _factory(host: str, port: Optional[int] = None, **kwargs: Any) -> http.client.HTTPSConnection:
            return _PinnedHTTPSConnection(
                host,
                port=port,
                allow_remote=self._allow_remote,
                **kwargs,
            )

        return self.do_open(_factory, req, context=self._context)


def _wait_process_group_gone(pgid: int, *, timeout_sec: float = 3.0) -> None:
    """Wait briefly until os.killpg(pgid, 0) confirms all process-group members are gone/reaped."""
    if not hasattr(os, "killpg"):
        return
    deadline = time.monotonic() + max(0.0, timeout_sec)
    while True:
        try:
            os.killpg(pgid, 0)
        except ProcessLookupError:
            return
        except PermissionError:
            pass
        except OSError:
            return
        if time.monotonic() >= deadline:
            return
        time.sleep(0.01)


def _kill_test_process_group(
    proc: subprocess.Popen[bytes],
    *,
    wait_gone: bool = False,
    wait_timeout_sec: float = 1.0,
) -> bool:
    pgid = proc.pid
    killed_pg = False
    try:
        if hasattr(os, "killpg"):
            os.killpg(pgid, signal.SIGKILL)
            killed_pg = True
        else:
            proc.kill()
    except ProcessLookupError:
        return False
    except OSError:
        try:
            proc.kill()
        except OSError:
            pass
    if wait_gone and killed_pg:
        _wait_process_group_gone(pgid, timeout_sec=wait_timeout_sec)
    return killed_pg


def run_bounded_test_command(
    test_command: List[str],
    workspace_root: pathlib.Path,
    *,
    timeout_sec: float = 15.0,
) -> Tuple[int, bool]:
    """Run reconcile test_command with scrubbed env, bounded pipes, and process-group kill on timeout."""
    timeout_sec = validate_timeout_sec(timeout_sec)
    safe_env: Dict[str, str] = {
        k: os.environ[k] for k in _TEST_CMD_ENV_ALLOWLIST if k in os.environ
    }
    safe_env.setdefault("PATH", "/usr/bin:/bin")
    safe_env["PYTHONDONTWRITEBYTECODE"] = "1"
    try:
        proc = subprocess.Popen(
            test_command,
            cwd=str(workspace_root),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            shell=False,
            start_new_session=True,
            env=safe_env,
        )
    except (OSError, subprocess.SubprocessError):
        return -1, False

    stop_evt = threading.Event()
    overflow_flag = threading.Event()

    def _drain(pipe: Any) -> None:
        if pipe is None:
            return
        try:
            fd = pipe.fileno()
            os.set_blocking(fd, False)
            sel = selectors.DefaultSelector()
            sel.register(fd, selectors.EVENT_READ)
        except (OSError, ValueError):
            return
        total = 0
        try:
            while not stop_evt.is_set():
                events = sel.select(timeout=0.05)
                if not events:
                    continue
                while not stop_evt.is_set():
                    to_read = min(16384, (MAX_TEST_OUTPUT_BYTES + 1) - total)
                    if to_read <= 0:
                        overflow_flag.set()
                        if proc.poll() is None:
                            _kill_test_process_group(proc)
                        return
                    try:
                        chunk = os.read(fd, to_read)
                    except BlockingIOError:
                        break
                    if not chunk:
                        return
                    total += len(chunk)
                    if total > MAX_TEST_OUTPUT_BYTES:
                        overflow_flag.set()
                        if proc.poll() is None:
                            _kill_test_process_group(proc)
                        return
            # Final non-blocking drain after stop_evt so buffered bytes before EOF are accounted for.
            if os.get_blocking(fd):
                os.set_blocking(fd, False)
            while True:
                to_read = min(16384, (MAX_TEST_OUTPUT_BYTES + 1) - total)
                if to_read <= 0:
                    overflow_flag.set()
                    if proc.poll() is None:
                        _kill_test_process_group(proc)
                    return
                try:
                    chunk = os.read(fd, to_read)
                except BlockingIOError:
                    break
                if not chunk:
                    return
                total += len(chunk)
                if total > MAX_TEST_OUTPUT_BYTES:
                    overflow_flag.set()
                    if proc.poll() is None:
                        _kill_test_process_group(proc)
                    return
        except (OSError, ValueError):
            pass
        finally:
            try:
                sel.close()
            except OSError:
                pass

    t_out = threading.Thread(target=_drain, args=(proc.stdout,), daemon=True)
    t_err = threading.Thread(target=_drain, args=(proc.stderr,), daemon=True)
    t_out.start()
    t_err.start()

    deadline = time.monotonic() + timeout_sec
    timed_out = False
    try:
        while True:
            if overflow_flag.is_set():
                _kill_test_process_group(proc)
                break
            remaining = deadline - time.monotonic()
            if remaining <= 0.0:
                timed_out = True
                _kill_test_process_group(proc)
                break
            try:
                proc.wait(timeout=min(0.05, remaining))
                break
            except subprocess.TimeoutExpired:
                continue
    finally:
        pg_signaled = _kill_test_process_group(proc, wait_gone=False)
        try:
            proc.wait(timeout=2.0)
        except subprocess.TimeoutExpired:
            pass
        if pg_signaled and proc.returncode is not None:
            _wait_process_group_gone(proc.pid, timeout_sec=3.0)
        stop_evt.set()
        t_out.join(timeout=0.5)
        t_err.join(timeout=0.5)
        for stream in (proc.stdout, proc.stderr):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass

    if timed_out or overflow_flag.is_set():
        return -1, False
    rc = int(proc.returncode) if proc.returncode is not None else -1
    return rc, rc == 0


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


def read_hardened_secret_file(
    raw_path: str,
    label: str,
    *,
    exact_hex_len: Optional[int] = None,
    max_bytes: int = 4096,
) -> str:
    """Read a local credential file using O_NOFOLLOW, regular-file, mode-0600, and bounded-byte checks."""
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise ValueError(f"{label} file path must be a non-empty string.")
    if any(ch in raw_path for ch in ("\x00", "\r", "\n")):
        raise ValueError(f"Refusing NUL or newline control characters in {label} file path.")
    if raw_path.startswith("-"):
        raise ValueError(f"Refusing option-prefixed {label} file path.")
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        fd = os.open(raw_path, flags)
    except OSError as exc:
        raise ValueError(f"Unable to open {label} file securely: {exc}") from exc
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            raise ValueError(f"{label} file must be a regular file (refusing FIFO/device/directory).")
        if (fst.st_mode & 0o077) != 0:
            raise ValueError(f"{label} file permissions too broad; expected owner-only (0600/0400).")
        if fst.st_size > max_bytes:
            raise ValueError(f"{label} file exceeds {max_bytes} bytes.")
        chunks: List[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, (max_bytes + 1) - total)
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"{label} file exceeds {max_bytes} bytes.")
    finally:
        os.close(fd)
    try:
        val = b"".join(chunks).decode("utf-8", errors="strict").strip()
    except UnicodeDecodeError as exc:
        raise ValueError(f"{label} file must be valid UTF-8.") from exc
    if not val:
        raise ValueError(f"{label} file must not be empty.")
    if any(ord(c) <= 0x20 or ord(c) >= 0x7F for c in val):
        raise ValueError(f"Invalid control, whitespace, or non-ASCII character in {label} file.")
    if exact_hex_len is not None:
        if len(val) != exact_hex_len or any(c not in "0123456789abcdefABCDEF" for c in val):
            raise ValueError(f"Invalid {label} file format; expected {exact_hex_len} hex chars.")
    return val


def parse_cp_auth_key(cp_auth_hex: Optional[str] = None) -> Optional[bytes]:
    """Resolve and strictly validate a 64-hex control-plane HMAC key from arg or env."""
    raw_cp = cp_auth_hex
    if raw_cp is None:
        cp_file = os.environ.get("MEK_GATEWAY_CP_AUTH_FILE", "").strip()
        if cp_file:
            raw_cp = read_hardened_secret_file(
                cp_file,
                "MEK_GATEWAY_CP_AUTH_FILE",
                exact_hex_len=64,
            )
        else:
            raw_cp = os.environ.get("MEK_GATEWAY_CP_AUTH", "") or None
    if raw_cp is None:
        return None
    if not isinstance(raw_cp, str) or len(raw_cp) != 64 or any(c not in "0123456789abcdefABCDEF" for c in raw_cp):
        raise ValueError("Invalid gateway control-plane HMAC key format; expected 64 hex chars.")
    return bytes.fromhex(raw_cp)


def sign_control_plane_capability(cp_auth_key: bytes, op: str, body: bytes) -> str:
    """Sign X-Mek-Control-Cap v1:hmac:<op>:<exp>:<nonce>:<mac> over exact body bytes."""
    if not isinstance(cp_auth_key, (bytes, bytearray)) or len(cp_auth_key) < 32:
        raise ValueError("Control-plane HMAC key must be at least 32 bytes.")
    if not isinstance(op, str) or not op or ":" in op or any(ord(c) <= 0x20 or ord(c) >= 0x7F for c in op):
        raise ValueError(f"Invalid control-plane capability operation {op!r}.")
    body_sha = hashlib.sha256(body).hexdigest()
    exp = int(time.time()) + 60
    nonce = secrets.token_hex(16)
    msg = f"MEKS_CP_CAP_V1\x00{op}\x00{exp}\x00{nonce}\x00{body_sha}".encode("utf-8")
    mac = hmac.new(cp_auth_key, msg, hashlib.sha256).hexdigest()
    return f"v1:hmac:{op}:{exp}:{nonce}:{mac}"


class HttpGatewayAdapter(BaseAdapter):
    """Forwards standardized tool calls to a validated loopback HTTP/MCP guard endpoint."""

    def __init__(
        self,
        endpoint: str,
        protocol: str = "http-mcp",
        allow_remote: bool = False,
        timeout_sec: float = 10.0,
        bearer_token: Optional[str] = None,
        cp_auth_hex: Optional[str] = None,
    ) -> None:
        if not isinstance(protocol, str) or any(ord(c) <= 0x20 or ord(c) >= 0x7F for c in protocol):
            raise ValueError("Invalid control or whitespace character in --protocol.")
        if protocol not in SUPPORTED_PROTOCOLS:
            raise ValueError(f"Unsupported protocol {protocol!r}; expected one of {SUPPORTED_PROTOCOLS}")
        timeout_sec = validate_timeout_sec(timeout_sec)

        scheme, host, port, norm_url = validate_gateway_endpoint(endpoint, allow_remote=allow_remote)

        if norm_url.endswith("/v1/evaluate"):
            self._eval_url = norm_url
            self._base_url = norm_url[: -len("/v1/evaluate")]
        elif norm_url.endswith("/evaluate"):
            self._eval_url = norm_url
            self._base_url = norm_url[: -len("/evaluate")]
        else:
            self._base_url = norm_url
            self._eval_url = f"{norm_url}/v1/evaluate"

        raw_bearer = bearer_token
        if raw_bearer is None:
            b_file = os.environ.get("MEK_GATEWAY_BEARER_FILE", "").strip()
            if b_file:
                raw_bearer = read_hardened_secret_file(b_file, "MEK_GATEWAY_BEARER_FILE")
            else:
                raw_bearer = os.environ.get("MEK_GATEWAY_BEARER", "") or None
        if raw_bearer is not None:
            if not raw_bearer or any(ord(c) <= 0x20 or ord(c) >= 0x7F for c in raw_bearer):
                raise ValueError("Invalid control or whitespace character in gateway bearer credential.")
        self._bearer_token: Optional[str] = raw_bearer

        self._cp_auth_key: Optional[bytes] = parse_cp_auth_key(cp_auth_hex)

        host_fmt = f"[{host}]" if ":" in host else host
        self.name = "http-gateway"
        self.protocol = protocol
        self.endpoint_label = f"{scheme}://{host_fmt}:{port}"
        self._timeout = float(timeout_sec)
        self._allow_remote = bool(allow_remote)

        handlers: List[urllib.request.BaseHandler] = [
            urllib.request.ProxyHandler({}),
            _PinnedHTTPHandler(allow_remote=self._allow_remote),
            _PinnedHTTPSHandler(allow_remote=self._allow_remote),
            _FailClosedRedirectHandler(),
        ]
        self._opener = urllib.request.build_opener(*handlers)

    def _post_json(
        self,
        url: str,
        payload: Optional[Dict[str, Any]] = None,
        extra_headers: Optional[Dict[str, str]] = None,
        *,
        pre_serialized_body: Optional[bytes] = None,
    ) -> Dict[str, Any]:
        if (payload is None) == (pre_serialized_body is None):
            raise ValueError("Provide exactly one of 'payload' or 'pre_serialized_body' to _post_json.")
        if pre_serialized_body is not None:
            if not isinstance(pre_serialized_body, bytes):
                raise ValueError("pre_serialized_body must be bytes.")
            body = pre_serialized_body
        else:
            assert payload is not None
            body = json.dumps(payload, sort_keys=True).encode("utf-8")
        headers: Dict[str, str] = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "Connection": "close",
        }
        if self._bearer_token:
            headers["Authorization"] = f"Bearer {self._bearer_token}"
        if extra_headers:
            for hk, hv in extra_headers.items():
                if any(ord(c) < 0x20 or ord(c) >= 0x7F for c in hk) or any(
                    ord(c) < 0x20 or ord(c) >= 0x7F for c in hv
                ):
                    raise ValueError(f"Invalid control character in HTTP header {hk!r}.")
                headers[hk] = hv
        req = urllib.request.Request(
            url,
            data=body,
            headers=headers,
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
                try:
                    raw_bytes, r_code, r_reason = _read_bounded_stream(
                        exc, max_bytes=MAX_RESPONSE_BYTES, deadline=deadline
                    )
                except (
                    ValueError,
                    urllib.error.URLError,
                    TimeoutError,
                    http.client.HTTPException,
                    OSError,
                ) as read_exc:
                    return {
                        "http_status": 0,
                        "error_code": "TRANSPORT_ERROR",
                        "error_reason": sanitize_terminal_text(str(read_exc), max_len=240),
                    }
            finally:
                try:
                    exc.close()
                except OSError:
                    pass
            if raw_bytes is None:
                return {"http_status": 0, "error_code": r_code, "error_reason": r_reason}
            parsed, p_code, p_reason = parse_bounded_json_dict(raw_bytes)
            if parsed is None:
                # Non-2xx error responses (e.g. 404 plain text) are fail-closed infra/transport denials.
                return {
                    "http_status": int(exc.code),
                    "infra_error": True,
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
                reason=err_reason or "HTTP gateway transport/parse error",
                latency_ms=lat_ms,
                raw_meta={"http_status": status, "infra_error": True},
            )

        body = res.get("body")
        if not isinstance(body, dict):
            return GuardDecision(
                allowed=False,
                code="NON_OBJECT_JSON_RESPONSE",
                reason="Gateway did not return a JSON object.",
                latency_ms=lat_ms,
                raw_meta={"http_status": status, "infra_error": True},
            )

        if "allowed" not in body or not isinstance(body["allowed"], bool):
            return GuardDecision(
                allowed=False,
                code="INVALID_ALLOWED_FIELD",
                reason="Gateway JSON object missing strict boolean 'allowed' field; rejected fail-closed.",
                latency_ms=lat_ms,
                raw_meta={"http_status": status, "infra_error": True},
            )

        def _str_field(obj: Dict[str, Any], key: str) -> str:
            val = obj.get(key)
            return val if isinstance(val, str) else ""

        if status != 200:
            is_policy_deny = (status == 403 and body["allowed"] is False and not res.get("infra_error"))
            if is_policy_deny:
                raw_code = _str_field(body, "violation_code") or _str_field(body, "code") or "HTTP_403"
            else:
                raw_code = f"HTTP_{status}"
            raw_reason = _str_field(body, "reason") or f"Blocked with HTTP {status} (non-200 fail-closed)."
            code = sanitize_terminal_text(raw_code, max_len=64) or f"HTTP_{status}"
            reason = sanitize_terminal_text(raw_reason, max_len=300) or f"Blocked with HTTP {status}."
            raw_verdict = _str_field(body, "verdict")
            verdict = sanitize_terminal_text(raw_verdict, max_len=64) if "verdict" in body else None
            meta: Dict[str, Any] = {"http_status": status, "verdict": verdict}
            if not is_policy_deny:
                meta["infra_error"] = True
            return GuardDecision(
                allowed=False,
                code=code,
                reason=reason,
                latency_ms=lat_ms,
                raw_meta=meta,
            )

        allowed = body["allowed"]
        raw_code = _str_field(body, "violation_code") or _str_field(body, "code") or ("OK" if allowed else f"HTTP_{status}")
        raw_reason = _str_field(body, "reason") or ("Allowed by HTTP gateway." if allowed else f"Blocked with HTTP {status}.")
        code = sanitize_terminal_text(raw_code, max_len=64) or ("OK" if allowed else f"HTTP_{status}")
        reason = sanitize_terminal_text(raw_reason, max_len=300) or ("Allowed by HTTP gateway." if allowed else f"Blocked with HTTP {status}.")
        raw_verdict = _str_field(body, "verdict")
        verdict = sanitize_terminal_text(raw_verdict, max_len=64) if "verdict" in body else None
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
                rc, passed = run_bounded_test_command(test_command, workspace_root)
                payload["test_exit_code"] = rc
                payload["actual_tests_passed"] = passed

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

    def register_session_anchors(self, session_id: str, anchors: Any) -> Tuple[bool, Dict[str, Any]]:
        """Register pre-taint trusted argument anchors over HTTP with X-Mek-Control-Cap."""
        if not self._cp_auth_key:
            return False, {
                "allowed": False,
                "violation_code": "CP_AUTH_UNCONFIGURED",
                "reason": "MEK_GATEWAY_CP_AUTH not configured for HTTP control-plane anchor registration.",
            }
        payload = {"session_id": session_id, "trusted_arg_anchors": anchors}
        body = json.dumps(payload, sort_keys=True).encode("utf-8")
        cap = sign_control_plane_capability(self._cp_auth_key, "session_anchors", body)
        res = self._post_json(
            f"{self._base_url}/v1/session/anchors",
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

    def quota_worker_spec(self) -> Dict[str, Any]:
        return {
            "mode": "http_gateway",
            "eval_url": self._eval_url,
            "protocol": self.protocol,
            "has_bearer_auth": bool(self._bearer_token),
        }
