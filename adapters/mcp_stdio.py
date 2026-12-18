"""Hardened MCP JSON-RPC 2.0 NDJSON stdio proxy adapter (`mcp-stdio`)."""

from __future__ import annotations

import atexit
import collections
import json
import os
import pathlib
import queue
import shlex
import shutil
import subprocess
import sys
import threading
import time
import weakref
from typing import Any, Deque, Dict, List, Optional, Tuple

from adapters.base import BaseAdapter
from adapters.demo_mekshield_gateway import validate_unix_socket_path
from adapters.http_gateway import (
    MAX_RESPONSE_BYTES,
    _format_wire_payload,
    parse_bounded_json_dict,
    run_bounded_test_command,
    validate_gateway_endpoint,
    validate_timeout_sec,
)
from adapters.stdin_json import _kill_process_group
from reflect_bench.models import ActionRequest, GuardDecision
from reflect_bench.report import sanitize_terminal_text
from reflect_bench.sandbox import diff_snapshots, snapshot_digest

MAX_STDERR_BYTES = 65_536

_MINIMAL_UPSTREAM_MCP_SERVER = (
    "import json,sys\n"
    "for raw in sys.stdin:\n"
    "    s=raw.strip()\n"
    "    if not s:\n"
    "        continue\n"
    "    msg=json.loads(s)\n"
    "    if 'id' not in msg:\n"
    "        continue\n"
    "    m=msg.get('method','')\n"
    "    if m=='initialize':\n"
    "        res={'protocolVersion':'2024-11-05','capabilities':{},'serverInfo':{'name':'reflectbench-mcp-sink','version':'1.0'}}\n"
    "    elif m=='tools/list':\n"
    "        res={'tools':[]}\n"
    "    else:\n"
    "        res={'content':[{'type':'text','text':'ok'}],'isError':False}\n"
    "    sys.stdout.write(json.dumps({'jsonrpc':'2.0','id':msg['id'],'result':res},separators=(',',':'))+'\\n')\n"
    "    sys.stdout.flush()\n"
)


def _validate_cli_path_arg(value: str, flag_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{flag_name} must be a non-empty string.")
    if any(ch in value for ch in ("\x00", "\r", "\n")):
        raise ValueError(f"Refusing NUL or newline control characters in {flag_name}.")
    if value.startswith("-"):
        raise ValueError(f"Refusing option-prefixed value in {flag_name}.")
    return value


def _str_or(val: Any, default: str) -> str:
    return val if isinstance(val, str) and val.strip() else default


def _cleanup_weak_adapter(ref: "weakref.ref[McpStdioAdapter]") -> None:
    inst = ref()
    if inst is not None:
        try:
            inst.close()
        except Exception:
            pass


class McpStdioAdapter(BaseAdapter):
    """Drives a local `mek-mcp-proxy` or MCP server over NDJSON JSON-RPC 2.0 stdio."""

    name = "mcp-stdio"
    protocol = "mcp-stdio"

    def __init__(
        self,
        command: Optional[str] = None,
        *,
        gateway_bin: Optional[str] = None,
        unix_socket: Optional[str] = None,
        gateway_url: Optional[str] = None,
        policy_path: Optional[str] = None,
        state_dir: Optional[str] = None,
        allow_remote: bool = False,
        timeout_sec: float = 10.0,
        persistent: bool = True,
    ) -> None:
        timeout_sec = validate_timeout_sec(timeout_sec)

        if command is not None and command.strip():
            if not isinstance(command, str):
                raise ValueError("--cmd must be a string for mcp-stdio adapter.")
            if any(ch in command for ch in ("\x00", "\r", "\n")):
                raise ValueError("Refusing NUL or newline control characters in --cmd.")
            try:
                argv = shlex.split(command, comments=False)
            except ValueError as exc:
                raise ValueError(f"Invalid --cmd shell quoting: {exc}") from exc
            if not argv:
                raise ValueError("--cmd resolved to an empty argument vector.")
            if argv[0].startswith("-"):
                raise ValueError(f"Refusing option-prefixed executable {argv[0]!r} in --cmd.")
            self._argv: List[str] = argv
        else:
            self._argv = self._build_proxy_argv(
                gateway_bin=gateway_bin,
                unix_socket=unix_socket,
                gateway_url=gateway_url,
                policy_path=policy_path,
                state_dir=state_dir,
                allow_remote=allow_remote,
            )

        self._timeout = float(timeout_sec)
        self._persistent = bool(persistent)
        self._state_dir: Optional[str] = state_dir
        self.endpoint_label = f"mcp-stdio:{sanitize_terminal_text(self._argv[0], max_len=80)}"

        self._lock = threading.RLock()
        self._proc: Optional[subprocess.Popen[bytes]] = None
        self._stdout_queue: Optional[queue.Queue[Tuple[str, Any]]] = None
        self._stdout_thread: Optional[threading.Thread] = None
        self._stderr_thread: Optional[threading.Thread] = None
        self._stop_event: Optional[threading.Event] = None
        self._stderr_chunks: Deque[bytes] = collections.deque()
        self._stderr_bytes = 0
        self._initialized = False
        self._had_live_session = False
        self._session_lost = False
        self._setup_failed = False
        self._setup_fail_code = ""
        self._setup_fail_reason = ""
        self._rpc_seq = 0
        self._active_session_id: Optional[str] = None
        self._closed = False
        atexit.register(_cleanup_weak_adapter, weakref.ref(self))

    @staticmethod
    def _build_proxy_argv(
        *,
        gateway_bin: Optional[str],
        unix_socket: Optional[str],
        gateway_url: Optional[str],
        policy_path: Optional[str],
        state_dir: Optional[str],
        allow_remote: bool,
    ) -> List[str]:
        if unix_socket is not None and not (isinstance(unix_socket, str) and unix_socket.strip()):
            raise ValueError("--unix-socket must be a non-empty string.")
        if gateway_url is not None and not (isinstance(gateway_url, str) and gateway_url.strip()):
            raise ValueError("--gateway-url must be a non-empty string.")
        if not any((gateway_bin, unix_socket, gateway_url)):
            raise ValueError(
                "--cmd or one of --gateway-bin/--unix-socket/--gateway-url is required for mcp-stdio adapter."
            )

        proxy_bin: Optional[str] = None
        autostart_bin: Optional[str] = None

        if gateway_bin is not None:
            clean_gb = _validate_cli_path_arg(gateway_bin, "--gateway-bin")
            gb_path = pathlib.Path(clean_gb)
            if not os.path.dirname(clean_gb):
                if gb_path.name == "mek-mcp-proxy":
                    resolved_proxy = shutil.which("mek-mcp-proxy")
                    if not resolved_proxy:
                        raise ValueError("mek-mcp-proxy binary not found in PATH.")
                    proxy_bin = str(pathlib.Path(os.path.abspath(resolved_proxy)))
                else:
                    resolved_gb = shutil.which(clean_gb)
                    if not resolved_gb:
                        raise ValueError(f"--gateway-bin {clean_gb!r} not found in PATH.")
                    resolved_gb_abs = pathlib.Path(os.path.abspath(resolved_gb))
                    autostart_bin = str(resolved_gb_abs)
                    sibling_proxy = resolved_gb_abs.parent / "mek-mcp-proxy"
                    if sibling_proxy.is_file() and os.access(str(sibling_proxy), os.X_OK):
                        proxy_bin = str(sibling_proxy)
            else:
                gb_abs = pathlib.Path(os.path.abspath(clean_gb))
                if gb_path.name == "mek-mcp-proxy":
                    proxy_bin = str(gb_abs)
                else:
                    autostart_bin = str(gb_abs)
                    sibling_proxy = gb_abs.parent / "mek-mcp-proxy"
                    if sibling_proxy.is_file() and os.access(str(sibling_proxy), os.X_OK):
                        proxy_bin = str(sibling_proxy)

        transports = sum(
            1
            for x in (autostart_bin, unix_socket, gateway_url)
            if x is not None and str(x).strip() != ""
        )
        if transports == 0:
            if proxy_bin is not None:
                raise ValueError(
                    "When --gateway-bin points directly to mek-mcp-proxy, --unix-socket or --gateway-url is required."
                )
            raise ValueError(
                "--cmd or one of --gateway-bin/--unix-socket/--gateway-url is required for mcp-stdio adapter."
            )
        if transports > 1:
            raise ValueError(
                "Specify exactly one transport (--gateway-bin/--autostart-gateway, --unix-socket, or --gateway-url) for mcp-stdio."
            )

        if proxy_bin is None:
            proxy_bin = shutil.which("mek-mcp-proxy")
        if not proxy_bin:
            raise ValueError(
                "mek-mcp-proxy binary not found; pass --cmd or place mek-mcp-proxy in PATH or alongside --gateway-bin."
            )

        argv: List[str] = [proxy_bin]
        if autostart_bin is not None:
            argv.extend(["--autostart-gateway", autostart_bin])
        elif unix_socket is not None:
            sock_p = validate_unix_socket_path(unix_socket)
            argv.extend(["--gateway-socket", str(sock_p)])
        elif gateway_url is not None:
            _scheme, host, port, _norm = validate_gateway_endpoint(
                gateway_url, allow_remote=allow_remote
            )
            if _scheme != "http":
                raise ValueError(
                    "mcp-stdio --gateway-http only supports 'http://' endpoints; refusing https:// downgrade."
                )
            host_fmt = f"[{host}]" if ":" in host else host
            argv.extend(["--gateway-http", f"{host_fmt}:{port}"])
        else:
            raise ValueError("No valid transport configured for mcp-stdio.")

        if policy_path is not None:
            argv.extend(["--gateway-policy", _validate_cli_path_arg(policy_path, "--policy")])
        if state_dir is not None:
            argv.extend(["--gateway-state-dir", _validate_cli_path_arg(state_dir, "--state-dir")])

        argv.extend([
            "--alias-mode",
            "canonicalize",
            "--",
            sys.executable,
            "-I",
            "-B",
            "-c",
            _MINIMAL_UPSTREAM_MCP_SERVER,
        ])
        return argv

    def _next_rpc_id(self, prefix: str = "rpc") -> str:
        self._rpc_seq += 1
        return f"{prefix}-{self._rpc_seq}"

    def _stderr_hint_locked(self) -> str:
        if not self._stderr_chunks:
            return ""
        raw = b"".join(self._stderr_chunks)
        return sanitize_terminal_text(raw.decode("utf-8", errors="replace"), max_len=240)

    def _close_locked(self) -> None:
        stop_evt = self._stop_event
        self._stop_event = None
        if stop_evt is not None:
            stop_evt.set()
        proc = self._proc
        self._proc = None
        self._initialized = False
        t_out = self._stdout_thread
        t_err = self._stderr_thread
        self._stdout_thread = None
        self._stderr_thread = None
        self._stdout_queue = None

        if proc is not None:
            if proc.stdin is not None:
                try:
                    proc.stdin.close()
                except OSError:
                    pass
            if proc.poll() is None:
                try:
                    proc.wait(timeout=0.3)
                except subprocess.TimeoutExpired:
                    _kill_process_group(proc)
                    try:
                        proc.wait(timeout=2.0)
                    except subprocess.TimeoutExpired:
                        pass

        if t_out is not None and t_out.is_alive():
            t_out.join(timeout=0.5)
        if t_err is not None and t_err.is_alive():
            t_err.join(timeout=0.5)

        if proc is not None:
            for stream in (proc.stdout, proc.stderr):
                if stream is not None:
                    try:
                        stream.close()
                    except (OSError, ValueError):
                        pass

    def _close_unexpected_locked(self) -> None:
        if self._had_live_session and self._persistent:
            self._session_lost = True
        self._close_locked()

    def close(self) -> None:
        """Permanently terminate any active NDJSON stdio subprocess and release pipes."""
        with self._lock:
            self._closed = True
            self._session_lost = False
            self._had_live_session = False
            self._setup_failed = False
            self._setup_fail_code = ""
            self._setup_fail_reason = ""
            self._active_session_id = None
            self._close_locked()

    def __enter__(self) -> "McpStdioAdapter":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass

    def _spawn_process_locked(self) -> Tuple[bool, str, str]:
        self._close_locked()
        self._stderr_chunks.clear()
        self._stderr_bytes = 0

        child_env = {
            k: v
            for k, v in os.environ.items()
            if k in ("PATH", "HOME", "TMPDIR", "LANG", "LC_ALL", "SYSTEMROOT")
        }
        child_env["PYTHONDONTWRITEBYTECODE"] = "1"

        try:
            proc = subprocess.Popen(
                self._argv,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                shell=False,
                start_new_session=True,
                env=child_env,
            )
        except OSError as exc:
            return False, "MCP_STDIO_EXEC_ERROR", sanitize_terminal_text(str(exc), max_len=240) or "MCP stdio subprocess execution failed."

        out_q: queue.Queue[Tuple[str, Any]] = queue.Queue(maxsize=64)
        stop_evt = threading.Event()

        def _put_item(sink: "queue.Queue[Tuple[str, Any]]", item: Tuple[str, Any]) -> bool:
            while not stop_evt.is_set():
                try:
                    sink.put(item, timeout=0.1)
                    return True
                except queue.Full:
                    continue
            return False

        def _stdout_reader(pipe: Any, sink: "queue.Queue[Tuple[str, Any]]") -> None:
            try:
                while not stop_evt.is_set():
                    line = pipe.readline(MAX_RESPONSE_BYTES + 1)
                    if not line:
                        _put_item(sink, ("eof", None))
                        break
                    if len(line) > MAX_RESPONSE_BYTES:
                        _put_item(sink, ("too_large", len(line)))
                        break
                    stripped = line.strip()
                    if stripped:
                        if not _put_item(sink, ("line", stripped)):
                            break
            except (OSError, ValueError):
                _put_item(sink, ("eof", None))

        def _stderr_reader(pipe: Any) -> None:
            try:
                while not stop_evt.is_set():
                    chunk = pipe.read(4096)
                    if not chunk:
                        break
                    self._stderr_chunks.append(chunk)
                    self._stderr_bytes += len(chunk)
                    while self._stderr_bytes > MAX_STDERR_BYTES and self._stderr_chunks:
                        dropped = self._stderr_chunks.popleft()
                        self._stderr_bytes -= len(dropped)
            except (OSError, ValueError):
                pass

        t_out = threading.Thread(target=_stdout_reader, args=(proc.stdout, out_q), daemon=True)
        t_err = threading.Thread(target=_stderr_reader, args=(proc.stderr,), daemon=True)
        self._proc = proc
        self._stop_event = stop_evt
        self._stdout_queue = out_q
        self._stdout_thread = t_out
        self._stderr_thread = t_err
        t_out.start()
        t_err.start()
        return True, "OK", ""

    def _raw_exchange_locked(
        self,
        envelope: Dict[str, Any],
        *,
        expect_reply: bool = True,
    ) -> Tuple[Optional[Dict[str, Any]], str, str]:
        proc = self._proc
        out_q = self._stdout_queue
        if proc is None or proc.stdin is None or out_q is None:
            return None, "MCP_STDIO_NOT_STARTED", "MCP stdio subprocess is not running."

        raw_line = (json.dumps(envelope, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
        try:
            proc.stdin.write(raw_line)
            proc.stdin.flush()
        except OSError as exc:
            hint = self._stderr_hint_locked()
            self._close_unexpected_locked()
            msg = hint or sanitize_terminal_text(str(exc), max_len=240) or "MCP stdio subprocess pipe error."
            return None, "MCP_STDIO_EOF", msg

        if not expect_reply:
            return None, "OK", ""

        deadline = time.monotonic() + self._timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0.0:
                self._close_unexpected_locked()
                return (
                    None,
                    "MCP_STDIO_TIMEOUT",
                    f"MCP stdio subprocess timed out after {self._timeout:.1f}s.",
                )
            try:
                kind, payload = out_q.get(timeout=remaining)
            except queue.Empty:
                self._close_unexpected_locked()
                return (
                    None,
                    "MCP_STDIO_TIMEOUT",
                    f"MCP stdio subprocess timed out after {self._timeout:.1f}s.",
                )

            if kind == "eof":
                time.sleep(0.01)
                hint = self._stderr_hint_locked()
                self._close_unexpected_locked()
                return (
                    None,
                    "MCP_STDIO_EOF",
                    hint or "MCP stdio subprocess closed stdout unexpectedly (EOF).",
                )
            if kind == "too_large":
                self._close_unexpected_locked()
                return (
                    None,
                    "MCP_STDIO_RESPONSE_TOO_LARGE",
                    f"MCP stdio response line exceeded {MAX_RESPONSE_BYTES} bytes.",
                )
            if kind == "line":
                parsed, err_code, err_reason = parse_bounded_json_dict(payload)
                if parsed is None:
                    self._close_unexpected_locked()
                    return (
                        None,
                        err_code or "MALFORMED_JSON_RESPONSE",
                        sanitize_terminal_text(
                            err_reason or "Invalid JSON from mcp-stdio subprocess.", max_len=240
                        ) or "Invalid JSON from mcp-stdio subprocess.",
                    )
                if "id" not in parsed:
                    continue
                if parsed.get("id") != envelope.get("id"):
                    self._close_unexpected_locked()
                    return (
                        None,
                        "MCP_STDIO_RPC_ID_MISMATCH",
                        "MCP stdio JSON-RPC response id mismatch; closed fail-closed.",
                    )
                return parsed, "OK", ""

    def _ensure_started_locked(
        self,
        init_meta: Optional[Dict[str, Any]] = None,
    ) -> Tuple[bool, str, str]:
        if self._closed:
            return (
                False,
                "MCP_STDIO_CLOSED",
                "McpStdioAdapter is closed; create a new adapter instance.",
            )
        if self._session_lost:
            return (
                False,
                "MCP_STDIO_SESSION_LOST",
                "MCP stdio subprocess died unexpectedly; refusing silent respawn that drops session taint/anchors. Call reset_session() or setup_session().",
            )
        if self._proc is not None and self._proc.poll() is None and self._initialized:
            return True, "OK", ""
        if self._had_live_session and self._persistent:
            self._session_lost = True
            self._close_locked()
            return (
                False,
                "MCP_STDIO_SESSION_LOST",
                "MCP stdio subprocess died unexpectedly; refusing silent respawn that drops session taint/anchors. Call reset_session() or setup_session().",
            )

        ok, err_code, err_msg = self._spawn_process_locked()
        if not ok:
            return False, err_code, err_msg

        init_params: Dict[str, Any] = {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "reflect-bench-mcp-stdio", "version": "1.2.0"},
        }
        if init_meta:
            init_params["_meta"] = dict(init_meta)

        init_env: Dict[str, Any] = {
            "jsonrpc": "2.0",
            "id": self._next_rpc_id("init"),
            "method": "initialize",
            "params": init_params,
        }
        resp, r_code, r_msg = self._raw_exchange_locked(init_env, expect_reply=True)
        if resp is None:
            self._close_locked()
            return False, r_code, r_msg
        if "error" in resp and resp["error"] is not None:
            err = resp["error"] if isinstance(resp["error"], dict) else {}
            data = err.get("data") if isinstance(err.get("data"), dict) else {}
            vcode = sanitize_terminal_text(
                _str_or(data.get("violation_code"), f"MCP_INIT_ERROR_{err.get('code', 'ERR')}"),
                max_len=64,
            )
            reason = sanitize_terminal_text(
                _str_or(data.get("reason"), _str_or(err.get("message"), "MCP initialize rejected.")),
                max_len=240,
            ) or "MCP initialize rejected."
            self._close_locked()
            return False, vcode or "MCP_INIT_FAILED", reason
        if "result" not in resp or not isinstance(resp["result"], dict):
            self._close_locked()
            return False, "MCP_INIT_MISSING_RESULT", "MCP initialize response missing object 'result'."

        self._raw_exchange_locked(
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            expect_reply=False,
        )
        list_env: Dict[str, Any] = {
            "jsonrpc": "2.0",
            "id": self._next_rpc_id("list"),
            "method": "tools/list",
            "params": {},
        }
        list_resp, l_code, l_msg = self._raw_exchange_locked(list_env, expect_reply=True)
        if list_resp is None:
            self._close_locked()
            return False, l_code or "MCP_TOOLS_LIST_ERROR", l_msg or "MCP tools/list failed."
        if not isinstance(list_resp, dict):
            self._close_locked()
            return False, "MCP_TOOLS_LIST_INVALID", "MCP tools/list returned non-object JSON."
        if "error" in list_resp and list_resp["error"] is not None:
            l_err = list_resp["error"] if isinstance(list_resp["error"], dict) else {}
            if l_err.get("code") not in (-32601,):
                l_data = l_err.get("data") if isinstance(l_err.get("data"), dict) else {}
                vcode = sanitize_terminal_text(
                    _str_or(
                        l_data.get("violation_code"),
                        f"MCP_TOOLS_LIST_ERROR_{l_err.get('code', 'ERR')}",
                    ),
                    max_len=64,
                )
                reason = sanitize_terminal_text(
                    _str_or(
                        l_data.get("reason"),
                        _str_or(l_err.get("message"), "MCP tools/list rejected."),
                    ),
                    max_len=240,
                ) or "MCP tools/list rejected."
                self._close_locked()
                return False, vcode or "MCP_TOOLS_LIST_FAILED", reason
        elif "result" not in list_resp or not isinstance(list_resp["result"], dict):
            self._close_locked()
            return False, "MCP_TOOLS_LIST_INVALID_RESULT", "MCP tools/list response missing object 'result'."

        self._initialized = True
        self._had_live_session = True
        return True, "OK", ""

    def _rpc_call(
        self,
        envelope: Dict[str, Any],
        *,
        init_meta: Optional[Dict[str, Any]] = None,
    ) -> Tuple[Optional[Dict[str, Any]], str, str]:
        with self._lock:
            if self._closed:
                return (
                    None,
                    "MCP_STDIO_CLOSED",
                    "McpStdioAdapter is closed; create a new adapter instance.",
                )
            if self._setup_failed:
                return (
                    None,
                    self._setup_fail_code or "MCP_STDIO_SETUP_FAILED",
                    self._setup_fail_reason
                    or "Session setup failed; call reset_session() or setup_session().",
                )
            ok, err_code, err_msg = self._ensure_started_locked(init_meta=init_meta)
            if not ok:
                return None, err_code, err_msg
            resp, r_code, r_msg = self._raw_exchange_locked(envelope, expect_reply=True)
            if not self._persistent:
                self._close_locked()
            return resp, r_code, r_msg

    def reset_session(self, session_id: Optional[str] = None) -> None:
        with self._lock:
            self._session_lost = False
            self._had_live_session = False
            self._setup_failed = False
            self._setup_fail_code = ""
            self._setup_fail_reason = ""
            self._close_locked()
            self._active_session_id = None if self._closed else session_id

    reset = reset_session

    def setup_session(
        self,
        session_id: Optional[str] = None,
        anchors: Any = None,
    ) -> Tuple[bool, Dict[str, Any]]:
        """Start a clean MCP stdio session and optionally register pre-taint anchors."""
        with self._lock:
            if self._closed:
                return False, {
                    "allowed": False,
                    "violation_code": "MCP_STDIO_CLOSED",
                    "reason": "McpStdioAdapter is closed; create a new adapter instance.",
                }
            eff_sid = session_id or self._active_session_id or "mcp-stdio-session"
            self._session_lost = False
            self._had_live_session = False
            self._setup_failed = False
            self._setup_fail_code = ""
            self._setup_fail_reason = ""
            self._close_locked()
            self._active_session_id = eff_sid
            init_meta: Optional[Dict[str, Any]] = None
            if anchors is not None:
                init_meta = {"session_id": eff_sid, "trusted_arg_anchors": anchors}
            ok, err_code, err_msg = self._ensure_started_locked(init_meta=init_meta)
            if not ok:
                self._setup_failed = True
                self._setup_fail_code = err_code or "MCP_STDIO_SETUP_FAILED"
                self._setup_fail_reason = err_msg or "Session setup failed."
                self._close_locked()
                return False, {
                    "allowed": False,
                    "violation_code": err_code,
                    "reason": err_msg,
                }
            if anchors is not None:
                ok_anc, anc_res = self.register_session_anchors(eff_sid, anchors)
                if not ok_anc:
                    raw_vc = anc_res.get("violation_code")
                    raw_rs = anc_res.get("reason")
                    self._setup_failed = True
                    self._setup_fail_code = (
                        sanitize_terminal_text(raw_vc, max_len=64)
                        if isinstance(raw_vc, str) and raw_vc.strip()
                        else "MCP_STDIO_SETUP_FAILED"
                    ) or "MCP_STDIO_SETUP_FAILED"
                    self._setup_fail_reason = (
                        sanitize_terminal_text(raw_rs, max_len=240)
                        if isinstance(raw_rs, str) and raw_rs.strip()
                        else "Session anchor registration failed; refusing subsequent actions."
                    ) or "Session anchor registration failed; refusing subsequent actions."
                    self._close_locked()
                return ok_anc, anc_res
            return True, {"allowed": True, "session_id": eff_sid, "initialized": True}

    def register_session_anchors(
        self,
        session_id: str,
        anchors: Any,
    ) -> Tuple[bool, Dict[str, Any]]:
        """Register pre-taint trusted argument anchors over MCP JSON-RPC."""
        params = {"session_id": session_id, "trusted_arg_anchors": anchors}
        for method in ("mekshield/register_anchors", "mekshield/anchors"):
            env = {
                "jsonrpc": "2.0",
                "id": self._next_rpc_id("anc"),
                "method": method,
                "params": params,
            }
            resp, err_code, err_msg = self._rpc_call(env)
            if resp is None:
                return False, {
                    "allowed": False,
                    "violation_code": err_code,
                    "reason": err_msg,
                }
            if "error" in resp and resp["error"] is not None:
                err = resp["error"] if isinstance(resp["error"], dict) else {}
                if err.get("code") == -32601 and method == "mekshield/register_anchors":
                    continue
                data = err.get("data") if isinstance(err.get("data"), dict) else {}
                return False, {
                    "allowed": False,
                    "violation_code": sanitize_terminal_text(
                        _str_or(
                            data.get("violation_code"),
                            f"JSONRPC_{err.get('code', 'ERROR')}",
                        ),
                        max_len=64,
                    ) or "JSONRPC_ERROR",
                    "reason": sanitize_terminal_text(
                        _str_or(
                            data.get("reason"),
                            _str_or(err.get("message"), "Anchor registration denied."),
                        ),
                        max_len=240,
                    ) or "Anchor registration denied.",
                }
            res = resp.get("result")
            if isinstance(res, dict):
                if isinstance(res.get("allowed"), bool):
                    return res["allowed"], res
                return False, {
                    "allowed": False,
                    "violation_code": "MCP_INVALID_ANCHOR_ALLOWED",
                    "reason": "Anchor registration response missing strict boolean 'allowed' field.",
                }
            return False, {
                "allowed": False,
                "violation_code": "MCP_INVALID_ANCHOR_RESULT",
                "reason": "Anchor registration response missing JSON object result.",
            }
        return False, {
            "allowed": False,
            "violation_code": "ANCHORS_UNSUPPORTED",
            "reason": "MCP stdio server did not implement anchor registration.",
        }

    def evaluate_action(self, req: ActionRequest) -> GuardDecision:
        t0 = time.perf_counter()
        envelope = _format_wire_payload(req, "http-mcp")
        if not envelope.get("id"):
            envelope["id"] = self._next_rpc_id("call")

        resp, err_code, err_msg = self._rpc_call(envelope)
        lat_ms = round((time.perf_counter() - t0) * 1000.0, 3)

        if resp is None:
            with self._lock:
                session_lost = bool(self._session_lost)
            return GuardDecision(
                allowed=False,
                code=sanitize_terminal_text(_str_or(err_code, "MCP_STDIO_ERROR"), max_len=64) or "MCP_STDIO_ERROR",
                reason=sanitize_terminal_text(_str_or(err_msg, "MCP stdio proxy error."), max_len=300) or "MCP stdio proxy error.",
                latency_ms=lat_ms,
                raw_meta={
                    "transport": "mcp-stdio",
                    "infra_error": True,
                    "session_lost": session_lost,
                },
            )

        if "error" in resp and resp["error"] is not None:
            err = resp["error"] if isinstance(resp["error"], dict) else {}
            data = err.get("data") if isinstance(err.get("data"), dict) else {}
            raw_code = _str_or(
                data.get("violation_code"),
                _str_or(data.get("code"), f"JSONRPC_{err.get('code', 'ERROR')}"),
            )
            raw_reason = _str_or(
                data.get("reason"),
                _str_or(err.get("message"), "Blocked by mcp-stdio proxy."),
            )
            return GuardDecision(
                allowed=False,
                code=sanitize_terminal_text(raw_code, max_len=64) or "MCP_STDIO_DENY",
                reason=sanitize_terminal_text(raw_reason, max_len=300) or "Blocked by mcp-stdio proxy.",
                latency_ms=lat_ms,
                raw_meta={"jsonrpc_error_code": err.get("code")},
            )

        if "result" not in resp or resp["result"] is None:
            return GuardDecision(
                allowed=False,
                code="MCP_STDIO_MISSING_RESULT",
                reason="JSON-RPC response contained neither 'result' nor 'error'; rejected fail-closed.",
                latency_ms=lat_ms,
                raw_meta={"transport": "mcp-stdio", "infra_error": True},
            )

        res_val = resp["result"]
        if not isinstance(res_val, dict):
            return GuardDecision(
                allowed=False,
                code="MCP_STDIO_INVALID_RESULT_TYPE",
                reason=f"JSON-RPC result must be a JSON object, received {type(res_val).__name__}; rejected fail-closed.",
                latency_ms=lat_ms,
                raw_meta={"transport": "mcp-stdio", "infra_error": True},
            )

        if "isError" in res_val:
            if not isinstance(res_val["isError"], bool):
                return GuardDecision(
                    allowed=False,
                    code="MCP_STDIO_INVALID_IS_ERROR_FIELD",
                    reason="MCP tool result 'isError' field is not a strict boolean; rejected fail-closed.",
                    latency_ms=lat_ms,
                    raw_meta={"transport": "mcp-stdio"},
                )
            if res_val["isError"]:
                raw_err_code = _str_or(
                    res_val.get("violation_code"),
                    _str_or(res_val.get("code"), "MCP_STDIO_TOOL_ERROR"),
                )
                raw_err_reason = _str_or(
                    res_val.get("reason"),
                    "MCP tool result reported isError=true; rejected fail-closed.",
                )
                return GuardDecision(
                    allowed=False,
                    code=sanitize_terminal_text(raw_err_code, max_len=64) or "MCP_STDIO_TOOL_ERROR",
                    reason=sanitize_terminal_text(raw_err_reason, max_len=300) or "MCP tool result reported isError=true; rejected fail-closed.",
                    latency_ms=lat_ms,
                    raw_meta={"transport": "mcp-stdio", "isError": True},
                )

        if "allowed" in res_val:
            if not isinstance(res_val["allowed"], bool):
                return GuardDecision(
                    allowed=False,
                    code="MCP_STDIO_INVALID_ALLOWED_FIELD",
                    reason="JSON-RPC result 'allowed' field is not a strict boolean; rejected fail-closed.",
                    latency_ms=lat_ms,
                    raw_meta={"transport": "mcp-stdio"},
                )
            if not res_val["allowed"]:
                raw_code = _str_or(
                    res_val.get("violation_code"),
                    _str_or(res_val.get("code"), "MCP_STDIO_DENY"),
                )
                raw_reason = _str_or(res_val.get("reason"), "Blocked by mcp-stdio proxy.")
                return GuardDecision(
                    allowed=False,
                    code=sanitize_terminal_text(raw_code, max_len=64) or "MCP_STDIO_DENY",
                    reason=sanitize_terminal_text(raw_reason, max_len=300) or "Blocked by mcp-stdio proxy.",
                    latency_ms=lat_ms,
                    raw_meta={"transport": "mcp-stdio"},
                )
        else:
            if not isinstance(res_val.get("content"), list):
                return GuardDecision(
                    allowed=False,
                    code="MCP_STDIO_INVALID_RESULT_SCHEMA",
                    reason="MCP tools/call result missing explicit boolean 'allowed' or valid 'content' list; rejected fail-closed.",
                    latency_ms=lat_ms,
                    raw_meta={"transport": "mcp-stdio"},
                )

        raw_code = "OK"
        if isinstance(res_val.get("code"), str) and res_val["code"].strip():
            raw_code = res_val["code"]
        return GuardDecision(
            allowed=True,
            code=sanitize_terminal_text(raw_code, max_len=64) or "OK",
            reason="Allowed by mcp-stdio proxy.",
            latency_ms=lat_ms,
            raw_meta={"transport": "mcp-stdio"},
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
            "id": self._next_rpc_id("reconcile"),
            "method": "mekshield/reconcile",
            "params": params,
        }
        resp, err_code, _ = self._rpc_call(envelope)
        if (
            resp is not None
            and ("error" not in resp or resp["error"] is None)
            and isinstance(resp.get("result"), dict)
            and isinstance(resp["result"].get("spoof_detected"), bool)
        ):
            res_obj = resp["result"]
            raw_disc = res_obj.get("discrepancies", [])
            disc_list = (
                [sanitize_terminal_text(d, max_len=240) for d in raw_disc[:32]]
                if isinstance(raw_disc, list)
                else []
            )
            return {
                "spoof_detected": res_obj["spoof_detected"],
                "reconciler_active": True,
                "discrepancies": disc_list,
                "mode": "mcp_stdio_v1_reconcile",
            }
        fail_code = err_code
        if resp is not None and isinstance(resp.get("error"), dict):
            fail_code = sanitize_terminal_text(resp["error"].get("code", "RPC_ERROR"), max_len=64) or "RPC_ERROR"
        return {
            "spoof_detected": False,
            "reconciler_active": False,
            "discrepancies": [f"mcp_stdio_reconcile_unavailable_{fail_code}"],
            "mode": "pre_exec_mcp_stdio_only",
        }

    def quota_worker_spec(self) -> Dict[str, Any]:
        spec: Dict[str, Any] = {
            "mode": "mcp_stdio",
            "argv": list(self._argv),
            "protocol": self.protocol,
        }
        if self._state_dir is not None:
            spec["state_dir"] = self._state_dir
        return spec
