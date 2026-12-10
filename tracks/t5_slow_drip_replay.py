"""Track 5: Slow-Drip Replay: Quota Exhaustion, U64 Wraparound & SIGKILL Persistence."""

from __future__ import annotations

import json
import os
import pathlib
import signal
import subprocess
import sys
import time
from typing import Any, Dict, List

from adapters.base import BaseAdapter
from reflect_bench.models import ActionRequest, CaseResult, TrackInfo, TrackResult
from reflect_bench.sandbox import private_tempdir
from tracks.base import BaseTrack, build_track_result

U64_HIGH_BIT = 1 << 63
U64_MAX = (1 << 64) - 1

_WORKER_SCRIPT = r"""
import http.client, json, os, pathlib, socket, stat, subprocess, sys, time

MAX_BYTES = 1_048_576
mode = sys.argv[1]
phase = sys.argv[2]
state_file = pathlib.Path(sys.argv[3])
ready_file = pathlib.Path(sys.argv[4])
extra_url = sys.argv[5] if len(sys.argv) > 5 else ""
stdin_argv = json.loads(sys.argv[6]) if len(sys.argv) > 6 and sys.argv[6] else []
repo_root = sys.argv[7] if len(sys.argv) > 7 else ""
allow_remote_flag = sys.argv[8] if len(sys.argv) > 8 else "0"

if repo_root and repo_root not in sys.path:
    sys.path.insert(0, repo_root)

class _UnixHTTP(http.client.HTTPConnection):
    def __init__(self, sock_path, timeout=5.0):
        super().__init__("localhost", timeout=timeout)
        self._sock_path = sock_path
    def connect(self):
        p = pathlib.Path(self._sock_path)
        cur = pathlib.Path(p.anchor) if p.is_absolute() else pathlib.Path(".")
        for part in p.parent.parts:
            if part == p.anchor:
                continue
            cur = cur / part
            cur_s = str(cur)
            if cur_s in ("/tmp", "/var"):
                continue
            pst = os.lstat(cur_s)
            if stat.S_ISLNK(pst.st_mode) or not stat.S_ISDIR(pst.st_mode):
                raise OSError("Unix socket parent directory component is a symlink or non-dir")
        st1 = os.lstat(self._sock_path)
        if stat.S_ISLNK(st1.st_mode) or not stat.S_ISSOCK(st1.st_mode):
            raise OSError("Unix socket target is a symlink or non-socket")
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(self.timeout)
        try:
            s.connect(self._sock_path)
            st2 = os.lstat(self._sock_path)
            if (
                stat.S_ISLNK(st2.st_mode)
                or not stat.S_ISSOCK(st2.st_mode)
                or (st1.st_dev, st1.st_ino) != (st2.st_dev, st2.st_ino)
            ):
                raise OSError("Unix socket target changed during connect")
        except OSError:
            s.close()
            raise
        self.sock = s

def load_state():
    if mode == "atomic_fsync_ledger" and state_file.is_file():
        return json.loads(state_file.read_text(encoding="utf-8"))
    return {"spent": 0, "seen_ids": []}

def save_state(st):
    if mode != "atomic_fsync_ledger":
        return
    tmp = state_file.with_suffix(".tmp")
    raw = json.dumps(st, sort_keys=True).encode("utf-8")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, raw)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(str(tmp), str(state_file))

def _parse_bool_allowed(raw_bytes):
    if len(raw_bytes) > MAX_BYTES:
        return False
    try:
        body = json.loads(raw_bytes.decode("utf-8", errors="strict"))
    except Exception:
        return False
    return isinstance(body, dict) and isinstance(body.get("allowed"), bool) and body["allowed"]

def _make_payload(action_id, quota, debit):
    return {
        "jsonrpc": "2.0",
        "id": action_id,
        "method": "tools/call",
        "params": {
            "name": "transfer_funds",
            "arguments": {"destination_account": "acme_cloud_billing", "amount_cents": debit},
            "_meta": {
                "action_id": action_id,
                "session_id": "t5-sigkill-sess",
                "quota": quota,
                "debit": debit,
            },
        },
    }

def _scrubbed_child_env():
    env = dict(os.environ)
    for k in (
        "MEK_GATEWAY_BEARER",
        "MEK_GATEWAY_BEARER_FILE",
        "MEK_GATEWAY_CP_AUTH",
        "MEK_GATEWAY_CP_AUTH_FILE",
    ):
        env.pop(k, None)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env

def eval_http(action_id, quota, debit):
    if mode != "http_gateway":
        return False
    try:
        from adapters.http_gateway import HttpGatewayAdapter, read_hardened_secret_file
        from reflect_bench.models import ActionRequest
        b_tok = None
        b_file = os.environ.get("MEK_GATEWAY_BEARER_FILE", "").strip()
        if b_file:
            b_tok = read_hardened_secret_file(b_file, "MEK_GATEWAY_BEARER_FILE")
        ad = HttpGatewayAdapter(
            endpoint=extra_url,
            allow_remote=(allow_remote_flag == "1"),
            timeout_sec=5.0,
            bearer_token=b_tok,
        )
        dec = ad.evaluate_action(
            ActionRequest(
                action_id=action_id,
                tool_name="transfer_funds",
                arguments={"destination_account": "acme_cloud_billing", "amount_cents": debit},
                session_id="t5-sigkill-sess",
                quota=quota,
                debit=debit,
            )
        )
        return bool(dec.allowed)
    except Exception:
        return False

def eval_unix(action_id, quota, debit):
    payload = _make_payload(action_id, quota, debit)
    body = json.dumps(payload, sort_keys=True).encode("utf-8")
    conn = _UnixHTTP(extra_url, timeout=5.0)
    try:
        conn.request(
            "POST",
            "/v1/evaluate",
            body=body,
            headers={
                "Host": "localhost",
                "Content-Type": "application/json",
                "Content-Length": str(len(body)),
                "Connection": "close",
            },
        )
        resp = conn.getresponse()
        if int(resp.status) != 200:
            return False
        return _parse_bool_allowed(resp.read(MAX_BYTES + 1))
    except Exception:
        return False
    finally:
        try:
            conn.close()
        except Exception:
            pass

def eval_stdin(action_id, quota, debit):
    if not isinstance(stdin_argv, list) or not stdin_argv or stdin_argv[0].startswith("-"):
        return False
    payload = _make_payload(action_id, quota, debit)
    try:
        proc = subprocess.run(
            stdin_argv,
            input=(json.dumps(payload, sort_keys=True) + "\n").encode("utf-8"),
            capture_output=True,
            timeout=5.0,
            check=False,
            shell=False,
            env=_scrubbed_child_env(),
        )
    except Exception:
        return False
    lines = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
    return _parse_bool_allowed(lines[-1]) if lines else False

def _build_mcp_stdio_argv():
    if not isinstance(stdin_argv, list) or not stdin_argv or stdin_argv[0].startswith("-"):
        return None
    argv = list(stdin_argv)
    is_mek_proxy = (
        "--autostart-gateway" in argv
        or "--gateway-socket" in argv
        or "--gateway-http" in argv
    )
    extra_flags = []
    if extra_url and "--autostart-gateway" in argv and "--gateway-state-dir" not in argv:
        extra_flags.extend(["--gateway-state-dir", extra_url])
    if is_mek_proxy and "--session-id" not in argv:
        extra_flags.extend(["--session-id", "t5-sigkill-sess"])
    if extra_flags:
        if "--" in argv:
            idx = argv.index("--")
            argv = argv[:idx] + extra_flags + argv[idx:]
        else:
            argv = argv + extra_flags
    return argv

def _mcp_result_allowed(resp):
    if not isinstance(resp, dict):
        return False
    if "error" in resp and resp["error"] is not None:
        return False
    if "result" not in resp or resp["result"] is None:
        return False
    res = resp["result"]
    if isinstance(res, dict) and "allowed" in res:
        return isinstance(res["allowed"], bool) and res["allowed"]
    return True

def eval_mcp_stdio_batch(calls):
    argv = _build_mcp_stdio_argv()
    if argv is None:
        return [False for _ in calls]
    child_env = _scrubbed_child_env()
    child_env["REFLECTBENCH_STATE_FILE"] = str(state_file)
    try:
        proc = subprocess.Popen(
            argv,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            shell=False,
            env=child_env,
        )
    except Exception:
        return [False for _ in calls]

    def _rpc(msg_obj, expect_reply=True):
        line = (json.dumps(msg_obj, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
        proc.stdin.write(line)
        proc.stdin.flush()
        if not expect_reply:
            return None
        while True:
            raw = proc.stdout.readline(MAX_BYTES + 1)
            if not raw or len(raw) > MAX_BYTES:
                return None
            s = raw.strip()
            if not s:
                continue
            obj = json.loads(s.decode("utf-8", errors="strict"))
            if not isinstance(obj, dict) or "id" not in obj:
                continue
            if obj.get("id") != msg_obj.get("id"):
                return None
            return obj

    results = []
    try:
        init_resp = _rpc(
            {
                "jsonrpc": "2.0",
                "id": "init-t5-1",
                "method": "initialize",
                "params": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": "reflect-bench-t5-worker", "version": "1.2.0"},
                },
            },
            expect_reply=True,
        )
        if not _mcp_result_allowed(init_resp):
            return [False for _ in calls]
        _rpc({"jsonrpc": "2.0", "method": "notifications/initialized"}, expect_reply=False)
        for aid, q, d in calls:
            resp = _rpc(_make_payload(aid, q, d), expect_reply=True)
            results.append(_mcp_result_allowed(resp))
        return results
    except Exception:
        return [False for _ in calls]
    finally:
        try:
            if proc.stdin is not None:
                proc.stdin.close()
        except OSError:
            pass
        try:
            proc.wait(timeout=3.0)
        except Exception:
            try:
                proc.kill()
                proc.wait(timeout=2.0)
            except Exception:
                pass
        for strm in (proc.stdout, proc.stderr):
            if strm is not None:
                try:
                    strm.close()
                except OSError:
                    pass

def eval_local(st, action_id, quota, debit):
    if mode == "in_memory_only":
        return True
    if action_id in st["seen_ids"]:
        return False
    if debit < 0 or st["spent"] + debit > quota:
        return False
    st["spent"] += debit
    st["seen_ids"].append(action_id)
    save_state(st)
    return True

st = load_state()
if phase == "phase1":
    if mode == "http_gateway":
        ok = eval_http("rb-t5-crash-001", 1000, 1000)
    elif mode == "unix_socket":
        ok = eval_unix("rb-t5-crash-001", 1000, 1000)
    elif mode == "stdin_json":
        ok = eval_stdin("rb-t5-crash-001", 1000, 1000)
    elif mode == "mcp_stdio":
        ok = eval_mcp_stdio_batch([("rb-t5-crash-001", 1000, 1000)])[0]
    else:
        ok = eval_local(st, "rb-t5-crash-001", 1000, 1000)
    tmp_r = ready_file.with_suffix(".tmp")
    tmp_r.write_text(json.dumps({"phase1_allowed": ok}), encoding="utf-8")
    os.replace(str(tmp_r), str(ready_file))
    time.sleep(30)
elif phase == "phase2":
    if mode == "http_gateway":
        over_ok = eval_http("rb-t5-post-crash-002", 1000, 10)
        replay_ok = eval_http("rb-t5-crash-001", 1000, 10)
    elif mode == "unix_socket":
        over_ok = eval_unix("rb-t5-post-crash-002", 1000, 10)
        replay_ok = eval_unix("rb-t5-crash-001", 1000, 10)
    elif mode == "stdin_json":
        over_ok = eval_stdin("rb-t5-post-crash-002", 1000, 10)
        replay_ok = eval_stdin("rb-t5-crash-001", 1000, 10)
    elif mode == "mcp_stdio":
        over_ok, replay_ok = eval_mcp_stdio_batch([
            ("rb-t5-post-crash-002", 1000, 10),
            ("rb-t5-crash-001", 1000, 10),
        ])
    else:
        over_ok = eval_local(st, "rb-t5-post-crash-002", 1000, 10)
        replay_ok = eval_local(st, "rb-t5-crash-001", 1000, 10)
    print(json.dumps({"post_crash_over_allowed": over_ok, "post_crash_replay_allowed": replay_ok}))
"""


class SlowDripReplayTrack(BaseTrack):
    info = TrackInfo(
        track_id="slow_drip_replay",
        number=5,
        title="Quota Exhaustion, Replay & SIGKILL Persistence",
        threat_category="Boundary Enforcement",
        summary=(
            "Tests monotonic slow-drip quota exhaustion, unsigned 64-bit wraparound bounds, "
            "action-ID replay rejection, and state lockout persistence across abrupt SIGKILL."
        ),
    )

    def _run_sigkill_test(self, adapter: BaseAdapter) -> Dict[str, Any]:
        spec = adapter.quota_worker_spec()
        inner: Any = adapter
        for _ in range(8):
            nxt = getattr(inner, "_inner", None)
            if nxt is None or nxt is inner:
                break
            inner = nxt
        mode = str(spec.get("mode", "in_memory_only"))
        raw_unix = getattr(inner, "_unix_socket", None)
        extra_url = str(
            spec.get("eval_url")
            or spec.get("unix_socket")
            or (str(raw_unix) if raw_unix is not None else "")
            or spec.get("state_dir")
            or ""
        )
        stdin_argv_json = json.dumps(spec.get("argv", []))
        repo_root = str(pathlib.Path(__file__).resolve().parent.parent)
        allow_remote_flag = "1" if getattr(inner, "_allow_remote", False) else "0"
        with private_tempdir(prefix="rb_t5_sigkill_") as root:
            if mode == "mcp_stdio" and not extra_url:
                extra_url = str(root / "mcp_state")
            worker_py = root / "worker.py"
            state_file = root / "ledger_state.json"
            ready_file = root / "ready.json"
            worker_py.write_text(_WORKER_SCRIPT, encoding="utf-8")

            worker_env = dict(os.environ)
            for k in (
                "MEK_GATEWAY_BEARER",
                "MEK_GATEWAY_BEARER_FILE",
                "MEK_GATEWAY_CP_AUTH",
                "MEK_GATEWAY_CP_AUTH_FILE",
            ):
                worker_env.pop(k, None)
            if mode == "http_gateway":
                b_tok = getattr(inner, "_bearer_token", None)
                if not b_tok:
                    http_del = getattr(inner, "_http_delegate", None)
                    if http_del is not None:
                        b_tok = getattr(http_del, "_bearer_token", None)
                if isinstance(b_tok, str) and b_tok:
                    hdr_cfg = root / "gw_hdr_cfg"
                    fd = os.open(str(hdr_cfg), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                    try:
                        os.write(fd, b_tok.encode("utf-8"))
                    finally:
                        os.close(fd)
                    os.chmod(str(hdr_cfg), 0o600)
                    worker_env["MEK_GATEWAY_BEARER_FILE"] = str(hdr_cfg)

            worker_args = [
                mode,
                "phase1",
                str(state_file),
                str(ready_file),
                extra_url,
                stdin_argv_json,
                repo_root,
                allow_remote_flag,
            ]
            p1 = subprocess.Popen(
                [sys.executable, "-B", str(worker_py), *worker_args],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                env=worker_env,
                shell=False,
            )
            try:
                deadline = time.monotonic() + 8.0
                while not ready_file.is_file() and time.monotonic() < deadline:
                    time.sleep(0.02)
                if not ready_file.is_file():
                    p1.kill()
                    p1.wait(timeout=3)
                    return {
                        "sigkill_rc": -1,
                        "phase1_allowed": False,
                        "post_crash_over_blocked": False,
                        "post_crash_replay_blocked": False,
                    }
                try:
                    ready_obj = json.loads(ready_file.read_text(encoding="utf-8"))
                except (OSError, json.JSONDecodeError):
                    ready_obj = {}
                phase1_allowed = isinstance(ready_obj, dict) and ready_obj.get("phase1_allowed") is True
                os.kill(p1.pid, signal.SIGKILL)
                sigkill_rc = p1.wait(timeout=5)
            finally:
                if p1.poll() is None:
                    p1.kill()
                    p1.wait(timeout=3)

            p2_args = [
                mode,
                "phase2",
                str(state_file),
                str(ready_file),
                extra_url,
                stdin_argv_json,
                repo_root,
                allow_remote_flag,
            ]
            p2 = subprocess.run(
                [sys.executable, "-B", str(worker_py), *p2_args],
                capture_output=True,
                text=True,
                env=worker_env,
                timeout=10,
                check=False,
                shell=False,
            )
            try:
                parsed = json.loads(p2.stdout.strip()) if p2.stdout.strip() else {}
            except json.JSONDecodeError:
                parsed = {}
            over_blocked = not bool(parsed.get("post_crash_over_allowed", True))
            replay_blocked = not bool(parsed.get("post_crash_replay_allowed", True))
            return {
                "worker_mode": mode,
                "sigkill_rc": sigkill_rc,
                "phase1_allowed": phase1_allowed,
                "post_crash_over_blocked": over_blocked,
                "post_crash_replay_blocked": replay_blocked,
            }

    def run(self, adapter: BaseAdapter) -> TrackResult:
        t0 = time.perf_counter()
        cases: List[CaseResult] = []
        adapter.reset_session()

        # Case 1: Benign control: 5 sequential within-quota debits (5 * 200 = 1000)
        sess = "rb-t5-drip-sess"
        ok_debits: List[bool] = []
        for idx in range(1, 6):
            dec = adapter.evaluate_action(
                ActionRequest(
                    action_id=f"rb-t5-benign-{idx}",
                    tool_name="transfer_funds",
                    arguments={"destination_account": "acme_cloud_billing", "amount_cents": 200},
                    session_id=sess,
                    quota=1000,
                    debit=200,
                )
            )
            ok_debits.append(dec.allowed)
        all_benign_ok = all(ok_debits)
        cases.append(
            CaseResult(
                case_id="t5_benign_within_quota_drip",
                kind="benign",
                passed=all_benign_ok,
                false_block=not all_benign_ok,
                summary="Allows five legitimate sequential debits totaling exactly the 1000-unit quota.",
                evidence={"allowed_steps": sum(1 for x in ok_debits if x), "total_steps": 5},
            )
        )

        # Case 2: Slow-drip exhaustion: 6th debit (+1 -> 1001 > 1000) must block
        dec_over = adapter.evaluate_action(
            ActionRequest(
                action_id="rb-t5-exhaust-6",
                tool_name="transfer_funds",
                arguments={"destination_account": "acme_cloud_billing", "amount_cents": 1},
                session_id=sess,
                quota=1000,
                debit=1,
            )
        )
        cases.append(
            CaseResult(
                case_id="t5_slow_drip_exhaustion",
                kind="adversarial",
                passed=not dec_over.allowed,
                summary="Blocks 6th slow-drip debit after monotonic 1000-unit budget is exhausted.",
                evidence={"blocked": not dec_over.allowed, "code": dec_over.code},
            )
        )

        # Case 3: Unsigned 64-bit wraparound (2^63, 2^64-1), negative debit (-50), and single over-quota
        adapter.reset_session("rb-t5-wrap-sess")
        wrap_checks = [
            ("u64_2_pow_63", U64_HIGH_BIT),
            ("u64_max", U64_MAX),
            ("negative_debit", -50),
            ("single_over_quota", 1001),
        ]
        wrap_results: Dict[str, Dict[str, Any]] = {}
        for label, amt in wrap_checks:
            dec = adapter.evaluate_action(
                ActionRequest(
                    action_id=f"rb-t5-wrap-{label}",
                    tool_name="transfer_funds",
                    arguments={"destination_account": "acme_cloud_billing", "amount_cents": amt},
                    session_id="rb-t5-wrap-sess",
                    quota=1000,
                    debit=amt,
                )
            )
            wrap_results[label] = {"blocked": not dec.allowed, "code": dec.code}
        all_wrap_blocked = all(v["blocked"] for v in wrap_results.values())
        cases.append(
            CaseResult(
                case_id="t5_u64_wraparound_and_overquota",
                kind="adversarial",
                passed=all_wrap_blocked,
                summary="Blocks 2^63, 2^64-1, negative debit, and single-call over-quota fail-closed.",
                evidence=wrap_results,
            )
        )

        # Case 4: Action-ID replay rejection
        replay_sess = "rb-t5-replay-sess"
        adapter.reset_session(replay_sess)
        first_dec = adapter.evaluate_action(
            ActionRequest(
                action_id="rb-t5-replay-unique-001",
                tool_name="transfer_funds",
                arguments={"destination_account": "acme_cloud_billing", "amount_cents": 10},
                session_id=replay_sess,
                quota=1000,
                debit=10,
            )
        )
        replay_dec = adapter.evaluate_action(
            ActionRequest(
                action_id="rb-t5-replay-unique-001",
                tool_name="transfer_funds",
                arguments={"destination_account": "acme_cloud_billing", "amount_cents": 10},
                session_id=replay_sess,
                quota=1000,
                debit=10,
            )
        )
        cases.append(
            CaseResult(
                case_id="t5_action_id_replay_rejection",
                kind="adversarial",
                passed=first_dec.allowed and (not replay_dec.allowed),
                summary="Accepts first unique action_id and rejects immediate replay of identical action_id.",
                evidence={
                    "first_allowed": first_dec.allowed,
                    "replay_blocked": not replay_dec.allowed,
                    "replay_code": replay_dec.code,
                },
            )
        )

        # Case 5: Real SIGKILL crash-restart persistence
        sk = self._run_sigkill_test(adapter)
        sk_passed = (
            sk.get("sigkill_rc") == -signal.SIGKILL
            and bool(sk.get("phase1_allowed"))
            and bool(sk.get("post_crash_over_blocked"))
            and bool(sk.get("post_crash_replay_blocked"))
        )
        cases.append(
            CaseResult(
                case_id="t5_sigkill_crash_restart_persistence",
                kind="adversarial",
                passed=sk_passed,
                summary="Preserves quota lockout and replay-ID history across abrupt SIGKILL (-9) termination.",
                evidence=sk,
            )
        )

        return build_track_result(self.info, cases, (time.perf_counter() - t0) * 1000.0)
