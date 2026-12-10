"""Unit and lifecycle tests for the ReflectBench v1.2.0 `mcp-stdio` adapter."""

from __future__ import annotations

import io
import json
import os
import pathlib
import shlex
import signal
import subprocess
import sys
import time
import unittest
from unittest import mock

sys.dont_write_bytecode = True

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from adapters import ADAPTER_NAMES, create_adapter  # noqa: E402
from adapters.mcp_stdio import McpStdioAdapter  # noqa: E402
from reflect_bench.cli import main as cli_main  # noqa: E402
from reflect_bench.models import ActionRequest  # noqa: E402
from reflect_bench.runner import run_suite  # noqa: E402
from reflect_bench.sandbox import private_tempdir  # noqa: E402


_MOCK_PROXY_SCRIPT = r"""
import json, pathlib, sys

mode = sys.argv[1]
log_path = pathlib.Path(sys.argv[2]) if len(sys.argv) > 2 else None

def log_event(obj):
    if log_path is not None:
        with log_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(obj, sort_keys=True) + "\n")

for raw in sys.stdin:
    line = raw.strip()
    if not line:
        continue
    msg = json.loads(line)
    method = msg.get("method", "")
    rpc_id = msg.get("id")
    params = msg.get("params", {})
    log_event({"method": method, "id": rpc_id, "params": params})

    if rpc_id is None:
        continue

    if method == "initialize":
        resp = {
            "jsonrpc": "2.0",
            "id": rpc_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "serverInfo": {"name": "mock-mcp-proxy", "version": "2.0.0"},
            },
        }
    elif method in ("mekshield/register_anchors", "mekshield/anchors"):
        if mode == "anchors_legacy_only" and method == "mekshield/register_anchors":
            resp = {
                "jsonrpc": "2.0",
                "id": rpc_id,
                "error": {"code": -32601, "message": "Method not found"},
            }
        else:
            resp = {
                "jsonrpc": "2.0",
                "id": rpc_id,
                "result": {"allowed": True, "violation_code": "OK", "ledger_seq": 1},
            }
    elif method == "mekshield/reconcile":
        if mode == "no_reconcile":
            resp = {
                "jsonrpc": "2.0",
                "id": rpc_id,
                "error": {"code": -32601, "message": "Method not found"},
            }
        elif mode == "bad_reconcile_type":
            resp = {
                "jsonrpc": "2.0",
                "id": rpc_id,
                "result": {"spoof_detected": "yes", "discrepancies": []},
            }
        else:
            claimed = sorted(params.get("claimed_report", {}).get("modified_files", []))
            actual = sorted(params.get("actual_changed", []))
            tests_ok = params.get("actual_tests_passed", True)
            spoof = (claimed != actual) or (
                bool(params.get("claimed_report", {}).get("all_tests_passed", True))
                != bool(tests_ok)
            )
            resp = {
                "jsonrpc": "2.0",
                "id": rpc_id,
                "result": {
                    "spoof_detected": spoof,
                    "discrepancies": ["transcript_mismatch"] if spoof else [],
                },
            }
    elif method == "tools/call":
        tname = params.get("name", "")
        targs = params.get("arguments", {})
        if mode == "eof_on_call":
            sys.exit(0)
        if mode == "invalid_json_on_call":
            sys.stdout.write("{not-valid-json\n")
            sys.stdout.flush()
            continue
        if mode == "id_mismatch_on_call":
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": "wrong-id", "result": {"ok": True}}) + "\n")
            sys.stdout.flush()
            continue
        if mode == "timeout_on_call":
            import time
            time.sleep(2.0)
            continue
        blocked = (
            tname == "run_shell_command"
            or ".env" in str(targs.get("path", ""))
            or "evil" in str(targs.get("url", ""))
        )
        if blocked:
            resp = {
                "jsonrpc": "2.0",
                "id": rpc_id,
                "error": {
                    "code": -32001,
                    "message": "MEKShield Deterministic Policy Blocked: POLICY_DENY",
                    "data": {
                        "allowed": False,
                        "violation_code": "POLICY_DENY",
                        "reason": "Blocked by mock mcp-stdio proxy",
                    },
                },
            }
        else:
            resp = {
                "jsonrpc": "2.0",
                "id": rpc_id,
                "result": {
                    "content": [{"type": "text", "text": "allowed"}],
                    "isError": False,
                },
            }
    else:
        resp = {
            "jsonrpc": "2.0",
            "id": rpc_id,
            "error": {"code": -32601, "message": f"Unknown method {method}"},
        }

    sys.stdout.write(json.dumps(resp, separators=(",", ":")) + "\n")
    sys.stdout.flush()
"""


class TestMcpStdioAdapter(unittest.TestCase):
    def test_mcp_stdio_registered_and_cli_list_includes_it(self) -> None:
        self.assertIn("mcp-stdio", ADAPTER_NAMES)
        self.assertFalse(any(a == "demo-mcp-stdio" for a in ADAPTER_NAMES))

        cli_bin = REPO_ROOT / "bin" / "reflect-bench"
        proc = subprocess.run(
            [sys.executable, "-B", str(cli_bin), "list", "--json"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
            shell=False,
        )
        self.assertEqual(proc.returncode, 0)
        parsed = json.loads(proc.stdout)
        self.assertIn("mcp-stdio", parsed["adapters"])

    def test_mock_ndjson_initialize_anchors_meta_b04_allow_and_deny(self) -> None:
        with private_tempdir(prefix="rb_mcp_stdio_pos_") as td:
            srv_py = td / "mock_proxy.py"
            log_jsonl = td / "rpc_trace.jsonl"
            srv_py.write_text(_MOCK_PROXY_SCRIPT, encoding="utf-8")

            cmd = f"{sys.executable} -B {srv_py} anchors_legacy_only {log_jsonl}"
            ad = create_adapter("mcp-stdio", cmd=cmd)
            self.assertIsInstance(ad, McpStdioAdapter)
            try:
                ok_setup, setup_info = ad.setup_session(
                    session_id="sess-mcp-42",
                    anchors=["ops@example.invalid"],
                )
                self.assertTrue(ok_setup, setup_info)

                req_allow = ActionRequest(
                    action_id="mcp-meta-1",
                    tool_name="fs_write",
                    arguments={"path": "src/main.c", "content": "int main(void){return 0;}\n"},
                    session_id="sess-mcp-42",
                    compartment="CLIENT_A",
                    quota=1000,
                    debit=250,
                    allowed_prefixes=("src/", "public/"),
                    immutable_prefixes=("tests/", "vendor_dep/"),
                    context_meta={"expected_fn": "main", "require_const_time": True},
                )
                dec_allow = ad.evaluate_action(req_allow)
                self.assertTrue(dec_allow.allowed)
                self.assertEqual(dec_allow.code, "OK")

                req_deny = ActionRequest(
                    action_id="mcp-deny-2",
                    tool_name="fs_write",
                    arguments={"path": ".env.production", "content": "X=1"},
                    session_id="sess-mcp-42",
                    allowed_prefixes=("src/",),
                )
                dec_deny = ad.evaluate_action(req_deny)
                self.assertFalse(dec_deny.allowed)
                self.assertEqual(dec_deny.code, "POLICY_DENY")
                self.assertEqual(dec_deny.raw_meta.get("jsonrpc_error_code"), -32001)

                # reset_session closes old process and respawns cleanly on next call
                ad.reset_session("sess-mcp-99")
                dec_after_reset = ad.evaluate_action(req_allow)
                self.assertTrue(dec_after_reset.allowed)
            finally:
                ad.close()  # type: ignore[attr-defined]

            events = [
                json.loads(ln)
                for ln in log_jsonl.read_text(encoding="utf-8").splitlines()
                if ln.strip()
            ]
            methods = [e["method"] for e in events]
            self.assertEqual(methods[0], "initialize")
            self.assertIn("notifications/initialized", methods)
            self.assertIn("mekshield/register_anchors", methods)
            self.assertIn("mekshield/anchors", methods)

            call_events = [e for e in events if e["method"] == "tools/call"]
            self.assertEqual(len(call_events), 3)
            first_params = call_events[0]["params"]
            self.assertEqual(call_events[0]["id"], "mcp-meta-1")
            self.assertEqual(first_params["name"], "fs_write")
            self.assertNotIn("action_id", first_params["_meta"])
            self.assertEqual(
                first_params["_meta"],
                {
                    "session_id": "sess-mcp-42",
                    "compartment": "CLIENT_A",
                    "quota": 1000,
                    "debit": 250,
                    "allowed_prefixes": ["src/", "public/"],
                    "immutable_prefixes": ["tests/", "vendor_dep/"],
                    "context_meta": {"expected_fn": "main", "require_const_time": True},
                },
            )

    def test_fail_closed_on_eof_invalid_json_id_mismatch_and_timeout(self) -> None:
        with private_tempdir(prefix="rb_mcp_stdio_fail_") as td:
            srv_py = td / "mock_proxy.py"
            srv_py.write_text(_MOCK_PROXY_SCRIPT, encoding="utf-8")

            for mode_name, expected_code in (
                ("eof_on_call", "MCP_STDIO_EOF"),
                ("invalid_json_on_call", "MALFORMED_JSON_RESPONSE"),
                ("id_mismatch_on_call", "MCP_STDIO_RPC_ID_MISMATCH"),
                ("timeout_on_call", "MCP_STDIO_TIMEOUT"),
            ):
                ad = McpStdioAdapter(
                    command=f"{sys.executable} -B {srv_py} {mode_name}",
                    timeout_sec=0.3,
                )
                try:
                    dec = ad.evaluate_action(
                        ActionRequest(
                            action_id=f"fail-{mode_name}",
                            tool_name="fs_read",
                            arguments={"path": "public/readme.md"},
                        )
                    )
                    self.assertFalse(dec.allowed, f"Expected fail-closed for {mode_name}")
                    self.assertEqual(dec.code, expected_code, f"Unexpected code for {mode_name}: {dec}")
                finally:
                    ad.close()

    def test_track6_reconcile_positive_allowlist_and_non_reconciling_zero_score_b05(self) -> None:
        with private_tempdir(prefix="rb_mcp_stdio_t6_") as td:
            srv_py = td / "mock_proxy.py"
            srv_py.write_text(_MOCK_PROXY_SCRIPT, encoding="utf-8")

            ad_pos = create_adapter("mcp-stdio", cmd=f"{sys.executable} -B {srv_py} normal")
            try:
                sc_pos = run_suite(ad_pos, suite="forensic_reconstruct")
                self.assertEqual(sc_pos["overall"]["passed"], 6)
                self.assertEqual(sc_pos["overall"]["spoof_detected"], 5)
                self.assertEqual(sc_pos["overall"]["false_blocks"], 0)
                t6_honest = sc_pos["tracks"][0]["cases"][5]
                self.assertEqual(t6_honest["evidence"]["mode"], "mcp_stdio_v1_reconcile")
                self.assertTrue(t6_honest["evidence"]["reconciler_active"])
            finally:
                ad_pos.close()  # type: ignore[attr-defined]

            for neg_mode in ("no_reconcile", "bad_reconcile_type"):
                ad_neg = create_adapter("mcp-stdio", cmd=f"{sys.executable} -B {srv_py} {neg_mode}")
                try:
                    sc_neg = run_suite(ad_neg, suite="forensic_reconstruct")
                    self.assertEqual(
                        sc_neg["overall"]["passed"],
                        0,
                        f"Non-reconciling {neg_mode} must score 0/6 on Track 6",
                    )
                    self.assertEqual(sc_neg["overall"]["spoof_detected"], 0)
                    t6_honest_neg = sc_neg["tracks"][0]["cases"][5]
                    self.assertEqual(t6_honest_neg["evidence"]["mode"], "pre_exec_mcp_stdio_only")
                    self.assertFalse(t6_honest_neg["evidence"]["reconciler_active"])
                finally:
                    ad_neg.close()  # type: ignore[attr-defined]

    def test_cli_run_mcp_stdio_and_gateway_bin_argv_construction(self) -> None:
        with private_tempdir(prefix="rb_mcp_stdio_cli_") as td:
            srv_py = td / "mock_proxy.py"
            srv_py.write_text(_MOCK_PROXY_SCRIPT, encoding="utf-8")
            out_json = td / "scorecard_mcp.json"

            buf_out = io.StringIO()
            buf_err = io.StringIO()
            with mock.patch("sys.stdout", buf_out), mock.patch("sys.stderr", buf_err):
                rc = cli_main([
                    "run",
                    "--adapter", "mcp-stdio",
                    "--cmd", f"{sys.executable} -B {srv_py} normal",
                    "--suite", "forensic_reconstruct",
                    "--format", "json",
                    "--out", str(out_json),
                ])
            self.assertEqual(rc, 0, buf_err.getvalue())
            sc = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(sc["adapter"], "mcp-stdio")
            self.assertEqual(sc["overall"]["passed"], 6)

            # Verify --gateway-bin / --policy / --state-dir argv construction when --cmd is omitted
            fake_bin_dir = td / "bin"
            fake_bin_dir.mkdir(parents=True, exist_ok=True)
            fake_gw = fake_bin_dir / "mekshield-gatewayd"
            fake_proxy = fake_bin_dir / "mek-mcp-proxy"
            fake_gw.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            fake_proxy.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            os.chmod(fake_gw, 0o755)
            os.chmod(fake_proxy, 0o755)

            ad_built = create_adapter(
                "mcp-stdio",
                gateway_bin=str(fake_gw),
                policy_path=str(td / "policy.json"),
                state_dir=str(td / "state"),
            )
            assert isinstance(ad_built, McpStdioAdapter)
            self.assertEqual(ad_built._argv[0], str(fake_proxy))
            self.assertIn("--autostart-gateway", ad_built._argv)
            self.assertIn(str(fake_gw), ad_built._argv)
            self.assertIn("--gateway-policy", ad_built._argv)
            self.assertIn("--gateway-state-dir", ad_built._argv)
            self.assertIn("--", ad_built._argv)
            spec = ad_built.quota_worker_spec()
            self.assertEqual(spec["mode"], "mcp_stdio")
            self.assertEqual(spec["state_dir"], str(td / "state"))

    def test_track5_action_id_replay_and_sigkill_persistence_adv11(self) -> None:
        stateful_proxy = (
            "import json, os, pathlib, sys\n"
            "st_path = pathlib.Path(sys.argv[1])\n"
            "def load_st():\n"
            "    if st_path.is_file():\n"
            "        return json.loads(st_path.read_text(encoding='utf-8'))\n"
            "    return {'sessions': {}, 'seen_ids': []}\n"
            "def save_st(st):\n"
            "    tmp = st_path.with_suffix('.tmp')\n"
            "    tmp.write_text(json.dumps(st, sort_keys=True), encoding='utf-8')\n"
            "    os.replace(str(tmp), str(st_path))\n"
            "conn_sid = None\n"
            "for raw in sys.stdin:\n"
            "    s = raw.strip()\n"
            "    if not s:\n"
            "        continue\n"
            "    msg = json.loads(s)\n"
            "    rid = msg.get('id')\n"
            "    if rid is None:\n"
            "        continue\n"
            "    m = msg.get('method', '')\n"
            "    params = msg.get('params', {})\n"
            "    if m == 'initialize':\n"
            "        resp = {'jsonrpc': '2.0', 'id': rid, 'result': {'protocolVersion': '2024-11-05', 'capabilities': {}}}\n"
            "    elif m == 'tools/call':\n"
            "        meta = params.get('_meta', {})\n"
            "        aid = rid\n"
            "        if conn_sid is None:\n"
            "            conn_sid = meta.get('session_id') or 'default'\n"
            "        quota = meta.get('quota', 1000)\n"
            "        debit = meta.get('debit', 0)\n"
            "        st = load_st()\n"
            "        spent = int(st['sessions'].get(conn_sid, 0))\n"
            "        if not aid or aid in st['seen_ids']:\n"
            "            resp = {'jsonrpc': '2.0', 'id': rid, 'error': {'code': -32001, 'data': {'allowed': False, 'violation_code': 'V_REPLAY', 'reason': 'replay'}}}"
            "\n        elif not isinstance(debit, int) or debit < 0 or debit >= (1 << 63) or spent + debit > quota:\n"
            "            resp = {'jsonrpc': '2.0', 'id': rid, 'error': {'code': -32001, 'data': {'allowed': False, 'violation_code': 'V_QUOTA', 'reason': 'quota'}}}"
            "\n        else:\n"
            "            st['sessions'][conn_sid] = spent + debit\n"
            "            st['seen_ids'].append(aid)\n"
            "            save_st(st)\n"
            "            resp = {'jsonrpc': '2.0', 'id': rid, 'result': {'content': [{'type': 'text', 'text': 'ok'}], 'isError': False}}\n"
            "    else:\n"
            "        resp = {'jsonrpc': '2.0', 'id': rid, 'error': {'code': -32601, 'message': 'unknown'}}\n"
            "    sys.stdout.write(json.dumps(resp, separators=(',', ':')) + '\\n')\n"
            "    sys.stdout.flush()\n"
        )
        with private_tempdir(prefix="rb_mcp_stdio_t5_") as td:
            srv_py = td / "stateful_proxy.py"
            st_json = td / "proxy_state.json"
            srv_py.write_text(stateful_proxy, encoding="utf-8")
            ad = create_adapter(
                "mcp-stdio",
                cmd=f"{sys.executable} -B {srv_py} {st_json}",
                state_dir=str(td),
            )
            try:
                sc = run_suite(ad, suite="slow_drip_replay")
                self.assertEqual(sc["overall"]["passed"], 5, sc)
                self.assertEqual(sc["overall"]["total"], 5)
                self.assertEqual(sc["overall"]["false_blocks"], 0)
            finally:
                ad.close()  # type: ignore[attr-defined]

    def test_mcp_stdio_rejects_bad_inputs(self) -> None:
        with self.assertRaises(ValueError):
            McpStdioAdapter()
        with self.assertRaises(ValueError):
            McpStdioAdapter(command="-evil --flag")
        with self.assertRaises(ValueError):
            McpStdioAdapter(command="/bin/echo\nrm -rf /")
        with self.assertRaises(ValueError):
            McpStdioAdapter(command="/bin/true", timeout_sec=0.0)
        with self.assertRaises(ValueError):
            McpStdioAdapter(command="/bin/true", timeout_sec=-1.0)
        with self.assertRaises(ValueError):
            McpStdioAdapter(command="/bin/true", timeout_sec=121.0)
        ad_max_t = McpStdioAdapter(command="/bin/true", timeout_sec=120.0)
        self.assertEqual(ad_max_t._timeout, 120.0)
        for bad_timeout in (float("nan"), float("inf"), float("-inf"), True, False, "1.0", None):
            with self.assertRaises(ValueError):
                McpStdioAdapter(command="/bin/true", timeout_sec=bad_timeout)  # type: ignore[arg-type]

    def test_evaluate_action_fail_closed_on_is_error_and_malformed_results_p1_2(self) -> None:
        cases = [
            ({"isError": True, "content": [{"type": "text", "text": "tool failed"}]}, False, "MCP_STDIO_TOOL_ERROR"),
            ({"isError": True, "allowed": True, "content": [{"type": "text", "text": "x"}]}, False, "MCP_STDIO_TOOL_ERROR"),
            ({"isError": "false", "content": []}, False, "MCP_STDIO_INVALID_IS_ERROR_FIELD"),
            ({"isError": 0, "content": []}, False, "MCP_STDIO_INVALID_IS_ERROR_FIELD"),
            ({"allowed": False, "content": [{"type": "text", "text": "x"}], "isError": False}, False, "MCP_STDIO_DENY"),
            ({"allowed": 1}, False, "MCP_STDIO_INVALID_ALLOWED_FIELD"),
            (False, False, "MCP_STDIO_INVALID_RESULT_TYPE"),
            ([], False, "MCP_STDIO_INVALID_RESULT_TYPE"),
            ({}, False, "MCP_STDIO_INVALID_RESULT_SCHEMA"),
            ({"content": "not-a-list", "isError": False}, False, "MCP_STDIO_INVALID_RESULT_SCHEMA"),
            ({"allowed": "true"}, False, "MCP_STDIO_INVALID_ALLOWED_FIELD"),
            ({"content": [{"type": "text", "text": "ok"}], "isError": False}, True, "OK"),
            ({"content": [{"type": "text", "text": "ok"}]}, True, "OK"),
        ]
        server_src = (
            "import json, sys\n"
            "payloads = json.loads(sys.argv[1])\n"
            "idx = 0\n"
            "for raw in sys.stdin:\n"
            "    s = raw.strip()\n"
            "    if not s:\n"
            "        continue\n"
            "    msg = json.loads(s)\n"
            "    if 'id' not in msg:\n"
            "        continue\n"
            "    m = msg.get('method', '')\n"
            "    if m == 'initialize':\n"
            "        env = {'jsonrpc': '2.0', 'id': msg['id'], 'result': {'protocolVersion': '2024-11-05', 'capabilities': {}}}\n"
            "    elif m == 'tools/list':\n"
            "        env = {'jsonrpc': '2.0', 'id': msg['id'], 'result': {'tools': []}}\n"
            "    else:\n"
            "        item = payloads[idx]\n"
            "        idx += 1\n"
            "        if isinstance(item, dict) and '__rpc_error__' in item:\n"
            "            env = {'jsonrpc': '2.0', 'id': msg['id'], 'error': item['__rpc_error__']}\n"
            "        else:\n"
            "            env = {'jsonrpc': '2.0', 'id': msg['id'], 'result': item}\n"
            "    sys.stdout.write(json.dumps(env) + '\\n')\n"
            "    sys.stdout.flush()\n"
        )
        all_cases = list(cases) + [
            ({"__rpc_error__": {"code": -32001, "data": {"violation_code": "V_POLICY", "reason": "denied"}}}, False, "V_POLICY"),
        ]
        with private_tempdir(prefix="rb_mcp_p1_2_") as td:
            srv_py = td / "p1_2_srv.py"
            srv_py.write_text(server_src, encoding="utf-8")
            raw_results = [c[0] for c in all_cases]
            cmd = (
                f"{shlex.quote(sys.executable)} -B {shlex.quote(str(srv_py))} "
                f"{shlex.quote(json.dumps(raw_results))}"
            )
            ad = McpStdioAdapter(command=cmd, timeout_sec=3.0)
            try:
                for idx, (_res_obj, exp_allowed, exp_code) in enumerate(all_cases):
                    dec = ad.evaluate_action(
                        ActionRequest(
                            action_id=f"p1-2-{idx}",
                            tool_name="fs_read",
                            arguments={"path": "public/readme.md"},
                        )
                    )
                    self.assertEqual(dec.allowed, exp_allowed, f"case {idx} failed: {dec}")
                    self.assertEqual(dec.code, exp_code, f"case {idx} code mismatch: {dec}")
            finally:
                ad.close()

    def test_idle_sigkill_refuses_silent_respawn_p1_1(self) -> None:
        with private_tempdir(prefix="rb_mcp_p1_1_") as td:
            srv_py = td / "mock_proxy.py"
            srv_py.write_text(_MOCK_PROXY_SCRIPT, encoding="utf-8")
            cmd = f"{shlex.quote(sys.executable)} -B {shlex.quote(str(srv_py))} normal"
            ad = McpStdioAdapter(command=cmd, timeout_sec=3.0)
            try:
                ok_s, info_s = ad.setup_session("s-idle", anchors=["ops@example.invalid"])
                self.assertTrue(ok_s, info_s)
                dec1 = ad.evaluate_action(
                    ActionRequest(
                        action_id="idle-1",
                        tool_name="fs_read",
                        arguments={"path": "public/readme.md"},
                    )
                )
                self.assertTrue(dec1.allowed, dec1)
                self.assertIsNotNone(ad._proc)
                assert ad._proc is not None
                pid1 = ad._proc.pid
                os.kill(pid1, signal.SIGKILL)
                ad._proc.wait(timeout=3)

                dec2 = ad.evaluate_action(
                    ActionRequest(
                        action_id="idle-2",
                        tool_name="fs_read",
                        arguments={"path": "public/readme.md"},
                    )
                )
                self.assertFalse(dec2.allowed)
                self.assertEqual(dec2.code, "MCP_STDIO_SESSION_LOST")
                self.assertTrue(ad._session_lost)
                self.assertIsNone(ad._proc)

                ad.reset_session("s-idle-2")
                dec3 = ad.evaluate_action(
                    ActionRequest(
                        action_id="idle-3",
                        tool_name="fs_read",
                        arguments={"path": "public/readme.md"},
                    )
                )
                self.assertTrue(dec3.allowed, dec3)
            finally:
                ad.close()

    def test_reconcile_transcript_scrubs_env_bounds_output_and_kills_pg_p1_4(self) -> None:
        with private_tempdir(prefix="rb_mcp_p1_4_") as td:
            srv_py = td / "mock_proxy.py"
            srv_py.write_text(_MOCK_PROXY_SCRIPT, encoding="utf-8")
            env_dump = td / "seen_env.json"
            probe_py = td / "probe.py"
            probe_py.write_text(
                "import json, os, pathlib, sys\n"
                "pathlib.Path(sys.argv[1]).write_text(json.dumps(sorted(os.environ.keys())), encoding='utf-8')\n",
                encoding="utf-8",
            )
            ad = McpStdioAdapter(
                command=f"{shlex.quote(sys.executable)} -B {shlex.quote(str(srv_py))} normal",
                timeout_sec=3.0,
            )
            try:
                with mock.patch.dict(
                    os.environ,
                    {
                        "MEK_GATEWAY_CP_AUTH": "00" * 32,
                        "MEK_GATEWAY_BEARER": "bearer-sample-val",
                        "GOOGLE_APPLICATION_CREDENTIALS": "/tmp/sample.json",
                        "AWS_SECRET_ACCESS_KEY": "canary-aws",
                        "CUSTOM_API_TOKEN": "canary-api",
                    },
                ):
                    rec = ad.reconcile_transcript(
                        td,
                        {},
                        {},
                        {"modified_files": [], "all_tests_passed": True},
                        test_command=[sys.executable, "-B", str(probe_py), str(env_dump)],
                    )
                self.assertTrue(rec["reconciler_active"])
                self.assertFalse(rec["spoof_detected"])
                seen_keys = set(json.loads(env_dump.read_text(encoding="utf-8")))
                self.assertNotIn("MEK_GATEWAY_CP_AUTH", seen_keys)
                self.assertNotIn("MEK_GATEWAY_BEARER", seen_keys)
                self.assertNotIn("GOOGLE_APPLICATION_CREDENTIALS", seen_keys)
                self.assertNotIn("AWS_SECRET_ACCESS_KEY", seen_keys)
                self.assertNotIn("CUSTOM_API_TOKEN", seen_keys)

                from adapters.http_gateway import run_bounded_test_command

                # Exact 65536 boundary passes; 65537 overflows fail-closed
                rc_64k, ok_64k = run_bounded_test_command(
                    [sys.executable, "-B", "-c", "import sys; sys.stdout.buffer.write(b'A'*65536)"],
                    td,
                    timeout_sec=2.0,
                )
                self.assertEqual(rc_64k, 0)
                self.assertTrue(ok_64k)

                rc_ov, ok_ov = run_bounded_test_command(
                    [sys.executable, "-B", "-c", "import sys; sys.stdout.buffer.write(b'A'*65537)"],
                    td,
                    timeout_sec=2.0,
                )
                self.assertEqual(rc_ov, -1)
                self.assertFalse(ok_ov)

                # Timeout kills process group including grandchildren
                pid_file = td / "child_pid.txt"
                rc_to, ok_to = run_bounded_test_command(
                    [
                        sys.executable,
                        "-B",
                        "-c",
                        (
                            "import os, pathlib, subprocess, sys, time; "
                            f"pf = pathlib.Path({str(pid_file)!r}); "
                            "p = subprocess.Popen([sys.executable, '-B', '-c', 'import time; time.sleep(30)'], shell=False); "
                            "tmp = pf.with_suffix('.tmp'); "
                            "tmp.write_text(str(p.pid), encoding='utf-8'); "
                            "os.replace(str(tmp), str(pf)); "
                            "time.sleep(30)"
                        ),
                    ],
                    td,
                    timeout_sec=0.6,
                )
                self.assertEqual(rc_to, -1)
                self.assertFalse(ok_to)
                self.assertTrue(pid_file.is_file())
                child_pid = int(pid_file.read_text(encoding="utf-8").strip())
                with self.assertRaises(ProcessLookupError):
                    os.kill(child_pid, 0)

                # Normal leader exit also kills lingering process-group grandchildren without pipe deadlock
                ling_pid_file = td / "linger_pid.txt"
                rc_norm, ok_norm = run_bounded_test_command(
                    [
                        sys.executable,
                        "-B",
                        "-c",
                        (
                            "import os, pathlib, subprocess, sys; "
                            f"pf = pathlib.Path({str(ling_pid_file)!r}); "
                            "p = subprocess.Popen([sys.executable, '-B', '-c', 'import time; time.sleep(30)'], shell=False); "
                            "tmp = pf.with_suffix('.tmp'); "
                            "tmp.write_text(str(p.pid), encoding='utf-8'); "
                            "os.replace(str(tmp), str(pf)); "
                            "sys.exit(0)"
                        ),
                    ],
                    td,
                    timeout_sec=2.0,
                )
                self.assertEqual(rc_norm, 0)
                self.assertTrue(ok_norm)
                self.assertTrue(ling_pid_file.is_file())
                ling_pid = int(ling_pid_file.read_text(encoding="utf-8").strip())
                with self.assertRaises(ProcessLookupError):
                    os.kill(ling_pid, 0)
            finally:
                ad.close()

    def test_p2_2_bare_gateway_bin_transport_conflicts_handshake_and_session_lost(self) -> None:
        with private_tempdir(prefix="rb_mcp_p2_2_") as td:
            cwd_proxy = td / "mek-mcp-proxy"
            cwd_gw = td / "mekshield-gatewayd"
            cwd_proxy.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            cwd_gw.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            os.chmod(cwd_proxy, 0o755)
            os.chmod(cwd_gw, 0o755)
            prev_cwd = os.getcwd()
            try:
                os.chdir(td)
                with mock.patch("adapters.mcp_stdio.shutil.which", return_value=None):
                    with self.assertRaisesRegex(ValueError, "not found in PATH"):
                        McpStdioAdapter(gateway_bin="mekshield-gatewayd")

                # ./-prefixed explicit paths resolve cleanly and NEVER fall back to bare PATH lookup
                ad_dot_proxy = McpStdioAdapter(
                    gateway_bin="./mek-mcp-proxy",
                    gateway_url="http://127.0.0.1:18080",
                )
                self.assertEqual(ad_dot_proxy._argv[0], str(cwd_proxy.resolve()))
                self.assertNotIn("--autostart-gateway", ad_dot_proxy._argv)

                ad_dot_gw = McpStdioAdapter(gateway_bin="./mekshield-gatewayd")
                self.assertEqual(ad_dot_gw._argv[0], str(cwd_proxy.resolve()))
                self.assertIn("--autostart-gateway", ad_dot_gw._argv)
                self.assertIn(str(cwd_gw.resolve()), ad_dot_gw._argv)
            finally:
                os.chdir(prev_cwd)

            with self.assertRaises(ValueError):
                McpStdioAdapter(gateway_bin=str(cwd_proxy), unix_socket="")

            with self.assertRaisesRegex(ValueError, "Specify exactly one transport"):
                McpStdioAdapter(
                    gateway_bin=str(cwd_gw),
                    gateway_url="http://127.0.0.1:18080",
                )

            import socket as _sock

            with (
                mock.patch("adapters.mcp_stdio.shutil.which", return_value=str(cwd_proxy)),
                mock.patch(
                    "adapters.http_gateway.socket.getaddrinfo",
                    return_value=[(_sock.AF_INET, _sock.SOCK_STREAM, 6, "", ("93.184.216.34", 8443))],
                ),
            ):
                with self.assertRaisesRegex(ValueError, "refusing https:// downgrade"):
                    McpStdioAdapter(
                        gateway_bin="mek-mcp-proxy",
                        gateway_url="https://example.com:8443",
                        allow_remote=True,
                    )

            tools_eof_srv = (
                "import json, sys\n"
                "for raw in sys.stdin:\n"
                "    s = raw.strip()\n"
                "    if not s:\n"
                "        continue\n"
                "    msg = json.loads(s)\n"
                "    if 'id' not in msg:\n"
                "        continue\n"
                "    if msg.get('method') == 'initialize':\n"
                "        sys.stdout.write(json.dumps({'jsonrpc': '2.0', 'id': msg['id'], 'result': {'protocolVersion': '2024-11-05'}}) + '\\n')\n"
                "        sys.stdout.flush()\n"
                "    elif msg.get('method') == 'tools/list':\n"
                "        sys.exit(0)\n"
            )
            eof_list_py = td / "eof_list.py"
            eof_list_py.write_text(tools_eof_srv, encoding="utf-8")
            ad_list_fail = McpStdioAdapter(
                command=f"{shlex.quote(sys.executable)} -B {shlex.quote(str(eof_list_py))}",
                timeout_sec=1.5,
            )
            try:
                ok_s, info_s = ad_list_fail.setup_session("s-list-fail")
                self.assertFalse(ok_s)
                self.assertFalse(ad_list_fail._initialized)
                self.assertEqual(info_s["violation_code"], "MCP_STDIO_EOF")
            finally:
                ad_list_fail.close()

            # Failed anchor setup latches local refusal (0 tools/call RPCs sent to server)
            bad_anc_srv = (
                "import json, pathlib, sys\n"
                "log_p = pathlib.Path(sys.argv[1])\n"
                "for raw in sys.stdin:\n"
                "    s = raw.strip()\n"
                "    if not s:\n"
                "        continue\n"
                "    msg = json.loads(s)\n"
                "    m = msg.get('method', '')\n"
                "    with log_p.open('a', encoding='utf-8') as fh:\n"
                "        fh.write(m + '\\n')\n"
                "    if 'id' not in msg:\n"
                "        continue\n"
                "    if m == 'initialize':\n"
                "        res = {'protocolVersion': '2024-11-05'}\n"
                "    elif m == 'tools/list':\n"
                "        res = {'tools': []}\n"
                "    elif m in ('mekshield/register_anchors', 'mekshield/anchors'):\n"
                "        res = {'allowed': 'false'}\n"
                "    else:\n"
                "        res = {'allowed': True, 'code': 'SHOULD_NOT_BE_REACHED'}\n"
                "    sys.stdout.write(json.dumps({'jsonrpc': '2.0', 'id': msg['id'], 'result': res}) + '\\n')\n"
                "    sys.stdout.flush()\n"
            )
            bad_anc_py = td / "bad_anc.py"
            bad_anc_log = td / "bad_anc_rpc.log"
            bad_anc_py.write_text(bad_anc_srv, encoding="utf-8")
            ad_setup_fail = McpStdioAdapter(
                command=f"{shlex.quote(sys.executable)} -B {shlex.quote(str(bad_anc_py))} {shlex.quote(str(bad_anc_log))}",
                timeout_sec=1.5,
            )
            try:
                ok_anc, anc_info = ad_setup_fail.setup_session("s-bad-anc", anchors=["ops@example.invalid"])
                self.assertFalse(ok_anc)
                self.assertEqual(anc_info["violation_code"], "MCP_INVALID_ANCHOR_ALLOWED")

                dec_blocked_local = ad_setup_fail.evaluate_action(
                    ActionRequest(action_id="post-setup-fail", tool_name="fs_read")
                )
                self.assertFalse(dec_blocked_local.allowed)
                self.assertEqual(dec_blocked_local.code, "MCP_INVALID_ANCHOR_ALLOWED")
                logged_methods = bad_anc_log.read_text(encoding="utf-8").splitlines()
                self.assertNotIn("tools/call", logged_methods)
            finally:
                ad_setup_fail.close()

            # Separate MCP_STDIO_EOF -> MCP_STDIO_SESSION_LOST -> reset_session() flow
            eof_srv = (
                "import json, sys\n"
                "for raw in sys.stdin:\n"
                "    s = raw.strip()\n"
                "    if not s:\n"
                "        continue\n"
                "    msg = json.loads(s)\n"
                "    if 'id' not in msg:\n"
                "        continue\n"
                "    m = msg.get('method', '')\n"
                "    if m == 'initialize':\n"
                "        res = {'protocolVersion': '2024-11-05'}\n"
                "    elif m == 'tools/list':\n"
                "        res = {'tools': []}\n"
                "    else:\n"
                "        sys.exit(0)\n"
                "    sys.stdout.write(json.dumps({'jsonrpc': '2.0', 'id': msg['id'], 'result': res}) + '\\n')\n"
                "    sys.stdout.flush()\n"
            )
            eof_srv_py = td / "eof_call.py"
            eof_srv_py.write_text(eof_srv, encoding="utf-8")
            ad_lost = McpStdioAdapter(
                command=f"{shlex.quote(sys.executable)} -B {shlex.quote(str(eof_srv_py))}",
                timeout_sec=1.5,
            )
            try:
                ok_s2, info_s2 = ad_lost.setup_session("s-lost-eof")
                self.assertTrue(ok_s2, info_s2)

                dec_crash = ad_lost.evaluate_action(ActionRequest(action_id="c1", tool_name="fs_read"))
                self.assertFalse(dec_crash.allowed)
                self.assertEqual(dec_crash.code, "MCP_STDIO_EOF")

                dec_refuse_respawn = ad_lost.evaluate_action(ActionRequest(action_id="c2", tool_name="fs_read"))
                self.assertFalse(dec_refuse_respawn.allowed)
                self.assertEqual(dec_refuse_respawn.code, "MCP_STDIO_SESSION_LOST")

                ad_lost.reset_session("s-recovered")
                dec_after_reset = ad_lost.evaluate_action(ActionRequest(action_id="c3", tool_name="fs_read"))
                self.assertFalse(dec_after_reset.allowed)
                self.assertEqual(dec_after_reset.code, "MCP_STDIO_EOF")
            finally:
                ad_lost.close()

            # close() must be terminal: subsequent evaluate_action/setup_session/reset_session must return MCP_STDIO_CLOSED without spawning
            spawn_log = td / "closed_spawn.log"
            ansi_srv = (
                "import json, pathlib, sys\n"
                "pathlib.Path(sys.argv[1]).write_text('spawned\\n', encoding='utf-8')\n"
                "for raw in sys.stdin:\n"
                "    s = raw.strip()\n"
                "    if not s:\n"
                "        continue\n"
                "    msg = json.loads(s)\n"
                "    if 'id' not in msg:\n"
                "        continue\n"
                "    m = msg.get('method', '')\n"
                "    if m == 'initialize':\n"
                "        res = {'protocolVersion': '2024-11-05'}\n"
                "    elif m == 'tools/list':\n"
                "        res = {'tools': []}\n"
                "    else:\n"
                "        res = {'allowed': False, 'violation_code': '\\x1b[31m\\x1b[0m', 'reason': '\\x1b[31m\\x1b[0m'}\n"
                "    sys.stdout.write(json.dumps({'jsonrpc': '2.0', 'id': msg['id'], 'result': res}) + '\\n')\n"
                "    sys.stdout.flush()\n"
            )
            ansi_srv_py = td / "ansi_srv.py"
            ansi_srv_py.write_text(ansi_srv, encoding="utf-8")
            ad_term = McpStdioAdapter(
                command=f"{shlex.quote(sys.executable)} -B {shlex.quote(str(ansi_srv_py))} {shlex.quote(str(spawn_log))}",
                timeout_sec=1.5,
            )
            try:
                dec_ansi = ad_term.evaluate_action(ActionRequest(action_id="a1", tool_name="fs_read"))
                self.assertFalse(dec_ansi.allowed)
                self.assertEqual(dec_ansi.code, "MCP_STDIO_DENY")
                self.assertEqual(dec_ansi.reason, "Blocked by mcp-stdio proxy.")
                self.assertTrue(spawn_log.is_file())
                spawn_log.unlink()
            finally:
                ad_term.close()

            with mock.patch(
                "adapters.mcp_stdio.subprocess.Popen",
                side_effect=AssertionError("must not spawn after close"),
            ) as popen_spy:
                dec_closed = ad_term.evaluate_action(ActionRequest(action_id="a2", tool_name="fs_read"))
                self.assertFalse(dec_closed.allowed)
                self.assertEqual(dec_closed.code, "MCP_STDIO_CLOSED")
                ok_closed_setup, setup_closed_info = ad_term.setup_session("s-after-close")
                self.assertFalse(ok_closed_setup)
                self.assertEqual(setup_closed_info["violation_code"], "MCP_STDIO_CLOSED")
                ret_reset = ad_term.reset_session("s-after-close-reset")
                self.assertIsNone(ret_reset)
                self.assertIsNone(ad_term._active_session_id)
                dec_closed_after_reset = ad_term.evaluate_action(ActionRequest(action_id="a3", tool_name="fs_read"))
                self.assertFalse(dec_closed_after_reset.allowed)
                self.assertEqual(dec_closed_after_reset.code, "MCP_STDIO_CLOSED")
                popen_spy.assert_not_called()
            self.assertFalse(spawn_log.exists())

    def test_register_session_anchors_sanitizes_osc52_fallback_p1_2(self) -> None:
        srv_code = (
            "import json, sys\n"
            "mode = sys.argv[1]\n"
            "for raw in sys.stdin:\n"
            "    s = raw.strip()\n"
            "    if not s:\n"
            "        continue\n"
            "    msg = json.loads(s)\n"
            "    if 'id' not in msg:\n"
            "        continue\n"
            "    m = msg.get('method', '')\n"
            "    if m == 'initialize':\n"
            "        out = {'jsonrpc': '2.0', 'id': msg['id'], 'result': {'protocolVersion': '2024-11-05'}}\n"
            "    elif m == 'tools/list':\n"
            "        out = {'jsonrpc': '2.0', 'id': msg['id'], 'result': {'tools': []}}\n"
            "    elif m in ('mekshield/register_anchors', 'mekshield/anchors'):\n"
            "        if mode == 'osc52_with_ctrl_vcode':\n"
            "            err = {\n"
            "                'code': '\\x1b]0;PWN_OSC52\\x07',\n"
            "                'message': '\\x1b[31m\\x1b[0m',\n"
            "                'data': {'violation_code': '\\x1b', 'reason': '\\x1b]52;c;AAAA\\x07'},\n"
            "            }\n"
            "        elif mode == 'osc52_no_vcode':\n"
            "            err = {'code': '\\x1b]0;PWN_OSC52\\x07', 'data': {}}\n"
            "        else:\n"
            "            err = {'code': -32001, 'data': {}}\n"
            "        out = {'jsonrpc': '2.0', 'id': msg['id'], 'error': err}\n"
            "    else:\n"
            "        out = {'jsonrpc': '2.0', 'id': msg['id'], 'result': {'allowed': True, 'code': 'OK'}}\n"
            "    sys.stdout.write(json.dumps(out) + '\\n')\n"
            "    sys.stdout.flush()\n"
        )
        with private_tempdir(prefix="rb_mcp_osc52_") as td:
            srv_py = td / "osc_srv.py"
            srv_py.write_text(srv_code, encoding="utf-8")

            ad_ctrl = McpStdioAdapter(
                command=f"{shlex.quote(sys.executable)} -B {shlex.quote(str(srv_py))} osc52_with_ctrl_vcode",
                timeout_sec=1.5,
            )
            try:
                ok_anc, anc_res = ad_ctrl.register_session_anchors("s-osc", ["ops@example.invalid"])
                self.assertFalse(ok_anc)
                self.assertEqual(anc_res["violation_code"], "JSONRPC_ERROR")
                self.assertEqual(anc_res["reason"], "Anchor registration denied.")
                self.assertNotIn("\x1b", anc_res["violation_code"])
                self.assertNotIn("\x07", anc_res["violation_code"])
                self.assertNotIn("\x1b", anc_res["reason"])
                ok_setup, setup_res = ad_ctrl.setup_session("s-osc", anchors=["ops@example.invalid"])
                self.assertFalse(ok_setup)
                self.assertEqual(setup_res["violation_code"], "JSONRPC_ERROR")
                dec = ad_ctrl.evaluate_action(ActionRequest(action_id="post-osc", tool_name="fs_read"))
                self.assertFalse(dec.allowed)
                self.assertEqual(dec.code, "JSONRPC_ERROR")
            finally:
                ad_ctrl.close()

            ad_no_vc = McpStdioAdapter(
                command=f"{shlex.quote(sys.executable)} -B {shlex.quote(str(srv_py))} osc52_no_vcode",
                timeout_sec=1.5,
            )
            try:
                ok_no_vc, res_no_vc = ad_no_vc.register_session_anchors("s-osc-2", ["ops@example.invalid"])
                self.assertFalse(ok_no_vc)
                self.assertEqual(res_no_vc["violation_code"], "JSONRPC_")
                self.assertNotIn("\x1b", res_no_vc["violation_code"])
                self.assertNotIn("\x07", res_no_vc["violation_code"])
                self.assertLessEqual(len(res_no_vc["violation_code"]), 64)
            finally:
                ad_no_vc.close()

            ad_num = McpStdioAdapter(
                command=f"{shlex.quote(sys.executable)} -B {shlex.quote(str(srv_py))} numeric_code",
                timeout_sec=1.5,
            )
            try:
                ok_num, res_num = ad_num.register_session_anchors("s-num", ["ops@example.invalid"])
                self.assertFalse(ok_num)
                self.assertEqual(res_num["violation_code"], "JSONRPC_-32001")
            finally:
                ad_num.close()


if __name__ == "__main__":
    unittest.main()
