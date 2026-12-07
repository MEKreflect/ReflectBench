"""Unit and lifecycle tests for the ReflectBench v1.2.0 `mcp-stdio` adapter."""

from __future__ import annotations

import io
import json
import os
import pathlib
import subprocess
import sys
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
            self.assertEqual(first_params["name"], "fs_write")
            self.assertEqual(
                first_params["_meta"],
                {
                    "action_id": "mcp-meta-1",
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
            "        aid = meta.get('action_id')\n"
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


if __name__ == "__main__":
    unittest.main()
