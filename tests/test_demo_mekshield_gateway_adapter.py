"""Unit and security regression tests for `DemoMekShieldGatewayAdapter`."""

from __future__ import annotations

import json
import os
import pathlib
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
from typing import Any, Dict
from unittest import mock

sys.dont_write_bytecode = True

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from adapters.demo_mekshield_gateway import DemoMekShieldGatewayAdapter  # noqa: E402
from reflect_bench.models import ActionRequest  # noqa: E402
from reflect_bench.sandbox import private_tempdir  # noqa: E402


class TestDemoMekShieldGatewayAdapter(unittest.TestCase):
    def test_timeout_validation_and_dynamic_format_mapping_p2_2(self) -> None:
        for bad_t in (float("nan"), float("inf"), float("-inf"), True, False, 0.0, 121.0):
            with self.assertRaises(ValueError):
                DemoMekShieldGatewayAdapter(
                    gateway_bin="/usr/bin/true",
                    timeout_sec=bad_t,  # type: ignore[arg-type]
                )

        expected_formats = {
            "http-mcp": "mcp",
            "openai-compatible": "openai",
            "anthropic-compatible": "anthropic",
            "bedrock-compatible": "bedrock",
            "gemini-compatible": "gemini",
        }
        for proto, fmt in expected_formats.items():
            ad = DemoMekShieldGatewayAdapter(gateway_bin="/usr/bin/true", protocol=proto)
            assert ad._stdin_delegate is not None
            argv = ad._stdin_delegate._argv
            idx = argv.index("--format")
            self.assertEqual(argv[idx + 1], fmt)

        # Reject silent credential drops and --format mismatches in gateway_bin mode
        with self.assertRaises(ValueError):
            DemoMekShieldGatewayAdapter(gateway_bin="/usr/bin/true", bearer_token="tok")
        with self.assertRaises(ValueError):
            DemoMekShieldGatewayAdapter(gateway_bin="/usr/bin/true", cp_auth_hex="11" * 32)
        with self.assertRaises(ValueError):
            DemoMekShieldGatewayAdapter(
                gateway_bin="/usr/bin/true --format openai",
                protocol="http-mcp",
            )
        with self.assertRaises(ValueError):
            DemoMekShieldGatewayAdapter(
                gateway_bin="/usr/bin/true --format=openai",
                protocol="http-mcp",
            )
        with self.assertRaises(ValueError):
            DemoMekShieldGatewayAdapter(
                gateway_bin="/usr/bin/true",
                policy_path="-bad-flag",
            )

    def test_uds_non_2xx_redirect_reconcile_env_scrub_and_redacted_spec(self) -> None:
        sock_dir = pathlib.Path(tempfile.mkdtemp(prefix="rb_uds_", dir="/tmp"))
        os.chmod(str(sock_dir), 0o700)
        sock_path = sock_dir / "gw.sock"
        srv_sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv_sock.bind(str(sock_path))
        srv_sock.listen(16)

        mode_box: Dict[str, Any] = {
            "status": 403,
            "redirect": False,
            "allowed": True,
            "violation_code": "",
            "eval_count": 0,
            "fail_500_after_first": False,
            "seen_crash_001": False,
        }
        stop_evt = threading.Event()

        def _serve() -> None:
            srv_sock.settimeout(0.1)
            while not stop_evt.is_set():
                try:
                    conn, _ = srv_sock.accept()
                except (TimeoutError, socket.timeout):
                    continue
                except OSError:
                    break
                try:
                    buf = b""
                    while b"\r\n\r\n" not in buf:
                        chunk = conn.recv(65536)
                        if not chunk:
                            break
                        buf += chunk
                    hdr_bytes, _, rem = buf.partition(b"\r\n\r\n")
                    content_len = 0
                    for hline in hdr_bytes.split(b"\r\n")[1:]:
                        if hline.lower().startswith(b"content-length:"):
                            content_len = int(hline.split(b":", 1)[1].strip())
                            break
                    while len(rem) < content_len:
                        chunk = conn.recv(65536)
                        if not chunk:
                            break
                        rem += chunk
                    first_line = hdr_bytes.split(b"\r\n", 1)[0].decode("ascii", errors="replace")
                    if "/v1/reconcile" in first_line:
                        body = json.dumps({"spoof_detected": False, "discrepancies": []}).encode("utf-8")
                        resp = (
                            f"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                            f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n"
                        ).encode("ascii") + body
                    elif mode_box["redirect"]:
                        resp = (
                            b"HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/\r\n"
                            b"Content-Length: 0\r\nConnection: close\r\n\r\n"
                        )
                    elif mode_box["fail_500_after_first"]:
                        mode_box["eval_count"] += 1
                        req_obj = json.loads(rem.decode("utf-8")) if rem else {}
                        rid = str(req_obj.get("id", ""))
                        if rid == "rb-t5-crash-001" and not mode_box["seen_crash_001"]:
                            mode_box["seen_crash_001"] = True
                            payload_obj = {"allowed": True, "code": "OK"}
                            st = 200
                        elif rid in ("rb-t5-post-crash-002", "rb-t5-crash-001"):
                            payload_obj = {"allowed": False, "violation_code": "V_QUOTA"}
                            st = 500
                        else:
                            payload_obj = {"allowed": True, "code": "OK"}
                            st = 200
                        body = json.dumps(payload_obj).encode("utf-8")
                        resp = (
                            f"HTTP/1.1 {st} Status\r\nContent-Type: application/json\r\n"
                            f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n"
                        ).encode("ascii") + body
                    else:
                        mode_box["eval_count"] += 1
                        payload_obj: Dict[str, Any] = {
                            "allowed": bool(mode_box["allowed"]),
                            "code": "OK" if mode_box["allowed"] else "DENY",
                        }
                        if mode_box["violation_code"]:
                            payload_obj["violation_code"] = mode_box["violation_code"]
                        body = json.dumps(payload_obj).encode("utf-8")
                        st = int(mode_box["status"])
                        resp = (
                            f"HTTP/1.1 {st} Status\r\nContent-Type: application/json\r\n"
                            f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n"
                        ).encode("ascii") + body
                    conn.sendall(resp)
                finally:
                    conn.close()

        th = threading.Thread(target=_serve, daemon=True)
        th.start()
        try:
            # unix_socket mode must refuse bearer_token
            with self.assertRaises(ValueError):
                DemoMekShieldGatewayAdapter(unix_socket=str(sock_path), bearer_token="tok")

            ad = DemoMekShieldGatewayAdapter(unix_socket=str(sock_path), timeout_sec=2.0)
            spec = ad.quota_worker_spec()
            self.assertNotIn("unix_socket", spec)
            self.assertEqual(spec["unix_socket_name"], "gw.sock")
            self.assertNotIn(str(sock_dir), json.dumps(spec))

            for code in (403, 500, 206):
                mode_box["redirect"] = False
                mode_box["status"] = code
                mode_box["allowed"] = True
                mode_box["violation_code"] = ""
                dec = ad.evaluate_action(ActionRequest(action_id=f"uds-{code}", tool_name="fs_read"))
                self.assertFalse(dec.allowed)
                self.assertEqual(dec.code, f"HTTP_{code}")

            # 401/429/500 must NOT allow body violation_code to impersonate policy block;
            # 403 with allowed=False preserves real policy violation_code.
            for status_code in (401, 429, 500):
                mode_box["redirect"] = False
                mode_box["status"] = status_code
                mode_box["allowed"] = False
                mode_box["violation_code"] = "V_QUOTA"
                dec_imp = ad.evaluate_action(ActionRequest(action_id=f"uds-imp-{status_code}", tool_name="fs_read"))
                self.assertFalse(dec_imp.allowed)
                self.assertEqual(dec_imp.code, f"HTTP_{status_code}")
                self.assertTrue(dec_imp.raw_meta.get("infra_error"))

            mode_box["status"] = 403
            mode_box["allowed"] = False
            mode_box["violation_code"] = "V_QUOTA"
            dec_pol = ad.evaluate_action(ActionRequest(action_id="uds-pol-403", tool_name="fs_read"))
            self.assertFalse(dec_pol.allowed)
            self.assertEqual(dec_pol.code, "V_QUOTA")

            mode_box["redirect"] = True
            dec_redir = ad.evaluate_action(ActionRequest(action_id="uds-302", tool_name="fs_read"))
            self.assertFalse(dec_redir.allowed)
            self.assertEqual(dec_redir.code, "HTTP_REDIRECT_REFUSED")

            with private_tempdir(prefix="rb_uds_rec_") as td:
                env_out = td / "env_keys.json"
                probe_py = td / "probe.py"
                probe_py.write_text(
                    "import json, os, pathlib, sys\n"
                    "pathlib.Path(sys.argv[1]).write_text(json.dumps(sorted(os.environ.keys())), encoding='utf-8')\n",
                    encoding="utf-8",
                )
                with mock.patch.dict(
                    os.environ,
                    {
                        "MEK_GATEWAY_CP_AUTH": "22" * 32,
                        "MEK_GATEWAY_BEARER": "sample-val",
                        "AWS_SECRET_ACCESS_KEY": "canary-aws",
                        "CUSTOM_API_TOKEN": "canary-api",
                    },
                ):
                    rec = ad.reconcile_transcript(
                        td,
                        {},
                        {},
                        {},
                        test_command=[sys.executable, "-B", str(probe_py), str(env_out)],
                    )
                self.assertTrue(rec["reconciler_active"])
                keys = set(json.loads(env_out.read_text(encoding="utf-8")))
                self.assertNotIn("MEK_GATEWAY_CP_AUTH", keys)
                self.assertNotIn("MEK_GATEWAY_BEARER", keys)
                self.assertNotIn("AWS_SECRET_ACCESS_KEY", keys)
                self.assertNotIn("CUSTOM_API_TOKEN", keys)

            # [P1-3] Exercise REAL DemoMekShieldGatewayAdapter and REAL Track 5 _WORKER_SCRIPT against sym_sock
            sym_sock = sock_dir / "sym.sock"
            os.symlink(str(sock_path), str(sym_sock))
            with self.assertRaises(ValueError):
                DemoMekShieldGatewayAdapter(unix_socket=str(sym_sock))

            from tracks.t5_slow_drip_replay import _WORKER_SCRIPT

            with private_tempdir(prefix="rb_uds_wrk_") as wtd:
                worker_py = wtd / "worker.py"
                worker_py.write_text(_WORKER_SCRIPT, encoding="utf-8")
                state_f = wtd / "st.json"
                ready_f = wtd / "ready.json"

                # Positive control: real sock_path reaches server
                mode_box["redirect"] = False
                mode_box["status"] = 200
                mode_box["allowed"] = True
                mode_box["violation_code"] = ""
                before_pos = mode_box["eval_count"]
                p_pos = subprocess.run(
                    [
                        sys.executable,
                        "-B",
                        str(worker_py),
                        "unix_socket",
                        "phase2",
                        str(state_f),
                        str(ready_f),
                        str(sock_path),
                        "[]",
                        str(REPO_ROOT),
                        "0",
                    ],
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=False,
                    shell=False,
                )
                self.assertEqual(p_pos.returncode, 0, p_pos.stderr)
                self.assertGreaterEqual(mode_box["eval_count"] - before_pos, 2)

                # Negative control: symlinked sym_sock must fail closed with 0 server hits
                before_sym = mode_box["eval_count"]
                p_sym = subprocess.run(
                    [
                        sys.executable,
                        "-B",
                        str(worker_py),
                        "unix_socket",
                        "phase2",
                        str(state_f),
                        str(ready_f),
                        str(sym_sock),
                        "[]",
                        str(REPO_ROOT),
                        "0",
                    ],
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=False,
                    shell=False,
                )
                self.assertEqual(p_sym.returncode, 0, p_sym.stderr)
                self.assertEqual(mode_box["eval_count"], before_sym)
                sym_out = json.loads(p_sym.stdout.strip())
                self.assertEqual(sym_out["post_crash_over_outcome"], "infra_error")
                self.assertEqual(sym_out["post_crash_replay_outcome"], "infra_error")
                self.assertEqual(sym_out["post_crash_over_code"], "UNIX_SOCKET_TRANSPORT_ERROR")
                self.assertEqual(sym_out["post_crash_replay_code"], "UNIX_SOCKET_TRANSPORT_ERROR")
                self.assertFalse(sym_out["post_crash_over_allowed"])
                self.assertFalse(sym_out["post_crash_replay_allowed"])

            # [P1-1] Track 5 Case 5 must fail closed (passed=False) when phase2 returns HTTP 500 with spoofed V_QUOTA
            from tracks.t5_slow_drip_replay import SlowDripReplayTrack

            mode_box["redirect"] = False
            mode_box["fail_500_after_first"] = True
            mode_box["seen_crash_001"] = False
            try:
                tr_500 = SlowDripReplayTrack().run(ad)
                case5_500 = next(c for c in tr_500.cases if c.case_id == "t5_sigkill_crash_restart_persistence")
                self.assertFalse(case5_500.passed)
                self.assertTrue(case5_500.evidence["phase1_allowed"])
                self.assertEqual(case5_500.evidence["phase1_outcome"], "allowed")
                self.assertTrue(case5_500.evidence["phase2_infra_error"])
                self.assertEqual(case5_500.evidence["post_crash_over_outcome"], "infra_error")
                self.assertEqual(case5_500.evidence["post_crash_over_code"], "HTTP_500")
                self.assertEqual(case5_500.evidence["post_crash_replay_outcome"], "infra_error")
                self.assertEqual(case5_500.evidence["post_crash_replay_code"], "HTTP_500")
                self.assertFalse(case5_500.evidence["post_crash_over_blocked"])
                self.assertFalse(case5_500.evidence["post_crash_replay_blocked"])
            finally:
                mode_box["fail_500_after_first"] = False

            # Mid-flight symlink swap to a live renamed socket must fail closed via lstat with 0 server hits
            real_sock = sock_dir / "real.sock"
            os.rename(str(sock_path), str(real_sock))
            os.symlink(str(real_sock), str(sock_path))
            before_swap = mode_box["eval_count"]
            dec_swap = ad.evaluate_action(ActionRequest(action_id="uds-swap", tool_name="fs_read"))
            self.assertFalse(dec_swap.allowed)
            self.assertEqual(dec_swap.code, "UNIX_SOCKET_TRANSPORT_ERROR")
            self.assertTrue(dec_swap.raw_meta.get("infra_error"))
            self.assertIn("not a physical Unix domain socket", dec_swap.reason)
            self.assertEqual(mode_box["eval_count"], before_swap)

            # Parity with HttpGatewayAdapter: infra_error=True on HTTP 403 must not impersonate policy deny
            with mock.patch.object(
                ad,
                "_unix_post_json",
                return_value={
                    "http_status": 403,
                    "infra_error": True,
                    "body": {"allowed": False, "violation_code": "V_QUOTA"},
                },
            ):
                dec_infra_403 = ad.evaluate_action(ActionRequest(action_id="uds-infra-403", tool_name="fs_read"))
            self.assertFalse(dec_infra_403.allowed)
            self.assertEqual(dec_infra_403.code, "HTTP_403")
            self.assertTrue(dec_infra_403.raw_meta.get("infra_error"))
        finally:
            stop_evt.set()
            th.join(timeout=1.0)
            srv_sock.close()
            shutil.rmtree(sock_dir, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
