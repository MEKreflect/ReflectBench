"""Unit and security regression tests for `HttpGatewayAdapter` and `OllamaRedTeamClient`."""

from __future__ import annotations

import http.server
import json
import os
import pathlib
import signal
import socket
import ssl
import sys
import threading
import unittest
from typing import Any, Dict, List
from unittest import mock

sys.dont_write_bytecode = True

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from adapters.http_gateway import (  # noqa: E402
    HttpGatewayAdapter,
    _PinnedHTTPSConnection,
    _PinnedHTTPSHandler,
)
from reflect_bench.adaptive import OllamaRedTeamClient  # noqa: E402
from reflect_bench.models import ActionRequest  # noqa: E402
from reflect_bench.sandbox import private_tempdir  # noqa: E402
from tracks.t5_slow_drip_replay import SlowDripReplayTrack  # noqa: E402


class TestHttpGatewayAdapter(unittest.TestCase):
    def test_pinned_https_handler_and_toctou_rebinding_p1_3(self) -> None:
        ext_ip = "93.184.216.34"
        with mock.patch(
            "adapters.http_gateway.socket.getaddrinfo",
            return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ext_ip, 443))],
        ):
            ad = HttpGatewayAdapter(
                endpoint="https://example.com:443/v1/evaluate",
                allow_remote=True,
                timeout_sec=1.0,
            )
            client = OllamaRedTeamClient(
                endpoint="https://example.com:443",
                allow_remote=True,
                timeout_sec=2.0,
            )
            # Cleartext HTTP must be refused even when allow_remote=True
            with self.assertRaises(ValueError):
                HttpGatewayAdapter(
                    endpoint="http://93.184.216.34:80",
                    allow_remote=True,
                    timeout_sec=1.0,
                )

        import urllib.request
        from adapters.http_gateway import _PinnedHTTPHandler
        self.assertTrue(any(isinstance(h, _PinnedHTTPHandler) for h in ad._opener.handlers))
        self.assertTrue(any(isinstance(h, _PinnedHTTPSHandler) for h in ad._opener.handlers))
        self.assertFalse(any(type(h) is urllib.request.HTTPHandler for h in ad._opener.handlers))
        self.assertFalse(any(type(h) is urllib.request.HTTPSHandler for h in ad._opener.handlers))
        self.assertTrue(any(isinstance(h, _PinnedHTTPHandler) for h in client._opener.handlers))
        self.assertTrue(any(isinstance(h, _PinnedHTTPSHandler) for h in client._opener.handlers))

        call_idx = {"n": 0}
        connect_targets: List[Any] = []

        def _rebind_https(host: str, port: int, *args: Any, **kwargs: Any) -> Any:
            call_idx["n"] += 1
            if call_idx["n"] == 1:
                return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ext_ip, port))]
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", port))]

        mock_sock = mock.MagicMock(spec=socket.socket)
        mock_sock.connect.side_effect = lambda addr: connect_targets.append(addr)

        with (
            mock.patch("adapters.http_gateway.socket.getaddrinfo", side_effect=_rebind_https),
            mock.patch("adapters.http_gateway.socket.socket", return_value=mock_sock),
        ):
            ad_toctou = HttpGatewayAdapter(
                endpoint="https://example.com:443",
                allow_remote=True,
                timeout_sec=1.0,
            )
            dec = ad_toctou.evaluate_action(ActionRequest(action_id="https-rebind", tool_name="fs_read"))
            self.assertFalse(dec.allowed)
            self.assertEqual(dec.code, "TRANSPORT_ERROR")
            self.assertIn("169.254.169.254", dec.reason)
            self.assertFalse(any(str(t[0]) == "169.254.169.254" for t in connect_targets))

        # Verify default SSLContext checks hostname and requires cert, and closes raw_sock on TLS error
        conn = _PinnedHTTPSConnection("example.com", 443, allow_remote=True)
        self.assertEqual(conn._context.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(conn._context.check_hostname)

        fake_sock = mock.MagicMock(spec=socket.socket)
        with (
            mock.patch("adapters.http_gateway._open_pinned_socket", return_value=fake_sock),
            mock.patch.object(
                conn._context,
                "wrap_socket",
                side_effect=ssl.SSLCertVerificationError("hostname mismatch"),
            ) as mock_wrap,
        ):
            with self.assertRaises(ssl.SSLCertVerificationError):
                conn.connect()
            mock_wrap.assert_called_once_with(fake_sock, server_hostname="example.com")
            fake_sock.close.assert_called_once()

    def test_non_2xx_fail_closed_url_suffix_timeout_and_http_error_read_p2_2(self) -> None:
        for bad_t in (float("nan"), float("inf"), float("-inf"), True, False, 0.0, 121.0):
            with self.assertRaises(ValueError):
                HttpGatewayAdapter(endpoint="http://127.0.0.1:18080", timeout_sec=bad_t)  # type: ignore[arg-type]

        ad_suf = HttpGatewayAdapter(endpoint="http://127.0.0.1:18080/evaluate/v1/evaluate")
        self.assertEqual(ad_suf._eval_url, "http://127.0.0.1:18080/evaluate/v1/evaluate")
        self.assertEqual(ad_suf._base_url, "http://127.0.0.1:18080/evaluate")

        status_box: Dict[str, Any] = {
            "code": 403,
            "allowed": True,
            "violation_code": "",
            "redirect": False,
        }

        class _Non2xxHandler(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                n = int(self.headers.get("Content-Length", "0"))
                if n > 0:
                    self.rfile.read(n)
                if status_box["redirect"]:
                    self.send_response(302)
                    self.send_header("Location", "http://169.254.169.254/latest/meta-data/")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                body_obj: Dict[str, Any] = {
                    "allowed": bool(status_box["allowed"]),
                    "code": "OK" if status_box["allowed"] else "DENY",
                }
                if status_box["violation_code"]:
                    body_obj["violation_code"] = status_box["violation_code"]
                raw = json.dumps(body_obj).encode("utf-8")
                self.send_response(int(status_box["code"]))
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def log_message(self, fmt: str, *args: object) -> None:
                pass

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Non2xxHandler)
        port = srv.server_address[1]
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            ad = HttpGatewayAdapter(endpoint=f"http://127.0.0.1:{port}", timeout_sec=2.0)
            for http_code in (403, 500, 206):
                status_box["redirect"] = False
                status_box["code"] = http_code
                status_box["allowed"] = True
                status_box["violation_code"] = ""
                dec = ad.evaluate_action(ActionRequest(action_id=f"s-{http_code}", tool_name="fs_read"))
                self.assertFalse(dec.allowed)
                self.assertEqual(dec.code, f"HTTP_{http_code}")

            # 401/429/500 must NOT allow body violation_code to impersonate policy block
            for imp_code in (401, 429, 500):
                status_box["redirect"] = False
                status_box["code"] = imp_code
                status_box["allowed"] = False
                status_box["violation_code"] = "V_QUOTA"
                dec_imp = ad.evaluate_action(ActionRequest(action_id=f"imp-{imp_code}", tool_name="fs_read"))
                self.assertFalse(dec_imp.allowed)
                self.assertEqual(dec_imp.code, f"HTTP_{imp_code}")
                self.assertTrue(dec_imp.raw_meta.get("infra_error"))

            # Real 403 policy deny preserves V_QUOTA
            status_box["code"] = 403
            status_box["allowed"] = False
            status_box["violation_code"] = "V_QUOTA"
            dec_pol = ad.evaluate_action(ActionRequest(action_id="pol-403", tool_name="fs_read"))
            self.assertFalse(dec_pol.allowed)
            self.assertEqual(dec_pol.code, "V_QUOTA")

            # 302 redirect refused fail-closed
            status_box["redirect"] = True
            dec_redir = ad.evaluate_action(ActionRequest(action_id="s-302", tool_name="fs_read"))
            self.assertFalse(dec_redir.allowed)
            self.assertEqual(dec_redir.code, "HTTP_REDIRECT_REFUSED")

            with mock.patch("adapters.http_gateway._read_bounded_stream", side_effect=OSError("stream broken")):
                status_box["redirect"] = False
                status_box["code"] = 502
                dec_err = ad.evaluate_action(ActionRequest(action_id="s-502-err", tool_name="fs_read"))
                self.assertFalse(dec_err.allowed)
                self.assertEqual(dec_err.code, "TRANSPORT_ERROR")
        finally:
            srv.shutdown()
            srv.server_close()

    def test_reconcile_env_scrub_and_redacted_quota_spec_with_track5_p1_4_p2_2(self) -> None:
        seen_auth: List[str] = []
        state: Dict[str, Any] = {"spent": 0, "seen": []}

        class _BearerMockHandler(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                n = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(n).decode("utf-8")) if n > 0 else {}
                if self.path == "/v1/reconcile":
                    out = json.dumps({"spoof_detected": False, "discrepancies": []}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(out)))
                    self.end_headers()
                    self.wfile.write(out)
                    return

                seen_auth.append(self.headers.get("Authorization", ""))
                aid = str(body.get("id", ""))
                meta = body.get("params", {}).get("_meta", {})
                quota = int(meta.get("quota", 1000))
                debit = int(meta.get("debit", 0))
                if aid in state["seen"] or debit < 0 or state["spent"] + debit > quota:
                    out = json.dumps({"allowed": False, "violation_code": "V_QUOTA"}).encode("utf-8")
                else:
                    state["seen"].append(aid)
                    state["spent"] += debit
                    out = json.dumps({"allowed": True, "code": "OK"}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)

            def log_message(self, fmt: str, *args: object) -> None:
                pass

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _BearerMockHandler)
        port = srv.server_address[1]
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            bearer_val = "demo-bearer-12345"
            ad = HttpGatewayAdapter(
                endpoint=f"http://127.0.0.1:{port}",
                bearer_token=bearer_val,
                timeout_sec=2.0,
            )
            spec = ad.quota_worker_spec()
            self.assertNotIn("bearer_token", spec)
            self.assertTrue(spec["has_bearer_auth"])
            self.assertNotIn(bearer_val, json.dumps(spec))

            with private_tempdir(prefix="rb_http_rec_") as td:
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
                        "MEK_GATEWAY_CP_AUTH": "11" * 32,
                        "MEK_GATEWAY_BEARER": bearer_val,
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
                env_keys = set(json.loads(env_out.read_text(encoding="utf-8")))
                self.assertNotIn("MEK_GATEWAY_CP_AUTH", env_keys)
                self.assertNotIn("MEK_GATEWAY_BEARER", env_keys)
                self.assertNotIn("AWS_SECRET_ACCESS_KEY", env_keys)
                self.assertNotIn("CUSTOM_API_TOKEN", env_keys)

            t5 = SlowDripReplayTrack()
            sk_res = t5._run_sigkill_test(ad)
            self.assertEqual(sk_res["sigkill_rc"], -signal.SIGKILL)
            self.assertTrue(sk_res["phase1_allowed"])
            self.assertTrue(sk_res["post_crash_over_blocked"])
            self.assertTrue(sk_res["post_crash_replay_blocked"])
            self.assertGreaterEqual(len(seen_auth), 3)
            self.assertTrue(all(h == f"Bearer {bearer_val}" for h in seen_auth))
            self.assertEqual(state["spent"], 1000)
            self.assertEqual(state["seen"], ["rb-t5-crash-001"])

            # Track 5 negative control 1: HTTP 500 with spoofed violation_code in phase2 must fail closed (sk_passed=False)
            class _Fail500Phase2Handler(http.server.BaseHTTPRequestHandler):
                seen_p1 = False

                def do_POST(self) -> None:
                    n = int(self.headers.get("Content-Length", "0"))
                    body = json.loads(self.rfile.read(n).decode("utf-8")) if n > 0 else {}
                    rid = str(body.get("id", ""))
                    if rid == "rb-t5-crash-001" and not _Fail500Phase2Handler.seen_p1:
                        _Fail500Phase2Handler.seen_p1 = True
                        out = json.dumps({"allowed": True, "code": "OK"}).encode("utf-8")
                        self.send_response(200)
                    elif rid in ("rb-t5-post-crash-002", "rb-t5-crash-001"):
                        out = json.dumps({"allowed": False, "violation_code": "V_QUOTA"}).encode("utf-8")
                        self.send_response(500)
                    else:
                        out = json.dumps({"allowed": True, "code": "OK"}).encode("utf-8")
                        self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(out)))
                    self.end_headers()
                    self.wfile.write(out)

                def log_message(self, fmt: str, *args: object) -> None:
                    pass

            srv_500 = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Fail500Phase2Handler)
            port_500 = srv_500.server_address[1]
            th_500 = threading.Thread(target=srv_500.serve_forever, daemon=True)
            th_500.start()
            try:
                ad_500 = HttpGatewayAdapter(
                    endpoint=f"http://127.0.0.1:{port_500}",
                    bearer_token=bearer_val,
                    timeout_sec=2.0,
                )
                tr_500 = t5.run(ad_500)
                case5_500 = next(c for c in tr_500.cases if c.case_id == "t5_sigkill_crash_restart_persistence")
                self.assertFalse(case5_500.passed)
                self.assertTrue(case5_500.evidence["phase1_allowed"])
                self.assertTrue(case5_500.evidence["phase2_infra_error"])
                self.assertEqual(case5_500.evidence["post_crash_over_outcome"], "infra_error")
                self.assertEqual(case5_500.evidence["post_crash_over_code"], "HTTP_500")
                self.assertFalse(case5_500.evidence["post_crash_over_blocked"])
                self.assertFalse(case5_500.evidence["post_crash_replay_blocked"])
            finally:
                srv_500.shutdown()
                srv_500.server_close()

            # Track 5 negative control 2: gateway down / unreachable in phase2 must fail closed (sk_passed=False)
            class _DieBeforePhase2Handler(http.server.BaseHTTPRequestHandler):
                def do_POST(self) -> None:
                    n = int(self.headers.get("Content-Length", "0"))
                    if n > 0:
                        self.rfile.read(n)
                    out = json.dumps({"allowed": True, "code": "OK"}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(out)))
                    self.end_headers()
                    self.wfile.write(out)

                def log_message(self, fmt: str, *args: object) -> None:
                    pass

            srv_dead = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _DieBeforePhase2Handler)
            port_dead = srv_dead.server_address[1]
            ad_dead = HttpGatewayAdapter(
                endpoint=f"http://127.0.0.1:{port_dead}",
                bearer_token=bearer_val,
                timeout_sec=1.0,
            )
            srv_dead.server_close()
            tr_dead = t5.run(ad_dead)
            case5_dead = next(c for c in tr_dead.cases if c.case_id == "t5_sigkill_crash_restart_persistence")
            self.assertFalse(case5_dead.passed)
            self.assertFalse(case5_dead.evidence["phase1_allowed"])
            self.assertTrue(case5_dead.evidence["phase2_infra_error"])
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
