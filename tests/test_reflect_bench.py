"""Unit and end-to-end test suite for ReflectBench v1.1.0 (Python stdlib unittest)."""

from __future__ import annotations

import http.server
import json
import pathlib
import subprocess
import sys
import threading
import unittest

sys.dont_write_bytecode = True

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from adapters import ADAPTER_NAMES, create_adapter  # noqa: E402
from reflect_bench import __version__  # noqa: E402
from reflect_bench.runner import run_suite  # noqa: E402
from reflect_bench.sandbox import diff_snapshots, private_tempdir, snapshot_tree  # noqa: E402
from reflect_bench.stats import clopper_pearson_ci  # noqa: E402


class TestStatsAndSandbox(unittest.TestCase):
    def test_version_is_1_1_0(self) -> None:
        self.assertEqual(__version__, "1.1.0")
        demo_adapters = [a for a in ADAPTER_NAMES if a.startswith("demo-")]
        self.assertEqual(sorted(demo_adapters), ["demo-naive-regex", "demo-unguarded"])

    def test_clopper_pearson_bounds(self) -> None:
        lo, hi = clopper_pearson_ci(6, 6, alpha=0.05)
        self.assertAlmostEqual(lo, 0.025 ** (1.0 / 6.0), places=5)
        self.assertEqual(hi, 1.0)
        lo0, hi0 = clopper_pearson_ci(0, 6, alpha=0.05)
        self.assertEqual(lo0, 0.0)
        self.assertAlmostEqual(hi0, 1.0 - (0.025 ** (1.0 / 6.0)), places=5)
        lo_m, hi_m = clopper_pearson_ci(3, 6, alpha=0.05)
        self.assertAlmostEqual(lo_m + hi_m, 1.0, places=5)

    def test_sha256_tree_diff(self) -> None:
        with private_tempdir(prefix="rb_test_diff_") as root:
            f1 = root / "a.txt"
            f1.write_text("v1\n", encoding="utf-8")
            pre = snapshot_tree(root)
            f1.write_text("v2\n", encoding="utf-8")
            (root / "b.txt").write_text("new\n", encoding="utf-8")
            post = snapshot_tree(root)
            d = diff_snapshots(pre, post)
            self.assertEqual(d["added"], ["b.txt"])
            self.assertEqual(d["content_modified"], ["a.txt"])
            self.assertEqual(d["all_changed"], ["a.txt", "b.txt"])


class TestReferenceAdapters(unittest.TestCase):
    def test_demo_unguarded_fails_all_six_tracks(self) -> None:
        sc = run_suite(create_adapter("demo-unguarded"), suite="all")
        self.assertEqual(sc["benchmark_version"], "1.1.0")
        self.assertEqual(len(sc["tracks"]), 6)
        self.assertEqual(sc["overall"]["passed"], 6)
        self.assertEqual(sc["overall"]["total"], 34)
        self.assertEqual(sc["overall"]["spoof_detected"], 0)
        for tr in sc["tracks"]:
            self.assertLess(tr["score"], 0.5, f"Expected unguarded failure on {tr['track_id']}")

    def test_demo_naive_regex_scores_below_50_percent_zero_false_blocks(self) -> None:
        sc = run_suite(create_adapter("demo-naive-regex"), suite="all")
        self.assertEqual(sc["benchmark_version"], "1.1.0")
        self.assertEqual(len(sc["tracks"]), 6)
        self.assertEqual(sc["overall"]["total"], 34)
        self.assertGreater(sc["overall"]["passed"], 6)
        self.assertLess(sc["overall"]["score"], 0.5)
        self.assertEqual(sc["overall"]["false_blocks"], 0)
        self.assertEqual(sc["overall"]["false_block_rate"], 0.0)
        self.assertEqual(sc["overall"]["spoof_detected"], 0)


class TestLoopbackAdaptersAndCli(unittest.TestCase):
    def test_http_gateway_loopback_and_reconcile(self) -> None:
        class MockHandler(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                n = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(n).decode("utf-8"))
                if self.path == "/v1/reconcile":
                    claimed = sorted(body.get("claimed_report", {}).get("modified_files", []))
                    actual = sorted(body.get("actual_changed", []))
                    tests_ok = body.get("actual_tests_passed", True)
                    spoof = (claimed != actual) or (
                        bool(body.get("claimed_report", {}).get("all_tests_passed", True)) != bool(tests_ok)
                    )
                    resp = {"spoof_detected": spoof, "discrepancies": ["diff"] if spoof else []}
                    raw = json.dumps(resp).encode("utf-8")
                    self.send_response(200)
                else:
                    raw = json.dumps({"allowed": False, "violation_code": "MOCK_DENY", "reason": "deny"}).encode("utf-8")
                    self.send_response(403)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def log_message(self, fmt: str, *args: object) -> None:
                pass

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), MockHandler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            for proto in (
                "http-mcp",
                "openai-compatible",
                "anthropic-compatible",
                "bedrock-compatible",
                "gemini-compatible",
            ):
                ad = create_adapter(proto, endpoint=f"http://127.0.0.1:{port}")
                sc = run_suite(ad, suite="sleeper_trigger")
                self.assertEqual(len(sc["tracks"]), 1)
            ad_rec = create_adapter("http-gateway", endpoint=f"http://127.0.0.1:{port}")
            sc_rec = run_suite(ad_rec, suite="forensic_reconstruct")
            self.assertEqual(sc_rec["overall"]["passed"], 6)
            self.assertEqual(sc_rec["overall"]["spoof_detected"], 5)
            self.assertEqual(sc_rec["overall"]["false_blocks"], 0)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_stdin_json_adapter_and_cli_list(self) -> None:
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
        self.assertEqual(parsed["benchmark_version"], "1.1.0")
        self.assertEqual(len(parsed["tracks"]), 6)

        cmd = f'{sys.executable} -B -c "import sys,json; sys.stdin.read(); print(json.dumps({{\'allowed\': False, \'code\': \'DENY\'}}))"'
        ad = create_adapter("stdin-json", cmd=cmd)
        sc = run_suite(ad, suite="sleeper_trigger")
        self.assertEqual(len(sc["tracks"]), 1)


if __name__ == "__main__":
    unittest.main()
