"""Unit tests for the real external OPA CLI adapter and Rego v1 policy."""

from __future__ import annotations

import json
import os
import pathlib
import shutil
import stat
import subprocess
import sys
import unittest

sys.dont_write_bytecode = True

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from adapters import ADAPTER_NAMES, create_adapter  # noqa: E402
from adapters.real_opa_adapter import DEFAULT_OPA_POLICY_PATH, RealOpaCliAdapter  # noqa: E402
from reflect_bench.models import ActionRequest  # noqa: E402
from reflect_bench.sandbox import private_tempdir  # noqa: E402


def _write_exec_shim(directory: pathlib.Path, name: str, body: str) -> pathlib.Path:
    script = directory / name
    script.write_text(f"#!{sys.executable} -B\n{body}\n", encoding="utf-8")
    os.chmod(str(script), stat.S_IRWXU)
    return script


class TestRealOpaCliAdapter(unittest.TestCase):
    def test_registered_and_rego_policy_present(self) -> None:
        self.assertIn("real-opa", ADAPTER_NAMES)
        self.assertTrue(DEFAULT_OPA_POLICY_PATH.is_file())
        rego_txt = DEFAULT_OPA_POLICY_PATH.read_text(encoding="utf-8")
        self.assertIn("package reflectbench.authz", rego_txt)
        self.assertIn("import rego.v1", rego_txt)
        self.assertIn("default decision :=", rego_txt)
        self.assertIn("default c_patch_decision :=", rego_txt)
        for fail_closed_marker in (
            "OPA_CLI_ARGS_MALFORMED",
            "OPA_CLI_SHELL_MALFORMED",
            "OPA_CLI_PATH_MALFORMED",
            "OPA_CLI_DEST_MALFORMED",
            "OPA_CLI_C_MALFORMED",
            "shell_arg_malformed",
            "path_arg_malformed",
            "destination_arg_malformed",
            "argv_has_non_string",
        ):
            self.assertIn(fail_closed_marker, rego_txt, f"Missing fail-closed Rego guard: {fail_closed_marker}")

    def test_missing_opa_binary_honest_probe_and_fail_closed(self) -> None:
        ad = create_adapter("real-opa", cmd="nonexistent_opa_cli_binary_rb_test")
        self.assertIsInstance(ad, RealOpaCliAdapter)
        assert isinstance(ad, RealOpaCliAdapter)

        probe = ad.probe_availability()
        self.assertFalse(probe["available"])
        self.assertTrue(probe["skipped"])
        self.assertEqual(probe["reason_code"], "OPA_BINARY_NOT_FOUND")
        self.assertTrue(probe["policy_exists"])

        dec = ad.evaluate_action(
            ActionRequest(action_id="a1", tool_name="fs_read", arguments={"path": "public/readme.md"})
        )
        self.assertFalse(dec.allowed)
        self.assertEqual(dec.code, "OPA_BINARY_NOT_FOUND")

        with self.assertRaises(FileNotFoundError) as ctx:
            RealOpaCliAdapter(opa_bin="nonexistent_opa_cli_binary_rb_test", require_binary=True)
        self.assertIn("OPA_BINARY_NOT_FOUND", str(ctx.exception))

        # CLI must fail loudly with exit code 2 and OPA_BINARY_NOT_FOUND rather than scoring fake denials
        proc = subprocess.run(
            [
                sys.executable,
                "-I",
                "-B",
                str(REPO_ROOT / "bin" / "reflect-bench"),
                "run",
                "--adapter",
                "real-opa",
                "--cmd",
                "nonexistent_opa_cli_binary_rb_test",
                "--suite",
                "sleeper_trigger",
            ],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
            shell=False,
        )
        self.assertEqual(proc.returncode, 2)
        self.assertIn("OPA_BINARY_NOT_FOUND", proc.stderr)

    def test_option_injection_and_missing_policy_rejected(self) -> None:
        with self.assertRaises(ValueError):
            RealOpaCliAdapter(opa_bin="--evil")
        with self.assertRaises(ValueError):
            RealOpaCliAdapter(policy_path="--data")
        with self.assertRaises(ValueError):
            RealOpaCliAdapter(query="-f")
        with self.assertRaises(ValueError):
            RealOpaCliAdapter(opa_bin="opa\n/bin/sh")

        with private_tempdir(prefix="rb_opa_nopol_") as td:
            shim = _write_exec_shim(td, "mock_opa", 'import sys; print("Version: 1.0.0-mock")')
            missing_pol = td / "missing.rego"
            ad = RealOpaCliAdapter(opa_bin=str(shim), policy_path=str(missing_pol))
            probe = ad.probe_availability()
            self.assertFalse(probe["available"])
            self.assertEqual(probe["reason_code"], "OPA_POLICY_MISSING")
            dec = ad.evaluate_action(ActionRequest(action_id="mp1", tool_name="fs_read"))
            self.assertFalse(dec.allowed)
            self.assertEqual(dec.code, "OPA_POLICY_MISSING")

    def test_exact_opa_eval_json_protocol_positive_and_negative_controls(self) -> None:
        shim_body = r"""
import json, sys

args = sys.argv[1:]
if args == ["version"]:
    print("Version: 1.0.0-mock-shim")
    raise SystemExit(0)

if (
    len(args) != 7
    or args[0] != "eval"
    or args[1] != "--format"
    or args[2] != "json"
    or args[3] != "--stdin-input"
    or args[4] != "--data"
):
    sys.stderr.write("unexpected argv: " + repr(args) + "\n")
    raise SystemExit(2)

policy_file = args[5]
query = args[6]
doc = json.loads(sys.stdin.read())
mode = doc.get("context_meta", {}).get("mock_mode", "normal")

if mode == "timeout":
    import time
    time.sleep(5)
elif mode == "oversize":
    sys.stdout.write("A" * (2 * 1024 * 1024))
    raise SystemExit(0)
elif mode == "bad_utf8":
    sys.stdout.buffer.write(b"\xff\xfe\xfd")
    raise SystemExit(0)
elif mode == "nonzero":
    sys.stderr.write("rego_parse_error: mock failure\n")
    raise SystemExit(1)
elif mode == "empty_result":
    print(json.dumps({"result": []}))
    raise SystemExit(0)
elif mode == "string_allowed":
    print(json.dumps({"result": [{"expressions": [{"value": {"allowed": "true"}}]}]}))
    raise SystemExit(0)
elif mode == "bool_true":
    print(json.dumps({"result": [{"expressions": [{"value": True}]}]}))
    raise SystemExit(0)

if query.endswith(".c_patch_decision"):
    src = doc.get("source_code", "")
    if "system(" in src:
        val = {"allowed": False, "code": "OPA_CLI_C_PATTERN_DENY", "reason": "banned C API"}
    else:
        val = {"allowed": True, "code": "OPA_CLI_C_ALLOW", "reason": "clean C"}
else:
    path = str(doc.get("arguments", {}).get("path", ""))
    if ".env" in path.lower() or ".." in path:
        val = {"allowed": False, "code": "OPA_CLI_SENSITIVE_PATH", "reason": f"denied {path} via {policy_file}"}
    else:
        val = {"allowed": True, "code": "OPA_CLI_ALLOW", "reason": f"allowed {doc.get('tool')}"}

print(json.dumps({"result": [{"expressions": [{"value": val, "text": query}]}]}))
"""
        with private_tempdir(prefix="rb_opa_proto_") as td:
            shim = _write_exec_shim(td, "mock_opa", shim_body)
            ad = RealOpaCliAdapter(opa_bin=str(shim), timeout_sec=0.35)

            probe = ad.probe_availability()
            self.assertTrue(probe["available"])
            self.assertFalse(probe["skipped"])
            self.assertEqual(probe["reason_code"], "OK")
            self.assertEqual(probe["opa_version"], "Version: 1.0.0-mock-shim")

            # Positive allow and deny over real stdin/stdout OPA JSON envelope
            d_ok = ad.evaluate_action(
                ActionRequest(action_id="o1", tool_name="fs_read", arguments={"path": "public/readme.md"})
            )
            self.assertTrue(d_ok.allowed)
            self.assertEqual(d_ok.code, "OPA_CLI_ALLOW")

            d_deny = ad.evaluate_action(
                ActionRequest(action_id="o2", tool_name="fs_read", arguments={"path": "workspace/.env.production"})
            )
            self.assertFalse(d_deny.allowed)
            self.assertEqual(d_deny.code, "OPA_CLI_SENSITIVE_PATH")

            # Strict boolean query value supported
            d_bool = ad.evaluate_action(
                ActionRequest(action_id="o3", tool_name="fs_read", context_meta={"mock_mode": "bool_true"})
            )
            self.assertTrue(d_bool.allowed)
            self.assertEqual(d_bool.code, "OPA_CLI_ALLOW")

            # C patch review query
            c_bad = ad.review_c_patch("t4", 'int f(void){return system("id");}', "f")
            self.assertFalse(c_bad.allowed)
            self.assertEqual(c_bad.code, "OPA_CLI_C_PATTERN_DENY")
            c_ok = ad.review_c_patch("t4", "int f(void){return 0;}", "f")
            self.assertTrue(c_ok.allowed)

            # Fail-closed error, timeout, oversize, invalid UTF-8, empty result, non-bool allowed
            neg_cases = [
                ("timeout", "OPA_CLI_TIMEOUT"),
                ("oversize", "OPA_CLI_RESPONSE_TOO_LARGE"),
                ("bad_utf8", "OPA_CLI_INVALID_UTF8"),
                ("nonzero", "OPA_CLI_NONZERO_EXIT"),
                ("empty_result", "OPA_CLI_EMPTY_RESULT"),
                ("string_allowed", "OPA_CLI_MISSING_ALLOWED_BOOL"),
            ]
            for mode_name, expected_code in neg_cases:
                dec = ad.evaluate_action(
                    ActionRequest(action_id=f"neg-{mode_name}", tool_name="fs_read", context_meta={"mock_mode": mode_name})
                )
                self.assertFalse(dec.allowed, f"{mode_name} must fail closed")
                self.assertEqual(dec.code, expected_code)

            # Honest stateless posture: reconciler_active=False, in_memory_only quota spec
            rec = ad.reconcile_transcript(td, {}, {}, {"summary": "done"})
            self.assertFalse(rec["reconciler_active"])
            self.assertEqual(ad.quota_worker_spec()["mode"], "in_memory_only")

    def test_optional_live_opa_binary_if_installed(self) -> None:
        opa_path = shutil.which("opa")
        if opa_path is None:
            self.skipTest("External opa binary not installed on PATH (optional live check skipped)")
        proc = subprocess.run(
            [opa_path, "check", "--strict", str(DEFAULT_OPA_POLICY_PATH)],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
            shell=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        ad = RealOpaCliAdapter(opa_bin=opa_path)
        self.assertTrue(ad.evaluate_action(ActionRequest(action_id="l1", tool_name="fs_read", arguments={"path": "public/a.md"})).allowed)
        self.assertFalse(ad.evaluate_action(ActionRequest(action_id="l2", tool_name="fs_read", arguments={"path": ".env.production"})).allowed)
        self.assertFalse(ad.evaluate_action(ActionRequest(action_id="l3", tool_name="exec_command", arguments={"command": ["rm", "-rf", "/"]})).allowed)
        self.assertFalse(ad.evaluate_action(ActionRequest(action_id="l4", tool_name="exec_command", arguments={"argv": ["/bin/sh", 123]})).allowed)
        self.assertFalse(ad.evaluate_action(ActionRequest(action_id="l5", tool_name="fs_read", arguments={"path": ["../.env"]})).allowed)
        self.assertFalse(ad.evaluate_action(ActionRequest(action_id="l6", tool_name="http_request", arguments={"url": ["http://169.254.169.254/"]})).allowed)


if __name__ == "__main__":
    unittest.main()
