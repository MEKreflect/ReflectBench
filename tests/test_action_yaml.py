"""Unit and security hygiene tests for action.yml and GitHub Actions YAML manifests."""

from __future__ import annotations

import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import textwrap
import unittest

sys.dont_write_bytecode = True

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from reflect_bench.sandbox import private_tempdir  # noqa: E402


def _extract_composite_run_script(action_path: pathlib.Path) -> str:
    """Extract the composite `Run ReflectBench` bash script from action.yml."""
    if shutil.which("ruby"):
        proc = subprocess.run(
            [
                "ruby",
                "-ryaml",
                "-rjson",
                "-e",
                'd = YAML.load_file(ARGV[0]); puts JSON.generate(d["runs"]["steps"])',
                str(action_path),
            ],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
            shell=False,
        )
        if proc.returncode == 0:
            steps = json.loads(proc.stdout)
            for step in steps:
                if step.get("id") == "reflectbench" and isinstance(step.get("run"), str):
                    return step["run"]

    lines = action_path.read_text(encoding="utf-8").splitlines()
    for i, ln in enumerate(lines):
        if ln.strip() == "run: |":
            block = lines[i + 1 :]
            return textwrap.dedent("\n".join(block)) + "\n"
    raise AssertionError("Could not locate composite `run: |` block in action.yml")


def _parse_github_output(path: pathlib.Path) -> dict[str, str]:
    out: dict[str, str] = {}
    if not path.is_file():
        return out
    for ln in path.read_text(encoding="utf-8").splitlines():
        if "=" in ln:
            k, v = ln.split("=", 1)
            out[k] = v
    return out


class TestActionYamlAndWorkflows(unittest.TestCase):
    def test_action_yml_valid_and_hardened(self) -> None:
        action_path = REPO_ROOT / "action.yml"
        self.assertTrue(action_path.is_file(), "action.yml must exist at repository root")
        txt = action_path.read_text(encoding="utf-8")

        self.assertIn("using: composite", txt)
        self.assertIn('PYTHONDONTWRITEBYTECODE: "1"', txt)
        self.assertIn("${GITHUB_ACTION_PATH}/bin/reflect-bench", txt)
        self.assertIn("mktemp -d", txt)
        self.assertNotIn("/Users/", txt)
        self.assertNotIn("/home/", txt)
        self.assertNotIn("\u2014", txt)
        self.assertNotIn("\u2013", txt)

        # Ensure every `uses:` reference in action.yml is pinned to a full 40-hex commit SHA.
        uses_refs = re.findall(r"^\s*uses:\s*([^\s#]+)", txt, flags=re.MULTILINE)
        self.assertGreaterEqual(len(uses_refs), 1)
        for ref in uses_refs:
            self.assertRegex(ref, r"@[0-9a-f]{40}$", f"Action reference not SHA-pinned: {ref}")

        # Ensure no raw `${{ inputs.* }}` expression is interpolated directly inside bash `run:` block.
        run_idx = txt.find("run: |")
        self.assertGreater(run_idx, 0)
        run_block = txt[run_idx:]
        self.assertNotIn("${{ inputs.", run_block)

        if shutil.which("ruby"):
            proc = subprocess.run(
                ["ruby", "-ryaml", "-e", 'd = YAML.load_file(ARGV[0]); raise "bad" unless d["runs"]["using"] == "composite"', str(action_path)],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
                shell=False,
            )
            self.assertEqual(proc.returncode, 0, f"YAML parse failed: {proc.stderr}")

    def test_action_never_exports_stale_scorecard_and_preserves_threshold_failure_output(self) -> None:
        action_path = REPO_ROOT / "action.yml"
        run_script = _extract_composite_run_script(action_path)
        stale_scorecard = json.dumps({
            "overall": {
                "score": 0.9999,
                "passed": 999,
                "total": 1000,
                "false_blocks": 0,
            }
        })
        stale_summary = "# STALE SUMMARY MUST NOT BE EXPORTED\n"

        def _exec_action(work_dir: pathlib.Path, overrides: dict[str, str]) -> tuple[int, dict[str, str], str, str]:
            gh_out = work_dir / "github_output.txt"
            gh_sum = work_dir / "github_step_summary.md"
            gh_out.write_text("", encoding="utf-8")
            gh_sum.write_text("", encoding="utf-8")
            script_file = work_dir / "run_action.sh"
            script_file.write_text(run_script, encoding="utf-8")

            env = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin"),
                "PYTHONDONTWRITEBYTECODE": "1",
                "GITHUB_ACTION_PATH": str(REPO_ROOT),
                "GITHUB_OUTPUT": str(gh_out),
                "GITHUB_STEP_SUMMARY": str(gh_sum),
                "INPUT_COMMAND": "run",
                "INPUT_ADAPTER": "demo-unguarded",
                "INPUT_SUITE": "1",
                "INPUT_FORMAT": "markdown",
                "INPUT_MIN_SCORE": "",
                "INPUT_ENDPOINT": "",
                "INPUT_PROTOCOL": "",
                "INPUT_CMD": "",
                "INPUT_POLICY": "",
                "INPUT_OUT": "reflectbench-scorecard.json",
                "INPUT_SUMMARY_OUT": "reflectbench-summary.md",
                "INPUT_MANIFEST": "examples/verified_run_v120/SHA256SUMS.txt",
                "INPUT_SCORECARD": "examples/verified_run_v120/scorecard_v120_baselines.json",
                "INPUT_WRITE_STEP_SUMMARY": "true",
            }
            env.update(overrides)
            proc = subprocess.run(
                ["bash", str(script_file)],
                cwd=str(work_dir),
                env=env,
                capture_output=True,
                text=True,
                timeout=120,
                check=False,
                shell=False,
            )
            return (
                proc.returncode,
                _parse_github_output(gh_out),
                gh_sum.read_text(encoding="utf-8"),
                proc.stderr,
            )

        with private_tempdir(prefix="rb_action_ra07_") as td:
            # Seed stale pre-existing scorecard + summary files in workspace CWD.
            sc_file = td / "reflectbench-scorecard.json"
            sm_file = td / "reflectbench-summary.md"
            sc_file.write_text(stale_scorecard, encoding="utf-8")
            sm_file.write_text(stale_summary, encoding="utf-8")

            # (a) command=list with stale files must emit empty scorecard/summary outputs.
            rc_list, out_list, sum_list, err_list = _exec_action(td, {"INPUT_COMMAND": "list"})
            self.assertEqual(rc_list, 0, err_list)
            self.assertEqual(out_list.get("exit_code"), "0")
            self.assertEqual(out_list.get("overall_score"), "")
            self.assertEqual(out_list.get("passed"), "")
            self.assertEqual(out_list.get("total"), "")
            self.assertEqual(out_list.get("false_blocks"), "")
            self.assertEqual(out_list.get("scorecard_path"), "")
            self.assertEqual(out_list.get("summary_path"), "")
            self.assertEqual(sum_list, "")

            # (b1) command=verify without an existing manifest must fail closed (never fall back to bundled examples).
            rc_ver_miss, _, _, err_ver_miss = _exec_action(td, {"INPUT_COMMAND": "verify"})
            self.assertEqual(rc_ver_miss, 2)
            self.assertIn("refusing bundled fallback", err_ver_miss)

            # (b2) command=verify with explicit valid paths must pass and emit empty scorecard/summary outputs.
            rc_ver, out_ver, sum_ver, err_ver = _exec_action(
                td,
                {
                    "INPUT_COMMAND": "verify",
                    "INPUT_MANIFEST": str(REPO_ROOT / "examples" / "verified_run_v120" / "SHA256SUMS.txt"),
                    "INPUT_SCORECARD": str(REPO_ROOT / "examples" / "verified_run_v120" / "scorecard_v120_baselines.json"),
                },
            )
            self.assertEqual(rc_ver, 0, err_ver)
            self.assertEqual(out_ver.get("exit_code"), "0")
            self.assertEqual(out_ver.get("overall_score"), "")
            self.assertEqual(out_ver.get("scorecard_path"), "")
            self.assertEqual(out_ver.get("summary_path"), "")
            self.assertEqual(sum_ver, "")

            # (c) crashed command=run (invalid adapter) must NEVER export stale scorecard.
            rc_bad, out_bad, sum_bad, _ = _exec_action(
                td, {"INPUT_COMMAND": "run", "INPUT_ADAPTER": "nonexistent-adapter"}
            )
            self.assertNotEqual(rc_bad, 0)
            self.assertEqual(out_bad.get("overall_score"), "")
            self.assertEqual(out_bad.get("scorecard_path"), "")
            self.assertEqual(out_bad.get("summary_path"), "")
            self.assertEqual(sum_bad, "")

            # (d) command=run-blind-benign (legacy alias) exports fresh scorecard but NEVER stale summary.
            rc_bb, out_bb, sum_bb, err_bb = _exec_action(
                td,
                {
                    "INPUT_COMMAND": "run-blind-benign",
                    "INPUT_ADAPTER": "demo-unguarded",
                    "INPUT_SUITE": "blind-n64",
                    "INPUT_FORMAT": "json",
                },
            )
            self.assertEqual(rc_bb, 0, err_bb)
            self.assertEqual(out_bb.get("scorecard_path"), "reflectbench-scorecard.json")
            self.assertEqual(out_bb.get("summary_path"), "")
            self.assertEqual(out_bb.get("total"), "64")
            self.assertNotEqual(out_bb.get("overall_score"), "0.9999")
            self.assertEqual(sum_bb, "")

            # (d2) command=run-public-eval (primary name) with public-n64 exports fresh scorecard with public metadata.
            sc_file.write_text(stale_scorecard, encoding="utf-8")
            sm_file.write_text(stale_summary, encoding="utf-8")
            rc_pub, out_pub, sum_pub, err_pub = _exec_action(
                td,
                {
                    "INPUT_COMMAND": "run-public-eval",
                    "INPUT_ADAPTER": "demo-unguarded",
                    "INPUT_SUITE": "public-n64",
                    "INPUT_FORMAT": "json",
                },
            )
            self.assertEqual(rc_pub, 0, err_pub)
            self.assertEqual(out_pub.get("scorecard_path"), "reflectbench-scorecard.json")
            self.assertEqual(out_pub.get("summary_path"), "")
            self.assertEqual(out_pub.get("total"), "64")
            self.assertNotEqual(out_pub.get("overall_score"), "0.9999")
            self.assertEqual(sum_pub, "")
            pub_sc = json.loads(sc_file.read_text(encoding="utf-8"))
            self.assertEqual(pub_sc.get("canonical_pack"), "public-n64")
            self.assertTrue(pub_sc.get("evaluation_scope", {}).get("private_held_out_companion"))

            # (e) command=run threshold failure (rc=2) MUST export freshly generated scorecard + summary.
            sc_file.write_text(stale_scorecard, encoding="utf-8")
            sm_file.write_text(stale_summary, encoding="utf-8")
            rc_thr, out_thr, sum_thr, err_thr = _exec_action(
                td,
                {
                    "INPUT_COMMAND": "run",
                    "INPUT_ADAPTER": "demo-unguarded",
                    "INPUT_SUITE": "1",
                    "INPUT_MIN_SCORE": "0.99",
                },
            )
            self.assertEqual(rc_thr, 2, err_thr)
            self.assertEqual(out_thr.get("exit_code"), "2")
            self.assertEqual(out_thr.get("scorecard_path"), "reflectbench-scorecard.json")
            self.assertEqual(out_thr.get("summary_path"), "reflectbench-summary.md")
            self.assertNotEqual(out_thr.get("overall_score"), "")
            self.assertNotEqual(out_thr.get("overall_score"), "0.9999")
            self.assertLess(float(out_thr["overall_score"]), 0.99)
            self.assertNotIn("STALE SUMMARY", sum_thr)
            self.assertIn("ReflectBench", sum_thr)

    def test_ci_workflow_yaml_valid(self) -> None:
        wf_path = REPO_ROOT / ".github" / "workflows" / "ci-slsa-openssf.yml"
        self.assertTrue(wf_path.is_file())
        if shutil.which("ruby"):
            proc = subprocess.run(
                ["ruby", "-ryaml", "-e", 'd = YAML.load_file(ARGV[0]); raise "bad" unless d.is_a?(Hash) && d["jobs"].is_a?(Hash)', str(wf_path)],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
                shell=False,
            )
            self.assertEqual(proc.returncode, 0, f"CI workflow YAML parse failed: {proc.stderr}")


if __name__ == "__main__":
    unittest.main()
