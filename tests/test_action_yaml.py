"""Unit and security hygiene tests for action.yml and GitHub Actions YAML manifests."""

from __future__ import annotations

import pathlib
import re
import shutil
import subprocess
import sys
import unittest

sys.dont_write_bytecode = True

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent


class TestActionYamlAndWorkflows(unittest.TestCase):
    def test_action_yml_valid_and_hardened(self) -> None:
        action_path = REPO_ROOT / "action.yml"
        self.assertTrue(action_path.is_file(), "action.yml must exist at repository root")
        txt = action_path.read_text(encoding="utf-8")

        self.assertIn("using: composite", txt)
        self.assertIn('PYTHONDONTWRITEBYTECODE: "1"', txt)
        self.assertIn("${GITHUB_ACTION_PATH}/bin/reflect-bench", txt)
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
