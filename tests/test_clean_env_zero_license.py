"""Regression test verifying clean-environment execution without commercial licenses or optional binaries."""

from __future__ import annotations

import json
import os
import pathlib
import shutil
import subprocess
import sys
import unittest

sys.dont_write_bytecode = True

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
CLEAN_PATH = "/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin"


class TestCleanEnvZeroLicense(unittest.TestCase):
    def test_clean_env_zero_license_make_test_and_cli_verify_pass(self) -> None:
        if os.environ.get("RB_CLEAN_ENV_ACTIVE") == "1":
            self.assertNotIn("MEK_LICENSE_FILE", os.environ)
            self.assertIsNone(shutil.which("mek-attest-verify"))
            self.assertIsNone(shutil.which("mekshield-gatewayd"))
            self.assertIsNone(shutil.which("mek-mcp-proxy"))
            return

        base_env = {
            "PATH": CLEAN_PATH,
            "PYTHONDONTWRITEBYTECODE": "1",
            "RB_CLEAN_ENV_ACTIVE": "1",
        }

        # 1. Verify zero-license Tier 1A example verification passes cleanly
        res_ver = subprocess.run(
            ["make", "verify-example"],
            cwd=str(REPO_ROOT),
            env=base_env,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
            shell=False,
        )
        self.assertEqual(
            res_ver.returncode,
            0,
            f"clean-env make verify-example failed: stdout={res_ver.stdout} stderr={res_ver.stderr}",
        )

        # 2. Verify bundled demo-opa-rego runs cleanly without licenses or commercial binaries
        res_opa = subprocess.run(
            ["./bin/reflect-bench", "run", "--adapter", "demo-opa-rego", "--suite", "all", "--format", "json"],
            cwd=str(REPO_ROOT),
            env=base_env,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
            shell=False,
        )
        self.assertEqual(res_opa.returncode, 0, res_opa.stderr)
        sc = json.loads(res_opa.stdout)
        self.assertEqual(sc["overall"]["passed"], 19)
        self.assertEqual(sc["overall"]["total"], 34)
        self.assertEqual(sc["tracks"][5]["passed"], 0)

        # 3. Verify full `make test` passes under clean `env -i` (MEK_LICENSE_FILE unset, zero optional external binaries)
        res_test = subprocess.run(
            ["make", "test"],
            cwd=str(REPO_ROOT),
            env=base_env,
            capture_output=True,
            text=True,
            timeout=300,
            check=False,
            shell=False,
        )
        self.assertEqual(
            res_test.returncode,
            0,
            f"clean-env make test failed:\nSTDOUT:\n{res_test.stdout}\nSTDERR:\n{res_test.stderr}",
        )


if __name__ == "__main__":
    unittest.main()
