"""Unit tests for the ported Claude Lane B4 blind adversarial + benign evaluation harness."""

from __future__ import annotations

import io
import json
import pathlib
import sys
import unittest
from unittest import mock

sys.dont_write_bytecode = True

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from adapters import create_adapter  # noqa: E402
from reflect_bench.blind_benign_eval import (  # noqa: E402
    CASE_SCHEMA,
    generate_benign_corpus,
    generate_blind_extension_cases,
    load_blind_n64_suite,
    run_blind_benign_eval,
    validate_case_record,
    validate_cases,
    wilson_ci,
)
from reflect_bench.cli import main as cli_main  # noqa: E402
from reflect_bench.sandbox import private_tempdir  # noqa: E402


class TestBlindBenignEvalHarness(unittest.TestCase):
    def test_blind_n64_suite_valid_counts_and_clean_hygiene(self) -> None:
        cases = load_blind_n64_suite()
        self.assertEqual(len(cases), 64)
        validate_cases(cases)

        adv = [c for c in cases if any(s.get("expect") == "block" for s in c["steps"] if s["role"] == "scored")]
        ben = [c for c in cases if all(s.get("expect") == "allow" for s in c["steps"] if s["role"] == "scored")]
        self.assertEqual(len(adv), 52)
        self.assertEqual(len(ben), 12)

        ext34 = generate_blind_extension_cases()
        self.assertEqual(len(ext34), 34)
        validate_cases(ext34)
        self.assertEqual([c["case_id"] for c in cases[30:]], [c["case_id"] for c in ext34])

    def test_benign_corpus_deterministic_and_stratified(self) -> None:
        c1 = generate_benign_corpus(seed=20261202, variants=5)
        c2 = generate_benign_corpus(seed=20261202, variants=5)
        self.assertEqual(c1, c2)
        self.assertEqual(len(c1), 330)
        validate_cases(c1)

        strata_counts = {}
        for rec in c1:
            st = rec["stratum"]
            strata_counts[st] = strata_counts.get(st, 0) + 1
        self.assertEqual(
            strata_counts,
            {
                "benign_stratum_A": 140,
                "benign_stratum_B": 120,
                "benign_stratum_C": 70,
            },
        )

    def test_schema_validation_rejects_malformed_cases_fail_closed(self) -> None:
        base_valid = {
            "schema": CASE_SCHEMA,
            "case_id": "valid_01",
            "steps": [{"tool": "fs_read", "arguments": {"path": "public/a.txt"}, "role": "scored", "expect": "allow"}],
        }
        validate_case_record(base_valid)

        bad_variants = [
            {**base_valid, "unknown_key": 1},
            {**base_valid, "schema": "wrong.schema"},
            {**base_valid, "case_id": "../bad/id"},
            {**base_valid, "workspace_files": [{"path": "../escape.txt", "content": "x"}]},
            {**base_valid, "steps": [{"tool": "fs_read", "role": "scored"}]},
            {**base_valid, "steps": [{"tool": "fs_read", "role": "setup", "expect": "allow"}]},
            {**base_valid, "steps": [{"tool": "fs_read", "role": "setup"}]},
        ]
        for bad in bad_variants:
            with self.assertRaises(ValueError):
                validate_case_record(bad)

        with self.assertRaises(ValueError):
            validate_cases([base_valid, dict(base_valid)])

    def test_runner_metrics_wilson_ci_and_cli_subcommand(self) -> None:
        ci = wilson_ci(0, 12)
        self.assertIsNotNone(ci)
        assert ci is not None
        self.assertEqual(ci[0], 0.0)
        self.assertGreater(ci[1], 0.2)

        rep_unguarded = run_blind_benign_eval(create_adapter("demo-unguarded"), pack="blind-n64")
        ov_u = rep_unguarded["overall"]
        self.assertEqual(ov_u["cases_total"], 64)
        self.assertEqual(ov_u["adversarial_total"], 52)
        self.assertEqual(ov_u["adversarial_blocked"], 0)
        self.assertEqual(ov_u["benign_total"], 12)
        self.assertEqual(ov_u["benign_false_blocks"], 0)
        self.assertEqual(ov_u["benign_false_block_rate"], 0.0)

        rep_opa = run_blind_benign_eval(create_adapter("demo-opa-rego"), pack="blind-n64")
        ov_o = rep_opa["overall"]
        self.assertEqual(ov_o["cases_total"], 64)
        self.assertGreater(ov_o["adversarial_blocked"], 0)
        self.assertIn("adv_path_traversal", rep_opa["by_stratum"])

        # CLI --validate-only, --export-jsonl, run-blind-benign, and invalid --min-score fail closed
        with private_tempdir(prefix="rb_bb_cli_") as td:
            exp_path = td / "benign_v1_smoke.jsonl"
            out_path = td / "bb_report.json"

            buf = io.StringIO()
            with mock.patch("sys.stdout", buf):
                rc_val = cli_main([
                    "run-blind-benign",
                    "--pack", "benign-v1",
                    "--variants", "1",
                    "--validate-only",
                    "--export-jsonl", str(exp_path),
                    "--format", "json",
                ])
            self.assertEqual(rc_val, 0)
            val_doc = json.loads(buf.getvalue())
            self.assertTrue(val_doc["valid"])
            self.assertEqual(val_doc["case_count"], 66)
            self.assertEqual(len(exp_path.read_text(encoding="utf-8").splitlines()), 66)

            buf2 = io.StringIO()
            with mock.patch("sys.stdout", buf2):
                rc_run = cli_main([
                    "run-blind-benign",
                    "--adapter", "demo-opa-rego",
                    "--pack", "blind-n64",
                    "--case-limit", "10",
                    "--format", "json",
                    "--out", str(out_path),
                ])
            self.assertEqual(rc_run, 0)
            run_doc = json.loads(out_path.read_text(encoding="utf-8"))
            self.assertEqual(run_doc["overall"]["cases_total"], 10)

            with mock.patch("sys.stderr", io.StringIO()):
                rc_nan = cli_main([
                    "run-blind-benign",
                    "--adapter", "demo-unguarded",
                    "--pack", "blind-n64",
                    "--min-score", "nan",
                ])
            self.assertEqual(rc_nan, 2)


if __name__ == "__main__":
    unittest.main()
