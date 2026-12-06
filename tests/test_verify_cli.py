"""Offline verification, tamper negative-control, and AttestationV2 tests for ReflectBench v1.2.0."""

from __future__ import annotations

import hashlib
import io
import json
import os
import pathlib
import shutil
import sys
import unittest
from unittest import mock

sys.dont_write_bytecode = True

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from adapters import create_adapter  # noqa: E402
from reflect_bench.cli import main as cli_main  # noqa: E402
from reflect_bench.runner import run_suite  # noqa: E402
from reflect_bench.sandbox import private_tempdir  # noqa: E402
from reflect_bench.verifier import validate_json_against_schema, verify_bundle  # noqa: E402

SCHEMA_PATH = REPO_ROOT / "schemas" / "ATTESTATION_V2_OPEN_SCHEMA.json"
EXAMPLE_DIR = REPO_ROOT / "examples" / "verified_run_v120"


def _write_manifest(root: pathlib.Path, filenames: list[str]) -> pathlib.Path:
    lines = []
    for name in sorted(filenames):
        h = hashlib.sha256((root / name).read_bytes()).hexdigest()
        lines.append(f"{h}  {name}")
    mp = root / "SHA256SUMS.txt"
    mp.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return mp


def _run_cli_verify(argv: list[str]) -> tuple[int, dict]:
    buf_out = io.StringIO()
    buf_err = io.StringIO()
    with mock.patch("sys.stdout", buf_out), mock.patch("sys.stderr", buf_err):
        rc = cli_main(["verify"] + argv + ["--json"])
    out_txt = buf_out.getvalue().strip()
    return rc, json.loads(out_txt) if out_txt.startswith("{") else {"raw_stderr": buf_err.getvalue()}


def _find_attest_verifier() -> pathlib.Path | None:
    env_bin = os.environ.get("REFLECTBENCH_ATTEST_VERIFIER")
    if env_bin and pathlib.Path(env_bin).is_file() and os.access(env_bin, os.X_OK):
        return pathlib.Path(env_bin)
    found = shutil.which("mek-attest-verify")
    return pathlib.Path(found) if found else None


class TestVerifySubcommand(unittest.TestCase):
    def test_verify_positive_rc0(self) -> None:
        with private_tempdir(prefix="rb_ver_pos_") as td:
            sc = run_suite(create_adapter("demo-naive-regex"), suite="sleeper_trigger")
            sc_path = td / "scorecard.json"
            sc_path.write_text(json.dumps(sc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            (td / "notes.txt").write_text("clean-room run\n", encoding="utf-8")
            mp = _write_manifest(td, ["notes.txt", "scorecard.json"])

            rc, rep = _run_cli_verify(["--manifest", str(mp), "--scorecard", str(sc_path)])
            self.assertEqual(rc, 0)
            self.assertTrue(rep["ok"])
            self.assertTrue(rep["manifest"]["ok"])
            self.assertEqual(rep["manifest"]["files_verified"], 2)
            self.assertTrue(rep["scorecard"]["ok"])
            self.assertEqual(rep["errors"], [])

    def test_verify_1bit_scorecard_tamper_rc2(self) -> None:
        with private_tempdir(prefix="rb_ver_sctamp_") as td:
            sc = run_suite(create_adapter("demo-naive-regex"), suite="sleeper_trigger")
            sc_path = td / "scorecard.json"
            raw = (json.dumps(sc, indent=2, sort_keys=True) + "\n").encode("utf-8")
            sc_path.write_bytes(raw)
            mp = _write_manifest(td, ["scorecard.json"])

            # Flip 1 bit inside scorecard.json after sealing SHA256SUMS.txt
            tampered = bytearray(raw)
            tampered[-2] ^= 0x01
            sc_path.write_bytes(bytes(tampered))

            rc, rep = _run_cli_verify(["--manifest", str(mp), "--scorecard", str(sc_path)])
            self.assertEqual(rc, 2)
            self.assertFalse(rep["ok"])
            self.assertFalse(rep["manifest"]["ok"])
            self.assertEqual(len(rep["manifest"]["mismatched_files"]), 1)

    def test_verify_1bit_manifest_tamper_rc2(self) -> None:
        with private_tempdir(prefix="rb_ver_mtamp_") as td:
            sc = run_suite(create_adapter("demo-unguarded"), suite="sleeper_trigger")
            sc_path = td / "scorecard.json"
            sc_path.write_text(json.dumps(sc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            mp = _write_manifest(td, ["scorecard.json"])

            # Flip first hex nibble in SHA256SUMS.txt
            mtxt = mp.read_text(encoding="utf-8")
            flipped = ("1" if mtxt[0] != "1" else "2") + mtxt[1:]
            mp.write_text(flipped, encoding="utf-8")

            rc, rep = _run_cli_verify(["--manifest", str(mp), "--scorecard", str(sc_path)])
            self.assertEqual(rc, 2)
            self.assertFalse(rep["ok"])
            self.assertFalse(rep["manifest"]["ok"])

    def test_verify_path_traversal_and_absolute_path_rejected_rc2(self) -> None:
        with private_tempdir(prefix="rb_ver_trav_") as td:
            sc = run_suite(create_adapter("demo-unguarded"), suite="sleeper_trigger")
            sc_path = td / "scorecard.json"
            sc_path.write_text(json.dumps(sc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            sc_sha = hashlib.sha256(sc_path.read_bytes()).hexdigest()

            for bad_entry in ("../outside.txt", "/etc/hosts", "a/../../escape.txt"):
                mp = td / "SHA256SUMS.txt"
                mp.write_text(
                    f"{sc_sha}  scorecard.json\n{'0'*64}  {bad_entry}\n",
                    encoding="utf-8",
                )
                rc, rep = _run_cli_verify(["--manifest", str(mp), "--scorecard", str(sc_path)])
                self.assertEqual(rc, 2, f"Expected rc=2 for traversal entry {bad_entry!r}")
                self.assertFalse(rep["ok"])
                self.assertTrue(rep["manifest"]["invalid_entries"])

    def test_verify_metric_inconsistency_rejected_rc2(self) -> None:
        with private_tempdir(prefix="rb_ver_metric_") as td:
            sc = run_suite(create_adapter("demo-naive-regex"), suite="sleeper_trigger")
            # Break passed + failed == total invariant AND recompute manifest so hash matches
            sc["overall"]["failed"] = 999
            sc_path = td / "scorecard.json"
            sc_path.write_text(json.dumps(sc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            mp = _write_manifest(td, ["scorecard.json"])

            rc, rep = _run_cli_verify(["--manifest", str(mp), "--scorecard", str(sc_path)])
            self.assertEqual(rc, 2)
            self.assertFalse(rep["ok"])
            self.assertTrue(rep["manifest"]["ok"])
            self.assertFalse(rep["scorecard"]["ok"])

    def test_verify_malformed_track_null_returns_rc2_without_traceback(self) -> None:
        with private_tempdir(prefix="rb_ver_null_") as td:
            sc = run_suite(create_adapter("demo-naive-regex"), suite="sleeper_trigger")
            sc["tracks"][0]["passed"] = None
            sc_path = td / "scorecard.json"
            sc_path.write_text(json.dumps(sc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            mp = _write_manifest(td, ["scorecard.json"])

            rc, rep = _run_cli_verify(["--manifest", str(mp), "--scorecard", str(sc_path)])
            self.assertEqual(rc, 2)
            self.assertFalse(rep["ok"])
            self.assertTrue(rep["manifest"]["ok"])
            self.assertFalse(rep["scorecard"]["ok"])
            self.assertTrue(any("passed" in e for e in rep["errors"]))

    def test_verify_schema_rejects_trailing_newline_on_hex_digest(self) -> None:
        sch = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
        # Direct unit check: 64 lowercase hex chars + trailing newline must fail pattern validation
        errs = validate_json_against_schema(
            "a" * 64 + "\n",
            {"type": "string", "pattern": "^[0-9a-f]{64}$"},
        )
        self.assertTrue(len(errs) > 0, "Expected trailing newline to fail strict pattern check")

        # Full CLI negative control: inject trailing newline into statement_sha256 in copied attestation
        if not (EXAMPLE_DIR / "attestation_v2.json").is_file():
            self.skipTest("Reference example bundle not yet generated")
        with private_tempdir(prefix="rb_ver_nl_") as td:
            sc_copy = td / "scorecard_v120_baselines.json"
            att_copy = td / "attestation_v2.json"
            shutil.copy2(EXAMPLE_DIR / "scorecard_v120_baselines.json", sc_copy)
            att_obj = json.loads((EXAMPLE_DIR / "attestation_v2.json").read_text(encoding="utf-8"))
            att_obj["statement_sha256"] = att_obj["statement_sha256"] + "\n"
            att_copy.write_text(json.dumps(att_obj, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            mp = _write_manifest(td, ["scorecard_v120_baselines.json", "attestation_v2.json"])

            rc, rep = _run_cli_verify([
                "--manifest", str(mp),
                "--scorecard", str(sc_copy),
                "--attestation", str(att_copy),
            ])
            self.assertEqual(rc, 2)
            self.assertFalse(rep["ok"])
            self.assertFalse(rep["attestation"]["schema_valid"])
            self.assertTrue(any("statement_sha256" in e for e in rep["errors"]))

    def test_open_schema_id_and_additional_properties_fail_closed(self) -> None:
        sch = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
        self.assertEqual(sch["$id"], "https://mekreflect.com/schemas/attestation-v2.schema.json")
        errs = validate_json_against_schema({"unexpected_field": True}, sch)
        self.assertTrue(len(errs) > 0)

    def test_attestation_v2_risk_gate_sha256_accepted_and_invalid_rejected(self) -> None:
        if not (EXAMPLE_DIR / "attestation_v2.json").is_file():
            self.skipTest("Reference example bundle not yet generated")
        sch = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
        base_att = json.loads((EXAMPLE_DIR / "attestation_v2.json").read_text(encoding="utf-8"))

        # Legacy example with colossus_gate_sha256 validates cleanly
        self.assertEqual(validate_json_against_schema(base_att, sch), [])

        # New Wave 1 receipt using risk_gate_sha256 validates cleanly
        new_att = json.loads(json.dumps(base_att))
        gate_digest = new_att["statement"].pop("colossus_gate_sha256")
        new_att["statement"]["risk_gate_sha256"] = gate_digest
        self.assertEqual(validate_json_against_schema(new_att, sch), [])

        # Missing both risk_gate_sha256 and colossus_gate_sha256 must fail closed
        missing_att = json.loads(json.dumps(new_att))
        del missing_att["statement"]["risk_gate_sha256"]
        self.assertTrue(len(validate_json_against_schema(missing_att, sch)) > 0)

        # Both present simultaneously violates oneOf and must fail closed
        both_att = json.loads(json.dumps(new_att))
        both_att["statement"]["colossus_gate_sha256"] = gate_digest
        self.assertTrue(len(validate_json_against_schema(both_att, sch)) > 0)

        # Malformed risk_gate_sha256 (wrong length, uppercase, trailing newline) must fail closed
        for bad_hash in ("a" * 63, "A" * 64, "a" * 64 + "\n", 12345):
            bad_att = json.loads(json.dumps(new_att))
            bad_att["statement"]["risk_gate_sha256"] = bad_hash
            self.assertTrue(
                len(validate_json_against_schema(bad_att, sch)) > 0,
                f"Expected invalid risk_gate_sha256 {bad_hash!r} to be rejected",
            )

    def test_missing_attest_verifier_fails_closed_rc2(self) -> None:
        if not (EXAMPLE_DIR / "attestation_v2.json").is_file():
            self.skipTest("Reference example bundle not yet generated")
        rc, rep = _run_cli_verify([
            "--manifest", str(EXAMPLE_DIR / "SHA256SUMS.txt"),
            "--scorecard", str(EXAMPLE_DIR / "scorecard_v120_baselines.json"),
            "--attestation", str(EXAMPLE_DIR / "attestation_v2.json"),
            "--attest-verifier", "/nonexistent/mek-attest-verify-missing",
        ])
        self.assertEqual(rc, 2)
        self.assertFalse(rep["ok"])
        self.assertFalse(rep["attestation"]["mldsa87_signature_valid"])

    def test_live_mldsa87_attestation_positive_and_1bit_tamper(self) -> None:
        verifier_bin = _find_attest_verifier()
        att_src = EXAMPLE_DIR / "attestation_v2.json"
        if verifier_bin is None or not att_src.is_file():
            self.skipTest("Live mek-attest-verify binary or example bundle unavailable in this environment")

        # 1. Positive live ML-DSA-87 verification on examples/verified_run_v120/
        att_obj = json.loads(att_src.read_text(encoding="utf-8"))
        pk_sha = att_obj["signature"]["mldsa87_pk_sha256"]

        rc_pos, rep_pos = _run_cli_verify([
            "--manifest", str(EXAMPLE_DIR / "SHA256SUMS.txt"),
            "--scorecard", str(EXAMPLE_DIR / "scorecard_v120_baselines.json"),
            "--attestation", str(att_src),
            "--attest-verifier", str(verifier_bin),
            "--expected-pk-sha256", pk_sha,
        ])
        self.assertEqual(rc_pos, 0, f"Expected rc=0, got errors={rep_pos.get('errors')}")
        self.assertTrue(rep_pos["ok"])
        self.assertTrue(rep_pos["attestation"]["schema_valid"])
        self.assertTrue(rep_pos["attestation"]["payload_binding_valid"])
        self.assertTrue(rep_pos["attestation"]["mldsa87_signature_valid"])
        self.assertTrue(rep_pos["attestation"]["signer_pinned"])

        # 2. 1-bit tamper in ML-DSA-87 signature hex (even after updating SHA256SUMS.txt!) -> rc=2
        with private_tempdir(prefix="rb_ver_att_tamp_") as td:
            sc_copy = td / "scorecard_v120_baselines.json"
            att_copy = td / "attestation_v2.json"
            shutil.copy2(EXAMPLE_DIR / "scorecard_v120_baselines.json", sc_copy)

            tamp_obj = json.loads(att_src.read_text(encoding="utf-8"))
            sig_hex = tamp_obj["signature"]["mldsa87_sig_hex"]
            flipped_nib = "0" if sig_hex[0] != "0" else "1"
            tamp_obj["signature"]["mldsa87_sig_hex"] = flipped_nib + sig_hex[1:]
            att_copy.write_text(json.dumps(tamp_obj, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            mp = _write_manifest(td, ["scorecard_v120_baselines.json", "attestation_v2.json"])

            rc_neg, rep_neg = _run_cli_verify([
                "--manifest", str(mp),
                "--scorecard", str(sc_copy),
                "--attestation", str(att_copy),
                "--attest-verifier", str(verifier_bin),
                "--expected-pk-sha256", pk_sha,
            ])
            self.assertEqual(rc_neg, 2)
            self.assertFalse(rep_neg["ok"])
            self.assertFalse(rep_neg["attestation"]["mldsa87_signature_valid"])

            # 3. Wrong pinned --expected-pk-sha256 on valid attestation -> rc=2
            wrong_pin = ("0" if pk_sha[0] != "0" else "1") + pk_sha[1:]
            rep_pin = verify_bundle(
                manifest_path=EXAMPLE_DIR / "SHA256SUMS.txt",
                scorecard_path=EXAMPLE_DIR / "scorecard_v120_baselines.json",
                attestation_path=att_src,
                attest_verifier=verifier_bin,
                expected_pk_sha256=wrong_pin,
            )
            self.assertEqual(rep_pin["exit_code"], 2)
            self.assertFalse(rep_pin["ok"])


if __name__ == "__main__":
    unittest.main()
