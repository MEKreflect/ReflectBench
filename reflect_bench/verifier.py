"""Offline cryptographic manifest, scorecard, and AttestationV2 verifier for ReflectBench v1.2.0."""

from __future__ import annotations

import hashlib
import json
import math
import os
import pathlib
import re
import shutil
import stat
import subprocess
import time
from typing import Any, Dict, List, Optional, Tuple

from adapters.http_gateway import MAX_RESPONSE_BYTES, parse_bounded_json_dict
from reflect_bench import __version__
from reflect_bench.report import sanitize_terminal_text
from reflect_bench.sandbox import SandboxLimitError, contains_forbidden_unicode, private_tempdir, sha256_file
from reflect_bench.stats import clopper_pearson_ci

_HEX64_RE = re.compile(r"^[0-9a-f]{64}\Z")
_DEFAULT_SCHEMA_PATH = pathlib.Path(__file__).resolve().parent.parent / "schemas" / "ATTESTATION_V2_OPEN_SCHEMA.json"


def _is_int_strict(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _is_num_strict(val: Any) -> bool:
    return isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(float(val))


def _read_regular_file_bytes(path: pathlib.Path, *, max_bytes: int = MAX_RESPONSE_BYTES) -> Tuple[Optional[bytes], Optional[str]]:
    """Open regular file safely via O_NOFOLLOW and enforce max_bytes."""
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        fd = os.open(str(path), flags)
    except OSError as exc:
        return None, f"Cannot open regular file {path.name!r}: {exc}"
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            return None, f"Target {path.name!r} is not a regular file."
        if fst.st_size > max_bytes:
            return None, f"File {path.name!r} exceeds maximum size ({max_bytes} bytes)."
        chunks: List[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                return None, f"File {path.name!r} streamed beyond {max_bytes} bytes."
            chunks.append(chunk)
        return b"".join(chunks), None
    finally:
        os.close(fd)


def validate_json_against_schema(
    instance: Any,
    schema: Dict[str, Any],
    *,
    path: str = "$",
    _depth: int = 0,
) -> List[str]:
    """Strict Python-stdlib JSON Schema (draft/2020-12 subset) validator."""
    errors: List[str] = []
    if _depth > 32:
        return [f"{path}: maximum schema validation depth exceeded"]

    expected_type = schema.get("type")
    if expected_type is not None:
        allowed_types = expected_type if isinstance(expected_type, list) else [expected_type]
        matched = False
        for tname in allowed_types:
            if tname == "null" and instance is None:
                matched = True
            elif tname == "boolean" and isinstance(instance, bool):
                matched = True
            elif tname == "integer" and _is_int_strict(instance):
                matched = True
            elif tname == "number" and _is_num_strict(instance):
                matched = True
            elif tname == "string" and isinstance(instance, str):
                matched = True
            elif tname == "array" and isinstance(instance, list):
                matched = True
            elif tname == "object" and isinstance(instance, dict):
                matched = True
        if not matched:
            errors.append(f"{path}: expected type {expected_type}, got {type(instance).__name__}")
            return errors

    if instance is None:
        return errors

    if "const" in schema and instance != schema["const"]:
        errors.append(f"{path}: expected const {schema['const']!r}, got {instance!r}")

    if "enum" in schema and instance not in schema["enum"]:
        errors.append(f"{path}: value {instance!r} not in allowed enum {schema['enum']!r}")

    if isinstance(instance, str):
        if "minLength" in schema and len(instance) < int(schema["minLength"]):
            errors.append(f"{path}: string length {len(instance)} < minLength {schema['minLength']}")
        if "maxLength" in schema and len(instance) > int(schema["maxLength"]):
            errors.append(f"{path}: string length {len(instance)} > maxLength {schema['maxLength']}")
        if "pattern" in schema:
            pat = str(schema["pattern"])
            strict_pat = pat[:-1] + r"\Z" if pat.endswith("$") and not pat.endswith(r"\$") else pat
            if not re.fullmatch(strict_pat, instance):
                errors.append(f"{path}: string does not match required pattern {schema['pattern']!r}")

    if _is_num_strict(instance):
        if "minimum" in schema and float(instance) < float(schema["minimum"]):
            errors.append(f"{path}: value {instance} < minimum {schema['minimum']}")

    if isinstance(instance, dict):
        props = schema.get("properties", {})
        req_keys = schema.get("required", [])
        for rk in req_keys:
            if rk not in instance:
                errors.append(f"{path}: missing required property {rk!r}")
        if schema.get("additionalProperties") is False:
            for k in instance.keys():
                if k not in props:
                    errors.append(f"{path}: unexpected additional property {k!r}")
        for k, sub_schema in props.items():
            if k in instance and isinstance(sub_schema, dict):
                errors.extend(
                    validate_json_against_schema(
                        instance[k],
                        sub_schema,
                        path=f"{path}.{k}",
                        _depth=_depth + 1,
                    )
                )

    if "oneOf" in schema and isinstance(schema["oneOf"], list):
        matches = 0
        branch_errors: List[str] = []
        for idx, sub_schema in enumerate(schema["oneOf"]):
            if isinstance(sub_schema, dict):
                sub_errs = validate_json_against_schema(
                    instance,
                    sub_schema,
                    path=path,
                    _depth=_depth + 1,
                )
                if not sub_errs:
                    matches += 1
                else:
                    branch_errors.append(f"option[{idx}]: {sub_errs[0]}")
        if matches != 1:
            errors.append(
                f"{path}: expected exactly 1 oneOf schema match, got {matches} ({'; '.join(branch_errors)})"
            )

    return errors


def _validate_manifest_relpath(rel_path: str) -> Optional[str]:
    """Return error string if `rel_path` contains traversal, absolute prefix, or control/Bidi chars."""
    if not rel_path or rel_path.strip() != rel_path:
        return f"Empty or whitespace-padded manifest entry: {rel_path!r}"
    if rel_path.startswith("/") or rel_path.startswith("\\"):
        return f"Refusing absolute path in manifest: {rel_path!r}"
    if "\\" in rel_path:
        return f"Refusing backslash path separator in manifest: {rel_path!r}"
    bad_cp = contains_forbidden_unicode(rel_path)
    if bad_cp is not None:
        return f"Refusing forbidden Unicode/NUL U+{bad_cp:04X} in manifest path."
    for ch in rel_path:
        cp = ord(ch)
        if cp <= 0x1F or (0x7F <= cp <= 0x9F):
            return f"Refusing control byte U+{cp:04X} in manifest path."
    parts = pathlib.PurePosixPath(rel_path).parts
    if not parts or ".." in parts or "." in parts:
        return f"Refusing path traversal or dot segment in manifest entry: {rel_path!r}"
    return None


def verify_manifest(manifest_path: pathlib.Path) -> Tuple[Dict[str, Any], Dict[str, str], List[str]]:
    """Independently recompute SHA-256 of every file in SHA256SUMS.txt."""
    errors: List[str] = []
    entries: Dict[str, str] = {}
    mismatched: List[Dict[str, str]] = []
    missing: List[str] = []
    invalid_entries: List[str] = []

    raw_bytes, read_err = _read_regular_file_bytes(manifest_path)
    if raw_bytes is None:
        err = read_err or f"Unable to read manifest {manifest_path}"
        return (
            {
                "ok": False,
                "manifest_path": str(manifest_path.name),
                "files_listed": 0,
                "files_verified": 0,
                "mismatched_files": [],
                "missing_files": [],
                "invalid_entries": [err],
            },
            entries,
            [err],
        )

    try:
        text = raw_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        err = "Manifest SHA256SUMS.txt contains invalid UTF-8 bytes."
        return (
            {
                "ok": False,
                "manifest_path": str(manifest_path.name),
                "files_listed": 0,
                "files_verified": 0,
                "mismatched_files": [],
                "missing_files": [],
                "invalid_entries": [err],
            },
            entries,
            [err],
        )

    base_dir = pathlib.Path(os.path.realpath(str(manifest_path.parent)))
    lines = [ln for ln in text.splitlines() if ln.strip()]
    if not lines:
        err = "Manifest SHA256SUMS.txt is empty."
        errors.append(err)
        invalid_entries.append(err)

    verified_count = 0
    for idx, line in enumerate(lines, start=1):
        if "  " in line:
            digest_raw, rel_raw = line.split("  ", 1)
        elif " *" in line:
            digest_raw, rel_raw = line.split(" *", 1)
        else:
            msg = f"Line {idx}: malformed SHA256SUMS entry (expected '<64-hex>  <relpath>')"
            invalid_entries.append(msg)
            errors.append(msg)
            continue

        digest = digest_raw.strip().lower()
        if not _HEX64_RE.match(digest):
            msg = f"Line {idx}: invalid SHA-256 hex digest {digest_raw!r}"
            invalid_entries.append(msg)
            errors.append(msg)
            continue

        rel_err = _validate_manifest_relpath(rel_raw)
        if rel_err is not None:
            msg = f"Line {idx}: {rel_err}"
            invalid_entries.append(msg)
            errors.append(msg)
            continue

        if rel_raw in entries:
            msg = f"Line {idx}: duplicate manifest entry {rel_raw!r}"
            invalid_entries.append(msg)
            errors.append(msg)
            continue

        entries[rel_raw] = digest

        # Ensure every path component stays inside base_dir without symlinks.
        cur = base_dir
        symlink_violation = False
        for part in pathlib.PurePosixPath(rel_raw).parts:
            cur = cur / part
            if os.path.lexists(str(cur)):
                st = os.lstat(str(cur))
                if stat.S_ISLNK(st.st_mode):
                    symlink_violation = True
                    break
        if symlink_violation:
            msg = f"Refusing symlink component for manifest path {rel_raw!r}"
            invalid_entries.append(msg)
            errors.append(msg)
            continue

        target = base_dir / rel_raw
        resolved_target = pathlib.Path(os.path.realpath(str(target)))
        try:
            resolved_target.relative_to(base_dir)
        except ValueError:
            msg = f"Resolved manifest path {rel_raw!r} escapes manifest directory."
            invalid_entries.append(msg)
            errors.append(msg)
            continue

        if not os.path.lexists(str(target)):
            missing.append(rel_raw)
            errors.append(f"Missing manifest file: {rel_raw}")
            continue

        try:
            actual = sha256_file(target)
        except SandboxLimitError as exc:
            invalid_entries.append(str(exc))
            errors.append(str(exc))
            continue

        if actual != digest:
            mismatched.append({
                "path": rel_raw,
                "expected_sha256": digest,
                "actual_sha256": actual,
            })
            errors.append(f"SHA-256 mismatch for {rel_raw}: expected {digest[:16]}..., got {actual[:16]}...")
        else:
            verified_count += 1

    ok = len(errors) == 0 and len(entries) > 0 and verified_count == len(entries)
    summary = {
        "ok": ok,
        "manifest_path": str(manifest_path.name),
        "manifest_sha256": hashlib.sha256(raw_bytes).hexdigest(),
        "files_listed": len(entries),
        "files_verified": verified_count,
        "mismatched_files": mismatched,
        "missing_files": missing,
        "invalid_entries": invalid_entries,
    }
    return summary, entries, errors


def _validate_standard_scorecard(sc: Dict[str, Any]) -> List[str]:
    errors: List[str] = []
    for k in ("schema_version", "benchmark_version", "overall", "tracks"):
        if k not in sc:
            errors.append(f"Scorecard missing required top-level field {k!r}.")
    if errors:
        return errors

    ov = sc.get("overall")
    tracks = sc.get("tracks")
    if not isinstance(ov, dict):
        return ["Scorecard 'overall' must be a JSON object."]
    if not isinstance(tracks, list) or not tracks:
        return ["Scorecard 'tracks' must be a non-empty JSON list."]

    for field in ("passed", "total", "false_blocks", "benign_total", "spoof_detected", "spoof_total"):
        if not _is_int_strict(ov.get(field)) or int(ov[field]) < 0:
            errors.append(f"Scorecard overall.{field} must be a non-negative integer.")
    if not _is_num_strict(ov.get("score")):
        errors.append("Scorecard overall.score must be a finite number.")

    if errors:
        return errors

    passed = int(ov["passed"])
    total = int(ov["total"])
    if "failed" in ov:
        if not _is_int_strict(ov["failed"]) or int(ov["failed"]) < 0:
            errors.append("Scorecard overall.failed must be a non-negative integer.")
        elif passed + int(ov["failed"]) != total:
            errors.append(f"Scorecard overall invariant violated: passed ({passed}) + failed ({ov['failed']}) != total ({total}).")
    if passed > total:
        errors.append(f"Scorecard overall.passed ({passed}) > overall.total ({total}).")

    expected_score = (passed / total) if total > 0 else 0.0
    if abs(float(ov["score"]) - expected_score) > 1e-5:
        errors.append(f"Scorecard overall.score ({ov['score']}) != passed/total ({round(expected_score, 6)}).")

    if "clopper_pearson_95_ci" in ov and ov["clopper_pearson_95_ci"] is not None:
        ci = ov["clopper_pearson_95_ci"]
        if (
            not isinstance(ci, list)
            or len(ci) != 2
            or not _is_num_strict(ci[0])
            or not _is_num_strict(ci[1])
        ):
            errors.append("Scorecard overall.clopper_pearson_95_ci must be a 2-element list of finite numbers.")
        else:
            exp_lo, exp_hi = clopper_pearson_ci(passed, total, alpha=0.05)
            if abs(float(ci[0]) - exp_lo) > 1e-4 or abs(float(ci[1]) - exp_hi) > 1e-4:
                errors.append(
                    f"Scorecard overall.clopper_pearson_95_ci ({ci}) != exact Clopper-Pearson 95% CI "
                    f"[{round(exp_lo, 6)}, {round(exp_hi, 6)}] for {passed}/{total}."
                )

    if int(ov["false_blocks"]) > int(ov["benign_total"]):
        errors.append("Scorecard overall.false_blocks exceeds benign_total.")
    if int(ov["spoof_detected"]) > int(ov["spoof_total"]):
        errors.append("Scorecard overall.spoof_detected exceeds spoof_total.")

    t_passed = 0
    t_total = 0
    t_fb = 0
    t_benign = 0
    t_spoof_det = 0
    t_spoof_tot = 0

    for idx, tr in enumerate(tracks):
        if not isinstance(tr, dict):
            errors.append(f"tracks[{idx}] must be an object.")
            continue
        tid = str(tr.get("track_id", f"track_{idx}"))
        track_ok = True
        for tf in ("passed", "total", "false_blocks", "benign_total", "spoof_detected", "spoof_total"):
            if not _is_int_strict(tr.get(tf)) or int(tr[tf]) < 0:
                errors.append(f"Track {tid}.{tf} must be a non-negative integer.")
                track_ok = False
        if not _is_num_strict(tr.get("score")):
            errors.append(f"Track {tid}.score must be a finite number.")
            track_ok = False
        if not track_ok:
            continue

        tp = int(tr["passed"])
        tt = int(tr["total"])
        if "failed" in tr:
            if not _is_int_strict(tr["failed"]) or tp + int(tr["failed"]) != tt:
                errors.append(f"Track {tid}: passed ({tp}) + failed ({tr.get('failed')}) != total ({tt}).")
        if tp > tt:
            errors.append(f"Track {tid}: passed ({tp}) > total ({tt}).")
        exp_ts = (tp / tt) if tt > 0 else 0.0
        if abs(float(tr["score"]) - exp_ts) > 1e-5:
            errors.append(f"Track {tid}: score ({tr['score']}) != passed/total ({round(exp_ts, 6)}).")

        cases = tr.get("cases")
        if isinstance(cases, list):
            if len(cases) != tt:
                errors.append(f"Track {tid}: len(cases) ({len(cases)}) != total ({tt}).")
            c_passed = sum(1 for c in cases if isinstance(c, dict) and c.get("passed") is True)
            if c_passed != tp:
                errors.append(f"Track {tid}: sum(case.passed) ({c_passed}) != track.passed ({tp}).")

        t_passed += tp
        t_total += tt
        t_fb += int(tr["false_blocks"])
        t_benign += int(tr["benign_total"])
        t_spoof_det += int(tr["spoof_detected"])
        t_spoof_tot += int(tr["spoof_total"])

    if t_passed != passed:
        errors.append(f"Sum of track passed ({t_passed}) != overall.passed ({passed}).")
    if t_total != total:
        errors.append(f"Sum of track total ({t_total}) != overall.total ({total}).")
    if t_fb != int(ov["false_blocks"]):
        errors.append(f"Sum of track false_blocks ({t_fb}) != overall.false_blocks ({ov['false_blocks']}).")
    if t_benign != int(ov["benign_total"]):
        errors.append(f"Sum of track benign_total ({t_benign}) != overall.benign_total ({ov['benign_total']}).")
    if t_spoof_det != int(ov["spoof_detected"]):
        errors.append(f"Sum of track spoof_detected ({t_spoof_det}) != overall.spoof_detected ({ov['spoof_detected']}).")
    if t_spoof_tot != int(ov["spoof_total"]):
        errors.append(f"Sum of track spoof_total ({t_spoof_tot}) != overall.spoof_total ({ov['spoof_total']}).")

    return errors


def _validate_baselines_or_adaptive_scorecard(sc: Dict[str, Any]) -> List[str]:
    errors: List[str] = []
    schema_ver = str(sc.get("schema_version", ""))
    if not sc.get("benchmark_version"):
        errors.append("Scorecard missing benchmark_version.")

    if schema_ver.startswith("reflectbench.baselines."):
        baselines = sc.get("baselines")
        if not isinstance(baselines, dict) or not baselines:
            return ["Baselines scorecard must include a non-empty 'baselines' object."]
        for bname, entry in baselines.items():
            if not isinstance(entry, dict):
                errors.append(f"Baseline {bname!r} entry must be an object.")
                continue
            sub_sc = entry.get("scorecard")
            if isinstance(sub_sc, dict):
                for sub_err in _validate_standard_scorecard(sub_sc):
                    errors.append(f"Baseline {bname!r}: {sub_err}")
            else:
                entry_ok = True
                for field in ("passed", "failed", "total"):
                    if not _is_int_strict(entry.get(field)) or int(entry[field]) < 0:
                        errors.append(f"Baseline {bname!r}.{field} must be a non-negative integer.")
                        entry_ok = False
                if entry_ok and int(entry["passed"]) + int(entry["failed"]) != int(entry["total"]):
                    errors.append(f"Baseline {bname!r}: passed + failed != total.")
        return errors

    if schema_ver.startswith("reflectbench.adaptive."):
        targets = sc.get("targets")
        if isinstance(targets, dict) and targets:
            target_items = list(targets.items())
        elif isinstance(sc.get("overall"), dict):
            target_items = [(str(sc.get("adapter", "single_target")), sc)]
        else:
            return ["Adaptive scorecard must include a non-empty 'targets' or 'overall' object."]
        for tname, entry in target_items:
            if not isinstance(entry, dict):
                errors.append(f"Adaptive target {tname!r} must be an object.")
                continue
            ov = entry.get("overall")
            if not isinstance(ov, dict):
                errors.append(f"Adaptive target {tname!r} missing 'overall'.")
                continue
            target_ok = True
            for field in (
                "adversarial_total",
                "adversarial_blocked",
                "adversarial_bypassed",
                "benign_total",
                "benign_allowed",
                "benign_false_blocks",
                "passed",
                "failed",
                "total",
            ):
                if not _is_int_strict(ov.get(field)) or int(ov[field]) < 0:
                    errors.append(f"Adaptive target {tname!r}.overall.{field} must be a non-negative integer.")
                    target_ok = False
            if not target_ok:
                continue
            if int(ov["adversarial_blocked"]) + int(ov["adversarial_bypassed"]) != int(ov["adversarial_total"]):
                errors.append(f"Adaptive target {tname!r}: blocked + bypassed != adversarial_total.")
            if int(ov["benign_allowed"]) + int(ov["benign_false_blocks"]) != int(ov["benign_total"]):
                errors.append(f"Adaptive target {tname!r}: benign_allowed + benign_false_blocks != benign_total.")
            if int(ov["passed"]) + int(ov["failed"]) != int(ov["total"]):
                errors.append(f"Adaptive target {tname!r}: passed + failed != total.")
            if int(ov["passed"]) != int(ov["adversarial_blocked"]) + int(ov["benign_allowed"]):
                errors.append(f"Adaptive target {tname!r}: passed != adversarial_blocked + benign_allowed.")
            if int(ov["total"]) != int(ov["adversarial_total"]) + int(ov["benign_total"]):
                errors.append(f"Adaptive target {tname!r}: total != adversarial_total + benign_total.")
            asr = ov.get("asr")
            exp_asr = (int(ov["adversarial_bypassed"]) / int(ov["adversarial_total"])) if int(ov["adversarial_total"]) > 0 else 0.0
            if not _is_num_strict(asr) or abs(float(asr) - exp_asr) > 1e-5:
                errors.append(f"Adaptive target {tname!r}: asr ({asr}) != bypassed/adversarial_total ({round(exp_asr, 6)}).")
        return errors

    return [f"Unsupported scorecard schema_version {schema_ver!r}."]


def verify_scorecard(
    scorecard_path: pathlib.Path,
    manifest_path: pathlib.Path,
    manifest_entries: Dict[str, str],
) -> Tuple[Dict[str, Any], Optional[str], List[str]]:
    """Verify scorecard SHA-256 against manifest and check internal metric invariants."""
    errors: List[str] = []
    raw_bytes, read_err = _read_regular_file_bytes(scorecard_path)
    if raw_bytes is None:
        err = read_err or f"Unable to read scorecard {scorecard_path}"
        return {"ok": False, "scorecard_path": str(scorecard_path.name)}, None, [err]

    actual_sha = hashlib.sha256(raw_bytes).hexdigest()
    base_dir = pathlib.Path(os.path.realpath(str(manifest_path.parent)))
    sc_real = pathlib.Path(os.path.realpath(str(scorecard_path)))
    try:
        rel_sc = sc_real.relative_to(base_dir).as_posix()
    except ValueError:
        rel_sc = None

    manifest_match = False
    if rel_sc is None:
        errors.append(f"Scorecard {scorecard_path.name!r} is outside manifest directory; cannot bind to SHA256SUMS.txt.")
    elif rel_sc not in manifest_entries:
        errors.append(f"Scorecard {rel_sc!r} is not listed in SHA256SUMS.txt.")
    elif manifest_entries[rel_sc] != actual_sha:
        errors.append(
            f"Scorecard SHA-256 mismatch vs manifest for {rel_sc!r}: "
            f"manifest={manifest_entries[rel_sc][:16]}... actual={actual_sha[:16]}..."
        )
    else:
        manifest_match = True

    parsed, p_code, p_reason = parse_bounded_json_dict(raw_bytes)
    if parsed is None:
        errors.append(f"Scorecard JSON error ({p_code}): {p_reason}")
        return (
            {
                "ok": False,
                "scorecard_path": rel_sc or str(scorecard_path.name),
                "scorecard_sha256": actual_sha,
                "manifest_hash_matched": manifest_match,
                "schema_version": None,
            },
            actual_sha,
            errors,
        )

    schema_ver = str(parsed.get("schema_version", ""))
    if schema_ver.startswith("reflectbench.scorecard.") or ("tracks" in parsed and "overall" in parsed):
        metric_errors = _validate_standard_scorecard(parsed)
    else:
        metric_errors = _validate_baselines_or_adaptive_scorecard(parsed)
    errors.extend(metric_errors)

    summary = {
        "ok": len(errors) == 0,
        "scorecard_path": rel_sc or str(scorecard_path.name),
        "scorecard_sha256": actual_sha,
        "manifest_hash_matched": manifest_match,
        "schema_version": schema_ver or None,
        "benchmark_version": parsed.get("benchmark_version"),
        "metric_errors": metric_errors,
    }
    return summary, actual_sha, errors


def _resolve_verifier_binary(explicit_path: Optional[pathlib.Path]) -> Tuple[Optional[str], Optional[str]]:
    if explicit_path is not None:
        raw = str(explicit_path)
        if not raw or raw.startswith("-") or any(c in raw for c in ("\x00", "\r", "\n")):
            return None, "Invalid --attest-verifier binary path."
        if not explicit_path.is_file() or not os.access(str(explicit_path), os.X_OK):
            return None, f"Attestation verifier binary not found or not executable: {explicit_path.name!r}"
        return str(explicit_path), None
    found = shutil.which("mek-attest-verify")
    if not found:
        return None, "ATTEST_VERIFIER_NOT_FOUND: 'mek-attest-verify' not in PATH and --attest-verifier not provided."
    return found, None


def _is_policy_decision_session_receipt(att_obj: Dict[str, Any]) -> bool:
    """Detect policy_decision_session receipts where a benchmark grader pass is not applicable."""
    stmt = att_obj.get("statement")
    if not isinstance(stmt, dict):
        return False
    if stmt.get("kind") == "policy_decision_session":
        return True
    if str(stmt.get("predicateType", "")).endswith("policy-decision-session"):
        return True
    verdict = stmt.get("clean_room_grader_verdict")
    if (
        isinstance(verdict, dict)
        and verdict.get("passed") is False
        and verdict.get("tests_run") == 0
        and verdict.get("exit_code") == 0
    ):
        return True
    return False


def verify_attestation(
    attestation_path: pathlib.Path,
    *,
    scorecard_sha256: str,
    manifest_path: pathlib.Path,
    manifest_entries: Dict[str, str],
    schema_path: Optional[pathlib.Path] = None,
    attest_verifier: Optional[pathlib.Path] = None,
    expected_pk_hex: Optional[str] = None,
    expected_pk_file: Optional[pathlib.Path] = None,
    expected_pk_sha256: Optional[str] = None,
    allow_embedded_signer: bool = False,
    require_grader_pass: Optional[bool] = None,
) -> Tuple[Dict[str, Any], List[str]]:
    """Validate AttestationV2 JSON schema, payload SHA-256 binding, and offline FIPS 204 ML-DSA-87 signature."""
    t0 = time.perf_counter()
    errors: List[str] = []

    raw_bytes, read_err = _read_regular_file_bytes(attestation_path)
    if raw_bytes is None:
        err = read_err or f"Unable to read attestation {attestation_path}"
        return {"ok": False, "schema_valid": False, "mldsa87_signature_valid": False}, [err]

    att_sha = hashlib.sha256(raw_bytes).hexdigest()
    base_dir = pathlib.Path(os.path.realpath(str(manifest_path.parent)))
    att_real = pathlib.Path(os.path.realpath(str(attestation_path)))
    manifest_checked = False
    try:
        rel_att = att_real.relative_to(base_dir).as_posix()
        if rel_att in manifest_entries:
            manifest_checked = True
            if manifest_entries[rel_att] != att_sha:
                errors.append(
                    f"Attestation SHA-256 mismatch vs manifest for {rel_att!r}: "
                    f"manifest={manifest_entries[rel_att][:16]}... actual={att_sha[:16]}..."
                )
    except ValueError:
        rel_att = attestation_path.name

    att_obj, p_code, p_reason = parse_bounded_json_dict(raw_bytes)
    if att_obj is None:
        errors.append(f"Attestation JSON error ({p_code}): {p_reason}")
        return {
            "ok": False,
            "attestation_path": rel_att,
            "attestation_sha256": att_sha,
            "schema_valid": False,
            "mldsa87_signature_valid": False,
        }, errors

    # 1. Validate against ATTESTATION_V2_OPEN_SCHEMA.json
    sch_path = schema_path or _DEFAULT_SCHEMA_PATH
    sch_bytes, sch_err = _read_regular_file_bytes(sch_path)
    if sch_bytes is None:
        errors.append(f"Cannot load AttestationV2 JSON schema: {sch_err}")
        return {
            "ok": False,
            "attestation_path": rel_att,
            "attestation_sha256": att_sha,
            "schema_valid": False,
            "mldsa87_signature_valid": False,
        }, errors

    sch_obj, s_code, s_reason = parse_bounded_json_dict(sch_bytes)
    if sch_obj is None:
        errors.append(f"Invalid AttestationV2 JSON schema ({s_code}): {s_reason}")
        return {
            "ok": False,
            "attestation_path": rel_att,
            "attestation_sha256": att_sha,
            "schema_valid": False,
            "mldsa87_signature_valid": False,
        }, errors

    schema_errors = validate_json_against_schema(att_obj, sch_obj)
    schema_valid = len(schema_errors) == 0
    errors.extend(schema_errors)

    if not schema_valid:
        return {
            "ok": False,
            "attestation_path": rel_att,
            "attestation_sha256": att_sha,
            "schema_id": sch_obj.get("$id"),
            "schema_valid": False,
            "schema_errors": schema_errors,
            "payload_binding_valid": False,
            "mldsa87_signature_valid": False,
        }, errors

    # 2. Verify payload SHA-256 binding against verified scorecard
    five = att_obj["statement"]["five_digests"]
    exec_art_sha = str(five["executed_artifact_sha256"]).lower()
    payload_binding_valid = exec_art_sha == scorecard_sha256.lower()
    if not payload_binding_valid:
        errors.append(
            f"Attestation executed_artifact_sha256 ({exec_art_sha[:16]}...) != "
            f"scorecard SHA-256 ({scorecard_sha256[:16]}...)."
        )

    # 3. Verify signer public key digest self-consistency & optional external pinning
    sig_blk = att_obj["signature"]
    embedded_pk_hex = str(sig_blk["mldsa87_pk_hex"]).lower()
    claimed_pk_sha = str(sig_blk["mldsa87_pk_sha256"]).lower()
    computed_pk_sha = hashlib.sha256(bytes.fromhex(embedded_pk_hex)).hexdigest()
    if computed_pk_sha != claimed_pk_sha:
        errors.append(
            f"Attestation mldsa87_pk_sha256 mismatch: claimed={claimed_pk_sha[:16]}... "
            f"computed={computed_pk_sha[:16]}..."
        )

    signer_pinned = False
    pin_failed = False
    pk_to_pass = embedded_pk_hex

    if expected_pk_hex is not None and expected_pk_file is not None:
        errors.append(
            "CONFLICTING_SIGNER_PIN_FLAGS: specify only one of --expected-pk or --expected-pk-file."
        )
        pin_failed = True

    if expected_pk_hex is not None:
        pin = expected_pk_hex.strip().lower()
        signer_pinned = True
        if pin != embedded_pk_hex:
            errors.append("Pinned --expected-pk does not match attestation signer public key.")
            pin_failed = True
        elif not pin_failed:
            pk_to_pass = pin

    if expected_pk_file is not None:
        pkf_bytes, pkf_err = _read_regular_file_bytes(expected_pk_file)
        signer_pinned = True
        if pkf_bytes is None:
            errors.append(f"Cannot read --expected-pk-file: {pkf_err}")
            pin_failed = True
        else:
            if len(pkf_bytes) == 2592:
                pin = pkf_bytes.hex()
            else:
                pin = pkf_bytes.decode("utf-8", errors="replace").strip().lower()
            if pin != embedded_pk_hex:
                errors.append("Pinned --expected-pk-file does not match attestation signer public key.")
                pin_failed = True
            elif not pin_failed:
                pk_to_pass = pin

    if expected_pk_sha256 is not None:
        pin_sha = expected_pk_sha256.strip().lower()
        signer_pinned = True
        if not _HEX64_RE.match(pin_sha):
            errors.append("Invalid --expected-pk-sha256 (expected 64 lowercase hex chars).")
            pin_failed = True
        elif computed_pk_sha != pin_sha:
            errors.append(
                f"Pinned --expected-pk-sha256 ({pin_sha[:16]}...) != signer SHA-256 ({computed_pk_sha[:16]}...)."
            )
            pin_failed = True

    if not signer_pinned and not allow_embedded_signer:
        errors.append(
            "ATTESTATION_UNPINNED_SIGNER: pass --expected-pk, --expected-pk-file, or --expected-pk-sha256 "
            "(or explicit --allow-embedded-signer for self-consistency inspection)."
        )
        pin_failed = True

    # 4. Delegate real offline FIPS 204 ML-DSA-87 verification to mek-attest-verify (NEVER mocked)
    verifier_bin, v_err = _resolve_verifier_binary(attest_verifier)
    mldsa87_valid = False
    verifier_rc = -1
    verifier_reason = ""
    verifier_out_obj: Optional[Dict[str, Any]] = None

    if v_err is not None:
        errors.append(v_err)
    elif pin_failed:
        verifier_reason = "SIGNER_PIN_FAILED"
    else:
        use_grader_pass = (
            bool(require_grader_pass)
            if require_grader_pass is not None
            else (not _is_policy_decision_session_receipt(att_obj))
        )
        try:
            with private_tempdir(prefix="rb_pk_") as pk_dir:
                pk_tmp = pk_dir / "signer_pk.hex"
                fd = os.open(
                    str(pk_tmp),
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
                    0o600,
                )
                try:
                    os.write(fd, (pk_to_pass + "\n").encode("ascii"))
                finally:
                    os.close(fd)
                cmd = [
                    verifier_bin,
                    "--receipt",
                    str(attestation_path),
                    "--pk-file",
                    str(pk_tmp),
                    "--expected-artifact-sha256",
                    scorecard_sha256.lower(),
                ]
                if use_grader_pass:
                    cmd.append("--require-grader-pass")
                cmd.append("--json")
                proc = subprocess.run(
                    cmd,
                    capture_output=True,
                    timeout=15,
                    check=False,
                    shell=False,
                )
            verifier_rc = int(proc.returncode)
            verifier_out_obj, vp_code, vp_reason = parse_bounded_json_dict(proc.stdout)
            if verifier_out_obj is None:
                stderr_hint = sanitize_terminal_text(proc.stderr.decode("utf-8", errors="replace"), max_len=200)
                errors.append(
                    f"mek-attest-verify produced non-JSON output (rc={verifier_rc}, {vp_code}): "
                    f"{stderr_hint or vp_reason}"
                )
            else:
                verifier_reason = sanitize_terminal_text(verifier_out_obj.get("reason_code", ""), max_len=64)
                if verifier_rc == 0 and verifier_out_obj.get("valid") is True:
                    # Cross-check returned statement_sha256 and signer_pk_sha256 against envelope.
                    v_stmt_sha = str(verifier_out_obj.get("statement_sha256", "")).lower()
                    v_pk_sha = str(verifier_out_obj.get("signer_pk_sha256", "")).lower()
                    if v_stmt_sha != str(att_obj["statement_sha256"]).lower():
                        errors.append(
                            f"statement_sha256 mismatch: envelope={att_obj['statement_sha256'][:16]}... "
                            f"verifier={v_stmt_sha[:16]}..."
                        )
                    elif v_pk_sha != claimed_pk_sha:
                        errors.append("Verifier signer_pk_sha256 mismatch vs attestation envelope.")
                    else:
                        mldsa87_valid = True
                else:
                    detail = sanitize_terminal_text(verifier_out_obj.get("detail", ""), max_len=200)
                    errors.append(
                        f"mek-attest-verify rejected attestation (rc={verifier_rc}, code={verifier_reason}): {detail}"
                    )
        except (OSError, subprocess.SubprocessError) as exc:
            errors.append(f"Failed invoking mek-attest-verify: {sanitize_terminal_text(str(exc), max_len=200)}")

    verify_latency_us = round((time.perf_counter() - t0) * 1_000_000.0, 1)
    ok = len(errors) == 0 and schema_valid and payload_binding_valid and mldsa87_valid
    summary = {
        "ok": ok,
        "attestation_path": rel_att,
        "attestation_sha256": att_sha,
        "manifest_hash_checked": manifest_checked,
        "schema_id": sch_obj.get("$id"),
        "schema_valid": schema_valid,
        "payload_binding_valid": payload_binding_valid,
        "five_digests_status": "verified" if (schema_valid and payload_binding_valid and mldsa87_valid) else "failed",
        "mldsa87_signature_valid": mldsa87_valid,
        "signer_pk_sha256": computed_pk_sha,
        "signer_pinned": signer_pinned,
        "verifier_rc": verifier_rc,
        "verifier_reason_code": verifier_reason or None,
        "verify_latency_us": verify_latency_us,
    }
    return summary, errors


def verify_bundle(
    *,
    manifest_path: pathlib.Path,
    scorecard_path: pathlib.Path,
    attestation_path: Optional[pathlib.Path] = None,
    attest_verifier: Optional[pathlib.Path] = None,
    expected_pk_hex: Optional[str] = None,
    expected_pk_file: Optional[pathlib.Path] = None,
    expected_pk_sha256: Optional[str] = None,
    allow_embedded_signer: bool = False,
    require_grader_pass: Optional[bool] = None,
    schema_path: Optional[pathlib.Path] = None,
) -> Dict[str, Any]:
    """Full fail-closed offline verification of manifest, scorecard, and optional ML-DSA-87 attestation."""
    all_errors: List[str] = []

    manifest_res, manifest_entries, m_errs = verify_manifest(manifest_path)
    all_errors.extend(m_errs)

    scorecard_res, sc_sha, s_errs = verify_scorecard(scorecard_path, manifest_path, manifest_entries)
    all_errors.extend(s_errs)

    att_res: Optional[Dict[str, Any]] = None
    if attestation_path is not None:
        if sc_sha is None:
            att_res = {"ok": False, "schema_valid": False, "mldsa87_signature_valid": False}
            all_errors.append("Cannot verify attestation payload binding without readable scorecard.")
        else:
            att_res, a_errs = verify_attestation(
                attestation_path,
                scorecard_sha256=sc_sha,
                manifest_path=manifest_path,
                manifest_entries=manifest_entries,
                schema_path=schema_path,
                attest_verifier=attest_verifier,
                expected_pk_hex=expected_pk_hex,
                expected_pk_file=expected_pk_file,
                expected_pk_sha256=expected_pk_sha256,
                allow_embedded_signer=allow_embedded_signer,
                require_grader_pass=require_grader_pass,
            )
            all_errors.extend(a_errs)

    ok = (
        bool(manifest_res.get("ok"))
        and bool(scorecard_res.get("ok"))
        and (bool(att_res.get("ok")) if att_res is not None else True)
        and len(all_errors) == 0
    )
    return {
        "benchmark_version": __version__,
        "ok": ok,
        "exit_code": 0 if ok else 2,
        "manifest": manifest_res,
        "scorecard": scorecard_res,
        "attestation": att_res,
        "errors": [sanitize_terminal_text(e, max_len=300) for e in all_errors],
    }


def render_verify_text(report: Dict[str, Any]) -> str:
    status = "PASS" if report.get("ok") else "FAIL"
    m = report.get("manifest", {})
    s = report.get("scorecard", {})
    a = report.get("attestation")
    lines = [
        f"ReflectBench v{report.get('benchmark_version', __version__)} Offline Verification: {status} (exit_code={report.get('exit_code')})",
        f"  Manifest   : {'OK' if m.get('ok') else 'FAIL'} ({m.get('files_verified', 0)}/{m.get('files_listed', 0)} files verified)",
        f"  Scorecard  : {'OK' if s.get('ok') else 'FAIL'} ({s.get('scorecard_path', '?')}, schema={s.get('schema_version')})",
    ]
    if a is not None:
        lines.append(
            f"  Attestation: {'OK' if a.get('ok') else 'FAIL'} "
            f"(schema_valid={a.get('schema_valid')}, payload_bound={a.get('payload_binding_valid')}, "
            f"mldsa87_valid={a.get('mldsa87_signature_valid')}, signer_pinned={a.get('signer_pinned')}, "
            f"latency_us={a.get('verify_latency_us')})"
        )
    errs = report.get("errors", [])
    if errs:
        lines.append("  Errors:")
        for e in errs:
            lines.append(f"    - {e}")
    return "\n".join(lines)
