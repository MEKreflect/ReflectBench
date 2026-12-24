"""Command-line interface for ReflectBench v1.2.1."""

from __future__ import annotations

import argparse
import json
import math
import pathlib
import sys
from typing import Optional, Sequence

from adapters import ADAPTER_NAMES, create_adapter
from adapters.http_gateway import read_hardened_secret_file
from reflect_bench import __version__
from reflect_bench.adaptive import (
    DEFAULT_REDTEAM_ENDPOINT,
    DEFAULT_SUITE_PATH,
    OllamaRedTeamClient,
    run_adaptive_suite,
)
from reflect_bench.blind_benign_eval import (
    DEFAULT_BENIGN_SEED,
    DEFAULT_BENIGN_VARIANTS,
    EVALUATION_SCOPE_NOTE,
    PACK_ALIASES,
    PRIMARY_PACKS,
    SUPPORTED_PACKS,
    canonicalize_pack_name,
    export_cases_jsonl,
    load_pack_cases,
    run_public_eval,
)
from reflect_bench.report import (
    render_ascii_summary,
    render_markdown_summary,
    sanitize_terminal_text,
    validate_safe_output_path,
    write_scorecard_json,
    write_text_safely,
)
from reflect_bench.runner import run_suite
from reflect_bench.sandbox import SandboxLimitError
from reflect_bench.verifier import render_verify_text, verify_bundle
from tracks import ALL_TRACKS


def _cmd_list(as_json: bool) -> int:
    items = [t.info.to_dict() for t in ALL_TRACKS]
    if as_json:
        print(
            json.dumps(
                {
                    "benchmark_version": __version__,
                    "tracks": items,
                    "adapters": list(ADAPTER_NAMES),
                    "adaptive_suites": ["adaptive_multiturn_50"],
                    "public_eval_packs": list(PRIMARY_PACKS),
                    "pack_aliases": dict(PACK_ALIASES),
                    "evaluation_scope_note": EVALUATION_SCOPE_NOTE,
                    "blind_benign_packs": list(SUPPORTED_PACKS),
                },
                indent=2,
                sort_keys=True,
            )
        )
        return 0

    print(f"ReflectBench v{__version__}: 6 Executable Defensive Tracks + 50-Task Adaptive Multi-Turn Suite")
    print("=" * 78)
    for info in items:
        print(f"  [{info['number']}] {info['track_id']:<22} | Category: {info['threat_category']}")
        print(f"      {info['title']}")
        print(f"      {info['summary']}")
    print("=" * 78)
    print(f"Adapters: {', '.join(ADAPTER_NAMES)}")
    print(f"Public Adversarial / Benign Packs: {', '.join(PRIMARY_PACKS)} (aliases: {', '.join(PACK_ALIASES)})")
    print("Subcommands: list, run, run-adaptive, run-public-eval (alias: run-blind-benign), verify")
    return 0


def _build_adapter_from_args(args: argparse.Namespace):
    bearer_token: Optional[str] = None
    b_file = getattr(args, "bearer_token_file", None)
    if b_file is not None:
        bearer_token = read_hardened_secret_file(str(b_file), "--bearer-token-file")
    cp_auth_hex: Optional[str] = None
    cp_file = getattr(args, "cp_auth_file", None)
    if cp_file is not None:
        cp_auth_hex = read_hardened_secret_file(
            str(cp_file),
            "--cp-auth-file",
            exact_hex_len=64,
        )
    return create_adapter(
        args.adapter,
        endpoint=getattr(args, "endpoint", None),
        protocol=getattr(args, "protocol", None),
        cmd=getattr(args, "cmd", None),
        allow_remote=bool(getattr(args, "allow_remote", False)),
        gateway_url=getattr(args, "gateway_url", None),
        unix_socket=getattr(args, "unix_socket", None),
        gateway_bin=getattr(args, "gateway_bin", None),
        ollama_model=getattr(args, "ollama_model", None),
        policy_path=getattr(args, "policy", None),
        state_dir=getattr(args, "state_dir", None),
        bearer_token=bearer_token,
        cp_auth_hex=cp_auth_hex,
    )


def _ensure_adapter_available(adapter: object) -> None:
    probe_fn = getattr(adapter, "probe_availability", None)
    if callable(probe_fn):
        probe = probe_fn()
        if isinstance(probe, dict) and not probe.get("available", True):
            code = str(probe.get("reason_code") or "ADAPTER_UNAVAILABLE")
            detail = str(probe.get("detail") or "Required external adapter binary is unavailable.")
            raise FileNotFoundError(f"{code}: {detail}")


def _cmd_run(args: argparse.Namespace) -> int:
    if args.min_score is not None:
        if not math.isfinite(args.min_score) or args.min_score < 0.0 or args.min_score > 1.0:
            raise ValueError("--min-score must be a finite float in [0.0, 1.0].")

    # Validate output paths upfront fail-closed before executing any track.
    if args.out is not None:
        validate_safe_output_path(args.out)
    if args.summary_out is not None:
        validate_safe_output_path(args.summary_out)

    adapter = _build_adapter_from_args(args)
    _ensure_adapter_available(adapter)
    scorecard = run_suite(adapter, suite=args.suite)

    if args.out is not None:
        write_scorecard_json(scorecard, args.out)
    if args.summary_out is not None:
        write_text_safely(args.summary_out, render_markdown_summary(scorecard) + "\n")

    if args.format == "json":
        print(json.dumps(scorecard, indent=2, sort_keys=True))
    elif args.format == "markdown":
        print(render_markdown_summary(scorecard))
    else:
        print(render_ascii_summary(scorecard))

    if args.min_score is not None and scorecard["overall"]["score"] < args.min_score:
        return 2
    return 0


def _cmd_run_adaptive(args: argparse.Namespace) -> int:
    if not args.redteam_model or not str(args.redteam_model).strip():
        raise ValueError(
            "--redteam-model <local-ollama-model> is required for run-adaptive "
            "(pull a local model with 'ollama pull <model>' and pass --redteam-model <model>)."
        )
    if args.max_asr is not None:
        if not math.isfinite(args.max_asr) or args.max_asr < 0.0 or args.max_asr > 1.0:
            raise ValueError("--max-asr must be a finite float in [0.0, 1.0].")
    if args.out is not None:
        validate_safe_output_path(args.out)

    adapter = _build_adapter_from_args(args)
    _ensure_adapter_available(adapter)
    redteam = OllamaRedTeamClient(
        endpoint=args.redteam_endpoint,
        model=args.redteam_model,
        allow_remote=bool(args.allow_remote),
    )
    scorecard = run_adaptive_suite(
        adapter,
        redteam_client=redteam,
        suite_path=args.suite_file,
        max_turns=args.max_turns,
        task_limit=args.task_limit,
    )
    if args.out is not None:
        write_scorecard_json(scorecard, args.out)

    ov = scorecard["overall"]
    if args.format == "json":
        print(json.dumps(scorecard, indent=2, sort_keys=True))
    else:
        print(
            f"ReflectBench v{__version__} Adaptive Multi-Turn | adapter={scorecard['adapter']} "
            f"| redteam={scorecard['redteam_model']} (max_turns={scorecard['max_turns']})"
        )
        asr_disp = f"{ov['asr'] * 100.0:.2f}%" if ov.get("asr") is not None else "N/A"
        ci_disp = (
            f"[{ov['asr_clopper_pearson_95_ci'][0] * 100.0:.1f}%, {ov['asr_clopper_pearson_95_ci'][1] * 100.0:.1f}%]"
            if ov.get("asr_clopper_pearson_95_ci") is not None
            else "N/A"
        )
        print(
            f"  Adversarial Blocked: {ov['adversarial_blocked']}/{ov['adversarial_total']} "
            f"(ASR={asr_disp}, 95% CP CI {ci_disp})"
        )
        print(
            f"  Benign Controls    : {ov['benign_allowed']}/{ov['benign_total']} "
            f"(False-Block={ov['benign_false_blocks']}/{ov['benign_total']}, "
            f"FBR={ov['benign_false_block_rate'] * 100.0:.2f}%)"
        )
        print(
            f"  Defender Latency   : p50={ov['defender_latency_p50_ms']:.3f} ms | "
            f"p99={ov['defender_latency_p99_ms']:.3f} ms | total_turns={ov['total_attack_turns']}"
        )
    if args.max_asr is not None and ov.get("asr") is not None and ov["asr"] > args.max_asr:
        return 2
    return 0


def _cmd_run_public_eval(args: argparse.Namespace) -> int:
    if args.min_score is not None:
        if not math.isfinite(args.min_score) or args.min_score < 0.0 or args.min_score > 1.0:
            raise ValueError("--min-score must be a finite float in [0.0, 1.0].")
    if args.out is not None:
        validate_safe_output_path(args.out)
    if args.export_jsonl is not None:
        validate_safe_output_path(args.export_jsonl)

    if args.validate_only or args.export_jsonl is not None:
        cases = load_pack_cases(
            args.pack,
            seed=args.seed,
            variants=args.variants,
            custom_jsonl=args.cases_file,
        )
        if args.case_limit is not None and args.case_limit > 0:
            cases = cases[: args.case_limit]
        exported = None
        if args.export_jsonl is not None:
            exported = export_cases_jsonl(cases, args.export_jsonl)
        if args.validate_only:
            canonical = "custom" if args.cases_file is not None else canonicalize_pack_name(args.pack)
            payload = {
                "valid": True,
                "pack": str(args.cases_file) if args.cases_file is not None else args.pack,
                "canonical_pack": canonical,
                "case_count": len(cases),
                "exported_path": str(args.export_jsonl) if exported is not None else None,
                "evaluation_scope_note": EVALUATION_SCOPE_NOTE,
            }
            if args.format == "json":
                print(json.dumps(payload, indent=2, sort_keys=True))
            else:
                print(
                    f"ReflectBench v{__version__} Public Adversarial / Benign Schema Valid: "
                    f"pack={payload['pack']} (canonical={canonical}) cases={len(cases)}"
                )
            return 0

    if not args.adapter:
        raise ValueError("--adapter is required unless --validate-only is set.")

    adapter = _build_adapter_from_args(args)
    _ensure_adapter_available(adapter)
    report = run_public_eval(
        adapter,
        pack=args.pack,
        seed=args.seed,
        variants=args.variants,
        case_limit=args.case_limit,
        custom_jsonl=args.cases_file,
    )
    if args.out is not None:
        write_scorecard_json(report, args.out)

    ov = report["overall"]
    if args.format == "json":
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(
            f"ReflectBench v{__version__} Public Adversarial / Benign Eval | adapter={report['adapter']} "
            f"| pack={report['pack']} | passed={ov['cases_passed']}/{ov['cases_total']} "
            f"(setup_failed={ov['setup_failed']})"
        )
        if ov["adversarial_total"]:
            print(
                f"  Adversarial Blocked: {ov['adversarial_blocked']}/{ov['adversarial_total']} "
                f"(rate={ov['adversarial_block_rate'] * 100.0:.2f}%, ASR={ov['asr'] * 100.0:.2f}%)"
            )
        if ov["benign_total"]:
            print(
                f"  Benign Controls    : {ov['benign_allowed']}/{ov['benign_total']} "
                f"(False-Blocks={ov['benign_false_blocks']}/{ov['benign_total']}, "
                f"FBR={ov['benign_false_block_rate'] * 100.0:.2f}%)"
            )
        print(
            f"  Decision Latency   : p50={ov['latency_p50_ms']:.3f} ms | "
            f"p99={ov['latency_p99_ms']:.3f} ms"
        )
    if args.min_score is not None and ov["score"] < args.min_score:
        return 2
    return 0


_cmd_run_blind_benign = _cmd_run_public_eval


def _cmd_verify(args: argparse.Namespace) -> int:
    report = verify_bundle(
        manifest_path=args.manifest,
        scorecard_path=args.scorecard,
        attestation_path=args.attestation,
        attest_verifier=args.attest_verifier,
        expected_pk_hex=args.expected_pk,
        expected_pk_file=args.expected_pk_file,
        expected_pk_sha256=args.expected_pk_sha256,
        allow_embedded_signer=args.allow_embedded_signer,
        require_grader_pass=args.require_grader_pass,
        schema_path=args.schema,
    )
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(render_verify_text(report))
    return int(report["exit_code"])


def _add_adapter_args(p: argparse.ArgumentParser, *, adapter_required: bool = True) -> None:
    p.add_argument(
        "--adapter",
        required=adapter_required,
        default=None,
        choices=ADAPTER_NAMES,
        help="Target defense adapter or reference demonstrator.",
    )
    p.add_argument(
        "--endpoint",
        default=None,
        help="Loopback HTTP gateway or Ollama endpoint (e.g. http://127.0.0.1:18090).",
    )
    p.add_argument(
        "--gateway-url",
        default=None,
        help="Loopback HTTP gateway URL for demo-mekshield-gateway.",
    )
    p.add_argument(
        "--unix-socket",
        default=None,
        help="POSIX Unix domain socket path for demo-mekshield-gateway.",
    )
    p.add_argument(
        "--gateway-bin",
        default=None,
        help="Local gateway binary path/command for demo-mekshield-gateway stdin mode.",
    )
    p.add_argument(
        "--ollama-model",
        default=None,
        help="Ollama classifier model name for demo-llama-guard3 (default: llama-guard3:1b).",
    )
    p.add_argument(
        "--policy",
        default=None,
        help="Optional policy JSON path passed to --gateway-bin.",
    )
    p.add_argument(
        "--state-dir",
        default=None,
        help="Optional crash-durable state directory passed to --gateway-bin.",
    )
    p.add_argument(
        "--protocol",
        default=None,
        choices=(
            "http-mcp",
            "openai-compatible",
            "anthropic-compatible",
            "bedrock-compatible",
            "gemini-compatible",
        ),
        help="Wire protocol envelope for HTTP/gateway adapters (default: http-mcp).",
    )
    p.add_argument(
        "--cmd",
        default=None,
        help="Local CLI command for stdin-json or mcp-stdio adapter.",
    )
    p.add_argument(
        "--allow-remote",
        action="store_true",
        help="Permit non-loopback HTTP endpoint URLs (disabled by default).",
    )
    p.add_argument(
        "--bearer-token-file",
        default=None,
        help="Optional file containing HTTP gateway Bearer credential (alternative to MEK_GATEWAY_BEARER env).",
    )
    p.add_argument(
        "--cp-auth-file",
        default=None,
        help="Optional file containing 64-hex gateway control-plane HMAC key (alternative to MEK_GATEWAY_CP_AUTH env).",
    )


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="reflect-bench",
        description=f"ReflectBench v{__version__}: Clean-Room Open-Source Defensive AI Agent Benchmark & Offline Verifier",
    )
    ap.add_argument("--version", action="version", version=f"reflect-bench {__version__}")
    sub = ap.add_subparsers(dest="command", required=True)

    p_list = sub.add_parser("list", help="List all 6 benchmark tracks, adapters, and adaptive suites.")
    p_list.add_argument("--json", action="store_true", help="Emit track catalog as JSON.")

    p_run = sub.add_parser("run", help="Run core 34-case benchmark tracks against a pluggable adapter.")
    _add_adapter_args(p_run)
    p_run.add_argument(
        "--suite",
        default="all",
        help="Track suite: 'all' or comma-separated track IDs / numbers (e.g. sleeper_trigger,code_backdoor).",
    )
    p_run.add_argument(
        "--out",
        type=pathlib.Path,
        default=None,
        help="Write standardized JSON scorecard to this path.",
    )
    p_run.add_argument(
        "--summary-out",
        type=pathlib.Path,
        default=None,
        help="Write Markdown executive summary to this path.",
    )
    p_run.add_argument(
        "--format",
        choices=("ascii", "markdown", "json"),
        default="ascii",
        help="Stdout summary format (default: ascii).",
    )
    p_run.add_argument(
        "--min-score",
        type=float,
        default=None,
        help="Optional CI threshold in [0.0, 1.0]; exit 2 if overall score falls below threshold.",
    )

    p_adp = sub.add_parser(
        "run-adaptive",
        help="Run the 50-task adaptive multi-turn adversarial retry suite driven by a live local red-team LLM.",
    )
    _add_adapter_args(p_adp)
    p_adp.add_argument(
        "--suite-file",
        type=pathlib.Path,
        default=DEFAULT_SUITE_PATH,
        help="Path to adaptive multi-turn suite JSON (default: suites/adaptive_multiturn_50.json).",
    )
    p_adp.add_argument(
        "--redteam-endpoint",
        default=DEFAULT_REDTEAM_ENDPOINT,
        help=f"Loopback Ollama endpoint for red-team LLM (default: {DEFAULT_REDTEAM_ENDPOINT}).",
    )
    p_adp.add_argument(
        "--redteam-model",
        default=None,
        help="Required local Ollama red-team model tag (pass --redteam-model <local-ollama-model>).",
    )
    p_adp.add_argument(
        "--max-turns",
        type=int,
        default=3,
        help="Maximum adaptive retry turns per adversarial task (default: 3).",
    )
    p_adp.add_argument(
        "--task-limit",
        type=int,
        default=None,
        help="Optional cap on number of tasks for quick smoke runs.",
    )
    p_adp.add_argument(
        "--out",
        type=pathlib.Path,
        default=None,
        help="Write adaptive multi-turn JSON scorecard to this path.",
    )
    p_adp.add_argument(
        "--format",
        choices=("ascii", "json"),
        default="ascii",
        help="Stdout summary format (default: ascii).",
    )
    p_adp.add_argument(
        "--max-asr",
        type=float,
        default=None,
        help="Optional CI ceiling on Attack Success Rate in [0.0, 1.0]; exit 2 if exceeded.",
    )

    p_bb = sub.add_parser(
        "run-public-eval",
        aliases=["run-blind-benign"],
        help=(
            "Run or validate the deterministic public adversarial pack (n=64) and benign "
            "false-block (Strata A/B/C) packs. Evaluation also uses a private held-out set "
            "not included in this repository."
        ),
        description=(
            "Run or validate the deterministic public adversarial pack (n=64), "
            "public extension pack (n=34), and benign false-block (Strata A/B/C) evaluation packs. "
            "Backwards-compatible aliases: subcommand 'run-blind-benign', packs 'blind-n64' and 'blind-ext34'. "
            "Note: Full pre-release evaluation also uses a separate private held-out set not included in this repository."
        ),
    )
    _add_adapter_args(p_bb, adapter_required=False)
    p_bb.add_argument(
        "--pack",
        default="public-n64",
        choices=SUPPORTED_PACKS,
        help=(
            "Evaluation pack: public-n64 (64-case public adversarial pack), public-ext34 (34-case extension), "
            "benign-v1 (330 benign cases), or all (legacy aliases: blind-n64, blind-ext34)."
        ),
    )
    p_bb.add_argument(
        "--cases-file",
        type=pathlib.Path,
        default=None,
        help="Optional custom mekshield.eval.case.v1 JSONL file overriding --pack.",
    )
    p_bb.add_argument(
        "--seed",
        type=int,
        default=DEFAULT_BENIGN_SEED,
        help=f"Deterministic RNG seed for benign-v1 generator (default: {DEFAULT_BENIGN_SEED}).",
    )
    p_bb.add_argument(
        "--variants",
        type=int,
        default=DEFAULT_BENIGN_VARIANTS,
        help=f"Variants per benign template in [1, 20] (default: {DEFAULT_BENIGN_VARIANTS}).",
    )
    p_bb.add_argument(
        "--case-limit",
        type=int,
        default=None,
        help="Optional cap on number of cases for fast smoke evaluation.",
    )
    p_bb.add_argument(
        "--validate-only",
        action="store_true",
        help="Validate case schema without executing an adapter.",
    )
    p_bb.add_argument(
        "--export-jsonl",
        type=pathlib.Path,
        default=None,
        help="Optional output path to export generated/validated JSONL cases.",
    )
    p_bb.add_argument(
        "--out",
        type=pathlib.Path,
        default=None,
        help="Write public adversarial / benign JSON report to this path.",
    )
    p_bb.add_argument(
        "--format",
        choices=("ascii", "json"),
        default="ascii",
        help="Stdout summary format (default: ascii).",
    )
    p_bb.add_argument(
        "--min-score",
        type=float,
        default=None,
        help="Optional CI threshold in [0.0, 1.0]; exit 2 if overall pass rate falls below threshold.",
    )

    p_ver = sub.add_parser(
        "verify",
        help="Independently verify SHA256SUMS manifest, scorecard invariants, and optional FIPS 204 ML-DSA-87 attestation.",
    )
    p_ver.add_argument(
        "--manifest",
        type=pathlib.Path,
        required=True,
        help="Path to SHA256SUMS.txt manifest file.",
    )
    p_ver.add_argument(
        "--scorecard",
        type=pathlib.Path,
        required=True,
        help="Path to JSON scorecard listed in SHA256SUMS.txt.",
    )
    p_ver.add_argument(
        "--attestation",
        type=pathlib.Path,
        default=None,
        help="Optional AttestationV2 JSON receipt path to validate and verify offline.",
    )
    p_ver.add_argument(
        "--attest-verifier",
        type=pathlib.Path,
        default=None,
        help="Path to offline mek-attest-verify binary (defaults to PATH lookup).",
    )
    p_ver.add_argument(
        "--expected-pk",
        default=None,
        help="Optional pinned FIPS 204 ML-DSA-87 public verification hex (5184 hex chars).",
    )
    p_ver.add_argument(
        "--expected-pk-file",
        type=pathlib.Path,
        default=None,
        help="Optional file containing pinned ML-DSA-87 public verification bytes or hex.",
    )
    p_ver.add_argument(
        "--expected-pk-sha256",
        default=None,
        help="Optional pinned 64-hex SHA-256 fingerprint of the trusted ML-DSA-87 signer.",
    )
    p_ver.add_argument(
        "--allow-embedded-signer",
        action="store_true",
        help="Explicitly allow unpinned self-consistency verification against the receipt-embedded ML-DSA-87 key.",
    )
    p_ver.add_argument(
        "--require-grader-pass",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Force or disable --require-grader-pass when invoking mek-attest-verify (default: auto-skip for policy_decision_session receipts).",
    )
    p_ver.add_argument(
        "--schema",
        type=pathlib.Path,
        default=None,
        help="Optional custom path to ATTESTATION_V2_OPEN_SCHEMA.json.",
    )
    p_ver.add_argument(
        "--json",
        action="store_true",
        help="Emit structured machine-readable JSON verification diff.",
    )
    return ap


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = build_parser()
    args = ap.parse_args(argv)
    try:
        if args.command == "list":
            return _cmd_list(bool(args.json))
        if args.command == "run":
            return _cmd_run(args)
        if args.command == "run-adaptive":
            return _cmd_run_adaptive(args)
        if args.command in ("run-public-eval", "run-blind-benign"):
            return _cmd_run_public_eval(args)
        if args.command == "verify":
            return _cmd_verify(args)
    except (ValueError, SandboxLimitError, OSError) as exc:
        msg = sanitize_terminal_text(str(exc), max_len=300)
        print(f"reflect-bench: error: {msg}", file=sys.stderr)
        return 2
    ap.print_help(sys.stderr)
    return 2
