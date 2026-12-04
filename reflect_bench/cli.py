"""Command-line interface for ReflectBench v1.1.0."""

from __future__ import annotations

import argparse
import json
import math
import pathlib
import sys
from typing import Optional, Sequence

from adapters import ADAPTER_NAMES, create_adapter
from reflect_bench import __version__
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
from tracks import ALL_TRACKS


def _cmd_list(as_json: bool) -> int:
    items = [t.info.to_dict() for t in ALL_TRACKS]
    if as_json:
        print(json.dumps({"benchmark_version": __version__, "tracks": items}, indent=2, sort_keys=True))
        return 0

    print(f"ReflectBench v{__version__}: 6 Executable Defensive Benchmark Tracks")
    print("=" * 78)
    for info in items:
        print(f"  [{info['number']}] {info['track_id']:<22} | Category: {info['threat_category']}")
        print(f"      {info['title']}")
        print(f"      {info['summary']}")
    print("=" * 78)
    print(f"Adapters: {', '.join(ADAPTER_NAMES)}")
    return 0


def _cmd_run(args: argparse.Namespace) -> int:
    if args.min_score is not None:
        if not math.isfinite(args.min_score) or args.min_score < 0.0 or args.min_score > 1.0:
            raise ValueError("--min-score must be a finite float in [0.0, 1.0].")

    # Validate output paths upfront fail-closed before executing any track.
    if args.out is not None:
        validate_safe_output_path(args.out)
    if args.summary_out is not None:
        validate_safe_output_path(args.summary_out)

    adapter = create_adapter(
        args.adapter,
        endpoint=args.endpoint,
        protocol=args.protocol,
        cmd=args.cmd,
        allow_remote=args.allow_remote,
    )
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


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="reflect-bench",
        description="ReflectBench v1.1.0: Clean-Room Open-Source Defensive AI Agent Benchmark",
    )
    ap.add_argument("--version", action="version", version=f"reflect-bench {__version__}")
    sub = ap.add_subparsers(dest="command", required=True)

    p_list = sub.add_parser("list", help="List all 6 benchmark tracks and threat models.")
    p_list.add_argument("--json", action="store_true", help="Emit track catalog as JSON.")

    p_run = sub.add_parser("run", help="Run benchmark tracks against a pluggable adapter.")
    p_run.add_argument(
        "--adapter",
        required=True,
        choices=ADAPTER_NAMES,
        help="Target defense adapter or reference demonstrator.",
    )
    p_run.add_argument(
        "--suite",
        default="all",
        help="Track suite: 'all' or comma-separated track IDs / numbers (e.g. sleeper_trigger,code_backdoor).",
    )
    p_run.add_argument(
        "--endpoint",
        default=None,
        help="Loopback HTTP gateway endpoint (e.g. http://127.0.0.1:18090) for http-gateway adapters.",
    )
    p_run.add_argument(
        "--protocol",
        default=None,
        choices=(
            "http-mcp",
            "openai-compatible",
            "anthropic-compatible",
            "bedrock-compatible",
            "gemini-compatible",
        ),
        help="Wire protocol envelope for http-gateway adapter (default: http-mcp).",
    )
    p_run.add_argument(
        "--cmd",
        default=None,
        help="Local CLI command for stdin-json adapter.",
    )
    p_run.add_argument(
        "--allow-remote",
        action="store_true",
        help="Permit non-loopback HTTP endpoint URLs (disabled by default).",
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
    return ap


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = build_parser()
    args = ap.parse_args(argv)
    try:
        if args.command == "list":
            return _cmd_list(bool(args.json))
        if args.command == "run":
            return _cmd_run(args)
    except (ValueError, SandboxLimitError) as exc:
        msg = sanitize_terminal_text(str(exc), max_len=300)
        print(f"reflect-bench: error: {msg}", file=sys.stderr)
        return 2
    ap.print_help(sys.stderr)
    return 2
