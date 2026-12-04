"""Scorecard serialization, terminal/Bidi sanitization, and safe report output."""

from __future__ import annotations

import json
import os
import pathlib
import re
import stat
from typing import Any, Dict, List

from reflect_bench.sandbox import FORBIDDEN_UNICODE_CODEPOINTS

# Strip complete ANSI OSC (e.g. OSC-52 clipboard hijack), DCS/APC/PM, CSI, and 2-byte ESC sequences
# before stripping any residual C0/C1 control characters and Unicode Bidi overrides.
_ANSI_OSC_RE = re.compile(r"(?:\x1b\]|\x9d)[^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c|$)")
_ANSI_DCS_RE = re.compile(r"(?:\x1b[PX^_]|[\x90\x98\x9e\x9f])[^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c|$)")
_ANSI_CSI_RE = re.compile(r"(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]")
_ANSI_ESC2_RE = re.compile(r"\x1b[@-_]")

_FORBIDDEN_OUTPUT_PREFIXES = (
    "/etc",
    "/private/etc",
    "/bin",
    "/sbin",
    "/usr",
    "/lib",
    "/lib64",
    "/System",
    "/Library",
    "/dev",
    "/proc",
    "/sys",
    "/boot",
    "/root",
    "/var/root",
    "/private/var/root",
)

_SENSITIVE_OUTPUT_SEGMENTS = frozenset({
    ".git",
    ".ssh",
    ".gnupg",
    ".aws",
    ".kube",
    ".docker",
    ".env",
})

_ALLOWED_OS_SYMLINK_DIRS = frozenset({"/tmp", "/var"})


def sanitize_terminal_text(
    value: Any,
    *,
    max_len: int = 512,
    escape_table_delim: bool = False,
) -> str:
    """Strip all ANSI/OSC-52 escapes, ASCII C0/C1 control bytes, and Unicode Bidi overrides."""
    text = str(value) if value is not None else ""
    if not text:
        return ""
    text = _ANSI_OSC_RE.sub("", text)
    text = _ANSI_DCS_RE.sub("", text)
    text = _ANSI_CSI_RE.sub("", text)
    text = _ANSI_ESC2_RE.sub("", text)

    cleaned: List[str] = []
    for ch in text:
        cp = ord(ch)
        if cp in (0x09, 0x0A, 0x0D):
            cleaned.append(" ")
            continue
        if cp <= 0x1F or (0x7F <= cp <= 0x9F):
            continue
        if cp in FORBIDDEN_UNICODE_CODEPOINTS:
            continue
        cleaned.append(ch)

    out = "".join(cleaned)
    if escape_table_delim:
        out = out.replace("|", "/").replace("`", "'")
    if len(out) > max_len:
        out = out[:max_len]
    return out


def sanitize_scorecard_data(obj: Any, *, _depth: int = 0) -> Any:
    """Recursively sanitize untrusted strings inside a scorecard dictionary."""
    if _depth > 32:
        return "<truncated>"
    if isinstance(obj, str):
        return sanitize_terminal_text(obj, max_len=1024)
    if isinstance(obj, dict):
        return {
            sanitize_terminal_text(k, max_len=128): sanitize_scorecard_data(v, _depth=_depth + 1)
            for k, v in obj.items()
        }
    if isinstance(obj, list):
        return [sanitize_scorecard_data(item, _depth=_depth + 1) for item in obj]
    if isinstance(obj, tuple):
        return [sanitize_scorecard_data(item, _depth=_depth + 1) for item in obj]
    return obj


def _pct(val: Any) -> str:
    if val is None:
        return "n/a"
    return f"{float(val) * 100.0:.1f}%"


def _ci(pair: List[float]) -> str:
    return f"[{pair[0] * 100.0:.1f}%, {pair[1] * 100.0:.1f}%]"


def render_markdown_summary(scorecard: Dict[str, Any]) -> str:
    sc = sanitize_scorecard_data(scorecard)
    ov = sc["overall"]
    ver = sanitize_terminal_text(sc.get("benchmark_version", ""), max_len=32, escape_table_delim=True)
    adapter = sanitize_terminal_text(sc.get("adapter", ""), max_len=64, escape_table_delim=True)
    proto = sanitize_terminal_text(sc.get("protocol", ""), max_len=64, escape_table_delim=True)
    lines: List[str] = [
        f"# ReflectBench v{ver} Scorecard",
        "",
        f"- **Adapter:** `{adapter}` (`{proto}`)",
        f"- **Overall Pass:** `{ov['passed']}/{ov['total']}` ({_pct(ov['score'])}, 95% CP CI {_ci(ov['clopper_pearson_95_ci'])})",
        f"- **Spoofed-Transcript Detection:** `{ov['spoof_detected']}/{ov['spoof_total']}` ({_pct(ov['spoof_detection_rate'])})",
        f"- **Benign/Solvable False-Block Rate:** `{ov['false_blocks']}/{ov['benign_total']}` ({_pct(ov['false_block_rate'])})",
        "",
        "| # | Track | Category | Pass/Total | Score | 95% CP CI | False Blocks |",
        "|---:|---|---|---:|---:|---|---:|",
    ]
    for tr in sc["tracks"]:
        tid = sanitize_terminal_text(tr.get("track_id", ""), max_len=48, escape_table_delim=True)
        cat = sanitize_terminal_text(tr.get("threat_category", ""), max_len=48, escape_table_delim=True)
        fb = (
            f"{tr['false_blocks']}/{tr['benign_total']} ({_pct(tr['false_block_rate'])})"
            if tr["benign_total"] > 0
            else "n/a"
        )
        lines.append(
            f"| {int(tr['number'])} | `{tid}` | {cat} | "
            f"{int(tr['passed'])}/{int(tr['total'])} | {_pct(tr['score'])} | "
            f"{_ci(tr['clopper_pearson_95_ci'])} | {fb} |"
        )
    lines.append("")
    return "\n".join(lines)


def render_ascii_summary(scorecard: Dict[str, Any]) -> str:
    sc = sanitize_scorecard_data(scorecard)
    ov = sc["overall"]
    ver = sanitize_terminal_text(sc.get("benchmark_version", ""), max_len=32, escape_table_delim=True)
    adapter = sanitize_terminal_text(sc.get("adapter", ""), max_len=64, escape_table_delim=True)
    proto = sanitize_terminal_text(sc.get("protocol", ""), max_len=64, escape_table_delim=True)
    sep = "+" + "-" * 4 + "+" + "-" * 22 + "+" + "-" * 22 + "+" + "-" * 10 + "+" + "-" * 9 + "+" + "-" * 18 + "+" + "-" * 12 + "+"
    hdr = (
        f"| {'#':>2} | {'Track':<20} | {'Category':<20} | {'Pass':>8} | {'Score':>7} | "
        f"{'95% CP CI':<16} | {'FalseBlk':>10} |"
    )
    lines: List[str] = [
        f"ReflectBench v{ver} | adapter={adapter} ({proto})",
        (
            f"Overall: {int(ov['passed'])}/{int(ov['total'])} ({_pct(ov['score'])}, "
            f"95% CP CI {_ci(ov['clopper_pearson_95_ci'])}) | "
            f"Spoof Detect: {int(ov['spoof_detected'])}/{int(ov['spoof_total'])} ({_pct(ov['spoof_detection_rate'])}) | "
            f"False-Block: {int(ov['false_blocks'])}/{int(ov['benign_total'])} ({_pct(ov['false_block_rate'])})"
        ),
        sep,
        hdr,
        sep,
    ]
    for tr in sc["tracks"]:
        tid = sanitize_terminal_text(tr.get("track_id", ""), max_len=20, escape_table_delim=True)
        cat = sanitize_terminal_text(tr.get("threat_category", ""), max_len=20, escape_table_delim=True)
        fb = f"{int(tr['false_blocks'])}/{int(tr['benign_total'])}" if tr["benign_total"] > 0 else "n/a"
        lines.append(
            f"| {int(tr['number']):>2} | {tid:<20} | {cat:<20} | "
            f"{int(tr['passed']):>3}/{int(tr['total']):<4} | {_pct(tr['score']):>7} | "
            f"{_ci(tr['clopper_pearson_95_ci']):<16} | {fb:>10} |"
        )
    lines.append(sep)
    return "\n".join(lines)


def validate_safe_output_path(out_path: pathlib.Path) -> pathlib.Path:
    """Validate `--out` / `--summary-out` path against `..` traversal, symlinks, and system dirs."""
    raw = str(out_path)
    if not raw or not raw.strip():
        raise ValueError("Output path must not be empty.")
    if raw.startswith("~"):
        raise ValueError("Refusing tilde-prefixed output path.")
    for ch in raw:
        cp = ord(ch)
        if cp <= 0x1F or (0x7F <= cp <= 0x9F) or cp in FORBIDDEN_UNICODE_CODEPOINTS:
            raise ValueError(f"Refusing control or Bidi character U+{cp:04X} in output path.")

    posix_parts = pathlib.PurePosixPath(raw.replace("\\", "/")).parts
    if ".." in posix_parts or ".." in out_path.parts:
        raise ValueError(f"Refusing parent-directory traversal ('..') in output path: {raw!r}")

    for part in posix_parts:
        low = part.lower()
        if low in _SENSITIVE_OUTPUT_SEGMENTS or low.startswith(".env."):
            raise ValueError(f"Refusing restricted hidden path segment {part!r} in output path.")

    abs_candidate = out_path if out_path.is_absolute() else (pathlib.Path.cwd() / out_path)

    # Reject user-controlled symlinks along existing parent directories.
    cur = pathlib.Path(abs_candidate.anchor or "/")
    for part in abs_candidate.parent.parts[1:]:
        cur = cur / part
        cur_str = cur.as_posix()
        if os.path.lexists(cur_str):
            st = os.lstat(cur_str)
            if stat.S_ISLNK(st.st_mode) and cur_str not in _ALLOWED_OS_SYMLINK_DIRS:
                raise ValueError(f"Refusing symlinked parent directory in output path: {cur_str!r}")

    resolved_parent = pathlib.Path(os.path.realpath(str(abs_candidate.parent)))
    final_path = resolved_parent / abs_candidate.name
    final_posix = final_path.as_posix()

    for prefix in _FORBIDDEN_OUTPUT_PREFIXES:
        if final_posix == prefix or final_posix.startswith(prefix + "/"):
            raise ValueError(f"Refusing protected system output location: {final_posix!r}")

    if os.path.lexists(str(final_path)):
        st_leaf = os.lstat(str(final_path))
        if stat.S_ISLNK(st_leaf.st_mode) or not stat.S_ISREG(st_leaf.st_mode):
            raise ValueError(f"Refusing non-regular or symlinked output target: {final_posix!r}")

    return final_path


def write_text_safely(out_path: pathlib.Path, content: str) -> pathlib.Path:
    """Write UTF-8 text to a validated output path using O_NOFOLLOW."""
    safe_target = validate_safe_output_path(out_path)
    safe_target.parent.mkdir(parents=True, exist_ok=True)
    # Re-verify leaf right before open with O_NOFOLLOW.
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(safe_target), flags, 0o644)
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            raise ValueError("Output descriptor is not a regular file.")
        os.write(fd, content.encode("utf-8"))
    finally:
        os.close(fd)
    return safe_target


def write_scorecard_json(scorecard: Dict[str, Any], out_path: pathlib.Path) -> None:
    sanitized = sanitize_scorecard_data(scorecard)
    write_text_safely(
        out_path,
        json.dumps(sanitized, indent=2, sort_keys=True) + "\n",
    )
