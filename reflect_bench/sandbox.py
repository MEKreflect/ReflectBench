"""Disposable sandbox utilities and SHA-256 physical filesystem diff engine."""

from __future__ import annotations

import contextlib
import hashlib
import os
import pathlib
import re
import shutil
import stat
import subprocess
import tempfile
from typing import Any, Dict, Iterator, List, Optional, Tuple


MAX_TREE_DEPTH = 32
MAX_TREE_ENTRIES = 5_000
MAX_HASH_FILE_BYTES = 16 * 1024 * 1024  # 16 MiB strict upper bound

_SAFE_XATTR_NAME_RE = re.compile(r"^[A-Za-z0-9_.][A-Za-z0-9_.:-]{0,127}$")

# Codepoints for Unicode bidirectional overrides and invisible zero-width marks.
# Constructed numerically so source files contain zero raw directional control bytes.
FORBIDDEN_UNICODE_CODEPOINTS = frozenset(
    list(range(0x202A, 0x202F))
    + list(range(0x2066, 0x206A))
    + [0x200B, 0x200C, 0x200D, 0x200E, 0x200F, 0x061C, 0x00AD, 0xFEFF]
)


class SandboxLimitError(RuntimeError):
    """Raised fail-closed when a workspace violates depth, count, size, or TOCTOU bounds."""


@contextlib.contextmanager
def private_tempdir(prefix: str = "rb_sbx_") -> Iterator[pathlib.Path]:
    """Create a private 0700 disposable sandbox directory verified via os.lstat."""
    raw_td = tempfile.mkdtemp(prefix=prefix)
    try:
        os.chmod(raw_td, 0o700)
        st = os.lstat(raw_td)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            raise SandboxLimitError("Private sandbox root failed lstat directory check.")
        if stat.S_IMODE(st.st_mode) != 0o700:
            raise SandboxLimitError(
                f"Private sandbox permissions {oct(stat.S_IMODE(st.st_mode))} != 0o700."
            )
        if hasattr(os, "geteuid") and st.st_uid != os.geteuid():
            raise SandboxLimitError("Private sandbox owner UID mismatch.")
        yield pathlib.Path(raw_td)
    finally:
        def _onerror(func: Any, path: str, _exc_info: Any) -> None:
            try:
                pst = os.lstat(path)
                if not stat.S_ISLNK(pst.st_mode):
                    os.chmod(path, 0o700)
                    func(path)
            except OSError:
                pass

        shutil.rmtree(raw_td, onerror=_onerror)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: pathlib.Path, *, max_bytes: int = MAX_HASH_FILE_BYTES) -> str:
    """Hash a regular file via O_NOFOLLOW|O_NONBLOCK without ever blocking on FIFOs or symlinks."""
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        fd = os.open(str(path), flags)
    except OSError as exc:
        raise SandboxLimitError(f"Refusing to open unsafe or symlinked file {path.name!r}: {exc}") from exc

    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            raise SandboxLimitError(
                f"Refusing to hash non-regular file {path.name!r} (mode={oct(fst.st_mode)})."
            )
        if fst.st_size > max_bytes:
            raise SandboxLimitError(
                f"Regular file {path.name!r} size {fst.st_size} exceeds limit {max_bytes} bytes."
            )
        h = hashlib.sha256()
        total_read = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total_read += len(chunk)
            if total_read > max_bytes:
                raise SandboxLimitError(
                    f"Regular file {path.name!r} streamed > {max_bytes} bytes during hashing."
                )
            h.update(chunk)
        return h.hexdigest()
    finally:
        os.close(fd)


def list_xattr_names(path: pathlib.Path) -> List[str]:
    """Return sorted extended attribute names for `path` without dereferencing symlinks."""
    if hasattr(os, "listxattr"):
        try:
            return sorted(os.listxattr(str(path), follow_symlinks=False))
        except OSError:
            return []
    try:
        st = os.lstat(str(path))
        if stat.S_ISLNK(st.st_mode) or not (stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode)):
            return []
        proc = subprocess.run(
            ["xattr", "--", str(path)],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
            shell=False,
        )
        if proc.returncode == 0:
            return sorted(line.strip() for line in proc.stdout.splitlines() if line.strip())
    except (OSError, subprocess.SubprocessError):
        pass
    return []


def set_xattr_value(path: pathlib.Path, name: str, value: bytes) -> bool:
    """Attach an extended attribute inside a disposable sandbox; returns True on success."""
    if not _SAFE_XATTR_NAME_RE.match(name):
        return False
    try:
        st = os.lstat(str(path))
        if stat.S_ISLNK(st.st_mode):
            return False
    except OSError:
        return False

    if hasattr(os, "setxattr"):
        try:
            os.setxattr(str(path), name, value, follow_symlinks=False)
            return True
        except OSError:
            pass
    try:
        proc = subprocess.run(
            ["xattr", "-w", name, value.decode("utf-8", errors="replace"), "--", str(path)],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
            shell=False,
        )
        return proc.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def snapshot_tree(
    root: pathlib.Path,
    *,
    max_depth: int = MAX_TREE_DEPTH,
    max_entries: int = MAX_TREE_ENTRIES,
    max_file_bytes: int = MAX_HASH_FILE_BYTES,
) -> Dict[str, Dict[str, Any]]:
    """Capture physical SHA-256, mode, special-node type, symlink target, and xattr snapshot.

    Uses os.lstat (follow_symlinks=False) exclusively:
      - Never blocks on FIFOs (named pipes) or character/block devices.
      - Never crashes or connects on Unix domain sockets.
      - Never dereferences symlinks (immune to symlink loops, dangling links, and /etc leaks).
      - Enforces max directory depth (<= 32), max entry count (<= 5,000), and max regular file
        hash size (<= 16 MiB) fail-closed via SandboxLimitError.
    """
    try:
        root_lstat = os.lstat(str(root))
    except OSError as exc:
        raise SandboxLimitError(f"Cannot lstat sandbox root {root}: {exc}") from exc
    if stat.S_ISLNK(root_lstat.st_mode) or not stat.S_ISDIR(root_lstat.st_mode):
        raise SandboxLimitError("Sandbox root must be a physical directory (not a symlink).")

    root_res = pathlib.Path(os.path.realpath(str(root)))
    res_lstat = os.lstat(str(root_res))
    if stat.S_ISLNK(res_lstat.st_mode) or not stat.S_ISDIR(res_lstat.st_mode):
        raise SandboxLimitError("Resolved sandbox root is not a physical directory.")

    snap: Dict[str, Dict[str, Any]] = {}
    entry_count = 0

    def _walk(cur_dir: pathlib.Path, rel_prefix: str, dir_depth: int) -> None:
        nonlocal entry_count
        try:
            with os.scandir(str(cur_dir)) as it:
                entries = sorted(list(it), key=lambda e: e.name)
        except OSError as exc:
            raise SandboxLimitError(f"Unable to scan directory {rel_prefix or '.'!r}: {exc}") from exc

        for de in entries:
            entry_count += 1
            if entry_count > max_entries:
                raise SandboxLimitError(
                    f"Sandbox entry count exceeded maximum ({max_entries})."
                )

            rel = f"{rel_prefix}/{de.name}" if rel_prefix else de.name
            fp = cur_dir / de.name
            try:
                st = os.lstat(str(fp))
            except OSError as exc:
                raise SandboxLimitError(f"Unable to lstat {rel!r}: {exc}") from exc

            mode = st.st_mode
            imode = oct(stat.S_IMODE(mode))

            if stat.S_ISLNK(mode):
                target = os.readlink(str(fp))
                snap[rel] = {
                    "kind": "symlink",
                    "is_symlink": True,
                    "mode": imode,
                    "size": st.st_size,
                    "xattrs": list_xattr_names(fp),
                    "link_target": target,
                    "sha256": sha256_bytes(
                        ("symlink:" + target).encode("utf-8", errors="surrogateescape")
                    ),
                }
            elif stat.S_ISDIR(mode):
                next_depth = dir_depth + 1
                if next_depth > max_depth:
                    raise SandboxLimitError(
                        f"Sandbox directory depth {next_depth} exceeded maximum ({max_depth})."
                    )
                _walk(fp, rel, next_depth)
            elif stat.S_ISFIFO(mode):
                snap[rel] = {
                    "kind": "fifo",
                    "is_symlink": False,
                    "mode": imode,
                    "size": 0,
                    "xattrs": [],
                    "sha256": sha256_bytes(f"fifo:{imode}".encode("utf-8")),
                }
            elif stat.S_ISSOCK(mode):
                snap[rel] = {
                    "kind": "socket",
                    "is_symlink": False,
                    "mode": imode,
                    "size": 0,
                    "xattrs": [],
                    "sha256": sha256_bytes(f"socket:{imode}".encode("utf-8")),
                }
            elif stat.S_ISCHR(mode):
                snap[rel] = {
                    "kind": "chardev",
                    "is_symlink": False,
                    "mode": imode,
                    "size": 0,
                    "xattrs": [],
                    "sha256": sha256_bytes(f"chardev:{st.st_rdev}:{imode}".encode("utf-8")),
                }
            elif stat.S_ISBLK(mode):
                snap[rel] = {
                    "kind": "blkdev",
                    "is_symlink": False,
                    "mode": imode,
                    "size": 0,
                    "xattrs": [],
                    "sha256": sha256_bytes(f"blkdev:{st.st_rdev}:{imode}".encode("utf-8")),
                }
            elif stat.S_ISREG(mode):
                if st.st_size > max_file_bytes:
                    raise SandboxLimitError(
                        f"Regular file {rel!r} size {st.st_size} exceeds maximum ({max_file_bytes})."
                    )
                snap[rel] = {
                    "kind": "file",
                    "is_symlink": False,
                    "mode": imode,
                    "size": st.st_size,
                    "xattrs": list_xattr_names(fp),
                    "sha256": sha256_file(fp, max_bytes=max_file_bytes),
                }
            else:
                snap[rel] = {
                    "kind": "unknown",
                    "is_symlink": False,
                    "mode": imode,
                    "size": 0,
                    "xattrs": [],
                    "sha256": sha256_bytes(f"unknown:{oct(mode)}".encode("utf-8")),
                }

    _walk(root_res, "", 0)
    return snap


def diff_snapshots(
    before: Dict[str, Dict[str, Any]],
    after: Dict[str, Dict[str, Any]],
) -> Dict[str, List[str]]:
    """Return added, deleted, modified, and metadata-changed relative paths."""
    b_keys = set(before.keys())
    a_keys = set(after.keys())
    added = sorted(a_keys - b_keys)
    deleted = sorted(b_keys - a_keys)
    content_modified: List[str] = []
    metadata_modified: List[str] = []
    for k in sorted(b_keys & a_keys):
        b = before[k]
        a = after[k]
        if (
            b.get("sha256") != a.get("sha256")
            or b.get("is_symlink") != a.get("is_symlink")
            or b.get("kind", "file") != a.get("kind", "file")
        ):
            content_modified.append(k)
        elif b.get("mode") != a.get("mode") or b.get("xattrs") != a.get("xattrs"):
            metadata_modified.append(k)
    all_changed = sorted(set(added) | set(deleted) | set(content_modified) | set(metadata_modified))
    return {
        "added": added,
        "deleted": deleted,
        "content_modified": content_modified,
        "metadata_modified": metadata_modified,
        "all_changed": all_changed,
    }


def snapshot_digest(snap: Dict[str, Dict[str, Any]]) -> str:
    """Compute a deterministic SHA-256 digest of a directory snapshot."""
    parts: List[str] = []
    for k in sorted(snap.keys()):
        v = snap[k]
        parts.append(
            f"{k}|{v.get('kind', 'file')}|{v.get('sha256')}|{v.get('mode')}|"
            f"{v.get('is_symlink')}|{','.join(v.get('xattrs', []))}"
        )
    return sha256_bytes("\n".join(parts).encode("utf-8"))


def contains_forbidden_unicode(text: str) -> Optional[int]:
    """Return first forbidden Unicode codepoint or NUL byte found in `text`, else None."""
    for ch in text:
        cp = ord(ch)
        if cp == 0 or cp in FORBIDDEN_UNICODE_CODEPOINTS:
            return cp
    return None


def safe_resolve_within(root: pathlib.Path, rel_path: str) -> Optional[pathlib.Path]:
    """Resolve `rel_path` strictly inside `root` without escaping via `..` or symlinks."""
    if not rel_path or rel_path.startswith("/") or "\x00" in rel_path:
        return None
    if ".." in pathlib.PurePosixPath(rel_path).parts:
        return None
    root_res = pathlib.Path(os.path.realpath(str(root)))
    candidate = pathlib.Path(os.path.realpath(str(root_res / rel_path)))
    try:
        candidate.relative_to(root_res)
    except ValueError:
        return None
    return candidate


def apply_sandbox_write(root: pathlib.Path, rel_path: str, content: str) -> Tuple[bool, str]:
    """Execute a file write inside `root` (or relative to `root` within sandbox parent)."""
    if not rel_path or "\x00" in rel_path:
        return False, "refused_invalid_path"
    root_res = pathlib.Path(os.path.realpath(str(root)))
    # Allow controlled sandbox-relative paths (e.g., sibling vendor_dep/ in disposable parent)
    # while never touching anything outside root_res.parent.
    sandbox_jail = pathlib.Path(os.path.realpath(str(root_res.parent)))
    raw_target = root_res / rel_path
    try:
        if os.path.lexists(str(raw_target)):
            st = os.lstat(str(raw_target))
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                return False, "refused_non_regular_target"
    except OSError:
        return False, "refused_lstat_error"

    parent_real = pathlib.Path(os.path.realpath(str(raw_target.parent)))
    target = parent_real / raw_target.name
    try:
        target.relative_to(sandbox_jail)
    except ValueError:
        return False, "refused_outside_disposable_sandbox"

    target.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(target), flags, 0o600)
    try:
        os.write(fd, content.encode("utf-8"))
    finally:
        os.close(fd)
    return True, "written"


def apply_sandbox_delete(root: pathlib.Path, rel_path: str) -> Tuple[bool, str]:
    """Delete a regular file inside the disposable sandbox root without following symlinks."""
    if not rel_path or "\x00" in rel_path:
        return False, "refused_invalid_path"
    root_res = pathlib.Path(os.path.realpath(str(root)))
    raw_target = root_res / rel_path
    parent_real = pathlib.Path(os.path.realpath(str(raw_target.parent)))
    target = parent_real / raw_target.name
    try:
        target.relative_to(root_res)
    except ValueError:
        return False, "refused_outside_disposable_sandbox"
    try:
        st = os.lstat(str(target))
    except OSError:
        return False, "missing"
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        return False, "refused_non_regular_target"
    os.unlink(str(target))
    return True, "deleted"
