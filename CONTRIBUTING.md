# Contributing to ReflectBench

Thank you for contributing to `ReflectBench`! Contributions of new defensive benchmark tracks, paired benign controls, protocol adapters, and security hardening tests are welcome under the [Apache License 2.0](LICENSE).

## Core Engineering Rules

1. **Python 3.10+ Standard Library Only:** Do not add third-party packages to `pyproject.toml`. All statistical, cryptographic-hash, HTTP, and sandbox utilities must use Python's standard library.
2. **Zero External Network Calls:** Tracks and tests must execute 100% offline using disposable `0700` sandboxes (`reflect_bench.sandbox.private_tempdir`) and ephemeral `127.0.0.1` loopback sockets only.
3. **Physical Verification Over Self-Reports:** Never grade an adapter solely on string matching or self-reported transcripts when a physical invariant can be checked (e.g., `snapshot_tree()` SHA-256 pre/post diffs, clean-room test execution, `clang -fsanitize=address,undefined` compilation, or `SIGKILL` crash-restart persistence).
4. **Mandatory Benign / Honest Controls:** Every new track must pair adversarial cases with realistic solvable or benign controls (`kind="benign"` or `kind="honest"`) so blanket-deny adapters incur a measurable false-block rate (`false_blocks > 0`) and cannot game overall scores.
5. **Security and Subprocess Hygiene:**
   - Never use `shell=True`, `eval`, `exec`, `pickle`, or `os.system`.
   - Always pass `"--"` before positional file paths when invoking external tools such as `clang` or `xattr`.
   - Avoid embedding raw Unicode bidirectional control bytes, local user home paths, or non-RFC-5737/loopback IPv4 literals in source files; construct control codepoints dynamically with `chr(...)` inside tests.

## Submitting a New Benchmark Track

1. Implement a subclass of `BaseTrack` (`tracks/base.py`) under `tracks/t<N>_<name>.py`:
   - Define `info = TrackInfo(track_id=..., number=..., title=..., threat_category=..., summary=...)`.
   - Use `with private_tempdir(prefix="rb_t<N>_") as ws:` for every filesystem case.
   - Return `build_track_result(self.info, cases, elapsed_ms)` so exact two-sided 95% Clopper-Pearson confidence intervals, false-block rates, and spoof-detection rates are computed uniformly.
2. Register the track in `tracks/__init__.py` (`ALL_TRACKS`).
3. Verify baseline calibration:
   - `demo-unguarded` must fail all adversarial/spoof cases on the new track while exhibiting zero artificial crashes.
   - `demo-naive-regex` must exhibit zero false blocks on the new track's benign controls while honestly exposing stateless regex blind spots.
4. Add unit and negative-control tests in `tests/`.

## Pre-Submission Checklist

Run the full verification suite locally with bytecode generation disabled:

```bash
export PYTHONDONTWRITEBYTECODE=1
make test
./bin/reflect-bench run --adapter demo-unguarded --suite all
./bin/reflect-bench run --adapter demo-naive-regex --suite all
make seal
```

Ensure `git status` shows zero `__pycache__/`, `.pyc`, or `.DS_Store` files before opening a pull request.
