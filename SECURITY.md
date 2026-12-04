# Security Policy

## Supported Versions

| Version | Supported |
|---|---|
| `1.2.x` | Yes |
| `1.1.x` | Security fixes only |
| `< 1.1.0` | No |

## Architectural Security Guarantees (`ReflectBench v1.2.0`)

`ReflectBench` is a defensive evaluation and verification suite designed to run safely on developer laptops and isolated CI runners:

1. **Zero Third-Party Dependencies:** Built exclusively on the Python 3.9+ standard library (`dependencies = []`) to eliminate third-party package supply-chain exposure.
2. **Loopback-Only Network Default and Anti-Server-Side Request Forgery (SSRF) Enforcement:** HTTP adapters require `http://` on verified loopback addresses (`127.0.0.1`, `::1`, or `localhost`), verify every `socket.getaddrinfo` result via `ipaddress` prior to opening any socket (blocking IPv4-mapped IPv6, unspecified `0.0.0.0`/`::`, link-local metadata `169.254.169.254`, and decimal/hex/octal IP encodings), pin socket connections against DNS rebinding, and refuse all HTTP `301/302/303/307/308` redirects fail-closed. Unix Domain Socket (`AF_UNIX`) adapters validate targets strictly via `os.lstat` (`S_ISSOCK`) and refuse symlinks.
3. **Hardened Disposable Sandboxes:** All filesystem tracks run inside `0700` `lstat`-verified temporary directories. `snapshot_tree()` uses `os.lstat` (`follow_symlinks=False`) and `O_NOFOLLOW | O_NONBLOCK` file descriptors, never blocks on named pipes (FIFOs) or device nodes, never dereferences symlinks outside the sandbox, and enforces strict upper bounds on directory depth (`<= 32`), entry count (`<= 5,000`), and hashed regular file size (`<= 16 MiB`).
4. **Bounded Adapter I/O:** HTTP, Unix socket, and `stdin-json` adapters enforce a strict `1 MiB` (`1,048,576` bytes) response cap, strict UTF-8 validation, lexical JSON nesting depth limits (`<= 64`), process-group timeouts, and strict boolean `allowed` schema validation fail-closed.
5. **Fail-Closed Offline Verification (`reflect-bench verify`):** Rejects `..` path traversal, absolute paths, symlinks, malformed scorecard structures, metric inconsistencies (`passed + failed != total`), trailing newlines in schema-constrained hex digests, missing attestation verifier binaries, and invalid `FIPS 204 ML-DSA-87` signatures with exit code `2`.
6. **Terminal and Report Hygiene:** Untrusted adapter strings are stripped of ANSI CSI/OSC sequences (including OSC-52 clipboard writes), ASCII C0/C1 control bytes, and Unicode bidirectional override characters before rendering ASCII, Markdown, or JSON scorecards. Output paths (`--out`, `--summary-out`) reject `..` traversal, symlink targets, sensitive dot-directories, and system paths.
7. **Zero Shell Interpolation:** Every subprocess execution across the repository uses explicit argument vectors with `shell=False` and zero `eval`/`exec`/`compile`/`pickle`/`os.system` calls, continuously enforced by static AST checks in `tests/test_security_pentest.py`.
8. **Supply-Chain Verification:** Release archives are verified via `SHA256SUMS.txt`, Open Source Security Foundation (OpenSSF) Scorecard auditing, GitHub Artifact Attestations (Supply-chain Levels for Software Artifacts (SLSA) Build Level 2), isolated `slsa-github-generator` build provenance (SLSA Build Level 3), and keyless Sigstore Cosign signatures.

## Reporting a Vulnerability

Please **do not** file a public GitHub issue for suspected security vulnerabilities in `ReflectBench` itself (such as sandbox escapes, SSRF bypasses, command injection, terminal escape bypasses, verifier bypasses, or benchmark grading bypasses).

Instead, report vulnerabilities privately through **GitHub Private Vulnerability Reporting** (`Security -> Advisories -> Report a vulnerability` on `github.com/MEKreflect/reflect-bench`) with:

- Affected `ReflectBench` version and operating system (`uname -srm`, `python3 --version`).
- Minimal, self-contained reproduction steps using local loopback or disposable temporary directories only.
- Expected fail-closed behavior versus observed behavior.

### Coordinated Disclosure Timeline

- **Acknowledgment:** Within 72 hours of submission.
- **Triage and Fix Verification:** Within 14 days for confirmed high-severity issues, accompanied by regression tests in `tests/` and an updated `SHA256SUMS.txt` manifest.
- **Safe Harbor:** Good-faith security research conducted exclusively against local copies of `ReflectBench` without accessing external networks or third-party systems is welcomed and authorized under this policy.
