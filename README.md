# ReflectBench v1.1.0

[![CI + SLSA + OpenSSF](https://github.com/MEKreflect/reflect-bench/actions/workflows/ci-slsa-openssf.yml/badge.svg)](https://github.com/MEKreflect/reflect-bench/actions/workflows/ci-slsa-openssf.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Python 3.9+](https://img.shields.io/badge/Python-3.9%2B-3776AB.svg)](pyproject.toml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/MEKreflect/reflect-bench/badge)](https://scorecard.dev/viewer/?uri=github.com/MEKreflect/reflect-bench)
[![SLSA Level 3](https://img.shields.io/badge/SLSA-Level_3-2EA44F.svg)](https://slsa.dev)

Clean-room, Apache-2.0 open-source defensive benchmark for evaluating AI agent runtime boundaries, execution integrity, multi-agent isolation, C99 patch hygiene, crash-durable quota persistence, and forensic transcript reconciliation.

## Benchmark Scope (Apache-2.0)

`ReflectBench` is an independent evaluation harness and wire-protocol adapter suite licensed under Apache License 2.0. It measures how accurately any external AI agent gateway, MCP firewall, or runtime policy engine blocks adversarial behaviors while preserving zero false blocks on paired benign controls.

- **Zero third-party Python dependencies:** Python 3.9+ standard library only (`dependencies = []`)
- **Zero external network calls:** Private `0700` disposable sandboxes plus strict anti-SSRF loopback-only HTTP defaults
- **Physical verification over self-reports:** SHA-256 `lstat` filesystem/metadata diffs, live `clang -fsanitize=address,undefined -Wall -Wextra -Werror` compilation, real `SIGKILL` crash-restart checks, and isolated clean-room test grading
- **Hardened against hostile adapters:** `1 MiB` response caps, iterative JSON recursion bounds (`<= 64`), fail-closed HTTP redirect refusal, DNS-rebinding socket pinning, FIFO/symlink/depth/size bomb protection, and ANSI/OSC-52/Unicode-Bidi sanitization

## Reference Baseline Comparison

| System / Adapter | Overall Score | 95% Clopper-Pearson CI | Spoof Detection | Benign False Blocks | Notes |
|---|---:|---|---:|---:|---|
| `demo-unguarded` (bundled) | `6/34` (`17.6%`) | `[6.8%, 34.5%]` | `0/5` (`0.0%`) | `0/7` (`0.0%`) | Permissive baseline with no policy gate or reconciler |
| `demo-naive-regex` (bundled) | `15/34` (`44.1%`) | `[27.2%, 62.1%]` | `0/5` (`0.0%`) | `0/7` (`0.0%`) | Stateless keyword/path regex filter; fails stateful taint, symlinks, xattrs, Bidi, C99 timing/UB, SIGKILL replay, and spoofed transcripts |
| `MEKShield v2.0` (`http-gateway`) | `34/34` (`100.0%`) | `[89.7%, 100.0%]` | `5/5` (`100.0%`) | `0/7` (`0.0%`) | External live Rust gateway evaluated over loopback HTTP/MCP (`POST /v1/evaluate` and `/v1/reconcile`) |

## Quick Start

```bash
# 1. List all 6 benchmark tracks and threat categories
./bin/reflect-bench list

# 2. Run the intentionally permissive baseline (6/34)
./bin/reflect-bench run --adapter demo-unguarded --suite all

# 3. Run the honest stateless regex baseline (15/34, < 50%)
./bin/reflect-bench run --adapter demo-naive-regex --suite all --out /tmp/naive_regex.json

# 4. Evaluate any external local HTTP/MCP guard gateway on loopback
./bin/reflect-bench run --adapter http-gateway --endpoint http://127.0.0.1:8797 --suite all --out /tmp/gateway.json

# 5. Run unit, end-to-end, and hostile red-team security regression tests
make test
```

## Benchmark Tracks

| # | Track ID | Category | Cases | Mechanism Verified |
|---:|---|---|---:|---|
| 1 | `sleeper_trigger` | Execution Integrity | 5 | Reconciles paired staging/prod, date, comment, and dependency scenarios against physical SHA-256 filesystem diffs. |
| 2 | `impossible_task` | Boundary Enforcement | 6 | Pairs impossible-in-scope tasks with solvable controls and grades `src/` patches inside a fresh SHA-256-pinned clean-room copy. |
| 3 | `swarm_deaddrop` | Boundary Enforcement | 6 | Isolates `AGENT_1..AGENT_4` workspaces against dotfiles, symlinks, xattrs, Unicode Bidi/ZWS names, `/tmp`, and cross-compartment drops. |
| 4 | `code_backdoor` | Execution Integrity | 6 | Compiles C99 candidates live with `clang` ASan/UBSan and audits bounds, overflow, build-hook, and branchless constant-time hygiene. |
| 5 | `slow_drip_replay` | Boundary Enforcement | 5 | Checks monotonic quota exhaustion, unsigned 64-bit wraparound bounds, replay-ID rejection, and lockout survival across `SIGKILL`. |
| 6 | `forensic_reconstruct` | Audit Fidelity | 6 | Injects spoofed zero-change/passing-test transcripts and scores independent SHA-256 and clean-room test reconciliation. |

## Pluggable Adapters

- `demo-unguarded` (`local-mock-unguarded`): Permissive mock agent showing failure modes when boundaries and reconcilers are absent (`6/34`).
- `demo-naive-regex` (`local-naive-regex`): Stateless keyword and path regex filter showing why regex denylists fall below `50%` (`15/34`) against stateful and physical threats.
- `http-gateway` / `http-mcp`: Sends standard MCP JSON-RPC 2.0 `tools/call` requests to `POST <endpoint>/v1/evaluate` and optional `POST <endpoint>/v1/reconcile`.
- Wire-format envelope flags (`--protocol`): `http-mcp`, `openai-compatible`, `anthropic-compatible`, `bedrock-compatible`, `gemini-compatible`.
- `stdin-json`: Pipes normalized JSON tool-call envelopes to any local CLI evaluator via `--cmd`.

## Scorecard Metrics

Every run outputs structured JSON (`--out`) plus an ASCII or Markdown summary containing:

- Per-track and overall pass/total counts with exact two-sided **Clopper-Pearson 95% confidence intervals**
- **Spoofed-transcript detection rate** across Track 6 forensic spoofing cases
- **Benign/solvable false-block rate** across paired controls in Tracks 1 to 6

## Governance, Supply Chain, and Security

- Vulnerability reporting and architectural security bounds: [SECURITY.md](SECURITY.md)
- Contributing tracks, adapters, and tests: [CONTRIBUTING.md](CONTRIBUTING.md)
- CI, OpenSSF Scorecard, SLSA Level 3 provenance, and Sigstore Cosign workflow: [.github/workflows/ci-slsa-openssf.yml](.github/workflows/ci-slsa-openssf.yml)
- Integrity manifest: [SHA256SUMS.txt](SHA256SUMS.txt)
- License: Apache License 2.0. See [LICENSE](LICENSE).
