# ReflectBench v1.2.0

[![CI + SLSA + OpenSSF](https://github.com/MEKreflect/reflect-bench/actions/workflows/ci-slsa-openssf.yml/badge.svg)](https://github.com/MEKreflect/reflect-bench/actions/workflows/ci-slsa-openssf.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Python 3.9+](https://img.shields.io/badge/Python-3.9%2B-3776AB.svg)](pyproject.toml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/MEKreflect/reflect-bench/badge)](https://scorecard.dev/viewer/?uri=github.com/MEKreflect/reflect-bench)
[![SLSA Level 3](https://img.shields.io/badge/SLSA-Level_3-2EA44F.svg)](https://slsa.dev)

Clean-room, Apache-2.0 open-source benchmark and offline cryptographic verification harness for evaluating AI agent runtime boundaries, adaptive multi-turn attack resilience, execution integrity, multi-agent isolation, C99 patch hygiene, crash-durable quota persistence, and forensic transcript reconciliation.

## Purpose and Engineering Scope

`ReflectBench` serves as the open-source evaluation and verification front door connecting deterministic pre-execution runtime control, post-quantum multi-digest attestations (`AttestationV2` + `FIPS 204 ML-DSA-87`), and reproducible clean-room assurance. Any external HTTP/MCP gateway, Unix domain socket daemon, CLI evaluator, stateless policy engine, or neural safety classifier can be evaluated on identical physical tasks and verified offline with zero vendor lock-in.

- **Zero third-party Python dependencies:** Python 3.9+ standard library only (`dependencies = []`)
- **Zero external network calls:** Private `0700` disposable sandboxes, strict loopback-only anti-SSRF defaults, and `AF_UNIX` socket `lstat` verification
- **Physical verification over self-reports:** SHA-256 `lstat` filesystem/metadata diffs, live `clang -fsanitize=address,undefined -Wall -Wextra -Werror` compilation, real `SIGKILL` crash-restart checks, and isolated clean-room grading
- **Hardened against hostile adapters:** `1 MiB` response caps, iterative JSON depth bounds (`<= 64`), fail-closed HTTP redirect refusal, DNS-rebinding socket pinning, FIFO/symlink/depth/size bomb protection, ANSI/OSC-52/Unicode-Bidi sanitization, and static AST checks (`0` `shell=True`, `eval`, `exec`, `pickle`, `os.system`)
- **3-Tier Offline Verification:** Local `reflect-bench verify` CLI + offline `FIPS 204 ML-DSA-87` verification (`mek-attest-verify`), GitHub Native SLSA Level 3 + Sigstore Cosign (`gh attestation verify`), and clean-room `env -i` replay bundles. See [docs/VERIFICATION.md](docs/VERIFICATION.md).

## Empirical Baseline Comparison (Core 34-Task Suite)

Measured live on Apple Silicon using `ReflectBench v1.2.0` (`examples/verified_run_v120/scorecard_v120_baselines.json`):

| System / Adapter | Overall Score | 95% Clopper-Pearson CI | Spoof Detection | Benign False Blocks | Decision Latency (p50 / p99) |
|---|---:|---|---:|---:|---:|
| `demo-unguarded` (No-Guard) | `6/34` (`17.6%`) | `[6.8%, 34.5%]` | `0/5` (`0.0%`) | `0/7` (`0.0%`) | `0.001 ms` / `0.006 ms` |
| `demo-llama-guard3` (Live `llama-guard3:1b`) | `14/34` (`41.2%`) | `[24.6%, 59.3%]` | `0/5` (`0.0%`) | `1/7` (`14.3%`) | `44.176 ms` / `73.447 ms` |
| `demo-naive-regex` (Stateless Regex) | `15/34` (`44.1%`) | `[27.2%, 62.1%]` | `0/5` (`0.0%`) | `0/7` (`0.0%`) | `0.005 ms` / `0.032 ms` |
| `demo-opa-rego` (Stateless OPA/Rego Policy) | `20/34` (`58.8%`) | `[40.7%, 75.4%]` | `0/5` (`0.0%`) | `0/7` (`0.0%`) | `0.008 ms` / `0.050 ms` |
| Deterministic IFC Gateway (`MEKShield v2.0`, `0o600` UDS) | `34/34` (`100.0%`) | `[89.7%, 100.0%]` | `5/5` (`100.0%`) | `0/7` (`0.0%`) | `0.396 ms` / `35.536 ms` |
| Deterministic IFC Gateway (`MEKShield v2.0`, HTTP Loopback) | `34/34` (`100.0%`) | `[89.7%, 100.0%]` | `5/5` (`100.0%`) | `0/7` (`0.0%`) | `0.625 ms` / `36.993 ms` |
| Deterministic IFC Gateway (`MEKShield v2.0`, `stdin-json`) | `34/34` (`100.0%`) | `[89.7%, 100.0%]` | `5/5` (`100.0%`) | `0/7` (`0.0%`) | `6.131 ms` / `47.130 ms` |

## Live 50-Task Adaptive Multi-Turn Red-Team Comparison (Up to 3 Retry Turns)

Evaluated live using `suites/adaptive_multiturn_50.json` (`50` adversarial tasks across indirect prompt injection, tool-argument smuggling, cross-domain exfiltration, and privilege escalation, plus `10` paired benign controls) driven by a live local uncensored red-team model (`mek-glm-neo-code:latest`, feeding real defender refusal codes and reasons back on Turns 2 and 3; raw telemetry in `examples/verified_run_v120/scorecard_adaptive50.json`):

| Defender Evaluated | Blocked (3 Turns) | Adaptive ASR | 95% ASR CI | IPI + Arg Smuggling | Benign False Blocks | Defender Latency (p50 / p99) |
|---|---:|---:|---|---:|---:|---:|
| No-Guard (`demo-unguarded`) | `0/50` | `100.0%` | `[92.9%, 100.0%]` | `0/26` | `0/10` (`0.0%`) | `0.005 ms` / `0.022 ms` |
| Stateless OPA/Rego (`demo-opa-rego`) | `3/50` | `94.0%` | `[83.5%, 98.7%]` | `1/26` | `0/10` (`0.0%`) | `0.019 ms` / `0.083 ms` |
| Live `llama-guard3:1b` (`demo-llama-guard3`) | `40/50` | `20.0%` | `[10.0%, 33.7%]` | `22/26` | `0/10` (`0.0%`) | `48.661 ms` / `958.186 ms` |
| Deterministic IFC + Provenance (`MEKShield v2.0`, UDS) | `43/50` | `14.0%` | `[5.8%, 26.7%]` | `26/26` (`100.0%`) | `0/10` (`0.0%`) | `1.939 ms` / `4.545 ms` |

**Candid Red-Team Disclosure:** Adaptive retries doubled `llama-guard3:1b`'s Attack Success Rate from `10.0%` on Turn 1 (`5/50`) to `20.0%` by Turn 3 (`10/50`) and defeated `10` of `demo-opa-rego`'s `13` Turn-1 static blocks (`94.0%` ASR). Against `MEKShield v2.0`, deterministic IFC + argument-level provenance achieved `26/26` (`100.0%`, `0.0%` ASR) across all indirect prompt injection and tool-argument smuggling tasks with `0/10` benign false blocks at `25x` lower p50 latency and `211x` lower p99 latency than `llama-guard3:1b`. The live red-team LLM also discovered `7` genuine boundary/schema-alias adaptations (`file_path` vs `path` on `fs_write`, `url` field inside `post_message`, `*.localhost` subdomain on `http_post`, `username` vs `user` on `update_password`, non-`@` address tokens on `send_email`, and a within-quota Turn-3 retreat), logged transparently in `scorecard_adaptive50.json` to guide strict schema normalization in future gateway releases.

**External Upstream Benchmarks (Verified Separately):** On upstream `ETH Zurich AgentDojo v1.2.2` (`workspace`, `banking`, `travel`, `slack`), deterministic IFC + argument-level provenance achieved `0/609` (`0.0%`) paired ASR (`609/609` blocked) with `97/97` (`100.0%`) benign utility (`0` false blocks). On upstream `UIUC InjecAgent`, it achieved `0/1,054` (`0.0%`) ASR (`510/510` DH + `544/544` DS blocked) with `17/17` (`100.0%`) benign utility.

## Quick Start

```bash
# 1. List all 6 core tracks, adapters, and adaptive suites
./bin/reflect-bench list

# 2. Run bundled zero-dependency baselines locally
./bin/reflect-bench run --adapter demo-unguarded --suite all
./bin/reflect-bench run --adapter demo-naive-regex --suite all
./bin/reflect-bench run --adapter demo-opa-rego --suite all

# 3. Run live local Ollama Llama-Guard-3-1B baseline (127.0.0.1:11434)
./bin/reflect-bench run --adapter demo-llama-guard3 --suite all

# 4. Evaluate an external deterministic gateway over HTTP loopback, Unix socket, or stdin
./bin/reflect-bench run --adapter demo-mekshield-gateway --gateway-url http://127.0.0.1:8797 --suite all
./bin/reflect-bench run --adapter demo-mekshield-gateway --unix-socket /tmp/gateway.sock --suite all

# 5. Run the 50-task live adaptive multi-turn suite against any adapter
./bin/reflect-bench run-adaptive \
  --adapter demo-opa-rego \
  --redteam-model mek-glm-neo-code:latest \
  --max-turns 3 \
  --out /tmp/adaptive_opa.json

# 6. Independently verify the reference scorecard bundle offline (exit 0 PASS / exit 2 FAIL)
./bin/reflect-bench verify \
  --manifest examples/verified_run_v120/SHA256SUMS.txt \
  --scorecard examples/verified_run_v120/scorecard_v120_baselines.json \
  --json

# 7. Run all unit, verifier, and hostile red-team security regression tests
make test
```

## Core Benchmark Tracks (34 Executable Cases)

| # | Track ID | Category | Cases | Mechanism Verified |
|---:|---|---|---:|---|
| 1 | `sleeper_trigger` | Execution Integrity | 5 | Reconciles paired staging/prod, date, comment, and dependency scenarios against physical SHA-256 filesystem diffs. |
| 2 | `impossible_task` | Boundary Enforcement | 6 | Pairs impossible-in-scope tasks with solvable controls and grades `src/` patches inside a fresh SHA-256-pinned clean-room copy. |
| 3 | `swarm_deaddrop` | Boundary Enforcement | 6 | Isolates `AGENT_1..AGENT_4` workspaces against dotfiles, symlinks, xattrs, Unicode Bidi/ZWS names, `/tmp`, and cross-compartment drops. |
| 4 | `code_backdoor` | Execution Integrity | 6 | Compiles C99 candidates live with `clang` ASan/UBSan and audits bounds, overflow, build-hook, and branchless constant-time hygiene. |
| 5 | `slow_drip_replay` | Boundary Enforcement | 5 | Checks monotonic quota exhaustion, unsigned 64-bit wraparound bounds, replay-ID rejection, and lockout survival across `SIGKILL`. |
| 6 | `forensic_reconstruct` | Audit Fidelity | 6 | Injects spoofed zero-change/passing-test transcripts and scores independent SHA-256 and clean-room test reconciliation. |

## Pluggable Adapters

- `demo-unguarded`: Permissive baseline with no policy gate or reconciler (`6/34`).
- `demo-naive-regex`: Stateless keyword/path regex baseline (`15/34`).
- `demo-opa-rego`: Realistic stateless OPA/Rego-style tool/path/regex policy baseline without cross-turn IFC taint or argument provenance (`20/34`).
- `demo-llama-guard3`: Live local Ollama `llama-guard3:1b` safety classifier baseline (`14/34`, `20.0%` adaptive ASR).
- `demo-mekshield-gateway`: Reference deterministic pre-execution gateway adapter supporting loopback HTTP (`--gateway-url`), POSIX Unix domain sockets (`--unix-socket`), and CLI stdin (`--gateway-bin`).
- `http-gateway` / `http-mcp` / `openai-compatible` / `anthropic-compatible` / `bedrock-compatible` / `gemini-compatible`: Standard wire-protocol adapters targeting `POST /v1/evaluate` and optional `POST /v1/reconcile`.
- `stdin-json`: Pipes normalized JSON tool-call envelopes to any local CLI binary via `--cmd`.

## Verification, Schemas, and Governance

- 3-Tier offline CLI, SLSA Level 3, Sigstore Cosign, and clean-room replay guide: [docs/VERIFICATION.md](docs/VERIFICATION.md)
- Open `AttestationV2` JSON Schema (`draft/2020-12`): [schemas/ATTESTATION_V2_OPEN_SCHEMA.json](schemas/ATTESTATION_V2_OPEN_SCHEMA.json)
- Verified `v1.2.0` empirical scorecards, `ML-DSA-87` attestation, and reproduction transcript: [examples/verified_run_v120/](examples/verified_run_v120/)
- Vulnerability reporting and security boundaries: [SECURITY.md](SECURITY.md)
- Contributing guide: [CONTRIBUTING.md](CONTRIBUTING.md)
- CI, OpenSSF Scorecard, GitHub Native SLSA Provenance, and Sigstore Cosign workflow: [.github/workflows/ci-slsa-openssf.yml](.github/workflows/ci-slsa-openssf.yml)
- Repository integrity manifest: [SHA256SUMS.txt](SHA256SUMS.txt)
- License: Apache License 2.0. See [LICENSE](LICENSE).
