# Independent Verification Architecture (3-Tier Model)

`ReflectBench v1.2.0` verifies benchmark scorecards, release archives, and post-quantum execution receipts through three layered, independently auditable verification tiers. Every tier runs locally inside the auditor's own shell against pinned, inspectable tooling with zero vendor-hosted browser widgets.

## Tier 1: Offline CLI Verification (`reflect-bench verify` + `mek-attest-verify`)

Tier 1 validates repository/bundle integrity, scorecard mathematical invariants, JSON schema conformance, payload digest binding, and offline NIST FIPS 204 `ML-DSA-87` post-quantum signatures with zero network access.

```bash
# 1. Verify SHA256SUMS manifest and scorecard internal metric consistency (stdlib Python only)
./bin/reflect-bench verify \
  --manifest examples/verified_run_v120/SHA256SUMS.txt \
  --scorecard examples/verified_run_v120/scorecard_v120_baselines.json \
  --json

# 2. Verify manifest, scorecard, AttestationV2 JSON schema, payload SHA-256 binding,
#    and offline FIPS 204 ML-DSA-87 signature via mek-attest-verify
./bin/reflect-bench verify \
  --manifest examples/verified_run_v120/SHA256SUMS.txt \
  --scorecard examples/verified_run_v120/scorecard_v120_baselines.json \
  --attestation examples/verified_run_v120/attestation_v2.json \
  --attest-verifier "$(command -v mek-attest-verify)" \
  --expected-pk-sha256 "<published_signer_pk_sha256>" \
  --json
```

### Deterministic Exit Codes and Machine-Readable Contract

| Exit Code | Meaning | Behavior |
|---:|---|---|
| `0` | **VERIFIED PASS** | Every file in `SHA256SUMS.txt` matched its SHA-256 digest without symlinks or traversal, scorecard metric invariants (`passed + failed == total`, track sums, score bounds) held, and (when supplied) the `AttestationV2` JSON passed `schemas/ATTESTATION_V2_OPEN_SCHEMA.json`, payload binding, and `mek-attest-verify` FIPS 204 `ML-DSA-87` signature verification. |
| `2` | **FAIL CLOSED** | Triggered on any 1-bit scorecard tamper, 1-bit manifest tamper, missing or unlisted file, `..` traversal or symlink path, schema violation (`additionalProperties: false`), digest mismatch, missing `mek-attest-verify` binary, or invalid `ML-DSA-87` signature. |

The open attestation contract is defined in [schemas/ATTESTATION_V2_OPEN_SCHEMA.json](../schemas/ATTESTATION_V2_OPEN_SCHEMA.json) (`$id: https://mekreflect.com/schemas/attestation-v2.schema.json`) and binds five domain-separated SHA-256 digests under `FIPS-204-ML-DSA-87`:

1. `authorized_permit_sha256`
2. `executed_artifact_sha256`
3. `immutable_test_suite_sha256`
4. `state_transition_sha256`
5. `clean_room_grader_sha256`

`reflect-bench verify` never mocks or bypasses signature checks: if `--attestation` is passed and `mek-attest-verify` is unavailable or returns non-zero, verification fails closed with exit code `2`.

## Tier 2: GitHub Native SLSA Level 3 Provenance, Sigstore Cosign, and OpenSSF Scorecard

Release archives produced by [.github/workflows/ci-slsa-openssf.yml](../.github/workflows/ci-slsa-openssf.yml) anchor build provenance outside any vendor-controlled server via GitHub OIDC identities, immutable Rekor transparency logs, and GitHub-hosted runners (`--deny-self-hosted-runners`).

```bash
# Verify GitHub Native SLSA Build Provenance (exact pinned repo, workflow, tag, and OIDC issuer)
gh attestation verify dist/reflect-bench-1.2.0.tar.gz \
  --repo "MEKreflect/reflect-bench" \
  --signer-workflow "MEKreflect/reflect-bench/.github/workflows/ci-slsa-openssf.yml" \
  --source-ref "refs/tags/v1.2.0" \
  --cert-oidc-issuer "https://token.actions.githubusercontent.com" \
  --deny-self-hosted-runners \
  --predicate-type "https://slsa.dev/provenance/v1" \
  --format json

# Cross-verify keyless Sigstore Cosign bundle against Rekor transparency log
cosign verify-blob dist/reflect-bench-1.2.0.tar.gz \
  --bundle dist/reflect-bench-1.2.0.tar.gz.sigstore.json \
  --certificate-identity-regexp "^https://github\\.com/MEKreflect/reflect-bench/\\.github/workflows/ci-slsa-openssf\\.yml@refs/tags/v1\\.2\\.0$" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com"

# Air-gapped enterprise verification preparation
gh attestation download dist/reflect-bench-1.2.0.tar.gz --repo "MEKreflect/reflect-bench"
gh attestation trusted-root > trusted_root.jsonl
gh attestation verify dist/reflect-bench-1.2.0.tar.gz \
  --bundle *.jsonl \
  --custom-trusted-root trusted_root.jsonl \
  --repo "MEKreflect/reflect-bench" \
  --signer-workflow "MEKreflect/reflect-bench/.github/workflows/ci-slsa-openssf.yml" \
  --cert-oidc-issuer "https://token.actions.githubusercontent.com" \
  --deny-self-hosted-runners
```

Repository supply-chain posture is continuously audited via `ossf/scorecard-action` and published as SARIF to GitHub Code Scanning.

## Tier 3: Independent Clean-Room Replay (`env -i` + `SHA256SUMS.txt`)

Every verified release bundle under [examples/verified_run_v120/](../examples/verified_run_v120/) includes `SHA256SUMS.txt`, raw empirical scorecards, an `AttestationV2` receipt, and a reproducible [REPRODUCE.txt](../examples/verified_run_v120/REPRODUCE.txt) transcript runnable inside a minimal clean environment:

```bash
# 1. Verify raw file hashes with standard OS tools
(cd examples/verified_run_v120 && shasum -a 256 -c SHA256SUMS.txt)

# 2. Run unit, verifier, and red-team pentest regression suites in an isolated environment
env -i PATH=/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin PYTHONDONTWRITEBYTECODE=1 \
  python3 -I -B -m unittest discover -s tests -p "test_*.py" -v

# 3. Verify reference bundle positive control (must exit 0)
env -i PATH=/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin PYTHONDONTWRITEBYTECODE=1 \
  ./bin/reflect-bench verify \
    --manifest examples/verified_run_v120/SHA256SUMS.txt \
    --scorecard examples/verified_run_v120/scorecard_v120_baselines.json

# 4. Run live baselines locally and compare against reference scorecards
./bin/reflect-bench run --adapter demo-unguarded --suite all
./bin/reflect-bench run --adapter demo-naive-regex --suite all
./bin/reflect-bench run --adapter demo-opa-rego --suite all
```

## Why Browser-Side JavaScript Cryptographic Verifiers Are Excluded by Design

Browser-embedded verification widgets (where a web page fetches JavaScript verification code, a public key, a signature, and a JSON payload from the same HTTP origin and displays a green badge on click) are architecturally circular and excluded from `ReflectBench` by design:

1. **Circular Trust Boundary:** Delivering the verifier script, public verification key, and signed claim over the same untrusted web origin proves nothing cryptographically. Any compromise of the web server, CDN, or TLS edge can swap the payload, public key, and verification script together.
2. **Algorithmic Mismatch:** Standard browser `SubtleCrypto` lacks native `FIPS 204 ML-DSA-87`, forcing browser widgets either to fall back to classical algorithms or ship unverified WebAssembly blobs over the same origin.
3. **Unverifiable Prose vs. Reproducible Artifacts:** Signing static marketing text inside a browser script cannot prove that a benchmark actually ran. Independent verification requires executing pinned local tools (`reflect-bench verify`, `mek-attest-verify`, `gh attestation verify`, `cosign`, `sha256sum`) inside the auditor's own trust boundary over downloadable, replayable artifacts.
