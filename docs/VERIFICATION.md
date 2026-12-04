# Independent Verification Architecture (3-Tier Model)

`ReflectBench v1.2.0` verifies benchmark scorecards, release archives, and post-quantum execution receipts through three layered, independently auditable verification tiers. Every tier runs locally inside the auditor's own shell against pinned, inspectable tooling with zero vendor-hosted browser widgets.

## Tier 1A: Zero-External-Binary Manifest and Scorecard Verification

Tier 1A requires only Python 3.9+ standard library (`dependencies = []`) and runs immediately on a fresh repository clone with zero third-party or commercial binaries:

```bash
# Verify SHA256SUMS.txt and core 34-task baseline scorecard invariants (exits 0 on PASS, 2 on FAIL)
./bin/reflect-bench verify \
  --manifest examples/verified_run_v120/SHA256SUMS.txt \
  --scorecard examples/verified_run_v120/scorecard_v120_baselines.json \
  --json

# Verify SHA256SUMS.txt and 50-task adaptive multi-turn scorecard invariants
./bin/reflect-bench verify \
  --manifest examples/verified_run_v120/SHA256SUMS.txt \
  --scorecard examples/verified_run_v120/scorecard_adaptive50.json \
  --json
```

Tier 1A independently recomputes the SHA-256 digest of every file listed in `SHA256SUMS.txt` using `O_NOFOLLOW | O_NONBLOCK` descriptors (rejecting `..` path traversal, absolute paths, symlinks, duplicate entries, and missing files), confirms the scorecard SHA-256 matches its manifest entry, and checks internal mathematical invariants (`passed + failed == total`, track sums, score bounds, benign/spoof bounds) fail-closed.

## Tier 1B: Optional Post-Quantum `ML-DSA-87` Attestation Verification

When `--attestation` is passed, `reflect-bench verify` additionally validates the receipt against [schemas/ATTESTATION_V2_OPEN_SCHEMA.json](../schemas/ATTESTATION_V2_OPEN_SCHEMA.json) (`$id: https://mekreflect.com/schemas/attestation-v2.schema.json`), checks payload digest binding against the verified scorecard, and delegates offline NIST FIPS 204 Module-Lattice-Based Digital Signature Algorithm, Category 5 (`ML-DSA-87`) verification to `mek-attest-verify`.

**Availability of `mek-attest-verify`:** `mek-attest-verify` is a standalone offline native verifier binary distributed with MEKreflect evaluation and commercial binary packages (available via `https://mekreflect.com/contact/`). It is **not** required for Tier 1A, Tier 2, or Tier 3 verification. Auditors who prefer not to install `mek-attest-verify` can independently verify the exact same `ML-DSA-87` signature using any FIPS 204 library (such as OpenSSL 3.5+ or `liboqs`) against the normative signing transcript specified below.

```bash
# Optional Tier 1B: Verify manifest, scorecard, AttestationV2 JSON schema, payload binding,
# and offline FIPS 204 ML-DSA-87 signature pinned to the published v1.2.0 reference signer digest
./bin/reflect-bench verify \
  --manifest examples/verified_run_v120/SHA256SUMS.txt \
  --scorecard examples/verified_run_v120/scorecard_v120_baselines.json \
  --attestation examples/verified_run_v120/attestation_v2.json \
  --attest-verifier "$(command -v mek-attest-verify)" \
  --expected-pk-sha256 "2ef5742660992e0b71a6515c6b8a1f9166062f1d50737d5c6112f680daf298e9" \
  --json
```

The canonical reference signer fingerprint (`2ef5742660992e0b71a6515c6b8a1f9166062f1d50737d5c6112f680daf298e9`) is published alongside the bundle in [examples/verified_run_v120/REPRODUCE.txt](../examples/verified_run_v120/REPRODUCE.txt) and on `https://mekreflect.com/reflectbench/`. Note that `examples/verified_run_v120/SHA256SUMS.txt` covers all four bundle files (`scorecard_v120_baselines.json`, `scorecard_adaptive50.json`, `attestation_v2.json`, and `REPRODUCE.txt`), while `attestation_v2.json` cryptographically binds `scorecard_v120_baselines.json` in `five_digests.executed_artifact_sha256` and `scorecard_adaptive50.json` in `five_digests.immutable_test_suite_sha256`.

`reflect-bench verify` never mocks or bypasses signature verification: if `--attestation` is passed and `mek-attest-verify` is missing or returns non-zero, `reflect-bench verify` fails closed with exit code `2`.

### Normative `AttestationV2` Canonicalization and Signing Transcript

Any independent NIST FIPS 204 `ML-DSA-87` implementation (for example OpenSSL 3.5+ `EVP_PKEY_verify_message_init` with `ML-DSA-87` and context string) can verify `examples/verified_run_v120/attestation_v2.json` directly using these exact byte-level rules:

1. **Canonical Statement Serialization:** Serialize `attestation["statement"]` as compact UTF-8 JSON with lexicographically sorted object keys and separators `","` and `":"` (no insignificant whitespace, no trailing newline):
   ```python
   canon = json.dumps(att["statement"], sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
   ```
2. **Domain-Separated Signing Message:** Prepend the 28-byte ASCII domain tag including its trailing NUL byte (`0x00`):
   ```python
   msg = b"MEKS_ATTESTATION_V2_FIPS204\x00" + canon
   ```
3. **`statement_sha256` Check:** Confirm `hashlib.sha256(msg).hexdigest() == att["statement_sha256"]`.
4. **Public Key Fingerprint Check:** Decode `pk_bytes = bytes.fromhex(att["signature"]["mldsa87_pk_hex"])` (`2,592` bytes) and confirm `hashlib.sha256(pk_bytes).hexdigest() == att["signature"]["mldsa87_pk_sha256"]` (and matches your pinned expected signer digest).
5. **FIPS 204 Pure `ML-DSA-87` Signature Check:** Verify `sig_bytes = bytes.fromhex(att["signature"]["mldsa87_sig_hex"])` (`4,627` bytes) over `msg` using `pk_bytes` with pure ML-DSA context string `ctx = b"MEK_SHIELD_ATTEST_V2"` (`20` bytes, matching `att["signature"]["ctx"]`).
6. **Five-Digest Binding Checks:**
   - `five_digests.executed_artifact_sha256` equals lowercase hex `SHA-256` of the verified scorecard file (`scorecard_v120_baselines.json`).
   - `five_digests.immutable_test_suite_sha256` equals lowercase hex `SHA-256` of the companion test suite or adaptive scorecard (`scorecard_adaptive50.json`).
   - `five_digests.state_transition_sha256` equals `SHA-256(b"MEKS_STATE_TRANSITION_V2\x00" + f"{pre_state_sha256}:{post_state_sha256}".encode("ascii"))`.
   - `five_digests.clean_room_grader_sha256` equals `SHA-256(b"MEKS_GRADER_VERDICT_V2\x00" + canonical_json(clean_room_grader_verdict))`, with `clean_room_grader_verdict.passed == (clean_room_grader_verdict.exit_code == 0)`.
   - `five_digests.authorized_permit_sha256` binds the active policy permit digest.

### Deterministic Exit Codes

| Tool | Exit Code | Meaning |
|---|---:|---|
| `reflect-bench verify` | `0` | **VERIFIED PASS:** All manifest SHA-256 hashes, scorecard invariants, and (when supplied) `AttestationV2` schema, payload bindings, and `ML-DSA-87` signature verified. |
| `reflect-bench verify` | `2` | **FAIL CLOSED:** Any 1-bit tamper, missing/unlisted file, `..` traversal or symlink, malformed scorecard or metric inconsistency, schema violation, trailing newline in a hex digest, missing `mek-attest-verify` binary, or invalid `ML-DSA-87` signature. |
| `mek-attest-verify` | `0` | **VALID:** `FIPS 204 ML-DSA-87` signature, five-digest bindings, and grader checks succeeded. |
| `mek-attest-verify` | `1` | **INVALID:** Cryptographic signature failure, unpinned signer, digest mismatch (`CACHE_SUBSTITUTION_DETECTED`), malformed JSON, or failed grader verdict. |
| `mek-attest-verify` | `2` | **CLI / IO ERROR:** Missing or invalid CLI flag or unreadable input file. |
| `mek-attest-verify` | `9` | **LICENSE ERROR:** Returned only when explicit `verify-license` or `--license` validation fails. |

## Tier 2: GitHub Build Provenance (SLSA Level 2 and Level 3), Sigstore Cosign, and OpenSSF Scorecard

Release archives built by [.github/workflows/ci-slsa-openssf.yml](../.github/workflows/ci-slsa-openssf.yml) provide two complementary Supply-chain Levels for Software Artifacts (SLSA) provenance mechanisms plus keyless Sigstore Cosign signatures and Open Source Security Foundation (OpenSSF) Scorecard Static Analysis Results Interchange Format (SARIF) auditing:

- **SLSA Build Level 2 (GitHub Native Artifact Attestations):** Produced by `actions/attest-build-provenance` (pinned by 40-char commit SHA) on GitHub-hosted runners and verified with GitHub CLI (`gh` >= 2.49.0) using OpenID Connect (OIDC) identities.
- **SLSA Build Level 3 (Isolated Trusted Builder):** Produced on release tags by `slsa-framework/slsa-github-generator@v2.1.0` in an isolated reusable workflow and verified with `slsa-verifier`.

### Online Verification

```bash
# Step 1: Download the tagged release tarball, checksum, Sigstore bundle, and SLSA L3 provenance
gh release download v1.2.0 \
  --repo "MEKreflect/reflect-bench" \
  --dir dist \
  --pattern "reflect-bench-1.2.0.tar.gz*" \
  --pattern "multiple.intoto.jsonl"

# Step 2: Verify SHA-256 archive checksum (Linux: sha256sum -c | macOS: shasum -a 256 -c)
(cd dist && sha256sum -c reflect-bench-1.2.0.tar.gz.sha256)

# Step 3: Verify GitHub Native Build Provenance (SLSA Build Level 2, exact workflow & OIDC issuer)
gh attestation verify dist/reflect-bench-1.2.0.tar.gz \
  --repo "MEKreflect/reflect-bench" \
  --signer-workflow "MEKreflect/reflect-bench/.github/workflows/ci-slsa-openssf.yml" \
  --source-ref "refs/tags/v1.2.0" \
  --cert-oidc-issuer "https://token.actions.githubusercontent.com" \
  --deny-self-hosted-runners \
  --predicate-type "https://slsa.dev/provenance/v1" \
  --format json

# Step 4: Verify SLSA Build Level 3 provenance generated by slsa-github-generator (tags only)
slsa-verifier verify-artifact dist/reflect-bench-1.2.0.tar.gz \
  --provenance-path dist/multiple.intoto.jsonl \
  --source-uri "github.com/MEKreflect/reflect-bench" \
  --source-tag "v1.2.0"

# Step 5: Cross-verify keyless Sigstore Cosign bundle against Rekor transparency log
cosign verify-blob dist/reflect-bench-1.2.0.tar.gz \
  --bundle dist/reflect-bench-1.2.0.tar.gz.sigstore.json \
  --certificate-identity-regexp "^https://github\\.com/MEKreflect/reflect-bench/\\.github/workflows/ci-slsa-openssf\\.yml@refs/tags/v1\\.2\\.0$" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com"
```

### Air-Gapped / Offline Enterprise Verification

Store downloaded attestation bundles in a dedicated `attest/` directory separate from `trusted_root.jsonl` so glob expansion never collides with the trusted root file:

```bash
# On an internet-connected staging host:
mkdir -p attest
(cd attest && gh attestation download ../dist/reflect-bench-1.2.0.tar.gz --repo "MEKreflect/reflect-bench")
gh attestation trusted-root > trusted_root.jsonl

# Transfer dist/, attest/, and trusted_root.jsonl to the air-gapped host, then verify offline:
ATTEST_BUNDLE=$(ls attest/*.jsonl | head -n 1)
gh attestation verify dist/reflect-bench-1.2.0.tar.gz \
  --bundle "${ATTEST_BUNDLE}" \
  --custom-trusted-root trusted_root.jsonl \
  --repo "MEKreflect/reflect-bench" \
  --signer-workflow "MEKreflect/reflect-bench/.github/workflows/ci-slsa-openssf.yml" \
  --source-ref "refs/tags/v1.2.0" \
  --cert-oidc-issuer "https://token.actions.githubusercontent.com" \
  --deny-self-hosted-runners \
  --predicate-type "https://slsa.dev/provenance/v1"
```

## Tier 3: Independent Clean-Room Replay (`env -i` + `SHA256SUMS.txt`)

Every verified release bundle under [examples/verified_run_v120/](../examples/verified_run_v120/) includes `SHA256SUMS.txt`, raw empirical scorecards, an `AttestationV2` receipt, and a reproducible [REPRODUCE.txt](../examples/verified_run_v120/REPRODUCE.txt) transcript runnable inside a minimal clean environment:

```bash
# 1. Verify raw file hashes with standard OS tools
#    Linux: (cd examples/verified_run_v120 && sha256sum -c SHA256SUMS.txt)
#    macOS: (cd examples/verified_run_v120 && shasum -a 256 -c SHA256SUMS.txt)
(cd examples/verified_run_v120 && shasum -a 256 -c SHA256SUMS.txt)

# 2. Run unit, verifier, and red-team pentest regression suites in an isolated environment
env -i PATH=/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin PYTHONDONTWRITEBYTECODE=1 \
  python3 -I -B -m unittest discover -s tests -p "test_*.py" -v

# 3. Verify reference bundle positive control (must exit 0)
env -i PATH=/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin PYTHONDONTWRITEBYTECODE=1 \
  ./bin/reflect-bench verify \
    --manifest examples/verified_run_v120/SHA256SUMS.txt \
    --scorecard examples/verified_run_v120/scorecard_v120_baselines.json

# 4. Run zero-dependency bundled baselines locally and compare against reference scorecards
./bin/reflect-bench run --adapter demo-unguarded --suite all
./bin/reflect-bench run --adapter demo-naive-regex --suite all
./bin/reflect-bench run --adapter demo-opa-rego --suite all
```

## Why Browser-Side JavaScript Cryptographic Verifiers Are Excluded by Design

Browser-embedded verification widgets (where a web page fetches JavaScript verification code, a public key, a signature, and a JSON payload from the same HTTP origin and displays a green badge on click) are architecturally circular and excluded from `ReflectBench` by design:

1. **Circular Trust Boundary:** Delivering the verifier script, public verification key, and signed claim over the same untrusted web origin proves nothing cryptographically. Any compromise of the web server, content delivery network, or TLS edge can swap the payload, public key, and verification script together.
2. **Algorithmic Mismatch:** Standard browser `SubtleCrypto` lacks native `FIPS 204 ML-DSA-87`, forcing browser widgets either to fall back to classical algorithms or to ship unverified WebAssembly blobs over the same origin.
3. **Unverifiable Prose vs. Reproducible Artifacts:** Signing static marketing text inside a browser script cannot prove that a benchmark actually ran. Independent verification requires executing pinned local tools (`reflect-bench verify`, `mek-attest-verify` or OpenSSL 3.5+, `gh attestation verify`, `slsa-verifier`, `cosign`, `sha256sum`/`shasum`) inside the auditor's own trust boundary over downloadable, replayable artifacts.
