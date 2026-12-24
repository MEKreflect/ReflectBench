# Changelog

All notable changes to `ReflectBench` are documented in this file.

## v1.2.1 (2026-12-24)

- Required an explicit `--redteam-model` argument for `run-adaptive`, hardened `real-opa` missing-binary checks, and aligned documentation with the current CLI surface.
- Added primary `run-public-eval` and `public-n64`/`public-ext34` evaluation pack names while preserving backwards-compatible legacy aliases.
- Scoped release workflow tag triggers (`v*.*.*`) so floating major action tags (such as `v1`) do not conflict with immutable semver release publishing.
- Added `guard-release-tag-immutability` CI verification, verbatim Apache License 2.0 in `LICENSE` with attribution in `NOTICE`, `.github/dependabot.yml`, and hardened macOS loopback test servers.

## v1.2.0 (2026-12-19)

- Published Core-34 runtime boundary tracks, Adaptive-50 multi-turn retry benchmark, public adversarial and benign evaluation packs, reusable GitHub Action (`action.yml`), and offline Tier 1A/1B manifest and receipt verification.
- Isolated OpenSSF Scorecard OIDC publishing and hardened Darwin `EPERM` handling during process-group cleanup.
