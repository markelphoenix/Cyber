# Security Policy

## Scope and proof-of-concept notice

This repository contains the **AegisMesh v2** architecture suite (**Track A**) and a **proof-of-concept** Rust workspace (**Track B**, `poc/`). It is provided **"AS IS"** with **no warranty, no guarantee, and no liability** (see [LICENSE](LICENSE)).

Please review these documented POC boundaries before reporting an issue or deploying anything derived from this code:

- **Not FIPS 140-3 validated:** The default `poc/` workspace uses pure-Rust cryptography (`sha2`, `ed25519-dalek`, `p256`, `fips204`) for portable cross-OS builds. Regulated `FIPS 140-3` deployments must swap to `AWS-LC-FIPS v4.0` per [ADR 0009](docs/adr/0009-rust-implementation-and-fips-140-3.md).
- **Single-box console demo mode:** `aegisctl serve-ui` is intended strictly for single-user local loopback evaluation (`127.0.0.1`). It stores demo signing keys in plaintext JSON under `<state-dir>/signer_keys.json` and auto-signs loopback demo WebAuthn assertions when `webauthn_assertion` is omitted. Do **not** expose `serve-ui` directly to untrusted networks.
- **Process-local replay cache:** The RFC 9449 DPoP `jti` replay cache in `aegis-mcpd` is in-memory and per-process; multi-replica production deployments require shared replay storage.
- **Third-party dependencies:** Upstream crates and optional container images remain governed by their own maintainers, security advisories, and licenses (`poc/deny.toml` and [ADR 0001](docs/adr/0001-licensing-boundary.md)).

## Reporting a vulnerability

If you discover a security vulnerability in original code inside this repository, please report it privately rather than opening a public issue:

1. Use GitHub **Private Vulnerability Reporting** on this repository (`Security` tab -> `Report a vulnerability`, or open a draft advisory at `https://github.com/markelphoenix/Cyber/security/advisories/new`).
2. Include a clear description, affected file paths or commit SHA, reproduction steps, and impact assessment.

Reports are reviewed on a best-effort basis with no SLA or bug bounty obligation.
