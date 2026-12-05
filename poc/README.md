# AegisMesh v2 Track B Proof of Concept (`poc/`)

Rust-first Cargo workspace (**Edition `2024`**, pinned **MSRV `1.98.0`**, `#![forbid(unsafe_code)]` across every crate) implementing the AegisMesh v2 architecture across [ADRs 0001–0010](../docs/adr/0009-rust-implementation-and-fips-140-3.md).

## Workspace crates

| Crate | Plane / ADR | Responsibility |
| :--- | :--- | :--- |
| `aegis-core` | Shared (`ADR 0003/0005/0008/0010`) | `<alg>:<hex>` `Digest` (+ `N-1` legacy bare-hex alias), `KeyedPseudonym`, zero-float RFC 8785 JCS, `L0–L4` kill switch, cryptographic `WebAuthn L3 (BE=0, BS=0, UV=true)` `ES256` & `Ed25519` assertion/quorum verifier, `ClockSync`, KMS DEK policy (blocks `RSA-OAEP`), `Kopia` WORM policy (`--extend-object-locks true`), `/v1/` `AdapterV1` trait. |
| `aegis-recorder` | Plane 3/4/6 (`ADR 0008/0010`) | Embeds `docs/schemas/*.schema.json` directly; Draft 2020-12 schema validator (`jsonschema`), RFC 9162 `0x00`/`0x01` Merkle tree + inclusion & consistency proofs, and real detached dual **`Ed25519` (`64 B`) + OS-CSPRNG-hedged `FIPS 204 ML-DSA-65` (`3,309 B`)** checkpoint signing (plus explicit deterministic test-vector helper). |
| `aegis-mcpd` | Plane 3 (`ADR 0003/0006`) | Runnable cross-OS local `stdio` JSON-RPC broker (`--wrap -- <cmd>`) with env scrubbing, `<alg>:<hex>` schema pinning (rug-pull defense + dev toast), description sanitization, secret DLP, honeypot auto-`L1` pause, `L0–L4` kill switch, plus `MCP 2026-07-28` HTTP gateway (`--serve-http`, `Mcp-Method`/`Mcp-Name`, `RFC 8707` `aud`, full `RFC 9449` DPoP `htu`/`ath`/bounded `jti` replay cache, zero token passthrough, `403 insufficient_scope`, `WIMSE draft-asor` `par_hash` attenuation, MCP CVE floors). |
| `aegis-camel` | Plane 5 (`ADR 0003/0005/0009`) | Compile-time opaque `Tainted<T>` (no `Deref`/`Display`/`AsRef<str>`, verified by `compile_fail` doctests), zero-tool `Q-LLM` boundary, pre-egress PII/secret tokenizer, trust-tiered RAG hygiene (`ASI06`), and load-bearing **anti-suppression invariant** protecting `CRITICAL`, CISA KEV, and Honeypot alerts. |
| `aegis-autonomy` | Plane 4/5/6 (`ADR 0002/0004`) | Progressive autonomy state machine (`OBSERVE -> SIMULATE -> CANARY -> ENFORCE -> DRAINING -> RETIRED`, `< 2 s` rollback, Purdue `L0–L2` hard lock), 5-check Layer 2 pre-insertion gate, 24h `OCSF v1.9.0` replay simulator, behavioral AOF detectors, and auto-retiring virtual patches (non-tautological `fix_and_prove` gate + offline laptop `> 7d` re-hydration). |
| `aegis-validation` | Plane 6 (`ADR 0004`) | `ValidationJob` ROE admission gate (canonical `action_hash` excluding assertions, Purdue `L0–L2` hard deny, SSRF/IMDS/Azure WireServer/OCI/Alibaba/IPv4-mapped/NAT64 `64:ff9b::/96` deny list, AGPL/fork adapter gate rejecting `scopeweaver v0.9.6`, dual-party quorum, strict `L4` fail-closed lease) + isolated blind-mode post-hoc scorer. |
| `aegis-cbom` | Plane 6 (`ADR 0008`) | 5-feed `CycloneDX 1.7` (`ECMA-424`) CBOM normalizer (rejects the 3 retracted passive-wire overclaims + warns on `Zeek` `<= 1,460 B` snaplen), dimensionally valid Mosca engine (`X + Y - Z` vs. `Y - Z`), `You Control` vs. `Vendor Managed` split, and `% Quantum-Safe (Priority Data)`. |
| `aegis-tee` | Plane 6 (`ADR 0010` Box 2) | Fail-closed `Trustee v0.23.0` / **`veraison/rust-ear v0.6.0`** (`ear` crate) composite CPU+GPU EAR draft-04 JWT verifier (pinned `ES256` JWKS, ignores inline `header.jwk`, enforces `exp - iat <= 300`, rejects `ear_raw_evidence: null`, cross-binds `challenge_nonce` + `report_data` + `spdm_nonce`). |
| `aegis-ices` | Plane 1 (`ADR 0010` Box 1) | OAuth API ICES email worker using **`stalwartlabs/mail-parser 1.0.4`**, real **`DKIMv2 ML-DSA-44` (`2,420 B`)** + `Ed25519` signing/verification, BEC/attachment/URL/pattern rules, `AdapterV1` impl, and out-of-proc `Rspamd` `POST /checkv2` contract (zero `librspamd-server` link). |
| `aegis-ux` | Cross-plane (`ADR 0007`) | `ActionCard` + 1-click `< 2 s` Undo rollback, 3-question onboarding wizard (auto-seeding Mosca/BIPA/Kopia/NTS), hard monthly LLM spend-cap fallback ladder, mandatory 2-key `WebAuthn` recovery check, isolated MSP/MDR handoff (`Storm-0940`), and progressive views (`Autopilot` jargon linter). |
| `aegis-cli` | Unified binary (`aegisctl`) | CLI subcommands (`verify-merkle`, `verify-advr`, `verify-ear`, `replay`, `cbom-mosca`, `wizard`, `validate-roe`, `scan-email`, `check-cve-floor`, `serve-ui`, `demo`), air-gap-safe ADR 0007 Single-Box Web Console, and cross-process/TCP E2E security integration tests. |

## Build and test

```powershell
cd poc
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```

Try the CLI against the included sample telemetry:

```powershell
cargo run --locked --bin aegisctl -- demo
cargo run --locked --bin aegisctl -- replay data/sample_ocsf_24h.ndjson --contains "mutated sqli" --class-uid 4002
cargo run --locked --bin aegisctl -- cbom-mosca data/sample_cbom_feeds.json
cargo run --locked --bin aegisctl -- cbom-mosca data/sample_cbom_feeds.json --export-cyclonedx
cargo run --locked --bin aegisctl -- wizard --industry healthcare --cloud m365 --comfort safe-autopilot
```

Launch the air-gap-safe **Single-Box Web Console** (`ADR 0007` — zero external CDNs, persistent atomic `state.json` + dual-signed `merkle.ndjson`, loopback-only default bind, strict `Origin` + `Host` same-origin checks on all `POST` routes):

```powershell
cargo run --locked --bin aegisctl -- serve-ui --bind 127.0.0.1:8088 --state-dir .aegismesh-ui-state
```

Open `http://127.0.0.1:8088/` to switch across **Autopilot**, **Guided Operator**, and **SecOps Power** views over the same engine. When scripting `POST` endpoints directly (e.g. `curl`), include `-H "Origin: http://127.0.0.1:8088"`.

Note: `validate-roe` fails closed unless `--webauthn-policy <path>` supplies an enrolled `WebAuthnVerifierPolicy` JSON file.

## Container image pinning

All base images in `poc/Dockerfile` and service images in `poc/docker-compose.yml` are pinned to verified immutable `@sha256:` multi-arch OCI manifest index digests (`ADR 0006`). Build and smoke-test locally:

```powershell
docker build -f poc/Dockerfile -t aegismesh-poc:local .
docker run --rm --entrypoint /usr/local/bin/aegisctl aegismesh-poc:local demo
```

## FIPS 140-3 note

This POC uses pure-Rust cryptography (`sha2`, `ed25519-dalek`, `p256`, `fips204`) so `cargo test` compiles cleanly across Windows/macOS/Linux without requiring host `CMake`, `NASM`, or `Perl`. Federal `FIPS 140-3` builds must swap to `aws-lc-rs` / `AWS-LC-FIPS v4.0` (`#5595`/`#5596`) per [ADR 0009](../docs/adr/0009-rust-implementation-and-fips-140-3.md). Never claim `FIPS 140-3` validation for this pure-Rust POC profile or on macOS.

## License and disclaimer

Original workspace code and assets are dual-licensed under **`MIT-0 OR Apache-2.0`** ([LICENSE](../LICENSE), [LICENSE-MIT-0](../LICENSE-MIT-0), [LICENSE-APACHE](../LICENSE-APACHE)) and provided **"AS IS"** with no guarantee, warranty, or liability. Third-party crates in `Cargo.lock` and optional container images retain their own upstream licenses.
