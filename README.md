# AegisMesh v2: future-state security architecture and evaluation suite

**AegisMesh v2** is a modular, plug-and-play future-state security design built on a permissive Rust-first open core (`Apache-2.0`, `BSD`, `ISC`, `MIT`, `MIT-0`, and `MPL-2.0`, plus `OpenSSL` attribution for `aws-lc-fips-sys`, with `GPLv2`/`LGPL`/`CDDL-1.0` services strictly out-of-process; archived `AGPL-3.0` `MinIO` removed) managed by one control plane. It evaluates the December 2026 IPS, XDR, SASE/SSE, CNAPP, NDR, MDR, and continuous autonomous validation markets and addresses 2026 to 2035 threats including autonomous AI agents (`MCP` and `A2A`), weaponized agentic offensive frameworks (`ARTEX`-class AOFs), CI/CD supply-chain poisoning, pre-authorized OAuth and MSP backup abuse, indirect prompt injection, worm-speed zero-day discovery, synthetic identity fraud, encrypted malware-free lateral movement, OT disruption, and post-quantum cryptography transitions.

> **Repository scope:** This repository contains **Track A** (architecture, ADRs `0001–0010`, Draft 2020-12 JSON Schemas, compliance mapping, competitive panel playbook, and the reproducible 3-year TCO calculator) **and Track B** ([poc/](poc/README.md) — the runnable Rust-first Cargo workspace, Edition `2024`, MSRV `1.98.0`, `#![forbid(unsafe_code)]`, `Vector` `OCSF v1.9.0` config, `MCP 2026-07-28` CEL policy, `Zeek` PQC script, `Statime` NTS config, `RustFS >= 1.0.7` Docker Compose stack, and SHA-pinned GitHub Actions CI).

> **Important caveats:** Upstream license checks in [ADR 0001](docs/adr/0001-licensing-boundary.md) are not formal legal counsel. Commercial prices in [tools/tco_calculator.py](tools/tco_calculator.py) reflect late-2026 published list rates prior to negotiated enterprise discounts (25% to 55%). Candidate anti-deepfake monitoring intersects workplace privacy law (GDPR, CCPA/CPRA, Illinois BIPA, EU AI Act), and OT Purdue Levels 0 to 2 remain hard-locked to passive `OBSERVE` and `SIMULATE`.

## Pick your reading path

- **Small org or limited IT skills:** Start with [docs/adr/0007-operator-experience-and-packaging.md](docs/adr/0007-operator-experience-and-packaging.md) (Cloud Turnkey SaaS, Single-Box Appliance, `Autopilot View`, plain-English Action Cards + 1-click Undo, no-MDM onboarding, and MSP/MDR handoff) plus Profiles 0 and A in [docs/architecture/aegismesh-v2.md](docs/architecture/aegismesh-v2.md).
- **Startup or product builder:** Review the 149-entry 1-tool-per-row license policy in [docs/adr/0001-licensing-boundary.md](docs/adr/0001-licensing-boundary.md), the agentic MCP design in [docs/adr/0003-mcp-and-camel-security.md](docs/adr/0003-mcp-and-camel-security.md), autonomous validation in [docs/adr/0004-continuous-autonomous-validation.md](docs/adr/0004-continuous-autonomous-validation.md), resilience & MinIO-free WORM storage in [docs/adr/0005-control-plane-resilience-and-self-security.md](docs/adr/0005-control-plane-resilience-and-self-security.md), CI/CD & AI-SPM in [docs/adr/0006-cicd-supply-chain-and-ai-spm.md](docs/adr/0006-cicd-supply-chain-and-ai-spm.md), UX & packaging modes in [docs/adr/0007-operator-experience-and-packaging.md](docs/adr/0007-operator-experience-and-packaging.md), 5-feed PQC CBOM in [docs/adr/0008-post-quantum-cryptography-and-crypto-agility.md](docs/adr/0008-post-quantum-cryptography-and-crypto-agility.md), Rust Edition `2024` & `AWS-LC-FIPS v4.0` in [docs/adr/0009-rust-implementation-and-fips-140-3.md](docs/adr/0009-rust-implementation-and-fips-140-3.md), hardened ICES/TEE/snapshots/schemas/NTS in [docs/adr/0010-ices-tee-snapshots-schemas-and-nts.md](docs/adr/0010-ices-tee-snapshots-schemas-and-nts.md), and the 16-week Phase 1 MVP scope in [docs/architecture/aegismesh-v2.md](docs/architecture/aegismesh-v2.md).
- **Enterprise security buyer:** Start with the Day-0 to Day-30 onboarding tracks in [docs/architecture/aegismesh-v2.md](docs/architecture/aegismesh-v2.md), the zero-outage rollout rules in [docs/adr/0002-progressive-autonomy.md](docs/adr/0002-progressive-autonomy.md), active 2026–2029 compliance mandates (`EU CRA`, `SC-081v3`, `NIST CSF 2.0`) in [docs/compliance-mapping.md](docs/compliance-mapping.md), and run the TCO calculator for your seat count.
- **Executive or interview panel:** Read [docs/panel-playbook.md](docs/panel-playbook.md) for the verified vendor fact-check audit, 2025 to 2026 M&A board, and Q&A battlecards, alongside [docs/rca-artex-missed-gap.md](docs/rca-artex-missed-gap.md) (how the Turn 1 gap occurred and how `v2.2.0` closed 16 follow-on gaps) and [docs/compliance-mapping.md](docs/compliance-mapping.md).

## Architecture at a glance

| Plane | Core focus | Primary document |
| :--- | :--- | :--- |
| **Plane 1** | Enforcement and sensor edge (OAuth APIs, Rust ICES email core + DKIMv2 `ML-DSA-44`, browser DOM plaintext, WESP/ESF/Tetragon + `LOLDrivers` BYOVD, out-of-process Suricata 8, `Zeek v9.0.2+`, base `JA4`, optional `Coraza` WAF, multi-hypervisor & edge syslog) | [docs/architecture/aegismesh-v2.md](docs/architecture/aegismesh-v2.md), [docs/adr/0005-control-plane-resilience-and-self-security.md](docs/adr/0005-control-plane-resilience-and-self-security.md), [docs/adr/0010-ices-tee-snapshots-schemas-and-nts.md](docs/adr/0010-ices-tee-snapshots-schemas-and-nts.md) |
| **Plane 2** | Identity and session mesh (WebAuthn L3 `BE=0`, Chromium DBSC + CDP lockdown, SSF/CAEP + REST revoke & 1-click OAuth purge, SPIFFE/SPIRE, OpenZiti, WIMSE `draft-asor`, GDAP, `BloodHound` CE / `NTLM` removal) | [docs/architecture/aegismesh-v2.md](docs/architecture/aegismesh-v2.md), [docs/adr/0006-cicd-supply-chain-and-ai-spm.md](docs/adr/0006-cicd-supply-chain-and-ai-spm.md) |
| **Plane 3** | AI and MCP security gateway (`Agentgateway` HTTP MCP, cross-OS Rust `aegis-mcpd` `stdio` broker incl. WSL2, A2A 1.0, Merkle flight recorder Draft 2020-12 schema, `L0` to `L4` kill switch, MCP CVE floors) | [docs/adr/0003-mcp-and-camel-security.md](docs/adr/0003-mcp-and-camel-security.md), [docs/adr/0006-cicd-supply-chain-and-ai-spm.md](docs/adr/0006-cicd-supply-chain-and-ai-spm.md), [docs/adr/0009-rust-implementation-and-fips-140-3.md](docs/adr/0009-rust-implementation-and-fips-140-3.md) |
| **Plane 4** | Open security data mesh (`Vector` disk WAL + VRL PII tokenizer, `Statime`/`chrony`/Win PDC `NTS/NTP <= 100 ms`, OCSF v1.9.0, `DuckDB` Parquet ring / per-tenant `ClickHouse` / `Iceberg` on S3 Object Lock, `RustFS >= 1.0.7`, `Ceph RGW`, or `VersityGW`) | [docs/architecture/aegismesh-v2.md](docs/architecture/aegismesh-v2.md), [docs/adr/0005-control-plane-resilience-and-self-security.md](docs/adr/0005-control-plane-resilience-and-self-security.md), [docs/adr/0010-ices-tee-snapshots-schemas-and-nts.md](docs/adr/0010-ices-tee-snapshots-schemas-and-nts.md) |
| **Plane 5** | Bounded autonomous AI SOC, durable SOAR & policy CI/CD (Rust `CaMeL` dual-LLM triage `Tainted<T>`, anti-suppression invariant, `Temporal` SOAR + Jira/ServiceNow/out-of-proc `DFIR-IRIS`, 24h OCSF replay simulator, progressive autonomy) | [docs/adr/0002-progressive-autonomy.md](docs/adr/0002-progressive-autonomy.md), [docs/adr/0003-mcp-and-camel-security.md](docs/adr/0003-mcp-and-camel-security.md), [docs/adr/0005-control-plane-resilience-and-self-security.md](docs/adr/0005-control-plane-resilience-and-self-security.md), [docs/adr/0009-rust-implementation-and-fips-140-3.md](docs/adr/0009-rust-implementation-and-fips-140-3.md) |
| **Plane 6** | Exposure, validation, supply chain, AI-SPM, PQC & resilience (reachability CTEM, per-run `Firecracker` `ValidationRunner` + isolated blind-mode scorer, CI eBPF runtime, `ModelScan`/`Garak`/`microsoft/PyRIT`/`Promptfoo`, `cert-manager` CLM, 5-feed `CycloneDX 1.7` CBOM & Mosca, TEE attestation, off-host WORM recovery) | [docs/adr/0004-continuous-autonomous-validation.md](docs/adr/0004-continuous-autonomous-validation.md), [docs/adr/0006-cicd-supply-chain-and-ai-spm.md](docs/adr/0006-cicd-supply-chain-and-ai-spm.md), [docs/adr/0008-post-quantum-cryptography-and-crypto-agility.md](docs/adr/0008-post-quantum-cryptography-and-crypto-agility.md), [docs/compliance-mapping.md](docs/compliance-mapping.md) |

## Repository layout

Regenerate this tracked file list with `git ls-files`.

```text
.gitattributes
.github/
  workflows/
    ci.yml
.gitignore
LICENSE
LICENSE-APACHE
LICENSE-MIT-0
README.md
SECURITY.md
docs/
  adr/
    0001-licensing-boundary.md
    0002-progressive-autonomy.md
    0003-mcp-and-camel-security.md
    0004-continuous-autonomous-validation.md
    0005-control-plane-resilience-and-self-security.md
    0006-cicd-supply-chain-and-ai-spm.md
    0007-operator-experience-and-packaging.md
    0008-post-quantum-cryptography-and-crypto-agility.md
    0009-rust-implementation-and-fips-140-3.md
    0010-ices-tee-snapshots-schemas-and-nts.md
  architecture/
    aegismesh-v2.md
  schemas/
    anti-deepfake-verification-record.schema.json
    merkle-flight-recorder-entry.schema.json
  compliance-mapping.md
  panel-playbook.md
  rca-artex-missed-gap.md
poc/
  Cargo.lock
  Cargo.toml
  Dockerfile
  README.md
  config/
    statime/ntp.toml
    vector/vector.toml
    zeek/pqc_key_share.zeek
  crates/
    aegis-autonomy/       # Progressive autonomy, 24h OCSF replay, AOF detectors, virtual patches
    aegis-camel/          # Dual-LLM guard, compile-time Tainted<T>, anti-suppression invariant
    aegis-cbom/           # 5-feed CycloneDX 1.7 CBOM + Mosca engine (You Control vs Vendor Managed)
    aegis-cli/            # `aegisctl` binary, ADR 0007 Single-Box Web UI (`serve-ui`), E2E tests
    aegis-core/           # <alg>:<hex> digests, zero-float JCS, L0-L4 kill switch, AdapterV1
    aegis-ices/           # API ICES worker (mail-parser 1.0.4, DKIMv2 ML-DSA-44)
    aegis-mcpd/           # Local stdio JSON-RPC broker + MCP 2026-07-28 HTTP policy gateway
    aegis-recorder/       # RFC 9162 Merkle log, dual Ed25519+ML-DSA-65 sigs, Draft 2020-12 verifier
    aegis-tee/            # Fail-closed Trustee v0.23.0 / rust-ear v0.6.0 EAR draft-04 JWT verifier
    aegis-ux/             # ActionCard + <2s Undo, 3-question wizard, LLM spend cap, progressive views
    aegis-validation/     # ValidationJob ROE gate (Purdue L0-L2, SSRF/IMDS/NAT64, quorum) + blind scorer
  data/
    sample_cbom_feeds.json
    sample_ocsf_24h.ndjson
  deny.toml
  docker-compose.yml
  policies/
    mcp_policy.cel
  rust-toolchain.toml
  rustfmt.toml
tests/
  test_doc_governance.py
  test_tco_calculator.py
tools/
  tco_calculator.py
```

Total tracked deliverables: 72 files.

## Quickstart: Track B Rust workspace (`poc/`)

Requires Rust `1.98.0` (auto-selected via [poc/rust-toolchain.toml](poc/rust-toolchain.toml), Edition `2024`). See [poc/README.md](poc/README.md) for the full crate matrix and pure-Rust vs. `AWS-LC-FIPS v4.0` build notes.

```powershell
cd poc
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo build --workspace --bins --locked
cargo test --workspace --locked
cargo run --locked --bin aegisctl -- demo
cargo run --locked --bin aegisctl -- serve-ui --bind 127.0.0.1:8088 --state-dir .aegismesh-ui-state
```

## Quickstart: TCO calculator and tests

`tools/tco_calculator.py` uses only the Python 3 standard library (verified on Python 3.12.8). Running the test suite requires `pytest`.

Run the unit, CLI, and documentation/schema governance tests (`test_doc_governance.py` uses stdlib + `pytest` only; runs optional `jsonschema` meta-validation when installed):

```powershell
pytest -v tests/
```

Generate the 1,000-endpoint apples-to-apples software list and all-in TCO tables:

```powershell
python tools/tco_calculator.py --endpoints 1000 --format markdown
```

Generate the multi-scale matrix (250 / 2,500 / 15,000 endpoints), AWS Network Firewall NAT Gateway waiver comparison, Poisson prompt-cache LLM triage costs, and air-gapped GPU TCO:

```powershell
python tools/tco_calculator.py --scale-matrix --format markdown
```

Model a custom fleet with a 35% commercial EA discount and export JSON or CSV:

```powershell
python tools/tco_calculator.py --endpoints 2500 --ws-ratio 0.75 --discount 35 --format csv
python tools/tco_calculator.py --all --alerts-per-day 2500 --ttl-seconds 3600 --format json
python tools/tco_calculator.py --llm --camel-calls-per-alert 2 --format markdown
python tools/tco_calculator.py --validation --val-ptaas-annual-usd 45000 --format markdown
```

## License, no warranty, and no liability

All original code, architecture documents, ADRs, JSON Schemas, scripts, configs, and test fixtures in this repository are dual-licensed at your option under:

- **[MIT No Attribution (`MIT-0`)](LICENSE-MIT-0)** — complete, unrestricted commercial and non-commercial use, modification, redistribution, sublicensing, and sale with **no attribution required**.
- **[Apache License, Version 2.0 (`Apache-2.0`)](LICENSE-APACHE)** — permissive reuse with an explicit patent license grant.

See [LICENSE](LICENSE) for the full notice and [SECURITY.md](SECURITY.md) for proof-of-concept scope and private vulnerability reporting.

> **Disclaimer:** **ALL MATERIALS IN THIS REPOSITORY ARE PROVIDED "AS IS", WITHOUT WARRANTY, GUARANTEE, OR CONDITION OF ANY KIND, EXPRESS OR IMPLIED.** Neither the authors nor copyright holders assume any liability for any claim, damages, security incident, outage, data loss, or compliance outcome arising from use of this repository. Nothing here constitutes legal, compliance, or professional security advice. Third-party crates (`poc/Cargo.lock`), optional container images (`poc/Dockerfile`, `poc/docker-compose.yml`), and upstream projects cited in [ADR 0001](docs/adr/0001-licensing-boundary.md) remain subject to their own upstream licenses.
