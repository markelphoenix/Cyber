# Root-cause analysis: missed autonomous validation (`ARTEX`) and systematic gap sweep

- **Version:** 2.4 (December 2026; adds Turn 9 `310`-query PQC RCA `RC-PQC-1..7`, tiered Gates 6–8, 3-line Solo fast-follow gate, and disposition ledger for the 5 non-PQC shallow boxes resolved in `ADR 0010`)
- **Mode:** Explanation and Reference (Post-mortem and Architecture Governance)
- **Baseline tags reviewed:** `v2.0.0-track-a-baseline`, `v2.1.0-track-a-artex-validation`, `v2.1.1-track-a-artex-validation`, `v2.2.0-track-a-hardened-architecture`, `v2.2.1-track-a-hardened-architecture`, `v2.3.0-track-a-ux-packaging`
- **Target release tag:** `v2.4.0-track-a-rust-pqc` *(hardening follow-up: `v2.4.1-track-a-rust-pqc`)*
- **Related documents:** [aegismesh-v2.md](architecture/aegismesh-v2.md), [ADR 0001](adr/0001-licensing-boundary.md), [ADR 0004](adr/0004-continuous-autonomous-validation.md), [ADR 0005](adr/0005-control-plane-resilience-and-self-security.md), [ADR 0006](adr/0006-cicd-supply-chain-and-ai-spm.md), [ADR 0007](adr/0007-operator-experience-and-packaging.md), [ADR 0008](adr/0008-post-quantum-cryptography-and-crypto-agility.md), [ADR 0009](adr/0009-rust-implementation-and-fips-140-3.md), [ADR 0010](adr/0010-ices-tee-snapshots-schemas-and-nts.md), [compliance-mapping.md](compliance-mapping.md), [panel-playbook.md](panel-playbook.md)

## Executive summary

Baseline Track A (`v2.0.0-track-a-baseline`) delivered a rigorous defensive IPS, XDR, data-mesh, and agentic MCP architecture, yet missed **continuous autonomous validation** and **weaponized Agentic Offensive Frameworks (`ARTEX`-class AOFs)** until an external prompt surfaced them in Turn 3 (addressed in `v2.1.0` and `v2.1.1`).

A quantitative audit of all **190** Turn 1 `search_web` queries revealed that the miss was structural rather than accidental: the planning phase anchored tightly on defensive IPS+XDR comparison, relied on annual threat reports lagging 6 to 11 months behind live advisories, spent **61.6%** (`117/190`) of its research budget verifying claims already inside the draft frame rather than running out-of-frame completeness probes, and compressed multiple open-source projects onto shared licensing table rows.

Applying a five-gate corrective sweep across the entire architecture uncovered **16 additional gaps** (`G-01` through `G-16`: 7 `P0`, 6 `P1`, 3 `P2`) plus **5 internal `v2.1.1` defects** — including a critical `P0` licensing/maintenance flaw (`minio/minio` is `AGPL-3.0` and `archived: true` since April 2026) and an architectural isolation edge error in the `aegismesh-v2.md` Mermaid diagram. All meaningful items are closed in `v2.2.0-track-a-hardened-architecture` while preserving a lean **Core vs. Adapter vs. Non-Goal** boundary.

## Quantitative Turn 1 query audit

Every `search_web` query issued during Turn 1 planning and architecture review was classified by agent phase and domain coverage:

| Turn 1 agent / stage | Total queries | Share of budget | Primary activity | Out-of-frame completeness probes |
| :--- | ---: | ---: | :--- | ---: |
| `MAIN` | `11` | `5.8%` | Round 2 scoping & targeted defensive fact-checks | `0` |
| `R1_W0` | `29` | `15.3%` | Initial IPS/XDR/MCP market discovery | Low (defensive frame only) |
| `R1_IMP` | `54` | `28.4%` | Verification of pricing, licenses, hardware claims | `0` |
| `R2_W0` | `44` | `23.2%` | Deepening approved Round 2 defensive topics | Low (scoped by `MAIN`) |
| `R2_IMP` | `52` | `27.4%` | Verification of Round 2 citations & math | `0` |
| **Total** | **`190`** | **`100.0%`** | **`117/190` (`61.6%`) verification-heavy** | **Systematic blind spots** |

*Note: Individually 1-decimal-rounded share percentages (`5.8 + 15.3 + 28.4 + 23.2 + 27.4`) sum to `100.1%`; exact integer query counts sum to `190`.*

### Domain hit distribution prior to Turn 3

| Domain / reference category | Turn 1 query hits | Observed effect on `v2.0.0-track-a-baseline` |
| :--- | ---: | :--- |
| Offensive validation (`BAS` / `CART` / `PTaaS` / `ARTEX` / AOFs) | **`0`** | Entire autonomous validation layer omitted until Turn 3. |
| Gartner CTEM 5-stage lifecycle (specifically Stage 4: Validation) | **`0`** | Plane 6 implemented reachability/mobilization but dropped Stage 4. |
| `NIST CSF 2.0`, `EU CRA`, `CIRCIA`, `CMMC 2.0`, `CA/B SC-081` | **`0`** | Active 2026–2029 mandates and 47-day TLS cert rules omitted. |
| H2 2026 live advisories (`CISA`, `FBI`, `CERT-EU`) | **`0`** | Missed `ARTEX` takedown, `GHSA-9fqx-7xv3-gj58`, Oct 2026 MSP wave, Nov 2026 OT cold-chain alert. |
| `WAAP`/WAF, `EASM`, mobile/MDM posture, IR case management | **`0`** | Adjacent control and non-goal boundaries left unspecified *(adjacent queries: `3` Velociraptor DFIR, `1` Torq SOAR, `1` Arkime PCAP)*. |

## Six root causes (`RC-1` to `RC-6`)

1. **`RC-1` — Defensive IPS+XDR baseline anchoring and Round 2 scoping narrowing.** Turn 1 framed the problem around auditing and modernizing a legacy IPS+XDR vendor write-up. When `MAIN` narrowed Round 2 scoping to sharpen that defensive core, adjacent offensive validation, CI/CD runtime, case management, and control-plane self-security domains fell outside the charter.
2. **`RC-2` — Dropped Gartner CTEM Stage 4 (Validation) and precision-only replay.** The architecture borrowed "CTEM" terminology for Plane 6 reachability and virtual patching but stopped short of Stage 4 (Validation). Plane 5's 24-hour OCSF replay simulator measured **precision** (false-positive rate against benign traffic) with no paired **recall** proof (confirming active exploit chains trigger alerts and blocks).
3. **`RC-3` — Annual-report lag (6 to 11 month blind spot).** Threat modeling leaned on annual flagship reports (2026 Verizon DBIR, CrowdStrike GTR, IBM CoDB, Dragos ICS) whose telemetry cutoff predated the **March 2026 supply-chain wave** (`Trivy` `CVE-2026-33634`, `litellm` PyPI `1.82.7`/`1.82.8`, `Axios` npm `1.14.1`/`0.30.4`) and **H2 2026 `ARTEX` / `Storm-0940` ConnectWise incidents**.
4. **`RC-4` — Asymmetric autonomous-AI threat modeling.** The design built defensive deception (honeypot MCP servers and `Firecracker` cognitive tarpits) against theoretical autonomous attacker agents without querying live H2 2026 agentic offensive tooling (`ARTEX`, `ScopeWeaver`, `PentAGI`, `Strix`, `Cairn`, `HexStrike AI`).
5. **`RC-5` — Verification-heavy review lacking out-of-frame completeness probes.** `117/190` (`61.6%`) of Turn 1 queries — including all `52` `R2_IMP` queries and all `11` `MAIN` queries — validated statements already inside the document. Turn 2 then faithfully implemented the frozen plan without questioning what was absent. High factual precision created false confidence in architectural completeness.
6. **`RC-6` — Lossy synthesis and multi-tool table-row compression.** During Round 1 verification, `R1_IMP` actually retrieved `LiteLLM`'s commercial enterprise carve-out (`litellm/enterprise/LICENSE.md`). When the synthesis step bundled `Sublime Rules, OpenCanary, and LiteLLM` onto a single row in `ADR 0001`, that carve-out was dropped. Similar multi-tool bundling obscured `ClickHouse` / `Iceberg` / `DuckDB`, `OpenCTI` / `FleetDM`, `OpenZiti` / `SPIRE` / `Agentgateway`, and `ARTEX` / `ScopeWeaver` nuances.

## Five-gate preventive architecture-review checklist

Apply these five mandatory gates before freezing any future architecture release or Phase milestone:

```mermaid
flowchart LR
    DRAFT["Candidate architecture draft"] --> G1["Gate 1: Reference-model completeness"]
    G1 --> G2["Gate 2: Rolling 6-9 mo live advisory sweep"]
    G2 --> G3["Gate 3: Dual-use symmetry check"]
    G3 --> G4["Gate 4: Precision + recall pairing"]
    G4 --> G5["Gate 5: 1-tool-per-row + >=20% out-of-frame"]
    G5 --> G6["Gate 6: Source-level capability proof"]
    G6 --> G7["Gate 7: Cross-OS & protocol physics"]
    G7 --> G8["Gate 8: Machine-checked schema & doc CI"]
    G8 --> PASS["Approved baseline tag"]
```

| Gate | Requirement | Pass criterion | Root cause neutralized |
| :--- | :--- | :--- | :--- |
| **Gate 1: Reference-model completeness** | Map every plane against `NIST CSF 2.0` (`GV`/`ID`/`PR`/`DE`/`RS`/`RC`), all 5 Gartner `CTEM` stages, `MITRE ATT&CK` / `ATLAS`, and current `OWASP` Top 10 lists (`Agentic`, `NHI`, `MCP`). | Every domain is explicitly classified as **Core**, **Adapter**, or **Non-Goal** (zero silent omissions). | `RC-1`, `RC-2` |
| **Gate 2: Rolling 6–9 mo live advisory sweep** | Query primary incident feeds (`CISA`, `FBI`, `CERT-EU`, `GHSA`, `ENISA`, vendor threat intel) covering the preceding 6 to 9 months, independent of annual reports. | Documented query log covers critical CVEs, supply-chain compromises, and regulatory effective dates since the latest annual-report cutoff. | `RC-3` |
| **Gate 3: Dual-use symmetry check** | Whenever a control defends against a threat class (for example autonomous attacker agents), query both live offensive tooling *and* defensive counterparts. | Both attacker TTPs/tools and defender validation harnesses are checked with canonical repo provenance. | `RC-4` |
| **Gate 4: Precision + recall pairing** | Pair every offline low-FP replay check with an active or empirical efficacy proof. | Controls define both `est_fp_rate` (precision) and blind-mode `detected`/`blocked` proof (recall), except hard-locked passive OT (digital twin only). | `RC-2` |
| **Gate 5: 1-tool-per-row license & review budget** | Give every upstream tool its own dedicated row in [ADR 0001](adr/0001-licensing-boundary.md) (including subdirectory/EE carve-outs and archive flags), and reserve `>= 20%` of review queries for **out-of-frame** gap probes. | Zero multi-tool bundled rows; `isArchived == false` checked via upstream API; reviewer prompt explicitly attacks missing categories. | `RC-5`, `RC-6` |

## Systematic gap register (`G-01` to `G-16`) and internal `v2.1.1` fixes

To avoid turning AegisMesh v2 into a bloated 25-tool monolith, each verified finding is assigned both a priority (`P0`/`P1`/`P2`) and an architectural placement (**Core**, **Adapter**, or **Non-Goal**):

| ID | Priority | Classification | Gap summary | Primary closure in `v2.2.0` |
| :--- | :--- | :--- | :--- | :--- |
| **`G-14`** | **P0** | Core replacement | `minio/minio` is `AGPL-3.0` **and** `archived: true` (`pushed_at: 2026-04-24`, Docker builds halted Oct 2025, successor `AIStor`). | Removed from Plane 4 core; moved to excluded list in [ADR 0001](adr/0001-licensing-boundary.md); replaced with AWS S3 Object Lock, `RustFS >= 1.0.7`, `Ceph RGW`, or `VersityGW` in [ADR 0005](adr/0005-control-plane-resilience-and-self-security.md). |
| **`G-01`** | **P0** | Core hardening | Control-plane self-security, per-tenant `ClickHouse`/Iceberg isolation, BYOK/HYOK KMS, `go-tuf` anti-rollback updates, BYOVD EDR-killer defense (`HVCI`+`WDAC`+`LOLDrivers`), heartbeat-loss alerting, break-glass runbook. | [ADR 0005](adr/0005-control-plane-resilience-and-self-security.md), [compliance-mapping.md](compliance-mapping.md). |
| **`G-02`** | **P0** | Core + CI adapter | CI/CD runtime security & `OWASP NHI Top 10 (NHI1–NHI10)`; Mar 2026 supply-chain wave (`TeamPCP` `Trivy` `CVE-2026-33634` -> `litellm` PyPI `1.82.7`/`1.82.8` + `Shai-Hulud` vs. DPRK `UNC1069` `Axios` npm `1.14.1`/`0.30.4`); `LiteLLM` `CVE-2026-30623` (`>= v1.84.0`). | [ADR 0006](adr/0006-cicd-supply-chain-and-ai-spm.md), [ADR 0001](adr/0001-licensing-boundary.md), [panel-playbook.md](panel-playbook.md). |
| **`G-13`** | **P0** | Core telemetry & policy | Authorized MSP / RMM & multi-tenant vendor backup app blast radius (Oct 2026 `Storm-0940` + `ARTEX` against `ConnectWise Cloud Backup`, `>2,250` M365 tenants, `< 3h` privileged access). | [ADR 0006](adr/0006-cicd-supply-chain-and-ai-spm.md), [aegismesh-v2.md](architecture/aegismesh-v2.md), [panel-playbook.md](panel-playbook.md). |
| **`G-03`** | **P0** | Governance + Adapter | Active 2026–2029 mandates (`EU CRA`, `EU AI Act Digital Omnibus`, `CA/B SC-081v3`, `CIRCIA`, `CMMC 2.0`, `SEC 8-K 1.05`, `HIPAA`, `UK CSR Bill`, `NIST CSF 2.0`) + automated CLM (`cert-manager`). | [compliance-mapping.md](compliance-mapping.md), [ADR 0001](adr/0001-licensing-boundary.md), [ADR 0006](adr/0006-cicd-supply-chain-and-ai-spm.md). |
| **`G-04`** | **P0** | Core resilience | Data-plane resilience (`Vector` disk WAL, priority shedding, DLQ, Iceberg compaction, AZ-local aggregators, HA/RPO/RTO) + authenticated **NTS/NTP (`<= 100 ms` skew)** backing `ISO 27001:2022 A.8.17`. | [ADR 0005](adr/0005-control-plane-resilience-and-self-security.md), [compliance-mapping.md](compliance-mapping.md). |
| **`G-05`** | **P0** | Core + Adapter | IR case management & durable SOAR (`Temporal` `MIT` + optional out-of-proc `DFIR-IRIS` `LGPL-3.0` or Jira/ServiceNow; exclude `Tracecat`, `Shuffle` backend, `MISP`, `TheHive 5+`). | [ADR 0005](adr/0005-control-plane-resilience-and-self-security.md), [ADR 0001](adr/0001-licensing-boundary.md). |
| **`G-06`** | **P1** | Core identity policy | Pre-authorized SaaS OAuth abuse (`Salesloft Drift` `UNC6395`, `Gainsight`, `UNC6040`, Entra device-code phishing) and 1-click connected-app token purge. | [ADR 0006](adr/0006-cicd-supply-chain-and-ai-spm.md), [panel-playbook.md](panel-playbook.md). |
| **`G-07`** | **P1** | Adapter + telemetry | Legacy identity (`AD` Tier-0, Microsoft 3-phase `NTLM` removal, Event IDs `4020–4033`, `IAKerb` + Local KDC, `BloodHound` CE, SCIM/IGA offboarding). | [ADR 0006](adr/0006-cicd-supply-chain-and-ai-spm.md), [ADR 0001](adr/0001-licensing-boundary.md). |
| **`G-08`** | **P1** | Optional Adapter | Application/API edge (`Coraza` WAF) & scoped `EASM` (`Nuclei` inside `Firecracker`). | [aegismesh-v2.md](architecture/aegismesh-v2.md), [ADR 0001](adr/0001-licensing-boundary.md). |
| **`G-09`** | **P1** | Optional Adapter | Customer AI-SPM (`ModelScan`, `Garak`, `microsoft/PyRIT`, `Promptfoo`, RAG ACLs, LLM-jacking spend alerts, `MITRE ATLAS`, `OWASP MCP Top 10`, verified MCP CVEs). | [ADR 0006](adr/0006-cicd-supply-chain-and-ai-spm.md), [ADR 0001](adr/0001-licensing-boundary.md). |
| **`G-10`** | **P1** | Edge / Adapter | Unagentable edge appliances (`Salt Typhoon` `AA25-239A`), non-ESXi hypervisors (`Proxmox`, `Hyper-V`, `KVM`, `Nutanix`), BMC/Redfish OOB VLAN, Nov 2026 cold-chain OT advisory, K8s admission (`Kyverno`, `Syft`, `Grype`). | [aegismesh-v2.md](architecture/aegismesh-v2.md), [ADR 0006](adr/0006-cicd-supply-chain-and-ai-spm.md), [ADR 0001](adr/0001-licensing-boundary.md). |
| **`G-15`** | **P1** | Core privacy | Data sovereignty, `Vector` VRL PII/secret tokenization *before* outbound cloud `Q-LLM` calls, regional residency, contractual ZDR + no-training, sovereign local `vLLM`. | [ADR 0005](adr/0005-control-plane-resilience-and-self-security.md), [compliance-mapping.md](compliance-mapping.md). |
| **`G-16`** | **P2** | Core contract | Thin versioned adapter contract (`register`/`health`/`schema`/`revoke`), `OCSF v1.9.0 -> v2.x` evolution, brownfield SIEM dual-ship cutover, AD/Entra recovery (`Kopia`/`Restic`), `CAA`/RPKI checks. | [ADR 0005](adr/0005-control-plane-resilience-and-self-security.md), [ADR 0001](adr/0001-licensing-boundary.md). |
| **`G-11`** | **P2** | Explicit Non-Goal | Mobile/BYOD (consume Intune/Jamf/Kandji MDM posture via API), native/USB endpoint DLP, passive DNS email-auth checks (`DMARC`/`SPF`/`DKIM`/`MTA-STS`). | [aegismesh-v2.md](architecture/aegismesh-v2.md). |
| **`G-12`** | **P2** | Tooling extension | Additive TCO CLI flags: `--validation` (`Firecracker` host compute + campaign LLM tokens + optional user-supplied commercial PTaaS quote) and `--camel-calls-per-alert`. | [tco_calculator.py](../tools/tco_calculator.py), [test_tco_calculator.py](../tests/test_tco_calculator.py), [ADR 0004](adr/0004-continuous-autonomous-validation.md). |

### Internal `v2.1.1` defects fixed in `v2.2.0`

1. **Plane 6 `CAV` Mermaid isolation edge (`aegismesh-v2.md`):** Previously drew `CAV -->|"Segregated post-hoc log"| VEC`, routing runner logs into the shared `VEC -> HOT -> TA/TB` pipeline visible to Plane 5 triage. Fixed to route directly to an isolated Plane 6 `Blind-mode scorer` node that joins `HOT` telemetry post-hoc.
2. **Stale `"four blind spots"` count (`aegismesh-v2.md`):** Updated to six enumerated blind spots matching the expanded `v2.2` scope.
3. **`Wazuh` 5.0 RC version (`ADR 0001`, `panel-playbook.md`):** Updated from `v5.0.0-rc2` (Oct 30, 2026) to **`v5.0.0-rc3` (`December 4, 2026`)**.
4. **Cloud metadata & NAT64 egress deny list (`ADR 0004`):** Added Azure WireServer (`168.63.129.16`), OCI IMDS (`192.0.0.192`), and IPv6 NAT64 (`64:ff9b::/96`).
5. **Defensive detection feed & sibling AOF licensing (`ADR 0004`, `ADR 0001`):** Added `ThreatDefence/agentic-attack-detections` (`MIT`) to `ADR 0004` Sec. 6 and audited sibling AOF rows in `ADR 0001` (`oritera/Cairn` `AGPL-3.0`, `0x4m4/hexstrike-ai` `MIT` wrapping 150+ mixed-license tools, `Ed1s0nZ/CyberStrikeAI` pulled / HTTP 404).

---

## Turn 9 `310`-query PQC RCA (`RC-PQC-1` to `RC-PQC-7`)

Even after Gates 1–5 closed the Turn 1 `ARTEX` miss and 16 structural gaps (`v2.2.0`), a dedicated **`310`-query** post-quantum cryptography and Rust/FIPS audit (Turn 9) caught **seven residual root causes** — proving that reference-model presence alone (*having* a "PQC" table row) does not guarantee *implementation-level truth*:

| ID | Root cause | Observed failure in `v2.3.0` | Closure in `v2.4.0` |
| :--- | :--- | :--- | :--- |
| **`RC-PQC-1`** | **Unverified tool capability extrapolation** | Assumed `Suricata 8` logged TLS 1.3 / QUIC `key_share` groups alongside `Zeek`. Source audit proved `src/app-layer-ssl.c` has `0` hits and `rust/src/quic/frames.rs:307` drops ext `51` values. | Designated `Zeek v9.0.2+` as authoritative passive KEM sensor (`ssl.log:curve` + `ssl_extension_key_share` script); updated `ADR 0001`, `ADR 0008`, `compliance-mapping.md`, `panel-playbook.md`. |
| **`RC-PQC-2`** | **Wire-encryption physics blind spot** | Claimed passive spans could inventory TLS 1.3 certificate expiry (`SC-081v3`), X.509 signature algorithms, and `SPIRE` SVID issuers despite `RFC 8446 §4.4.2` encrypting `Certificate`/`CertificateVerify`. | Replaced passive-only CBOM with 5-feed `CycloneDX 1.7` (`ECMA-424`) architecture (`Zeek`, `HOST`, `ACTIVE/CT`, `PKI/ID`, optional `CI/CD`; [ADR 0008](adr/0008-post-quantum-cryptography-and-crypto-agility.md)). |
| **`RC-PQC-3`** | **Module-certification wire conflation** | Treated FIPS 140-3 status as wire-discoverable CBOM telemetry. | Moved FIPS verification strictly to `HOST` OS flags (`/proc/sys/crypto/fips_enabled`, `FipsAlgorithmPolicy`), SBOM manifests, and `AWS-LC-FIPS v4.0` CMVP `#5595`/`#5596` ([ADR 0009](adr/0009-rust-implementation-and-fips-140-3.md)). |
| **`RC-PQC-4`** | **U.S.-centric regulatory anchoring** | Mapped only `EO 14412` / `OMB M-26-15`, omitting global and NSS transition timelines. | Added `CNSA 2.0` (`2030/2033`), `EU CIR` (`2026/2030/2035`), `UK NCSC` (`2028/2031/2035`), `NIST SP 1800-38`, and `RFC 10024` ([compliance-mapping.md](compliance-mapping.md)). |
| **`RC-PQC-5`** | **Unbounded per-row signature assumptions & hardcoded `*_sha256`** | Legacy `ADR 0003`/`0004` hardcoded `*_sha256` with no PQC signature sizing constraint (`ML-DSA` = `38x–72x`, `SLH-DSA-*-s` = `123x–466x`, `256f` = `779x` vs. `64 B` `Ed25519`). | Adopted self-describing `<alg>:<hex>` (`sha384:` for `CNSA 2.0`), detached `signature_set` on checkpoint batches only, periodic `SLH-DSA-*-s` WORM re-seals, and blocked `RSA-OAEP` BYOK DEK wrapping. |
| **`RC-PQC-6`** | **Dimensionally invalid Mosca prioritization** | Risk of applying `X + Y > Z` to ephemeral auth-only certs and mixing tenant-owned vs. vendor-managed assets. | Formalized `Z = D - T_now` in years: `X + Y - Z` for confidentiality/long-lived sigs, `Y - Z` for ephemeral auth-only certs, split by `You Control` vs. `Vendor Managed` ([ADR 0007](adr/0007-operator-experience-and-packaging.md), [ADR 0008](adr/0008-post-quantum-cryptography-and-crypto-agility.md)). |
| **`RC-PQC-7`** | **Checkbox completeness masking shallow boxes** | Gate 1 marked `ICES`, `TEE`, `snapshots`, `schemas`, and `NTS` as "present" without forcing executable boundary depth. | Added tiered **Gates 6–8** below and ran Turn 10 deep audit producing [ADR 0010](adr/0010-ices-tee-snapshots-schemas-and-nts.md) + `docs/schemas/` + `tests/test_doc_governance.py`. |

## Tiered preventive gates (`Gates 6–8`) & Solo fast-follow gate

Extend the original 5-gate checklist with **three depth gates** applied according to blast radius (preventing governance gridlock on trivial edits):

| Gate | Tier / trigger | Mandatory pass criterion | Root cause neutralized |
| :--- | :--- | :--- | :--- |
| **Gate 6: Source-level capability & license proof** | Major ADRs & external tool additions | Verify claimed parser/protocol features and default flags against **upstream source code, release artifacts, or zipballs** — never marketing blurbs alone (e.g., `Suricata` `key_share`, `sublime-rules` `1,439` YAML count, `Kopia --extend-object-locks`, `rust-ear` `exp`, `cargo-vet` `#708`). | `RC-PQC-1`, `RC-PQC-7` |
| **Gate 7: Cross-OS, crypto & protocol physics** | Any multi-OS, crypto, or OT design | Explicitly verify wire visibility (`RFC 8446 §4.4.2`, TCP `> 1,460 B` MSS fragmentation), OS gaps (Windows native NTS, macOS FIPS 140-3, `SYSTEM`/`root` snapshot bypasses), signature byte overhead, and physical safety isolation. | `RC-PQC-2`, `RC-PQC-3`, `RC-PQC-5`, `RC-PQC-6` |
| **Gate 8: Machine-checked schema & doc governance CI** | **Every commit** touching `docs/` or `README.md` | Pass `pytest -v tests/` (including **`tests/test_doc_governance.py`**: Draft 2020-12 schema invariants, regex boundary checks, live Merkle genesis vector, link/anchor parity, `ADR 0001` exact row count & zero archived `Yes`, and regression bans on retracted overclaims) plus headless Mermaid SVG render on touched diagrams. | `RC-6`, `RC-PQC-1..7` |

> **3-line Solo fast-follow gate** *(for small docs/bug fixes not adding new planes or dependencies)*:
> 1. **Source check:** Confirm any new flag, CVE, or version against one primary upstream source (`git`/release/RFC).
> 2. **Boundary check:** Confirm zero new un-rowed tools, zero new `AGPL`/`ELv2`/archived `Yes` entries, and zero OT `L0–L2` inline creep.
> 3. **Automated gate:** Run `pytest -v tests/` and `git diff --check` before tagging or pushing.

## Disposition ledger — 5 non-PQC shallow boxes (`Turn 10` -> `v2.4.0`)

| Box ID | Priority | Subsystem | Core shallow-depth trap caught in Turn 10 | Disposition (`v2.4.0`) |
| :--- | :--- | :--- | :--- | :--- |
| **Box 1** | **P1** | `API ICES` email inspection | `sublime-platform` retired; zero OSS MQL runtime across 25 repos; `945/1,439` (`65.7%`, `921` excl. `network.whois`) `sublime-rules` rely on proprietary stateful/ML/sandbox builtins; `librspamd-server` links patched `LGPL-3.0`. | **Resolved** — [ADR 0010](adr/0010-ices-tee-snapshots-schemas-and-nts.md), [ADR 0001](adr/0001-licensing-boundary.md) |
| **Box 2** | **P1** | Confidential computing / TEE attestation | Deprecated `nvtrust` Python SDK; `SPIRE v1.16.0` lacks native TDX/SEV-SNP/GPU attestors; `Trustee` inline `header.jwk` (`broker.rs:374`) & `nonce: None` (`broker.rs:361`); `rust-ear` clears `exp`; `ES256`-only gap. | **Resolved** — [ADR 0010](adr/0010-ices-tee-snapshots-schemas-and-nts.md), [ADR 0001](adr/0001-licensing-boundary.md) |
| **Box 3** | **P1** | Cross-OS endpoint snapshots & WORM | No local OS snapshot (`VSS`/`ZFS`/`Btrfs`/`APFS`) survives `SYSTEM`/`root` or BYOVD (`MaxSize` quota exhaustion, `/dev/zfs` & `BTRFS_IOC_SNAP_DESTROY` `ioctl`, `fs_snapshot_delete()`); `Kopia --extend-object-locks` is OFF by default; `Restic` lacks native S3 Object Lock. | **Resolved** — [ADR 0010](adr/0010-ices-tee-snapshots-schemas-and-nts.md), [ADR 0005](adr/0005-control-plane-resilience-and-self-security.md), [compliance-mapping.md](compliance-mapping.md) |
| **Box 4** | **P0** | Formal JSON schemas | Inline illustrative snippets lacked `additionalProperties: false`, BIPA `SB 2979` / `<= 1,095d` conditional rules, keyed-pseudonym regex, zero-float `entry_core`, and reproducible Merkle vector. | **Resolved** — `docs/schemas/*.schema.json`, [ADR 0010](adr/0010-ices-tee-snapshots-schemas-and-nts.md), [tests/test_doc_governance.py](../tests/test_doc_governance.py) |
| **Box 5** | **P0** | `NTS/NTP` (`RFC 8915`) clock sync | Unspecified daemon; `crates.io` `statime 0.5.0` (PTP) vs. `ntpd = "1.9.0"` (NTS) collision; Windows has no native `RFC 8915` NTS client; `cfnts` archived; `NTPsec` `BSD-4-Clause`/`Beerware`. | **Resolved** — [ADR 0010](adr/0010-ices-tee-snapshots-schemas-and-nts.md), [ADR 0005](adr/0005-control-plane-resilience-and-self-security.md), [compliance-mapping.md](compliance-mapping.md) |
