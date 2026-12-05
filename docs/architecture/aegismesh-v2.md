# AegisMesh v2 architecture specification

- **Version:** 2.4 (December 2026; adds ADR 0008 5-feed PQC CBOM & crypto-agility, ADR 0009 Rust-first core & FIPS 140-3, and ADR 0010 hardened ICES/TEE/snapshots/schemas/NTS on top of v2.3 UX & packaging)
- **Mode:** Reference and Explanation
- **Related ADRs:** [ADR 0001: Licensing boundary](../adr/0001-licensing-boundary.md), [ADR 0002: Progressive autonomy](../adr/0002-progressive-autonomy.md), [ADR 0003: MCP and CaMeL security](../adr/0003-mcp-and-camel-security.md), [ADR 0004: Continuous autonomous validation](../adr/0004-continuous-autonomous-validation.md), [ADR 0005: Control-plane resilience & self-security](../adr/0005-control-plane-resilience-and-self-security.md), [ADR 0006: CI/CD supply chain & AI-SPM](../adr/0006-cicd-supply-chain-and-ai-spm.md), [ADR 0007: Operator experience & packaging](../adr/0007-operator-experience-and-packaging.md), [ADR 0008: PQC & crypto-agility](../adr/0008-post-quantum-cryptography-and-crypto-agility.md), [ADR 0009: Rust core & FIPS 140-3](../adr/0009-rust-implementation-and-fips-140-3.md), [ADR 0010: ICES, TEE, snapshots, schemas & NTS](../adr/0010-ices-tee-snapshots-schemas-and-nts.md), [RCA: ARTEX missed gap](../rca-artex-missed-gap.md)

> **Scope and caveats:** AegisMesh v2 separates its permissive open-core architecture from legal advice and vendor pricing quotes. Verify licensing boundaries with counsel before commercial redistribution (see [ADR 0001](../adr/0001-licensing-boundary.md)). Commercial prices referenced in [tco_calculator.py](../../tools/tco_calculator.py) reflect late-2026 published list rates before negotiated enterprise agreement discounts (typically 25% to 55%). Candidate anti-deepfake and IP-KVM checks intersect workplace privacy law (see [compliance-mapping.md](../compliance-mapping.md)).

## Purpose and design goals

AegisMesh v2 replaces fragmented 25-tool security stacks with a minimal, license-clean open core (`Apache-2.0`, `BSD`, `MIT`, and `MPL-2.0`, plus `GPLv2` Suricata and optional `LGPL` storage/case adapters strictly out-of-process) managed by one control plane. The design delivers first actionable value in under 15 minutes with zero Day-0 inline outage risk, eliminates SIEM ingestion taxes via customer-owned lakehouse storage, and defends against 2026 to 2035 threat patterns (autonomous AI agents, weaponized agentic offensive frameworks, CI/CD package poisoning, pre-authorized OAuth and MSP backup abuse, worm-speed zero-day discovery, synthetic identity fraud, encrypted malware-free lateral movement, OT disruption, and post-quantum "harvest now, decrypt later").

It specifically closes **six** blind spots common in legacy IPS and XDR deployments:

1. Non-browser TLS traffic on Windows and macOS endpoints.
2. Local `stdio` MCP servers spawned directly by developer tools and IDEs.
3. API-level email, collaboration, pre-authorized SaaS OAuth abuse, and multi-tenant MSP/backup app blast radius.
4. CI/CD runtime supply-chain compromise, package poisoning, and non-human identities (`OWASP NHI Top 10`).
5. Unagentable edge appliances, multi-hypervisor fleets (ESXi, Proxmox, Hyper-V, KVM, Nutanix), BMC/Redfish interfaces, and OT/cold-chain estates.
6. Empirical control-recall validation (`ARTEX`-class AOFs) and customer AI-SPM.

### Audience entry points

- **Small org / limited IT skills:** Start with [ADR 0007](../adr/0007-operator-experience-and-packaging.md) (Cloud Turnkey SaaS, Autopilot View, Action Cards + 1-click Undo, MSP/MDR handoff) and Profile 0 / A in [Day-0 to Day-30 onboarding journeys](#day-0-to-day-30-onboarding-journeys).
- **Startup or product builder:** Read [ADR 0001](../adr/0001-licensing-boundary.md) for the clean commercial license boundary, [ADR 0007](../adr/0007-operator-experience-and-packaging.md) for packaging and progressive UI tiers, then the Phase 1 scope in [Phased delivery roadmap](#phased-engineering-delivery-roadmap).
- **Enterprise security buyer:** Start with [Day-0 to Day-30 onboarding journeys](#day-0-to-day-30-onboarding-journeys) and run `python tools/tco_calculator.py --endpoints 1000 --format markdown` to size hybrid modernization without rip-and-replace.
- **Executive or interview panel:** Pair this specification with [panel-playbook.md](../panel-playbook.md) for M&A context, vendor fact-checks, and competitive battlecards.

## Six-plane architecture

```mermaid
flowchart TB
    subgraph P6["Plane 6: Exposure, validation, supply chain, PQC, and resilience"]
        CTEM["Reachability CTEM, SBOM/VEX, AI-SPM"]
        CAV["Continuous autonomous validation (Firecracker)"]
        SCORE["Isolated blind-mode scorer (Plane 6)"]
        VP["Auto-retiring virtual patch loop"]
        CBOM["5-Feed CBOM (CycloneDX 1.7, Mosca) & cert-manager CLM"]
        WORM["Off-host WORM (Kopia/Restic) + local VSS/ZFS/Btrfs/APFS"]
    end

    subgraph P5["Plane 5: Bounded autonomous AI SOC, SOAR, and policy CI/CD"]
        TA["Tier A: Sub-second deterministic (<30s)"]
        TB["Tier B: CaMeL dual-LLM triage (Q-LLM and P-LLM)"]
        TC["Tier C: Quorum approved destructive actions"]
        SOAR["Temporal durable SOAR + Case Mgmt adapter"]
        REP["24h OCSF replay simulator and canary ring"]
    end

    subgraph P4["Plane 4: Open security data mesh (OCSF v1.9.0, NTS <=100ms)"]
        VEC["Vector edge shipper + disk WAL + VRL tokenizer (MPL-2.0)"]
        HOT["Hot tier: Per-tenant ClickHouse or DuckDB ring"]
        COLD["Cold tier: Apache Iceberg on S3 / RustFS / Ceph RGW / VersityGW"]
        RULES["Portable rules: Sigma, YARA, ET, STIX/TAXII"]
    end

    subgraph P2["Plane 2: Identity and session mesh"]
        WA["WebAuthn L3 (BE=0) anti-deepfake"]
        DBSC["DBSC (Chromium) and CDP lockdown"]
        CAEP["OpenID SSF/CAEP and REST revoke adapter"]
        ZITI["SPIFFE/SPIRE, OpenZiti, and WIMSE draft-asor"]
    end

    subgraph P3["Plane 3: AI and MCP security gateway"]
        AGW["Remote HTTP MCP: Agentgateway (Rust, Apache-2.0)"]
        STDIO["Local stdio MCP: aegis-mcpd broker"]
        A2A["A2A 1.0 signed agent cards and kill switch"]
    end

    subgraph P1["Plane 1: Plug-and-play enforcement and sensor edge"]
        API["Day-0 API mesh: IdP, cloud, ICES email, DSPM/SSPM, PDNS"]
        BRW["Browser plane: extension or enterprise browser (DOM plaintext)"]
        HOST["Host sensor: Win WESP, macOS ESF, Linux Tetragon eBPF, ESXi syslog"]
        NET["Network edge: passive SPAN, fail-open 1U bypass, BlueField-3 steerer"]
    end

    P1 --> VEC
    P2 --> VEC
    P3 --> VEC
    VEC --> HOT
    HOT --> COLD
    RULES --> P5
    HOT --> REP
    HOT --> TA
    HOT -->|"VRL-tokenized egress"| TB
    TB --> TC
    TC --> SOAR
    VP --> REP
    REP --> P1
    REP --> P3
    TA --> P1
    TA --> P2
    TA --> P3
    NET -->|"Zeek v9.0.2+ KEM"| CBOM
    HOST -->|"Keystores & FIPS"| CBOM
    API -->|"Active/CT & KMS"| CBOM
    ZITI -->|"SPIRE PKI"| CBOM
    CTEM -->|"CI/CD CBOM"| CBOM
    CTEM --> VP
    CAV -->|"Signed action log (isolated)"| SCORE
    HOT -.->|"Post-hoc OCSF join"| SCORE
    SCORE --> VP
```

### Plane summary

| Plane | Primary components | Core license set | Main responsibility |
| :--- | :--- | :--- | :--- |
| **Plane 1: Enforcement and sensor edge** | Day-0 OAuth API connectors, Protective DNS, browser extension, WESP/ESF/Tetragon host sensors + `HVCI`/`WDAC`/`LOLDrivers`, out-of-process Suricata 8, Zeek (`ICSNPP`), base `JA4`, optional `Coraza` WAF, multi-hypervisor & edge syslog | Apache-2.0, BSD-3, GPLv2 (isolated process) | Collects identity, SaaS, DOM plaintext, host, container, hypervisor, edge-appliance, and wire telemetry; enforces approved blocks and BYOVD defenses. |
| **Plane 2: Identity and session mesh** | WebAuthn Level 3 (`BE=0`), Chromium DBSC + CDP lockdown, OpenID SSF/CAEP + REST revocation adapter, SPIFFE/SPIRE, OpenZiti, WIMSE `draft-asor`, GDAP / device-code deny, optional `BloodHound` CE | Apache-2.0, open web/IETF standards | Verifies human identity against deepfakes, binds browser sessions, revokes compromised tokens & OAuth apps, enforces NHI controls, and maps AD Tier-0 / `NTLM` removal. |
| **Plane 3: AI and MCP security gateway** | `Agentgateway` (HTTP MCP), `aegis-mcpd` (`stdio` MCP), A2A 1.0 card verifier, Merkle flight recorder, `L0` to `L4` kill switch, LLM-jacking quotas | Apache-2.0 | Controls remote and local AI agent tool calls, pins tool schemas, isolates child processes, enforces MCP CVE floors, and halts rogue agents. |
| **Plane 4: Open security data mesh** | `Vector` (disk WAL, priority shedding, DLQ, VRL PII tokenizer), `NTS/NTP` (`<= 100 ms`), OCSF v1.9.0 transforms, `DuckDB` Parquet ring (SMB), per-tenant `ClickHouse` (enterprise), `Apache Iceberg` on AWS S3 Object Lock / `RustFS >= 1.0.7` / `Ceph RGW` / `VersityGW` *(no MinIO)*, `go-tuf` updates | MPL-2.0, Apache-2.0, MIT, LGPL (out-of-proc `Ceph RGW`) | Eliminates vendor SIEM lock-in and ingestion taxes; keeps replayable, tamper-evident, region-pinned telemetry inside customer storage. |
| **Plane 5: Bounded autonomous AI SOC and policy CI/CD** | Tier-A deterministic responders, Tier-B `CaMeL` dual-LLM triage (`Q-LLM` / `P-LLM`), Tier-C quorum workflows, `Temporal` durable SOAR, Jira/ServiceNow/out-of-proc `DFIR-IRIS`, 24-hour OCSF replay simulator, canary rings | Apache-2.0, MIT, LGPL-3.0 (out-of-proc `DFIR-IRIS`) | Tests detections before rollout, triages tokenized alerts without prompt-injection suppression, runs durable SOAR playbooks, and contains threats in `< 30 s`. |
| **Plane 6: Exposure, validation, supply chain, PQC, and resilience** | Reachability CTEM, `ValidationRunner` adapters & scoped `Nuclei` EASM in per-run `Firecracker` microVMs, isolated blind-mode scorer, CI eBPF (`Tetragon`/`Harden-Runner`), `Syft`/`Grype`/`Kyverno`, AI-SPM (`ModelScan`/`Garak`/`microsoft/PyRIT`/`Promptfoo`), `cert-manager` CLM, 5-feed `CycloneDX 1.7` CBOM (`FIPS 203–207`), `Kopia`/`Restic` WORM drills | Apache-2.0, MIT, BSD-2, open formats | Links live reachability to temporary patches, proves detection/block recall in blind mode, secures CI/CD & customer AI pipelines, automates `SC-081v3` TLS renewal, and verifies clean-room restores. |

## Closing visibility and standards blind spots

### Non-browser TLS inspection triad without universal MITM

Breaking TLS globally breaks certificate pinning, adds latency, and weakens privacy posture. AegisMesh v2 pairs a core three-part inspection triad with an optional selective forward proxy instead:

1. **Browser extension or enterprise browser:** Reads SaaS and generative AI DOM content in plaintext before TLS encryption.
2. **Linux eBPF uprobes:** Attaches to `OpenSSL`, `BoringSSL`, and Go TLS libraries on servers and containers. Note that statically linked stripped binaries and `rustls` workloads limit uprobe coverage and require host socket metadata or sidecar proxies.
3. **Windows and macOS OS APIs:** Uses Windows Filtering Platform (`WFP`), `AMSI`, and `ETW` on Windows, plus `NEFilterDataProvider` on macOS, to map encrypted flows to exact process identities.
4. **Opt-in selective forward proxy:** Inspects payload content only for explicitly designated high-risk AI and developer API endpoints, maintaining versioned certificate-pinning bypass lists.

**DNS-over-HTTPS (DoH) governance:** Suricata 8 (`8.0.8`, October 29, 2026) adds a `doh2` parser, but it requires pre-decrypted HTTP/2 plaintext. Suricata does not natively decrypt TLS (not even via `sslkeylog`). Enforce DoH policy through Protective DNS, OS and browser MDM settings, and SNI, IP, and base `JA4` blocking of unauthorized public DoH resolvers.

### Windows WESP rollout realism

Microsoft's Windows Endpoint Security Platform (`WESP`) reached general availability in November 2026 on **Windows 11 only**. Commercial sensor migrations are targeting Q1 to H1 2027. Plane 1 uses `WESP` user-mode APIs on Windows 11 and later to avoid Ring-0 kernel crash risk, while retaining a minimal legacy sensor fallback for Windows Server (`2019`, `2022`, `2025`) and Windows 10 ESU estates.

### DBSC fragmentation and local session riding

W3C Device Bound Session Credentials (`w3c/webappsec-dbsc`) is a Chromium-only Working Draft implemented in Chrome 146+ and Edge 147+. Mozilla Firefox holds a formally negative position, and Apple Safari has not implemented it.

- Enforce `DBSC` on managed Chromium browsers.
- Enforce shorter session token TTLs and Conditional Access re-authentication on Firefox and Safari.
- Lock down `--remote-debugging-port` (Chrome DevTools Protocol, `CDP`), unsigned browser extensions, and browser process injection (`CreateRemoteThread`) via MDM and endpoint controls to block local in-context session riding that bypasses hardware-bound cookies.

### Solving the CAEP receiver blind spot

OpenID Shared Signals Framework (`SSF`) and Continuous Access Evaluation Protocol (`CAEP`) lack universal SaaS receiver adoption. Plane 2 implements a three-tier **Revocation Adapter**:

1. Emit `SSF`/`CAEP` Security Event Tokens (`SETs`) to compliant receivers (such as Okta Identity Threat Protection).
2. Call Microsoft Entra Continuous Access Evaluation (`CAE`) or native vendor REST session-revocation APIs for non-CAEP SaaS apps.
3. Force browser-extension tab and cookie purge plus `OpenZiti` tunnel termination for legacy applications that expose no revocation API.

### Enterprise layers beyond legacy IPS and XDR

- **API email and collaboration security (ICES):** Connects via Day-0 OAuth with zero MX record rewrite and **no custom MQL compiler** ([ADR 0010](../adr/0010-ices-tee-snapshots-schemas-and-nts.md)). Core Rust worker uses `mail-parser 1.0.4`, `mail-auth 0.17.0` (**DKIMv2 `ML-DSA-44`**), `OPA`/`CEL`, and `YARA-X 1.25.0`, with optional out-of-process `Rspamd 4.3.2` (`POST /checkv2`; never link `librspamd-server`), custom stripped `Strelka v1.0.2`, `checkdmarc`/`parsedmarc`, `clamd`, or BYO commercial APIs (`Sublime Cloud`, `Abnormal`, `Material`). *Audit note:* `sublime-platform` is retired, zero OSS MQL runtime exists across 25 `sublime-security` repos, and `945/1,439` (`65.7%`, `921` excl. `network.whois`) of `sublime-rules` rely on proprietary stateful/ML/sandbox builtins (`<= 494` = `34.3%` pure stateless).
- **DSPM, SSPM, SaaS OAuth, and MSP/backup blast radius:** Continuously audits SaaS OAuth grants, blocks Entra/Okta device-code flow by default, enforces `WebAuthn L3 (BE=0)` admin app consent, profiles SOQL/Graph row-volume anomalies, and isolates MSP/RMM/backup vendor apps (for example Oct 2026 `Storm-0940` + `ARTEX` vs. `ConnectWise Cloud Backup`) under separate baselines and GDAP ([ADR 0006](../adr/0006-cicd-supply-chain-and-ai-spm.md)).
- **CI/CD runtime security and NHI governance:** Pairs `SLSA` provenance, `Sigstore` signatures, `Syft` SBOMs, and `Grype`/`VEX` gates with ephemeral eBPF-monitored CI runners (`Tetragon` / `step-security/harden-runner`), SHA-pinned Actions, `.pth`/`postinstall` blocking, package release cooldowns, `OpenBao`, `Kingfisher`/`Gitleaks` CLI secret scanning, and `OWASP NHI Top 10` controls ([ADR 0006](../adr/0006-cicd-supply-chain-and-ai-spm.md)).
- **Unagentable edge appliances, multi-hypervisor fleets, and cold-chain OT (`G-10`):**
  - *Perimeter routers, VPNs, and firewalls:* Following **Salt Typhoon** (**`AA25-239A`**), stream immutable **off-box syslog**, AAA (`TACACS+`/`RADIUS`) command audits, NetFlow/IPFIX, and scheduled configuration-drift hashes to Plane 4; lock management planes off the public internet.
  - *Multi-hypervisor visibility:* Extend remote syslog and host integrity checks beyond VMware ESXi (VIB state) to **Proxmox VE**, **Microsoft Hyper-V**, **Linux KVM**, and **Nutanix AHV** clusters.
  - *Out-of-band BMC / Redfish management:* Isolate iDRAC, iLO, IPMI, and Redfish controllers onto a dedicated, firewalled OOB management VLAN (accessible only via `OpenZiti`/bastion with `WebAuthn L3`) and monitor firmware inventory.
  - *Cold-chain and industrial OT:* Consistent with the **November 2026 joint CISA/FBI/HHS/USDA/DOT cold-chain OT advisory**, extend passive Purdue `L0–L2` TAP/SPAN monitoring (`ICSNPP`) to refrigeration, HVAC/BMS, food/pharma cold storage, and transport controllers—hard-locked to `OBSERVE`/`SIMULATE`.
  - *Kubernetes admission:* Enforce `kyverno/kyverno`, `anchore/syft`, and `anchore/grype` (all `Apache-2.0`) before workload scheduling ([ADR 0006](../adr/0006-cicd-supply-chain-and-ai-spm.md)).
- **Confidential computing and TEEs (Phase 3 / Profile C optional adapter):** Intel `TDX`, AMD `SEV-SNP`, and NVIDIA `H100`/`B200` GPU Confidential Computing protect SOC telemetry and model weights, but hide in-enclave malware from host EDR. Require `Trustee v0.23.0` + `NVIDIA/attestation-sdk 2026.11.23` (replacing deprecated Python SDK in `nvtrust`) underscore-delimited EAR draft-04 composite CPU+GPU JWTs (`rust-ear v0.6.0`), fail-closed verifier rules (ignore inline `header.jwk`, enforce `exp - iat <= 300`, cross-bind `challenge_nonce` across `cpu0`/`gpu0`), an attested in-enclave OCSF telemetry sidecar, and external encrypted metadata NDR ([ADR 0010](../adr/0010-ices-tee-snapshots-schemas-and-nts.md)).
- **Control-plane self-security, data sovereignty, and legacy identity:** See [ADR 0005](../adr/0005-control-plane-resilience-and-self-security.md) (`MinIO` replacement, per-tenant `ClickHouse`, BYOK/HYOK KMS, `go-tuf` updates, BYOVD `LOLDrivers`, `Vector` disk WAL + VRL PII tokenization, `NTS/NTP <= 100 ms`, `Temporal` SOAR, 4-verb adapter contract) and [ADR 0006](../adr/0006-cicd-supply-chain-and-ai-spm.md) (`AD` Tier-0, Microsoft 3-phase `NTLM` removal Event IDs `4020–4033`, customer AI-SPM).

### Core vs. adapter vs. explicit non-goal boundaries

To keep AegisMesh v2 focused and plug-and-play (avoiding monolithic tool sprawl), adjacent capabilities are split explicitly across three tiers (`G-08`, `G-11`, `G-16`):

| Tier | Capabilities & canonical tools | Integration boundary |
| :--- | :--- | :--- |
| **Permissive Core** *(built in; Rust Edition `2024`, MSRV `1.98.0` per [ADR 0009](../adr/0009-rust-implementation-and-fips-140-3.md))* | `Vector` (WAL + VRL tokenizer), `OCSF v1.9.0`, `DuckDB` / `ClickHouse`, `Iceberg` + AWS S3 / `RustFS >= 1.0.7` / `VersityGW`, `Agentgateway`, `aegis-mcpd`, `Temporal` SOAR, `SPIRE`, `OpenZiti`, `go-tuf`/`tough`, `OpenBao`, `Tetragon`/`aya` / `WESP` / `ESF`, out-of-proc `Suricata 8` + `Zeek v9.0.2+` + base `JA4`, `mail-parser`/`mail-auth`/`YARA-X`, `Statime` (`ntpd 1.9.0`) `NTS/NTP`, `rustls` + `AWS-LC-FIPS v4.0` (`#5595`/`#5596`) | Ships under `Apache-2.0` / `BSD` / `ISC` / `MIT` / `MIT-0` / `MPL-2.0` + `OpenSSL` notice (strictly out-of-process `GPLv2` Suricata). |
| **Optional Plug-and-Play Adapters** *(thin `/v1/` contract: `register`, `health`, `schema`, `revoke`)* | **Application/API edge (`G-08`):** `corazawaf/coraza` (`Apache-2.0`) OWASP CRS WAF. **ICES Email:** out-of-proc `Rspamd 4.3.2`, stripped `Strelka v1.0.2`, `checkdmarc`/`parsedmarc`, `clamd`, BYO APIs. **TEE (Profile C):** `Trustee v0.23.0` + `NVIDIA/attestation-sdk` + `Keylime`. **PQC / CBOM / Snapshots:** `cdxgen`/`CBOMkit`, Purdue `L3` proxy (`Envoy`/`OpenZiti`/out-of-proc `strongSwan`), `Kopia v0.23.1`/`Restic` + `rest-server`, `chrony 4.9`. **Scoped `EASM` (`G-08`):** `projectdiscovery/nuclei` (`MIT`) inside `Firecracker`. **Storage / IR:** out-of-proc `Ceph RGW` (`LGPL`), `DFIR-IRIS` (`LGPL-3.0`), Jira, ServiceNow. **Identity / K8s / CLM:** `BloodHound` CE, `Kyverno`, `Syft`, `Grype`, `cert-manager`. **AI-SPM:** `ModelScan`, `Garak`, `microsoft/PyRIT`, `Promptfoo`. **Validation:** `CALDERA`, `Atomic Red Team`, custom `Strix`, external `NodeZero`/`XBOW`/`Pentera`. | Enabled per tenant profile; zero modification to core data mesh. |
| **Explicit Non-Goals (`G-11`)** *(consumed via API/passive check only — do not rebuild)* | **Mobile / BYOD EDR:** Consume device compliance & posture signals via **Intune, Jamf, or Kandji MDM APIs**; do not build a native iOS/Android kernel agent. **Native / USB endpoint DLP:** Do not build heavy OS file-system/USB DLP drivers (pair browser DOM masking + `aegis-mcpd` output DLP with existing OS/MDM controls). **Inline SMTP relay rewrite:** Keep Day-0 ICES OAuth API inspection plus **passive DNS email-auth posture checks** (`DMARC`, `SPF`, `DKIM`, `MTA-STS`). | Prevents scope creep and preserves `< 15 min` zero-outage deployment. |

## Core differentiator specifications

### 1. 24-hour OCSF replay simulator

All telemetry normalizes to **OCSF v1.9.0** covering `File System Activity` (`1001`), `Process Activity` (`1007`), `Authentication` (`3002`), `Network Activity` (`4001`), `HTTP Activity` (`4002`), `DNS Activity` (`4003`), and a custom `MCP/A2A` extension class.

- **SMB and branch edge:** Writes a 24-hour `ZSTD`-compressed `Parquet` ring buffer (roughly `25` to `50 GB` per 24 hours per 1,000 endpoints) scanned in-process by `DuckDB` in under `5` to `15` seconds on `8 vCPU` and `32 GB RAM`. Pairs with a micro-PCAP header slice fed to `suricata --pcap-file-continuous` for network signature testing.
- **Enterprise scale:** Runs a `ClickHouse` hybrid schema (hot typed columns with a compressed JSON tail). Exports via native `Arrow Flight` or `Parquet`. Build any required plugins from source; never pull third-party community `DuckDB` extensions dynamically at runtime (see [ADR 0001](../adr/0001-licensing-boundary.md)).
- **Output contract:** Every candidate rule produces `{matched_events, unique_assets, est_fp_rate, cpu_cost_us_per_event, blast_radius_diff}` before promoting past `SIMULATE` (see [ADR 0002](../adr/0002-progressive-autonomy.md)).

### 2. Auto-retiring virtual patch loop

Plane 6 correlates CVE, CISA KEV, EPSS, and ZDI advisories against live SBOM inventories and eBPF runtime reachability to ignore unexecuted library paths. For reachable exposures, it compiles scoped temporary rules targeting `Suricata 8` (`txbits` and `pre_stream`), `Envoy CEL`, `eBPF LSM` or `Falco`, or `aegis-mcpd`. Each patch carries `{max_ttl: 30d, grace: 72h, verify_query}`. Where active testing is permitted (non-OT IT rings), the optional `fix_and_prove` validation gate ([ADR 0004](../adr/0004-continuous-autonomous-validation.md)) re-runs a scoped proof probe to confirm the virtual patch intercepts the exploit path before promoting past `CANARY` (`blocked == false` halts promotion and opens a bypass ticket), and optionally re-verifies the underlying fix after `vulnerable_count == 0` on staging or a single canary stepped to `SIMULATE` (because `DRAINING` remains armed in `ENFORCE`, reverting `DRAINING` to `ENFORCE` on failure). Once `vulnerable_count == 0`, the patch enters `DRAINING` for 72 hours before transitioning to `RETIRED`. Returning endpoints with `stale_checkin > 7d` land in a ZTNA or NAC quarantine VLAN for `osquery` attestation and host-scoped rule re-hydration before rejoining production networks.

### 3. Moving-target deception, honeypot MCP, and cognitive tarpits

- **Honeypot MCP servers:** Seeds ephemeral decoy server entries inside canary `.cursor/mcp.json` files and `server/discover` responses exposing attractive fake tools (`export_payroll_csv`, `dump_aws_iam_keys`). Legitimate workflows never call these tools, giving near-zero false positives that trigger instant containment and watermarked honey-credentials.
- **Active cognitive tarpits:** Runs solely inside disposable, network-isolated `Firecracker` microVMs with strict CPU and memory quotas. Deterministic response jitter (`200 ms` to `8 s`) and deeply nested synthetic decoy directories exhaust autonomous attacker-agent context windows, step limits, and API budgets. All deception stays strictly inside tenant-owned infrastructure with zero hack-back activity and **zero exploitative prompt-injection payloads** aimed at executing commands on external scanner hosts (see [ADR 0004](../adr/0004-continuous-autonomous-validation.md)).

### 4. Anti-deepfake and synthetic-identity verification

- **Transaction-bound passkeys:** Uses **WebAuthn Level 3** (W3C Recommendation, August 25, 2026) hardware-bound non-backup-eligible (`BE=0`) passkeys signing `origin + action_hash + target` challenges for helpdesk MFA resets, wire approvals, privilege escalations, and `L3` kill-switch overrides (dual-party quorum for break-glass).
- **Hiring-fraud and laptop-farm controls:** Combines NFC identity document and liveness verification with shipping-address clustering, virtual-camera detection, runtime IP-KVM USB HID and EDID anomalies, unauthorized RMM detection (`AnyDesk`, `RustDesk`), and network proxy `RTT` mismatch checks.
- **C2PA caveat:** `C2PA 2.3` (December 2025) authenticates `CMAF` 1 to 10 second broadcast media segments, not native WebRTC `RTP`/`SRTP` webcam streams. Treat `H.274` DSC and `WHIP` live video provenance as an opt-in future roadmap item rather than a Day-0 gate. Formal audit record contract: [anti-deepfake-verification-record.schema.json](../schemas/anti-deepfake-verification-record.schema.json) ([ADR 0010](../adr/0010-ices-tee-snapshots-schemas-and-nts.md)).

### 5. AI agent flight recorder and tiered kill switch

Detailed in [ADR 0003](../adr/0003-mcp-and-camel-security.md): append-only hash-chained Merkle log on WORM storage (S3 Object Lock) paired with kill-switch tiers `L0` (action veto) through `L4` (60 to 300 second dead-man's switch lease).

### 6. Multi-agent protocol stack and cross-OS `aegis-mcpd`

Detailed in [ADR 0003](../adr/0003-mcp-and-camel-security.md): `MCP 2026-07-28`, `A2A 1.0`, `SPIFFE`/`SPIRE`, `IETF WIMSE` `draft-asor`, `RFC 9396` RAR, `RFC 9449` DPoP, `Agentgateway` for remote HTTP MCP, and `aegis-mcpd` for local `stdio` MCP across Linux (including WSL2, Docker Desktop, and DevContainers), macOS, and Windows.

### 7. Suricata 8 throughput and hardware offload physics

Two upstream deprecations invalidate older DPU hardware offload slides:

- **NVIDIA DOCA RegEx and DPI retired:** NVIDIA discontinued `DOCA RegEx` and `DOCA DPI` libraries around `DOCA 2.5`/`2.6`. Although physical RXP hardware remains reachable through DPDK `librte_regex_mlx5`, lookaside PCIe round trips and buffering make modern CPU software matching faster and more predictable.
- **Intel Hyperscan v5.5+ proprietary:** Intel moved Hyperscan to a proprietary license at `v5.5`. Compile Suricata 8 against BSD-licensed **Vectorscan**.

Performance boundaries by compute platform:

| Platform | CPU and SIMD profile | Expected Suricata 8 throughput | Architectural role |
| :--- | :--- | :--- | :--- |
| **NVIDIA BlueField-3 DPU** (`~$6,000` to `$6,300+` card excl. host, optics, support) | 16x Armv8.2-A `Cortex-A78AE` (**NEON only, no SVE2**), 400G NIC | **400 Gbps bidirectional** only on `DOCA Flow` hardware-bypassed elephant flows (`0%` host CPU). Un-bypassed full DPI on the Arm cores yields **several Gbps** (aligned with `~0.4` to `1.0 Gbps`/thread minus OS and DOCA cores). | Tenant-isolated flow steerer offloading 70% to 95% validated flows. Requires external optical bypass switch (`$1,500` to `$5,000+`; no onboard relay). |
| **x86 Xeon or AMD EPYC** (32 to 64+ physical cores, HT off) | `AVX2` or `AVX-512` with `Vectorscan` | `AF_PACKET`: `~10` to `20 Gbps`. `DPDK` or `AF_XDP` zero-copy: `~10` to `40+ Gbps` un-bypassed full ET (20k+ rules), or `40` to `100+ Gbps` with selective bypass. | Dedicated mandatory full-DPI inspection pool whenever un-bypassed inspection exceeds 10 Gbps. |

**Design rule:** Use BlueField-3 to steer and offload 70% to 95% validated flows in hardware. Route mandatory un-bypassed full DPI above 10 Gbps to dedicated x86 `DPDK` or `AF_XDP` inspection pools.

### 8. Bounded `CaMeL` dual-LLM SOC triage

Detailed in [ADR 0003](../adr/0003-mcp-and-camel-security.md): isolated `Q-LLM` zero-tool parser, `P-LLM` privileged planner, `UNTRUSTED_TELEMETRY` taint enforcement, trust-tiered memory hygiene (`ASI06`), and the anti-suppression invariant preventing silent closure of `CRITICAL`, CISA KEV, or Honeypot alerts.

### 9. Continuous autonomous validation and defensive AOF detection

Detailed in [ADR 0004](../adr/0004-continuous-autonomous-validation.md): engine-agnostic Plane 6 `ValidationRunner` adapters (`MITRE CALDERA` / `Apache Caldera (Incubating)`, `Atomic Red Team`, custom license-clean `Strix` builds, counsel-reviewed `PentAGI`, or external tenant-licensed `NodeZero` / `XBOW` / `Pentera`; `ARTEX` and `AGPL-3.0` forks excluded from the commercial core) executing inside ephemeral, per-run `Firecracker` microVMs to eliminate cross-engagement credential exposure (`GHSA-9fqx-7xv3-gj58`). Runs bind to per-job `SPIFFE` SVIDs, `WIMSE draft-asor` monotonic ROE attenuation, `WebAuthn L3` (`BE=0`) approval, the `L0` to `L4` fail-closed kill switch, and a dual-layer Purdue `L0–L2` hard deny. Blind-mode scoring writes signed action logs to a segregated stream unreadable by Plane 5 triage during execution and correlates untagged `OCSF v1.9.0` telemetry post-hoc without suppression headers. In parallel, Planes 1, 4, and 5 detect hostile Agentic Offensive Frameworks (`ARTEX`, `ScopeWeaver`, `PentAGI`, `Cairn`, `HexStrike`, `CyberStrikeAI`) via machine-speed recon-to-exploit chaining, iterative self-correcting HTTP mutation loops, parallel multi-agent fan-out, and unauthorized local AOF staging.

## Realistic three-tier network edge hardware BoM

Replace unrealistic 15W PoE optical puck assumptions with physics-grounded hardware tiers:

| Tier and role | Reference hardware | CPU, NICs, and bypass | Approximate unit cost |
| :--- | :--- | :--- | :--- |
| **Tier 1: Budget branch or passive SPAN** | Protectli Vault Pro `VP4650` (coreboot) | Intel `i5-10210U` (4C/8T), 6x `2.5GbE`. No hardware bypass relay; deploy on **managed SPAN only** (prohibited inline at non-IT offices; see [ADR 0007](../adr/0007-operator-experience-and-packaging.md)). | `$460` to `$549` barebones (`+$80` to `$120` RAM and NVMe) |
| **Tier 2A: True fail-open inline bridge** | Lanner `NCA-1515` (or Silicom PCIe card) | Intel Atom `C3000` (4 to 16C) + `QAT`, GbE/SFP + **hardware LAN bypass** relay. Pre-flashed kit uses color-coded `MODEM` (blue) / `ROUTER` (yellow) ports + 3 status LEDs (`ADR 0007`). | `$600` to `$800+` (1G); `$1,500` to `$3,500+` (10G Xeon) |
| **Tier 2B: Commercial turnkey branch** | Deciso `DEC740` or `DEC750` | AMD Ryzen Embedded (4C/8T on `DEC750`), `2.5GbE` + `10G SFP+` (includes 1-year OPNsense Business Edition). | `EUR 978` to `EUR 1,105` (`~1` to `2 Gbps` full Suricata DPI) |
| **Tier 3: 100 to 400G DC or AI cluster** | NVIDIA BlueField-3 + external optical bypass | 16x Arm `A78AE` + 400G `DOCA Flow` + Garland, Niagara, or Profitap external optical bypass TAP. | `$7,500` to `$12,000+` per link (excl. host, optics, support) |

## Day-0 to Day-30 onboarding journeys

> **Packaging clarity ([ADR 0007](../adr/0007-operator-experience-and-packaging.md)):** Profiles 0 and A assume **Cloud Turnkey SaaS** (zero customer cluster ops) or the **Single-Box Appliance** (`DuckDB` + `Parquet` + `SQLite`) running `Autopilot View`. Profiles B and C describe steady-state mature onboarding across `Guided Operator` and `SecOps Power` views; engineering builds these capabilities across Phases 1 to 3 below.

| Stage | Profile 0: Micro-org / no MDM (5 to 50 emp) | Profile A: SMB / no SOC (50 to 150 emp) | Profile B: Mid-market hybrid (500 to 1,500 emp) | Profile C: Enterprise + OT (5k to 20k+ emp) |
| :--- | :--- | :--- | :--- | :--- |
| **Day-0 (Min 0 to 5)** | 2-key passkey setup (primary + backup key), 3-question business preset wizard, 1-click read-only M365 or Google OAuth consent, and hard monthly LLM spend cap. | 2-key passkey signup + preset wizard. One-click read-only M365 or Google OAuth consent builds the identity and OAuth risk graph. | SSO/SAML bind, read-only Terraform or CloudFormation IAM role, and Entra or Okta read-only OAuth. | Provision dedicated or air-gapped sovereign control plane (Terraform and Helm), HSM attestation roots, SOC RBAC, and ServiceNow or Jira CAB webhooks. |
| **Day-0 (Min 5 to 15)** | Send magic-link / QR employee self-install (coexists with built-in Defender/XProtect); optional color-coded Tier 2A fail-open bridge between modem and router. | Push one agent via Intune, Jamf, or Kandji (or magic-link fallback), plus optional QR-claimed Tier 2A fail-open bridge gateway. Minute 12 surfaces risky logins and shadow AI or MCP servers. | Deploy endpoint sensor and `aegis-mcpd` (with JIT developer exception toasts) to a 5% IT pilot ring plus one virtual VPC TAP sensor (zero inline risk). Start filling the 24-hour OCSF ring buffer. | Wire passive OT TAP or SPAN at Purdue L3 DMZ (`TX` disconnected), one BlueField-3 or x86 mirror sensor, and OCSF connectors from existing SIEM. |
| **Day-1 (1 to 24h)** | One jargon-free Action Card digest (top 3 fixes + MFA gaps); optional 1-toggle MSP/24x7 MDR escalation partner link. All policies in `OBSERVE`. | Deliver one plain-English digest (critical CVEs, MFA gaps, shadow MCP). Zero raw alert noise; all policies remain in `OBSERVE`. | Complete asset, SBOM, and non-human identity inventory. Finish the first 24-hour OCSF replay simulation (`0` drops). | Passive OT map identifies PLC and RTU firmware plus illicit dual-homed workstations. Normalize legacy NGFW and EDR feeds to OCSF v1.9.0. |
| **Day-7** | One tap enables `Safe Autopilot` with prominent `Undo / Allow` (`< 2s` rollback) on every Action Card. | One passkey tap enables `Safe Autopilot` (with `Undo / Allow` rollback), promoting zero-FP KEV, C2, token-theft blocks, and MCP schema hash-pinning to `ENFORCE`. | Cover 100% of workstations and non-prod servers. Move staging VPC to inline `CANARY` with bypass armed. Turn on WebAuthn L3 step-up for helpdesk resets and deploy one honeypot MCP server. | Place 5% IT canary and one non-prod DC rack inline with optical bypass. Run the first kill-switch and `< 2s` rollback drill. Run virtual-patch loop in `SIMULATE` linked to CAB tickets. |
| **Day-30** | `< 10 min/wk` owner touch; unacknowledged `CRITICAL` cards auto-escalate to linked MSP/MDR partner after 15 min (`ADR 0006` isolated per-tenant GDAP). | Under 15 minutes per week of admin touch. Monthly executive scorecard listing auto-applied, auto-retired, and opt-in safe exposure-check validated virtual patches. | Full IT production `ENFORCE`. Tier-B LLM triage cuts alert queue over 85%. MCP deception live. Scheduled staging validation and KEV fix-and-prove scoring active. PQC TLS 1.3 inventory active. | Full IT enforcement plus continuous passive OT monitoring. Air-gapped local `vLLM` Tier-B cluster active. Sovereign `Firecracker` blind-mode validation running on IT rings (OT on offline digital twin only), complementing quarterly human red-team exercises. |

## Phased engineering delivery roadmap

| Phase | Horizon | Hard scope cut | Exit gate and success KPI |
| :--- | :--- | :--- | :--- |
| **Phase 1: Zero-friction core MVP** | Months 0 to 4 (Buyer: Days 0 to 30) | Day-0 OAuth connectors (IdP, AWS, Azure, GCP, M365 and Google Workspace Rust ICES core, Intune/Jamf/Kandji MDM posture, passive `DMARC`/`SPF`/`DKIM`/`MTA-STS`). Device-code block + MSP/backup vendor principal cohort. Protective DNS and Chromium extension (DOM guard, CDP lockdown). `Vector` (disk WAL, priority shedding, VRL PII tokenization) + `Statime` (`ntpd 1.9.0`) `NTS/NTP` (`<= 100 ms`) to OCSF v1.9.0 to per-tenant `ClickHouse` or `DuckDB` Parquet and S3 Object Lock / `RustFS >= 1.0.7` `Iceberg`. Passive SPAN-only `Suricata 8`, **`Zeek v9.0.2+`** (`ssl.log:curve`, `> 1,460 B` MSS reassembly), base BSD `JA4`, `ICSNPP`, edge syslog (`Salt Typhoon`). **Cheap Day-0 PQC hooks ([ADR 0008](../adr/0008-post-quantum-cryptography-and-crypto-agility.md)):** `X25519MLKEM768` platform transport, `<alg>:<hex>` digests + `signature_set` schemas, symmetric KMS DEK wrapping (no `RSA-OAEP`). Tier-A alerts, `Temporal` basic routing, and Tier-B `CaMeL` read-only triage. | First asset and risk map in `< 15 min`. Zero production reboots or Layer 2 flaps. `100%` pass on prompt-injection red-team suite (zero unauthorized writes). Clock skew `<= 100 ms`. Zero raw PII sent to cloud `Q-LLM`. Shadow-mode FP rate `< 1%`. |
| **Phase 2: Safe enforcement and agentic gateway** | Months 5 to 9 (Buyer: Days 31 to 120) | Crash-safe Rust host sensors (`WESP` on Win 11+ with Win Server fallback, `HVCI`+`WDAC`+`LOLDrivers` BYOVD, macOS Swift/ESF, Linux `Tetragon`/`aya`), `go-tuf`/`tough` anti-rollback updates, heartbeat-loss alerts. 24-hour OCSF replay simulator and canary ring (`< 2s` rollback). MCP gateway (`Agentgateway` HTTP + `aegis-mcpd` cross-OS `stdio`, incl. WSL2). **Multi-source 5-feed `CycloneDX 1.7` CBOM**, Mosca UX (`You Control` vs. `Vendor Managed`), **`Ed25519 + ML-DSA-65` dual-signed checkpoints**, and TLS fragmentation canary (`< 2s` rollback). `SSF`/`CAEP` + REST revocation + 1-click OAuth app token purge, `DBSC`, WebAuthn L3 helpdesk & OAuth consent. `OpenCanary` & honeypot MCP decoys. CI eBPF runners (`Tetragon`/`Harden-Runner`), `OpenBao`, `Kingfisher`/`Gitleaks` CLI, `cert-manager` CLM (`SC-081v3`). Durable `Temporal` SOAR + Jira/ServiceNow/out-of-proc `DFIR-IRIS`. Plane 6 `ValidationRunner` & scoped `Nuclei` EASM in per-run `Firecracker` microVMs (`SPIFFE`/`Sigstore`), KEV `fix_and_prove`, isolated blind-mode scorer, and AOF detections ([ADR 0004](../adr/0004-continuous-autonomous-validation.md)). | Tier-A containment in `< 30 s`. Auto-rollback in `< 2 s`. Virtual-patch auto-retire accuracy `> 98%`. `100%` of helpdesk resets and OAuth admin consents use WebAuthn L3 (`BE=0`). `100%` of validation runs isolated in per-run microVMs with Purdue `L0–L2` blocked. All 5 CBOM feeds operational. |
| **Phase 3: Hardware edge, dark services, and PQC** | Months 10 to 18 (Buyer: Months 5 to 12+) | Tier-2 OEM inline bypass (Lanner or Silicom + L2 pre-check + FDO with USB and private Rendezvous fallback). Tier-3 DC offload (BlueField-3 + external optical bypass). Optional `Coraza` WAF adapter. Fleet-wide `SPIFFE`/`SPIRE` and `OpenZiti` dark services. Optional Profile C **TEE attestation adapter** (`Trustee v0.23.0` + `NVIDIA/attestation-sdk` + `rust-ear`; [ADR 0010](../adr/0010-ices-tee-snapshots-schemas-and-nts.md)). Full `Kyverno`/`Syft`/`Grype` K8s admission, customer AI-SPM (`ModelScan`, `Garak`, `microsoft/PyRIT`, `Promptfoo`), `BloodHound` CE + `NTLM` removal (`4020–4033`), and cross-OS + AD/Entra `Kopia` (`--extend-object-locks true`) / `Restic` + `rest-server` WORM restore drills. Sovereign/air-gapped validation runner pools with dual-party quorum ROE and CAB webhooks. **Optional Purdue `L3` DMZ / WAN PQC wrapper proxy** (`Envoy`/`OpenZiti`/out-of-proc `strongSwan`), periodic **`SLH-DSA-*-s` WORM archive re-signing**, native upstream PQC adoption, and optional `--pqc` TCO calculator flag. | Hardware bypass failover `< 10 ms`. Zero static Tier-0 API keys. Clean-room restore RTO verified across Windows, Linux, macOS, and AD/Entra. Multi-feed CBOM covers `>= 95%` of TLS flows & managed keys. |

## Pre-Phase 3 hardware lab benchmark protocol

Before procuring Tier-3 inline DC hardware at scale, execute a reproducible `TRex` stateless and stateful packet-replay test comparing:

- **NVIDIA BlueField-3** (16x Arm `A78AE`, `Vectorscan` on NEON) against **AMD EPYC** (`DPDK` or `AF_XDP` zero-copy, `Vectorscan` on `AVX-512`).
- Ruleset: full Emerging Threats Pro (`20,000+` active signatures).
- Frame profiles: `64B`, `IMIX`, and `1500B`.
- `DOCA Flow` hardware bypass ratios: `0%`, `50%`, `80%`, and `95%`.
- Metrics captured: sustained lossless Gbps, drop rate, `p50`/`p99` forwarding latency, optical bypass failover time (`ms`), and CPU utilization.

## TCO modeling and verification

All 3-year license, labor, AWS Network Firewall, Poisson LLM prompt-cache (including optional `--camel-calls-per-alert` dual-LLM multiplier), air-gapped GPU, and optional `--validation` (`Firecracker` + campaign LLM token + optional commercial PTaaS quote) calculations live in [tco_calculator.py](../../tools/tco_calculator.py). Regenerate markdown tables with:

```powershell
python tools/tco_calculator.py --endpoints 1000 --format markdown
python tools/tco_calculator.py --scale-matrix --format markdown
python tools/tco_calculator.py --llm --camel-calls-per-alert 2 --format markdown
python tools/tco_calculator.py --validation --val-ptaas-annual-usd 45000 --format markdown
```

See [panel-playbook.md](../panel-playbook.md) for the economic break-even analysis and competitive pricing table.
