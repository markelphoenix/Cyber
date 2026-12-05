# AegisMesh v2 architecture specification

- **Version:** 2.1 (December 2026; adds ADR 0004 continuous autonomous validation)
- **Mode:** Reference and Explanation
- **Related ADRs:** [ADR 0001: Licensing boundary](../adr/0001-licensing-boundary.md), [ADR 0002: Progressive autonomy](../adr/0002-progressive-autonomy.md), [ADR 0003: MCP and CaMeL security](../adr/0003-mcp-and-camel-security.md), [ADR 0004: Continuous autonomous validation](../adr/0004-continuous-autonomous-validation.md)

> **Scope and caveats:** AegisMesh v2 separates its permissive open-core architecture from legal advice and vendor pricing quotes. Verify licensing boundaries with counsel before commercial redistribution (see [ADR 0001](../adr/0001-licensing-boundary.md)). Commercial prices referenced in [tco_calculator.py](../../tools/tco_calculator.py) reflect late-2026 published list rates before negotiated enterprise agreement discounts (typically 25% to 55%). Candidate anti-deepfake and IP-KVM checks intersect workplace privacy law (see [compliance-mapping.md](../compliance-mapping.md)).

## Purpose and design goals

AegisMesh v2 replaces fragmented 25-tool security stacks with a minimal, license-clean open core (`Apache-2.0`, `BSD`, `MIT`, and `MPL-2.0`, plus `GPLv2` Suricata strictly out-of-process) managed by one control plane. The design delivers first actionable value in under 15 minutes with zero Day-0 inline outage risk, eliminates SIEM ingestion taxes via customer-owned lakehouse storage, and defends against 2026 to 2035 threat patterns (autonomous AI agents, weaponized agentic offensive frameworks, worm-speed zero-day discovery, synthetic identity fraud, encrypted malware-free lateral movement, OT disruption, and post-quantum "harvest now, decrypt later").

It specifically closes four blind spots common in legacy IPS and XDR deployments:

1. Non-browser TLS traffic on Windows and macOS endpoints.
2. Local `stdio` MCP servers spawned directly by developer tools and IDEs.
3. API-level email, collaboration, and SaaS OAuth data movement.
4. Software supply chain provenance and ESXi hypervisor visibility.

### Audience entry points

- **Startup or product builder:** Read [ADR 0001](../adr/0001-licensing-boundary.md) for the clean commercial license boundary, then the Phase 1 scope in [Phased delivery roadmap](#phased-engineering-delivery-roadmap).
- **Enterprise security buyer:** Start with [Day-0 to Day-30 onboarding journeys](#day-0-to-day-30-onboarding-journeys) and run `python tools/tco_calculator.py --endpoints 1000 --format markdown` to size hybrid modernization without rip-and-replace.
- **Executive or interview panel:** Pair this specification with [panel-playbook.md](../panel-playbook.md) for M&A context, vendor fact-checks, and competitive battlecards.

## Six-plane architecture

```mermaid
flowchart TB
    subgraph P6["Plane 6: Exposure, validation, supply chain, PQC, and resilience"]
        CTEM["Reachability CTEM and SBOM/VEX"]
        CAV["Continuous autonomous validation (Firecracker)"]
        VP["Auto-retiring virtual patch loop"]
        CBOM["Passive CBOM (FIPS 203 to 207)"]
        WORM["Cross-OS recovery (Win VSS, ZFS, APFS, S3 WORM)"]
    end

    subgraph P5["Plane 5: Bounded autonomous AI SOC and policy CI/CD"]
        TA["Tier A: Sub-second deterministic (<30s)"]
        TB["Tier B: CaMeL dual-LLM triage (Q-LLM and P-LLM)"]
        TC["Tier C: Quorum approved destructive actions"]
        REP["24h OCSF replay simulator and canary ring"]
    end

    subgraph P4["Plane 4: Open security data mesh (OCSF v1.9.0)"]
        VEC["Vector edge shipper (MPL-2.0)"]
        HOT["Hot tier: ClickHouse or DuckDB Parquet ring"]
        COLD["Cold tier: Apache Iceberg on S3 or MinIO"]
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
    HOT --> TB
    TB --> TC
    VP --> REP
    REP --> P1
    REP --> P3
    TA --> P1
    TA --> P2
    TA --> P3
    NET --> CBOM
    CTEM --> VP
    CAV --> VP
    CAV -->|"Segregated post-hoc log"| VEC
```

### Plane summary

| Plane | Primary components | Core license set | Main responsibility |
| :--- | :--- | :--- | :--- |
| **Plane 1: Enforcement and sensor edge** | Day-0 OAuth API connectors, Protective DNS, browser extension, WESP/ESF/Tetragon host sensors, out-of-process Suricata 8, Zeek (`ICSNPP`), base `JA4`, ESXi syslog | Apache-2.0, BSD-3, GPLv2 (isolated process) | Collects identity, SaaS, DOM plaintext, host, container, hypervisor, and wire telemetry; enforces approved blocks. |
| **Plane 2: Identity and session mesh** | WebAuthn Level 3 (`BE=0`), Chromium DBSC + CDP lockdown, OpenID SSF/CAEP + REST revocation adapter, SPIFFE/SPIRE, OpenZiti, WIMSE `draft-asor` | Apache-2.0, open web/IETF standards | Verifies human identity against deepfakes, binds browser sessions, revokes compromised tokens, and attenuates workload privileges. |
| **Plane 3: AI and MCP security gateway** | `Agentgateway` (HTTP MCP), `aegis-mcpd` (`stdio` MCP), A2A 1.0 card verifier, Merkle flight recorder, `L0` to `L4` kill switch | Apache-2.0 | Controls remote and local AI agent tool calls, pins tool schemas, isolates child processes, and halts rogue agents. |
| **Plane 4: Open security data mesh** | `Vector`, OCSF v1.9.0 transforms, `DuckDB` ZSTD Parquet ring (SMB), `ClickHouse` hybrid store (enterprise), `Apache Iceberg` on customer S3/MinIO, Sigma/YARA/ET/STIX rules | MPL-2.0, Apache-2.0, MIT | Eliminates vendor SIEM lock-in and ingestion taxes; keeps replayable, portable telemetry inside customer storage. |
| **Plane 5: Bounded autonomous AI SOC and policy CI/CD** | Tier-A deterministic responders, Tier-B `CaMeL` dual-LLM triage (`Q-LLM` / `P-LLM`), Tier-C quorum workflows, 24-hour OCSF replay simulator, canary rings | Apache-2.0 (plus optional API/local vLLM) | Tests detections before rollout, triages alerts without prompt-injection suppression, and contains high-confidence threats in under 30 seconds. |
| **Plane 6: Exposure, validation, supply chain, PQC, and resilience** | Reachability CTEM, engine-agnostic `ValidationRunner` adapters in per-run `Firecracker` microVMs, SBOM/VEX, Sigstore/SLSA gates, auto-retiring virtual patch loop, passive CBOM (`FIPS 203` to `207`), WORM recovery drills | Apache-2.0, MIT, open formats | Links live vulnerability reachability to temporary patches, proves detection and block efficacy in blind mode, tracks post-quantum TLS readiness, and verifies cross-OS clean-room restores. |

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

- **API email and collaboration security (ICES):** Connects via Day-0 OAuth with zero MX record rewrite. Uses MIT-licensed `sublime-rules` MQL detections or a pluggable commercial ICES adapter. Note that the self-hosted `sublime-platform` Docker repository is retired.
- **DSPM and SSPM:** Continuously audits SaaS OAuth application grants, dormant API tokens, and SaaS-to-SaaS data links.
- **Software supply chain:** Enforces `SLSA` provenance, `Sigstore` artifact signatures, and `SBOM` plus `VEX` gates in CI/CD pipelines.
- **Hypervisor visibility:** Collects remote syslog and VIB integrity state from VMware ESXi hosts, which cannot run conventional Linux or Windows EDR agents.
- **Confidential computing and TEEs:** Intel `TDX`, AMD `SEV-SNP`, and NVIDIA `H100`/`B200` GPU Confidential Computing protect SOC telemetry and model weights, but they hide in-enclave malware from host EDR. Require composite CPU and GPU attestation JWTs, an attested in-enclave OCSF telemetry sidecar, and external encrypted metadata NDR.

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
- **C2PA caveat:** `C2PA 2.3` (December 2025) authenticates `CMAF` 1 to 10 second broadcast media segments, not native WebRTC `RTP`/`SRTP` webcam streams. Treat `H.274` DSC and `WHIP` live video provenance as an opt-in future roadmap item rather than a Day-0 gate.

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
| **Tier 1: Budget branch or passive SPAN** | Protectli Vault Pro `VP4650` (coreboot) | Intel `i5-10210U` (4C/8T), 6x `2.5GbE`. No hardware bypass relay; deploy on SPAN or UPS only. | `$460` to `$549` barebones (`+$80` to `$120` RAM and NVMe) |
| **Tier 2A: True fail-open inline bridge** | Lanner `NCA-1515` (or Silicom PCIe card) | Intel Atom `C3000` (4 to 16C) + `QAT`, GbE/SFP + **hardware LAN bypass** relay. | `$600` to `$800+` (1G); `$1,500` to `$3,500+` (10G Xeon) |
| **Tier 2B: Commercial turnkey branch** | Deciso `DEC740` or `DEC750` | AMD Ryzen Embedded (4C/8T on `DEC750`), `2.5GbE` + `10G SFP+` (includes 1-year OPNsense Business Edition). | `EUR 978` to `EUR 1,105` (`~1` to `2 Gbps` full Suricata DPI) |
| **Tier 3: 100 to 400G DC or AI cluster** | NVIDIA BlueField-3 + external optical bypass | 16x Arm `A78AE` + 400G `DOCA Flow` + Garland, Niagara, or Profitap external optical bypass TAP. | `$7,500` to `$12,000+` per link (excl. host, optics, support) |

## Day-0 to Day-30 onboarding journeys

| Stage | Profile A: SMB / no SOC (50 to 150 emp) | Profile B: Mid-market hybrid (500 to 1,500 emp) | Profile C: Enterprise + OT (5k to 20k+ emp) |
| :--- | :--- | :--- | :--- |
| **Day-0 (Min 0 to 5)** | Passkey signup. One-click read-only M365 or Google OAuth consent builds the identity and OAuth risk graph. | SSO/SAML bind, read-only Terraform or CloudFormation IAM role, and Entra or Okta read-only OAuth. | Provision dedicated or air-gapped sovereign control plane (Terraform and Helm), HSM attestation roots, SOC RBAC, and ServiceNow or Jira CAB webhooks. |
| **Day-0 (Min 5 to 15)** | Push one agent via Intune, Jamf, or Kandji, plus optional QR-claimed bridge gateway. Minute 12 surfaces risky logins and shadow AI or MCP servers. | Deploy endpoint sensor and `aegis-mcpd` to a 5% IT pilot ring plus one virtual VPC TAP sensor (zero inline risk). Start filling the 24-hour OCSF ring buffer. | Wire passive OT TAP or SPAN at Purdue L3 DMZ (`TX` disconnected), one BlueField-3 or x86 mirror sensor, and OCSF connectors from existing SIEM. |
| **Day-1 (1 to 24h)** | Deliver one plain-English digest (critical CVEs, MFA gaps, shadow MCP). Zero raw alert noise; all policies remain in `OBSERVE`. | Complete asset, SBOM, and non-human identity inventory. Finish the first 24-hour OCSF replay simulation (`0` drops). | Passive OT map identifies PLC and RTU firmware plus illicit dual-homed workstations. Normalize legacy NGFW and EDR feeds to OCSF v1.9.0. |
| **Day-7** | One passkey tap enables Safe Autopilot, promoting zero-FP KEV, C2, token-theft blocks, and MCP schema hash-pinning to `ENFORCE`. | Cover 100% of workstations and non-prod servers. Move staging VPC to inline `CANARY` with bypass armed. Turn on WebAuthn L3 step-up for helpdesk resets and deploy one honeypot MCP server. | Place 5% IT canary and one non-prod DC rack inline with optical bypass. Run the first kill-switch and `< 2s` rollback drill. Run virtual-patch loop in `SIMULATE` linked to CAB tickets. |
| **Day-30** | Under 15 minutes per week of admin touch. Monthly executive scorecard listing auto-applied, auto-retired, and opt-in safe exposure-check validated virtual patches. | Full IT production `ENFORCE`. Tier-B LLM triage cuts alert queue over 85%. MCP deception live. Scheduled staging validation and KEV fix-and-prove scoring active. PQC TLS 1.3 inventory active. | Full IT enforcement plus continuous passive OT monitoring. Air-gapped local `vLLM` Tier-B cluster active. Sovereign `Firecracker` blind-mode validation running on IT rings (OT on offline digital twin only), complementing quarterly human red-team exercises. |

## Phased engineering delivery roadmap

| Phase | Horizon | Hard scope cut | Exit gate and success KPI |
| :--- | :--- | :--- | :--- |
| **Phase 1: Zero-friction core MVP** | Months 0 to 4 (Buyer: Days 0 to 30) | Day-0 OAuth connectors (IdP, AWS, Azure, GCP, M365 and Google Workspace ICES). Protective DNS and Chromium extension (DLP, GenAI guard, CDP lockdown). `Vector` to OCSF v1.9.0 to `ClickHouse` or `DuckDB` Parquet and S3 `Iceberg`. Passive SPAN-only `Suricata 8`, `Zeek`, base BSD `JA4`, `ICSNPP`, and passive CBOM. Tier-A alerts and Tier-B `CaMeL` read-only triage. | First asset and risk map in `< 15 min`. Zero production reboots or Layer 2 flaps. `100%` pass on prompt-injection red-team suite (zero unauthorized writes). Shadow-mode false-positive rate `< 1%`. |
| **Phase 2: Safe enforcement and agentic gateway** | Months 5 to 9 (Buyer: Days 31 to 120) | Crash-safe host sensors (`WESP` on Win 11+ with Win Server fallback, macOS ESF, Linux Tetragon eBPF). 24-hour OCSF replay simulator and canary ring (`< 2s` rollback). MCP gateway (`Agentgateway` HTTP + `aegis-mcpd` cross-OS `stdio`, including WSL2 shim). `SSF`/`CAEP` + REST revocation adapter, `DBSC`, WebAuthn L3 helpdesk reset. `OpenCanary` and honeypot MCP decoys. Plane 6 `ValidationRunner` adapter contract in per-run `Firecracker` microVMs (pulling forward scoped `SPIFFE`/`SPIRE` SVIDs and `Sigstore` image verification for validation rootfs), KEV `fix_and_prove` gate, blind-mode OCSF scoring, and behavioral AOF detections ([ADR 0004](../adr/0004-continuous-autonomous-validation.md)). | Tier-A containment in `< 30 s`. Auto-rollback in `< 2 s` on probe or latency trip. Virtual-patch auto-retire accuracy `> 98%`. `100%` of helpdesk MFA resets use WebAuthn L3 (`BE=0`). `100%` of self-hosted validation runs and external-API client adapters isolated in per-run microVMs with Purdue `L0–L2` blocked. |
| **Phase 3: Hardware edge, dark services, and PQC** | Months 10 to 18 (Buyer: Months 5 to 12+) | Tier-2 OEM inline bypass (Lanner or Silicom + L2 pre-check + FDO with USB and private Rendezvous fallback). Tier-3 DC offload (BlueField-3 + external optical bypass). Fleet-wide `SPIFFE`/`SPIRE` and `OpenZiti` dark services. Broad `Sigstore`, `SLSA`, and `VEX` CI gates plus cross-OS WORM restore drills. Sovereign/air-gapped validation runner pools with dual-party quorum ROE and CAB webhooks. PQC migration dashboard (`FIPS 203`, `204`, `205`). | Hardware bypass failover `< 10 ms`. Zero static Tier-0 API keys. Clean-room restore RTO verified across Windows, Linux, and macOS. Live CBOM covers `>= 95%` of TLS flows. |

## Pre-Phase 3 hardware lab benchmark protocol

Before procuring Tier-3 inline DC hardware at scale, execute a reproducible `TRex` stateless and stateful packet-replay test comparing:

- **NVIDIA BlueField-3** (16x Arm `A78AE`, `Vectorscan` on NEON) against **AMD EPYC** (`DPDK` or `AF_XDP` zero-copy, `Vectorscan` on `AVX-512`).
- Ruleset: full Emerging Threats Pro (`20,000+` active signatures).
- Frame profiles: `64B`, `IMIX`, and `1500B`.
- `DOCA Flow` hardware bypass ratios: `0%`, `50%`, `80%`, and `95%`.
- Metrics captured: sustained lossless Gbps, drop rate, `p50`/`p99` forwarding latency, optical bypass failover time (`ms`), and CPU utilization.

## TCO modeling and verification

All 3-year license, labor, AWS Network Firewall, Poisson LLM prompt-cache, and air-gapped GPU calculations live in [tco_calculator.py](../../tools/tco_calculator.py). Regenerate markdown tables with:

```powershell
python tools/tco_calculator.py --endpoints 1000 --format markdown
python tools/tco_calculator.py --scale-matrix --format markdown
```

See [panel-playbook.md](../panel-playbook.md) for the economic break-even analysis and competitive pricing table.
