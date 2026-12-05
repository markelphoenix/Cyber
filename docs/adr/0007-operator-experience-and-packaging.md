# ADR 0007: Operator experience, packaging modes, progressive disclosure, and MSP/MDR handoff

- **Status:** Accepted
- **Date:** 2026-12-05
- **Audience:** Product management, UX engineering, platform engineering, SMB/mid-market IT generalists, MSP and MDR partners
- **Mode:** Architecture Decision Record (Explanation and Reference)

> **Design rule:** Simplifying adoption must **never** weaken the underlying six-plane security engine. Every simplification in this ADR works through **packaging, defaults, and progressive disclosure** — keeping the same [ADR 0002](0002-progressive-autonomy.md) state machine, [ADR 0003](0003-mcp-and-camel-security.md) `CaMeL` anti-suppression invariant, [ADR 0004](0004-continuous-autonomous-validation.md) microVM isolation, [ADR 0005](0005-control-plane-resilience-and-self-security.md) self-security, [ADR 0006](0006-cicd-supply-chain-and-ai-spm.md) supply-chain and MSP isolation rules, [ADR 0008](0008-post-quantum-cryptography-and-crypto-agility.md) PQC crypto-agility, [ADR 0009](0009-rust-implementation-and-fips-140-3.md) Rust/FIPS core, and [ADR 0010](0010-ices-tee-snapshots-schemas-and-nts.md) hardened subsystems underneath.

## Context

An adoption audit of `v2.2.1-track-a-hardened-architecture` exposed a wide gap between **architectural capability** and **practical usability** for teams without dedicated security engineers:

| Persona | Self-hosted `v2.2.1` | Managed SaaS `v2.2.1` | Primary adoption bottleneck |
| :--- | :--- | :--- | :--- |
| **Enterprise SecOps + SRE** (`5k–20k+` emp) | High fit | High fit | Multi-year rollout governance (already covered by Terraform/Helm and CAB hooks). |
| **Mid-market IT generalists** (`150–1,500` emp) | Medium-low fit | Medium-high fit | Cluster ops burden (`ClickHouse`, `RustFS`, `Temporal`, `SPIRE`, `OpenBao`, `Firecracker` KVM). |
| **Small business / non-IT owner** (`5–150` emp) | Low fit | Medium fit | No MDM, hardware SPAN/bypass confusion, passkey lockout risk, jargon, no 3 AM responder. |

Eight concrete friction traps blocked non-expert plug-and-play adoption prior to `v2.3.0`:

1. **Hidden cluster complexity:** Self-hosting all six planes expects dedicated engineering capacity — confirmed by [tco_calculator.py](../../tools/tco_calculator.py), where pure DIY OSS at `250` endpoints requires `1.5 FTE` (`$870,000`/3yr) and even Open-Core models `0.5 FTE` (`$354,000`/3yr).
2. **Missing micro-org / no-MDM track:** Onboarding previously started at `50` employees and assumed `Intune`, `Jamf`, or `Kandji` MDM ([aegismesh-v2.md](../architecture/aegismesh-v2.md#day-0-to-day-30-onboarding-journeys)).
3. **No operator console or `"Undo"` contract:** Non-experts cannot debug `OCSF 3002`, `WIMSE draft-asor`, `CEL`, or `JA4` when an automated block interrupts payroll, accounting, or vendor webhooks.
4. **The 3 AM orphan `CRITICAL` alert:** [ADR 0003](0003-mcp-and-camel-security.md)'s anti-suppression invariant rightly prevents silent closure of `CRITICAL`, CISA KEV, or Honeypot alerts, yet lean teams without a SOC have nobody awake to triage them.
5. **Unmanaged office switches & non-bypass inline trap:** Small offices rarely own switches with SPAN mirror ports, and deploying a non-bypass box (such as `Protectli VP4650`) inline causes total internet loss on power cut or hang.
6. **Hardware passkey lockout:** Requiring hardware-bound `WebAuthn Level 3` (`BE=0`) passkeys without mandatory backup-key onboarding risks permanent admin lockout when a solo owner loses a laptop or key.
7. **Silent developer & QA friction:** Blocking Chrome DevTools Protocol (`--remote-debugging-port`, used by frontend debuggers and Playwright), unpinned `mcp.json` commands, and device-code flows drives shadow-IT bypasses without fast temporary exceptions.
8. **Missing Day-2 cost & exit safety:** No hard monthly LLM dollar cap against alert-storm bill spikes, no explicit native-AV coexistence guarantee, and no 5-minute clean uninstall / open data-export contract.

## Decision

AegisMesh v2 separates **what the user operates** (3 packaging modes and 3 progressive UI tiers) from **what protects them** (one shared 6-plane engine).

```mermaid
flowchart TB
    subgraph UI["Progressive UI Layer (Same Engine, Adaptive Vocabulary)"]
        U1["Autopilot View: Health score, Action Cards, 1-click Undo"]
        U2["Guided IT View: Replay previews, tiles, JIT exception queue"]
        U3["SecOps Power View: Raw SQL, CEL/Sigma, ValidationJob, Merkle"]
    end

    subgraph UX["Plug-and-Play Adoption Controls (ADR 0007)"]
        WIZ["3-Question Business Preset Wizard"]
        NOMDM["No-MDM Magic-Link + Native AV Coexistence"]
        MDR["Isolated MSP / 24x7 MDR Escalation Hook"]
        CAP["Hard Monthly LLM Spend Cap + Safe Fallback"]
        REC["Mandatory 2-Key WebAuthn Recovery + Clean Uninstall"]
    end

    subgraph PKG["Three Deployment & Packaging Modes"]
        P_SAAS["Cloud Turnkey SaaS (Zero-Ops Backend)"]
        P_BOX["Single-Box Appliance (DuckDB + Parquet + SQLite)"]
        P_ENT["Sovereign / Enterprise Cluster (Helm + Terraform)"]
    end

    CORE["Shared 6-Plane AegisMesh v2 Security Engine (ADRs 0001 to 0006)"]

    U1 --> UX
    U2 --> UX
    U3 --> UX
    UX --> P_SAAS
    UX --> P_BOX
    UX --> P_ENT
    P_SAAS --> CORE
    P_BOX --> CORE
    P_ENT --> CORE
```

### 1. Three packaging modes (zero cluster ops for small teams)

| Packaging mode | Target personas | Backend components visible to buyer | Storage & workflow footprint | Typical admin touch |
| :--- | :--- | :--- | :--- | :--- |
| **Cloud Turnkey SaaS** *(managed open-core or MSP)* | Profile 0 (`5–50` emp), Profile A (`50–150` emp), lean Profile B | **None** — provider hosts `ClickHouse`, `Temporal`, `SPIRE`, `OpenBao`, and `Firecracker` validation pools. Buyer manages only OAuth consents, unified installer, and optional pre-flashed gateway. | Provider-managed multi-tenant isolated lakehouse (`ADR 0005`, optional customer-owned S3 BYO-bucket). | `< 15 min/wk` |
| **Single-Box Appliance** *(OCI / OVA / mini-server)* | Privacy-sensitive SMB (`5–500` emp), remote branches, disconnected labs | Single signed image updated via `go-tuf`. No Kubernetes, `ClickHouse`, `Ceph`, or multi-node clustering required. | Embedded `DuckDB` + local ZSTD `Parquet` ring (`25–50 GB/24h` per 1k ep) + **`SQLite`** (public domain) control-plane state + encrypted `Kopia`/`Restic` backup. | `~30–60 min/wk` |
| **Sovereign / Enterprise Cluster** *(Helm + Terraform)* | Profile B (`500–1,500` emp), Profile C (`5k–20k+` emp), regulated/air-gap | Full declarative control over every plane, HSM roots, air-gapped `vLLM`, `BlueField-3` steerers, and sovereign `Firecracker` pools. | Per-tenant `ClickHouse` + `Apache Iceberg` on AWS S3 Object Lock, `RustFS >= 1.0.7`, `Ceph RGW`, or `VersityGW`. | `1.5–3.5 FTE` *(see [tco_calculator.py](../../tools/tco_calculator.py))* |

### 2. Three progressive UI views over one engine

Any tenant can switch individual operators between views via RBAC without migrating data or toggling protections off:

| UI tier | Vocabulary rule | Primary surfaces | Escape hatch |
| :--- | :--- | :--- | :--- |
| **Autopilot View** *(non-IT / SMB)* | Zero protocol acronyms (`no OCSF`, `WIMSE`, `SPIFFE`, `CEL`, `JA4`, `CAEP`). Plain outcomes only. | Single traffic-light health summary, **Action Cards**, weekly/monthly digest, and prominent **`Undo / Allow`** button. | Escalate any card to an MSP/MDR partner or switch user role to Guided view. |
| **Guided Operator View** *(IT generalist)* | Plain summaries with expandable technical details. | Visual 24-hour replay impact previews (*"Would have blocked `0` normal staff and `3` suspicious logins yesterday"*), clickable integration tiles (M365, Google, Slack, Jira, Intune), JIT exception queue, software/cert expiry calendar. | Drill into raw event details or export evidence packet for auditors. |
| **SecOps Power View** *(security engineer)* | Full canonical schema and protocol syntax. | Direct `DuckDB`/`ClickHouse` SQL hunting, `Sigma`/`YARA`/`Suricata`/`CEL` authoring, `ValidationJob` manifests, `A2A`/`MCP` Merkle log proof export, GitOps policy repos. | Full REST/CLI automation parity. |

### 3. Three-question business-preset onboarding wizard

During Day-0 signup (minutes 0 to 2), non-expert tenants answer three plain-language questions: **(1) industry / regulated data**, **(2) primary email & cloud stack**, and **(3) automation comfort** (*Observe only*, *Safe Autopilot*, *Strict*). The wizard applies a versioned, inspectable preset bundle:

| Preset pack | Key automatic defaults | Compliance alignment |
| :--- | :--- | :--- |
| **Remote Agency / Baseline** | OAuth M365/Google read-only audit, device-code block, browser DOM guard, native AV coexistence, `Safe Autopilot` promoted after 7-day baseline, `$25/mo` default LLM cap. Auto-seeds Mosca deadline `D = 2035` (`X = 3 yr`). | Basic cyber hygiene / cyber insurance readiness |
| **SaaS Startup** | Baseline + `GitHub`/`GitLab` SHA-pin checks, `aegis-mcpd` developer toast mode, automated 1-click evidence exports, weekly staging exposure probe. Auto-seeds Mosca `D = 2035` (`X = 5 yr`). | `SOC 2`, `ISO/IEC 27001:2022` |
| **Healthcare / Clinic** | Baseline + strict pre-egress `Vector` VRL PHI tokenization, mandatory regional ZDR cloud or local `vLLM`, banking/health browser domain masking, 6-year WORM retention guidance. Auto-seeds Mosca `D = 2035` (`X = 7 yr` PHI). | `HIPAA` Privacy Final Rule (`Jul 19, 2027`) |
| **Manufacturing / OT** | Baseline + Purdue `L0–L2` passive-only lock (`ICSNPP`), cold-chain controller inventory, mandatory hardware fail-open bypass for any inline IT/DMZ sensor. Auto-seeds Mosca `D = 2030/2035` (`X = 10 yr`, `L3` DMZ proxy only). | `IEC 62443`, `NIS2` |
| **Public Issuer / EU Regulated** | Full audit streams, `Temporal` reporting-clock timers (`24h`/`72h` ENISA SRP, `4` business days SEC), `cert-manager` ACME CLM tracking (`SC-081v3`), dual-party quorum enabled. Auto-seeds Mosca `D = 2030` (`EO 14412` / `EU CIR` high-risk, `X = 7 yr`). | `EU CRA`, `DORA`, `NIS2`, `SEC 8-K Item 1.05`, `EU CIR` |

*Notice: **Zero new wizard questions** are added for PQC or `ADR 0010` subsystems — Mosca shelf life `X`, nearest deadline `D`, BIPA/GDPR schema flags, `Kopia --extend-object-locks true`, and NTS skew monitoring auto-seed directly from the existing three questions.*

### 4. No-MDM employee onboarding & native AV coexistence

To support **Profile 0: Micro-Org / No-MDM (`5–50` employees)** and unmanaged contractors alongside MDM fleets:

- **Magic-link / QR guided install:** Admin selects authorized directory users; each employee receives an expiring, passkey- or SSO-authenticated link that detects OS (`Windows`, `macOS`, `Linux`), downloads a signed unified installer (`go-tuf` verified), runs a 3-screen plain-English check, and prompts Chromium/Edge extension activation.
- **Native AV coexistence by default:** On Windows and macOS, the Day-0 sensor runs in **coexistence mode** alongside built-in Microsoft Defender Antivirus and macOS XProtect/Gatekeeper (mirroring turnkey SMB MDR usability) — never forcing risky third-party antivirus uninstall wars during initial rollout.
- **Zero-touch drift recovery:** The console surfaces a simple *"4 laptops missing protection — [Send reminder]"* list with no manual script deployment.

### 5. Plain-English Action Cards & 1-click `"Oops / Undo"` rollback

Every `Autopilot` alert or automated block renders as an immutable **Action Card** backed by [ADR 0002](0002-progressive-autonomy.md)'s `< 2 s` `ROLLBACK -> SIMULATE` transition. Clicking **`Undo / Allow`** never silently suppresses an event ([ADR 0003](0003-mcp-and-camel-security.md)): it writes a signed audit record, creates a **time-bounded scoped exception** (for example `24h` or `7d` with review reminder), and logs the sample for future replay calibration.

Reference `ActionCard` JSON contract (planned for future Track B UI/API schemas):

```json
{
  "card_id": "card-2026-12-05-0184",
  "severity": "HIGH",
  "status": "CONTAINED_REVERSIBLE",
  "headline": "Blocked an unusual sign-in and file export for Alex Rivera",
  "plain_summary": "Alex's account signed in from an unrecognized device 4,200 miles from their normal office and started downloading 380 payroll records within 90 seconds. Access was paused automatically.",
  "recommended_action": {
    "label": "Keep blocked & send password reset",
    "requires_webauthn_be0": true
  },
  "undo_action": {
    "label": "Oops — this was Alex traveling (restore access)",
    "target_state": "SIMULATE",
    "rollback_sla_ms": 2000,
    "default_exception_ttl_hours": 24,
    "requires_reason": true,
    "requires_webauthn_be0": true
  },
  "escalation": {
    "mdr_auto_escalate_after_minutes": 15,
    "partner_connector_id": "mdr-partner-primary"
  },
  "underlying_ocsf_uids": ["ocsf-3002-9f81c2", "ocsf-4002-9f81d9"]
}
```

### 6. First-class MSP / 24/7 co-managed MDR handoff adapter

Mirrors [ADR 0004](0004-continuous-autonomous-validation.md)'s engine-agnostic adapter model for **human response**, solving the 3 AM orphan `CRITICAL` alert for small teams:

- **One-toggle escalation timer:** A durable `Temporal` workflow waits `N` minutes (default `15 min` for `CRITICAL` / Honeypot / active CISA KEV; configurable by business hours). If no internal admin acknowledges, the Action Card routes automatically to an authorized **MSP** or **24/7 MDR partner** (webhook, API, or partner multi-tenant queue).
- **Zero shared god-keys (`Storm-0940` protection):** Enforces [ADR 0006](0006-cicd-supply-chain-and-ai-spm.md) isolation rules strictly: dedicated **per-tenant app registration**, time-bound **GDAP** / least-privilege role scopes (`triage_and_contain` separated from `tenant_delete` or `kms_export`), hardware-bound partner MFA, high-scrutiny behavioral baselines on every partner principal, and **1-click tenant-side revocation** severing partner access instantly.

### 7. Small-office hardware unboxing (no SPAN port, no single-point blackout)

- **Hard policy against non-bypass inline deployment for non-IT sites:** Never ship a non-bypass appliance (such as Tier 1 `Protectli VP4650`) for inline placement at sites lacking IT staff or UPS-monitored SPAN mirrors.
- **Color-coded fail-open bridge kit (Tier 2A `Lanner`-class):** For offices with unmanaged ISP routers and switches:
  1. **Two labeled, color-coded RJ45/SFP ports:** **`MODEM` (blue)** and **`OFFICE ROUTER` (yellow)** bridging inline via hardware LAN fail-open relay (`< 10 ms`; power loss keeps office internet flowing).
  2. **Phone QR-claim sticker:** Scan from the console/mobile setup flow; runs `FDO` over outbound HTTPS (with offline USB seed fallback for static/PPPoE links) and executes [ADR 0002](0002-progressive-autonomy.md)'s 5 Layer 2 safety checks automatically before bridging.
  3. **Three unambiguous status LEDs:** **`Blue`** (learning in `OBSERVE`), **`Green`** (active protection), **`Amber`** (safe fail-open bypass — internet works, call support). Never silently blackhole traffic.

### 8. Interactive developer exceptions & mandatory 2-key passkey recovery

- **Friendly developer & AI exception toasts:** When `aegis-mcpd` blocks an unpinned local `stdio` MCP tool update or MDM blocks Chrome DevTools Protocol (`--remote-debugging-port`), display a concise OS/Slack prompt: *"Blocked updated MCP tool `run_sql` (schema hash changed) — [View permission diff] [Request 4h passkey exception]"*. Automatically allow ephemeral headless CDP strictly inside **isolated CI runners and labeled dev containers** without exposing corporate browser profiles holding SSO cookies.
- **Mandatory 2-key onboarding before `BE=0` admin locks:** Prevent single-owner lockout by refusing to activate strict hardware-bound `WebAuthn Level 3` (`BE=0`) admin enforcement until the tenant registers **at least two independent roots**:
  - Primary hardware-bound passkey (laptop platform authenticator or security key), **plus**
  - Either a **second enrolled hardware key** stored offline (printed tamper-evident recovery sheet / vault), **or** a designated **co-owner / deputy admin** (`2`-of-`N` recovery) with a mandatory time-delayed out-of-band notification (`24–72h` hold on solo recovery unless dual-party quorum signs immediately).

### 9. Bill-shock guardrails & zero-hostage exit

- **Hard monthly cloud LLM spend cap:** Operators set a plain-dollar monthly cap (for example `$25/mo` for Profile 0/A). When spend crosses `80%`, alert the admin; at `100%`, degrade gracefully down a deterministic ladder:
  1. `Sonnet / Sol` escalations -> `Haiku / Luna` (`ttl: "1h"` prompt caching),
  2. `Haiku / Luna` -> **Tier-A deterministic rules only** (queueing un-triaged `CRITICAL` alerts to the Action Card / MDR feed — **never dropping or auto-closing alerts**).
- **Signed 5-minute clean uninstall & open export:** Provide a passkey-authorized, signed uninstaller per OS that cleanly unregisters `WESP`/`ESF`/`Tetragon` hooks, `aegis-mcpd` `mcp.json` shims (restoring verified pre-wrap backups), browser extension policies, and local WAL caches without requiring OS reinstalls. Export all historical telemetry in standard `OCSF v1.9.0` `Parquet` archives with zero proprietary export fees.

### 10. PQC readiness card & `ADR 0010` subsystem UX tie-ins (`v2.4`)

To make [ADR 0008](0008-post-quantum-cryptography-and-crypto-agility.md) PQC crypto-agility actionable without overwhelming lean IT teams with raw OIDs or ephemeral-cert false alarms:

- **Single `% Quantum-Safe (Priority Data)` card (`Autopilot View`):** Surfaces one percentage measuring long-lived confidentiality & verifiable-signature assets (`X + Y - Z`) already upgraded to hybrid `X25519MLKEM768` / symmetric KMS wrapping / dual-signed checkpoints, **explicitly hiding** routine `47d`/`200d` ephemeral auth certs (`Ephemeral` bucket).
- **Mandatory `You Control` vs. `Vendor Managed` split (`Guided Operator View`):** Separates tenant-controlled fixes (TLS gateways, internal KMS keys, `OpenSSH`, `Kopia` lock settings) from third-party SaaS/CDN dependencies (offering a 1-click vendor readiness inquiry template instead of stalling internal sprint queues). `SecOps Power View` exports raw `CycloneDX 1.7` (`ECMA-424`) JSON and SQL views across all 5 CBOM feeds.
- **Concise `ADR 0010` Boxes 1–5 progressive tie-ins** (full matrix in [ADR 0010](0010-ices-tee-snapshots-schemas-and-nts.md)):
  - **Box 1 (`API ICES` email):** Plain quarantine Action Cards + 1-click Undo (`Autopilot`); built-in vs. BYO API tiles + DMARC grade (`Guided`); raw `mail-auth` DKIMv2 `ML-DSA-44` & `YARA-X`/`Rspamd` symbols (`Power`).
  - **Box 2 (`TEE` attestation):** Hidden on Profiles 0/A; single *"Private AI Enclave Verified"* badge on Profile C (`Autopilot`); EAR draft-04 JWT & offline collateral countdown (`Guided`/`Power`).
  - **Box 3 (`Snapshots` & WORM):** Single *"Off-Site Ransomware Backup Protected"* checkmark that turns amber if `Kopia --extend-object-locks` is OFF (`Autopilot`); guided restore-drill & IAM validator (`Guided`); `VolSnap`/`ioctl` tamper streams (`Power`).
  - **Box 4 (`Formal schemas`):** Hidden JSON mechanics; automatic BIPA `<= 1,095d` retention timer, opt-out switch, and `human_rejected` appeal queue (`Guided`); Draft 2020-12 & `RFC 8785`/`RFC 9162` proof CLI (`Power`).
  - **Box 5 (`NTS` clock sync):** Silent unless skew exceeds `100 ms` (*"3 laptops have drifted clocks"* Action Card in `Autopilot`); fleet skew histogram + Windows PDC NTS health (`Guided`); per-host `estimated_skew_us` & protocol tags (`Power`).

## Consequences

- **Positive:** Makes the full six-plane future-state engine approachable for a `10`-person clinic, a `100`-person startup, a `1,000`-person hybrid company, and a `20,000`-seat OT enterprise — without maintaining separate crippled SMB codebases.
- **Positive:** Resolves the `0.5–1.5 FTE` self-hosting barrier surfaced by [tco_calculator.py](../../tools/tco_calculator.py) for organizations under `500` seats via Cloud Turnkey SaaS, Single-Box Appliance, and co-managed MSP/MDR handoff.
- **Positive:** Directly addresses the two top real-world reasons security tools get uninstalled or bypassed: **unrecoverable false-positive blocks** (`1-click Undo`) and **developer hostility** (`JIT exception toasts`).
- **Negative:** Running **Cloud Turnkey SaaS** shifts cluster SRE, `ClickHouse`, `Temporal`, `Firecracker`, and multi-tenant isolation operations onto the platform vendor or MSP, requiring strict adherence to [ADR 0005](0005-control-plane-resilience-and-self-security.md) and [ADR 0006](0006-cicd-supply-chain-and-ai-spm.md).
- **Negative:** Pre-flashing and shipping hardware fail-open bridges (Tier 2A `Lanner`-class, `$600–$800+`) carries higher upfront unit cost than non-bypass mini-PCs (`$460–$549`), though it eliminates catastrophic single-point-of-failure internet outages for unmanaged offices.
- **Negative:** Maintaining three UI vocabulary layers requires disciplined design-system ownership so `Autopilot` Action Cards never omit security-relevant nuance (for example distinguishing `undo block` from `issue fully remediated`).
