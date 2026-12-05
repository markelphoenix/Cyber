# ADR 0004: Continuous autonomous validation and agentic offensive defense

- **Status:** Accepted
- **Date:** 2026-12-05
- **Audience:** Security architecture, platform engineering, SOC and purple-team leads, legal review
- **Mode:** Architecture Decision Record (Explanation and Reference)

> **Warning:** Active autonomous validation requires explicit written tenant authorization, scoped rules of engagement (ROE), and compliance with applicable laws (including the U.S. CFAA, `18 U.S.C. 1030`, and cloud-provider testing policies). Operational technology (OT) assets at Purdue Levels 0 to 2 remain hard-blocked from active probing. Defensive deception must never inject exploitative payloads against third-party scanner hosts.

## Context

Baseline Track A (`v2.0.0-track-a-baseline`) delivered passive and reachability-aware CTEM, an auto-retiring virtual patch loop (Plane 6), a 24-hour OCSF replay simulator (Plane 5), and deception decoys, while deferring offensive verification to quarterly manual red-team exercises. In the second half of 2026, two developments turned continuous autonomous validation and agentic offensive defense into first-class architectural requirements:

1. **Proliferation and weaponization of Agentic Offensive Frameworks (AOFs).** In July 2026, `Autumn-27` released **ARTEX** under `AGPL-3.0` — an open-source Go and embedded Next.js multi-agent LLM autonomous penetration-testing framework. Before the canonical `Autumn-27/ARTEX` GitHub repository was taken down in October 2026, it surpassed `12,000` forks; it continues circulating through community mirrors, forks such as `ScopeWeaver`, and commercial `ARTEX PRO`, alongside sibling AOFs including `PentAGI`, `Cairn`, `HexStrike`, and `CyberStrikeAI`. Advisories from the FBI (including `Countershift`), CISA, CERT-EU, Google/Mandiant, Microsoft, Palo Alto Unit 42, CrowdStrike, Cisco Talos, Wiz, and Trend Micro document active operational misuse by threat clusters including `Storm-3358`, `Vapor Panda`, and `Onyx Sleet`.
2. **Scanner self-compromise via indirect prompt injection (`GHSA-9fqx-7xv3-gj58`).** Disclosed by Endor Labs (affecting `ARTEX <= v0.7.0`, patched in `v0.7.1`), an attacker-controlled webpage scanned during routine reconnaissance tricked the ARTEX agent into executing arbitrary `bash` commands inside the scan container via indirect prompt injection, exposing plaintext credentials belonging to unrelated client engagements stored on the shared instance.
3. **Why AegisMesh v2 cannot embed ARTEX directly into its commercial core:**
   - **Licensing boundary:** `ARTEX` and derivative forks (`ScopeWeaver`) are `AGPL-3.0`, violating [ADR 0001](0001-licensing-boundary.md) for hosted commercial SaaS, multi-tenant MSP, and appliance builds.
   - **Supply-chain provenance:** Deleting the canonical repository fragmented maintenance across unverified forks lacking authoritative release signing.
   - **Multi-tenant blast radius:** Shared scanner containers executing LLM-selected shell tools against untrusted targets violate tenant isolation boundaries, as proven by `GHSA-9fqx-7xv3-gj58`.
4. **Empirical validation gap in reactive defenses.** Static SBOM matching, signature compilation, and offline 24-hour OCSF replay prove that a new rule *does not break benign traffic*, but they do not prove that an active exploit chain is actually blocked, detected, and accurately triaged end-to-end.

## Decision

AegisMesh v2 adds an **engine-agnostic Continuous Autonomous Validation** capability to **Plane 6** paired with **behavioral AOF detection** across Planes 1, 4, and 5. The design consists of six architectural controls.

```mermaid
flowchart TB
    subgraph GOV["Governance and ROE admission"]
        OP["Approver (WebAuthn L3 BE=0)"]
        ADM{"ROE gate (Purdue L0-L2 hard deny)"}
        SPIRE["SPIRE + WIMSE draft-asor attenuation"]
        DENY["Rejected with audit record"]
    end

    subgraph RUN["Per-run Firecracker microVM (no shared state)"]
        ADP["ValidationRunner adapter"]
        ENG["Pluggable engine (OSS or commercial API)"]
        SCR["Ephemeral memory and scratch (wiped on exit)"]
    end

    subgraph CTRL["Plane 3 and host egress controls"]
        KS["Kill switch L0 to L4 (fail-closed lease)"]
        AGW["Agentgateway proxy (CEL + LLM egress)"]
        FW["Host eBPF/TAP firewall (allowlist CIDRs)"]
    end

    subgraph SCORE["Blind-mode telemetry and scoring"]
        APP["Scoped IT, staging, or canary target"]
        SENS["Plane 1 sensors and Plane 5 triage (untagged)"]
        OCSF["OCSF v1.9.0 store and Merkle log"]
        FEED["Post-hoc scorer and fix-and-prove gate"]
        VP["Plane 6 virtual patch ledger (ADR 0002)"]
    end

    OP --> ADM
    ADM -->|"ot-critical or out of scope"| DENY
    ADM -->|"Approved manifest"| SPIRE
    SPIRE --> ADP
    ADP --> ENG
    ENG --- SCR
    KS -->|"Halt or destroy microVM"| RUN
    ENG --> AGW
    ENG --> FW
    FW --> APP
    APP --> SENS
    SENS --> OCSF
    ADP -->|"Signed action log"| FEED
    OCSF --> FEED
    FEED --> VP
```

### 1. Engine-agnostic Plane 6 validation adapter (`ValidationRunner`)

Never hard-code AegisMesh v2 to a single offensive engine. Every validation tool runs strictly **out-of-process** behind a versioned `ValidationRunner` contract that accepts a signed `ValidationJob` manifest and emits a signed timestamped action log, `OCSF v1.9.0` finding summaries, and proof artifact hashes (`proof_sha256`).

| Engine or peer | Distribution and verified license (Dec 2026) | Integration mode in AegisMesh v2 | Key boundary note |
| :--- | :--- | :--- | :--- |
| **MITRE CALDERA** (`apache/caldera`, formerly `mitre/caldera`) | Open-source (`Apache-2.0`) | Supported open-core adapter (in microVM) | Permissive adversary emulation. Audit third-party plugins before inclusion. |
| **Atomic Red Team** (`redcanaryco/atomic-red-team`) | Open-source (`MIT`) | Supported open-core adapter (in microVM) | Deterministic unit tests for individual MITRE ATT&CK techniques; follow Red Canary trademark guidelines. |
| **Strix** (`usestrix/strix`) | Open-source (`Apache-2.0`) | Optional open-core agentic adapter (in microVM) | Run inside per-run Firecracker isolation with Plane 3 `Agentgateway` LLM proxy. |
| **PentAGI** (`vxcontrol/pentagi`) | Open-source (`MIT` source + `EULA.md`); `PentAGI Enterprise` proprietary | Optional out-of-process adapter (counsel review) | `MIT` prevails on source conflict, but `EULA.md` governs Docker images and web UI (authorized use only). Audit bundled third-party tools. |
| **NodeZero** (Horizon3.ai), **XBOW**, **Pentera** | Commercial proprietary | Tenant-licensed external API adapter | No embedded license taint; synchronize signed ROE targets and ingest results into Plane 4/6. |
| **ARTEX** / **ScopeWeaver** | Open-source (`AGPL-3.0`); canonical repo removed Oct 2026 | **Excluded from commercial core** (customer-BYO single-tenant only) | Banned from commercial SaaS/MSP builds ([ADR 0001](0001-licensing-boundary.md)). Internal BYO requires verified `>= v0.7.1` build (`GHSA-9fqx-7xv3-gj58`) in isolated microVM. `ARTEX PRO` is commercial proprietary. |

Reference `ValidationJob` manifest contract (planned for future Track B adapter schemas):

```json
{
  "job_id": "val-2026-12-05-0042",
  "tenant_id": "tenant-acme-prod",
  "engine_adapter": "atomic-red-team/v1",
  "mode": "fix_and_prove",
  "target_allowlist": {
    "cidrs": ["10.42.16.0/24"],
    "asset_rings": ["dev", "canary-5%"]
  },
  "hard_deny": {
    "asset_rings": ["ot-critical"],
    "purdue_levels": ["L0", "L1", "L2"],
    "block_cloud_imds": true,
    "allow_third_party_egress": false
  },
  "roe_envelope": {
    "technique_scope": ["CVE-2026-XXXXX-probe"],
    "allow_persistence": false,
    "allow_data_exfiltration": false,
    "max_steps": 40,
    "max_requests_per_sec": 10,
    "max_llm_tokens": 120000
  },
  "ttl_seconds": 900,
  "spiffe_id": "spiffe://acme.internal/validation/tenant-acme-prod/val-2026-12-05-0042",
  "wimse_chain_digest": "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  "approver_webauthn_assertion": "webauthn-l3-be0-signed-digest"
}
```

### 2. Per-run `Firecracker` microVM isolation (`GHSA-9fqx-7xv3-gj58` mitigation)

Treat every autonomous validation engine scanning untrusted responses as a **potentially compromised workload** the moment it reads external HTML, HTTP headers, banners, or tool outputs:

1. **Single-tenant, single-run hardware boundary:** Launch each `ValidationJob` inside a fresh **Firecracker** (`Apache-2.0`) KVM microVM booting from an immutable read-only rootfs image and a disposable encrypted scratch volume. Destroy the microVM and zero scratch storage immediately on job completion, TTL expiry, or kill-switch halt. Never reuse containers or task workspaces across engagements or tenants.
2. **Zero cross-engagement credential exposure:** Never mount global credential stores, shared `.env` files, host Docker sockets, or historical engagement databases into the microVM. If an authenticated test is authorized, inject only the target-scoped, short-lived credential into ephemeral RAM for the active `job_id` and revoke it at teardown.
3. **Host-enforced egress firewall:** Apply `eBPF`/TAP policy **outside** the microVM so even full root RCE inside the guest cannot bypass network bounds. Allow traffic strictly to `target_allowlist.cidrs` and the local Plane 3 `Agentgateway` proxy; block cloud metadata IPs (`169.254.169.254`, `fd00:ec2::254`), management-plane subnets, `ot-critical` networks, and unapproved public internet destinations.
4. **LLM proxy and tool mediation:** Agentic runners never hold raw long-lived LLM provider keys or direct internet egress. Route all LLM completions and MCP tool invocations through Plane 3 `Agentgateway` with CEL policy filters, token/step budgets, secret-pattern DLP on outbound payloads, and Merkle flight-recorder logging ([ADR 0003](0003-mcp-and-camel-security.md)).
5. **Signed provenance gate:** Admit only `Sigstore`-signed, digest-pinned adapter rootfs images. Reject arbitrary unsigned community mirrors and post-takedown forks by default.

### 3. Identity, ROE enforcement, `L0–L4` kill switch, and Purdue `L0–L2` hard block

- **Per-run `SPIFFE` SVID:** `SPIRE` mints a unique workload identity per run (`spiffe://<trust-domain>/validation/<tenant>/<job_id>`) with `<= 5 min` short-lived delegated tokens.
- **Cryptographic ROE attenuation (`WIMSE draft-asor`):** The operator's signed authorization delegates into the `ValidationRunner` and any spawned sub-agents through `IETF WIMSE` `draft-asor-wimse-agent-delegation-chain` (`par_hash` byte commitments). Downstream sub-agents can only narrow target CIDRs, technique lists, step budgets, and TTLs — a prompt-injected sub-agent cannot self-escalate scope or switch from read-only probing to destructive exploitation.
- **Transaction-bound human approval:** Active exploitation modes require a `WebAuthn Level 3` (`BE=0`) signature binding `origin + manifest_hash + target_scope` (dual-party quorum for production IT targets).
- **Tiered kill switch (`L0` to `L4`):** Validation microVMs bind directly to the Plane 3 kill-switch ladder ([ADR 0003](0003-mcp-and-camel-security.md)):
  - `L0`: Veto a single in-flight probe or MCP tool call.
  - `L1`: Pause or destroy one `job_id` microVM without disturbing other jobs.
  - `L2`: Revoke a technique or tool class across all active runners via CEL policy push.
  - `L3`: Tenant emergency halt — bump STS signing epoch and issue immediate host-side KVM destroy to all active validation microVMs.
  - `L4`: Dead-man's switch — if the signed 60 to 300 second control-plane heartbeat lease expires, the host supervisor **fails closed**, drops microVM egress, and tears down active runners.
- **Purdue `L0–L2` non-overridable hard block:** Consistent with [ADR 0002](0002-progressive-autonomy.md), no validation job may target `ot-critical` or Purdue Levels `0` to `2` in active mode. Enforce this block at two independent layers: control-plane ROE admission rejection and host-side network firewall deny rules. Validate OT detections exclusively against offline digital twins, lab PLC racks, or passive OCSF/PCAP replay in `SIMULATE`.

### 4. Blind-mode OCSF scoring and anti-suppression integrity

Authorized validation must measure how defenses perform against an unannounced adversary:

- **Zero pre-shared suppression tags:** During `blind` runs, Plane 1 sensors, Plane 5 Tier-A responders, and Plane 5 Tier-B `CaMeL` triage LLMs receive **no** allowlist token, custom HTTP header exemption, or `is_red_team` bypass flag. Allowing suppression headers would create a trivial bypass for real adversaries and violate the [ADR 0003](0003-mcp-and-camel-security.md) anti-suppression invariant.
- **Post-hoc correlation ledger:** After probes execute, the Plane 6 scorer joins the runner's signed timestamped action log against immutable `OCSF v1.9.0` telemetry (`1001`, `1007`, `3002`, `4001`, `4002`, `4003`, `MCP/A2A`) and the Merkle flight recorder using source microVM IP/port, `target_asset_uid`, timestamps, and proof digests.
- **Normalized outcome vector:** Every tested technique produces `{detected, blocked_or_contained, triage_verdict_accurate, mttd_seconds, mttc_seconds, telemetry_gap_class, ocsf_event_uids}`. Missed detections or misclassified verdicts automatically open backlog tickets linked to the Plane 5 detection CI/CD pipeline.
- **Operational blast-radius control:** Blind runs operate against dedicated canary identities, staging environments, or non-destructive proof targets scoped in `roe_envelope` so genuine Tier-A containment (`< 30s`) does not disrupt unrelated production users.

### 5. Virtual-patch fix-and-prove gate

Continuous validation closes the feedback loop on the [ADR 0002](0002-progressive-autonomy.md) auto-retiring virtual patch lifecycle (`{max_ttl: 30d, grace: 72h, verify_query}`) without weakening `G1`–`G3` soak gates or `< 2s` rollback invariants:

1. **Pre-patch reachability proof (optional, high-severity / KEV):** In `dev` (staging) or `canary-5%`, a safe non-destructive probe verifies that a flagged CVE is practically reachable rather than dead code.
2. **Post-patch block proof (`fix_and_prove`):** Once the virtual patch enters `CANARY` or `ENFORCE` (`Suricata 8`, `Envoy CEL`, `eBPF LSM`/`Falco`, or `aegis-mcpd`), re-run the identical scoped probe to confirm the rule intercepts or drops the exploit path (`blocked == true`).
3. **Pre-retirement re-verification:** After `verify_query` returns `vulnerable_count == 0` and before transitioning `DRAINING` to `RETIRED`, run an optional confirmatory probe proving the underlying software fix eliminated the vulnerability rather than masking it behind an inventory mismatch.
4. **Ledger extension:** Record `{probe_id, engine_adapter, pre_patch_status, post_patch_status, retire_probe_status, proof_sha256}` alongside each virtual patch's state-transition audit trail.

### 6. Defensive behavioral detection of hostile AOF traffic

Static User-Agent filters and IP lists fail against rapidly forked AOFs (`ARTEX`, `ScopeWeaver`, `PentAGI`, `Cairn`, `HexStrike`, `CyberStrikeAI`). Planes 1, 4, and 5 combine five behavioral signals across normalized `OCSF v1.9.0` streams:

| Signal family | Primary OCSF classes | Behavioral indicator | Automated response tier |
| :--- | :--- | :--- | :--- |
| **Compressed recon-to-exploit chaining** | `4001`, `4002`, `4003`, `3002` | Rapid progression from port/service discovery to path fuzzing, CVE-specific payload pivot, and credential replay across multiple hosts within seconds to minutes. | Tier-A rate limit / decoy steer + Tier-B `CaMeL` escalation |
| **LLM iterative self-correction loops** | `4002` (HTTP) | Burst of syntactically mutated exploit payloads (SQLi, SSTI, auth bypass, path traversal) adapting immediately to HTTP `400`/`403`/`500` error bodies on a flow cluster. | Tier-A temporary block or tarpit steer |
| **Parallel multi-agent fan-out** | `4001`, `4002`, `4003` | Concurrent sub-task bursts (crawl + template scan + directory enumeration + protocol probe) sharing a base `JA4` TLS fingerprint or rotating proxy cohort. | Tier-B correlation + WAF/IPS adaptive throttle |
| **Unauthorized local AOF staging** | `1007`, `4001`, `4002` | Unapproved Go/Python pentest orchestrator binaries, embedded Next.js admin panels, high-fan-out container egress, or outbound LLM API traffic from hosts lacking an authorized AI workload `SPIFFE` identity. | Tier-A process/network isolate (non-OT) + Tier-C review |
| **Decoy and cognitive tarpit contact** | `MCP/A2A`, `4001`, `4002` | Access to honeypot MCP tools (`export_payroll_csv`, `dump_aws_iam_keys`) or canary decoy routes. | Instant containment + optional `Firecracker` cognitive tarpit (`200 ms` to `8 s` jitter + nested synthetic decoy trees) |

> **Defensive-only tarpit rule:** Although `GHSA-9fqx-7xv3-gj58` demonstrates that hostile LLM scanners are vulnerable to indirect prompt injection, AegisMesh v2 **strictly prohibits** serving exploitative prompt-injection payloads or counter-hack commands intended to execute code inside third-party or attacker-operated scanner hosts. Cognitive tarpits serve solely benign synthetic decoy content and deterministic latency jitter inside tenant-owned infrastructure to exhaust attacker context windows, step limits, and API budgets without crossing computer-misuse statutes.

## Plug-and-play adoption tiers

| Tier (matching [aegismesh-v2.md](../architecture/aegismesh-v2.md)) | Default validation capability | Execution environment | Human approval model |
| :--- | :--- | :--- | :--- |
| **Profile A: SMB / no SOC** (`50` to `150` emp) | Opt-in managed safe, non-destructive exposure checks and KEV fix-and-prove summaries inside the monthly executive digest. Zero self-hosted AOF maintenance. | Provider- or appliance-isolated ephemeral microVMs running read-only / atomic probes only. | Single passkey opt-in (`Safe Autopilot`); active exploitation disabled by default. |
| **Profile B: Mid-market hybrid** (`500` to `1,500` emp) | Scheduled staging and canary runs (`MITRE CALDERA`, `Atomic Red Team`, or tenant-licensed `NodeZero` / `XBOW` / `Pentera`), automated KEV `fix_and_prove`, and monthly blind-mode OCSF scoring. | Per-run `Firecracker` microVMs in dedicated non-prod VPC or isolated management cluster. | Single `WebAuthn L3` (`BE=0`) approver for staging; CAB ticket for production IT canary. |
| **Profile C: Enterprise + OT** (`5k` to `20k+` emp) | Continuous blind-mode purple-team scoring across multi-cloud and DC IT rings, virtual-patch fix-and-prove gates, and structured evidence export supporting external human-led TLPT (`DORA Art. 26`). OT tested only on offline digital twin / lab rack. | Sovereign or air-gapped `Firecracker` runner pool with optional local `vLLM` endpoint via `Agentgateway`. | Dual-party `WebAuthn L3` (`BE=0`) quorum integrated with ServiceNow or Jira CAB; Purdue `L0–L2` hard-denied. |

## Consequences

- **Positive:** Turns detection coverage and virtual-patch efficacy from theoretical assumptions into reproducible, audit-ready `OCSF v1.9.0` proof metrics without tying the platform to `AGPL-3.0` code or unverified post-takedown forks.
- **Positive:** Contains scanner-side indirect prompt-injection vulnerabilities (`GHSA-9fqx-7xv3-gj58`) to disposable single-run hardware microVMs with zero cross-tenant or cross-engagement credential exposure.
- **Positive:** Preserves the [ADR 0003](0003-mcp-and-camel-security.md) anti-suppression invariant via blind-mode post-hoc scoring and preserves OT physical safety via dual-layer Purdue `L0–L2` hard blocks.
- **Negative:** Per-run `Firecracker` microVMs require KVM access (bare-metal hosts or cloud instances supporting nested virtualization) plus modest compute and LLM token spend per validation campaign (not yet parameterized in [tco_calculator.py](../../tools/tco_calculator.py); verify vendor/API quotes separately).
- **Negative:** Open-source agentic testing tools churn rapidly; adapter schemas must be versioned and pinned so upstream prompt or CLI changes do not silently alter blast radius.
- **Negative:** Automated validation augments routine resilience testing (`DORA Art. 25`, `PCI-DSS 4.0.1 Req 11.4` prep) but does **not** by itself replace mandatory accredited independent human red teams (such as `DORA Art. 26` TLPT or organizational-independence clauses).
