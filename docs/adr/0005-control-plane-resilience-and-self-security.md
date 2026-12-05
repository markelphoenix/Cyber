# ADR 0005: Control-plane self-security, data-plane resilience, WORM storage, and durable SOAR

- **Status:** Accepted
- **Date:** 2026-12-05
- **Audience:** Platform engineering, SRE, security architecture, compliance and audit leads
- **Mode:** Architecture Decision Record (Explanation and Reference)
- **Closes gaps:** `G-14` (`P0`), `G-01` (`P0`), `G-04` (`P0`), `G-05` (`P0`), `G-15` (`P1`), `G-16` (`P2`) — see [rca-artex-missed-gap.md](../rca-artex-missed-gap.md)

> **Note:** S3 Object Lock and self-hosted object-storage recommendations describe technical immutability controls and do not constitute formal regulatory attestation (for example, SEC Rule 17a-4(f) audit-trail compliance requires independent third-party assessment where applicable).

## Context

Security platforms are Tier-0 adversary targets. Three structural omissions surfaced during the December 2026 post-`ARTEX` architecture sweep ([rca-artex-missed-gap.md](../rca-artex-missed-gap.md)):

1. **Archived `AGPL-3.0` storage dependency (`G-14`).** Earlier Track A revisions listed `MinIO` alongside AWS S3 as a Plane 4 Iceberg/WORM option. Upstream `minio/minio` is licensed **`AGPL-3.0`** (incompatible with the permissive commercial core in [ADR 0001](0001-licensing-boundary.md)) and is **`archived: true`** (`pushed_at: 2026-04-24`, after halting free upstream Docker image builds in October 2025 in favor of its commercial successor **`AIStor`**).
2. **Implicit self-security, telemetry resilience, and clock sync (`G-01`, `G-04`, `G-15`).** Earlier specs protected customer workloads without formally defining how AegisMesh protects its *own* control plane, isolates multi-tenant `ClickHouse` and `Iceberg` partitions, survives BYOVD EDR-killer attacks (*GentleKiller*, *EDRKillShifter*), handles downstream store outages without dropping `CRITICAL` events, strips PII/secrets before outbound cloud `Q-LLM` calls, or synchronizes clocks to actually fulfill the `ISO/IEC 27001:2022 A.8.17` claim in [compliance-mapping.md](../compliance-mapping.md).
3. **Missing durable orchestration, case management, and evolution contracts (`G-05`, `G-16`).** High-severity incidents and Tier-C quorum playbooks require durable retryable workflow state, incident tracking, thin versioned adapter contracts, schema evolution across `OCSF v1.9.0 -> v2.x`, and clean brownfield SIEM migration paths.

## Decision

AegisMesh v2 hardens its platform foundation with six architectural controls spanning Planes 1, 4, 5, and 6.

```mermaid
flowchart TB
    subgraph EDGE["Edge & Host Resilience"]
        NTS["Authenticated NTS/NTP (<=100 ms skew)"]
        BYOVD["BYOVD defense (HVCI + WDAC + LOLDrivers)"]
        TUF["go-tuf signed anti-rollback updates"]
        VWAL["Vector edge shipper + disk WAL + priority shedding"]
    end

    subgraph SOV["Plane 4 Data Plane & Sovereignty"]
        AZ["AZ-local aggregators + DLQ"]
        VRL["VRL PII/secret tokenization (pre-egress)"]
        CH["Per-tenant ClickHouse (RLS / BYOK KMS)"]
        WORM["Apache Iceberg + S3 Object Lock (AWS / RustFS / Ceph RGW / VersityGW)"]
    end

    subgraph ORCH["Plane 5 Durable SOAR & Case Mgmt"]
        LLM["Tier-B Q-LLM (regional ZDR cloud or local vLLM)"]
        TMP["Temporal durable workflows (MIT)"]
        CASE["Case mgmt adapter (Jira / ServiceNow / out-of-proc DFIR-IRIS)"]
    end

    BYOVD --> VWAL
    NTS -.->|"Signed time sync"| VWAL
    TUF -.->|"Verified sensor/rule bundles"| VWAL
    VWAL --> AZ
    AZ --> CH
    CH -->|"Scheduled Iceberg compaction"| WORM
    AZ --> VRL
    VRL -->|"Tokenized telemetry only"| LLM
    LLM --> TMP
    TMP --> CASE
```

### 1. MinIO removal and compliant S3 WORM storage options (`G-14`, P0)

**`minio/minio` is removed from Plane 4** and added to the excluded list in [ADR 0001](0001-licensing-boundary.md). Select Plane 4 `Apache Iceberg` and Plane 3/6 Merkle WORM storage strictly from the options below:

| Storage option | Canonical repo / service | License | WORM / Object Lock status | Deployment role |
| :--- | :--- | :--- | :--- | :--- |
| **AWS S3 Object Lock** *(or equivalent cloud WORM)* | Managed cloud | Commercial cloud | Production `GOVERNANCE` / `COMPLIANCE` mode | Default for cloud-hosted and hybrid enterprises. |
| **RustFS `>= 1.0.7`** | `rustfs/rustfs` | `Apache-2.0` | Object Lock supported; require `>= 1.0.7` (addresses `CVE-2026-73288` fail-open metadata read bypass) | Permissive self-hosted S3 WORM core option for sovereign / on-prem deployments. |
| **Ceph RGW** | `ceph/ceph` | `LGPL-2.1` / `LGPL-3.0` | Mature S3 Object Lock | Self-hosted enterprise/DC storage; integrate strictly out-of-process via S3 API. |
| **VersityGW (`v1.11.0`)** | `versity/versitygw` | `Apache-2.0` | S3 gateway with Object Lock over POSIX/enterprise filesystems | Clean S3 front-end for existing NAS, SAN, or ZFS clusters. |
| **SeaweedFS (`4.56`)** | `seaweedfs/seaweedfs` | `Apache-2.0` | **Non-WORM only** (open upstream `#4268` / `#13401` WORM and encryption gaps) | Hot/warm scratch or non-regulated archive only — never compliance WORM. |
| **Garage** | `git.deuxfleurs.fr/Deuxfleurs/garage` | `AGPL-3.0` | Excluded (`AGPL-3.0`) | Prohibited in commercial hosted core ([ADR 0001](0001-licensing-boundary.md)). |
| **MinIO** | `minio/minio` | `AGPL-3.0` *(archived)* | **Excluded (`archived: true`, `2026-04-24`)** | Removed; upstream halted Docker builds Oct 2025 (commercial successor: `AIStor`). |

> **SEC Rule 17a-4(f) caveat:** Self-hosted S3 Object Lock implementations require verified hardware clock integrity, physical/admin root separation, and **independent third-party attestation** before relying on them for SEC Rule 17a-4(f), FINRA 4511, or CFTC 1.31 electronic record-keeping claims.

### 2. Control-plane self-security and BYOVD defense (`G-01`, P0)

1. **Multi-tenant data and control isolation:** Never mix tenant rows in unprotected shared tables. Enforce strict per-tenant isolation in `ClickHouse` (dedicated per-tenant databases or mandatory row-level security bound to cryptographic `tenant_id` claims from `SPIFFE` SVIDs) and separate per-tenant `Apache Iceberg` prefixes/buckets. Enterprise Profile C tiers default to dedicated single-tenant clusters.
2. **Tenant-controlled encryption (BYOK / HYOK KMS):** Encrypt hot volumes, WAL disks, Iceberg snapshots, and Merkle flight-recorder segments with **`AES-256-GCM`** envelope encryption backed by customer-managed keys (BYOK via AWS KMS / Azure Key Vault / GCP Cloud KMS, or customer-hosted HYOK HSM / `OpenBao` `MPL-2.0`). **Prohibit asymmetric `RSA-OAEP` BYOK/HYOK DEK wrapping** — use symmetric KMS master keys or `ML-KEM` encapsulation only to prevent harvest-now-decrypt-later recovery of wrapped DEKs. Apply dual **`Ed25519 + ML-DSA-65`** signatures on checkpoint batches and periodic **`SLH-DSA-*-s`** WORM archive re-signing/re-timestamping ([ADR 0008](0008-post-quantum-cryptography-and-crypto-agility.md)). Revoking a tenant key renders uncached cold storage cryptographically unreadable.
3. **Signed anti-rollback updates (`go-tuf` / `tough`):** Distribute all sensor binaries, `Vector` VRL pipelines, Sigma/YARA bundles, and `Suricata` rulesets using **`theupdateframework/go-tuf`** (`Apache-2.0`) metadata chains (verified on Rust agents by wire-compatible **`awslabs/tough`**, `MIT OR Apache-2.0`; [ADR 0009](0009-rust-implementation-and-fips-140-3.md)) with threshold root keys, timestamp/snapshot expiry, dual PQC checkpoint signatures ([ADR 0008](0008-post-quantum-cryptography-and-crypto-agility.md)), and monotonic version pins. Endpoints reject downgraded, replayed, or expired bundles automatically (preventing freeze and rollback attacks even if a CDN mirror is compromised).
4. **BYOVD EDR-killer defense:** Ransomware operators routinely load signed vulnerable kernel drivers (such as *GentleKiller* and *EDRKillShifter* loaders) to terminate security agents before encryption. Plane 1 hardens Windows endpoints with:
   - **HVCI (Memory Integrity)** + **WDAC / App Control for Business** enforcing driver block policies synced from **`magicsword-io/LOLDrivers`** (`Apache-2.0`).
   - Protected Process Light (`PPL`) where supported, alongside user-mode `WESP` (Windows 11+) to shrink Ring-0 exposure.
   - Tamper alerts on unexpected driver loads (`Sysmon` / ETW Event `6`), service-stop attempts, and volume shadow copy deletions.
5. **Heartbeat-loss alerting (silence-as-a-signal):** Missing telemetry is itself a high-priority detection. Control-plane watchdogs monitor signed endpoint and gateway heartbeats (`60 s` default interval) and raise a tamper/isolation investigation when an active host goes silent outside scheduled maintenance windows (correlating against DHCP/IdP/network flow activity to distinguish powered-off laptops from killed sensors).
6. **Break-glass recovery runbook:** Maintain a documented, quarterly-drilled offline break-glass procedure requiring **dual-party `WebAuthn Level 3` (`BE=0`) hardware passkey quorum** plus offline HSM-backed root recovery keys stored in split custody. Every break-glass activation logs an immutable WORM audit event, auto-expires within `<= 4 hours`, and forces STS epoch rotation on closure.

### 3. Data-plane resilience and authenticated time sync (`G-04`, P0)

To prevent alert loss during DDoS floods, ransomware bursts, or regional cloud outages:

- **Edge disk WAL and priority shedding:** Configure `Vector` (`MPL-2.0`) on hosts and gateways with bounded, encrypted **on-disk write-ahead logs (WAL)** (`buffer.type = "disk"`). When disk quotas approach saturation under backpressure, apply **priority shedding** rather than FIFO blind drops: preserve `CRITICAL` alerts, honeypot MCP triggers, authentication (`3002`), process execution (`1007`), and Merkle records while shedding verbose benign `DNS`/`HTTP` debug telemetry first, emitting a signed drop-counter metric.
- **AZ-local aggregators and dead-letter queues (DLQ):** Route edge shippers to Availability-Zone-local `Vector` aggregator pools to eliminate cross-AZ egress surprises and survive single-AZ loss. Malformed or unparseable events route to a quarantined **DLQ** bucket (never silently dropped) with schema-drift alerting.
- **Iceberg table maintenance:** Run scheduled background compaction (merging small Parquet files into target `128–512 MB` blocks), manifest rewriting, and snapshot expiration (respecting WORM retention floors) so 1- to 7-year threat hunts remain performant.
- **Target HA / RPO / RTO baselines:**

| Component tier | HA topology | Target RPO | Target RTO |
| :--- | :--- | :--- | :--- |
| **Control plane & policy API** | Multi-AZ active-active (`>= 3` replicas) | `<= 1 min` | `<= 15 min` (data plane keeps enforcing locally via cached bundles) |
| **Hot store (`ClickHouse`)** | Multi-AZ replicated shards | `<= 5 min` | `<= 30 min` (failover read from cold Iceberg if degraded) |
| **Cold lakehouse & Merkle WORM** | Cross-AZ / cross-region replicated S3 Object Lock | `0` (acknowledged writes) | `<= 4 h` regional failover |
| **Plane 5 `Temporal` SOAR** | Multi-AZ cluster + replicated persistence | `0` (committed workflow step) | `<= 15 min` |

- **Authenticated clock synchronization (`ISO/IEC 27001:2022 A.8.17`):** Every sensor, gateway, `Vector` aggregator, `ValidationRunner` host, and control-plane node enforces **Network Time Security (`NTS`, RFC 8915)** with a hard drift budget of **`<= 100 ms`** skew (or GPS/PTP discipline in air-gapped OT/DC sites): **Linux** uses **`Statime`** (`trifectatechfoundation/statime`, pin crates.io `ntpd = "1.9.0"`, NOT `statime 0.5.0`) or out-of-proc **`chrony 4.9`** (`GPL-2.0-only`); **macOS** uses MDM `launchd` `Statime`/`chrony` or read-only NTS skew probes; **Windows** *(no native NTS client)* uses domain-joined AD **`NT5DS`/`MS-SNTP`** anchored to a hardened Linux NTS-synced PDC Emulator, or NTP over **`OpenZiti` mTLS** + read-only `RFC 8915` skew probe every `5 min` ([ADR 0010](0010-ices-tee-snapshots-schemas-and-nts.md)). Hosts drifting beyond `100 ms` emit a compliance health alert; hosts beyond `1 s` degrade blind-mode OCSF correlation confidence and flag timestamp drift in the audit trail.

### 4. IR case management and durable SOAR (`G-05`, P0)

Replace brittle stateless webhook scripts with durable, license-clean orchestration and modular case management:

- **Durable workflow engine (Core):** **`temporalio/temporal`** (`MIT`) drives multi-step containment playbooks, Tier-C quorum wait states (`WebAuthn L3 BE=0` approvals with TTL timeouts), virtual-patch lifecycle transitions, and retryable SaaS REST revocation loops with full execution replay and audit history.
- **Case management (Adapter):** Emit bi-directional tickets to the customer's existing IT/security system of record (**Jira**, **ServiceNow**), or offer optional **out-of-process `DFIR-IRIS`** (`dfir-iris/iris-web`, `LGPL-3.0`, REST API integration only — never linked into proprietary code) for teams lacking a dedicated IR tracker.
- **Explicitly excluded SOAR / case / TI components:** See [ADR 0001](0001-licensing-boundary.md) — exclude `Tracecat` (`TracecatHQ/tracecat`, `AGPL-3.0` + proprietary EE), `Shuffle` backend (`Shuffle/Shuffle`, `AGPL-3.0`; note `python-apps` is `MIT`), `MISP` (`MISP/MISP`, `AGPL-3.0`), and `TheHive 5+` (StrangeBee proprietary license) from the commercial hosted core.

### 5. Data sovereignty and outbound LLM PII tokenization (`G-15`, P1)

Tier-B `CaMeL` cloud LLM triage must never leak raw customer secrets or regulated personal data to external API providers:

1. **Mandatory pre-egress `Vector` VRL tokenization:** Before any alert leaves the tenant boundary for a cloud `Q-LLM`, a deterministic `Vector` Remap Language (`VRL`) transform masks and replaces PII (email addresses, national IDs, SSNs, PANs, customer names) and secrets (API keys, bearer tokens, private keys, AWS keys) with reversible per-ticket opaque tokens (for example `<EMAIL_04>`, `<TOKEN_REDACTED>`). The token-to-value lookup map stays encrypted inside the tenant's ephemeral ticket scratchpad and expires at ticket closure.
2. **Regional residency pinning:** Pin hot `ClickHouse`, cold `Iceberg`, `Vector` aggregators, and cloud LLM inference endpoints to the customer's chosen regulatory region (for example EU-only, US-only, UK-only, or GovCloud).
3. **Contractual zero data retention (ZDR) and no-training flags:** Enable provider enterprise **ZDR** agreements and explicit API no-training/no-logging headers on every cloud LLM integration; block unapproved consumer API endpoints via `Agentgateway` egress policy.
4. **Sovereign local `vLLM` route:** Regulated, classified, or air-gapped tenants route `100%` of `Q-LLM` and `P-LLM` traffic to self-hosted `vLLM` GPU clusters (costed in [tco_calculator.py](../../tools/tco_calculator.py) via `--gpu`) with zero external prompt egress.

### 6. Thin adapter contract, OCSF evolution, brownfield cutover, and recovery (`G-16`, P2)

1. **Thin versioned adapter contract:** Every plug-and-play sensor, connector, revocation hook, case manager, and validation engine implements four uniform gRPC/JSON endpoints under a semantic version prefix (`/v1/`):
   - `register` — advertises adapter ID, version, SPDX digest, required least-privilege scopes, and license class.
   - `health` — reports liveness, queue depth, last successful sync, WAL fill percent, and clock-skew status.
   - `schema` — declares emitted/consumed `OCSF` event class versions and extension schemas.
   - `revoke` — idempotently drains leases, purges ephemeral credentials, and halts execution on tenant offboarding or `L3` kill switch.
2. **`OCSF v1.9.0 -> v2.x` schema evolution policy:** Tag every Parquet/Iceberg row with `metadata.version` and `schema_epoch`. Support dual-read compatibility (`N` and `N-1` minor/major views in `ClickHouse`/`DuckDB`) during upgrades, prohibit destructive in-place column drops on immutable WORM partitions, and ship reversible `Vector` VRL migration transforms tested against the 24-hour replay ring prior to rollout.
3. **Brownfield SIEM dual-ship cutover:** Enterprises migrating off Splunk, QRadar, Sentinel, or XSIAM follow a three-stage zero-gap cutover: (a) **Dual-ship** via `Vector` routing to both legacy SIEM and AegisMesh OCSF lakehouse; (b) **Parallel parity** running Sigma detections and alert diff checks for 30 to 60 days; (c) **Tiered retire** moving high-volume verbose logs (DNS, proxy, firewall) to customer Iceberg first to capture immediate ingest savings before retiring the legacy SIEM core.
4. **AD, Entra, and cross-OS WORM recovery:** No local OS snapshot (`VSS`, `ZFS`, `Btrfs`, `APFS`) survives `SYSTEM`/`root` or BYOVD — true immutability is strictly off-host ([ADR 0010](0010-ices-tee-snapshots-schemas-and-nts.md)). Protect identity directories and endpoints using encrypted backups via **`kopia/kopia v0.23.1`** (`Apache-2.0`; **MUST run `kopia maintenance set --extend-object-locks true`**, OFF by default; Backblaze B2 requires S3 engine; cap `s3:object-lock-remaining-retention-days` in IAM) or **`restic/restic v0.20.0`** (`BSD-2-Clause`) paired with **`restic/rest-server v0.15.0 --append-only`** (separate cloud account + distinct MFA/passkey root), alongside scheduled clean-room forest recovery drills and exported Entra ID Conditional Access / app-registration JSON baselines.
5. **Routing and certificate-issuance hygiene (`CAA` / `RPKI`):** Periodically audit public DNS zones for strict **`CAA`** records (restricting authorized CAs alongside `SC-081v3` automation) and monitor **`RPKI` ROA** validity on enterprise BGP prefixes via passive external feeds to detect hijack or mis-issuance risks early.

## Consequences

- **Positive:** Eliminates the archived `AGPL-3.0` MinIO dependency before any Track B implementation begins.
- **Positive:** Turns previously implicit resilience claims (`ISO 27001 A.8.17` clock sync, multi-tenant isolation, BYOVD defense, GDPR/HIPAA outbound LLM hygiene) into concrete, auditable architecture specifications.
- **Positive:** Gives engineers a minimal 4-verb adapter contract (`register`/`health`/`schema`/`revoke`) so adding or swapping tools never turns into bespoke glue sprawl.
- **Negative:** Running `Temporal`, `go-tuf` root-key ceremonies, and per-tenant KMS adds modest operational complexity for small self-hosted deployments; Profile A SMB buyers consume these as managed control-plane defaults rather than operating them manually.
- **Negative:** Deterministic `VRL` tokenization can slightly reduce `Q-LLM` context fidelity when usernames or domain patterns carry semantic clues (for example lookalike executive names); preserve benign structural hints (such as normalized domain-edit-distance risk flags) without transmitting raw PII.
