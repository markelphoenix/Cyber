# ADR 0001: Open-source licensing boundary for commercial and internal builds

- **Status:** Accepted
- **Date:** 2026-12-05
- **Audience:** Product engineering, legal review, enterprise security architecture
- **Mode:** Architecture Decision Record (Explanation and Reference)

> **Warning:** This document reflects upstream repository license checks performed in December 2026. It is not formal legal counsel. Obtain counsel review before distributing commercial appliances, hosted SaaS offerings, or managed service bundles.

## Context

Many widely cited open-source security projects use strong network copyleft (`AGPLv3`), source-available (`ELv2` or `SSPL`), or proprietary OEM restrictions (`FoxIO License 1.1`). Embedding those components directly into a commercial SaaS platform, multi-tenant MSP offering, or hardware appliance triggers source-disclosure obligations or breaches vendor license terms.

Six specific license and maintenance traps affect common IPS, XDR, lakehouse, SOAR, and autonomous validation stacks as of December 2026:

1. **Wazuh 5.0 (`v5.0.0-rc3`, December 4, 2026):** `src/engine/` moved to `AGPL-3.0-or-later`, and `src/shared_modules/` is dual-licensed `GPLv2 OR AGPLv3`. Wazuh 5.0 also has no in-place upgrade path from 4.x.
2. **MinIO (`minio/minio`, `AGPL-3.0`, archived April 24, 2026):** `minio/minio` is both `AGPL-3.0` and `archived: true` (`pushed_at: 2026-04-24`), having halted upstream Docker image builds in October 2025 in favor of commercial `AIStor`. Removed from Plane 4 core in `v2.2.0` (`G-14`; see [ADR 0005](0005-control-plane-resilience-and-self-security.md)).
3. **Extended `JA4+` fingerprints:** Only the base TLS client `JA4` specification is `BSD-3-Clause`. Extended fingerprints (`JA4S`, `JA4H`, `JA4X`, `JA4L`, `JA4T`, `JA4SSH`, `JA4D`) use `FoxIO License 1.1` (patent pending), which restricts use to internal enterprise SOC deployments and blocks commercial product, SaaS, or MSP embedding without an OEM license.
4. **Elastic Security and Elastic Defend:** Core Elasticsearch and Kibana added `AGPLv3` in August 2024, but Elastic Security and Defend remain under `ELv2` and proprietary terms. The same restriction caps commercial MSP resale of Security Onion builds that ship Elastic commercial modules.
5. **NetBird and Tailscale control planes:** NetBird ships a `BSD-3-Clause` client, while its `management/`, `signal/`, `relay/`, and dashboard components use `AGPLv3`. Tailscale ships a `BSD-3-Clause` client and a proprietary closed control plane.
6. **ARTEX and post-takedown agentic offensive forks:** `ARTEX` (`Autumn-27/ARTEX`, released July 2026 under `AGPL-3.0`, taken down from GitHub in October 2026 after surpassing `12,000` forks) and community continuations such as `ScopeWeaver` carry `AGPL-3.0` network copyleft and fragmented, unsigned post-takedown provenance (see [ADR 0004](0004-continuous-autonomous-validation.md)).

## Decision

AegisMesh v2 enforces a strict license boundary across its commercial open-core build:

1. **Permissive and file-level weak-copyleft core only.** Core platform code and linked libraries must use `Apache-2.0`, `BSD-2-Clause`, `BSD-3-Clause`, **`ISC`**, `MIT`, **`MIT-0`**, or `MPL-2.0` (plus the **`OpenSSL`/SSLeay attribution notice** required by `aws-lc-fips-sys`; see [ADR 0009](0009-rust-implementation-and-fips-140-3.md)). Edits to existing `MPL-2.0` files (such as `Vector` or `OpenBao`) remain under `MPL-2.0`.
2. **Out-of-process isolation for `GPLv2`, `LGPL`, and `CDDL-1.0` services.** `Suricata 8` (`GPLv2`), `Snort 3` (`GPLv2-only`), `strongSwan` (`GPL-2.0-or-later`), `HAProxy` (`GPLv2`), `ClamAV` (`GPL-2.0-only`), `chrony` (`GPL-2.0-only`), and `btrfs-progs` (`GPL-2.0-only`) run strictly as separate OS processes communicating only over IPC, Unix sockets, CLI, or `EVE JSON` files; proprietary code must never link `libsuricata`. Optional `LGPL-2.1` / `LGPL-3.0` services (`Ceph RGW`, `DFIR-IRIS`, `Rspamd` due to patched `LGPL-3.0` `contrib/aho-corasick`, `GnuTLS`) and `CDDL-1.0` `OpenZFS` likewise integrate strictly out-of-process over network APIs (S3 / REST / HTTP `POST /checkv2`) or CLI so linking obligations never cross into proprietary core binaries.
3. **Commercial ban on source-available and OEM-restricted components.** `JA4+` extended modules (`FoxIO License 1.1`), Elastic Security and Elastic Defend (`ELv2` and proprietary), `TheHive 5+` (proprietary), `gitleaks-action` (proprietary EULA; use `MIT` CLI instead), and Intel Hyperscan `v5.5+` (proprietary) are banned from commercial builds. Use base `JA4` (`BSD-3-Clause`), OpenSearch or ClickHouse (`Apache-2.0`), and Vectorscan (`BSD`) instead.
4. **Exclusion of `AGPLv3` and archived repositories from the commercial core.** `MinIO` (archived `AGPL-3.0`), `Garage`, `Wazuh 5.0`, modified Elasticsearch or Kibana, `Velociraptor`, the `NetBird` server plane, `TruffleHog`, `Tracecat`, `Shuffle` backend, `MISP`, `Cairn`, `Stalwart Mail Server` (`AGPL-3.0-only + LicenseRef-SEL`), `Constellation` (archived `BSL-1.1 -> AGPL-3.0-only`), retired `sublime-platform`, archived `cfnts`, and `ARTEX` (including `AGPL-3.0` forks such as `ScopeWeaver`) are excluded from hosted commercial cores unless legal counsel approves an external, unmodified deployment pattern or the customer runs an internal single-tenant SOC deployment (for customer-BYO validation isolation rules, see [ADR 0004](0004-continuous-autonomous-validation.md)).
5. **Source builds, pinned extensions, and subdirectory enterprise carve-outs.** Build `Tenzir` from source to avoid proprietary plugins bundled in prebuilt packages. Pin and build `DuckDB` extensions from source; forbid dynamic runtime installation of third-party community extensions. Strip or explicitly license proprietary subdirectories in open-core repositories (`litellm/enterprise/LICENSE.md`, `fleetdm/fleet` `ee/LICENSE`, `OpenCTI` Enterprise Edition).
6. **Strict 1-tool-per-row license accounting (`RC-6` gate).** Every upstream tool referenced anywhere in the architecture requires its own dedicated row in the matrix below (with canonical repository, SPDX ID, subdirectory carve-outs, and archive flag). Multi-tool bundled rows are prohibited so commercial carve-outs are never lost during synthesis ([rca-artex-missed-gap.md](../rca-artex-missed-gap.md)).

```mermaid
flowchart LR
    subgraph PROP["Commercial core (Apache-2.0 / BSD / ISC / MIT / MIT-0 / MPL-2.0)"]
        VEC["Vector (MPL-2.0)"]
        CH["ClickHouse / DuckDB (Apache-2.0 / MIT)"]
        STOR["RustFS / VersityGW / S3 (Apache-2.0)"]
        AGW["Agentgateway (Apache-2.0)"]
        ZEEK["Zeek + base JA4 (BSD-3)"]
        TMP["Temporal (MIT)"]
        TET["Tetragon userspace (Apache-2.0)"]
    end

    subgraph ISO["Out-of-process boundary (GPLv2 / LGPL / CDDL-1.0)"]
        SUR["Suricata 8 process (GPLv2)"]
        SN3["Snort 3 optional (GPLv2-only)"]
        CEPH["Ceph RGW optional (LGPL-2.1/3.0)"]
        IRIS["DFIR-IRIS optional (LGPL-3.0)"]
    end

    subgraph BANNED["Excluded from commercial core"]
        MIN["MinIO (AGPL-3.0, archived)"]
        JA4P["JA4+ suite (FoxIO 1.1 OEM)"]
        ELAS["Elastic Security / Defend (ELv2)"]
        WAZ["Wazuh 5.0 engine (AGPLv3)"]
        SOARX["Tracecat / Shuffle / MISP / TruffleHog (AGPLv3)"]
        ARTX["ARTEX / ScopeWeaver / Cairn (AGPL-3.0)"]
    end

    SUR -->|"EVE JSON over IPC (no libsuricata link)"| VEC
    SN3 -->|"Alert stream over IPC"| VEC
    ZEEK --> VEC
    TET --> VEC
    AGW --> VEC
    VEC --> CH
    CH --> STOR
    CH -.->|"S3 API"| CEPH
    TMP -.->|"REST API"| IRIS
```

## Verified open-source licensing boundary matrix

The table below covers all **149** individual upstream component entries (strictly **1 tool per row**; `83` baseline + `19` Turn 9 PQC + `47` Turn 10 Rust & hardened subsystem entries) verified in December 2026 for commercial SaaS, MSP, or appliance safety compared against internal enterprise SOC deployment.

| Component | Canonical repo | License | Commercial SaaS or product safe | Key trap or boundary rule |
| :--- | :--- | :--- | :--- | :--- |
| Base `JA4` | FoxIO spec | BSD-3-Clause | Yes | Only the base TLS client `JA4` algorithm is BSD-3-Clause. |
| `JA4+` suite (`JA4S`, `H`, `X`, `L`, `T`, `SSH`, `D`) | `FoxIO-LLC/ja4` | FoxIO License 1.1 (patent pending) | No (OEM required) | Internal enterprise SOC use only. Prohibits commercial product, SaaS, or MSP embedding. |
| Suricata 8 | `OISF/suricata` | GPLv2 | Out-of-process only | `8.0.8`: linking `libsuricata` triggers GPLv2 copyleft; isolate over IPC. **Cannot natively log TLS 1.3 / QUIC `key_share` NamedGroups** (`src/app-layer-ssl.c` 0 hits; `rust/src/quic/frames.rs:307` drops ext `51` values) — use `Zeek v9.0.2+` for passive KEM telemetry ([ADR 0008](0008-post-quantum-cryptography-and-crypto-agility.md)). |
| Snort 3 | `snort3/snort3` | GPLv2-only | Out-of-process only | Apply the same out-of-process copyleft boundary as Suricata. |
| Zeek | `zeek/zeek` | BSD-3-Clause | Yes | Authoritative passive PQC KEM sensor (**`v9.0.2+`**: `ssl.log:curve` + script on `ssl_extension_key_share`; enable `> 1,460 B` MSS multi-segment TCP reassembly; [ADR 0008](0008-post-quantum-cryptography-and-crypto-agility.md)). |
| CISA Malcolm | `cisagov/Malcolm` | Apache-2.0 (wrapper) | Audit images | Wrapper is Apache-2.0, but container images bundle GPLv2 Suricata. |
| Wazuh | `wazuh/wazuh` | GPLv2 + AGPLv3 (5.0) + Apache-2.0 | Caution (AGPLv3) | Covers 4.14.x and 5.0 (`v5.0.0-rc3`, Dec 4, 2026). In 5.0, `src/engine/` is `AGPL-3.0-or-later`, and `src/shared_modules/` is dual `GPLv2 OR AGPLv3`. No in-place 4.x to 5.x upgrade. |
| Elasticsearch core | `elastic/elasticsearch` | AGPLv3 / SSPL / ELv2 | Caution (AGPLv3) | AGPLv3 added Aug 2024. Hosting modified builds triggers source disclosure. |
| Kibana core | `elastic/kibana` | AGPLv3 / SSPL / ELv2 | Caution (AGPLv3) | AGPLv3 added Aug 2024. Hosting modified builds triggers source disclosure. |
| Elastic Security | Elastic commercial | ELv2 / Proprietary | No (SaaS banned) | Excluded from the core AGPLv3 grant. Restricts commercial MSP resale (incl. Security Onion bundles). |
| Elastic Defend | Elastic commercial | ELv2 / Proprietary | No (SaaS banned) | Excluded from the core AGPLv3 grant; endpoint agent remains under commercial/ELv2 restrictions. |
| OpenSearch | `opensearch-project/OpenSearch` | Apache-2.0 | Yes | Clean commercial replacement for Elasticsearch search and SIEM tiers. |
| Velociraptor | `Velocidex/velociraptor` | AGPLv3 | Caution (AGPLv3) | Network copyleft applies if modified and hosted for remote users. |
| osquery | `osquery/osquery` | Apache-2.0 OR GPLv2 | Yes (Apache-2.0) | Dual-licensed. Explicitly elect Apache-2.0 in build manifests. |
| Cilium Tetragon | `cilium/tetragon` | Apache-2.0 + `bpf/` GPLv2 OR BSD-2 | Yes (watch `bpf/`) | Kernel BPF helpers require a GPL declaration at load. Keep user-space code decoupled. |
| Falco | `falcosecurity/falco` | Apache-2.0 | Yes | CNCF Graduated (Feb 29, 2024). Clean runtime sensor core. |
| Vector | `vectordotdev/vector` | MPL-2.0 | Yes (file-level) | Modifications to existing MPL-2.0 source files stay MPL-2.0. |
| Tenzir | `tenzir/tenzir` | Apache-2.0 (source) | Build from source | Official prebuilt packages bundle proprietary plugins. |
| ClickHouse | `ClickHouse/ClickHouse` | Apache-2.0 | Yes | Clean enterprise hot-tier OLAP store. Enforce per-tenant DB/RLS isolation ([ADR 0005](0005-control-plane-resilience-and-self-security.md)). |
| Apache Iceberg | `apache/iceberg` | Apache-2.0 | Yes | Open cold-tier lakehouse table format over S3/WORM object storage. |
| DuckDB | `duckdb/duckdb` | MIT | Yes (pin extensions) | In-process SMB Parquet replay engine. Build extensions from source; disallow runtime community pulls. |
| OpenCTI | `OpenCTI-Platform/opencti` | Apache-2.0 (CE) + Enterprise License | Yes (CE only) | Community Edition is `Apache-2.0`; OpenCTI Enterprise Edition features use proprietary Filigran terms. |
| FleetDM | `fleetdm/fleet` | MIT (CE) + `ee/LICENSE` | Yes (CE only) | Core CE is `MIT`; `ee/` directory is proprietary (`ee/LICENSE`), `docs/` is `CC BY-SA 4.0`. |
| OpenZiti | `openziti/ziti` | Apache-2.0 | Yes | Permissive zero-trust overlay network and dark-service mesh. |
| SPIRE | `spiffe/spire` | Apache-2.0 | Yes | Permissive `SPIFFE` workload identity control plane (`v1.16.0` lacks built-in TDX/SEV-SNP/NVIDIA node attestors — bridge via `NodeAttestor` plugin or `Trustee` KBS `join_token`; [ADR 0010](0010-ices-tee-snapshots-schemas-and-nts.md)). |
| Agentgateway | `agentgateway/agentgateway` | Apache-2.0 | Yes | Permissive Rust remote HTTP `MCP` and `A2A` security gateway. |
| NetBird | `netbirdio/netbird` | BSD-3 (client) / AGPLv3 (server) | Caution (server) | `management/`, `signal/`, `relay/`, and dashboard code are AGPLv3. |
| Tailscale | `tailscale/tailscale` | BSD-3 (client) / Proprietary (server) | No (server closed) | Use community Headscale (BSD-3) if self-hosting a Tailscale-compatible control plane. |
| Sublime Rules | `sublime-security/sublime-rules` | MIT | Yes | Rule library only (`1,439` `detection-rules/*.yml`; `921` = `64.0%` stateful/ML/file-explode, `945` = `65.7%` incl. `network.whois`, `<= 494` = `34.3%` pure stateless). Zero OSS MQL runtime exists across all 25 `sublime-security` repos ([ADR 0010](0010-ices-tee-snapshots-schemas-and-nts.md)). |
| OpenCanary | `thinkst/opencanary` | BSD-3-Clause | Yes | Permissive network/service honeypot daemon for Plane 1/6 deception. |
| LiteLLM | `BerriAI/litellm` | MIT (core) + `litellm/enterprise/LICENSE.md` | Yes (core only; pin `>= v1.84.0`) | **`litellm/enterprise/` is commercial/proprietary** (restored per `RC-6`). Also poisoned on PyPI Mar 24, 2026 (`1.82.7`/`1.82.8`) and affected by `CVE-2026-30623` (fixed `v1.83.7-stable`). Require `>= v1.84.0` (latest stable `v1.112.2`; [ADR 0006](0006-cicd-supply-chain-and-ai-spm.md)). |
| Firecracker | `firecracker-microvm/firecracker` | Apache-2.0 | Yes | KVM microVM monitor for cognitive tarpits and per-run validation isolation ([ADR 0004](0004-continuous-autonomous-validation.md)). |
| ARTEX | `Autumn-27/ARTEX` *(removed Oct 2026)*; `BaaRai/ARTEX` | AGPL-3.0 | No (AGPLv3 + provenance) | Excluded from commercial core. Canonical repo deleted Oct 2026 (`> 12,000` forks). Internal BYO requires `BaaRai/ARTEX >= v0.7.1` (`GHSA-9fqx-7xv3-gj58`, Dec 1, 2026) in per-run microVM; wipe prior shared state and rotate credentials if exposed. |
| ScopeWeaver | `cskwork/scopeweaver` | AGPL-3.0 | No (AGPLv3 + provenance) | Independent `ARTEX` fork with separate version numbering (`v0.9.6`, Nov 18, 2026, predates the Dec 1 `GHSA-9fqx-7xv3-gj58` patch). Excluded from commercial core. |
| MITRE CALDERA | `apache/caldera` *(Apache Caldera Incubating, formerly `mitre/caldera`)* | Apache-2.0 | Yes | Permissive adversary-emulation core undergoing ASF incubation (`DISCLAIMER-WIP`). Audit third-party plugins before bundling. |
| Atomic Red Team | `redcanaryco/atomic-red-team` | MIT | Yes (check trademark) | Permissive atomic test library. Follow Red Canary trademark/logo restrictions when branding commercial offerings. |
| Strix | `usestrix/strix` | Apache-2.0 *(source)* | Audit images | Core source is `Apache-2.0`, but `containers/Dockerfile` installs Kali tools incl. `arjun` (`AGPL-3.0` repo; PyPI `2.2.7` lists `GPLv3`), `nmap` (`NPSL v0.95`), `sqlmap` (`GPL-2.0-or-later`), `wapiti` (`GPL-2.0`), `dirsearch` (`GPL-2.0-only`), and `opengrep` (`LGPL-2.1`). Strip/replace in custom rootfs. |
| PentAGI | `vxcontrol/pentagi` | MIT *(source)* + `EULA.md` | Caution (review EULA) | Source is `MIT` (prevails on conflict); `EULA.md` adds revocable grant/non-production caveat on prebuilt Docker images/UI. Stale `NOTICE` claims `AGPL-3.0` on `VXControl Cloud SDK` (`vxcontrol/cloud@v1.0.1` is `MIT`); optional `neo4j` CE is `GPL-3.0`. `PentAGI Enterprise` is proprietary. |
| agentic-attack-detections | `ThreatDefence/agentic-attack-detections` | MIT | Yes | Community behavioral detection signatures for hostile AOF traffic ([ADR 0004](0004-continuous-autonomous-validation.md)). |
| Cairn | `oritera/Cairn` | AGPL-3.0 | No (AGPLv3) | Sibling agentic offensive framework. Excluded from commercial core due to `AGPL-3.0`. |
| HexStrike AI | `0x4m4/hexstrike-ai` | MIT *(wrapper)* | No (mixed tool deps) | Sibling AOF wrapper is `MIT`, but orchestrates `150+` external mixed-license security tools (incl. GPL/AGPL/NPSL). Do not bundle without full tool-by-tool rootfs strip and counsel review. |
| CyberStrikeAI | `Ed1s0nZ/CyberStrikeAI` | Pulled / HTTP 404 | No (unavailable) | Sibling AOF repository removed (`HTTP 404` confirmed Dec 2026). Excluded due to unverifiable provenance and license. |
| MinIO | `minio/minio` | AGPL-3.0 *(archived)* | No (AGPLv3 + archived) | **`archived: true`** (`pushed_at: 2026-04-24`); halted upstream Docker builds Oct 2025; commercial successor is `AIStor`. Removed from Plane 4 ([ADR 0005](0005-control-plane-resilience-and-self-security.md)). |
| RustFS | `rustfs/rustfs` | Apache-2.0 | Yes (`>= 1.0.7`) | Permissive self-hosted S3 Object Lock store. Require `>= 1.0.7` (addresses `CVE-2026-73288` Object Lock metadata fail-open bypass). |
| Ceph RGW | `ceph/ceph` | LGPL-2.1 / LGPL-3.0 | Out-of-process only | Enterprise distributed S3 Object Lock gateway; integrate strictly over S3 HTTP API. |
| VersityGW | `versity/versitygw` | Apache-2.0 | Yes (`v1.11.0`) | Permissive S3 gateway with Object Lock over POSIX/ZFS/enterprise storage backends. |
| SeaweedFS | `seaweedfs/seaweedfs` | Apache-2.0 | Yes (non-WORM only) | Release `4.56` has open `#4268` / `#13401` WORM/encryption gaps — **do not use for compliance WORM**. |
| Garage | `git.deuxfleurs.fr/Deuxfleurs/garage` *(mirror: `deuxfleurs-org/garage`)* | AGPL-3.0 | No (AGPLv3) | Lightweight S3 store excluded from commercial core due to `AGPL-3.0`. |
| go-tuf | `theupdateframework/go-tuf` | Apache-2.0 | Yes | The Update Framework implementation for signed, anti-rollback sensor/rule updates ([ADR 0005](0005-control-plane-resilience-and-self-security.md)). |
| LOLDrivers | `magicsword-io/LOLDrivers` | Apache-2.0 | Yes | Vulnerable/malicious Windows driver catalog backing `WDAC` BYOVD EDR-killer blocks. |
| cert-manager | `cert-manager/cert-manager` | Apache-2.0 | Yes | CNCF automated X.509 certificate lifecycle manager (ACME) supporting `CA/B SC-081v3`. |
| Kopia | `kopia/kopia` | Apache-2.0 | Yes | `v0.23.1` encrypted backup engine (uses `Apache-2.0` `minio-go/v7` SDK, NOT archived `minio/minio`). **MUST run `kopia maintenance set --extend-object-locks true`** (OFF by default); B2 Object Lock requires S3 engine ([ADR 0010](0010-ices-tee-snapshots-schemas-and-nts.md)). |
| Restic | `restic/restic` | BSD-2-Clause | Yes | `v0.20.0` encrypted backup engine. **No native S3 Object Lock** — pair with `restic/rest-server v0.15.0` `--append-only` ([ADR 0010](0010-ices-tee-snapshots-schemas-and-nts.md)). |
| StepSecurity Harden-Runner | `step-security/harden-runner` | Apache-2.0 | Yes (agent/OSS) | Open-source runtime eBPF CI/CD runner egress/FIM security agent; enterprise SaaS dashboard is commercial. |
| OpenBao | `openbao/openbao` | MPL-2.0 | Yes (file-level) | Community fork of HashiCorp Vault for dynamic short-lived secrets and HYOK transit KMS. |
| Kingfisher | `mongodb/kingfisher` | Apache-2.0 | Yes | Permissive secret scanner for CI/CD repositories and artifacts ([ADR 0006](0006-cicd-supply-chain-and-ai-spm.md)). |
| Gitleaks | `gitleaks/gitleaks` | MIT *(CLI only)* | Yes (CLI only) | Permissive secret-scanning CLI. Invoke directly rather than via `gitleaks-action` (see separate row below). |
| gitleaks-action | `gitleaks/gitleaks-action` | Proprietary EULA | No (commercial EULA) | Official GitHub Action wrapper uses a proprietary commercial EULA (`LICENSE.txt`); banned from commercial builds. Use `gitleaks/gitleaks` CLI directly. |
| TruffleHog | `trufflesecurity/trufflehog` | AGPL-3.0 | No (AGPLv3) | Secret scanner excluded from commercial core due to `AGPL-3.0`; use `Kingfisher` or `Gitleaks` CLI. |
| Temporal | `temporalio/temporal` | MIT | Yes | Durable workflow engine driving Plane 5 SOAR playbooks and Tier-C quorum waits ([ADR 0005](0005-control-plane-resilience-and-self-security.md)). |
| DFIR-IRIS | `dfir-iris/iris-web` | LGPL-3.0 | Out-of-process only | Optional incident-response case manager integrated strictly via REST API. |
| Tracecat | `TracecatHQ/tracecat` | AGPL-3.0 + Proprietary EE | No (AGPLv3 + EE) | SOAR platform excluded from commercial core due to `AGPL-3.0` and proprietary enterprise modules. |
| Shuffle | `Shuffle/Shuffle` | AGPL-3.0 *(backend)* | No (AGPLv3) | SOAR backend is `AGPL-3.0` and excluded *(note: separate `python-apps` repo is `MIT`)*. |
| MISP | `MISP/MISP` | AGPL-3.0 | No (AGPLv3) | Threat-intel sharing platform excluded from commercial core; consume external STIX/TAXII feeds only. |
| TheHive 5+ | StrangeBee commercial | Proprietary | No (proprietary) | Moved from `AGPL-3.0` (v3/v4) to proprietary StrangeBee license at v5; use Jira/ServiceNow or out-of-proc `DFIR-IRIS`. |
| BloodHound CE | `SpecterOps/BloodHound` | Apache-2.0 | Yes (CE only) | Active Directory Tier-0 attack-path mapper; BloodHound Enterprise is proprietary SaaS. |
| Coraza WAF | `corazawaf/coraza` | Apache-2.0 | Yes | Permissive Go OWASP CRS-compatible WAF adapter for application/API edge ([aegismesh-v2.md](../architecture/aegismesh-v2.md)). |
| Nuclei | `projectdiscovery/nuclei` | MIT | Yes | Scoped template-based EASM scanner; run inside per-run `Firecracker` microVMs with strict ROE allowlists. |
| Kyverno | `kyverno/kyverno` | Apache-2.0 | Yes | Kubernetes policy and `Sigstore` image-signature admission controller. |
| Syft | `anchore/syft` | Apache-2.0 | Yes | CycloneDX/SPDX SBOM generator for container/filesystem library versions (**`0` native CBOM support** — pair with `cdxgen`/`CBOMkit` for CBOM; [ADR 0008](0008-post-quantum-cryptography-and-crypto-agility.md)). |
| Grype | `anchore/grype` | Apache-2.0 | Yes | Vulnerability scanner consuming `Syft` SBOMs in CI/CD gates. |
| ModelScan | `protectai/modelscan` | Apache-2.0 | Yes | Scans serialized ML models (`pickle`, Keras, PyTorch) for unsafe code execution payloads. |
| Garak | `NVIDIA/garak` | Apache-2.0 | Yes | Automated LLM vulnerability and prompt-injection scanner for staging AI-SPM. |
| PyRIT | `microsoft/PyRIT` | MIT | Yes | Multi-turn AI red-teaming framework. **Note:** legacy `Azure/PyRIT` is **`archived: true`**; pin `microsoft/PyRIT`. |
| Promptfoo | `promptfoo/promptfoo` | MIT | Yes (watch governance) | CI prompt-injection/eval harness *(OpenAI acquisition announced Mar 9, 2026; pin tagged releases)*. |
| vLLM | `vllm-project/vllm` | Apache-2.0 | Yes | Sovereign / air-gapped local Tier-B LLM inference server (`Q-LLM` / `P-LLM`; [ADR 0005](0005-control-plane-resilience-and-self-security.md)). |
| Vectorscan | `vectorcamp/vectorscan` | BSD-3-Clause *(+ Boost `BSL-1.0` headers)* | Yes | Cross-architecture (`x86`/`Arm`) Suricata 8 regex acceleration replacing proprietary Intel Hyperscan `v5.5+`. |
| Sigstore Cosign | `sigstore/cosign` | Apache-2.0 | Yes | Container image, SBOM, and `Firecracker` rootfs cryptographic signing and verification gate. |
| Envoy | `envoyproxy/envoy` | Apache-2.0 | Yes | CNCF L7 proxy supporting `Envoy CEL` temporary virtual patches (`aegismesh-v2.md`, [ADR 0004](0004-continuous-autonomous-validation.md)). |
| Open Policy Agent (OPA) | `open-policy-agent/opa` | Apache-2.0 | Yes | Policy evaluation engine paired with `CEL` inside `aegis-mcpd` ([ADR 0003](0003-mcp-and-camel-security.md)). |
| Headscale | `juanfont/headscale` | BSD-3-Clause | Yes | Optional self-hosted, open-source Tailscale-compatible control plane avoiding Tailscale's closed server. |
| Trivy | `aquasecurity/trivy` | Apache-2.0 | Yes *(pin SHA; avoid `v0.69.4`)* | Referenced in Mar 19, 2026 **`CVE-2026-33634`** supply-chain compromise (`v0.69.4` / floating Action tags; [ADR 0006](0006-cicd-supply-chain-and-ai-spm.md)). AegisMesh standardizes on `Syft` + `Grype`; if using `Trivy`, pin immutable commits/digests. |
| SQLite | `sqlite/sqlite` *(mirror of `sqlite.org`)* | Public Domain (`blessing`) | Yes | Embedded transactional control-plane state store for the **Single-Box Appliance** packaging mode ([ADR 0007](0007-operator-experience-and-packaging.md)). |
| CBOMkit | `cbomkit/cbomkit` | Apache-2.0 | Yes | Optional CI/CD cryptography bill of materials (`CycloneDX 1.7`) generator ([ADR 0008](0008-post-quantum-cryptography-and-crypto-agility.md)). |
| CBOMkit-theia | `cbomkit/cbomkit-theia` | Apache-2.0 | Yes | Optional container/filesystem CBOM discovery scanner ([ADR 0008](0008-post-quantum-cryptography-and-crypto-agility.md)). |
| sonar-cryptography | `cbomkit/sonar-cryptography` | Apache-2.0 | Yes | Optional static-analysis cryptography plugin feeding CI/CD CBOM ([ADR 0008](0008-post-quantum-cryptography-and-crypto-agility.md)). |
| cbomkit-action | `cbomkit/cbomkit-action` | Apache-2.0 | Yes *(pin SHA)* | Optional GitHub Action wrapper for CBOM generation; **pin full 40-char commit SHA** ([ADR 0006](0006-cicd-supply-chain-and-ai-spm.md), [ADR 0008](0008-post-quantum-cryptography-and-crypto-agility.md)). |
| cdxgen | `cdxgen/cdxgen` | Apache-2.0 | Yes | Optional CycloneDX SBOM/CBOM (`ECMA-424`) CI/CD generator ([ADR 0008](0008-post-quantum-cryptography-and-crypto-agility.md)). |
| rustls | `rustls/rustls` | Apache-2.0 OR ISC OR MIT | Yes | `v0.23.48` pure-Rust TLS 1.3 stack supporting `X25519MLKEM768` (`RFC 10024`; [ADR 0008](0008-post-quantum-cryptography-and-crypto-agility.md), [ADR 0009](0009-rust-implementation-and-fips-140-3.md)). |
| aws-lc-rs | `aws/aws-lc-rs` | ISC AND (Apache-2.0 OR ISC) | Yes | `v1.19.0` Rust cryptography provider over `AWS-LC`; supports FIPS `ML-KEM`/`ML-DSA` via `from_seed` ([ADR 0009](0009-rust-implementation-and-fips-140-3.md)). |
| aws-lc-sys | `aws/aws-lc-rs` | ISC AND (Apache-2.0 OR ISC) AND Apache-2.0 AND MIT AND BSD-3-Clause AND (Apache-2.0 OR ISC OR MIT) AND (Apache-2.0 OR ISC OR MIT-0) | Yes | `v0.48.0` non-FIPS Rust FFI binding crate for `AWS-LC` (system-library path requires pre-installed **`AWS-LC` C library `>= 4.2.0`** per `builder/system_library.rs`; [ADR 0009](0009-rust-implementation-and-fips-140-3.md)). |
| aws-lc-fips-sys | `aws/aws-lc-rs` | ISC AND (Apache-2.0 OR ISC) AND OpenSSL | Yes *(preserve OpenSSL notice)* | `v0.14.4` (`v0.14.5` on `main`); FIPS 140-3 `v4.0` **`#5595` (Linux/Win dyn) / `#5596` (Linux static)** — **no macOS validation** ([ADR 0009](0009-rust-implementation-and-fips-140-3.md)). |
| tough | `awslabs/tough` | MIT OR Apache-2.0 | Yes | Rust TUF update client wire-compatible with `go-tuf` repositories ([ADR 0008](0008-post-quantum-cryptography-and-crypto-agility.md), [ADR 0009](0009-rust-implementation-and-fips-140-3.md)). |
| OpenSSL | `openssl/openssl` | Apache-2.0 | Yes | `3.5.10` LTS supporting native `ML-KEM`/`ML-DSA`/`SLH-DSA` and optional L4/L7 PQC wrapper proxy ([ADR 0008](0008-post-quantum-cryptography-and-crypto-agility.md)). |
| liboqs | `open-quantum-safe/liboqs` | MIT *(+ mixed subfolders)* | Yes *(non-FIPS prototyping only)* | Research/prototyping PQC algorithm library; **not FIPS 140-3 validated**; audit subfolder notices before shipping. |
| oqs-provider | `open-quantum-safe/oqs-provider` | MIT | Yes *(non-FIPS prototyping only)* | OpenSSL 3 provider wrapping `liboqs` for non-FIPS lab testing only ([ADR 0008](0008-post-quantum-cryptography-and-crypto-agility.md)). |
| Rosenpass | `rosenpass/rosenpass` | MIT OR Apache-2.0 | Caution *(excluded federal/FIPS)* | `0.3.0-dev` pre-1.0 research software (Round-3 `Kyber-512` + Classic McEliece). **Excluded from federal/FIPS profiles** ([ADR 0008](0008-post-quantum-cryptography-and-crypto-agility.md)). |
| BoringTun | `cloudflare/boringtun` | BSD-3-Clause | Yes | Userspace Rust WireGuard implementation; classical tunnel baseline unless paired with external standardized key exchange. |
| wireguard-go | `WireGuard/wireguard-go` | MIT | Yes | Userspace Go WireGuard implementation; classical tunnel baseline ([ADR 0008](0008-post-quantum-cryptography-and-crypto-agility.md)). |
| strongSwan | `strongswan/strongswan` | GPL-2.0-or-later *(+ OpenSSL/LGPL exc.)* | Out-of-process only | Optional Purdue `L3` DMZ / WAN IPsec (`IKEv2` `RFC 9370`) PQC wrapper daemon; never link into core ([ADR 0008](0008-post-quantum-cryptography-and-crypto-agility.md)). |
| HAProxy | `haproxy/haproxy` | GPLv2 *(core)* + LGPL *(headers)* + OpenSSL exc. | Out-of-process only | Optional isolated L4/L7 TLS wrapper proxy process; never link into proprietary core. |
| CIRCL | `cloudflare/circl` | BSD-3-Clause *(2 concatenated notices)* | Yes *(non-FIPS prototyping)* | Cloudflare Go crypto library; preserve both BSD-3-Clause notices; non-FIPS validated. |
| AWS-LC | `aws/aws-lc` | Apache-2.0 AND ISC AND OpenSSL | Yes *(preserve OpenSSL notice)* | Upstream C/asm cryptographic library backing `AWS-LC-FIPS` (`#5595`/`#5596`; SP 800-90B `#E77`, `#E280`; [ADR 0009](0009-rust-implementation-and-fips-140-3.md)). |
| BoringSSL | `boringssl.googlesource.com/boringssl` *(mirror: `google/boringssl`)* | Apache-2.0 *(Go BSD-3 test code excluded from binaries)* | Yes | TLS library embedded inside `Envoy` supporting `X25519MLKEM768` (`google/boringssl/LICENSE` re-licensed to `Apache-2.0`; [ADR 0008](0008-post-quantum-cryptography-and-crypto-agility.md)). |
| aya | `aya-rs/aya` | MIT OR Apache-2.0 | Yes | `v0.16.0` pure-Rust eBPF library for custom hooks only (drives Rust MSRV `1.98.0`; reuse `Tetragon` for baseline eBPF; [ADR 0009](0009-rust-implementation-and-fips-140-3.md)). |
| Temporal Rust SDK | `temporalio/sdk-rust` | MIT *(9 crates report `non-standard`)* | Yes *(clarify in `deny.toml`)* | `v1.3.0`: all 9 published `temporalio-*` crates declare `license: "non-standard"` — require `[[licenses.clarify]]` `u32` hex hashes in `cargo-deny` ([ADR 0009](0009-rust-implementation-and-fips-140-3.md)). |
| cargo-deny | `EmbarkStudios/cargo-deny` | MIT OR Apache-2.0 | Yes | `0.22.3` Cargo license, advisory, duplicate, and source CI gate ([ADR 0009](0009-rust-implementation-and-fips-140-3.md)). |
| cargo-vet | `mozilla/cargo-vet` | MIT OR Apache-2.0 | Yes *(GitHub Release `v0.10.4`)* | **Install checksum-verified GitHub Release `v0.10.4` binary — NOT `cargo install cargo-vet`** (`crates.io` `0.10.3` lacks `#708` git-credential leak fix; [ADR 0009](0009-rust-implementation-and-fips-140-3.md)). |
| sccache | `mozilla/sccache` | Apache-2.0 | Yes | Shared compilation cache accelerating deterministic `--locked` Rust CI builds ([ADR 0009](0009-rust-implementation-and-fips-140-3.md)). |
| OpenSSH | `openssh/openssh-portable` | SSH-OpenSSH *(BSD-2/3 + ISC + MIT)* | Yes | Host/network SSH daemon supporting `mlkem768x25519-sha256` observed passively by `Zeek` ([ADR 0008](0008-post-quantum-cryptography-and-crypto-agility.md)). |
| sublime-platform | `sublime-security/sublime-platform` | MIT *(retired; `archived: false`)* | No (retired) | Self-hosted Docker repo retired in `README.md` (`pushed_at: 2026-11-18`; shipped closed images + `minio`). No OSS MQL runtime exists ([ADR 0010](0010-ices-tee-snapshots-schemas-and-nts.md)). |
| sublime-cli | `sublime-security/sublime-cli` | MIT | Yes *(commercial cloud API)* | CLI/client library targeting tenant-licensed commercial Sublime Cloud Analysis API ([ADR 0010](0010-ices-tee-snapshots-schemas-and-nts.md)). |
| mail-parser | `stalwartlabs/mail-parser` | Apache-2.0 OR MIT | Yes | `1.0.4` Rust RFC 5322/MIME parser for core ICES worker (drives Rust MSRV `1.98.0`; distinct from `AGPL-3.0` `stalwartlabs/stalwart`). |
| mail-auth | `stalwartlabs/mail-auth` | Apache-2.0 OR MIT | Yes | `0.17.0` Rust SPF/DKIM/DMARC/ARC verifier incl. **DKIMv2 `ML-DSA-44`** ([ADR 0010](0010-ices-tee-snapshots-schemas-and-nts.md)). |
| YARA-X | `VirusTotal/yara-x` | BSD-3-Clause | Yes | `1.25.0` memory-safe Rust YARA pattern engine used in core ICES attachment/body inspection ([ADR 0010](0010-ices-tee-snapshots-schemas-and-nts.md)). |
| Rspamd | `rspamd/rspamd` | Apache-2.0 *(+ patched `LGPL-3.0` `contrib/aho-corasick`)* | Out-of-process only | `4.3.2` optional email adapter via HTTP `POST /checkv2` (`Vectorscan`). **NEVER link `librspamd-server`** due to patched `LGPL-3.0` ([ADR 0010](0010-ices-tee-snapshots-schemas-and-nts.md)). |
| Strelka | `target/strelka` | Apache-2.0 *(source)* | Audit images | `v1.0.2` optional file scanner — **custom stripped container only** (remove non-free `unrar`, `GPL-2.0` `clamav`/`antiword`/`upx`, `exiftool`, `7zip`; [ADR 0010](0010-ices-tee-snapshots-schemas-and-nts.md)). |
| checkdmarc | `domainaware/checkdmarc` | Apache-2.0 | Yes | `6.0.4` optional passive DNS SPF/DMARC/MTA-STS posture validator ([ADR 0010](0010-ices-tee-snapshots-schemas-and-nts.md)). |
| parsedmarc | `domainaware/parsedmarc` | Apache-2.0 | Yes | `11.3.0` optional aggregate/forensic DMARC & TLS-RPT report parser ([ADR 0010](0010-ices-tee-snapshots-schemas-and-nts.md)). |
| ClamAV | `Cisco-Talos/clamav` | GPL-2.0-only | Out-of-process only | `1.5.5` optional `clamd` socket adapter (**strip non-free `unrar`**; [ADR 0010](0010-ices-tee-snapshots-schemas-and-nts.md)). |
| Stalwart Mail Server | `stalwartlabs/stalwart` | AGPL-3.0-only + LicenseRef-SEL | No (AGPLv3 + SEL) | Excluded from commercial core. Do not confuse with permissive `mail-parser`/`mail-auth` crates ([ADR 0010](0010-ices-tee-snapshots-schemas-and-nts.md)). |
| Trustee | `confidential-containers/trustee` | Apache-2.0 | Yes | `v0.23.0` optional Profile C TEE attestation broker/KBS (`ES256` EAR draft-04 JWTs; ignore inline `header.jwk` `broker.rs:374`; [ADR 0010](0010-ices-tee-snapshots-schemas-and-nts.md)). |
| CoCo guest-components | `confidential-containers/guest-components` | Apache-2.0 | Yes | `v0.23.1` confidential-VM guest attestation agent paired with `Trustee` ([ADR 0010](0010-ices-tee-snapshots-schemas-and-nts.md)). |
| NVIDIA Attestation SDK | `NVIDIA/attestation-sdk` | Apache-2.0 | Yes | `2026.11.23` GPU CC verifier replacing deprecated Python SDK & Local GPU Verifier in `nvtrust` ([ADR 0010](0010-ices-tee-snapshots-schemas-and-nts.md)). |
| NVIDIA nvtrust | `NVIDIA/nvtrust` | Apache-2.0 | Yes *(host tools / PPCIE only)* | Retain strictly for host tools & `PPCIE Verifier`; Python SDK & Local GPU Verifier deprecated per `README.md:25–27`. |
| rust-ear | `veraison/rust-ear` | Apache-2.0 | Yes | `v0.6.0` EAR JWT library. **`from_jwt()` clears mandatory `exp`** — caller MUST enforce `exp` & `exp - iat <= 300` ([ADR 0010](0010-ices-tee-snapshots-schemas-and-nts.md)). |
| Veraison Services | `veraison/services` | Apache-2.0 | Yes | Optional alternative EAR verification services backend ([ADR 0010](0010-ices-tee-snapshots-schemas-and-nts.md)). |
| Intel SGX/TDX DCAP | `intel/confidential-computing.tee.dcap` *(formerly `intel/SGXDataCenterAttestationPrimitives`)* | BSD-3-Clause | Yes | `1.28` Intel TDX/SGX quote verification & PCCS offline collateral caching ([ADR 0010](0010-ices-tee-snapshots-schemas-and-nts.md)). |
| Intel Trust Authority Go Client | `intel/trustauthority-client-for-go` | BSD-3-Clause | Yes | `v1.13.0` optional Go client adapter for Intel Trust Authority remote appraisal. |
| virtee/sev | `virtee/sev` | Apache-2.0 | Yes | Rust AMD `SEV-SNP` firmware/attestation primitives ([ADR 0010](0010-ices-tee-snapshots-schemas-and-nts.md)). |
| snpguest | `virtee/snpguest` | Apache-2.0 | Yes | Rust CLI/library for AMD `SEV-SNP` guest report fetch and verification ([ADR 0010](0010-ices-tee-snapshots-schemas-and-nts.md)). |
| go-sev-guest | `google/go-sev-guest` | Apache-2.0 | Yes | Go AMD `SEV-SNP` guest quote verification library for optional `SPIRE` plugin glue. |
| go-tdx-guest | `google/go-tdx-guest` | Apache-2.0 | Yes | Go Intel `TDX` guest quote verification library for optional `SPIRE` plugin glue. |
| Keylime | `keylime/keylime` | Apache-2.0 | Yes | `v7.14.3` CNCF TPM-based remote attestation adapter ([ADR 0010](0010-ices-tee-snapshots-schemas-and-nts.md)). |
| Constellation | `edgelesssys/constellation` | BSL-1.1 -> AGPL-3.0-only *(archived)* | No (AGPLv3 + archived) | **`archived: true`**; confidential Kubernetes distro excluded from commercial core ([ADR 0010](0010-ices-tee-snapshots-schemas-and-nts.md)). |
| OpenZFS | `openzfs/zfs` | CDDL-1.0 | Out-of-process only | Invoke via CLI out-of-proc only; local root can bypass via `/dev/zfs` `ioctl` ([ADR 0010](0010-ices-tee-snapshots-schemas-and-nts.md)). |
| zrepl | `zrepl/zrepl` | MIT | Yes | `v0.7.0` pull-based ZFS snapshot replication daemon isolating backup targets from compromised hosts ([ADR 0010](0010-ices-tee-snapshots-schemas-and-nts.md)). |
| btrfs-progs | `kdave/btrfs-progs` | GPL-2.0-only *(+ `libbtrfsutil` `LGPL-2.1`)* | Out-of-process only | Out-of-proc CLI only; root can bypass via `BTRFS_IOC_SNAP_DESTROY` `ioctl` ([ADR 0010](0010-ices-tee-snapshots-schemas-and-nts.md)). |
| minio-go | `minio/minio-go` | Apache-2.0 | Yes | `v7` Go S3 client SDK embedded by `Kopia` — **permissive SDK, distinct from archived `AGPL-3.0` `minio/minio` server**. |
| restic rest-server | `restic/rest-server` | BSD-2-Clause | Yes | `v0.15.0` HTTP receiver run with **`--append-only`** to give `Restic` immutable backup writes ([ADR 0010](0010-ices-tee-snapshots-schemas-and-nts.md)). |
| Sanoid | `jimsalterjrs/sanoid` | GPL-3.0 | No (GPL-3.0) | Excluded from bundling in commercial core builds; use pull-based `zrepl` (`MIT`) instead ([ADR 0010](0010-ices-tee-snapshots-schemas-and-nts.md)). |
| btrbk | `digint/btrbk` | GPL-3.0-or-later | No (GPL-3.0) | Excluded from bundling in commercial core builds ([ADR 0010](0010-ices-tee-snapshots-schemas-and-nts.md)). |
| Statime (`ntpd-rs`) | `trifectatechfoundation/statime` | Apache-2.0 OR MIT | Yes | `v1.9.0` stable (`v2.0.0-alpha.20261113`); primary Rust `RFC 8915` NTS/NTP daemon (`rustls23/prefer-post-quantum`). **Pin crates.io `ntpd = "1.9.0"`** ([ADR 0010](0010-ices-tee-snapshots-schemas-and-nts.md)). |
| pendulum-project statime (PTP) | `pendulum-project/statime` | Apache-2.0 OR MIT | Caution *(crate name collision)* | Publishes `statime 0.5.0` (PTP) on `crates.io` — **do NOT confuse with `ntpd = "1.9.0"` NTS/NTP** ([ADR 0010](0010-ices-tee-snapshots-schemas-and-nts.md)). |
| chrony | `gitlab.com/chrony/chrony` | GPL-2.0-only | Out-of-process only | `4.9` (`RFC 10030` NTP-over-PTP, uses `GnuTLS`); optional out-of-proc system NTS/NTP daemon ([ADR 0010](0010-ices-tee-snapshots-schemas-and-nts.md)). |
| GnuTLS | `gitlab.com/gnutls/gnutls` | LGPL-2.1-or-later | Out-of-process only | TLS library backing out-of-proc `chrony` NTS-KE; do not link into proprietary core binaries. |
| NTPsec | `gitlab.com/NTPsec/ntpsec` | BSD-2-Clause *(+ `BSD-4-Clause` / `Beerware` files)* | No (license hygiene) | Excluded due to legacy `BSD-4-Clause` advertising-clause and `Beerware` notices ([ADR 0010](0010-ices-tee-snapshots-schemas-and-nts.md)). |
| OpenNTPD | `openntpd-portable/openntpd-portable` | ISC | No (lacks NTS) | Excluded as primary time daemon because it lacks `RFC 8915` NTS authentication ([ADR 0010](0010-ices-tee-snapshots-schemas-and-nts.md)). |
| cfnts | `cloudflare/cfnts` | BSD-2-Clause *(archived)* | No (archived) | **`archived: true`** historical NTS prototype; excluded ([ADR 0010](0010-ices-tee-snapshots-schemas-and-nts.md)). |

> **Note on proprietary commercial platforms:** External tenant-licensed platforms (`NodeZero` by Horizon3.ai, `XBOW`, `Pentera`, `ARTEX PRO`, `PentAGI Enterprise`, `Strix Enterprise`, `MinIO AIStor`, `Sublime Cloud`, `Abnormal Security`, `Material Security`, `Jira`, `ServiceNow`, `BloodHound Enterprise`) operate under proprietary commercial terms and integrate solely as external tenant-licensed APIs or customer-owned endpoints.

### Additional edge distribution and pattern-matching splits

Three adjacent license splits also constrain appliance builds:

- **pfSense CE vs. pfSense Plus:** pfSense CE uses `Apache-2.0` (trailing Plus on DCO and QAT features). pfSense Plus uses a proprietary Netgate EULA (bundled on Netgate hardware; DIY and VM subscriptions start at TAC Lite `$129/yr`, Pro `$399/yr`, and Enterprise `$799/yr`).
- **OPNsense Community vs. Business Edition:** OPNsense Community uses `BSD-2-Clause` (permissive; allows closed forks, while already-released versions stay open). Business Edition (`EUR 149+/yr`) adds a conservative release track and separate commercial partner repositories (`OPNcentral`, `OPNWAF`, Zenarmor, and ET Pro).
- **Vectorscan vs. Hyperscan:** Intel made Hyperscan proprietary at `v5.5`. Standardize on BSD-licensed `Vectorscan` for Suricata regex acceleration on x86 and Arm.

## Enforcement rules in CI and packaging

When build and POC pipelines are added in future tracks, enforce six automated checks:

1. Generate an SPDX or CycloneDX SBOM (`Syft`) on every container build and reject `AGPL-3.0`, `ELv2`, `SSPL`, or `FoxIO-1.1` packages in the commercial build profile.
2. Verify via dynamic linker checks (`ldd`), `cargo-deny 0.22.3` (including `[[licenses.clarify]]` `u32` hex hashes for all 9 `temporalio-*` crates and `ISC`/`OpenSSL` attribution for `aws-lc-fips-sys`), and checksum-verified GitHub Release **`cargo-vet v0.10.4`** ([ADR 0009](0009-rust-implementation-and-fips-140-3.md)) that no proprietary binary links `libsuricata`, `librspamd-server` (patched `LGPL-3.0`), `libhs` (Hyperscan `>=5.5`), `GPL`, `CDDL-1.0`, or `LGPL` libraries (`Ceph RGW`, `DFIR-IRIS`, `Rspamd`, `strongSwan`, `HAProxy`, `ClamAV`, `chrony`, `OpenZFS`, `btrfs-progs` run strictly out-of-process).
3. Run `DuckDB` with `allow_community_extensions = false` and `autoinstall_known_extensions = false` in production replay runners.
4. Keep an explicit feature flag separating internal enterprise SOC builds (where a customer may legally enable `JA4+` under FoxIO License 1.1) from commercial SaaS and MSP distributions.
5. Require `Sigstore`-signed, digest-pinned rootfs images for Plane 6 validation adapters ([ADR 0004](0004-continuous-autonomous-validation.md)), reject unsigned post-takedown forks, and strip or block `AGPL-3.0`, `NPSL` (for example `nmap` without OEM), and unapproved `GPL` binaries inside commercial runner images.
6. Run an automated `ADR 0001` matrix check ensuring **1 tool per row**, zero archived (`isArchived == true`) dependencies in the active commercial profile, and explicit strip/exclusion of proprietary subdirectories (`litellm/enterprise/`, `fleetdm/fleet` `ee/`).

## Consequences

- **Positive:** Clean intellectual-property posture for venture-backed open-core products, OEM appliances, and multi-tenant MSPs without surprise source-disclosure triggers or archived dependencies (`MinIO`).
- **Positive:** Eliminates dependency on Wazuh's non-upgradeable 4.x to 5.x rewrite, Elastic's restricted security tier, and `AGPL-3.0` SOAR/scanner suites.
- **Positive:** 1-tool-per-row accounting prevents lossy synthesis from hiding enterprise license carve-outs (`LiteLLM`, `FleetDM`, `OpenCTI`, `Gitleaks` CLI vs. Action).
- **Negative:** Commercial builds cannot ship extended `JA4+` (`JA4S`, `JA4H`, `JA4SSH`) signals without negotiating a paid FoxIO OEM license. Compensate with base `JA4`, Zeek connection metadata, and host process attribution.
- **Negative:** Out-of-process isolation for `Suricata`, `Ceph RGW`, and `DFIR-IRIS` adds modest IPC/HTTP serialization overhead compared to in-process linking, though `EVE JSON` over Unix sockets handles 10 to 40+ Gbps metadata volumes cleanly.
