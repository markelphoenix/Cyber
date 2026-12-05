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

1. **Permissive and file-level weak-copyleft core only.** Core platform code and linked libraries must use `Apache-2.0`, `BSD-2-Clause`, `BSD-3-Clause`, `MIT`, or `MPL-2.0`. Edits to existing `MPL-2.0` files (such as `Vector` or `OpenBao`) remain under `MPL-2.0`.
2. **Out-of-process isolation for `GPLv2` and `LGPL` services.** `Suricata 8` (`GPLv2`) and `Snort 3` (`GPLv2-only`) run as separate OS processes communicating only over IPC, Unix sockets, or `EVE JSON` files; proprietary code must never link `libsuricata`. Optional `LGPL-2.1` / `LGPL-3.0` services (`Ceph RGW`, `DFIR-IRIS`) likewise integrate strictly out-of-process over network APIs (S3 / REST) so linking obligations do not cross into proprietary core binaries.
3. **Commercial ban on source-available and OEM-restricted components.** `JA4+` extended modules (`FoxIO License 1.1`), Elastic Security and Elastic Defend (`ELv2` and proprietary), `TheHive 5+` (proprietary), `gitleaks-action` (proprietary EULA; use `MIT` CLI instead), and Intel Hyperscan `v5.5+` (proprietary) are banned from commercial builds. Use base `JA4` (`BSD-3-Clause`), OpenSearch or ClickHouse (`Apache-2.0`), and Vectorscan (`BSD`) instead.
4. **Exclusion of `AGPLv3` and archived repositories from the commercial core.** `MinIO` (archived `AGPL-3.0`), `Garage`, `Wazuh 5.0`, modified Elasticsearch or Kibana, `Velociraptor`, the `NetBird` server plane, `TruffleHog`, `Tracecat`, `Shuffle` backend, `MISP`, `Cairn`, and `ARTEX` (including `AGPL-3.0` forks such as `ScopeWeaver`) are excluded from hosted commercial cores unless legal counsel approves an external, unmodified deployment pattern or the customer runs an internal single-tenant SOC deployment (for customer-BYO validation isolation rules, see [ADR 0004](0004-continuous-autonomous-validation.md)).
5. **Source builds, pinned extensions, and subdirectory enterprise carve-outs.** Build `Tenzir` from source to avoid proprietary plugins bundled in prebuilt packages. Pin and build `DuckDB` extensions from source; forbid dynamic runtime installation of third-party community extensions. Strip or explicitly license proprietary subdirectories in open-core repositories (`litellm/enterprise/LICENSE.md`, `fleetdm/fleet` `ee/LICENSE`, `OpenCTI` Enterprise Edition).
6. **Strict 1-tool-per-row license accounting (`RC-6` gate).** Every upstream tool referenced anywhere in the architecture requires its own dedicated row in the matrix below (with canonical repository, SPDX ID, subdirectory carve-outs, and archive flag). Multi-tool bundled rows are prohibited so commercial carve-outs are never lost during synthesis ([rca-artex-missed-gap.md](../rca-artex-missed-gap.md)).

```mermaid
flowchart LR
    subgraph PROP["Commercial core (Apache-2.0 / BSD / MIT / MPL-2.0)"]
        VEC["Vector (MPL-2.0)"]
        CH["ClickHouse / DuckDB (Apache-2.0 / MIT)"]
        STOR["RustFS / VersityGW / S3 (Apache-2.0)"]
        AGW["Agentgateway (Apache-2.0)"]
        ZEEK["Zeek + base JA4 (BSD-3)"]
        TMP["Temporal (MIT)"]
        TET["Tetragon userspace (Apache-2.0)"]
    end

    subgraph ISO["Out-of-process boundary (GPLv2 / LGPL)"]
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

The table below covers all **83** individual upstream component entries (strictly **1 tool per row**) verified in December 2026 for commercial SaaS, MSP, or appliance safety compared against internal enterprise SOC deployment.

| Component | Canonical repo | License | Commercial SaaS or product safe | Key trap or boundary rule |
| :--- | :--- | :--- | :--- | :--- |
| Base `JA4` | FoxIO spec | BSD-3-Clause | Yes | Only the base TLS client `JA4` algorithm is BSD-3-Clause. |
| `JA4+` suite (`JA4S`, `H`, `X`, `L`, `T`, `SSH`, `D`) | `FoxIO-LLC/ja4` | FoxIO License 1.1 (patent pending) | No (OEM required) | Internal enterprise SOC use only. Prohibits commercial product, SaaS, or MSP embedding. |
| Suricata 8 | `OISF/suricata` | GPLv2 | Out-of-process only | Linking `libsuricata` into proprietary code triggers GPLv2 copyleft. Isolate over IPC. |
| Snort 3 | `snort3/snort3` | GPLv2-only | Out-of-process only | Apply the same out-of-process copyleft boundary as Suricata. |
| Zeek | `zeek/zeek` | BSD-3-Clause | Yes | Permissive core suitable for commercial embedding. |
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
| SPIRE | `spiffe/spire` | Apache-2.0 | Yes | Permissive `SPIFFE` workload identity control plane and SVID issuer. |
| Agentgateway | `agentgateway/agentgateway` | Apache-2.0 | Yes | Permissive Rust remote HTTP `MCP` and `A2A` security gateway. |
| NetBird | `netbirdio/netbird` | BSD-3 (client) / AGPLv3 (server) | Caution (server) | `management/`, `signal/`, `relay/`, and dashboard code are AGPLv3. |
| Tailscale | `tailscale/tailscale` | BSD-3 (client) / Proprietary (server) | No (server closed) | Use community Headscale (BSD-3) if self-hosting a Tailscale-compatible control plane. |
| Sublime Rules | `sublime-security/sublime-rules` | MIT | Yes | Detection rule library only; `sublime-platform` self-hosted Docker repo is retired (commercial cloud). |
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
| Kopia | `kopia/kopia` | Apache-2.0 | Yes | Encrypted, deduplicated snapshot engine for AD/identity WORM recovery backups. |
| Restic | `restic/restic` | BSD-2-Clause | Yes | Alternative encrypted snapshot backup engine writing to S3 Object Lock targets. |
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
| Syft | `anchore/syft` | Apache-2.0 | Yes | CycloneDX/SPDX SBOM generator for container and filesystem builds. |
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

> **Note on proprietary commercial platforms:** External tenant-licensed platforms (`NodeZero` by Horizon3.ai, `XBOW`, `Pentera`, `ARTEX PRO`, `PentAGI Enterprise`, `Strix Enterprise`, `MinIO AIStor`, `Jira`, `ServiceNow`, `BloodHound Enterprise`) operate under proprietary commercial terms and integrate solely as external tenant-licensed APIs or customer-owned endpoints.

### Additional edge distribution and pattern-matching splits

Three adjacent license splits also constrain appliance builds:

- **pfSense CE vs. pfSense Plus:** pfSense CE uses `Apache-2.0` (trailing Plus on DCO and QAT features). pfSense Plus uses a proprietary Netgate EULA (bundled on Netgate hardware; DIY and VM subscriptions start at TAC Lite `$129/yr`, Pro `$399/yr`, and Enterprise `$799/yr`).
- **OPNsense Community vs. Business Edition:** OPNsense Community uses `BSD-2-Clause` (permissive; allows closed forks, while already-released versions stay open). Business Edition (`EUR 149+/yr`) adds a conservative release track and separate commercial partner repositories (`OPNcentral`, `OPNWAF`, Zenarmor, and ET Pro).
- **Vectorscan vs. Hyperscan:** Intel made Hyperscan proprietary at `v5.5`. Standardize on BSD-licensed `Vectorscan` for Suricata regex acceleration on x86 and Arm.

## Enforcement rules in CI and packaging

When build and POC pipelines are added in future tracks, enforce six automated checks:

1. Generate an SPDX or CycloneDX SBOM (`Syft`) on every container build and reject `AGPL-3.0`, `ELv2`, `SSPL`, or `FoxIO-1.1` packages in the commercial build profile.
2. Verify via dynamic linker checks (`ldd` or Cargo/Go lockfiles) that no proprietary binary links `libsuricata`, `libhs` (Hyperscan `>=5.5`), or `LGPL` libraries (`Ceph RGW` / `DFIR-IRIS` run strictly out-of-process).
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
