# ADR 0001: Open-source licensing boundary for commercial and internal builds

- **Status:** Accepted
- **Date:** 2026-12-05
- **Audience:** Product engineering, legal review, enterprise security architecture
- **Mode:** Architecture Decision Record (Explanation and Reference)

> **Warning:** This document reflects upstream repository license checks performed in December 2026. It is not formal legal counsel. Obtain counsel review before distributing commercial appliances, hosted SaaS offerings, or managed service bundles.

## Context

Many widely cited open-source security projects use strong network copyleft (`AGPLv3`), source-available (`ELv2` or `SSPL`), or proprietary OEM restrictions (`FoxIO License 1.1`). Embedding those components directly into a commercial SaaS platform, multi-tenant MSP offering, or hardware appliance triggers source-disclosure obligations or breaches vendor license terms.

Five specific license traps affect common IPS, XDR, and autonomous validation stacks as of December 2026:

1. **Wazuh 5.0 (`v5.0.0-rc2`, October 30, 2026):** `src/engine/` moved to `AGPL-3.0-or-later`, and `src/shared_modules/` is dual-licensed `GPLv2 OR AGPLv3`. Wazuh 5.0 also has no in-place upgrade path from 4.x.
2. **Extended `JA4+` fingerprints:** Only the base TLS client `JA4` specification is `BSD-3-Clause`. Extended fingerprints (`JA4S`, `JA4H`, `JA4X`, `JA4L`, `JA4T`, `JA4SSH`, `JA4D`) use `FoxIO License 1.1` (patent pending), which restricts use to internal enterprise SOC deployments and blocks commercial product, SaaS, or MSP embedding without an OEM license.
3. **Elastic Security and Elastic Defend:** Core Elasticsearch and Kibana added `AGPLv3` in August 2024, but Elastic Security and Defend remain under `ELv2` and proprietary terms. The same restriction caps commercial MSP resale of Security Onion builds that ship Elastic commercial modules.
4. **NetBird and Tailscale control planes:** NetBird ships a `BSD-3-Clause` client, while its `management/`, `signal/`, `relay/`, and dashboard components use `AGPLv3`. Tailscale ships a `BSD-3-Clause` client and a proprietary closed control plane.
5. **ARTEX and post-takedown agentic offensive forks:** `ARTEX` (`Autumn-27/ARTEX`, released July 2026 under `AGPL-3.0`, taken down from GitHub in October 2026 after surpassing `12,000` forks) and community continuations such as `ScopeWeaver` carry `AGPL-3.0` network copyleft and fragmented, unsigned post-takedown provenance (see [ADR 0004](0004-continuous-autonomous-validation.md)).

## Decision

AegisMesh v2 enforces a strict license boundary across its commercial open-core build:

1. **Permissive and file-level weak-copyleft core only.** Core platform code and linked libraries must use `Apache-2.0`, `BSD-2-Clause`, `BSD-3-Clause`, `MIT`, or `MPL-2.0`. Edits to existing `MPL-2.0` files (such as `Vector`) remain under `MPL-2.0`.
2. **Out-of-process isolation for `GPLv2` packet engines.** `Suricata 8` (`GPLv2`) and `Snort 3` (`GPLv2-only`) run as separate OS processes communicating only over IPC, Unix sockets, or `EVE JSON` files. Proprietary code must never link `libsuricata`.
3. **Commercial ban on source-available and OEM-restricted components.** `JA4+` extended modules (`FoxIO License 1.1`), Elastic Security and Defend (`ELv2` and proprietary), and Intel Hyperscan `v5.5+` (proprietary) are banned from commercial builds. Use base `JA4` (`BSD-3-Clause`), OpenSearch or ClickHouse (`Apache-2.0`), and Vectorscan (`BSD`) instead.
4. **Exclusion of `AGPLv3` from the commercial core.** `Wazuh 5.0`, modified Elasticsearch or Kibana, `Velociraptor`, the `NetBird` server plane, and `ARTEX` (including `AGPL-3.0` forks such as `ScopeWeaver`) are excluded from hosted commercial cores unless legal counsel approves an external, unmodified deployment pattern or the customer runs an internal single-tenant SOC deployment (for customer-BYO validation isolation rules, see [ADR 0004](0004-continuous-autonomous-validation.md)).
5. **Source builds and pinned extensions.** Build `Tenzir` from source to avoid proprietary plugins bundled in prebuilt packages. Pin and build `DuckDB` extensions from source; forbid dynamic runtime installation of third-party community extensions.

```mermaid
flowchart LR
    subgraph PROP["Commercial core (Apache-2.0 / BSD / MIT / MPL-2.0)"]
        VEC["Vector (MPL-2.0)"]
        CH["ClickHouse and DuckDB (Apache-2.0 / MIT)"]
        AGW["Agentgateway (Apache-2.0)"]
        ZEEK["Zeek + base JA4 (BSD-3)"]
        OSQ["osquery (Apache-2.0 election)"]
        TET["Tetragon userspace (Apache-2.0)"]
    end

    subgraph ISO["Out-of-process boundary (GPLv2)"]
        SUR["Suricata 8 process (GPLv2)"]
        SN3["Snort 3 optional (GPLv2-only)"]
    end

    subgraph BANNED["Excluded from commercial core"]
        JA4P["JA4+ suite (FoxIO 1.1 OEM)"]
        ELAS["Elastic Security / Defend (ELv2)"]
        WAZ["Wazuh 5.0 engine (AGPLv3)"]
        HYP["Hyperscan v5.5+ (Proprietary)"]
        ARTX["ARTEX / ScopeWeaver (AGPL-3.0)"]
    end

    SUR -->|"EVE JSON over IPC (no libsuricata link)"| VEC
    SN3 -->|"Alert stream over IPC"| VEC
    ZEEK --> VEC
    OSQ --> VEC
    TET --> VEC
    AGW --> VEC
    VEC --> CH
```

## Verified open-source licensing boundary matrix

The table below covers all 28 upstream component entries verified in December 2026 for commercial SaaS, MSP, or appliance safety compared against internal enterprise SOC deployment.

| Component | Canonical repo | License | Commercial SaaS or product safe | Key trap or boundary rule |
| :--- | :--- | :--- | :--- | :--- |
| Base `JA4` | FoxIO spec | BSD-3-Clause | Yes | Only the base TLS client `JA4` algorithm is BSD-3-Clause. |
| `JA4+` suite (`JA4S`, `H`, `X`, `L`, `T`, `SSH`, `D`) | `FoxIO-LLC/ja4` | FoxIO License 1.1 (patent pending) | No (OEM required) | Internal enterprise SOC use only. Prohibits commercial product, SaaS, or MSP embedding. |
| Suricata 8 | `OISF/suricata` | GPLv2 | Out-of-process only | Linking `libsuricata` into proprietary code triggers GPLv2 copyleft. Isolate over IPC. |
| Snort 3 | `snort3/snort3` | GPLv2-only | Out-of-process only | Apply the same out-of-process copyleft boundary as Suricata. |
| Zeek | `zeek/zeek` | BSD-3-Clause | Yes | Permissive core suitable for commercial embedding. |
| CISA Malcolm | `cisagov/Malcolm` | Apache-2.0 (wrapper) | Audit images | Wrapper is Apache-2.0, but container images bundle GPLv2 Suricata. |
| Wazuh 4.14.x and 5.0 | `wazuh/wazuh` | GPLv2 + AGPLv3 (5.0) + Apache-2.0 | Caution (AGPLv3) | In 5.0 (`v5.0.0-rc2`, Oct 30, 2026), `src/engine/` is `AGPL-3.0-or-later`, and `src/shared_modules/` is dual `GPLv2 OR AGPLv3`. No in-place 4.x to 5.x upgrade. |
| Elasticsearch and Kibana core | `elastic/elasticsearch` | AGPLv3 / SSPL / ELv2 | Caution (AGPLv3) | AGPLv3 added Aug 2024. Hosting modified builds triggers source disclosure. |
| Elastic Security and Defend | Elastic commercial | ELv2 / Proprietary | No (SaaS banned) | Excluded from the core AGPLv3 grant. Same cap restricts Security Onion MSP resale. |
| OpenSearch | `opensearch-project` | Apache-2.0 | Yes | Clean commercial replacement for Elasticsearch search and SIEM tiers. |
| Velociraptor | `Velocidex/velociraptor` | AGPLv3 | Caution (AGPLv3) | Network copyleft applies if modified and hosted for remote users. |
| osquery | `osquery/osquery` | Apache-2.0 OR GPLv2 | Yes (Apache-2.0) | Dual-licensed. Explicitly elect Apache-2.0 in build manifests. |
| Cilium Tetragon | `cilium/tetragon` | Apache-2.0 + `bpf/` GPLv2 OR BSD-2 | Yes (watch `bpf/`) | Kernel BPF helpers require a GPL declaration at load. Keep user-space code decoupled. |
| Falco | `falcosecurity/falco` | Apache-2.0 | Yes | CNCF Graduated (Feb 29, 2024). Clean runtime sensor core. |
| Vector | `vectordotdev/vector` | MPL-2.0 | Yes (file-level) | Modifications to existing MPL-2.0 source files stay MPL-2.0. |
| Tenzir | `tenzir/tenzir` | Apache-2.0 (source) | Build from source | Official prebuilt packages bundle proprietary plugins. |
| ClickHouse, Iceberg, and DuckDB | Upstream Apache and MIT | Apache-2.0 / MIT | Yes | Clean lakehouse and replay core. Pin and build DuckDB extensions from source; disallow runtime community pulls. |
| OpenCTI and FleetDM | Upstream open-core | Apache-2.0 / MIT (CE) | Yes (CE only) | Enterprise editions add proprietary license terms. |
| OpenZiti, SPIRE, and Agentgateway | Upstream Apache | Apache-2.0 | Yes | Clean zero-trust network, workload identity, and Rust MCP gateway stack. |
| NetBird | `netbirdio/netbird` | BSD-3 (client) / AGPLv3 (server) | Caution (server) | `management/`, `signal/`, `relay/`, and dashboard code are AGPLv3. |
| Tailscale | `tailscale/tailscale` | BSD-3 (client) / Proprietary (server) | No (server closed) | Use community Headscale (BSD-3) if self-hosting a Tailscale-compatible control plane. |
| Sublime Rules, OpenCanary, and LiteLLM | Upstream repos | MIT / BSD-3 / MIT | Yes (core) | The `sublime-platform` self-hosted Docker repo is retired. Sublime operates as commercial cloud with MIT `sublime-rules`. |
| Firecracker | `firecracker-microvm/firecracker` | Apache-2.0 | Yes | KVM microVM monitor used for cognitive tarpits and per-run autonomous validation isolation ([ADR 0004](0004-continuous-autonomous-validation.md)). |
| ARTEX and ScopeWeaver | `Autumn-27/ARTEX` *(removed Oct 2026)*; `BaaRai/ARTEX`, `cskwork/scopeweaver` | AGPL-3.0 | No (AGPLv3 + provenance) | Excluded from commercial core. Canonical repo deleted Oct 2026 after `> 12,000` forks; unverified mirrors carry supply-chain risk. Internal BYO requires `BaaRai/ARTEX >= v0.7.1` (`GHSA-9fqx-7xv3-gj58`, critical, Dec 1, 2026) in per-run microVM; independent forks use separate versions (`cskwork/scopeweaver` `v0.9.6`, Nov 18, 2026, predates the Dec 1 patch). Wipe prior shared state and rotate credentials if exposed. |
| MITRE CALDERA | `apache/caldera` *(Apache Caldera Incubating, formerly `mitre/caldera`)* | Apache-2.0 | Yes | Permissive adversary-emulation core undergoing ASF incubation (`DISCLAIMER-WIP`). Audit third-party plugins before commercial bundling. |
| Atomic Red Team | `redcanaryco/atomic-red-team` | MIT | Yes (check trademark) | Permissive atomic test library. Follow Red Canary trademark/logo restrictions when branding commercial offerings. |
| Strix | `usestrix/strix` | Apache-2.0 *(source)* | Audit images | Core source is `Apache-2.0`, but `containers/Dockerfile` installs Kali tools including `arjun` (`AGPL-3.0` repo license; PyPI `2.2.7` lists `GPLv3`), `nmap` (`NPSL v0.95`), `sqlmap` (`GPL-2.0-or-later`), `wapiti` (`GPL-2.0`), `dirsearch` (`GPL-2.0-only`), and `opengrep` (`LGPL-2.1`). Strip/replace restricted tools in a custom Firecracker rootfs for commercial builds ([ADR 0004](0004-continuous-autonomous-validation.md)). |
| PentAGI | `vxcontrol/pentagi` | MIT *(source)* + `EULA.md` | Caution (review EULA) | Source is `MIT` (prevails on conflict), while `EULA.md` adds a revocable grant, indemnification, and non-production caveat on prebuilt Docker images/web UI. Note stale `NOTICE` claiming `AGPL-3.0` on `VXControl Cloud SDK` (`vxcontrol/cloud@v1.0.1` is `MIT`; cloud services need a separate key/ToS) and optional `neo4j` CE (`GPL-3.0`). Audit bundled tools; `PentAGI Enterprise` is proprietary. |

> **Note on proprietary and unverified validation peers:** Commercial platforms (`NodeZero` by Horizon3.ai, `XBOW`, `Pentera`, `ARTEX PRO`, `PentAGI Enterprise`, `Strix Enterprise`) operate under proprietary terms and integrate solely as external tenant-licensed APIs ([ADR 0004](0004-continuous-autonomous-validation.md)). Other sibling Agentic Offensive Frameworks (`Cairn`, `HexStrike`, `CyberStrikeAI`) have not been cleared for adapter inclusion; do not bundle or cite unverified license strings without first auditing canonical upstream repositories and counsel sign-off.

### Additional edge distribution and pattern-matching splits

Three adjacent license splits also constrain appliance builds:

- **pfSense CE vs. pfSense Plus:** pfSense CE uses `Apache-2.0` (trailing Plus on DCO and QAT features). pfSense Plus uses a proprietary Netgate EULA (bundled on Netgate hardware; DIY and VM subscriptions start at TAC Lite `$129/yr`, Pro `$399/yr`, and Enterprise `$799/yr`).
- **OPNsense Community vs. Business Edition:** OPNsense Community uses `BSD-2-Clause` (permissive; allows closed forks, while already-released versions stay open). Business Edition (`EUR 149+/yr`) adds a conservative release track and separate commercial partner repositories (`OPNcentral`, `OPNWAF`, Zenarmor, and ET Pro).
- **Vectorscan vs. Hyperscan:** Intel made Hyperscan proprietary at `v5.5`. Standardize on BSD-licensed `Vectorscan` for Suricata regex acceleration on x86 and Arm.

## Enforcement rules in CI and packaging

When build and POC pipelines are added in future tracks, enforce five automated checks:

1. Generate an SPDX or CycloneDX SBOM on every container build and reject `AGPL-3.0`, `ELv2`, `SSPL`, or `FoxIO-1.1` packages in the commercial build profile.
2. Verify via dynamic linker checks (`ldd` or Cargo/Go lockfiles) that no proprietary binary links `libsuricata` or `libhs` (Hyperscan `>=5.5`).
3. Run `DuckDB` with `allow_community_extensions = false` and `autoinstall_known_extensions = false` in production replay runners.
4. Keep an explicit feature flag separating internal enterprise SOC builds (where a customer may legally enable `JA4+` under FoxIO License 1.1) from commercial SaaS and MSP distributions.
5. Require `Sigstore`-signed, digest-pinned rootfs images for Plane 6 validation adapters ([ADR 0004](0004-continuous-autonomous-validation.md)), reject unsigned post-takedown forks, and strip or block `AGPL-3.0`, `NPSL` (for example `nmap` without OEM), and unapproved `GPL` binaries inside commercial runner images.

## Consequences

- **Positive:** Clean intellectual-property posture for venture-backed open-core products, OEM appliances, and multi-tenant MSPs without surprise source-disclosure triggers.
- **Positive:** Eliminates dependency on Wazuh's non-upgradeable 4.x to 5.x rewrite and Elastic's restricted security tier.
- **Negative:** Commercial builds cannot ship extended `JA4+` (`JA4S`, `JA4H`, `JA4SSH`) signals without negotiating a paid FoxIO OEM license. Compensate with base `JA4`, Zeek connection metadata, and host process attribution.
- **Negative:** Out-of-process Suricata adds modest serialization overhead compared to embedding `libsuricata`, though `EVE JSON` over Unix sockets or shared ring buffers handles 10 to 40+ Gbps metadata volumes cleanly.
