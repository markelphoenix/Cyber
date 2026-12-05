# ADR 0008: Post-quantum cryptography, 5-feed CBOM, and crypto-agility

- **Status:** Accepted
- **Date:** 2026-12-05
- **Audience:** Security architecture, platform engineering, cryptography/PKI leads, compliance and OT leads
- **Mode:** Architecture Decision Record (Explanation and Reference)
- **Related documents:** [ADR 0001](0001-licensing-boundary.md), [ADR 0003](0003-mcp-and-camel-security.md), [ADR 0004](0004-continuous-autonomous-validation.md), [ADR 0005](0005-control-plane-resilience-and-self-security.md), [ADR 0007](0007-operator-experience-and-packaging.md), [ADR 0009](0009-rust-implementation-and-fips-140-3.md), [ADR 0010](0010-ices-tee-snapshots-schemas-and-nts.md), [compliance-mapping.md](../compliance-mapping.md), [rca-artex-missed-gap.md](../rca-artex-missed-gap.md)

> **ADR governance summary (3-line):**
> - **Problem:** `v2.3.0` relied on three passive-wire CBOM overclaims (Suricata 8 KEM logging, passive TLS 1.3 cert inspection, wire-visible FIPS status) and lacked platform-internal PQC, Mosca prioritization, and legacy/OT wrapper boundaries.
> - **Decision:** Replace passive-only inventory with a 5-feed `CycloneDX 1.7` (`ECMA-424`) CBOM led by `Zeek v9.0.2+`, enforce dimensionally valid Mosca scoring split by `You Control` vs. `Vendor Managed`, harden platform transport/KMS/WORM crypto with dual-signed checkpoints, and restrict optional PQC wrapper proxies strictly to Purdue `L3` DMZ / WAN conduits.
> - **Revisit trigger:** Final publication of `FIPS 206` (`FN-DSA`), `FIPS 207` (`HQC`, expected `~2027`), upstream Suricata TLS 1.3 / QUIC `key_share` logging, or `FAR Council` PQC contract rule changes.

## Context

A dedicated `310`-query PQC verification sweep (Turn 9; see [rca-artex-missed-gap.md](../rca-artex-missed-gap.md)) uncovered **three active passive-wire overclaims** in `v2.3.0` [compliance-mapping.md](../compliance-mapping.md) alongside missing crypto-agility specifications for AegisMesh v2's own data plane and 7+ year WORM archives:

1. **`Suricata 8.0.8` cannot natively log TLS 1.3 or QUIC `Initial` `key_share` NamedGroups (`0x11EC` / `X25519MLKEM768`).** Source inspection of `OISF/suricata` confirms `src/app-layer-ssl.c` has `0` `key_share` logging hits, and `rust/src/quic/frames.rs:307` drops TLS extension `51` (`KeyShare`) values after logging extension presence only (still `False` on `main`). Claiming Suricata 8 extracts `FIPS 203` KEM groups from TLS/QUIC spans is false.
2. **TLS 1.3 encrypts `Certificate` and `CertificateVerify` (`RFC 8446 §4.4.2`).** Passive network spans cannot observe TLS 1.3 X.509 `notAfter` expiry dates, certificate signature algorithms (`ML-DSA` vs. `RSA`/`ECDSA`), code-signing roots, or `SPIRE` SVID issuers.
3. **FIPS 140-3 module validation is invisible on the wire.** Two TLS stacks negotiating identical cipher suites and `X25519MLKEM768` shares produce indistinguishable packets; proving FIPS 140-3 mode requires host kernel/OS flags, SBOM build provenance, and CMVP certificate records ([ADR 0009](0009-rust-implementation-and-fips-140-3.md)).

Simultaneously, global PQC mandates extend well beyond U.S. **EO 14412** / **OMB M-26-15** (`2030`/`2031`/`2035`), including **NSA CNSA 2.0** (`2030`/`2033`), the **EU Coordinated Implementation Roadmap** (`2026`/`2030`/`2035`), and **UK NCSC** (`2028`/`2031`/`2035`), guided operationally by **NIST SP 1800-38** and **RFC 10024** (August 2026, `X25519MLKEM768` hybrid key exchange).

## Decision

AegisMesh v2 replaces passive-only PQC inventory with a **5-feed `CycloneDX 1.7` (`ECMA-424`) CBOM**, a **dimensionally valid Mosca prioritization engine** mapped to the three [ADR 0007](0007-operator-experience-and-packaging.md) UI tiers, **platform-internal crypto-agility** for 7+ year WORM archives, and an **optional Purdue `L3` DMZ / WAN legacy wrapper proxy**.

```mermaid
flowchart LR
    subgraph FEEDS["5-Feed CycloneDX 1.7 (ECMA-424) CBOM"]
        F1["Feed A: Zeek v9.0.2+ Passive Wire (TLS 1.3/QUIC/SSH/IKEv2)"]
        F2["Feed B: HOST (osquery, FIPS flags, eBPF uprobes)"]
        F3["Feed C: ACTIVE / CT (TLS 1.3 cert probes + CT logs)"]
        F4["Feed D: PKI / ID (cert-manager, SPIRE, KMS/HSM APIs)"]
        F5["Feed E: CI/CD Adapter (cdxgen, CBOMkit, Kingfisher, Syft)"]
    end

    NORM["Plane 4 CBOM Normalizer & Asset Graph (You Control vs. Vendor Managed)"]

    subgraph MOSCA["Mosca Risk Engine (Z = D - T_now)"]
        M1["Confidentiality & Long-Lived Sigs: X + Y - Z"]
        M2["Ephemeral Auth-Only Certs: Y - Z"]
        BKT["4 Buckets: Act Now | Plan | Routine Renewal | Ephemeral"]
    end

    subgraph UI["ADR 0007 Progressive UI Tiers"]
        U1["Autopilot: % Quantum-Safe Priority Data Card"]
        U2["Guided IT: You Control vs. Vendor Managed Queue"]
        U3["SecOps Power: CycloneDX 1.7 Export & Raw SQL"]
    end

    F1 --> NORM
    F2 --> NORM
    F3 --> NORM
    F4 --> NORM
    F5 --> NORM
    NORM --> M1
    NORM --> M2
    M1 --> BKT
    M2 --> BKT
    BKT --> U1
    BKT --> U2
    BKT --> U3
```

### 1. Five-feed `CycloneDX 1.7` (`ECMA-424`) CBOM architecture

No single sensor observes every cryptographic property. Plane 6 merges five independent feeds tagged with `source_feed`, `confidence`, and `observed_at` into canonical **`CycloneDX 1.7` (`ECMA-424`)** cryptographic asset records:

| Feed | Primary sources & tools | Exact visibility scope | Explicit blind spot compensated by other feeds |
| :--- | :--- | :--- | :--- |
| **(a) Passive wire (`Zeek v9.0.2+`)** | `zeek/zeek` `v9.0.2+` (`ssl.log:curve` + small script hooking `ssl_extension_key_share`) | Negotiated `ServerHello` KEM group (`0x11EC` / `X25519MLKEM768`), `ClientHello` offered groups, `QUIC` `Initial`, `OpenSSH` `mlkem768x25519-sha256`, `IKEv2` (`RFC 9370`), `STARTTLS`, and plaintext `TLS <= 1.2` certificates. | Cannot read encrypted TLS 1.3 certificates (`RFC 8446 §4.4.2`), quiet hosts, or FIPS 140-3 module state. Requires TCP reassembly `> 1,460 B` MSS because raw `X25519MLKEM768` shares are **`1,216 B`**. |
| **(b) `HOST` telemetry** | `osquery` keystores, Linux/Windows OS checks, existing eBPF uprobes (`OpenSSL`, `BoringSSL`, Go TLS) | On-disk private/public keystores, quiet-host SSH host keys, OS FIPS mode flags (`/proc/sys/crypto/fips_enabled` on Linux; Windows `FipsAlgorithmPolicy`), loaded crypto shared libraries. | Does not capture remote SaaS/third-party endpoints or unagentable appliances. |
| **(c) `ACTIVE / CT`** | Non-intrusive scheduled TLS 1.3 handshake probes (scoped IT allowlists) + public Certificate Transparency logs | TLS 1.3 leaf/intermediate X.509 chains, `notAfter` expiry (`CA/B SC-081v3`), signature algorithms (`RSA`, `ECDSA`, `ML-DSA`), `CAA` records, shadow public subdomains. | Never actively probes Purdue `L0–L2` OT networks; internal-only endpoints require `PKI/ID` or `HOST` feed. |
| **(d) `PKI / ID` read-only APIs** | `cert-manager`, `SPIRE` (`v1.16.0`), cloud KMS (`AWS KMS`, `Azure Key Vault`, `GCP Cloud KMS`), `OpenBao`, HSM inventory APIs | Internal X.509 lifetimes, `SPIRE` SVID signing issuers, KMS key algorithms (`symmetric` vs. `RSA-OAEP` vs. `ML-KEM`), automated ACME/ARI rotation status. | Covers managed PKI/KMS estates only; misses unmanaged self-signed keys caught by `HOST`/`ACTIVE`. |
| **(e) `CI/CD` optional adapter** | `cdxgen`, `CBOMkit`, `CBOMkit-theia`, `sonar-cryptography`, `cbomkit-action` (**full SHA-pinned**), `Kingfisher`, `Syft` library versions | Static code & container cryptography usage, hardcoded weak ciphers, key material leaks, crypto library versions. | **`Syft` has `0` native CBOM support** — use `Syft` strictly for package/library versions feeding SBOM correlation alongside dedicated CBOM scanners. |

**Mandatory `Zeek` `ClientHello` capture notes:**

- `Suricata 8.0.8` stays focused on inline/SPAN IDS/IPS signatures and base `JA4` (`BSD-3-Clause`); it is **never** counted as a TLS 1.3 / QUIC `key_share` KEM source.
- Because `X25519MLKEM768` embeds an `1,184 B` `ML-KEM-768` encapsulation key plus a `32 B` `X25519` share (`1,216 B` raw key share), TLS 1.3 `ClientHello` packets routinely exceed a single `1,460 B` TCP MSS (`1,500 B` Ethernet MTU) and split across two TCP segments. `Zeek` TAP/SPAN workers must enable full stream reassembly without single-packet snaplen truncation (set NIC snaplen `>= 65535` or full jumbo frame MTU and monitor `capture_loss.log`).
- Treat `open-quantum-safe/liboqs` (`MIT`, mixed subfolders), `open-quantum-safe/oqs-provider` (`MIT`), and `cloudflare/circl` (`BSD-3-Clause`) as **non-FIPS prototyping/research libraries only** — never federal production FIPS 140-3 crypto modules.

### 2. Optional legacy and OT PQC wrapper proxy (`Purdue L3 DMZ / WAN only`)

Legacy SCADA gateways, mainframes, and unpatchable industrial appliances cannot natively negotiate `X25519MLKEM768`. Where WAN/cross-zone confidentiality mandates hybrid PQC ahead of device replacement, AegisMesh v2 permits an **optional wrapper proxy strictly at the Purdue `L3` DMZ or WAN conduit — NEVER inline inside Purdue `L0–L2` control loops**:

| Conduit layer | Approved permissive / isolated wrapper | License & boundary | Notes |
| :--- | :--- | :--- | :--- |
| **L4 / L7 TLS (`X25519MLKEM768`)** | **`Envoy`** (`BoringSSL`), **`OpenZiti`** (Go `crypto/tls`), **`rustls`** (`v0.23.48`), or **`OpenSSL 3.5.10` LTS** | `Apache-2.0` / `ISC` / `MIT` (core) | Terminates hybrid PQC over untrusted WAN conduits; reuses existing Plane 1/2 components. Optional out-of-proc **`HAProxy`** (`GPLv2` core + `LGPL` headers + OpenSSL exc.) permitted strictly as isolated OS process. |
| **L3 IPsec (`RFC 9370`)** | **`strongSwan`** (`strongswan/strongswan`) | `GPL-2.0-or-later` + OpenSSL/LGPL exc. (**out-of-proc only**) | Supports `IKEv2` multiple key exchanges (`RFC 9370`) for site-to-site WAN tunnels. Run strictly as isolated OS daemon. |
| **WireGuard classical baseline** | `BoringTun` (`BSD-3-Clause`) / `wireguard-go` (`MIT`) | Permissive | Classical pre-shared symmetric key (`PSK`) tunnels only unless paired with standardized external key exchange. |
| **Excluded from federal profiles** | **`Rosenpass`** (`rosenpass/rosenpass`, `0.3.0-dev`) | `MIT OR Apache-2.0` | **Pre-1.0 research software** using Round-3 `Kyber-512` (not final `FIPS 203` `ML-KEM`) + `Classic McEliece`. Excluded from federal / FIPS profiles. |

**Mandatory OT safety gates for wrapper proxies:**

1. Gate production OT conduit deployments on **`IEC 62443-4-2`**, applicable **`SIL` (`IEC 61508`)** review, and **`NERC CIP`** change control where scoped.
2. **Never fail-open to cleartext across an untrusted WAN** if PQC tunnel establishment fails (prevents silent downgrade / harvest-now-decrypt-later leaks).
3. **Never place a proxy failure mode inside a physical safety loop** (`L0–L2` local controllers must continue operating autonomously if the `L3` DMZ WAN link isolates).

### 3. Platform crypto-agility and 7+ year WORM longevity

AegisMesh v2 protects its *own* control plane, telemetry pipelines, and 7+ year WORM audit logs against both harvest-now-decrypt-later decryption and future signature forgery:

1. **Day-0 hybrid transport (`RFC 10024`, Aug 2026):** Negotiate **`X25519MLKEM768`** on all control-plane, `Vector`-to-aggregator, and `Agentgateway` TLS 1.3 links, backed by `AWS-LC-FIPS v4.0` where FIPS is required ([ADR 0009](0009-rust-implementation-and-fips-140-3.md)). Roll out through the [ADR 0002](0002-progressive-autonomy.md) canary ring with a **fragmentation/middlebox canary** that monitors handshake failure/latency deltas (`p99 > +5 ms`) and triggers **`< 2 s` auto-rollback** to classical `X25519` only on broken legacy customer middleboxes (raising an explicit alert rather than silently downgrading WAN conduits).
2. **Symmetric DEKs & BYOK/HYOK KMS wrapping rule:** Encrypt WAL buffers, `ClickHouse` volumes, `Iceberg` Parquet files, and `Kopia` repositories with **`AES-256-GCM`** data-encryption keys (DEKs). **Prohibit asymmetric `RSA-OAEP` BYOK/HYOK DEK wrapping** (vulnerable to future quantum decryption of captured wrapped DEKs in WORM backups). Use **symmetric KMS master keys** (`AES-256`) or **`ML-KEM`** key encapsulation only.
3. **Self-describing digests (`<alg>:<hex>`):** Replace hardcoded `*_sha256` schema fields in [ADR 0003](0003-mcp-and-camel-security.md) and [ADR 0004](0004-continuous-autonomous-validation.md) with self-describing `<alg>:<hex>` strings supporting `sha256:`, **`sha384:`** (required option for **`CNSA 2.0`** profiles), `sha512:`, `sha3-256:`, and `blake3:` (formal regex enforced in [merkle-flight-recorder-entry.schema.json](../schemas/merkle-flight-recorder-entry.schema.json) and migrated via the alias table in [ADR 0010](0010-ices-tee-snapshots-schemas-and-nts.md)).
4. **Detached dual-signatures on checkpoint batches (never per-row PQC signatures):** PQC signatures are dramatically larger than `64 B` `Ed25519` — signing every raw OCSF row would bloat lakehouse storage and CPU:

| Signature family | Variant | Raw signature size (bytes) | Multiplier vs. `64 B` `Ed25519` | Placement in AegisMesh v2 |
| :--- | :--- | ---: | ---: | :--- |
| Classical baseline | `Ed25519` | `64` | `1.0x` | Paired in detached `signature_set` during hybrid transition |
| **`FIPS 204` (`ML-DSA`)** | `ML-DSA-44` | `2,420` | `~38x` (`37.8x`) | Compact email DKIMv2 ([ADR 0010](0010-ices-tee-snapshots-schemas-and-nts.md)) / optional checkpoints |
| **`FIPS 204` (`ML-DSA`)** | **`ML-DSA-65`** *(default)* | **`3,309`** | **`~52x` (`51.7x`)** | **Default dual-sig (`Ed25519 + ML-DSA-65`) on checkpoint batches** |
| **`FIPS 204` (`ML-DSA`)** | `ML-DSA-87` | `4,627` | `~72x` (`72.3x`) | High-assurance / `CNSA 2.0` aligned checkpoint batches |
| **`FIPS 205` (`SLH-DSA`, small)** | `SLH-DSA-*-128s` | `7,856` | `~123x` (`122.8x`) | Periodic WORM archive re-signing & re-timestamping |
| **`FIPS 205` (`SLH-DSA`, small)** | `SLH-DSA-*-192s` | `16,224` | `~254x` (`253.5x`) | Periodic long-horizon (`10+ yr`) WORM archive re-signing |
| **`FIPS 205` (`SLH-DSA`, small)** | `SLH-DSA-*-256s` | `29,792` | `~466x` (`465.5x`) | Ultra-long-horizon archive re-signing (non-lattice backup) |
| **`FIPS 205` (`SLH-DSA`, fast)** | `SLH-DSA-*-256f` | `49,856` | **`779x`** | **Never per-row**; avoid in log storage due to `779x` bloat |

   Apply detached **`Ed25519 + ML-DSA-65`** (`~38x–72x` across `ML-DSA-44/65/87`) solely to **checkpoint batches**: Merkle flight-recorder tree roots, **`go-tuf` / `tough`** update metadata bundles, and archived `WebAuthn L3` assertion bundles. Perform periodic **`SLH-DSA-*-s`** (`~123x–466x`, non-lattice hash-based backup) re-signing and re-timestamping on long-lived (`7+ yr`) WORM archive seals before underlying signature algorithms approach deprecation.

### 4. Dimensionally valid Mosca prioritization formula

Naive PQC dashboards misapply `X + Y > Z` to ephemeral TLS authentication certificates (producing false panic on 47-day public certs that protect zero long-lived signature artifacts) or mix calendar dates with durations. Let **`Z = D - T_now`** (in years), where **`D`** is the **nearest applicable regulatory deadline** for the asset's tenant preset across:

- **U.S. Federal (`EO 14412` / `OMB M-26-15`):** `2030` (TLS 1.3 baseline Jan 2, 2030; HVA KEM Dec 31, 2030), `2031` (HVA signatures Dec 31, 2031), `2035` (classical RSA/DH/ECDH/ECDSA disallowed Dec 31, 2035).
- **NSA `CNSA 2.0` (NSS profile):** `2030` / `2033` phased transitions.
- **EU Coordinated Implementation Roadmap (`EU CIR`):** `2026` (national roadmaps / initial inventories), `2030` (high-risk use cases), `2035` (broad transition).
- **UK `NCSC` PQC Migration Timelines:** `2028` (discovery & migration plans), `2031` (priority systems), `2035` (complete migration).

Every quantity **`X`**, **`Y`**, and **`Z`** is strictly in **years**:

- **Confidentiality assets** (key exchange, encrypted archives, wrapped DEKs) **and long-lived verifiable signatures** (code signing, firmware roots, 7+ yr WORM Merkle checkpoints):
  - `margin = X + Y - Z` (where `X` = data secrecy or signature verifiability shelf life in years; `Y` = estimated migration lead time in years).
- **Ephemeral authentication-only certificates** (short-lived TLS 1.3 leaf certs with zero post-handshake verification window, e.g., `<= 200d` / `47d` `SC-081v3` automated via `cert-manager`):
  - `margin = Y - Z` (`X` is intentionally excluded because intercepting a past ephemeral auth cert does not retroactively decrypt a hybrid KEM session).

Map the score to **four actionable buckets**, **always partitioned into `You Control` (tenant-managed endpoints, PKI, KMS, proxies) vs. `Vendor Managed` (third-party SaaS/IdP/CDN endpoints where the tenant opens a vendor request rather than engineering a patch)**:

| Bucket | Formula condition | Operator interpretation |
| :--- | :--- | :--- |
| **`Act Now`** | `margin > 0` (confidentiality / long-lived sig) or `Y - Z > 0` | Window already open — prioritize hybrid KEM / KMS re-wrap / dual-sig checkpoint immediately. |
| **`Plan`** | `-2.0 <= margin <= 0` | Schedule in the next annual engineering/procurement cycle before `Z` closes. |
| **`Routine Renewal`** | `margin < -2.0` (long-lived or automated PKI) | Track passively; upgrade during normal OS, TLS library, or hardware refresh. |
| **`Ephemeral`** | Ephemeral auth-only cert with automated ACME/SPIRE (`Y - Z < -2.0`) | No HNDL panic; keep automated rotation healthy (`CA/B SC-081v3`). |

### 5. Rebalanced Phase 1–3 rollout (preserving 16-week Phase 1 MVP)

PQC readiness must **not** bloat the 16-week Phase 1 MVP ([aegismesh-v2.md](../architecture/aegismesh-v2.md#phased-engineering-delivery-roadmap)):

- **Phase 1 (Months 0–4 — cheap Day-0 hooks only):** Enable `X25519MLKEM768` (`RFC 10024`) on platform transport (`rustls` / `AWS-LC`), adopt self-describing `<alg>:<hex>` digest columns and detached `signature_set` containers in schemas, enforce symmetric KMS DEK wrapping (block `RSA-OAEP` BYOK), and deploy `Zeek v9.0.2+` `ssl.log:curve` capture with `> 1,460 B` MSS stream reassembly.
- **Phase 2 (Months 5–9 — multi-source CBOM & dual-sig checkpoints):** Wire all 5 `CycloneDX 1.7` (`ECMA-424`) feeds (adding `Zeek` `ssl_extension_key_share` script, `osquery` FIPS flags, active TLS 1.3 cert probes / CT logs, `cert-manager`/`SPIRE` APIs, optional SHA-pinned CI/CD adapter), ship Mosca UX (`You Control` vs. `Vendor Managed` card per [ADR 0007](0007-operator-experience-and-packaging.md)), enable `Ed25519 + ML-DSA-65` dual signatures on Merkle / `go-tuf` / `tough` checkpoints, and activate middlebox fragmentation canary with `< 2 s` rollback.
- **Phase 3 (Months 10–18 — legacy proxies & archive re-signing):** Ship optional Purdue `L3` DMZ / WAN wrapper proxies (`Envoy`, `OpenZiti`, out-of-proc `strongSwan` `RFC 9370`), automate periodic `SLH-DSA-*-s` WORM archive re-signing/re-timestamping, adopt native upstream PQC certificates/SVIDs as CA ecosystems finalize, and add an optional `--pqc` cost-modeling flag to `tools/tco_calculator.py` (deferred until proxy hardware sizing benchmarks complete).

## Consequences

- **Positive:** Eliminates all three false passive-wire claims from `compliance-mapping.md` before customer or auditor scrutiny.
- **Positive:** Prevents storage explosion (`779x` for `SLH-DSA-256f` per row) by restricting PQC signatures to checkpoint batches and periodic WORM re-seals.
- **Positive:** Prevents alert fatigue by separating `You Control` from `Vendor Managed` endpoints and dropping `X` from ephemeral auth-only certificates.
- **Negative:** Running `ACTIVE / CT` probes and `Zeek` full TCP reassembly (`> 1,460 B` MSS) adds modest RAM overhead on high-bandwidth SPAN sensors compared to header-only slicing.
- **Negative:** Legacy customer firewalls that drop fragmented `> 1,460 B` TLS `ClientHello` packets require canary detection and targeted rollback/allowlisting during Phase 2 hybrid enablement.
