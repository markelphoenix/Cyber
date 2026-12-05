# Compliance, post-quantum cryptography, and legal boundaries

- **Version:** 2.1 (December 2026 baseline)
- **Mode:** Reference
- **Related documents:** [aegismesh-v2.md](architecture/aegismesh-v2.md), [ADR 0002: Progressive autonomy](adr/0002-progressive-autonomy.md), [ADR 0003: MCP and CaMeL security](adr/0003-mcp-and-camel-security.md), [ADR 0004: Continuous autonomous validation](adr/0004-continuous-autonomous-validation.md)

> **Warning:** This matrix maps engineering controls to regulatory clauses for architecture review and audit preparation. It is not formal legal counsel or an accredited audit attestation. Confirm scoped obligations with external auditors and legal counsel before making compliance commitments.

## Cross-framework control mapping

| Security domain | AegisMesh v2 mechanism | SOC 2 TSC | ISO/IEC 27001:2022 | PCI-DSS 4.0.1 | EU NIS2 and DORA | IEC 62443 (OT/ICS) |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| Identity and phishing-resistant auth | WebAuthn Level 3 (`BE=0`) hardware-bound passkeys for admin actions, break-glass quorum, and helpdesk resets; `DBSC` + `CDP` lockdown | `CC6.1`, `CC6.2` | `A.5.15`, `A.5.17`, `A.8.5` | Req `8.2`, `8.3` | NIS2 Art. 21(2)(j); DORA Art. 9 | `FR 1` (IAC) |
| Least privilege and workload identity | `SPIFFE`/`SPIRE` SVIDs, `OAuth 2.1` + `RFC 8707`, `WIMSE draft-asor` `par_hash` attenuation, `<= 5 min` agent token TTL, zero token passthrough | `CC6.1`, `CC6.3` | `A.5.15`, `A.8.2`, `A.8.3` | Req `7.2`, `8.6` | NIS2 Art. 21(2)(i); DORA Art. 9 | `FR 1`, `FR 2` (UC) |
| Continuous session revocation | Revocation adapter emitting OpenID `SSF`/`CAEP`, Entra `CAE` and REST revokes, browser cookie purge, `OpenZiti` tunnel drop | `CC6.2`, `CC6.3` | `A.5.18`, `A.8.5` | Req `7.2`, `8.2.8` | NIS2 Art. 21(2)(i); DORA Art. 9 | `FR 2` (UC) |
| Network segmentation and inline IPS | `OpenZiti` dark services, fail-open `Suricata 8` + `Zeek` (`ICSNPP`), L2 pre-insertion checks, quarantine VLAN for stale hosts (`> 7d`) | `CC6.6`, `CC6.7` | `A.8.20`, `A.8.21`, `A.8.22` | Req `1.2`, `1.3`, `11.5.1` | NIS2 Art. 21(2)(a), (e); DORA Art. 9 | `FR 5` (RDF), zones and conduits |
| Passive OT protection | Purdue Levels 0 to 2 hard-locked to `OBSERVE`/`SIMULATE`; unidirectional TAP/SPAN (`TX` physically disconnected) | `A1.2` | `A.8.20`, `A.8.22` | Req `1.4` (if scoped) | NIS2 Art. 21(2)(a), (c) | `FR 5`, `FR 7` (RA), SL-T isolation |
| Endpoint protection and telemetry | Crash-safe `WESP` (Win 11+), Win Server fallback, macOS `ESF`, Linux `Tetragon` eBPF, `osquery`, ESXi remote syslog | `CC6.8`, `CC7.1` | `A.8.7`, `A.8.16` | Req `5.2`, `5.3`, `10.2` | NIS2 Art. 21(2)(b); DORA Art. 10 | `FR 3` (SI), `FR 6` (TRE) |
| Vulnerability management and virtual patching | Reachability CTEM, SBOM/VEX, auto-retiring virtual patches (`max_ttl: 30d`, `grace: 72h`, `verify_query`) | `CC7.1`, `CC8.1` | `A.8.8` | Req `6.3`, `6.4`, `11.3` | NIS2 Art. 21(2)(e); DORA Art. 9, 25 | `FR 3` (SI), compensating control for unpatchable PLCs |
| Continuous autonomous validation and control testing | Engine-agnostic Plane 6 `ValidationRunner` in per-run `Firecracker` microVMs, `SPIFFE`/`WIMSE draft-asor` ROE bounds, blind-mode OCSF scoring, virtual-patch `fix_and_prove` gate, Purdue `L0–L2` hard deny ([ADR 0004](adr/0004-continuous-autonomous-validation.md)) | `CC4.1`, `CC7.1` | `A.8.8`, `A.8.29` | Req `11.3`, `11.4` *(augments; does not replace `11.3.2` ASV or qualified independent tester under `11.4.2`/`11.4.3`)* | NIS2 Art. 21(2)(f); DORA Art. 24(4), 25 *(independent internal/external testers; does not replace Art. 26 TLPT every 3 yrs)* | `FR 7` (RA); active testing barred on Purdue `L0–L2` (digital twin or lab only) |
| Software and AI supply chain | `SLSA` provenance, `Sigstore` signatures, MCP tool-schema `SHA-256` pinning, signed `A2A 1.0` agent cards, license CI check | `CC8.1`, `CC9.2` | `A.5.19`, `A.5.21`, `A.8.25` | Req `6.2`, `6.3.2` | NIS2 Art. 21(2)(d); DORA Art. 28 | `IEC 62443-4-1` secure lifecycle |
| Immutable logging and audit trail | `OCSF v1.9.0` Parquet and `Iceberg` lakehouse on customer S3/MinIO; hash-chained Merkle AI flight recorder on S3 Object Lock (WORM) | `CC7.2`, `CC7.3` | `A.8.15`, `A.8.17` | Req `10.2` to `10.5`, `10.7` | NIS2 Art. 21(2)(b), Art. 23; DORA Art. 10, 17 | `FR 6` (TRE), `FR 3` |
| Threat detection, AI triage, and incident response | Tier-A `< 30s` containment, `CaMeL` dual-LLM triage with anti-suppression invariant, behavioral AOF detection (`ARTEX`-class), honeypot MCP decoys, `L0` to `L4` kill switch | `CC7.2`, `CC7.3`, `CC7.4` | `A.5.7`, `A.5.24` to `A.5.26`, `A.8.16` | Req `10.4`, `11.5`, `12.10` | NIS2 Art. 21(2)(b), Art. 23 (24h/72h); DORA Art. 17 to 19 | `FR 6` (TRE) |
| Change control for security policies | 24-hour OCSF replay simulator, canary rings, `< 2s` auto-rollback, CAB ticket hooks for `SIMULATE` to `ENFORCE` | `CC8.1` | `A.8.9`, `A.8.32` | Req `6.5.1`, `6.5.2` | NIS2 Art. 21(2)(f); DORA Art. 9(4) | `FR 7` (RA) |
| Cryptography and PQC readiness | Passive CBOM tracking TLS 1.3 and key exchange groups (`FIPS 203` to `207`), mTLS (`SPIRE`), DoH enforcement | `CC6.7` | `A.8.24` | Req `4.2` | NIS2 Art. 21(2)(h); DORA Art. 9(2) | `FR 4` (DC) |
| Resilience and clean-room recovery | Cross-OS backups (Win VSS plus ZFS, APFS, and S3 Object Lock WORM snapshots) and scheduled restore RTO drills | `A1.2`, `A1.3` | `A.5.29`, `A.5.30`, `A.8.13` | Req `12.10.1` | NIS2 Art. 21(2)(c); DORA Art. 11, 12, 24 | `FR 7` (RA) |

## NIST post-quantum cryptography standards and U.S. federal mandates

Verified against **EO 14412** and **OMB M-26-15** (June 2026), and **NIST IR 8547** (October 2026). The FAR Council contractor acquisition rule is scheduled for late December 2026.

| Standard | Algorithm | Cryptographic type | Status (Dec 2026) | Mandated federal deadlines | AegisMesh v2 support |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **FIPS 203** | **ML-KEM** (Kyber) | Lattice KEM | **Final** (Aug 2024) | PQC migration plans due **Oct 22, 2026**. TLS 1.3 baseline **Jan 2, 2030**. HVAs and High-Impact key establishment **Dec 31, 2030**. Classical RSA, DH, and ECDH disallowed after **Dec 31, 2035**. | Passive CBOM inspects TLS `ClientHello` and `ServerHello` key-share groups from Zeek and Suricata 8 (`>= 95%` TLS coverage target in Phase 3). |
| **FIPS 204** | **ML-DSA** (Dilithium) | Lattice digital signature | **Final** (Aug 2024) | HVAs and High-Impact digital signatures **Dec 31, 2031**. Classical RSA and ECDSA disallowed after **Dec 31, 2035**. | CBOM tracks X.509 certificate signature algorithms, code-signing roots, and `SPIRE` SVID issuers. |
| **FIPS 205** | **SLH-DSA** (SPHINCS+) | Stateless hash-based signature | **Final** (Aug 2024) | Same **Dec 31, 2031** (HVA) and **Dec 31, 2035** (classical deprecation) milestones as backup standard. | Supported in CBOM catalog for long-lived firmware and root-of-trust verification. |
| **FIPS 206** | **FN-DSA** (Falcon) | NTRU-lattice signature | **Draft / in dev** | No standalone mandate yet. Do not stall `ML-DSA` migration waiting for `FN-DSA`. | Tracked as future compact signature option for bandwidth-constrained links and firmware. |
| **FIPS 207** | **HQC** | Code-based backup KEM | **Selected Mar 2025**; final expected **~2027** | Non-lattice diversity backup alongside `ML-KEM`. | Crypto-agility policy flags libraries supporting pluggable hybrid KEM negotiation. |

### Key PQC milestone timeline

1. **October 22, 2026:** Federal PQC migration plans due (`OMB M-26-15`).
2. **Late December 2026:** Scheduled FAR Council federal contractor rule publication.
3. **January 2, 2030:** Federal TLS 1.3 PQC baseline target.
4. **December 31, 2030:** High-Value Assets (HVAs) and High-Impact systems complete key establishment transition (`FIPS 203`).
5. **December 31, 2031:** HVAs and High-Impact systems complete digital signature transition (`FIPS 204` / `205`).
6. **December 31, 2035:** Classical RSA, DH, ECDH, and ECDSA disallowed across covered systems.

## Workplace privacy, AI governance, and active deception limits

Several controls across Planes 1, 2, 3, 5, and 6 intersect non-security statutes. Enforce these guardrails before enabling optional modules:

| Control module | Applicable legal regimes | Mandatory engineering and policy guardrail |
| :--- | :--- | :--- |
| Candidate anti-deepfake and liveness verification | **GDPR** (Arts. 6, 9, 22), **CCPA/CPRA**, **Illinois BIPA**, **EU AI Act** (high-risk employment and biometric categorization rules) | Obtain explicit written informed consent before collecting biometric liveness data. Maintain strict retention caps, human-in-the-loop review for any flagged applicant, and geographic opt-out switches. Never run automated sole-basis rejection. |
| Runtime IP-KVM, virtual-camera, and proxy `RTT` detection | **GDPR** (employee monitoring proportionality, works-council notice), **CCPA/CPRA** | Restrict signals to hardware descriptors (USB HID/EDID anomalies), authorized corporate devices, and documented acceptable-use policies. Do not record continuous webcam video or keystrokes. |
| Browser extension DOM plaintext inspection | **GDPR**, **HIPAA**, **PCI-DSS** | Apply selective domain scoping so personal banking, healthcare portals, and payroll forms are excluded or masked before logging to OCSF. |
| Honeypot MCP decoys and Firecracker cognitive tarpits | **U.S. CFAA** (18 U.S.C. 1030) and international computer-misuse laws | Keep all decoys, watermarked honey-credentials, and jitter tarpits strictly inside **tenant-owned infrastructure**. Prohibit outbound probing, beacon execution on third-party systems, hack-back actions, or exploitative prompt-injection payloads targeting external scanner containers ([ADR 0004](adr/0004-continuous-autonomous-validation.md)). |
| Authorized autonomous validation (`ValidationRunner`) | **U.S. CFAA** (18 U.S.C. 1030), international computer-misuse laws, **GDPR** / **PCI-DSS** (target data handling), cloud provider acceptable-use policies | Require explicit written ROE and `WebAuthn L3` (`BE=0`) approval prior to active exploitation runs. Enforce host-side CIDR allowlists blocking third-party hosts and cloud metadata endpoints (`IMDS`). Isolate every run in a single-tenant `Firecracker` microVM with wiped scratch storage to prevent cross-client credential leakage (`GHSA-9fqx-7xv3-gj58`). Hard-block Purdue `L0–L2` safety-critical OT. |
| Tier-B `CaMeL` SOC LLM triage | **EU AI Act**, **DORA**, **NIS2** | Keep read-only auditability via the immutable verdict ledger. Enforce the anti-suppression invariant so automated verdicts never silently close `CRITICAL`, CISA KEV, or Honeypot incidents without deterministic proof or human review. |

## Native audit evidence artifacts

AegisMesh v2 generates seven machine-verifiable evidence streams to reduce manual screenshot collection during audits:

1. **OCSF v1.9.0 Iceberg tables:** Partitioned Parquet files in customer S3 or MinIO retaining 1 to 7+ years of normalized authentication, network, DNS, HTTP, file, and process records.
2. **AI agent Merkle flight recorder:** Hash-chained JSON logs under S3 Object Lock (`COMPLIANCE` or `GOVERNANCE` mode) proving sequence integrity and tamper evidence for every MCP and A2A tool call.
3. **Virtual patch lifecycle ledger:** Timestamped state transitions (`OBSERVE` to `RETIRED`), `verify_query` outputs, and offline-host re-hydration records proving compensating control coverage during KEV patch windows.
4. **24-hour replay simulation reports:** Signed `{matched_events, unique_assets, est_fp_rate, cpu_cost_us_per_event, blast_radius_diff}` artifacts attached to every policy change ticket.
5. **WebAuthn L3 assertion records:** Hardware-bound (`BE=0`) cryptographic signatures binding `origin + action_hash + target` for helpdesk MFA resets, Tier-C destructive actions, `L3` kill-switch recoveries, and authorized active validation runs (single or dual-party quorum).
6. **Passive CBOM export:** CycloneDX-compatible cryptography bill of materials tracking classical vs. post-quantum TLS cipher suites, KEM groups, and certificate lifetimes across monitored segments.
7. **Continuous validation and fix-and-prove reports:** Signed `ValidationJob` ROE manifests, `WIMSE draft-asor` delegation digests, blind-mode `OCSF v1.9.0` scoring matrices (`MTTD`, `MTTC`, detection and block accuracy), and virtual-patch pre/post-patch proof hashes (`proof_sha256`).
