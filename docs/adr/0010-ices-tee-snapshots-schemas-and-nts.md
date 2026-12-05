# ADR 0010: Hardened ICES email, TEE attestation, cross-OS snapshots, formal schemas, and NTS clock sync

- **Status:** Accepted
- **Date:** 2026-12-05
- **Audience:** Platform engineering, detection engineering, confidential-computing leads, endpoint SRE, compliance auditors
- **Mode:** Architecture Decision Record (Explanation and Reference)
- **Related documents:** [ADR 0001](0001-licensing-boundary.md), [ADR 0003](0003-mcp-and-camel-security.md), [ADR 0004](0004-continuous-autonomous-validation.md), [ADR 0005](0005-control-plane-resilience-and-self-security.md), [ADR 0007](0007-operator-experience-and-packaging.md), [ADR 0008](0008-post-quantum-cryptography-and-crypto-agility.md), [ADR 0009](0009-rust-implementation-and-fips-140-3.md), [compliance-mapping.md](../compliance-mapping.md), [rca-artex-missed-gap.md](../rca-artex-missed-gap.md)

> **ADR governance summary (3-line):**
> - **Problem:** Five non-PQC architecture boxes (`API ICES`, `TEE attestation`, `cross-OS snapshots`, `formal JSON schemas`, and `NTS/NTP clock sync`) remained at shallow summary depth in `v2.3.0`, masking retired runtimes, license hazards, fail-open JWT bugs, snapshot-delete bypasses, and Windows NTS gaps.
> - **Decision:** Define build-ready Core vs. Adapter contracts for all five boxes, publish strict JSON Schema Draft 2020-12 files with a reproducible `RFC 8785` + `RFC 9162` Merkle genesis vector, and expose every subsystem through plain-language [ADR 0007](0007-operator-experience-and-packaging.md) UX controls.
> - **Revisit trigger:** Upstream `SPIRE` native TDX/SEV-SNP/NVIDIA node attestors, native Windows `RFC 8915` NTS client support, `Trustee` PQC JWT signing beyond `ES256`, or `Statime v2.0.0` GA.

## Context

Applying the out-of-frame completeness sweep from [rca-artex-missed-gap.md](../rca-artex-missed-gap.md) (Turn 10 deep verification) revealed that five non-PQC areas referenced in earlier specs lacked executable design boundaries:

1. **Box 1 (`P1`) — `API ICES` email inspection** referenced `sublime-rules` without disclosing that zero open-source MQL execution engines exist and that `65.7%` of rules require proprietary stateful/ML/sandbox builtins.
2. **Box 2 (`P1`) — Confidential Computing / TEE attestation** cited "composite CPU+GPU JWTs" without a pinned EAR draft-04 contract or defenses against inline `header.jwk` spoofing, cleared `exp` claims, and missing top-level `nonce`.
3. **Box 3 (`P1`) — Cross-OS endpoint snapshots** risked implying local `VSS`/`ZFS`/`Btrfs`/`APFS` snapshots resist ransomware running as `SYSTEM`/`root` or BYOVD, and omitted `Kopia`'s default-OFF Object Lock retention extension flag.
4. **Box 4 (`P0`) — Formal JSON schemas** had inline illustrative snippets rather than machine-validated Draft 2020-12 contracts for anti-deepfake privacy guardrails and crypto-agile Merkle flight-recorder entries.
5. **Box 5 (`P0`) — `NTS/NTP` (`RFC 8915`) clock sync** cited `<= 100 ms` universally without specifying the daemon, warning on the `statime` `crates.io` name collision, or addressing Windows's lack of a native NTS client.

## Decision

Every subsystem below maintains [aegismesh-v2.md](../architecture/aegismesh-v2.md)'s strict **Permissive Core vs. Optional Adapter vs. Explicit Non-Goal** split.

```mermaid
flowchart TB
    subgraph CORE["Permissive Core (Rust / Apache-2.0 / BSD / MIT)"]
        B1C["Box 1 Core: Rust OAuth ICES (mail-parser, mail-auth DKIMv2, OPA/CEL, YARA-X)"]
        B4C["Box 4 Core: Draft 2020-12 Schemas + RFC 8785 JCS / RFC 9162 Merkle"]
        B5C["Box 5 Core: Statime ntpd 1.9.0 (RFC 8915 NTS, Linux/macOS)"]
    end

    subgraph ADAPT["Optional Plug-and-Play Adapters (Out-of-Proc / Profile-Scoped)"]
        B1A["Box 1 Adapters: Rspamd 4.3.2, stripped Strelka, checkdmarc/parsedmarc, clamd, BYO API"]
        B2A["Box 2 Adapter (Phase 3 / Profile C): Trustee v0.23.0 + NVIDIA Attestation SDK + rust-ear"]
        B3A["Box 3 Adapter: Kopia v0.23.1 (extend-locks) / Restic + rest-server + OS snapshot CLIs"]
        B5A["Box 5 Adapters: chrony 4.9 (GPLv2), Win AD NT5DS -> NTS PDC / OpenZiti probe"]
    end

    UX["ADR 0007 Progressive UI (Autopilot Cards | Guided IT | SecOps Power)"]

    B1C --> UX
    B4C --> UX
    B5C --> UX
    B1A -.->|"/v1/ REST / IPC"| B1C
    B2A -.->|"Pinned JWKS EAR JWT"| UX
    B3A -.->|"Off-host WORM S3"| UX
    B5A -.->|"Skew telemetry"| B5C
```

---

### Box 1 — `API ICES` email inspection (`P1`)

**Verified `sublime-security` ecosystem audit:**

- `sublime-security/sublime-platform` is **retired** (`README.md` marks its Docker deployment unmaintained; GitHub `archived: false`, `pushed_at: 2026-11-18`; distributed closed container images alongside `minio`); **zero open-source MQL runtime exists across all `25` `sublime-security` repositories**.
- Direct zipball audit of **`sublime-security/sublime-rules`** (`MIT`, **`1,439` `detection-rules/*.yml`** files) shows the majority rely on proprietary platform builtins unavailable to a pure stateless rule evaluator:

| Builtin / dependency family | Matching rules | Share of `1,439` |
| :--- | ---: | ---: |
| `ml.*` (hosted ML classifiers) | `540` | `37.5%` |
| `file.explode` (recursive attachment sandbox) | `344` | `23.9%` |
| `profile.*` (historical mailbox/org graph) | `293` | `20.4%` |
| Any `beta.*` *(incl. `beta.ocr`: `74`, `beta.profile`: `25`)* | `194` | `13.5%` |
| `network.whois` (external WHOIS enrichment) | `114` | `7.9%` |
| `file.message_screenshot` (rendered HTML imaging) | `102` | `7.1%` |
| `file.oletools` (OLE macro inspection) | `9` | `0.6%` |
| **Deduplicated union (excl. `network.whois`)** | **`921`** | **`64.0%`** |
| **Deduplicated union (incl. `network.whois`)** | **`945`** | **`65.7%`** |
| **Pure stateless rules remaining** | **`<= 494`** | **`34.3%`** |

- **Explicit non-goals:** **No inline SMTP MX record rewrites** and **no custom MQL compiler** (do not re-implement Sublime's proprietary ML/explosion runtime).
- **Permissive Core (Rust OAuth Graph/Gmail worker):**
  - **`mail-parser 1.0.4`** (`stalwartlabs/mail-parser`, `Apache-2.0 OR MIT`; drives MSRV `1.98.0` per [ADR 0009](0009-rust-implementation-and-fips-140-3.md)).
  - **`mail-auth 0.17.0`** (`stalwartlabs/mail-auth`, `Apache-2.0 OR MIT`) — verifies SPF, DKIM, DMARC, ARC, **including DKIMv2 with `FIPS 204` `ML-DSA-44` signatures**.
  - **`OPA` / `CEL`** policy evaluation (reusing Plane 3 rule engine) and **`YARA-X 1.25.0`** (`VirusTotal/yara-x`, `BSD-3-Clause`) for fast memory-safe attachment/body pattern matching.
- **Optional Adapters (strictly out-of-process):**
  - **`Rspamd 4.3.2`** (`rspamd/rspamd`, `Apache-2.0`, accelerated with `Vectorscan`) invoked strictly via HTTP **`POST /checkv2`**. **NEVER link `librspamd-server`** into proprietary core binaries because `contrib/aho-corasick` carries a patched **`LGPL-3.0`** dependency.
  - **`Strelka v1.0.2`** (`target/strelka`, `Apache-2.0` source) — **custom stripped container build ONLY**: remove non-free `unrar`, `GPL-2.0` `clamav`/`antiword`/`upx`, `exiftool`, and `7zip` before commercial distribution.
  - **`checkdmarc 6.0.4`** + **`parsedmarc 11.3.0`** (`domainaware/*`, `Apache-2.0`) for passive DNS/DMARC/TLS-RPT aggregate reporting.
  - **`ClamAV 1.5.5`** (`Cisco-Talos/clamav`, `GPL-2.0-only`) via out-of-proc `clamd` socket (**strip non-free `unrar`**).
  - **Commercial BYO ICES APIs:** Tenant-licensed **Sublime Cloud** (via `MIT` `sublime-security/sublime-cli` / API), **Abnormal Security**, or **Material Security**.
- **Excluded:** **`stalwartlabs/stalwart`** (`AGPL-3.0-only + LicenseRef-SEL` — do not confuse the mail server's copyleft/proprietary license with `stalwartlabs/mail-parser` and `mail-auth`, which are `Apache-2.0 OR MIT`).

---

### Box 2 — Confidential computing / TEE attestation (`P1`, Phase 3 / Profile C optional adapter)

Intel `TDX`, AMD `SEV-SNP`, and NVIDIA `H100`/`B200` Confidential Computing protect local `vLLM` model weights and sensitive telemetry from host compromise, but also hide in-enclave malware from host EDR. Profile C sovereign tenants deploy an **optional attestation adapter**:

- **Approved stack (all verified permissive in [ADR 0001](0001-licensing-boundary.md)):**
  - **`Trustee v0.23.0`** (`confidential-containers/trustee`, `Apache-2.0`) + **`guest-components v0.23.1`** (`confidential-containers/guest-components`, `Apache-2.0`).
  - **`NVIDIA/attestation-sdk 2026.11.23`** (`Apache-2.0`) — **replaces the deprecated Python SDK and Local GPU Verifier** noted in `NVIDIA/nvtrust` `README.md:25–27`. Retain `NVIDIA/nvtrust` (`Apache-2.0`) strictly for host utilities and the `PPCIE Verifier`.
  - **`veraison/rust-ear v0.6.0`** (`Apache-2.0`) for parsing EAR tokens + optional **`veraison/services`** (`Apache-2.0`).
  - Hardware collateral & evidence libraries: **`Intel DCAP 1.28`** (`intel/confidential-computing.tee.dcap`, formerly `intel/SGXDataCenterAttestationPrimitives`, `BSD-3-Clause`), **`intel/trustauthority-client-for-go v1.13.0`** (`BSD-3-Clause`), **`virtee/sev`** & **`virtee/snpguest`** (`Apache-2.0`), **`google/go-sev-guest`** & **`google/go-tdx-guest`** (`Apache-2.0`), and optional TPM remote attestation via **`Keylime v7.14.3`** (`Apache-2.0`).
- **Excluded:** **`edgelesssys/constellation`** (`BSL-1.1 -> AGPL-3.0-only`, **`archived: true`**).
- **`SPIRE v1.16.0` gap:** Upstream `SPIRE v1.16.0` lacks built-in `TDX`, `SEV-SNP`, or NVIDIA GPU `NodeAttestor` plugins. Bridge via either a thin custom `NodeAttestor` plugin (validating the EAR JWT below) or having **`Trustee` KBS gate issuance of the `SPIRE` `join_token`**.

**Verified EAR draft-04 composite CPU+GPU JWT payload contract** *(top-level & appraisal keys are underscore-delimited; nested AR4SI `ear_trustworthiness_vector` tags are hyphenated per `veraison/rust-ear v0.6.0` `src/trust/vector.rs:69–76`; absent `ear_raw_evidence` is omitted because `src/ear/mod.rs:340` rejects JSON `null`)*:

```json
{
  "eat_profile": "tag:github.com,2024:confidential-containers/Trustee",
  "iss": "CoCo-Attestation-Service",
  "iat": 1796497200,
  "exp": 1796497500,
  "ear_verifier_id": {
    "developer": "https://confidentialcontainers.org",
    "build": "attestation-service 0.23.0"
  },
  "ear_status": "affirming",
  "submods": {
    "cpu0": {
      "ear_status": "affirming",
      "ear_trustworthiness_vector": {
        "instance-identity": 2,
        "configuration": 2,
        "executables": 3,
        "file-system": 2,
        "hardware": 2,
        "runtime-opaque": 2,
        "storage-opaque": 2,
        "sourced-data": 0
      },
      "ear_appraisal_policy_ids": [
        "policy:aegismesh:tdx-sev-snp:v1"
      ],
      "ear_attester_claims": {
        "tee_type": "tdx",
        "report_data": "sha256:b8664843aeb84be08610495f5e78e93fe4b6238094a2058b0f807e34f7cd94c5",
        "runtime_data": {
          "challenge_nonce": "9c2e8b1a7f4d6035a2b81c4e9d0f3a72"
        }
      },
      "ear_verifier_claims": {
        "tcb_status": "UpToDate",
        "advisory_ids": []
      }
    },
    "gpu0": {
      "ear_status": "affirming",
      "ear_trustworthiness_vector": {
        "instance-identity": 2,
        "configuration": 2,
        "executables": 2,
        "file-system": 0,
        "hardware": 2,
        "runtime-opaque": 2,
        "storage-opaque": 0,
        "sourced-data": 0
      },
      "ear_appraisal_policy_ids": [
        "policy:aegismesh:nvidia-cc-h100-b200:v1"
      ],
      "ear_attester_claims": {
        "gpu_arch": "HOPPER",
        "spdm_nonce": "9c2e8b1a7f4d6035a2b81c4e9d0f3a72",
        "rim_matched": true
      },
      "ear_verifier_claims": {
        "ocsp_status": "good",
        "sdk_version": "2026.11.23"
      }
    }
  }
}
```

**Mandatory fail-closed verifier rules (non-negotiable):**

1. **Ignore inline self-asserted `header.jwk` (`broker.rs:374`):** Always pin the tenant's trusted `Trustee` JWKS out-of-band; trusting an attacker-supplied JWT header key allows trivial token forgery.
2. **Explicitly enforce `exp` and `exp - iat <= 300`:** `veraison/rust-ear` `from_jwt()` clears mandatory `exp` validation by default — the AegisMesh verifier **must** reject tokens missing `iat`/`exp`, expired tokens, or TTL windows exceeding `300 s`.
3. **Cross-bind `challenge_nonce` across `cpu0` and `gpu0`:** `Trustee` `broker.rs:361` sets top-level `nonce: None`. Verifiers **must** reject any composite token unless the server-issued `challenge_nonce` matches `submods.cpu0.ear_attester_claims.runtime_data.challenge_nonce`, binds cryptographically into `cpu0.report_data`, **and** equals `submods.gpu0.ear_attester_claims.spdm_nonce` (preventing mix-and-match CPU/GPU replay).
4. **Known gaps to document:** Upstream `Trustee` signs EAR JWTs with **`ES256` only** (no `ML-DSA` yet — track under [ADR 0008](0008-post-quantum-cryptography-and-crypto-agility.md) PQC roadmap; protect the transport with `X25519MLKEM768` mTLS). Air-gapped sites require **offline mirrored collateral caches** (Intel PCCS PCK/TCB certs, AMD VCEK/CRL, NVIDIA RIM/OCSP responses).

---

### Box 3 — Cross-OS endpoint snapshot orchestration & WORM replication (`P1`)

> **Hard security rule:** **NO local OS snapshot (`VSS`, `ZFS`, `Btrfs`, or `APFS`) survives an attacker with `SYSTEM`/`root` privileges or a BYOVD kernel driver.** Local snapshots accelerate benign rollbacks and catch unprivileged user encryption, but **true ransomware immutability exists exclusively off-host on access-separated WORM storage**.

| Platform | Snapshot mechanism | Integration boundary & license | Known root / privilege bypasses to monitor |
| :--- | :--- | :--- | :--- |
| **Windows** | Volume Shadow Copy Service (`VSS`) | Native OS API / CLI | `vssadmin`/`wmic` deletion, **shadow-storage quota exhaustion bypass** (shrinking `MaxSize` via `vssadmin resize shadowstorage` forces OS to silently purge copies without calling `Delete`), and BYOVD raw disk writes. Alert on **`VolSnap`** event anomalies alongside `Sysmon`/ETW. |
| **Linux (`ZFS`)** | `openzfs/zfs` | **`CDDL-1.0` — out-of-proc CLI only** *(plus pull-based **`zrepl v0.7.0`**, `MIT`)* | Root inside host can call **`/dev/zfs` `ioctl`** directly, bypassing CLI wrappers. Replicate via **pull-based** `zrepl` so compromised endpoints hold zero destroy rights on the backup receiver. |
| **Linux (`Btrfs`)** | `kdave/btrfs-progs` | **`GPL-2.0-only` — out-of-proc CLI only** *(note `libbtrfsutil` `LGPL-2.1`)* | Root can invoke **`BTRFS_IOC_SNAP_DESTROY` `ioctl`** directly even on read-only snapshots. Pair with off-host replication. |
| **macOS (`APFS`)** | `tmutil localsnapshot` | Native OS utility | **SIP does NOT block `root` or the private `fs_snapshot_delete()` syscall.** Local APFS snapshots also auto-prune after **`~24h`** or low-disk pressure. |

**Off-host WORM replication rules:**

- **`Kopia v0.23.1`** (`kopia/kopia`, `Apache-2.0` — links **`minio/minio-go` `v7`**, which is an `Apache-2.0` client SDK, **NOT** the archived `AGPL-3.0` `minio/minio` server!):
  - **Mandatory command:** **MUST run `kopia maintenance set --extend-object-locks true`** at repository initialization — Object Lock retention extension is **OFF by default**, allowing deduplicated shared blobs referenced by newer snapshots to lose lock protection when older snapshots age out!
  - **Backblaze B2 caveat:** B2 Object Lock requires Kopia's **S3-compatible engine**, not the legacy native B2 driver.
  - **IAM hardening:** Separate **endpoint writer credentials** (append-only `PutObject` + `PutObjectRetention`) from **maintenance credentials**; explicitly **`DENY` `s3:DeleteObjectVersion` and `s3:BypassGovernanceRetention`**; and **cap `s3:object-lock-remaining-retention-days`** in IAM condition keys to prevent compromised endpoints from executing a **100-year Object Lock billing DoS**.
- **`Restic v0.20.0`** (`restic/restic`, `BSD-2-Clause`): Lacks native S3 Object Lock management. When selected over `Kopia`, pair it with **`restic/rest-server v0.15.0`** (`BSD-2-Clause`) running with **`--append-only`** on a separate hardened host / WORM backend.
- **Excluded from bundling:** **`jimsalterjrs/sanoid`** (`GPL-3.0`) and **`digint/btrbk`** (`GPL-3.0-or-later`) — do not embed into commercial builds ([ADR 0001](0001-licensing-boundary.md)).

---

### Box 4 — Formal JSON Schema Draft 2020-12 contracts & Merkle genesis vector (`P0`)

Two machine-validated **JSON Schema Draft 2020-12** contracts are now checked into `docs/schemas/` and continuously verified by [tests/test_doc_governance.py](../../tests/test_doc_governance.py):

1. **[anti-deepfake-verification-record.schema.json](../schemas/anti-deepfake-verification-record.schema.json):**
   - Enforces `additionalProperties: false` on every object, `biometric_data_inline: {"const": false}`, `legal_guardrails.automated_sole_basis_rejection: {"const": false}`, keyed/salted pseudonym regex `^(hmac-sha256:[0-9a-f]{64}|hmac-sha384:[0-9a-f]{96}|hmac-sha512:[0-9a-f]{128}|blake3-keyed:[0-9a-f]{64})$` + `pseudonym_key_id`, nullable `external_biometric_vault_ref`, `c2pa_provenance_status` (including `"not_applicable_webrtc"`), 7 legal regimes (`EU_GDPR`, `EU_AI_ACT`, `UK_GDPR`, `US_CA_CCPA_ADMT`, `US_IL_BIPA`, `US_TX_CUBI`, `US_WA_BIOMETRIC`), detached `signature_set`, and all **5 conditional `allOf` rules** (non-opted-out candidate hiring written consent with BIPA `SB 2979` `electronic_signature | wet_signature`, geo opt-out null vault ref + no liveness, `US_IL_BIPA` `<= 1,095` days + `earlier_of_purpose_satisfied_or_3yr`, `human_rejected` active appeal channel, privileged actions `WebAuthn L3 BE=0 / BS=0 / UV=true`).
2. **[merkle-flight-recorder-entry.schema.json](../schemas/merkle-flight-recorder-entry.schema.json):**
   - Enforces `additionalProperties: false`, exact self-describing digest regex `^(sha256:[0-9a-f]{64}|sha384:[0-9a-f]{96}|sha512:[0-9a-f]{128}|sha3-256:[0-9a-f]{64}|blake3:[0-9a-f]{64})$`, **zero floating-point (`type: "number"`) fields inside `entry_core`** (`estimated_skew_us` is signed integer microseconds), `leaf_index` and `tree_size` capped at `9007199254740991` (`2^53 - 1`), genesis/append invariants (`leaf_index == 0` -> `prev_entry_digest: null`, `tree_size: 1`), and detached `signature_set`.

**Legacy `*_sha256` -> self-describing `*_digest` migration table (`ADR 0003` / `ADR 0004`):**

| Source ADR | Legacy `v2.0–v2.3` field | `v2.4` canonical `<alg>:<hex>` field | Dual-read (`N-1`) rule |
| :--- | :--- | :--- | :--- |
| [ADR 0003](0003-mcp-and-camel-security.md) | `delegation_chain` | `entry_core.actor.delegation_chain_digest` | Prefix unprefixed 64-hex legacy rows with `sha256:` in read view. |
| [ADR 0003](0003-mcp-and-camel-security.md) | `prompt_template_hash` | `entry_core.invocation.prompt_template_digest` | Dual-read alias; new writers emit `<alg>:<hex>` only. |
| [ADR 0003](0003-mcp-and-camel-security.md) | `untrusted_input_sha256` | `entry_core.invocation.untrusted_input_digest` | Dual-read alias; never drop historical WORM columns. |
| [ADR 0003](0003-mcp-and-camel-security.md) | `tool_schema_sha256` | `entry_core.invocation.tool_schema_digest` | Update `Agentgateway` CEL map from bare hex to prefixed digest. |
| [ADR 0004](0004-continuous-autonomous-validation.md) | `proof_sha256` | `entry_core.validation_ref.proof_digest` | Preserve legacy alias in `ValidationRunner` `v1` ledger export until `v2`. |

**Canonical hashing & domain separation (`RFC 8785` JCS + `RFC 9162`):**

- Leaf hash: `leaf_digest = "sha256:" + hex(SHA256(0x00 || UTF-8(JCS(entry_core))))` *(or `sha384:` under `CNSA 2.0`)*.
- Internal node hash: `node_digest = "sha256:" + hex(SHA256(0x01 || raw_bytes(left) || raw_bytes(right)))` (raw 32-byte digests, not ASCII hex).

**Verified genesis test vector (`1,558` UTF-8 JCS bytes — recomputed live by `tests/test_doc_governance.py`):**

- `len(JCS(entry_core))` = **`1,558`** bytes
- `leaf_digest` (`0x00 || jcs`) = **`sha256:75edbf2843cb2155e4df4e39a7eb5533f57ba2d785bae2a8a05ea0b93f5e37d1`**
- Paired duplicate-leaf internal node (`0x01 || leaf_raw || leaf_raw`) = **`sha256:ea4495e642a44a5512342f9f2470ba7355311e923d55a644fc5c10c5a3060981`**
- *Provenance note:* Turn 10's external scratch reference cited a `1,829`-byte preimage (not supplied to the repository) with `leaf_digest = sha256:7e87cd62f4a6dbc2a399fe1591182e6c103c781dd7f90fce3cd6a66bea7b9434`; its `RFC 9162` `0x01` raw-byte duplicate-leaf internal node (`sha256:b59479b99b9432a85685634990d905a7e741f5ddcd202a190a68c047f8294145`) is independently asserted alongside the self-contained `1,558`-byte preimage below. The `ML-DSA-65` `sig_b64` below (`48` decoded bytes) is an abbreviated valid-base64 placeholder for readability; production `FIPS 204` `ML-DSA-65` signatures are `3,309` bytes (`4,412` base64 chars).

```json
{
  "schema_version": "2.4.0",
  "canonicalization": "RFC8785-JCS",
  "merkle_domain_separation": "RFC9162",
  "entry_core": {
    "actor": {
      "agent_spiffe_id": "spiffe://acme.internal/agent/tenant-acme-prod/billing-assistant",
      "delegation_chain_digest": "sha256:1111111111111111111111111111111111111111111111111111111111111111",
      "gateway_component": "agentgateway",
      "model_id": "claude-haiku-5-5",
      "sub": "user:alex.rivera@acme.internal"
    },
    "clock_sync": {
      "estimated_skew_us": 420,
      "max_allowed_skew_us": 100000,
      "nts_authenticated": true,
      "protocol": "nts-ntp-rfc8915",
      "status": "synchronized",
      "stratum": 2
    },
    "entry_id": "mfr-2026-12-05-000001",
    "invocation": {
      "argument_digest": "sha256:5555555555555555555555555555555555555555555555555555555555555555",
      "mcp_method": "tools/call",
      "prompt_template_digest": "sha256:2222222222222222222222222222222222222222222222222222222222222222",
      "protocol": "mcp-http-2026-07-28",
      "result_digest": "sha256:6666666666666666666666666666666666666666666666666666666666666666",
      "tool_name": "get_invoice_summary",
      "tool_schema_digest": "sha256:4444444444444444444444444444444444444444444444444444444444444444",
      "untrusted_input_digest": "sha256:3333333333333333333333333333333333333333333333333333333333333333"
    },
    "leaf_index": 0,
    "log_stream_id": "stream-tenant-acme-prod-mcp-01",
    "policy": {
      "decision": "allow",
      "kill_switch_level": "none",
      "policy_bundle_digest": "sha256:7777777777777777777777777777777777777777777777777777777777777777",
      "reason_code": "policy_allow_pinned_schema",
      "side_effects": [
        "read_only_billing_api"
      ],
      "taint_labels": [
        "TRUSTED_POLICY",
        "TOKENIZED_PII"
      ]
    },
    "prev_entry_digest": null,
    "tenant_id": "tenant-acme-prod",
    "timestamp_utc": "2026-12-05T19:00:00Z",
    "tree_size": 1,
    "validation_ref": null
  },
  "leaf_digest": "sha256:75edbf2843cb2155e4df4e39a7eb5533f57ba2d785bae2a8a05ea0b93f5e37d1",
  "checkpoint": {
    "checkpoint_id": "ckpt-2026-12-05-000001",
    "tree_size": 1,
    "root_digest": "sha256:75edbf2843cb2155e4df4e39a7eb5533f57ba2d785bae2a8a05ea0b93f5e37d1",
    "issued_at": "2026-12-05T19:00:05Z",
    "re_signed_with_slh_dsa": false
  },
  "signature_set": [
    {
      "alg": "Ed25519",
      "key_id": "kms://acme-prod/merkle-ed25519-2026-q4",
      "signed_at": "2026-12-05T19:00:05Z",
      "scope": "checkpoint_root",
      "sig_b64": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="
    },
    {
      "alg": "ML-DSA-65",
      "key_id": "kms://acme-prod/merkle-mldsa65-2026-q4",
      "signed_at": "2026-12-05T19:00:05Z",
      "scope": "checkpoint_root",
      "sig_b64": "QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJC"
    }
  ]
}
```

---

### Box 5 — `NTS/NTP` (`RFC 8915`) authenticated clock sync (`P0`, `ISO/IEC 27001:2022 A.8.17`)

- **Primary permissive daemon:** **`Statime`** (**`trifectatechfoundation/statime`**, formerly `ntpd-rs`, `Apache-2.0 OR MIT`, **`v1.9.0`** stable; `v2.0.0-alpha.20261113` preview). Written in Rust; enables **`rustls23/prefer-post-quantum`** by default for NTS-KE handshakes!
  - **`crates.io` collision warning (critical):** In `Cargo.toml`, **pin `ntpd = "1.9.0"` — DO NOT add `statime = "0.5.0"`**, which resolves to the older `pendulum-project/statime` PTP crate rather than the `RFC 8915` NTS/NTP daemon!
- **Out-of-process alternative:** **`chrony 4.9`** (`gitlab.com/chrony/chrony`, `GPL-2.0-only`, using **`GnuTLS`** `LGPL-2.1-or-later`; adds **`RFC 10030`** NTP-over-PTP support). Deploy strictly as an isolated OS system daemon.
- **Excluded daemons:**
  - **`NTPsec`** (`gitlab.com/NTPsec/ntpsec`) — mixed legacy `BSD-4-Clause` / `Beerware` source notices complicate commercial hygiene.
  - **`OpenNTPD`** (`openntpd-portable/openntpd-portable`, `ISC`) — lacks `RFC 8915` NTS authentication.
  - **`cfnts`** (`cloudflare/cfnts`, `BSD-2-Clause`) — **`archived: true`**.
- **Public default NTS-KE stratum pool** (use `>= 4` independent operators to resist single-source Byzantine skew; sovereign/air-gap sites substitute local GPS/PTP grandmasters):
  - `time.cloudflare.com`, `nts.netnod.se`, `ptbtime1.ptb.de`, `nts.time.nl`

**Honest cross-OS clock-sync deployment matrix (never claim native Windows NTS):**

| Operating system | Sync architecture | Authenticated transport | Skew attestation (`<= 100 ms` budget) |
| :--- | :--- | :--- | :--- |
| **Linux** *(servers, containers, gateways)* | **`Statime` (`ntpd 1.9.0`)** primary or **`chrony 4.9`** out-of-proc | Native `RFC 8915` NTS-KE (hybrid PQC TLS on `Statime`) | Native daemon metrics exported to `Vector` / `entry_core.clock_sync`. |
| **macOS** *(workstations)* | MDM-managed `launchd` **`Statime`** / **`chrony`**, or system `timed` + read-only NTS skew probe | Native `RFC 8915` NTS (daemon) or TLS-pinned NTS-KE probe | Agent checks skew every `5 min`; flags `> 100 ms` drift. |
| **Windows** *(no native NTS client)* | **Domain-joined:** AD `NT5DS` / `MS-SNTP` signed hierarchy anchored to a PDC Emulator synced to a **hardened Linux `Statime`/`chrony` NTS appliance**. **Entra-only / remote:** NTP tunnelled over **`OpenZiti` mTLS** + read-only `RFC 8915` NTS skew probe every `5 min`. | Kerberos/Netlogon `MS-SNTP` or `OpenZiti` mTLS + out-of-band NTS verification | `entry_core.clock_sync.protocol` honestly records `ad-nt5ds-ms-sntp-via-nts-pdc` or `ntp-over-openziti-mtls`. |

---

### `ADR 0007` progressive UX tie-ins across Boxes 1–5

| Box | `Autopilot View` *(plain English, zero acronyms)* | `Guided Operator View` *(IT generalist)* | `SecOps Power View` *(security engineer)* |
| :--- | :--- | :--- | :--- |
| **Box 1: ICES Email** | Plain Action Card (*"Quarantined suspicious invoice email — [Keep blocked / Release]"*) with 1-click Undo. | Toggle tiles for built-in scanner vs. BYO Sublime/Abnormal/Material API; DMARC posture grade. | Raw `mail-auth` DKIMv2/`ML-DSA-44` headers, `YARA-X` hit offsets, `Rspamd` symbol weights. |
| **Box 2: TEE Attestation** | Hidden on Profiles 0/A (green *"Private AI Enclave Verified"* badge only when Profile C enabled). | Host attestation status table + offline collateral expiry countdown. | Full EAR draft-04 JWT viewer, pinned JWKS rotation, `challenge_nonce` cross-binding logs. |
| **Box 3: Snapshots & WORM** | Single *"Off-Site Ransomware Backup Protected"* checkmark; alerts if lock extension is OFF. | Quarterly guided restore-drill button + `Kopia` lock-extension health toggle + B2/S3 IAM validator. | Raw `VolSnap`/`ioctl` tamper alerts, `zrepl` lag metrics, IAM `object-lock-remaining-retention-days` diff. |
| **Box 4: Formal Schemas** | Automatic privacy compliance toggle inside Healthcare/EU preset; hidden JSON internals. | BIPA retention countdown (`<= 1,095d`), appeal-queue inbox, 1-click auditor evidence bundle. | Direct Draft 2020-12 validation, `RFC 8785` JCS + `RFC 9162` Merkle proof verifier CLI. |
| **Box 5: NTS Clock Sync** | Silent unless broken (*"3 laptops have drifted clocks — click to fix"*). | Fleet skew histogram (`<= 100 ms` green / `> 100 ms` amber / `> 1 s` red) + PDC NTS link check. | Per-host `clock_sync.protocol`, `estimated_skew_us`, stratum, NTS-KE cipher/KEM telemetry. |

## Consequences

- **Positive:** Replaces five hand-wavy summary bullets with exact, license-verified, failure-mode-tested specifications prior to Track B engineering.
- **Positive:** Prevents silent catastrophic failures: `Kopia`'s default-OFF `--extend-object-locks`, `Trustee` inline `header.jwk` trust, `rust-ear` cleared `exp`, `crates.io` `statime 0.5.0` collision, and `librspamd-server` `LGPL-3.0` linking.
- **Positive:** Keeps zero new onboarding questions in the [ADR 0007](0007-operator-experience-and-packaging.md) 3-question wizard.
- **Negative:** Running custom stripped `Strelka` containers, `Trustee` offline collateral mirrors, and Linux NTS appliances for Windows AD PDCs adds modest operational packaging work on Profile B/C deployments.
- **Negative:** Pure open-source email inspection without proprietary `ml.*` / `file.explode` / `profile.*` covers only `<= 34.3%` of upstream `sublime-rules`; organizations requiring behavioral BEC detection must pair `Rspamd` + `Strelka` or plug in a commercial BYO ICES API.
