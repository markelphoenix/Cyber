# ADR 0009: Rust-first core implementation, polyglot boundaries, and FIPS 140-3

- **Status:** Accepted
- **Date:** 2026-12-05
- **Audience:** Core platform engineering, endpoint/OS engineering, cryptography/federal compliance, DevSecOps
- **Mode:** Architecture Decision Record (Explanation and Reference)
- **Related documents:** [ADR 0001](0001-licensing-boundary.md), [ADR 0003](0003-mcp-and-camel-security.md), [ADR 0004](0004-continuous-autonomous-validation.md), [ADR 0005](0005-control-plane-resilience-and-self-security.md), [ADR 0006](0006-cicd-supply-chain-and-ai-spm.md), [ADR 0007](0007-operator-experience-and-packaging.md), [ADR 0008](0008-post-quantum-cryptography-and-crypto-agility.md), [ADR 0010](0010-ices-tee-snapshots-schemas-and-nts.md)

> **ADR governance summary (3-line):**
> - **Problem:** Implementing core security daemons in memory-unsafe C/C++ or dynamic Python runtimes introduces RCE memory bugs, `.pth`/PyPI supply-chain poisoning (`litellm 1.82.8`), and fragmented FIPS 140-3 crypto stacks.
> - **Decision:** Standardize core binaries on **Rust (Edition `2024`, MSRV `1.98.0`)** with narrow `unsafe` FFI crates, bounded polyglot edges (`Swift`, `TypeScript`, existing `Tetragon` eBPF, offline `Python`), **`AWS-LC-FIPS v4.0`** (`#5595`/`#5596`), and strict `cargo-deny` + checksum-verified `cargo-vet v0.10.4` CI gates.
> - **Revisit trigger:** CMVP certification of `AWS-LC 5`, native `SLH-DSA` FIPS validation, Rust MSRV bumps from `aya`/`mail-parser`, or Apple CoreCrypto FIPS scope shifts.

## Context

Security agents, MCP brokers, microVM supervisors, and AI triage runtimes parse hostile, attacker-controlled inputs (`RFC 5322` MIME mail, network frames, JSON-RPC schemas, untrusted telemetry). Three concrete risks motivate standardizing the implementation language and cryptographic module **before** Track B coding begins:

1. **Memory safety & availability:** Core inline and endpoint sensors must avoid buffer overflows and use-after-free bugs in Ring-0/privileged paths (`C`/`C++`), consistent with user-mode `WESP` and `aegis-mcpd` isolation.
2. **Dynamic runtime supply-chain risk:** The March 24, 2026 `litellm` PyPI compromise (`1.82.8` auto-executing `litellm_init.pth`; [ADR 0006](0006-cicd-supply-chain-and-ai-spm.md)) showed that shipping Python inside production security runtimes exposes implicit import-time execution hooks and bloated dependency trees.
3. **Federal FIPS 140-3 + PQC convergence:** Customers pursuing DoD `CMMC 2.0`, FedRAMP, or `EO 14412` require a validated **FIPS 140-3** cryptographic module that *also* implements `FIPS 203` (`ML-KEM`) and `FIPS 204` (`ML-DSA`) — verified directly against NIST CMVP records rather than marketing claims.

## Decision

AegisMesh v2 adopts a **Rust-first core workspace** (Edition `2024`, pinned **MSRV `1.98.0`**) with strict `#![forbid(unsafe_code)]` across business logic, thin bounded polyglot shells where OS platforms demand them, **`AWS-LC-FIPS v4.0`** for federal builds, and deterministic Cargo supply-chain gates.

```mermaid
flowchart TB
    subgraph RUST["Rust-First Core Workspace (Edition 2024, MSRV 1.98.0)"]
        SAFE["Safe crates: #![forbid(unsafe_code)] - aegis-mcpd, CaMeL Tainted&lt;T&gt;, Merkle recorder, ICES worker, ValidationRunner, Appliance launcher"]
        FFI["Narrow unsafe FFI crates: Win WESP/WFP, macOS staticlib bridge, Linux Landlock/seccomp"]
        CRYPTO["rustls v0.23.48 + aws-lc-rs v1.19.0 (AWS-LC-FIPS v4.0 #5595 / #5596)"]
        TUF["tough (Rust TUF client, wire-compatible with go-tuf)"]
    end

    subgraph POLY["Bounded Polyglot Edges"]
        SW["Swift thin shell: macOS SysExt / NEFilterDataProvider / ESF"]
        TS["TypeScript: Manifest V3 browser ext + Progressive UI (+ optional Rust WASM)"]
        EBPF["Linux eBPF: reuse Cilium Tetragon; custom hooks via aya 0.16.0 only"]
        GLUE["Control-plane cloud glue: Rust (or Go tradeoff for K8s/SPIRE plugins)"]
        PY["Python (STRICTLY OFFLINE): evals & tools/tco_calculator.py"]
    end

    SW -->|"C ABI -> Rust staticlib"| FFI
    TS -.->|"Optional WASM / HTTPS"| SAFE
    EBPF -->|"Ringbuf / gRPC"| SAFE
    GLUE --> SAFE
    FFI --> SAFE
    SAFE --> CRYPTO
    SAFE --> TUF
```

### 1. Rust-first core components (`Edition 2024`, MSRV `1.98.0`)

The pinned Minimum Supported Rust Version (**`1.98.0`**) is driven by two core dependencies: **`aya 0.16.0`** (custom Linux eBPF loader/programs) and **`mail-parser 1.0.4`** (RFC 5322/MIME email parsing in [ADR 0010](0010-ices-tee-snapshots-schemas-and-nts.md)).

Core components implemented in Rust:

- **Endpoint sensor daemon** (user-mode Windows `WESP`/`WFP`/`ETW`, macOS `ESF` core engine, Linux telemetry collector).
- **`aegis-mcpd` cross-OS local `stdio` MCP broker** ([ADR 0003](0003-mcp-and-camel-security.md)) alongside upstream Rust **`Agentgateway`**.
- **Edge hardware watchdog & bootstrap daemon** (Layer 2 pre-insertion checks, `FDO` onboarding, Tier 2A LED state machine).
- **`Firecracker` `ValidationRunner` supervisor** ([ADR 0004](0004-continuous-autonomous-validation.md)), sharing Rust toolchain alignment with `firecracker-microvm/firecracker`.
- **`CaMeL` dual-LLM triage runtime** — enforces taint tracking at **compile time** via an opaque wrapper `pub struct Tainted<T>(T);` exposing no `Deref`/`Display`/`AsRef<str>` into tool-routing or shell-argument APIs. Eliminates `.pth`/PyPI runtime supply-chain risk (`litellm 1.82.8`).
- **Merkle AI agent flight recorder** (`RFC 8785` JCS + `RFC 9162` `0x00`/`0x01` + detached `signature_set`, matching [merkle-flight-recorder-entry.schema.json](../schemas/merkle-flight-recorder-entry.schema.json)).
- **Single-Box Appliance launcher** embedding **`DuckDB`**, `Parquet` ring management, and **`SQLite`** ([ADR 0007](0007-operator-experience-and-packaging.md)).
- **TUF update verifier:** Use **`awslabs/tough`** (`MIT OR Apache-2.0`) inside Rust agents to verify signed, anti-rollback update repositories published by **`theupdateframework/go-tuf`** (`Apache-2.0`) — both implement The Update Framework specification wire format cleanly.
- **`unsafe` isolation rule:** Every business-logic, parser, policy, and cryptography-consumer crate carries **`#![forbid(unsafe_code)]`**. OS syscall / C-ABI `unsafe` blocks are quarantined into small, explicitly audited `*-sys` / `*-ffi` wrapper crates with `// SAFETY:` invariants reviewed on every PR.

### 2. Bounded polyglot edges (do not rewrite working ecosystems)

| Edge surface | Language / runtime | Boundary rule |
| :--- | :--- | :--- |
| **macOS System Extension** | Thin **`Swift`** shell | Required cleanly for Apple `SystemExtensions`, `NEFilterDataProvider`, and notarized `ESF` lifecycle hooks; delegates parsing, policy, and telemetry immediately across a narrow C ABI into a compiled Rust `staticlib`. |
| **Browser extension & console UI** | **`TypeScript`** (+ optional `Rust -> WASM`) | Manifest V3 extension DOM guard and the three [ADR 0007](0007-operator-experience-and-packaging.md) progressive UI views; share deterministic sanitization or schema validation via optional `Rust -> WASM`. |
| **Linux kernel eBPF** | Existing **`Cilium Tetragon`** + **`aya 0.16.0`** | **Reuse `Tetragon`** for baseline process/socket/file runtime monitoring rather than rebuilding an eBPF engine; author custom hooks (`aegis-mcpd` `bprm_check_security` LSM, specialized uprobes) in Rust using **`aya 0.16.0`** only. |
| **Control-plane cloud glue** | **Rust** *(with `Go` tradeoff)* | Prefer Rust for core services and `Temporal` workers (`temporalio/sdk-rust v1.3.0`). Thin **`Go`** plugins are acceptable strictly where upstream ecosystems mandate Go SDKs (for example `SPIRE` `NodeAttestor` plugins or `intel/trustauthority-client-for-go` in [ADR 0010](0010-ices-tee-snapshots-schemas-and-nts.md), trading a second build toolchain for zero FFI churn). |
| **Offline analytics & evals** | **`Python`** *(strictly offline)* | Permitted **exclusively** for offline prompt/model eval harnesses and standalone tooling such as [tools/tco_calculator.py](../../tools/tco_calculator.py). Prohibited in production endpoint agents, gateways, or inline data-plane daemons. |

### 3. Verified `AWS-LC-FIPS` CMVP module matrix (`csrc.nist.gov` + `FIPS.md`)

AegisMesh v2 builds TLS (`rustls v0.23.48`) and cryptographic primitives on **`aws/aws-lc-rs v1.19.0`** wrapping **`aws/aws-lc`** (`aws-lc-fips-sys v0.14.4`; `v0.14.5` on `main`):

| Module release | CMVP certificate(s) | Linking mode | Validation window | PQC algorithm coverage | Role in AegisMesh v2 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `AWS-LC-FIPS` (NetOS) | `#5146` | NetOS | `2026-01-26` .. `2031-01-25` | Classical only | Reference only (non-target OS). |
| `AWS-LC-FIPS v2.0` | `#5429`, `#4816` | Dynamic / static | Historical v2 line | Classical only | Superseded; do not select for new PQC builds. |
| `AWS-LC-FIPS v3.1` | `#5298` (dynamic) / `#5314` (static) | Dynamic / static | `2026-06-03`/`05` .. `2031-06-02`/`04` | **`ML-KEM` only** (`FIPS 203`) | Legacy transition fallback if `ML-DSA` is not required. |
| **`AWS-LC-FIPS v4.0`** *(target)* | **`#5595` (dynamic) / `#5596` (static)** | Dynamic / static | **`2026-11-19` .. `2031-11-18`** | **`ML-KEM` (`FIPS 203`) + `ML-DSA` (`FIPS 204`)** *(no `SLH-DSA`)* | **Approved federal FIPS 140-3 baseline.** |
| `AWS-LC 5` | In CMVP review | Pending | Pending | Pending | Track; **never** claim validated prior to issuance. |

- **SP 800-90B entropy certificates:** Jitter entropy sources validated under **`#E77`** and **`#E280`**.
- **Critical OS platform boundaries (never misstate FIPS coverage):**
  - **Static `#5596`:** **Linux only.**
  - **Dynamic `#5595`:** **Linux + Windows** (**no Windows Debug builds** — release CRT/linking only).
  - **macOS:** **No `AWS-LC-FIPS` validation.** macOS endpoints rely on Apple CoreCrypto OS services where validated, or run non-FIPS development/commercial `aws-lc-sys` (`v0.48.0`) builds — **never claim `AWS-LC-FIPS` validation on macOS**.
- **Build & API integration rules for federal profile (`--features fips`):**
  1. When linking pre-installed system artifacts via `AWS_LC_FIPS_SYS_SYSTEM_DIR` and `AWS_LC_FIPS_SYS_USE_SYSTEM` (or non-FIPS `AWS_LC_SYS_*`), note `aws-lc-sys` (`v0.48.0`) enforces pre-installed **`AWS-LC` C library `>= 4.2.0`** (`MINIMUM_AWS_LC_VERSION = "4.2.0"` in `aws/aws-lc-rs/builder/system_library.rs:521`) and `aws-lc-fips-sys` enforces **FIPS module version `>= 4`** (`MINIMUM_FIPS_VERSION = 4`, `fips-2025-09-12-lts`). **Before cutting any federal build, verify the exact source commit revision and compiler flags against NIST Security Policy `140sp5595.pdf` / `140sp5596.pdf` Section 11.1.**
  2. Use **`from_seed`** key construction for FIPS-compliant `ML-DSA` keypairs.
  3. Do **not** call `parsed_verify_digest_sig` for `ML-DSA` in FIPS mode — it returns `Unspecified` (use pure or pre-hash **`FIPS 204`** verification APIs only).
  4. Document and SHA-pin **`Go`** and **`Perl`** build-time host dependencies required by the `AWS-LC-FIPS` delocator / assembly pipeline inside ephemeral CI containers ([ADR 0006](0006-cicd-supply-chain-and-ai-spm.md)).
  5. Note **`SLH-DSA` (`FIPS 205`)** is **not** inside `AWS-LC-FIPS v4.0`; until a future CMVP module validates `SLH-DSA`, periodic archive re-sealing uses dual signatures pairing FIPS-validated `ML-DSA-65` with external/non-FIPS `SLH-DSA-*-s` witness signatures clearly labeled in `signature_set`.

### 4. Cargo supply-chain, license, and build CI gates

Every Rust build pipeline enforces four mandatory gates:

1. **Deterministic lockfile builds:** Commit `Cargo.lock` for all workspace binaries and always build/test/release with **`--locked`**. Accelerate reproducible rebuilds across ephemeral runners with **`mozilla/sccache`** (`Apache-2.0`).
2. **`cargo-deny 0.22.3` (`EmbarkStudios/cargo-deny`, `MIT OR Apache-2.0`):** Gate advisories, duplicate crate versions, unauthorized registries, and licenses against [ADR 0001](0001-licensing-boundary.md):
   - Allow `Apache-2.0`, `BSD-2-Clause`, `BSD-3-Clause`, `MIT`, `MPL-2.0`, **`ISC`**, **`MIT-0`**, and **`OpenSSL`** (specifically preserving OpenSSL/SSLeay attribution notices required by `aws-lc-fips-sys`).
   - Add explicit `[[licenses.clarify]]` blocks pointing to **`path = "LICENSE.txt"`** (matching `[workspace.package] license-file = "LICENSE.txt"` in `temporalio/sdk-rust v1.3.0`; root `LICENSE` without `.txt` does not exist) with the exact **`u32` hex hash (`0x........`)** emitted by `cargo deny check licenses` for **all 9 published `temporalio-*` crates** (`temporalio-aws-s3driver`, `temporalio-client`, `temporalio-common`, `temporalio-common-wasm`, `temporalio-macros`, `temporalio-protos`, `temporalio-sdk`, `temporalio-sdk-core`, `temporalio-workflow`), which report `license = "non-standard"` in crates.io metadata despite `MIT` root licensing. Reference template (`deny.toml`, planned for Track B):

```toml
[licenses]
allow = ["Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "ISC", "MIT", "MIT-0", "MPL-2.0", "OpenSSL"]

# Repeat for all 9 published temporalio-* crates in temporalio/sdk-rust v1.3.0:
# temporalio-aws-s3driver, temporalio-client, temporalio-common, temporalio-common-wasm,
# temporalio-macros, temporalio-protos, temporalio-sdk, temporalio-sdk-core, temporalio-workflow.
# Replace 0x00000000 with the exact u32 hash printed by `cargo deny check licenses`.
[[licenses.clarify]]
name = "temporalio-sdk"
expression = "MIT"
license-files = [{ path = "LICENSE.txt", hash = 0x00000000 }]
```

3. **`cargo-vet v0.10.4` (`mozilla/cargo-vet`, `MIT OR Apache-2.0`) — CRITICAL install rule:**
   - **Install the SHA-256 checksum-verified `v0.10.4` binary directly from GitHub Releases — NEVER run `cargo install cargo-vet`**, because `crates.io` `0.10.3` lacks security fix **`#708`** preventing git-credential leaks into CI logs.
   - Require first-party or imported trusted organization audits (`safe-to-deploy` for production crates, `safe-to-run` for build/dev tools) before merging third-party crate updates.
4. **No runtime dynamic code loading:** Pair `Cargo.lock --locked` with [ADR 0001](0001-licensing-boundary.md)'s `DuckDB` rule (`allow_community_extensions = false`, `autoinstall_known_extensions = false`) and [ADR 0006](0006-cicd-supply-chain-and-ai-spm.md)'s ephemeral eBPF-monitored CI runners (`Tetragon` / `Harden-Runner`).

## Consequences

- **Positive:** Eliminates entire classes of memory-corruption bugs across hostile parsers and removes Python `.pth` runtime supply-chain risk from production sensors and `CaMeL`.
- **Positive:** Compile-time `struct Tainted<T>(T)` turns [ADR 0003](0003-mcp-and-camel-security.md)'s `CaMeL` information-flow invariant from a convention into a compiler-checked guarantee.
- **Positive:** Gives federal deployments a genuine, NIST-verified `FIPS 140-3` + `ML-KEM` + `ML-DSA` baseline (`#5595`/`#5596`) without hiding macOS or `SLH-DSA` gaps.
- **Negative:** Rust + `AWS-LC-FIPS` builds (`Go` + `Perl` delocator deps, `1.98.0` toolchain, cross-compiling `staticlib` for Swift macOS SysExt) have heavier initial CI build times than pure Go or Python; mitigated via `sccache` and pre-built validated FIPS system artifacts.
- **Negative:** Maintaining `cargo-vet` audits and `[[licenses.clarify]]` hashes for `temporalio-*` crates adds ongoing dependency-bump review discipline.
