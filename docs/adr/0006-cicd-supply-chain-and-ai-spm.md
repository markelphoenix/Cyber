# ADR 0006: CI/CD runtime supply chain, NHI, OAuth/MSP blast radius, and customer AI-SPM

- **Status:** Accepted
- **Date:** 2026-12-05
- **Audience:** AppSec, platform/DevSecOps engineering, IAM leads, AI security engineering
- **Mode:** Architecture Decision Record (Explanation and Reference)
- **Closes gaps:** `G-02` (`P0`), `G-13` (`P0`), `G-06` (`P1`), `G-07` (`P1`), `G-09` (`P1`), `G-10` K8s (`P1`), `G-03` CLM (`P0`) — see [rca-artex-missed-gap.md](../rca-artex-missed-gap.md)

## Context

Between August 2025 and October 2026, four real-world intrusion waves bypassed traditional endpoint EDR and perimeter IPS entirely by abusing **CI/CD build runners, non-human identities (NHIs), pre-authorized SaaS OAuth tokens, and multi-tenant MSP/backup vendor integrations** — while rapid enterprise LLM adoption exposed customer AI pipelines, models, and MCP servers to supply-chain and prompt-layer attacks:

1. **March 2026 CI/CD & package supply-chain wave (two distinct threat clusters — do not conflate attribution):**
   - **`TeamPCP` supply-chain campaign:** On **March 19, 2026**, compromised the **`Trivy`** scanner ecosystem (**`CVE-2026-33634`**), cascading into the **March 24, 2026** compromise of **`litellm` on PyPI** — poisoned versions **`1.82.7`** (backdoored `proxy_server.py`) and **`1.82.8`** (auto-executing `litellm_init.pth` payload). The poisoned wheels remained live on PyPI for roughly **40 minutes** (pinned official Docker images were largely unaffected). Distinct **`Shai-Hulud`** npm credential-harvesting worms similarly abused automated install hooks (`postinstall`) and over-scoped CI tokens.
   - **DPRK `UNC1069` / `NICKEL GLADSTONE` campaign:** On **March 31, 2026**, independently hijacked **`Axios` on npm** (`1.14.1` and `0.30.4`), introducing a malicious `plain-crypto-js` dependency to drop cross-platform RAT payloads.
   - **Separately (`LiteLLM` MCP vulnerability):** **`CVE-2026-30623`** exposed a critical remote code execution flaw via `LiteLLM`'s MCP `stdio` server configuration (patched in `v1.83.6-nightly` / **`v1.83.7-stable`**).
2. **Authorized MSP / RMM and multi-tenant backup app compromise (`G-13`):** In **October 2026**, **`Storm-0940`** paired with **`ARTEX`** tooling against **`ConnectWise Cloud Backup`**, executing **`~2,900` sign-in attempts/minute** and abusing non-interactive Microsoft Graph access across **`> 2,250` downstream M365 tenants**, achieving privileged access in **under 3 hours**. Because MSP/backup integrations hold legitimate, pre-approved administrative consent, legacy user-anomaly baselines missed them.
3. **Pre-authorized SaaS OAuth & device-code abuse (`G-06`):** **`UNC6395`** abused stolen **`Salesloft Drift`** OAuth tokens in **August 2025** impacting **`> 700` organizations**; **`Gainsight`**-linked OAuth integrations suffered follow-on abuse in **November 2025**; **`UNC6040`** combined voice phishing (vishing) with malicious/rogue **Salesforce Data Loader** connected-app consents; and **2026 Entra ID device-code phishing** repeatedly bypassed phishing-resistant MFA on unmanaged browsers.
4. **Legacy identity debt & customer AI/MCP sprawl (`G-07`, `G-09`):** Hybrid enterprises still harbor `AD` Tier-0 privilege paths and legacy `NTLM` authentication while simultaneously deploying untrusted model artifacts, RAG stores with weak document ACLs, unpinned MCP tools (`CVE-2025-6514`, `CVE-2025-49596`, `CVE-2025-58444`, `CVE-2026-30623`), and exposed LLM API keys vulnerable to LLM-jacking.

## Decision

AegisMesh v2 closes these identity, build-time, and AI-pipeline blind spots using license-clean core controls and optional adapters.

```mermaid
flowchart TB
    subgraph CICD["CI/CD & K8s Admission Boundary"]
        RUN["Ephemeral CI runner (no static keys)"]
        EBPF["Runtime eBPF egress/FIM (Tetragon / Harden-Runner)"]
        PIN["SHA-pinned Actions + cooldown + block .pth/postinstall"]
        SEC["Secret scanning (Kingfisher / Gitleaks CLI) + OpenBao"]
        K8S["K8s admission (Kyverno + Syft + Grype)"]
    end

    subgraph ID["Identity, OAuth & MSP Blast-Radius Controls"]
        MSP["Separate MSP/RMM/backup baseline + GDAP + per-tenant apps"]
        OAUTH["Block device-code flow + WebAuthn L3 app consent"]
        PURGE["1-click connected-app token purge (Temporal)"]
        AD["AD Tier-0 & NTLM 3-phase removal (BloodHound CE)"]
        CLM["Automated CLM (cert-manager / ACME for SC-081v3)"]
    end

    subgraph AISPM["Customer AI-SPM & Model Hygiene"]
        SCAN["Model artifact scan (ModelScan)"]
        RT["Red-team / eval (Garak, microsoft/PyRIT, Promptfoo)"]
        RAG["RAG document-level ACLs + LLM-jacking spend alerts"]
    end

    PIN --> RUN
    EBPF --- RUN
    RUN --> SEC
    SEC --> K8S
    MSP --> PURGE
    OAUTH --> PURGE
    AD -.->|"Tier-0 path exposure"| MSP
    CLM -.->|"ACME TLS rotation"| K8S
    SCAN --> K8S
    RT --> RAG
```

### 1. CI/CD runtime security and package-poisoning defenses (`G-02`, P0)

Static SBOM generation (`Syft`) and vulnerability matching (`Grype`) alone did not stop the 40-minute `litellm` PyPI window or `Trivy` `CVE-2026-33634`. Harden build pipelines with five runtime gates:

1. **Ephemeral, single-job runners with eBPF egress and FIM:** Execute every CI build on fresh, ephemeral VMs/containers destroyed after each job. Attach **`cilium/tetragon`** (`Apache-2.0`) or **`step-security/harden-runner`** (`Apache-2.0`) to enforce DNS/IP egress allowlists (blocking unexpected exfiltration beacons triggered by poisoned scanners or build steps) and file-integrity monitoring on source, credentials, and build outputs.
2. **Full-SHA action and image pinning:** Pin every GitHub Action and container base image to an immutable full 40-character commit SHA or `sha256:` OCI digest (never mutable floating tags like `@v1` or `:latest`, which failed in `CVE-2026-33634`).
3. **Install-hook lockdown and package cooldown:** Reject automatic execution of `.pth` startup files (blocking `litellm_init.pth`-style vectors) and npm `postinstall`/`preinstall` scripts in default CI profiles (`--ignore-scripts` unless explicitly allowlisted). Enforce a **release cooldown window** (for example `48` to `72` hours for non-security dependency bumps) via internal artifact mirror proxies so 40-minute PyPI/npm compromises expire before automated ingestion.
4. **Minimum safe `LiteLLM` floor (when adopted as optional router):** Require **`LiteLLM >= v1.84.0`** (latest verified stable: **`v1.112.2`**, past `CVE-2026-30623` fixed in `v1.83.6-nightly` / **`v1.83.7-stable`**, and past poisoned PyPI `1.82.7`/`1.82.8`), verify container/wheel digests, disable dynamic MCP `stdio` server creation unless routed through `aegis-mcpd`, and audit the **`litellm/enterprise/LICENSE.md`** commercial carve-out ([ADR 0001](0001-licensing-boundary.md)).
5. **Short-lived secrets and license-clean scanning:** Issue build credentials exclusively via OIDC federation and **`openbao/openbao`** (`MPL-2.0`) dynamic leases — zero static PyPI/npm/cloud tokens in CI environment variables. Run pre-commit and CI secret scanning using **`mongodb/kingfisher`** (`Apache-2.0`) or **`gitleaks/gitleaks` CLI** (`MIT`; note `gitleaks-action` uses a proprietary EULA — invoke the CLI directly in commercial pipelines). Exclude **`trufflesecurity/trufflehog`** (`AGPL-3.0`) from commercial core builds ([ADR 0001](0001-licensing-boundary.md)).

### 2. `OWASP NHI Top 10` (`NHI1`–`NHI10`) mapping (`G-02`, P0)

| OWASP NHI ID | Risk category | Primary AegisMesh v2 control |
| :--- | :--- | :--- |
| **`NHI1:2025`** | Improper offboarding | Automated `SCIM`/IGA owner linkage; revoke orphaned service accounts, app registrations, and `SPIFFE` entries when owning employee or repo decommissions. |
| **`NHI2:2025`** | Secret leakage | `Kingfisher` / `Gitleaks` CLI scanning in CI + `Vector` VRL token redaction before log/LLM egress + `aegis-mcpd` `env` scrubbing. |
| **`NHI3:2025`** | Vulnerable third-party NHI | Tiered audit of vendor OAuth apps (`Salesloft`/`Gainsight`-class) and multi-tenant MSP/backup apps (`ConnectWise`-class); per-tenant app registrations. |
| **`NHI4:2025`** | Insecure authentication | Replace shared passwords/basic auth and `NTLM` with `SPIFFE` mTLS SVIDs, OIDC workload identity, `RFC 9449` DPoP, and certificate-bound client auth. |
| **`NHI5:2025`** | Overprivileged NHI | Continuous CIEM/OAuth scope review, `WIMSE draft-asor` monotonic attenuation, GDAP least-privilege time-bound roles. |
| **`NHI6:2025`** | Insecure cloud deployment config | `Kyverno` admission gates, host-enforced IMDS blocks (`ADR 0004`), default-deny cross-account IAM trust policies. |
| **`NHI7:2025`** | Long-lived secrets | `OpenBao` dynamic secrets, `<= 5 min` delegated agent tokens, `cert-manager` ACME rotation aligned to `CA/B SC-081v3`. |
| **`NHI8:2025`** | Environment isolation | Distinct `SPIFFE` trust domains for `dev`, `staging`, `prod`, and `ot-critical`; forbid non-prod CI runners holding prod deploy roles. |
| **`NHI9:2025`** | NHI reuse | Unique `SPIFFE` SVIDs and scoped API credentials per workload and per `ValidationJob` run (eliminating shared-credential cascades). |
| **`NHI10:2025`** | Human use of NHI | Block interactive sign-ins for service principals; require individual `WebAuthn L3 (BE=0)` passkeys for admin actions and break-glass quorum. |

### 3. Authorized MSP, RMM, and multi-tenant backup app blast radius (`G-13`, P0)

To contain `Storm-0940` + `ARTEX` / `ConnectWise Cloud Backup`-class compromises (`~2,900` sign-in attempts/min, `> 2,250` tenants, `< 3h` privileged access):

- **Separate high-scrutiny baseline:** Place every authorized MSP, RMM, and SaaS backup application principal into a dedicated Plane 5 **Tier-0 vendor-principal cohort**. Never allowlist vendor backup apps out of anomaly scoring or brute-force/velocity thresholds.
- **Granular Delegated Admin Privileges (GDAP) and per-tenant isolation:** Replace standing global-admin partner relationships with time-bound, least-privilege **GDAP** roles. Require **dedicated per-tenant app registrations** and distinct Key Vault / signing certificates so one compromised backup control plane or shared secret cannot pivot laterally across downstream tenants.
- **Non-interactive Graph & Key Vault loop detection:** Monitor `OCSF 3002` (Authentication) and `4002` (HTTP/API) streams for:
  - High-velocity non-interactive token bursts (`> 100` attempts/min per principal/ASN or multi-tenant sweep signatures).
  - Sudden enumeration across Key Vault secret reads, Microsoft Graph `Directory.ReadWrite.All`, `Mail.Read`, or SharePoint bulk export loops outside backup maintenance windows.
  - Unexpected source ASN/egress changes on vendor app principals (pin Conditional Access Workload Identity IP ranges where supported).
- **Automated `Temporal` kill-switch playbook:** On sustained anomaly + deterministic indicator breach, automatically disable the partner app's service principal sign-in, revoke active Graph refresh tokens, and page dual-party approvers (preserving immutable WORM backups in an **isolated cloud account** unreachable by the compromised backup app).

### 4. Pre-authorized SaaS OAuth abuse controls (`G-06`, P1)

Hardening against `Salesloft Drift` (`UNC6395`, `> 700` orgs), `Gainsight`, `UNC6040` (vishing + rogue Data Loader), and Entra device-code phishing:

1. **Block OAuth 2.0 device-code flow by default** across Entra ID and Okta Conditional Access policies (grant narrow, time-bound exclusions only for attested conference-room/IoT devices).
2. **Disable end-user self-consent for third-party OAuth apps.** Require administrator approval signed with **`WebAuthn Level 3` (`BE=0`)** passkeys for any new connected app, high-privilege scope (`offline_access`, `Mail.*`, `Files.*`, `api`), or desktop ETL client (such as Salesforce Data Loader).
3. **API row-volume and query baselines:** Track `SOQL` query fan-out, Salesforce bulk API exports, Microsoft Graph delta queries, and Google Workspace Drive downloads per connected app principal; trigger Tier-A throttling or token suspension on `> 3-sigma` row-volume spikes or off-hours bulk sweeps (matching `UNC6395` / `UNC6040` staging).
4. **1-click connected-app token purge:** Ship a durable `Temporal` revocation workflow per integrated SaaS platform (Salesforce, M365, Google Workspace, Slack, GitHub) that revokes **all** issued OAuth access and refresh tokens for a specified `client_id` within seconds, paired with `OpenID SSF/CAEP` signal emission.

### 5. Legacy identity modernization and AD Tier-0 (`G-07`, P1)

Enterprises running hybrid Active Directory cannot jump directly to passwordless zero trust without closing legacy downgrade paths:

- **AD Tier-0 attack-path mapping (Adapter):** Run **`SpecterOps/BloodHound` CE** (`Apache-2.0`) on scheduled read-only sweeps to detect unintended Tier-0 delegation, ADCS misconfigurations (`ESC1`–`ESC15`), Kerberoastable service accounts, and ACL escalation paths bridging cloud sync identities to on-prem domain controllers.
- **Microsoft 3-phase `NTLM` removal readiness:** Track Microsoft's three-phase `NTLM` deprecation path (Phase 1: visibility/auditing; Phase 2: `IAKerb` and **Local KDC** fallback adoption; Phase 3: default disable with explicit exception lists). Ingest Windows NTLM operational telemetry — specifically **Event IDs `4020–4033`** (alongside legacy `8001–8004`) — into Plane 4 `OCSF 3002` to inventory every remaining NTLM caller before flipping domain-wide deny policies.
- **SCIM / IGA lifecycle parity:** Connect HRIS-driven `SCIM` offboarding hooks directly to the Plane 2 Revocation Adapter so terminated employees and contractors lose active cloud sessions, `AD` Kerberos TGTs, and owned NHI tokens simultaneously.

### 6. Customer AI-SPM and verified MCP vulnerability hygiene (`G-09`, P1)

Distinct from securing AegisMesh's own Tier-B SOC triage ([ADR 0003](0003-mcp-and-camel-security.md)), Plane 3 and Plane 6 expose optional adapters to inventory and harden **customer-built** AI applications, aligned with **`MITRE ATLAS`** and the **`OWASP MCP Top 10`**:

| AI-SPM domain | Recommended permissive tool / mechanism | License | Key operational note |
| :--- | :--- | :--- | :--- |
| **Model artifact scanning** | **`protectai/modelscan`** | `Apache-2.0` | Detects unsafe serialization (`pickle`, Keras `Lambda`, PyTorch) before models enter registries or `vLLM` clusters. Prefer `safetensors`. |
| **LLM vulnerability probing** | **`NVIDIA/garak`** | `Apache-2.0` | Automated probe library for jailbreaks, leakage, hallucination, and encoding attacks in staging CI. |
| **Multi-turn AI red-teaming** | **`microsoft/PyRIT`** | `MIT` | Canonical active repo *(do **not** reference `Azure/PyRIT`, which is **`archived: true`**)*. Run inside isolated validation runners. |
| **Prompt/regression evals** | **`promptfoo/promptfoo`** | `MIT` | CI gate for prompt-injection and policy regression suites *(note: OpenAI acquisition announced March 9, 2026; monitor upstream governance and pin releases)*. |
| **RAG authorization** | Document-level ACL enforcement | Core pattern | Propagate caller identity (`sub` + group claims) into vector-store filters at query time; forbid shared service-account RAG reads that leak cross-department documents. |
| **LLM-jacking spend alerts** | `Agentgateway` token quotas + billing anomaly rules | Core pattern | Detect stolen cloud/LLM API keys (Bedrock, Vertex, Azure OpenAI, Anthropic, OpenAI) via per-principal token velocity caps, region drift, and unexpected high-cost model invocations. |

**Verified MCP ecosystem CVEs enforced as baseline version-floor checks in CI and host inventory (`osquery` / `Syft`):**

- **`CVE-2025-6514`** (`GHSA-6xpm-ggf7-wc3p`, critical) — `mcp-remote` OS command injection via untrusted MCP server OAuth response; require **`mcp-remote >= 0.1.16`**.
- **`CVE-2025-49596`** (`GHSA-7f8r-222p-6f5g`, critical) — Anthropic MCP Inspector missing auth between client and proxy leading to RCE; require patched builds (`>= 0.14.1`, superseded by `>= 0.16.6`).
- **`CVE-2025-58444`** (`GHSA-g9hg-qhmf-q45m`, high) — Anthropic MCP Inspector XSS-to-RCE chain when connecting to untrusted remote MCP servers; require **`>= 0.16.6`**.
- **`CVE-2026-30623`** (`GHSA-gw7c-8jfv-4mj2`, critical) — `LiteLLM` MCP `stdio` server config RCE; fixed in `v1.83.6-nightly` / **`v1.83.7-stable`** (AegisMesh floor: **`>= v1.84.0`**).

### 7. Kubernetes admission and automated certificate lifecycle (`G-10` K8s, `G-03` CLM)

- **Kubernetes admission and SBOM gates (Adapter):** Enforce `Sigstore` signature verification, non-root execution, read-only rootfs, and disallow privileged hostPath mounts using **`kyverno/kyverno`** (`Apache-2.0`). Generate CycloneDX/SPDX SBOMs with **`anchore/syft`** (`Apache-2.0`) and gate reachable KEV/critical CVEs with **`anchore/grype`** (`Apache-2.0`).
- **Automated Certificate Lifecycle Management (CLM):** To satisfy **CA/B Forum `SC-081v3`** (`200d` max TLS lifetime effective March 15, 2026 -> `100d` March 15, 2027 -> **`47d` + `10d` DCV reuse** March 15, 2029; see [compliance-mapping.md](../compliance-mapping.md)), automate public and internal X.509 issuance via **`cert-manager/cert-manager`** (`Apache-2.0`) and ACME/ARI (`RFC 9773` renewal info) paired with `SPIRE` for workload mTLS. Eliminate manual spreadsheet certificate tracking across customer-facing edges.

## Consequences

- **Positive:** Addresses the exact 2025–2026 intrusion paths that evade EDR and IPS (poisoned build pipelines, stolen SaaS OAuth tokens, compromised MSP backup apps, device-code phishing, and unpinned MCP tooling) without overlapping with commercial CNAPP bloat.
- **Positive:** Preserves strict license cleanliness (`Apache-2.0`, `MIT`, `MPL-2.0`) while flagging `gitleaks-action`'s proprietary EULA, `LiteLLM`'s `enterprise/` carve-out, `trufflehog`'s `AGPL-3.0`, and `Azure/PyRIT`'s archive status.
- **Positive:** Prepares TLS estates early for CA/B `SC-081v3`'s 47-day certificate ceiling before manual renewals collapse operationally.
- **Negative:** Enforcing package release cooldowns (`48–72 h`) and blocking `postinstall` / `.pth` hooks requires an explicit emergency fast-track override (signed by AppSec) when shipping urgent zero-day dependency patches.
- **Negative:** Strict non-interactive Graph velocity rules on MSP/backup apps require initial tuning during legitimate full-tenant seed backups to prevent false-positive revocation during onboarding.
