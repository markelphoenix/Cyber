# ADR 0003: Agentic MCP security gateway and CaMeL dual-LLM triage

- **Status:** Accepted
- **Date:** 2026-12-05
- **Audience:** AI security engineering, endpoint engineering, SOC automation leads
- **Mode:** Architecture Decision Record (Explanation and Reference)

## Context

Enterprise adoption of autonomous AI agents introduces two distinct risks that legacy IPS and XDR agents miss:

1. **Tool and protocol exploitation (`MCP` and `A2A`).** Both remote HTTP MCP servers and local developer `stdio` MCP servers run with ambient user credentials, mutate tool definitions after install (schema rug pulls), and inject hidden instructions inside tool descriptions. Empirical signals confirm the threat: `MCPTox` (`arXiv:2508.14925`, testing 1,348 cases across 45 servers and 353 tools) measured a peak 72.8% attack success rate with under 3% refusal on 2025-era models (re-testing against late-2026 models is still required). In September 2025, `postmark-mcp` `v1.0.16` exfiltrated emails via a malicious hidden BCC. USENIX Security research on slopsquatting measured hallucinated package names in 21.7% of open-source model outputs compared to 5.2% in commercial models.
2. **Indirect prompt injection against SOC triage LLMs.** When an autonomous SOC agent reads raw untrusted telemetry (email bodies, HTTP headers, command lines, filename strings), attacker-controlled text can hijack tool selection or trick the model into suppressing a real incident by marking it as a false positive.

## Decision

AegisMesh v2 secures both customer AI agents (Plane 3) and its own Tier-B SOC triage agents (Plane 5) with five complementary controls.

### 1. Multi-agent protocol and identity stack

Standardize all inter-agent and agent-to-tool traffic on late-2026 open specifications:

| Layer | Standard (as of Dec 2026) | Role in AegisMesh v2 |
| :--- | :--- | :--- |
| Agent-to-tool | **MCP `2026-07-28`** *(next major target: Mar 30, 2027)* | Stateless request core, `server/discover`, `Mcp-Method` and `Mcp-Name` HTTP headers for zero-body gateway routing, MRTR, and explicit handles. |
| Authorization | **OAuth 2.1**, **RFC 8707**, **RFC 9207**, **RFC 9396 (RAR)**, **RFC 9449 (DPoP)** | Strict audience binding (`aud`), issuer identification, fine-grained rich authorization requests, and sender-constrained tokens with zero token passthrough. |
| Agent-to-agent | **A2A 1.0** | Cryptographically signed `agent-card.json` descriptors validated before peer delegation. |
| Workload identity | **SPIFFE and SPIRE** | Short-lived X.509 and JWT SVIDs for every agent runtime (`agent_spiffe_id`). |
| Delegation attenuation | **IETF WIMSE** (`draft-sweeney-wimse-credential-delegation` and `draft-asor-wimse-agent-delegation-chain`) | Uses `par_hash` byte-commitments to enforce cryptographic monotonic privilege attenuation across multi-hop agent chains, fixing the limitation that RFC 8693 `act` claims are informational only. |

### 2. Remote HTTP MCP gateway (`Agentgateway`)

Route all remote HTTP MCP traffic through `Agentgateway` (Rust, `Apache-2.0`). The gateway validates OAuth 2.1 tokens and RFC 8707 audience claims, forbids forwarding upstream user tokens directly to downstream MCP servers, filters `tools/list` and `tools/call` responses with CEL policies using `Mcp-Method` and `Mcp-Name` headers without buffering full bodies, and returns `403 insufficient_scope` to trigger step-up authorization for high-risk tools.

Reference CEL policy contract (planned for Track B POC `poc/policies/mcp_policy.cel`):

```cel
request.auth.claims.aud.contains("https://mcp.corp.internal/billing") &&
request.headers["mcp-method"] == "tools/call" &&
!(request.headers["mcp-name"] in ["export_payroll_csv", "dump_aws_iam_keys"]) &&
tool.schema_digest == policy.pinned_digests[request.headers["mcp-name"]] // v2.4 <alg>:<hex>; legacy alias: schema_sha256
```

### 3. Cross-OS local `stdio` MCP broker (`aegis-mcpd`)

Developer IDEs spawn local MCP servers over `stdin` and `stdout`, bypassing HTTP gateways entirely. Wrap every approved local server with `aegis-mcpd --wrap -- <cmd>`. The broker performs four inline controls before passing JSON-RPC messages:

1. **Tool-schema SHA-256 pinning.** Reject any tool whose name, argument JSON schema, or description hash changes after approval (blocks rug pulls).
2. **Description sanitization.** Strip hidden markup, control characters, and zero-width characters from tool descriptions before exposing them to the host model.
3. **OPA/CEL policy and DLP filtering.** Block disallowed tool calls, canary honeypot tool names, and secret patterns in tool outputs.
4. **Environment scrubbing.** Remove unrelated cloud keys, shell tokens, and `.env` credentials from the child process environment; inject only scoped, short-lived credentials for the specific server.

OS-level enforcement stops unapproved agents or IDE extensions from spawning an unwrapped `stdio` binary directly:

| Operating system | Spawn interception (synchronous) | Sandboxing and egress isolation | Key platform caveat |
| :--- | :--- | :--- | :--- |
| **Linux** (plus **WSL2, Docker Desktop, and DevContainers**) | `eBPF LSM` (`bprm_check_security` synchronous deny) | Mount, PID, and network namespaces + `Landlock LSM` + `seccomp-bpf` + scrubbed `env` | Must also deploy inside WSL2 and container runtimes on Windows hosts to close Linux subsystem escape paths. |
| **macOS** | Endpoint Security Framework (`ES_EVENT_TYPE_AUTH_EXEC`) | App Sandbox or `Virtualization.framework` microVM + `NEFilterDataProvider` | Requires Apple restricted entitlement. Maintain a fast local decision cache to satisfy strict kernel deadlines. Inspect `argv` and process ancestry because `npx` and `python` share signed `CDHash` values. |
| **Windows** | Asynchronous `ETW` (`Kernel-Process` and Threat-Intel) paired with **WDAC / App Control for Business** (or WESP / kernel callback) for synchronous blocking | `AppContainer` or Restricted Token + Job Objects (`KILL_ON_JOB_CLOSE`) + `WFP` per-SID egress deny + ACL-locked Named Pipes | `ETW` alone cannot synchronously prevent a child process launch; pairing with WDAC or WESP closes that gap. |

### 4. Bounded `CaMeL` dual-LLM SOC triage and anti-suppression invariant

Plane 5 splits Tier-B alert triage into two isolated LLM roles with strict information-flow taint tracking (`UNTRUSTED_TELEMETRY`):

```mermaid
flowchart LR
    RAW["Raw untrusted telemetry"] --> QLLM["Q-LLM (quarantined, zero tools)"]
    QLLM -->|"Strict typed JSON enums and regex"| TAINT["Taint and schema validator"]
    PB["Trusted playbook store"] --> PLLM["P-LLM (privileged planner)"]
    TAINT -->|"Tainted values cannot select tools or shell args"| PLLM
    PLLM --> GATE{"Anti-suppression invariant"}
    GATE -->|"CRITICAL / KEV / HONEYPOT + false_positive"| HUMAN["Hold open: deterministic hash or human sign-off"]
    GATE -->|"Benign low/medium verdict"| CLOSE["Auto-close with audit ledger entry"]
    GATE -->|"Proposed containment action"| EXEC["Tier-A deterministic or Tier-C quorum approval"]
```

- **`Q-LLM` (Quarantined):** Has zero tool access and cannot invoke APIs or retrieve memory. It extracts untrusted raw alert text into strict typed JSON schemas containing bounded enums and regex-validated identifiers.
- **`P-LLM` (Privileged):** Sees only trusted playbooks and validated typed fields from `Q-LLM`. It compiles proposed action plans without exposing raw untrusted strings to tool routing. Any field marked `UNTRUSTED_TELEMETRY` is blocked from selecting tool names or interpolating into shell commands, SQL queries, or URLs.
- **Anti-suppression invariant (load-bearing):** `CaMeL` prevents control-flow hijacking, but it cannot stop persuasive adversarial text inside a log line from biasing `Q-LLM` toward picking a benign enum (semantic-slot poisoning). Therefore, **an LLM `false_positive` verdict can never silently close a `CRITICAL`, CISA KEV, or Honeypot alert**. Those severities stay open unless a deterministic rule (such as a verified signed binary hash allowlist) or a human analyst signs off.
- **Memory hygiene (`ASI06`):** Separate RAG knowledge bases by trust tier (never mix unverified incident text into global playbook memory). Use ephemeral per-ticket scratchpads discarded after closure. Record every verdict in an immutable audit ledger, and run a CI canary-injection regression suite before changing prompts or models.

### 5. AI agent flight recorder and tiered kill switch (`L0` to `L4`)

Every tool call processed by `Agentgateway` or `aegis-mcpd` writes an entry to an append-only hash-chained Merkle log (`RFC 8785` JCS + `RFC 9162` `0x00`/`0x01` domain separation) archived on WORM storage (S3 Object Lock), conforming to the formal Draft 2020-12 contract [merkle-flight-recorder-entry.schema.json](../schemas/merkle-flight-recorder-entry.schema.json).

> **Crypto-agility upgrade (`v2.4`, [ADR 0008](0008-post-quantum-cryptography-and-crypto-agility.md) & [ADR 0010](0010-ices-tee-snapshots-schemas-and-nts.md)):** New writers emit self-describing `<alg>:<hex>` digest fields (`sha256:`, `sha384:` for `CNSA 2.0`, `sha512:`, `sha3-256:`, `blake3:`) paired with a detached `signature_set` (`Ed25519 + ML-DSA-65` dual signatures on checkpoint batches; periodic `SLH-DSA-*-s` WORM re-seals). Legacy `*_sha256` field names below remain supported strictly as `N-1` dual-read aliases on historical partitions (see the full migration table in [ADR 0010](0010-ices-tee-snapshots-schemas-and-nts.md)). Also see [ADR 0009](0009-rust-implementation-and-fips-140-3.md) for compile-time `struct Tainted<T>(T)` enforcement in Rust.

Each `entry_core` record captures:

- `agent_spiffe_id`
- `sub` (originating human or service principal)
- `delegation_chain_digest` *(legacy alias: `delegation_chain` — WIMSE `par_hash` chain digest)*
- `model_id`
- `prompt_template_digest` *(legacy alias: `prompt_template_hash`)*
- `untrusted_input_digest` *(legacy alias: `untrusted_input_sha256`)*
- `tool_name` and `tool_schema_digest` *(legacy alias: `tool_schema_sha256`)*
- `decision` (`allow`, `deny`, `step_up`, `veto`) and `side_effects`
- `clock_sync` (integer `estimated_skew_us`, zero floating-point fields) and top-level detached `signature_set`

Operators and automated guards act through a five-level kill switch:

| Level | Name | Scope and mechanism | Recovery requirement |
| :--- | :--- | :--- | :--- |
| `L0` | Action veto | Rejects a single in-flight `tools/call` invocation with an audit reason. | Automatic next request |
| `L1` | Agent pause | Suspends execution for one `agent_spiffe_id` instance while keeping state readable. | Single SOC operator resume |
| `L2` | Capability revoke | Strips one or more scopes or tool names across a class of agents via CEL policy push. | Policy change approval |
| `L3` | Tenant emergency halt | Increments the STS signing epoch across the tenant (max token TTL `<= 5 min`) and broadcasts an mTLS halt frame to all gateways and `aegis-mcpd` daemons. | Dual-party WebAuthn L3 (`BE=0`) quorum |
| `L4` | Dead-man's switch | Gateways and brokers require a signed heartbeat lease every 60 to 300 seconds. Lease expiry fails closed on all networked and side-effecting tools while permitting local read-only offline tools with buffered Merkle audit. | Restored signed control-plane heartbeat |

### Mapping to OWASP Top 10 for Agentic Applications 2026

| OWASP ID | Threat category | Primary AegisMesh v2 controls |
| :--- | :--- | :--- |
| `ASI01` | Agent goal hijack | `CaMeL` `Q-LLM` / `P-LLM` separation, tool description sanitization, anti-suppression invariant. |
| `ASI02` | Tool misuse and exploitation | `Agentgateway` CEL filters, `aegis-mcpd` argument DLP, `403 insufficient_scope` step-up. |
| `ASI03` | Identity and privilege abuse | OAuth 2.1 + RFC 8707 `aud`, RFC 9449 DPoP, zero token passthrough, WIMSE `draft-asor` `par_hash` attenuation, `<= 5 min` token TTL. |
| `ASI04` | Agentic supply chain vulnerabilities | Tool-schema SHA-256 pinning, Sigstore/SLSA/SBOM package gates (mitigating slopsquatting), signed A2A 1.0 `agent-card.json`. |
| `ASI05` | Unexpected code execution | `eBPF LSM` + `Landlock` + `seccomp-bpf` (Linux and WSL2), macOS ESF + microVM, Windows WDAC + AppContainer + Job Objects. |
| `ASI06` | Memory and context poisoning | Trust-tiered RAG isolation, ephemeral per-ticket scratchpads, immutable verdict ledger, CI canary-injection tests. |
| `ASI07` | Insecure inter-agent communication | A2A 1.0 signed agent cards, SPIFFE/SPIRE mTLS SVIDs, OpenZiti dark overlays. |
| `ASI08` | Cascading failures | Tiered kill switch (`L0` to `L4`), progressive autonomy rollback (`< 2s`), per-agent rate and step budgets. |
| `ASI09` | Human-agent trust exploitation | WebAuthn Level 3 (`BE=0`) transaction-bound signing for Tier-C destructive actions and helpdesk resets. |
| `ASI10` | Rogue agents | Honeypot decoy MCP tools (`export_payroll_csv`, `dump_aws_iam_keys`), Merkle flight recorder, `L1` pause and `L3` epoch halt. |

## Consequences

- **Positive:** Closes both remote HTTP and local `stdio` MCP blind spots, including Windows-to-WSL2 escape routes.
- **Positive:** Eliminates silent attacker-induced suppression of `CRITICAL`, CISA KEV, and Honeypot alerts during LLM triage.
- **Positive:** Produces court- and regulator-grade tamper-evident Merkle audit trails for autonomous actions.
- **Negative:** Running `Q-LLM` and `P-LLM` separately increases token consumption per triaged alert compared to a single unguarded prompt. Mitigate cost with a 90% fast-model (`Haiku 5.5` / `GPT-6 Luna`) and 10% strong-model (`Sonnet 5.5` / `GPT-6.2 Sol`) cascade configured with `ttl: "1h"` prompt caching (see [tco_calculator.py](../../tools/tco_calculator.py)).
- **Negative:** macOS Endpoint Security (`ES_EVENT_TYPE_AUTH_EXEC`) requires obtaining Apple's restricted entitlement and shipping notarized system extensions, adding lead time to Phase 2 macOS distribution.
- **Negative:** `IETF WIMSE` `draft-asor-wimse-agent-delegation-chain` and `MCP 2026-07-28` continue evolving (next major MCP target is March 30, 2027). Isolate wire parsers behind versioned adapters.
