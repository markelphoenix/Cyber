# ADR 0002: Progressive autonomy state machine and fail-mode invariants

- **Status:** Accepted
- **Date:** 2026-12-05
- **Audience:** Platform engineering, SOC operations, enterprise network and OT leads
- **Mode:** Architecture Decision Record (Explanation and Reference)

## Context

Plug-and-play security platforms fail adoption when they require risky Day-0 inline cuts, noisy automated blocking, or brittle kernel updates. The July 2024 endpoint kernel outage demonstrated that deploying unverified policy updates synchronously to production fleets causes Tier-0 availability failures. Inline network bridges add separate Layer 2 hazards including spanning-tree flaps, port-security shutdowns, and asymmetric routing blackholes. Operational technology (OT) networks at Purdue Levels 0 to 2 carry physical safety risks where automated blocking is unacceptable.

At the same time, attackers move fast. The 2026 CrowdStrike Global Threat Report records a 29-minute average eCrime breakout time (fastest: 27 seconds), and the 2026 Verizon DBIR reports a 43-day median CISA KEV time to patch. Defenders need rapid automated containment for validated threats without exposing production systems to unvalidated rule regressions.

## Decision

Every detection rule, virtual patch, MCP tool policy, and containment playbook operates under a formal progressive autonomy state machine. Promotion advances independently per asset ring: `dev`, `canary-5%`, `corp`, `prod`, and `ot-critical`.

```mermaid
stateDiagram-v2
    [*] --> OBSERVE: Rule or policy ingested
    OBSERVE --> SIMULATE: G1 (>=24h baseline or 100% OCSF replay)
    SIMULATE --> CANARY: G2 (Est. FP <=0.01% prod or 0.1% SMB + approval)
    CANARY --> ENFORCE: G3 (24-72h soak, or 4h KEV emergency, <0.05% error delta)
    CANARY --> ROLLBACK: Probe fail / p99 > +5ms / FP > 3-sigma / veto
    ENFORCE --> ROLLBACK: Probe fail / latency spike / FP > 3-sigma / veto
    ROLLBACK --> SIMULATE: Auto-revert completed (<2s)
    ENFORCE --> DRAINING: Verify query reports vulnerable_count == 0
    DRAINING --> RETIRED: 72h hysteresis grace elapsed (clean)
    DRAINING --> ENFORCE: Re-exposure detected or stale host returns
    RETIRED --> [*]
```

### State definitions

| State | Enforcement behavior | Allowed asset rings |
| :--- | :--- | :--- |
| `OBSERVE` | Collects telemetry and records silent matches. Emits no blocking action and no operator pager alert. | All rings, including `ot-critical` |
| `SIMULATE` | Evaluates the rule against the live stream and the 24-hour OCSF Parquet or ClickHouse replay buffer. Logs would-block decisions. | All rings, including `ot-critical` |
| `CANARY` | Enforces actions on a bounded cohort (`dev` or `canary-5%`) under continuous synthetic probe and latency monitoring. | `dev`, `canary-5%` (never `ot-critical`) |
| `ENFORCE` | Enforces actions across the target ring with continuous anomaly watch and instant rollback trigger. | `dev`, `canary-5%`, `corp`, `prod` |
| `ROLLBACK` | Transient automated recovery state reverting the policy to the last known good bundle in under 2 seconds, then settling in `SIMULATE`. | All enforcing rings |
| `DRAINING` | Virtual patch remains armed in `ENFORCE` during a 72-hour hysteresis window after `vulnerable_count` hits zero to catch flapping inventories. | Enforcing virtual patch rings |
| `RETIRED` | Rule is deactivated, archived with its audit digest, and removed from the hot data path to prevent rule bloat. | Completed virtual patches |

### Promotion gates and rollback triggers

| Gate or trigger | Entry condition | Exit criteria |
| :--- | :--- | :--- |
| **G1** (`OBSERVE` to `SIMULATE`) | Rule ingested with schema and signature validation. | At least 24 hours of live baseline telemetry, or 100% pass across the 24-hour OCSF replay ring buffer. |
| **G2** (`SIMULATE` to `CANARY`) | Replay simulator outputs `{matched_events, unique_assets, est_fp_rate, cpu_cost_us_per_event, blast_radius_diff}`. | Estimated false-positive rate `<= 0.01%` for `prod` (or `<= 0.1%` for SMB Safe Autopilot) plus configured human or policy approval. |
| **G3** (`CANARY` to `ENFORCE`) | Rule active in `canary-5%`. | 24 to 72 hours clean soak (shortened to 4 hours for emergency CISA KEV virtual patches) with `< 0.05%` application error-rate delta. |
| **Auto-rollback** (`CANARY` or `ENFORCE` to `ROLLBACK`) | Continuous runtime monitor runs every heartbeat. | Any of four conditions trips revert in `< 2s`: synthetic health probe failure, inline `p99` latency delta `> +5 ms`, false-positive rate `> 3-sigma` above baseline, or operator veto. |

### Fail-mode split by plane

Different planes carry opposite availability and security failure costs. Do not apply a single fail-mode policy across the whole stack.

| Plane or component | Default fail mode | Mechanism |
| :--- | :--- | :--- |
| Inline network IPS (DC, branch, perimeter) | **Fail-open** | Physical optical or copper hardware LAN bypass relays pass traffic if power, OS, or Suricata fails (`< 10 ms` failover on Tier 2 and Tier 3 bypass hardware). |
| OT network sensors (Purdue Levels 0 to 2) | **Hard-locked passive** | Unidirectional TAP or SPAN with the sensor transmit (`TX`) fiber physically disconnected. Software state machine rejects transitions past `SIMULATE`. |
| AI agent and MCP gateway (`Agentgateway`, `aegis-mcpd`) | **Fail-closed** (networked and side-effecting tools) | Control-plane loss or expired 60 to 300 second heartbeat lease (`L4` dead-man's switch) blocks all external network calls, database writes, and command execution. |
| AI agent local read-only tools | **Fail-open with buffered audit** | Local offline read-only tools remain usable during transient network loss while writing hash-chained Merkle records to a local ring buffer. |
| Plane 6 autonomous validation runners (`ValidationRunner`) | **Fail-closed** | Expired 60 to 300 second `L4` heartbeat lease drops host `eBPF`/TAP egress and tears down active `Firecracker` microVMs with no offline read-only carve-out ([ADR 0004](0004-continuous-autonomous-validation.md)). |

### Automated Layer 2 pre-insertion checks and bootstrap

Before a Tier 2 or Tier 3 network appliance transitions from passive monitoring to inline bridging, its bootstrap daemon checks five Layer 2 conditions and refuses automatic inline cutover if any condition is unsafe:

1. `STP` or `RSTP` topology flaps.
2. `802.1X` port-security enforcement on the bridged switch ports.
3. `LACP` link-aggregation bundles spanning unmonitored member links.
4. Asymmetric routing where the sensor sees only one direction of a TCP flow.
5. `MACsec` (`802.1AE`) hop-by-hop link encryption that obscures inner frames.

Appliance provisioning supports FIDO Device Onboard (FDO) where outbound DHCP and HTTPS are available. For air-gapped networks, `802.1X`-gated ports, or PPPoE links, appliances accept an offline USB or QR cryptographic seed paired with a customer-hosted private Rendezvous Server.

### Auto-retiring virtual patches and offline-laptop re-hydration

Every auto-generated virtual patch carries an immutable contract: `{max_ttl: 30d, grace: 72h, verify_query}`.

1. When `verify_query` returns `vulnerable_count == 0` across live SBOM and runtime inventory, the patch moves from `ENFORCE` to `DRAINING`.
2. If no vulnerable asset reappears during the 72-hour grace window, the patch moves to `RETIRED`. On non-OT IT rings, teams may attach the optional `fix_and_prove` validation gate ([ADR 0004](0004-continuous-autonomous-validation.md)): run pre-retirement probes against staging or a single canary stepped to `SIMULATE` (so the armed `DRAINING` rule does not mask an unpatched service); if the target remains vulnerable, abort retirement and transition `DRAINING` back to `ENFORCE`.
3. If `max_ttl` (30 days) expires while vulnerable assets remain, the patch does not drop silently. It remains in `ENFORCE` and opens an escalated remediation ticket for renewal or exception sign-off.
4. **Offline-laptop re-hydration guard:** An endpoint with `stale_checkin > 7d` (such as a returning laptop) can reappear after a fleet-wide virtual patch has already retired. ZTNA or NAC assigns that endpoint to a quarantine VLAN until `osquery` confirms patch status. If the host is still vulnerable, the controller re-hydrates the retired rule scoped solely to that asset and blocks transition back to the main corporate segment until remediation completes.

## Consequences

- **Positive:** Eliminates Day-0 production outages during onboarding and turns detection engineering into a repeatable CI/CD workflow backed by empirical replay metrics.
- **Positive:** Prevents legacy IPS rule bloat by automatically retiring obsolete virtual patches after software remediation finishes.
- **Positive:** Enforces physical and logical safety guarantees for OT environments while still halting runaway AI agents on control-plane loss.
- **Negative:** Emergency non-KEV threats face a mandatory simulation and soak delay unless an authorized operator executes a signed quorum override (WebAuthn Level 3 `BE=0`).
- **Negative:** Storing a 24-hour OCSF Parquet ring buffer requires roughly 25 to 50 GB of local NVMe or object storage per 1,000 endpoints, plus optional micro-PCAP header slices for Suricata replay.
