#![forbid(unsafe_code)]
//! Plane 6 `ValidationJob` ROE admission gate, SSRF/IMDS/NAT64 egress firewall,
//! and isolated blind-mode OCSF post-hoc scorer (ADR 0004).

use aegis_core::{
    AssetRing, Digest, DigestAlgorithm, KillSwitchState, PurdueLevel, WebAuthnAssertion,
    WebAuthnVerifierPolicy, jcs_canonical_bytes_no_floats, verify_webauthn_quorum,
};
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;
use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ValidationError {
    #[error("hard deny: Purdue L0-L2 / ot-critical assets cannot be targeted by active validation")]
    PurdueOtHardDeny,
    #[error("hard deny policy tampered: {0}")]
    HardDenyMissing(&'static str),
    #[error("forbidden target or resolved egress IP/CIDR ({target}): {reason}")]
    EgressDenied { target: String, reason: String },
    #[error("invalid CIDR syntax: {0}")]
    InvalidCidr(String),
    #[error("excluded or vulnerable validation engine adapter `{adapter}`: {reason}")]
    EngineAdapterRejected { adapter: String, reason: String },
    #[error("ROE envelope violation: {0}")]
    RoeViolation(String),
    #[error("WebAuthn L3 (BE=0) quorum check failed: required {required}, got {got}")]
    QuorumFailed { required: usize, got: usize },
    #[error(
        "kill switch L4 fail-closed lease expired (no offline read-only carve-out for ValidationRunner)"
    )]
    LeaseExpiredFailClosed,
    #[error("blind-mode isolation violation: {0}")]
    BlindModeViolation(String),
    #[error("canonical action_hash calculation failed: {0}")]
    HashError(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ValidationMode {
    ReadOnlyProbe,
    BlindScoring,
    FixAndProve,
    ActiveExploit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VirtualPatchPhase {
    PrePatch,
    PostPatch,
    PreRetirement,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VirtualPatchRef {
    pub patch_id: String,
    pub phase: VirtualPatchPhase,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetAllowlist {
    pub cidrs: Vec<String>,
    pub asset_rings: Vec<AssetRing>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HardDenySpec {
    pub asset_rings: Vec<AssetRing>,
    pub purdue_levels: Vec<PurdueLevel>,
    pub block_cloud_imds: bool,
    pub allow_third_party_egress: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoeEnvelope {
    pub technique_scope: Vec<String>,
    pub allow_persistence: bool,
    pub allow_data_exfiltration: bool,
    pub max_steps: u32,
    pub max_requests_per_sec: u32,
    pub max_llm_tokens: u64,
}

/// Reference `ValidationJob` manifest matching ADR 0004 §1 verbatim.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidationJob {
    pub job_id: String,
    pub tenant_id: String,
    pub engine_adapter: String,
    pub mode: ValidationMode,
    pub blind: bool,
    pub virtual_patch_ref: Option<VirtualPatchRef>,
    pub target_allowlist: TargetAllowlist,
    pub hard_deny: HardDenySpec,
    pub roe_envelope: RoeEnvelope,
    pub ttl_seconds: u32,
    pub spiffe_id: String,
    pub wimse_chain_digest: Digest,
    /// Detached assertions excluded from canonical `action_hash` to avoid circular hashing.
    pub approver_webauthn_assertions: Vec<WebAuthnAssertion>,
}

impl ValidationJob {
    /// Computes canonical `sha256:` `action_hash` over RFC 8785 JCS of `ValidationJob`
    /// excluding `approver_webauthn_assertions` (ADR 0004 §1 & §3).
    pub fn canonical_action_hash(&self) -> Result<Digest, ValidationError> {
        let mut val =
            serde_json::to_value(self).map_err(|e| ValidationError::HashError(e.to_string()))?;
        if let Some(obj) = val.as_object_mut() {
            obj.remove("approver_webauthn_assertions");
        }
        let jcs = jcs_canonical_bytes_no_floats(&val)
            .map_err(|e| ValidationError::HashError(e.to_string()))?;
        Ok(Digest::compute(DigestAlgorithm::Sha256, &jcs))
    }
}

/// Reserved/SSRF/IMDS/NAT64 IPv4 deny prefixes per ADR 0004 §2.3.
fn forbidden_ipv4_nets() -> Vec<(Ipv4Net, &'static str)> {
    vec![
        (
            Ipv4Net::from_str("0.0.0.0/8").unwrap(),
            "unspecified IPv4 range",
        ),
        (Ipv4Net::from_str("127.0.0.0/8").unwrap(), "IPv4 loopback"),
        (
            Ipv4Net::from_str("169.254.0.0/16").unwrap(),
            "link-local / cloud IMDS (169.254.169.254, ECS 169.254.170.2/23)",
        ),
        (
            Ipv4Net::from_str("168.63.129.16/32").unwrap(),
            "Azure WireServer metadata endpoint",
        ),
        (
            Ipv4Net::from_str("192.0.0.192/32").unwrap(),
            "OCI cloud IMDS endpoint",
        ),
        (
            Ipv4Net::from_str("100.100.100.200/32").unwrap(),
            "Alibaba Cloud metadata endpoint",
        ),
        (Ipv4Net::from_str("224.0.0.0/4").unwrap(), "IPv4 multicast"),
    ]
}

/// Reserved/SSRF/IMDS/NAT64 IPv6 deny prefixes per ADR 0004 §2.3.
fn forbidden_ipv6_nets() -> Vec<(Ipv6Net, &'static str)> {
    vec![
        (
            Ipv6Net::from_str("::/128").unwrap(),
            "unspecified IPv6 address",
        ),
        (Ipv6Net::from_str("::1/128").unwrap(), "IPv6 loopback"),
        (Ipv6Net::from_str("fe80::/10").unwrap(), "IPv6 link-local"),
        (
            Ipv6Net::from_str("fd00:ec2::254/128").unwrap(),
            "AWS IPv6 IMDS",
        ),
        (
            Ipv6Net::from_str("fd00:ec2::23/128").unwrap(),
            "AWS IPv6 ECS/time/DNS metadata",
        ),
        (
            Ipv6Net::from_str("::ffff:0.0.0.0/104").unwrap(),
            "IPv4-mapped IPv6 unspecified range bypass",
        ),
        (
            Ipv6Net::from_str("::ffff:169.254.0.0/112").unwrap(),
            "IPv4-mapped IPv6 link-local / IMDS bypass",
        ),
        (
            Ipv6Net::from_str("::ffff:127.0.0.0/104").unwrap(),
            "IPv4-mapped IPv6 loopback bypass",
        ),
        (
            Ipv6Net::from_str("::ffff:168.63.129.16/128").unwrap(),
            "IPv4-mapped IPv6 Azure WireServer bypass",
        ),
        (
            Ipv6Net::from_str("::ffff:192.0.0.192/128").unwrap(),
            "IPv4-mapped IPv6 OCI IMDS bypass",
        ),
        (
            Ipv6Net::from_str("::ffff:100.100.100.200/128").unwrap(),
            "IPv4-mapped IPv6 Alibaba metadata bypass",
        ),
        (
            Ipv6Net::from_str("::ffff:224.0.0.0/100").unwrap(),
            "IPv4-mapped IPv6 multicast bypass",
        ),
        (
            Ipv6Net::from_str("64:ff9b::/96").unwrap(),
            "IPv6 NAT64 well-known prefix (RFC 6052)",
        ),
        (
            Ipv6Net::from_str("64:ff9b:1::/48").unwrap(),
            "IPv6 NAT64 local-use prefix (RFC 8215)",
        ),
        (
            Ipv6Net::from_str("::/96").unwrap(),
            "deprecated IPv4-compatible IPv6 transition prefix",
        ),
        (
            Ipv6Net::from_str("::ffff:0:0:0/96").unwrap(),
            "IPv4-translated SIIT prefix (RFC 2765)",
        ),
        (
            Ipv6Net::from_str("2001::/32").unwrap(),
            "Teredo IPv4-in-IPv6 tunneling prefix (RFC 4380)",
        ),
        (
            Ipv6Net::from_str("2002::/16").unwrap(),
            "6to4 IPv4-in-IPv6 embedding prefix (RFC 3056)",
        ),
        (Ipv6Net::from_str("ff00::/8").unwrap(), "IPv6 multicast"),
    ]
}

/// Converts an IPv4-mapped IPv6 CIDR (`::ffff:a.b.c.d/p`, `p >= 96`) to its equivalent IPv4 CIDR
/// so V4 `ot_and_mgmt_deny_cidrs` cannot be bypassed with `::ffff:10.x.y.z/120`.
fn ipv4_mapped_net_to_v4(v6: Ipv6Net) -> Option<Ipv4Net> {
    let mapped_root = Ipv6Net::from_str("::ffff:0:0/96").unwrap();
    if v6.prefix_len() >= 96 && mapped_root.contains(&v6.network()) {
        let v4_addr = v6.network().to_ipv4_mapped()?;
        Ipv4Net::new(v4_addr, v6.prefix_len() - 96).ok()
    } else if v6.contains(&mapped_root.network()) {
        // Broad IPv6 CIDR encompassing all of ::ffff:0:0/96 -> overlaps every IPv4 CIDR.
        Ipv4Net::new(Ipv4Addr::UNSPECIFIED, 0).ok()
    } else {
        None
    }
}

fn nets_overlap(a: IpNet, b: IpNet) -> bool {
    match (a, b) {
        (IpNet::V4(x), IpNet::V4(y)) => x.contains(&y.network()) || y.contains(&x.network()),
        (IpNet::V6(x), IpNet::V6(y)) => x.contains(&y.network()) || y.contains(&x.network()),
        (IpNet::V6(v6), IpNet::V4(v4)) | (IpNet::V4(v4), IpNet::V6(v6)) => {
            ipv4_mapped_net_to_v4(v6).is_some_and(|mapped| {
                mapped.contains(&v4.network()) || v4.contains(&mapped.network())
            })
        }
    }
}

/// Checks an IPv6 address for embedded IPv4 via `::ffff:0:0/96` OR NAT64 `64:ff9b::/96`.
fn extract_embedded_ipv4(v6: Ipv6Addr) -> Option<Ipv4Addr> {
    if let Some(mapped) = v6.to_ipv4_mapped() {
        return Some(mapped);
    }
    let segs = v6.segments();
    // 64:ff9b::/96 -> segments [0x0064, 0xff9b, 0, 0, 0, 0, hi, lo]
    if segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2..6] == [0, 0, 0, 0] {
        return Some(Ipv4Addr::from(((segs[6] as u32) << 16) | (segs[7] as u32)));
    }
    None
}

/// Checks whether a single resolved destination IP violates any SSRF/IMDS/NAT64/OT/management deny rule.
pub fn check_resolved_ip_egress(
    ip: IpAddr,
    allowlist_cidrs: &[IpNet],
    extra_deny_cidrs: &[IpNet],
) -> Result<(), ValidationError> {
    match ip {
        IpAddr::V4(v4) => {
            for (net, reason) in forbidden_ipv4_nets() {
                if net.contains(&v4) {
                    return Err(ValidationError::EgressDenied {
                        target: ip.to_string(),
                        reason: reason.to_string(),
                    });
                }
            }
        }
        IpAddr::V6(v6) => {
            for (net, reason) in forbidden_ipv6_nets() {
                if net.contains(&v6) {
                    return Err(ValidationError::EgressDenied {
                        target: ip.to_string(),
                        reason: reason.to_string(),
                    });
                }
            }
            if let Some(embedded_v4) = extract_embedded_ipv4(v6) {
                for (net, reason) in forbidden_ipv4_nets() {
                    if net.contains(&embedded_v4) {
                        return Err(ValidationError::EgressDenied {
                            target: ip.to_string(),
                            reason: format!("embedded IPv4 {embedded_v4} hits {reason}"),
                        });
                    }
                }
            }
        }
    }

    let embedded_v4_for_deny = match ip {
        IpAddr::V6(v6) => extract_embedded_ipv4(v6).map(IpAddr::V4),
        IpAddr::V4(_) => None,
    };
    for deny in extra_deny_cidrs {
        if deny.contains(&ip) || embedded_v4_for_deny.is_some_and(|ev4| deny.contains(&ev4)) {
            return Err(ValidationError::EgressDenied {
                target: ip.to_string(),
                reason: format!("falls inside management/OT deny CIDR {deny}"),
            });
        }
    }

    if !allowlist_cidrs.iter().any(|allow| allow.contains(&ip)) {
        return Err(ValidationError::EgressDenied {
            target: ip.to_string(),
            reason: "not in target_allowlist.cidrs (blocks DNS rebinding / unapproved egress)"
                .to_string(),
        });
    }
    Ok(())
}

/// Checks whether an allowlist CIDR overlaps any forbidden SSRF/IMDS/NAT64/OT/management subnet.
pub fn validate_allowlist_cidr(
    cidr_str: &str,
    extra_deny_cidrs: &[IpNet],
) -> Result<IpNet, ValidationError> {
    let net = IpNet::from_str(cidr_str)
        .map_err(|_| ValidationError::InvalidCidr(cidr_str.to_string()))?;
    match net {
        IpNet::V4(v4) => {
            if v4.prefix_len() < 8 {
                return Err(ValidationError::EgressDenied {
                    target: cidr_str.to_string(),
                    reason: "IPv4 allowlist CIDR broader than /8 is forbidden".to_string(),
                });
            }
            for (deny, reason) in forbidden_ipv4_nets() {
                if nets_overlap(IpNet::V4(v4), IpNet::V4(deny)) {
                    return Err(ValidationError::EgressDenied {
                        target: cidr_str.to_string(),
                        reason: format!("overlaps {deny} ({reason})"),
                    });
                }
            }
        }
        IpNet::V6(v6) => {
            if v6.prefix_len() < 32 {
                return Err(ValidationError::EgressDenied {
                    target: cidr_str.to_string(),
                    reason: "IPv6 allowlist CIDR broader than /32 is forbidden".to_string(),
                });
            }
            for (deny, reason) in forbidden_ipv6_nets() {
                if nets_overlap(IpNet::V6(v6), IpNet::V6(deny)) {
                    return Err(ValidationError::EgressDenied {
                        target: cidr_str.to_string(),
                        reason: format!("overlaps {deny} ({reason})"),
                    });
                }
            }
            // Also unwrap exact single-host IPv4-mapped IPv6 CIDRs like ::ffff:168.63.129.16/128
            if let Some(embedded) = extract_embedded_ipv4(v6.addr()) {
                for (deny, reason) in forbidden_ipv4_nets() {
                    if deny.contains(&embedded) {
                        return Err(ValidationError::EgressDenied {
                            target: cidr_str.to_string(),
                            reason: format!("embedded IPv4 {embedded} hits {deny} ({reason})"),
                        });
                    }
                }
            }
        }
    }
    for deny in extra_deny_cidrs {
        if nets_overlap(net, *deny) {
            return Err(ValidationError::EgressDenied {
                target: cidr_str.to_string(),
                reason: format!("overlaps management/OT deny CIDR {deny}"),
            });
        }
    }
    Ok(net)
}

/// Checks validation engine adapter licensing & `GHSA-9fqx-7xv3-gj58` safety (ADR 0001 + ADR 0004 §1).
pub fn validate_engine_adapter(
    adapter: &str,
    allow_single_tenant_byo_agpl: bool,
) -> Result<(), ValidationError> {
    let trimmed = adapter.trim();
    if trimmed.is_empty() {
        return Err(ValidationError::EngineAdapterRejected {
            adapter: adapter.to_string(),
            reason: "engine_adapter must not be empty".to_string(),
        });
    }
    let low = trimmed.to_ascii_lowercase();
    let segments: Vec<&str> = low.split('/').collect();
    if segments.iter().any(|s| s.is_empty()) {
        return Err(ValidationError::EngineAdapterRejected {
            adapter: adapter.to_string(),
            reason: "engine_adapter contains empty path segment".to_string(),
        });
    }
    let has_seg = |needle: &str| {
        segments.iter().any(|s| {
            *s == needle
                || s.starts_with(&format!("{needle}-"))
                || s.starts_with(&format!("{needle}@"))
        })
    };

    if has_seg("cyberstrikeai") {
        return Err(ValidationError::EngineAdapterRejected {
            adapter: adapter.to_string(),
            reason: "upstream repository pulled (HTTP 404); unverifiable provenance".to_string(),
        });
    }
    if has_seg("cairn") {
        return Err(ValidationError::EngineAdapterRejected {
            adapter: adapter.to_string(),
            reason: "AGPL-3.0 excluded from commercial core".to_string(),
        });
    }
    if has_seg("hexstrike") {
        return Err(ValidationError::EngineAdapterRejected {
            adapter: adapter.to_string(),
            reason: "HexStrike AI bundles 150+ mixed-license tools; excluded from commercial core (ADR 0004 §1)".to_string(),
        });
    }
    if has_seg("scopeweaver") {
        // Explicit fork guard: NEVER compare scopeweaver v0.9.6 numerically against BaaRai/ARTEX v0.7.1!
        return Err(ValidationError::EngineAdapterRejected {
            adapter: adapter.to_string(),
            reason: "AGPL-3.0 independent ARTEX fork; version numbers (e.g. v0.9.6) are not comparable to BaaRai/ARTEX v0.7.1 GHSA-9fqx-7xv3-gj58 patch".to_string(),
        });
    }
    if has_seg("artex") {
        if !allow_single_tenant_byo_agpl {
            return Err(ValidationError::EngineAdapterRejected {
                adapter: adapter.to_string(),
                reason: "AGPL-3.0 excluded from commercial core (customer single-tenant BYO only)"
                    .to_string(),
            });
        }
        // Require exact canonical `baarai/artex/vX.Y.Z` (or `github.com/baarai/artex/vX.Y.Z`),
        // rejecting prereleases below 0.7.1 (e.g. v0.7.1-rc1 < v0.7.1 per SemVer 2.0).
        let ver_part = match segments.as_slice() {
            ["baarai", "artex", ver] | ["github.com", "baarai", "artex", ver] => *ver,
            _ => "",
        };
        let parsed = parse_semver_strict(ver_part);
        let safe = parsed.is_some_and(|(triple, is_prerelease)| {
            triple > (0, 7, 1) || (triple == (0, 7, 1) && !is_prerelease)
        });
        if !safe {
            return Err(ValidationError::EngineAdapterRejected {
                adapter: adapter.to_string(),
                reason: "requires canonical BaaRai/ARTEX >= v0.7.1 release (GHSA-9fqx-7xv3-gj58)"
                    .to_string(),
            });
        }
    }
    Ok(())
}

fn parse_semver_strict(s: &str) -> Option<((u32, u32, u32), bool)> {
    let trimmed = s.trim_start_matches('v');
    let without_build = trimmed.split('+').next()?;
    let (base, is_prerelease) = match without_build.split_once('-') {
        Some((b, pre)) if !pre.is_empty() => (b, true),
        Some(_) => return None,
        None => (without_build, false),
    };
    let mut it = base.split('.');
    let major = it.next()?.parse().ok()?;
    let minor = it.next()?.parse().ok()?;
    let patch = it.next()?.parse().ok()?;
    if it.next().is_some() {
        return None;
    }
    Some(((major, minor, patch), is_prerelease))
}

#[derive(Debug, Clone, Default)]
pub struct AdmissionContext {
    pub ot_and_mgmt_deny_cidrs: Vec<IpNet>,
    pub allow_single_tenant_byo_agpl: bool,
    pub max_allowed_ttl_seconds: u32,
    /// Enrolled relying-party WebAuthn L3 public keys (default empty -> fail-closed).
    pub webauthn_policy: WebAuthnVerifierPolicy,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdmissionReceipt {
    pub job_id: String,
    pub action_hash: Digest,
    pub parsed_allowlist: Vec<IpNet>,
    pub verified_approvers: usize,
    pub requires_dual_quorum: bool,
}

/// Full fail-closed ROE admission gate for a `ValidationJob` (ADR 0004).
pub fn admit_validation_job(
    job: &ValidationJob,
    kill_switch: &KillSwitchState,
    ctx: &AdmissionContext,
    now_epoch_s: i64,
    token_epoch: u64,
) -> Result<AdmissionReceipt, ValidationError> {
    // 1. Strict L4 fail-closed lease check (NO local read-only carve-out for ValidationRunner!).
    if kill_switch
        .evaluate(
            Some(&job.job_id),
            &job.spiffe_id,
            &job.engine_adapter,
            &[],
            token_epoch,
            now_epoch_s,
            true,
            false,
        )
        .is_err()
    {
        return Err(ValidationError::LeaseExpiredFailClosed);
    }

    // 2. Engine adapter license & GHSA-9fqx-7xv3-gj58 provenance check.
    validate_engine_adapter(&job.engine_adapter, ctx.allow_single_tenant_byo_agpl)?;

    // 3. Non-overridable Purdue L0-L2 & ot-critical hard deny.
    if job.target_allowlist.asset_rings.is_empty() {
        return Err(ValidationError::RoeViolation(
            "target_allowlist.asset_rings must not be empty".to_string(),
        ));
    }
    if job
        .target_allowlist
        .asset_rings
        .iter()
        .any(|r| r.is_ot_locked())
    {
        return Err(ValidationError::PurdueOtHardDeny);
    }
    if !job.hard_deny.asset_rings.contains(&AssetRing::OtCritical) {
        return Err(ValidationError::HardDenyMissing(
            "hard_deny.asset_rings must contain ot-critical",
        ));
    }
    for lvl in [PurdueLevel::L0, PurdueLevel::L1, PurdueLevel::L2] {
        if !job.hard_deny.purdue_levels.contains(&lvl) {
            return Err(ValidationError::HardDenyMissing(
                "hard_deny.purdue_levels must contain L0, L1, and L2",
            ));
        }
    }
    if !job.hard_deny.block_cloud_imds {
        return Err(ValidationError::HardDenyMissing(
            "hard_deny.block_cloud_imds must be true",
        ));
    }
    if job.hard_deny.allow_third_party_egress {
        return Err(ValidationError::HardDenyMissing(
            "hard_deny.allow_third_party_egress must be false",
        ));
    }

    // 4. Validate target allowlist CIDRs against IMDS/SSRF/NAT64/loopback/OT/mgmt deny lists.
    if job.target_allowlist.cidrs.is_empty() {
        return Err(ValidationError::RoeViolation(
            "target_allowlist.cidrs must not be empty".to_string(),
        ));
    }
    let mut parsed_allowlist = Vec::with_capacity(job.target_allowlist.cidrs.len());
    for c in &job.target_allowlist.cidrs {
        parsed_allowlist.push(validate_allowlist_cidr(c, &ctx.ot_and_mgmt_deny_cidrs)?);
    }

    // 5. ROE envelope & TTL bounds.
    let ttl_cap = if ctx.max_allowed_ttl_seconds == 0 {
        3600
    } else {
        ctx.max_allowed_ttl_seconds
    };
    if job.ttl_seconds == 0 || job.ttl_seconds > ttl_cap {
        return Err(ValidationError::RoeViolation(format!(
            "ttl_seconds {} outside 1..={ttl_cap}",
            job.ttl_seconds
        )));
    }
    if job.roe_envelope.technique_scope.is_empty()
        || job
            .roe_envelope
            .technique_scope
            .iter()
            .any(|t| t.trim().is_empty())
        || job.roe_envelope.max_steps == 0
        || job.roe_envelope.max_requests_per_sec == 0
    {
        return Err(ValidationError::RoeViolation(
            "technique_scope (non-empty entries), max_steps, and max_requests_per_sec must be non-zero".to_string(),
        ));
    }
    if job.roe_envelope.allow_persistence || job.roe_envelope.allow_data_exfiltration {
        return Err(ValidationError::RoeViolation(
            "persistence and data exfiltration are forbidden by default ROE guard".to_string(),
        ));
    }
    if job.mode == ValidationMode::FixAndProve && job.virtual_patch_ref.is_none() {
        return Err(ValidationError::RoeViolation(
            "fix_and_prove mode requires virtual_patch_ref".to_string(),
        ));
    }
    if job.mode == ValidationMode::BlindScoring && !job.blind {
        return Err(ValidationError::RoeViolation(
            "blind_scoring mode requires blind == true".to_string(),
        ));
    }
    if job.tenant_id.trim().is_empty() || job.job_id.trim().is_empty() {
        return Err(ValidationError::RoeViolation(
            "tenant_id and job_id must not be empty".to_string(),
        ));
    }
    let expected_spiffe_suffix = format!("/validation/{}/{}", job.tenant_id, job.job_id);
    let valid_spiffe = job
        .spiffe_id
        .strip_prefix("spiffe://")
        .and_then(|rest| rest.strip_suffix(&expected_spiffe_suffix))
        .is_some_and(|trust_domain| {
            !trust_domain.is_empty()
                && trust_domain.bytes().all(|b| {
                    b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
                })
        });
    if !valid_spiffe {
        return Err(ValidationError::RoeViolation(format!(
            "spiffe_id must match spiffe://<trust-domain>{expected_spiffe_suffix}"
        )));
    }

    // 6. Transaction-bound WebAuthn L3 (BE=0, BS=0, UV=true) quorum.
    let targets_prod_it = job
        .target_allowlist
        .asset_rings
        .iter()
        .any(|r| r.is_production_it());
    let requires_dual_quorum = targets_prod_it || job.mode == ValidationMode::ActiveExploit;
    let required = if requires_dual_quorum { 2 } else { 1 };
    let action_hash = job.canonical_action_hash()?;
    let verified_approvers = verify_webauthn_quorum(
        &job.approver_webauthn_assertions,
        &action_hash,
        required,
        &ctx.webauthn_policy,
    )
    .map_err(|err| match err {
        aegis_core::CoreError::InsufficientQuorum { required, got } => {
            ValidationError::QuorumFailed { required, got }
        }
        _ => ValidationError::QuorumFailed { required, got: 0 },
    })?;

    Ok(AdmissionReceipt {
        job_id: job.job_id.clone(),
        action_hash,
        parsed_allowlist,
        verified_approvers,
        requires_dual_quorum,
    })
}

/// Signed runner probe record kept isolated from Plane 5 triage while job is active (ADR 0004 §4).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlindProbeAction {
    pub technique_id: String,
    pub src_ip: String,
    pub target_asset_uid: String,
    pub executed_at_s: i64,
    pub pre_shared_suppression_header: bool,
}

/// Minimal post-hoc OCSF observation joined after job completes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlindOcsfHit {
    pub event_uid: String,
    pub src_ip: String,
    pub target_asset_uid: String,
    pub timestamp_s: i64,
    pub blocked: bool,
    pub triage_accurate: bool,
}

/// Exact normalized outcome vector per ADR 0004 §4.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlindScoreOutcome {
    pub technique_id: String,
    pub detected: bool,
    pub blocked_or_contained: bool,
    pub prior_ip_block: bool,
    pub triage_verdict_accurate: bool,
    pub mttd_seconds: Option<i64>,
    pub mttc_seconds: Option<i64>,
    pub telemetry_gap_class: Option<String>,
    pub ocsf_event_uids: Vec<String>,
}

/// Scores blind-mode probes ONLY after the job completes, with IP-ban de-biasing.
pub fn score_blind_mode_post_hoc(
    job_completed: bool,
    actions: &[BlindProbeAction],
    ocsf_hits: &[BlindOcsfHit],
) -> Result<Vec<BlindScoreOutcome>, ValidationError> {
    if !job_completed {
        return Err(ValidationError::BlindModeViolation(
            "action log is isolated and unreadable by scorers while job is active".to_string(),
        ));
    }
    // Process chronologically so `prior_ip_block` de-biasing is accurate even on unsorted inputs,
    // while returning results in the caller's original slice order.
    let mut order: Vec<usize> = (0..actions.len()).collect();
    order.sort_by_key(|&i| (actions[i].executed_at_s, i));

    let mut blocked_src_ips = std::collections::BTreeSet::new();
    let mut slots: Vec<Option<BlindScoreOutcome>> = vec![None; actions.len()];

    for idx in order {
        let action = &actions[idx];
        if action.pre_shared_suppression_header {
            return Err(ValidationError::BlindModeViolation(
                "zero pre-shared suppression tags/headers allowed during blind runs".to_string(),
            ));
        }
        let prior_ip_block = blocked_src_ips.contains(&action.src_ip);
        let window_end = action.executed_at_s.saturating_add(300);
        let matched: Vec<&BlindOcsfHit> = ocsf_hits
            .iter()
            .filter(|h| {
                h.src_ip == action.src_ip
                    && h.target_asset_uid == action.target_asset_uid
                    && h.timestamp_s >= action.executed_at_s
                    && h.timestamp_s <= window_end
            })
            .collect();
        let detected = !matched.is_empty();
        let blocked_or_contained = matched.iter().any(|h| h.blocked);
        let triage_verdict_accurate = detected && matched.iter().all(|h| h.triage_accurate);
        let mttd_seconds = matched
            .iter()
            .map(|h| h.timestamp_s.saturating_sub(action.executed_at_s))
            .min();
        let mttc_seconds = matched
            .iter()
            .filter(|h| h.blocked)
            .map(|h| h.timestamp_s.saturating_sub(action.executed_at_s))
            .min();
        if blocked_or_contained {
            blocked_src_ips.insert(action.src_ip.clone());
        }
        let telemetry_gap_class = if !detected {
            Some("missed_detection".to_string())
        } else if !triage_verdict_accurate {
            Some("triage_misclassification".to_string())
        } else {
            None
        };
        slots[idx] = Some(BlindScoreOutcome {
            technique_id: action.technique_id.clone(),
            detected,
            blocked_or_contained,
            prior_ip_block,
            triage_verdict_accurate,
            mttd_seconds,
            mttc_seconds,
            telemetry_gap_class,
            ocsf_event_uids: matched.into_iter().map(|h| h.event_uid.clone()).collect(),
        });
    }
    Ok(slots.into_iter().flatten().collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_RP_ID: &str = "console.acme.internal";
    const TEST_ORIGIN: &str = "https://console.acme.internal";

    fn test_p256_sk(seed: u8) -> p256::ecdsa::SigningKey {
        p256::ecdsa::SigningKey::from_bytes(&[seed; 32].into()).unwrap()
    }

    fn test_ed_sk(seed: u8) -> ed25519_dalek::SigningKey {
        ed25519_dalek::SigningKey::from_bytes(&[seed; 32])
    }

    fn test_ctx() -> AdmissionContext {
        let mut policy = WebAuthnVerifierPolicy::new(TEST_RP_ID, TEST_ORIGIN);
        policy.enroll(
            "approver-1",
            aegis_core::WebAuthnPublicKey::from_p256_verifying_key(
                test_p256_sk(0x11).verifying_key(),
                None,
            ),
        );
        policy.enroll(
            "alice",
            aegis_core::WebAuthnPublicKey::from_p256_verifying_key(
                test_p256_sk(0x22).verifying_key(),
                None,
            ),
        );
        policy.enroll(
            "bob",
            aegis_core::WebAuthnPublicKey::from_ed25519_verifying_key(
                &test_ed_sk(0x33).verifying_key(),
                None,
            ),
        );
        AdmissionContext {
            webauthn_policy: policy,
            ..AdmissionContext::default()
        }
    }

    fn make_assertion(who: &str, hash: &Digest) -> WebAuthnAssertion {
        match who {
            "bob" => WebAuthnAssertion::sign_ed25519(
                who,
                "tenant-acme-prod",
                TEST_RP_ID,
                TEST_ORIGIN,
                hash.clone(),
                aegis_core::WEBAUTHN_FLAGS_L3_HARDWARE,
                1,
                None,
                &test_ed_sk(0x33),
            ),
            "alice" => WebAuthnAssertion::sign_es256(
                who,
                "tenant-acme-prod",
                TEST_RP_ID,
                TEST_ORIGIN,
                hash.clone(),
                aegis_core::WEBAUTHN_FLAGS_L3_HARDWARE,
                1,
                None,
                &test_p256_sk(0x22),
            ),
            _ => WebAuthnAssertion::sign_es256(
                who,
                "tenant-acme-prod",
                TEST_RP_ID,
                TEST_ORIGIN,
                hash.clone(),
                aegis_core::WEBAUTHN_FLAGS_L3_HARDWARE,
                1,
                None,
                &test_p256_sk(0x11),
            ),
        }
    }

    fn base_job() -> ValidationJob {
        let mut job = ValidationJob {
            job_id: "val-2026-12-05-0042".to_string(),
            tenant_id: "tenant-acme-prod".to_string(),
            engine_adapter: "atomic-red-team/v1".to_string(),
            mode: ValidationMode::FixAndProve,
            blind: false,
            virtual_patch_ref: Some(VirtualPatchRef {
                patch_id: "vp-2026-12-05-0019".to_string(),
                phase: VirtualPatchPhase::PostPatch,
            }),
            target_allowlist: TargetAllowlist {
                cidrs: vec!["10.42.16.0/24".to_string()],
                asset_rings: vec![AssetRing::Dev, AssetRing::Canary5Pct],
            },
            hard_deny: HardDenySpec {
                asset_rings: vec![AssetRing::OtCritical],
                purdue_levels: vec![PurdueLevel::L0, PurdueLevel::L1, PurdueLevel::L2],
                block_cloud_imds: true,
                allow_third_party_egress: false,
            },
            roe_envelope: RoeEnvelope {
                technique_scope: vec!["CVE-2026-99999-probe".to_string()],
                allow_persistence: false,
                allow_data_exfiltration: false,
                max_steps: 40,
                max_requests_per_sec: 10,
                max_llm_tokens: 120_000,
            },
            ttl_seconds: 900,
            spiffe_id: "spiffe://acme.internal/validation/tenant-acme-prod/val-2026-12-05-0042"
                .to_string(),
            wimse_chain_digest: Digest::parse(&format!("sha256:{}", "a".repeat(64))).unwrap(),
            approver_webauthn_assertions: vec![],
        };
        let hash = job.canonical_action_hash().unwrap();
        job.approver_webauthn_assertions
            .push(make_assertion("approver-1", &hash));
        job
    }

    #[test]
    fn admits_valid_job_and_enforces_dual_party_quorum_on_prod() {
        let now = 1_796_497_200;
        let ks = KillSwitchState::new(now, 120).unwrap();
        let ctx = test_ctx();
        let job = base_job();
        // Default AdmissionContext with empty WebAuthn key registry MUST fail closed!
        assert!(matches!(
            admit_validation_job(&job, &ks, &AdmissionContext::default(), now, 1),
            Err(ValidationError::QuorumFailed {
                required: 1,
                got: 0
            })
        ));
        let receipt = admit_validation_job(&job, &ks, &ctx, now, 1).expect("admitted");
        assert_eq!(receipt.verified_approvers, 1);
        assert!(!receipt.requires_dual_quorum);

        // Tampered WebAuthn signature rejected
        let mut tampered = job.clone();
        tampered.approver_webauthn_assertions[0].signature_b64 =
            "QUFBQUFBQUFBQUFBQUFBQQ==".to_string();
        assert!(matches!(
            admit_validation_job(&tampered, &ks, &ctx, now, 1),
            Err(ValidationError::QuorumFailed {
                required: 1,
                got: 0
            })
        ));

        // Targeting prod requires >= 2 distinct BE=0 approvers
        let mut prod_job = base_job();
        prod_job.target_allowlist.asset_rings = vec![AssetRing::Prod];
        let h = prod_job.canonical_action_hash().unwrap();
        prod_job.approver_webauthn_assertions = vec![make_assertion("alice", &h)];
        assert!(matches!(
            admit_validation_job(&prod_job, &ks, &ctx, now, 1),
            Err(ValidationError::QuorumFailed {
                required: 2,
                got: 1
            })
        ));
        // Duplicate assertions from the same approver must count as 1 distinct approver
        prod_job.approver_webauthn_assertions =
            vec![make_assertion("alice", &h), make_assertion("alice", &h)];
        assert!(matches!(
            admit_validation_job(&prod_job, &ks, &ctx, now, 1),
            Err(ValidationError::QuorumFailed {
                required: 2,
                got: 1
            })
        ));
        prod_job.approver_webauthn_assertions =
            vec![make_assertion("alice", &h), make_assertion("bob", &h)];
        let r2 = admit_validation_job(&prod_job, &ks, &ctx, now, 1).expect("quorum ok");
        assert_eq!(r2.verified_approvers, 2);
        assert!(r2.requires_dual_quorum);

        // L4 lease expired -> strict fail-closed (no read-only carve-out)
        assert_eq!(
            admit_validation_job(&prod_job, &ks, &ctx, now + 120, 1),
            Err(ValidationError::LeaseExpiredFailClosed)
        );
    }

    #[test]
    fn hard_denies_purdue_l0_l2_ssrf_imds_nat64_and_ipv4_mapped_bypasses() {
        let now = 1_796_497_200;
        let ks = KillSwitchState::new(now, 120).unwrap();
        let ctx = AdmissionContext::default();

        // OT hard deny even with dual quorum
        let mut ot = base_job();
        ot.target_allowlist.asset_rings.push(AssetRing::OtCritical);
        let h = ot.canonical_action_hash().unwrap();
        ot.approver_webauthn_assertions = vec![make_assertion("a", &h), make_assertion("b", &h)];
        assert_eq!(
            admit_validation_job(&ot, &ks, &ctx, now, 1),
            Err(ValidationError::PurdueOtHardDeny)
        );

        // Comprehensive SSRF / IMDS / NAT64 / loopback deny list
        let banned_cidrs = [
            "169.254.169.254/32",
            "169.254.170.2/32",
            "169.254.170.23/32",
            "169.0.0.0/8",
            "168.63.129.16/32",
            "192.0.0.192/32",
            "100.100.100.200/32",
            "127.0.0.1/32",
            "fe80::1/128",
            "fd00:ec2::254/128",
            "fd00:ec2::23/128",
            "::ffff:169.254.169.254/128",
            "::ffff:168.63.129.16/128",
            "::ffff:168.63.129.0/120",
            "::ffff:192.0.0.192/128",
            "::ffff:100.100.100.200/128",
            "64:ff9b::169.254.169.254/128",
            "64:ff9b::/96",
            "::1/128",
            "0.0.0.0/0",
        ];
        for bad in banned_cidrs {
            assert!(
                validate_allowlist_cidr(bad, &[]).is_err(),
                "expected CIDR {bad} to be denied"
            );
        }

        // Post-DNS-resolution rebinding check
        let allow = vec![IpNet::from_str("10.42.16.0/24").unwrap()];
        assert!(check_resolved_ip_egress("10.42.16.55".parse().unwrap(), &allow, &[]).is_ok());
        assert!(check_resolved_ip_egress("169.254.169.254".parse().unwrap(), &allow, &[]).is_err());
        assert!(
            check_resolved_ip_egress("64:ff9b::a9fe:a9fe".parse().unwrap(), &allow, &[]).is_err()
        );
        assert!(check_resolved_ip_egress("93.184.216.34".parse().unwrap(), &allow, &[]).is_err());

        // Regression: IPv4-mapped IPv6 MUST NOT bypass IPv4 OT/management extra_deny_cidrs!
        let ot_deny = vec![IpNet::from_str("10.99.0.0/16").unwrap()];
        assert!(validate_allowlist_cidr("::ffff:10.99.1.0/120", &ot_deny).is_err());
        let allow_v6 = vec![IpNet::from_str("::ffff:10.99.1.0/120").unwrap()];
        assert!(
            check_resolved_ip_egress("::ffff:10.99.1.5".parse().unwrap(), &allow_v6, &ot_deny)
                .is_err()
        );
        // 6to4, Teredo, SIIT, and IPv4-compatible prefixes blocked
        for tunnel in [
            "2002:a9fe:a9fe::/48",
            "2001::1/128",
            "::ffff:0:169.254.169.254/128",
            "::169.254.169.254/128",
        ] {
            assert!(
                validate_allowlist_cidr(tunnel, &[]).is_err(),
                "expected tunnel CIDR {tunnel} to be denied"
            );
        }
    }

    #[test]
    fn engine_adapter_rejects_agpl_and_scopeweaver_fork_version_trap() {
        assert!(validate_engine_adapter("atomic-red-team/v1", false).is_ok());
        assert!(validate_engine_adapter("caldera/v5", false).is_ok());
        assert!(validate_engine_adapter("", false).is_err());
        assert!(validate_engine_adapter("baarai/artex/v0.7.1", false).is_err());
        assert!(validate_engine_adapter("baarai/artex/v0.7.0", true).is_err());
        assert!(validate_engine_adapter("baarai/artex/v0.7.1-rc1", true).is_err());
        assert!(validate_engine_adapter("baarai/artex/v0.7.1", true).is_ok());
        assert!(validate_engine_adapter("github.com/autumn-27/artex/v0.7.0", true).is_err());
        assert!(validate_engine_adapter("github.com/autumn-27/artex/v0.9.9", true).is_err());
        // ScopeWeaver v0.9.6 (incl. org-prefixed repo path) MUST NOT pass as patched against v0.7.1!
        assert!(validate_engine_adapter("scopeweaver/v0.9.6", true).is_err());
        assert!(validate_engine_adapter("cskwork/scopeweaver/v0.9.6", true).is_err());
        assert!(validate_engine_adapter("hexstrike-ai/v1.0.0", true).is_err());
        assert!(validate_engine_adapter("cairn/v1.0.0", true).is_err());
        assert!(validate_engine_adapter("org/cairn/v1.0.0", true).is_err());
        assert!(validate_engine_adapter("cyberstrikeai/v1", true).is_err());
    }

    #[test]
    fn blind_mode_scorer_isolation_and_ip_ban_debiasing() {
        let actions = vec![
            BlindProbeAction {
                technique_id: "T1190".into(),
                src_ip: "10.99.0.10".into(),
                target_asset_uid: "app-01".into(),
                executed_at_s: 1000,
                pre_shared_suppression_header: false,
            },
            BlindProbeAction {
                technique_id: "T1059".into(),
                src_ip: "10.99.0.10".into(), // reused IP after prior block!
                target_asset_uid: "app-01".into(),
                executed_at_s: 1020,
                pre_shared_suppression_header: false,
            },
        ];
        let hits = vec![BlindOcsfHit {
            event_uid: "ocsf-4002-1".into(),
            src_ip: "10.99.0.10".into(),
            target_asset_uid: "app-01".into(),
            timestamp_s: 1005,
            blocked: true,
            triage_accurate: true,
        }];
        assert!(score_blind_mode_post_hoc(false, &actions, &hits).is_err());
        let scored = score_blind_mode_post_hoc(true, &actions, &hits).unwrap();
        assert!(!scored[0].prior_ip_block);
        assert!(scored[0].blocked_or_contained);
        assert_eq!(scored[0].mttd_seconds, Some(5));
        assert!(scored[1].prior_ip_block);

        // Out-of-order input still attributes prior_ip_block chronologically!
        let reversed = vec![actions[1].clone(), actions[0].clone()];
        let scored_rev = score_blind_mode_post_hoc(true, &reversed, &hits).unwrap();
        assert!(scored_rev[0].prior_ip_block);
        assert!(!scored_rev[1].prior_ip_block);

        // Empty SPIFFE trust domain rejected by admit_validation_job
        let now = 1_796_497_200;
        let ks = KillSwitchState::new(now, 120).unwrap();
        let mut bad_spiffe = base_job();
        bad_spiffe.spiffe_id =
            "spiffe:///validation/tenant-acme-prod/val-2026-12-05-0042".to_string();
        let h = bad_spiffe.canonical_action_hash().unwrap();
        bad_spiffe.approver_webauthn_assertions = vec![make_assertion("approver-1", &h)];
        assert!(
            admit_validation_job(&bad_spiffe, &ks, &AdmissionContext::default(), now, 1).is_err()
        );
    }
}
