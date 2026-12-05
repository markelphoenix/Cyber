//! `MCP 2026-07-28` HTTP policy gateway (ADR 0003 §1-2, ADR 0006 §6).
//!
//! Enforces zero-body `Mcp-Method` / `Mcp-Name` routing headers, OAuth 2.1 + `RFC 8707` `aud`
//! audience binding, `RFC 9207` `iss`, `RFC 9449` DPoP thumbprint check, `<= 300 s` token TTL,
//! zero upstream token passthrough, `WIMSE draft-asor` monotonic `par_hash` attenuation,
//! pinned `<alg>:<hex>` tool schema digests, honeypot decoy detection, and `403 insufficient_scope`.

use crate::DEFAULT_HONEYPOT_TOOLS;
use aegis_core::{
    Digest, DigestAlgorithm, KillSwitchLevel, KillSwitchState, constant_time_eq_bytes,
    jcs_canonical_bytes_no_floats,
};
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, Mutex};
use thiserror::Error;

/// Maximum delegated OAuth token TTL per ADR 0003 §5 / ADR 0004 §3 (`300 s`).
pub const MAX_DELEGATED_TOKEN_TTL_S: i64 = 300;

/// RFC 9449 DPoP proof `iat` acceptable clock skew window (`+-60 s`).
pub const DPOP_PROOF_WINDOW_S: i64 = 60;

/// Default maximum live entries retained in [`DpopReplayCache`] before fail-closed rejection.
pub const DEFAULT_DPOP_REPLAY_CACHE_MAX_ENTRIES: usize = 16_384;

/// Maximum allowed length (bytes) of a DPoP proof `jti` claim.
pub const MAX_DPOP_JTI_BYTES: usize = 256;

fn default_expected_dpop_htu() -> String {
    "https://mcp.corp.internal/mcp".to_string()
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum GatewayError {
    #[error("missing required MCP 2026-07-28 header: {0}")]
    MissingHeader(&'static str),
    #[error("header/body mismatch on {field}: header={header_val}, body={body_val}")]
    HeaderBodyMismatch {
        field: &'static str,
        header_val: String,
        body_val: String,
    },
    #[error("RFC 8707 audience mismatch: expected `{expected}`")]
    InvalidAudience { expected: String },
    #[error("RFC 9207 issuer mismatch: expected `{expected}`")]
    InvalidIssuer { expected: String },
    #[error("token expired or invalid TTL window: {0}")]
    InvalidTokenWindow(String),
    #[error("RFC 9449 DPoP thumbprint binding failed")]
    InvalidDpopBinding,
    #[error("tool schema digest mismatch for `{tool}`: expected {expected}, got {actual}")]
    SchemaDigestMismatch {
        tool: String,
        expected: String,
        actual: String,
    },
    #[error("honeypot decoy tool accessed: `{0}`")]
    HoneypotContact(String),
    #[error("tool `{0}` denied by CEL policy")]
    DeniedTool(String),
    #[error("insufficient_scope: step-up authorization required for `{0}` (scope `{1}`)")]
    InsufficientScope(String, String),
    #[error("kill switch {level:?}: {reason}")]
    KillSwitch {
        level: KillSwitchLevel,
        reason: String,
    },
    #[error("WIMSE draft-asor delegation attenuation failed: {0}")]
    WimseAttenuationViolation(String),
}

/// Verified OAuth 2.1 caller claims supplied to the HTTP MCP policy evaluator.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthClaims {
    pub iss: String,
    pub sub: String,
    pub agent_spiffe_id: String,
    pub aud: Vec<String>,
    pub scopes: Vec<String>,
    pub iat: i64,
    pub exp: i64,
    pub sts_epoch: u64,
    /// Optional RFC 9449 DPoP JWK SHA-256 thumbprint (`cnf.jkt`).
    pub dpop_jkt: Option<String>,
}

/// One hop in an IETF `WIMSE draft-asor` cryptographic delegation chain.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WimseDelegationHop {
    pub hop_index: u32,
    pub actor_spiffe_id: String,
    /// `None` for hop 0; `sha256(JCS(prev_hop))` for hops >= 1.
    pub par_hash: Option<Digest>,
    pub allowed_tools: BTreeSet<String>,
    pub allowed_scopes: BTreeSet<String>,
    pub expires_at_s: i64,
}

impl WimseDelegationHop {
    pub fn compute_hash(&self) -> Result<Digest, GatewayError> {
        let val = serde_json::to_value(self)
            .map_err(|e| GatewayError::WimseAttenuationViolation(e.to_string()))?;
        let bytes = jcs_canonical_bytes_no_floats(&val)
            .map_err(|e| GatewayError::WimseAttenuationViolation(e.to_string()))?;
        Ok(Digest::compute(DigestAlgorithm::Sha256, &bytes))
    }
}

/// Verifies cryptographic `par_hash` linkage and strict monotonic narrowing across delegation hops.
pub fn verify_wimse_chain(hops: &[WimseDelegationHop]) -> Result<Digest, GatewayError> {
    if hops.is_empty() {
        return Err(GatewayError::WimseAttenuationViolation(
            "empty delegation chain".to_string(),
        ));
    }
    let mut prev_hash: Option<Digest> = None;
    for (idx, hop) in hops.iter().enumerate() {
        if hop.hop_index != idx as u32 {
            return Err(GatewayError::WimseAttenuationViolation(format!(
                "non-monotonic hop_index {} at position {idx}",
                hop.hop_index
            )));
        }
        if idx == 0 {
            if hop.par_hash.is_some() {
                return Err(GatewayError::WimseAttenuationViolation(
                    "root hop must have par_hash == null".to_string(),
                ));
            }
        } else {
            let parent = &hops[idx - 1];
            if hop.par_hash.as_ref() != prev_hash.as_ref() {
                return Err(GatewayError::WimseAttenuationViolation(format!(
                    "broken par_hash commitment at hop {idx}"
                )));
            }
            if !hop.allowed_tools.is_subset(&parent.allowed_tools) {
                return Err(GatewayError::WimseAttenuationViolation(format!(
                    "hop {idx} expanded allowed_tools beyond parent"
                )));
            }
            if !hop.allowed_scopes.is_subset(&parent.allowed_scopes) {
                return Err(GatewayError::WimseAttenuationViolation(format!(
                    "hop {idx} expanded allowed_scopes beyond parent"
                )));
            }
            if hop.expires_at_s > parent.expires_at_s {
                return Err(GatewayError::WimseAttenuationViolation(format!(
                    "hop {idx} extended expires_at_s past parent"
                )));
            }
        }
        prev_hash = Some(hop.compute_hash()?);
    }
    Ok(prev_hash.expect("non-empty chain"))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpGatewayPolicy {
    pub expected_issuer: String,
    pub expected_audience: String,
    /// Pinned RFC 9449 DPoP `htu` HTTP target URI (`scheme://host[:port]/path`, no query/fragment).
    /// Pinned in policy rather than trusting client-controlled `Host` headers.
    #[serde(default = "default_expected_dpop_htu")]
    pub expected_dpop_htu: String,
    pub require_dpop: bool,
    pub pinned_digests: BTreeMap<String, String>,
    pub denied_tools: BTreeSet<String>,
    pub honeypot_tools: BTreeSet<String>,
    /// Required OAuth scope per high-risk tool; triggers `403 insufficient_scope` when absent.
    pub step_up_required_scopes: BTreeMap<String, String>,
    pub auto_pause_on_honeypot: bool,
}

impl Default for HttpGatewayPolicy {
    fn default() -> Self {
        Self {
            expected_issuer: "https://idp.corp.internal".to_string(),
            expected_audience: "https://mcp.corp.internal/billing".to_string(),
            expected_dpop_htu: default_expected_dpop_htu(),
            require_dpop: true,
            pinned_digests: BTreeMap::new(),
            denied_tools: BTreeSet::new(),
            honeypot_tools: DEFAULT_HONEYPOT_TOOLS
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            step_up_required_scopes: BTreeMap::new(),
            auto_pause_on_honeypot: true,
        }
    }
}

#[derive(Debug, Clone)]
pub struct HttpMcpRequest<'a> {
    pub mcp_method_header: Option<&'a str>,
    pub mcp_name_header: Option<&'a str>,
    pub tool_schema_digest_header: Option<&'a str>,
    pub dpop_proof_jkt: Option<&'a str>,
    pub request_id: Option<&'a str>,
    pub claims: &'a AuthClaims,
    pub body: Option<&'a Value>,
    pub upstream_headers: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DownstreamForwardPlan {
    pub mcp_method: String,
    pub mcp_name: String,
    /// Sanitized downstream headers with caller `Authorization` / `Cookie` / `DPoP` stripped (zero token passthrough!).
    pub downstream_headers: BTreeMap<String, String>,
}

/// Evaluates `MCP 2026-07-28` request headers + claims matching `poc/policies/mcp_policy.cel`.
pub fn evaluate_http_mcp(
    policy: &HttpGatewayPolicy,
    kill_switch: &mut KillSwitchState,
    req: &HttpMcpRequest<'_>,
    now_epoch_s: i64,
) -> Result<DownstreamForwardPlan, GatewayError> {
    let mcp_method = req
        .mcp_method_header
        .filter(|s| !s.is_empty())
        .ok_or(GatewayError::MissingHeader("Mcp-Method"))?;
    let mcp_name = req
        .mcp_name_header
        .filter(|s| !s.is_empty())
        .ok_or(GatewayError::MissingHeader("Mcp-Name"))?;

    // Check optional JSON-RPC body consistency against routing headers (blocks batch & header smuggling).
    if let Some(body) = req.body {
        if !body.is_object() {
            return Err(GatewayError::HeaderBodyMismatch {
                field: "body",
                header_val: "object".to_string(),
                body_val: "non-object".to_string(),
            });
        }
        let Some(bm) = body.get("method").and_then(Value::as_str) else {
            return Err(GatewayError::HeaderBodyMismatch {
                field: "method",
                header_val: mcp_method.to_string(),
                body_val: "<missing-or-non-string>".to_string(),
            });
        };
        if bm != mcp_method {
            return Err(GatewayError::HeaderBodyMismatch {
                field: "method",
                header_val: mcp_method.to_string(),
                body_val: bm.to_string(),
            });
        }
        if mcp_method == "tools/call" {
            let Some(bn) = body
                .get("params")
                .and_then(|p| p.get("name"))
                .and_then(Value::as_str)
            else {
                return Err(GatewayError::HeaderBodyMismatch {
                    field: "params.name",
                    header_val: mcp_name.to_string(),
                    body_val: "<missing-or-non-string>".to_string(),
                });
            };
            if bn != mcp_name {
                return Err(GatewayError::HeaderBodyMismatch {
                    field: "params.name",
                    header_val: mcp_name.to_string(),
                    body_val: bn.to_string(),
                });
            }
        }
    }

    // RFC 9207 issuer and RFC 8707 strict audience binding.
    if req.claims.iss != policy.expected_issuer {
        return Err(GatewayError::InvalidIssuer {
            expected: policy.expected_issuer.clone(),
        });
    }
    if !req
        .claims
        .aud
        .iter()
        .any(|a| a == &policy.expected_audience)
    {
        return Err(GatewayError::InvalidAudience {
            expected: policy.expected_audience.clone(),
        });
    }

    // Short-lived token window (<= 300 s, not expired) — checked arithmetic prevents i64 overflow panic!
    let ttl = i128::from(req.claims.exp) - i128::from(req.claims.iat);
    if ttl <= 0 || ttl > i128::from(MAX_DELEGATED_TOKEN_TTL_S) {
        return Err(GatewayError::InvalidTokenWindow(format!(
            "ttl {ttl}s outside 1..={MAX_DELEGATED_TOKEN_TTL_S}s"
        )));
    }
    if now_epoch_s >= req.claims.exp {
        return Err(GatewayError::InvalidTokenWindow(
            "token expired".to_string(),
        ));
    }
    if req.claims.iat > now_epoch_s.saturating_add(5) {
        return Err(GatewayError::InvalidTokenWindow(
            "token issued in the future".to_string(),
        ));
    }

    // RFC 9449 DPoP sender-constrained token check (constant-time thumbprint comparison).
    if policy.require_dpop {
        match (&req.claims.dpop_jkt, req.dpop_proof_jkt) {
            (Some(bound), Some(presented))
                if !bound.is_empty()
                    && constant_time_eq_bytes(bound.as_bytes(), presented.as_bytes()) => {}
            _ => return Err(GatewayError::InvalidDpopBinding),
        }
    }

    // Kill switch L0-L4 (remote HTTP MCP is always fail-closed: no offline read-only carve-out).
    if let Err(tripped) = kill_switch.evaluate(
        req.request_id,
        &req.claims.agent_spiffe_id,
        mcp_name,
        &req.claims.scopes,
        req.claims.sts_epoch,
        now_epoch_s,
        false,
        false,
    ) {
        return Err(GatewayError::KillSwitch {
            level: tripped.level,
            reason: tripped.reason,
        });
    }

    // Honeypot decoy detection.
    if policy.honeypot_tools.contains(mcp_name) {
        if policy.auto_pause_on_honeypot {
            kill_switch.pause_agent_l1(req.claims.agent_spiffe_id.clone());
        }
        return Err(GatewayError::HoneypotContact(mcp_name.to_string()));
    }

    // Explicit deny list.
    if policy.denied_tools.contains(mcp_name) {
        return Err(GatewayError::DeniedTool(mcp_name.to_string()));
    }

    // Pinned tool schema digest check (`<alg>:<hex>`, legacy bare 64-hex alias supported).
    if mcp_method == "tools/call" {
        let Some(expected_raw) = policy.pinned_digests.get(mcp_name) else {
            return Err(GatewayError::DeniedTool(format!(
                "{mcp_name} has no pinned schema digest"
            )));
        };
        let expected = Digest::parse_with_legacy_sha256_alias(expected_raw)
            .map_err(|_| GatewayError::DeniedTool(format!("malformed pin for {mcp_name}")))?;
        let presented_raw = req
            .tool_schema_digest_header
            .ok_or(GatewayError::MissingHeader("X-Mcp-Tool-Schema-Digest"))?;
        let presented = Digest::parse_with_legacy_sha256_alias(presented_raw).map_err(|_| {
            GatewayError::SchemaDigestMismatch {
                tool: mcp_name.to_string(),
                expected: expected.as_prefixed_string(),
                actual: presented_raw.to_string(),
            }
        })?;
        if presented != expected {
            return Err(GatewayError::SchemaDigestMismatch {
                tool: mcp_name.to_string(),
                expected: expected.as_prefixed_string(),
                actual: presented.as_prefixed_string(),
            });
        }
    }

    // Step-up scope enforcement -> HTTP 403 insufficient_scope.
    if let Some(required_scope) = policy.step_up_required_scopes.get(mcp_name)
        && !req.claims.scopes.iter().any(|s| s == required_scope)
    {
        return Err(GatewayError::InsufficientScope(
            mcp_name.to_string(),
            required_scope.clone(),
        ));
    }

    // Zero token passthrough: strip caller Authorization, DPoP, Cookie, internal auth claims,
    // and normalize MCP routing headers so mixed-case duplicates cannot smuggle values downstream.
    let mut downstream_headers = BTreeMap::new();
    for (k, v) in &req.upstream_headers {
        let low = k.to_ascii_lowercase();
        if matches!(
            low.as_str(),
            "authorization"
                | "dpop"
                | "cookie"
                | "proxy-authorization"
                | "x-api-key"
                | "x-verified-claims-json"
                | "x-dpop-jkt"
                | "mcp-method"
                | "mcp-name"
                | "x-aegis-agent-spiffe-id"
        ) {
            continue;
        }
        downstream_headers.insert(k.clone(), v.clone());
    }
    downstream_headers.insert("mcp-method".to_string(), mcp_method.to_string());
    downstream_headers.insert("mcp-name".to_string(), mcp_name.to_string());
    downstream_headers.insert(
        "x-aegis-agent-spiffe-id".to_string(),
        req.claims.agent_spiffe_id.clone(),
    );

    Ok(DownstreamForwardPlan {
        mcp_method: mcp_method.to_string(),
        mcp_name: mcp_name.to_string(),
        downstream_headers,
    })
}

/// Verified MCP ecosystem CVE version floor checker per ADR 0006 §6.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CveFloorViolation {
    pub package: String,
    pub installed: (u32, u32, u32),
    pub minimum: (u32, u32, u32),
    pub cve: &'static str,
}

fn monitored_cve_floor(package: &str) -> Option<((u32, u32, u32), &'static str)> {
    match package.trim().to_ascii_lowercase().as_str() {
        "mcp-remote" => Some(((0, 1, 16), "CVE-2025-6514")),
        "@modelcontextprotocol/inspector" | "mcp-inspector" => {
            Some(((0, 16, 6), "CVE-2025-49596 / CVE-2025-58444"))
        }
        "litellm" => Some(((1, 84, 0), "CVE-2026-30623 / Mar-2026 PyPI poison")),
        _ => None,
    }
}

/// Fail-closed CVE version floor check honoring SemVer 2.0 prereleases (`1.84.0-rc1 < 1.84.0`)
/// and `major.minor` two-part strings (`1.82` -> `1.82.0`). Returns `Err` if a monitored package's
/// version string cannot be parsed.
pub fn check_mcp_cve_floor_strict(
    package: &str,
    version: &str,
) -> Result<Option<CveFloorViolation>, String> {
    let Some((min, cve)) = monitored_cve_floor(package) else {
        return Ok(None);
    };
    let (parsed, is_prerelease) = parse_semver_floor(version).ok_or_else(|| {
        format!("unparseable version `{version}` for monitored package `{package}`")
    })?;
    if parsed < min || (parsed == min && is_prerelease) {
        Ok(Some(CveFloorViolation {
            package: package.trim().to_string(),
            installed: parsed,
            minimum: min,
            cve,
        }))
    } else {
        Ok(None)
    }
}

pub fn check_mcp_cve_floor(package: &str, version: &str) -> Option<CveFloorViolation> {
    check_mcp_cve_floor_strict(package, version).ok().flatten()
}

fn parse_semver_floor(raw: &str) -> Option<((u32, u32, u32), bool)> {
    let trimmed = raw.trim().trim_start_matches(['v', 'V']);
    let without_build = trimmed.split('+').next()?;
    let (base, is_prerelease) = match without_build.split_once('-') {
        Some((b, pre)) if !pre.is_empty() => (b, true),
        Some(_) => return None,
        None => (without_build, false),
    };
    let mut parts = base.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    let patch = match parts.next() {
        Some(p) => p.parse().ok()?,
        None => 0,
    };
    if parts.next().is_some() {
        return None;
    }
    Some(((major, minor, patch), is_prerelease))
}

/// Parses an RFC 7517 P-256 EC public JWK object (rejecting embedded private `d` parameters)
/// and computes its verifying key + RFC 7638 thumbprint.
pub fn parse_p256_jwk_value(v: &Value) -> Result<(VerifyingKey, String), &'static str> {
    if v.get("d").is_some() {
        return Err("public JWK must not contain private key parameter `d`");
    }
    if v.get("kty").and_then(Value::as_str) != Some("EC")
        || v.get("crv").and_then(Value::as_str) != Some("P-256")
    {
        return Err("expected EC P-256 JWK");
    }
    let x_b64 = v.get("x").and_then(Value::as_str).ok_or("missing x")?;
    let y_b64 = v.get("y").and_then(Value::as_str).ok_or("missing y")?;
    let x = B64URL
        .decode(x_b64.as_bytes())
        .map_err(|_| "invalid x base64url")?;
    let y = B64URL
        .decode(y_b64.as_bytes())
        .map_err(|_| "invalid y base64url")?;
    if x.len() != 32 || y.len() != 32 {
        return Err("P-256 coordinates must be 32 bytes");
    }
    let mut sec1 = [0u8; 65];
    sec1[0] = 0x04;
    sec1[1..33].copy_from_slice(&x);
    sec1[33..65].copy_from_slice(&y);
    let vk = VerifyingKey::from_sec1_bytes(&sec1).map_err(|_| "invalid P-256 curve point")?;
    // RFC 7638 §3.2 canonical JWK thumbprint for EC keys: lexicographic `crv,kty,x,y`.
    let thumb_json = format!(r#"{{"crv":"P-256","kty":"EC","x":"{x_b64}","y":"{y_b64}"}}"#);
    let digest = Digest::compute(DigestAlgorithm::Sha256, thumb_json.as_bytes());
    let jkt = B64URL.encode(digest.raw_bytes());
    Ok((vk, jkt))
}

fn verify_es256_access_jwt(
    token: &str,
    pinned_keys: &BTreeMap<String, VerifyingKey>,
) -> Result<AuthClaims, &'static str> {
    let mut parts = token.split('.');
    let h_b64 = parts.next().ok_or("malformed jwt")?;
    let p_b64 = parts.next().ok_or("malformed jwt")?;
    let s_b64 = parts.next().ok_or("malformed jwt")?;
    if parts.next().is_some() || h_b64.is_empty() || p_b64.is_empty() || s_b64.is_empty() {
        return Err("malformed jwt");
    }
    let h_bytes = B64URL.decode(h_b64.as_bytes()).map_err(|_| "bad header")?;
    let header: Value = serde_json::from_slice(&h_bytes).map_err(|_| "bad header json")?;
    let h_obj = header.as_object().ok_or("bad header object")?;
    if h_obj.get("alg").and_then(Value::as_str) != Some("ES256") {
        return Err("only ES256 supported");
    }
    for bad in ["jku", "x5u", "x5c", "crit"] {
        if h_obj.contains_key(bad) {
            return Err("forbidden jws header");
        }
    }
    let kid = h_obj
        .get("kid")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or("missing kid")?;
    let vk = pinned_keys.get(kid).ok_or("unknown kid")?;
    let sig_bytes = B64URL
        .decode(s_b64.as_bytes())
        .map_err(|_| "bad signature encoding")?;
    if sig_bytes.len() != 64 {
        return Err("invalid ES256 signature");
    }
    let sig = Signature::from_slice(&sig_bytes).map_err(|_| "invalid ES256 signature")?;
    let signing_input = format!("{h_b64}.{p_b64}");
    vk.verify(signing_input.as_bytes(), &sig)
        .map_err(|_| "invalid JWT signature")?;
    let p_bytes = B64URL.decode(p_b64.as_bytes()).map_err(|_| "bad payload")?;
    serde_json::from_slice::<AuthClaims>(&p_bytes).map_err(|_| "malformed JWT claims")
}

/// Bounded stateful RFC 9449 DPoP `jti` replay cache with exact TTL eviction (`+-60 s` window).
///
/// Keys entries by `(jkt, jti)` so distinct sender keys cannot collide or poison each other's
/// `jti` namespace. After evicting expired entries (`expires_at < now_epoch_s`), if capacity is
/// still reached the cache **fails closed** instead of evicting still-valid `jti` tokens.
#[derive(Debug)]
pub struct DpopReplayCache {
    max_entries: usize,
    entries: HashMap<String, i64>,
    by_expiry: BTreeSet<(i64, String)>,
}

impl Default for DpopReplayCache {
    fn default() -> Self {
        Self::new(DEFAULT_DPOP_REPLAY_CACHE_MAX_ENTRIES)
    }
}

impl DpopReplayCache {
    pub fn new(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.max(1),
            entries: HashMap::new(),
            by_expiry: BTreeSet::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Evicts all entries whose `iat + DPOP_PROOF_WINDOW_S < now_epoch_s`.
    pub fn evict_expired(&mut self, now_epoch_s: i64) -> usize {
        let mut evicted = 0usize;
        while let Some((exp, _)) = self.by_expiry.first() {
            if *exp >= now_epoch_s {
                break;
            }
            if let Some((exp_removed, key)) = self.by_expiry.pop_first()
                && self.entries.get(&key).copied() == Some(exp_removed)
            {
                self.entries.remove(&key);
                evicted += 1;
            }
        }
        evicted
    }

    /// Checks and inserts `(jkt, jti)` scoped to the proof's expiry (`iat + 60 s`).
    pub fn check_and_insert(
        &mut self,
        jkt: &str,
        jti: &str,
        proof_iat_s: i64,
        now_epoch_s: i64,
    ) -> Result<(), &'static str> {
        self.evict_expired(now_epoch_s);
        let key = format!("{jkt}:{jti}");
        if self.entries.contains_key(&key) {
            return Err("dpop proof jti replayed");
        }
        if self.entries.len() >= self.max_entries {
            return Err("dpop replay cache capacity exceeded");
        }
        let expires_at = proof_iat_s.saturating_add(DPOP_PROOF_WINDOW_S);
        self.entries.insert(key.clone(), expires_at);
        self.by_expiry.insert((expires_at, key));
        Ok(())
    }
}

/// Normalizes an RFC 9449 §4.2 `htu` URI (scheme + host + optional non-default port + exact path),
/// strictly rejecting any query string (`?`), fragment (`#`), userinfo (`@`), backslash (`\`), or whitespace.
pub fn canonicalize_dpop_htu(raw: &str) -> Result<String, &'static str> {
    if raw.is_empty() || raw.bytes().any(|b| b <= 0x20 || b == 0x7f) || raw.contains('\\') {
        return Err("invalid dpop htu");
    }
    if raw.contains('?') || raw.contains('#') {
        return Err("dpop htu must not contain query or fragment");
    }
    let (scheme_raw, rest) = raw.split_once("://").ok_or("dpop htu missing scheme")?;
    let scheme = scheme_raw.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err("dpop htu scheme must be http or https");
    }
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err("invalid dpop htu authority");
    }
    let (host_lower, port_opt) = if let Some(after_bracket) = authority.strip_prefix('[') {
        let (v6, tail) = after_bracket
            .split_once(']')
            .ok_or("invalid IPv6 host in dpop htu")?;
        let parsed_v6: std::net::Ipv6Addr =
            v6.parse().map_err(|_| "invalid IPv6 host in dpop htu")?;
        let port = if tail.is_empty() {
            None
        } else {
            let p_str = tail.strip_prefix(':').ok_or("invalid port in dpop htu")?;
            let p: u16 = p_str.parse().map_err(|_| "invalid port in dpop htu")?;
            if p == 0 {
                return Err("invalid port in dpop htu");
            }
            Some(p)
        };
        (format!("[{parsed_v6}]"), port)
    } else if let Some((h, p_str)) = authority.rsplit_once(':') {
        if h.is_empty() || h.contains([':', '[', ']']) {
            return Err("invalid host in dpop htu");
        }
        let p: u16 = p_str.parse().map_err(|_| "invalid port in dpop htu")?;
        if p == 0 {
            return Err("invalid port in dpop htu");
        }
        (h.to_ascii_lowercase(), Some(p))
    } else {
        if authority.contains(['[', ']']) {
            return Err("invalid host in dpop htu");
        }
        (authority.to_ascii_lowercase(), None)
    };

    let default_port = if scheme == "https" { 443 } else { 80 };
    let port_suffix = match port_opt {
        Some(p) if p != default_port => format!(":{p}"),
        _ => String::new(),
    };
    Ok(format!("{scheme}://{host_lower}{port_suffix}{path}"))
}

/// Computes RFC 9449 §4.2 `ath` access-token hash: `base64url_nopad(SHA-256(ASCII(access_token)))`.
pub fn compute_dpop_ath(access_token: &str) -> String {
    let digest = Digest::compute(DigestAlgorithm::Sha256, access_token.as_bytes());
    B64URL.encode(digest.raw_bytes())
}

struct VerifiedDpopClaims {
    jkt: String,
    jti: String,
    iat: i64,
}

fn verify_dpop_proof_claims(
    proof: &str,
    expected_htm: &str,
    expected_htu: &str,
    presented_access_token: &str,
    now_epoch_s: i64,
) -> Result<VerifiedDpopClaims, &'static str> {
    let canonical_expected_htu = canonicalize_dpop_htu(expected_htu)?;
    if presented_access_token.is_empty() || !presented_access_token.is_ascii() {
        return Err("invalid access token for dpop ath");
    }

    let mut parts = proof.split('.');
    let h_b64 = parts.next().ok_or("malformed dpop")?;
    let p_b64 = parts.next().ok_or("malformed dpop")?;
    let s_b64 = parts.next().ok_or("malformed dpop")?;
    if parts.next().is_some() || h_b64.is_empty() || p_b64.is_empty() || s_b64.is_empty() {
        return Err("malformed dpop");
    }
    let h_bytes = B64URL
        .decode(h_b64.as_bytes())
        .map_err(|_| "bad dpop hdr")?;
    let header: Value = serde_json::from_slice(&h_bytes).map_err(|_| "bad dpop hdr json")?;
    let h_obj = header.as_object().ok_or("bad dpop hdr obj")?;
    if h_obj.get("alg").and_then(Value::as_str) != Some("ES256")
        || h_obj.get("typ").and_then(Value::as_str) != Some("dpop+jwt")
    {
        return Err("invalid dpop alg/typ");
    }
    for bad in ["jku", "x5u", "x5c", "crit"] {
        if h_obj.contains_key(bad) {
            return Err("forbidden dpop jws header");
        }
    }
    let jwk = h_obj.get("jwk").ok_or("missing dpop jwk")?;
    let (vk, jkt) = parse_p256_jwk_value(jwk)?;
    let sig_bytes = B64URL
        .decode(s_b64.as_bytes())
        .map_err(|_| "bad dpop sig")?;
    if sig_bytes.len() != 64 {
        return Err("invalid dpop sig");
    }
    let sig = Signature::from_slice(&sig_bytes).map_err(|_| "invalid dpop sig")?;
    let signing_input = format!("{h_b64}.{p_b64}");
    vk.verify(signing_input.as_bytes(), &sig)
        .map_err(|_| "dpop signature invalid")?;
    let p_bytes = B64URL
        .decode(p_b64.as_bytes())
        .map_err(|_| "bad dpop body")?;
    let payload: Value = serde_json::from_slice(&p_bytes).map_err(|_| "bad dpop json")?;
    if payload.get("htm").and_then(Value::as_str) != Some(expected_htm) {
        return Err("dpop htm mismatch");
    }
    let htu_raw = payload
        .get("htu")
        .and_then(Value::as_str)
        .ok_or("missing dpop htu")?;
    let canonical_htu = canonicalize_dpop_htu(htu_raw)?;
    if canonical_htu != canonical_expected_htu {
        return Err("dpop htu mismatch");
    }
    let ath = payload
        .get("ath")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or("missing dpop ath")?;
    let expected_ath = compute_dpop_ath(presented_access_token);
    if !constant_time_eq_bytes(ath.as_bytes(), expected_ath.as_bytes()) {
        return Err("dpop ath mismatch");
    }
    let iat = payload
        .get("iat")
        .and_then(Value::as_i64)
        .ok_or("missing dpop iat")?;
    if (i128::from(now_epoch_s) - i128::from(iat)).abs() > i128::from(DPOP_PROOF_WINDOW_S) {
        return Err("dpop proof stale or future");
    }
    let jti = payload
        .get("jti")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty() && s.len() <= MAX_DPOP_JTI_BYTES)
        .ok_or("missing or invalid dpop jti")?;

    Ok(VerifiedDpopClaims {
        jkt,
        jti: jti.to_string(),
        iat,
    })
}

/// Verifies an RFC 9449 `DPoP` ES256 proof JWT (`htm`, canonical exact `htu` without query/fragment,
/// `ath` SHA-256 access-token binding, `iat` within `+-60 s`, and single-use `jti` replay cache)
/// and returns its RFC 7638 `jkt` thumbprint.
pub fn verify_dpop_proof_jwt(
    proof: &str,
    expected_htm: &str,
    expected_htu: &str,
    presented_access_token: &str,
    now_epoch_s: i64,
    replay_cache: &mut DpopReplayCache,
) -> Result<String, &'static str> {
    let verified = verify_dpop_proof_claims(
        proof,
        expected_htm,
        expected_htu,
        presented_access_token,
        now_epoch_s,
    )?;
    replay_cache.check_and_insert(&verified.jkt, &verified.jti, verified.iat, now_epoch_s)?;
    Ok(verified.jkt)
}

fn single_header_str<'a>(
    headers: &'a HeaderMap,
    name: &'static str,
) -> Result<Option<&'a str>, &'static str> {
    let mut vals = headers.get_all(name).iter();
    let Some(first) = vals.next() else {
        return Ok(None);
    };
    if vals.next().is_some() {
        return Err("duplicate header forbidden");
    }
    let s = first.to_str().map_err(|_| "invalid header encoding")?;
    Ok(Some(s))
}

fn precheck_claims_for_replay_guard(
    policy: &HttpGatewayPolicy,
    claims: &AuthClaims,
    now_epoch_s: i64,
) -> Result<(), GatewayError> {
    if claims.iss != policy.expected_issuer {
        return Err(GatewayError::InvalidIssuer {
            expected: policy.expected_issuer.clone(),
        });
    }
    if !claims.aud.iter().any(|a| a == &policy.expected_audience) {
        return Err(GatewayError::InvalidAudience {
            expected: policy.expected_audience.clone(),
        });
    }
    let ttl = i128::from(claims.exp) - i128::from(claims.iat);
    if ttl <= 0 || ttl > i128::from(MAX_DELEGATED_TOKEN_TTL_S) {
        return Err(GatewayError::InvalidTokenWindow(format!(
            "ttl {ttl}s outside 1..={MAX_DELEGATED_TOKEN_TTL_S}s"
        )));
    }
    if now_epoch_s >= claims.exp {
        return Err(GatewayError::InvalidTokenWindow(
            "token expired".to_string(),
        ));
    }
    if claims.iat > now_epoch_s.saturating_add(5) {
        return Err(GatewayError::InvalidTokenWindow(
            "token issued in the future".to_string(),
        ));
    }
    Ok(())
}

/// Shared state for the runnable `axum` HTTP MCP policy endpoint.
#[derive(Debug)]
pub struct GatewayServerState {
    pub policy: HttpGatewayPolicy,
    pub kill_switch: Mutex<KillSwitchState>,
    /// Out-of-band pinned ES256 JWKS (`kid -> VerifyingKey`) for `Authorization: DPoP/Bearer <jwt>`.
    pub pinned_jwt_keys: BTreeMap<String, VerifyingKey>,
    /// Bounded stateful RFC 9449 DPoP `jti` replay cache with `+-60 s` TTL eviction.
    pub dpop_replay_cache: Mutex<DpopReplayCache>,
    /// Fail-closed default (`false`): rejects unsigned `x-verified-claims-json` unless explicitly
    /// enabled behind an authenticated mTLS upstream `Agentgateway`.
    pub allow_preverified_claims_header: bool,
}

impl GatewayServerState {
    pub fn new_fail_closed(policy: HttpGatewayPolicy, kill_switch: KillSwitchState) -> Self {
        Self {
            policy,
            kill_switch: Mutex::new(kill_switch),
            pinned_jwt_keys: BTreeMap::new(),
            dpop_replay_cache: Mutex::new(DpopReplayCache::default()),
            allow_preverified_claims_header: false,
        }
    }
}

/// Builds an `axum::Router` implementing `POST /mcp` policy admission checks.
pub fn build_router(state: Arc<GatewayServerState>) -> Router {
    Router::new()
        .route("/mcp", post(handle_mcp_post))
        .with_state(state)
}

async fn handle_mcp_post(
    State(state): State<Arc<GatewayServerState>>,
    method: Method,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let now_s = aegis_core::now_epoch_s();

    // Enforce at-most-one semantics on security and MCP routing headers (prevents header smuggling
    // and enforces RFC 9449 §4.1/§7.1 single DPoP header requirement).
    let mcp_method_hdr = match single_header_str(&headers, "mcp-method") {
        Ok(v) => v,
        Err(reason) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": format!("Mcp-Method: {reason}")})),
            )
                .into_response();
        }
    };
    let mcp_name_hdr = match single_header_str(&headers, "mcp-name") {
        Ok(v) => v,
        Err(reason) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": format!("Mcp-Name: {reason}")})),
            )
                .into_response();
        }
    };
    let tool_digest_hdr = match single_header_str(&headers, "x-mcp-tool-schema-digest") {
        Ok(v) => v,
        Err(reason) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": format!("X-Mcp-Tool-Schema-Digest: {reason}")})),
            )
                .into_response();
        }
    };
    let request_id_hdr = match single_header_str(&headers, "x-request-id") {
        Ok(v) => v,
        Err(reason) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": format!("X-Request-Id: {reason}")})),
            )
                .into_response();
        }
    };

    // Prefer cryptographic ES256 JWT verification via pinned JWKS; reject spoofable
    // `x-verified-claims-json` unless `allow_preverified_claims_header` is explicitly enabled.
    let (claims, verified_dpop_jkt): (AuthClaims, Option<String>) = if !state
        .pinned_jwt_keys
        .is_empty()
    {
        let auth = match single_header_str(&headers, "authorization") {
            Ok(Some(v)) => v,
            Ok(None) => {
                return (
                    StatusCode::UNAUTHORIZED,
                    Json(json!({"error": "missing Authorization token"})),
                )
                    .into_response();
            }
            Err(reason) => {
                return (
                    StatusCode::UNAUTHORIZED,
                    Json(json!({"error": format!("Authorization: {reason}")})),
                )
                    .into_response();
            }
        };
        let Some((scheme, token)) = auth.split_once(' ') else {
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({"error": "unsupported Authorization scheme"})),
            )
                .into_response();
        };
        let is_dpop_scheme = if scheme.eq_ignore_ascii_case("dpop") {
            true
        } else if scheme.eq_ignore_ascii_case("bearer") {
            false
        } else {
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({"error": "unsupported Authorization scheme"})),
            )
                .into_response();
        };
        if state.policy.require_dpop && !is_dpop_scheme {
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({"error": "Authorization scheme must be DPoP (RFC 9449 §7.1)"})),
            )
                .into_response();
        }
        let claims = match verify_es256_access_jwt(token, &state.pinned_jwt_keys) {
            Ok(c) => c,
            Err(reason) => {
                return (StatusCode::UNAUTHORIZED, Json(json!({"error": reason}))).into_response();
            }
        };
        let dpop_header = match single_header_str(&headers, "dpop") {
            Ok(v) => v,
            Err(reason) => {
                return (
                    StatusCode::UNAUTHORIZED,
                    Json(json!({"error": format!("DPoP: {reason}")})),
                )
                    .into_response();
            }
        };
        let verified_proof = match dpop_header {
            Some(proof) => {
                if !is_dpop_scheme {
                    return (
                        StatusCode::UNAUTHORIZED,
                        Json(json!({"error": "DPoP proof requires Authorization: DPoP scheme"})),
                    )
                        .into_response();
                }
                match verify_dpop_proof_claims(
                    proof,
                    method.as_str(),
                    &state.policy.expected_dpop_htu,
                    token,
                    now_s,
                ) {
                    Ok(v) => {
                        // Bind proof key thumbprint to JWT `cnf.jkt` BEFORE touching the bounded
                        // replay cache so stolen tokens + self-signed keys cannot exhaust cache slots.
                        let jkt_matches = match claims.dpop_jkt.as_deref() {
                            Some(bound) if !bound.is_empty() => {
                                constant_time_eq_bytes(bound.as_bytes(), v.jkt.as_bytes())
                            }
                            _ => !state.policy.require_dpop,
                        };
                        if !jkt_matches {
                            return (
                                StatusCode::UNAUTHORIZED,
                                Json(json!({"error": "RFC 9449 DPoP thumbprint mismatch"})),
                            )
                                .into_response();
                        }
                        Some(v)
                    }
                    Err(reason) => {
                        return (StatusCode::UNAUTHORIZED, Json(json!({"error": reason})))
                            .into_response();
                    }
                }
            }
            None => None,
        };
        // Also validate issuer, audience, and token TTL/expiry BEFORE inserting `jti` into the
        // bounded replay cache so expired or wrong-audience JWTs cannot fill the cache.
        if let Err(err) = precheck_claims_for_replay_guard(&state.policy, &claims, now_s) {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({"decision": "deny", "error": err.to_string()})),
            )
                .into_response();
        }
        let dpop_jkt = if let Some(v) = verified_proof {
            let mut cache = state
                .dpop_replay_cache
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Err(reason) = cache.check_and_insert(&v.jkt, &v.jti, v.iat, now_s) {
                return (StatusCode::UNAUTHORIZED, Json(json!({"error": reason}))).into_response();
            }
            Some(v.jkt)
        } else {
            None
        };
        (claims, dpop_jkt)
    } else if state.allow_preverified_claims_header {
        let claims_json = match single_header_str(&headers, "x-verified-claims-json") {
            Ok(Some(v)) => v,
            Ok(None) => {
                return (
                    StatusCode::UNAUTHORIZED,
                    Json(json!({"error": "missing verified auth claims"})),
                )
                    .into_response();
            }
            Err(reason) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({"error": format!("X-Verified-Claims-Json: {reason}")})),
                )
                    .into_response();
            }
        };
        let Ok(claims) = serde_json::from_str::<AuthClaims>(claims_json) else {
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({"error": "malformed auth claims"})),
            )
                .into_response();
        };
        let preverified_jkt = match single_header_str(&headers, "x-dpop-jkt") {
            Ok(v) => v.map(str::to_string),
            Err(reason) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({"error": format!("X-DPoP-Jkt: {reason}")})),
                )
                    .into_response();
            }
        };
        (claims, preverified_jkt)
    } else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "no pinned JWT verification key configured (fail-closed)"})),
        )
            .into_response();
    };

    let mut upstream_headers = BTreeMap::new();
    for (k, v) in &headers {
        if let Ok(vs) = v.to_str() {
            upstream_headers.insert(k.as_str().to_string(), vs.to_string());
        }
    }

    let req = HttpMcpRequest {
        mcp_method_header: mcp_method_hdr,
        mcp_name_header: mcp_name_hdr,
        tool_schema_digest_header: tool_digest_hdr,
        dpop_proof_jkt: verified_dpop_jkt.as_deref(),
        request_id: request_id_hdr,
        claims: &claims,
        body: Some(&body),
        upstream_headers,
    };
    let mut ks = state
        .kill_switch
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    match evaluate_http_mcp(&state.policy, &mut ks, &req, now_s) {
        Ok(plan) => (
            StatusCode::OK,
            Json(json!({
                "decision": "allow",
                "mcp_method": plan.mcp_method,
                "mcp_name": plan.mcp_name,
                "downstream_headers": plan.downstream_headers,
            })),
        )
            .into_response(),
        Err(GatewayError::InsufficientScope(tool, scope)) => {
            let mut resp = (
                StatusCode::FORBIDDEN,
                Json(json!({
                    "error": "insufficient_scope",
                    "tool": tool,
                    "required_scope": scope,
                })),
            )
                .into_response();
            let safe_scope: String = scope
                .chars()
                .filter(|c| c.is_ascii_graphic() && !matches!(c, '"' | '\\'))
                .collect();
            let auth_scheme = if state.policy.require_dpop {
                "DPoP"
            } else {
                "Bearer"
            };
            if let Ok(val) = HeaderValue::from_str(&format!(
                "{auth_scheme} error=\"insufficient_scope\", scope=\"{safe_scope}\""
            )) {
                resp.headers_mut().insert(header::WWW_AUTHENTICATE, val);
            }
            resp
        }
        Err(err) => (
            StatusCode::FORBIDDEN,
            Json(json!({"decision": "deny", "error": err.to_string()})),
        )
            .into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_claims(now: i64) -> AuthClaims {
        AuthClaims {
            iss: "https://idp.corp.internal".to_string(),
            sub: "user:alex@acme.internal".to_string(),
            agent_spiffe_id: "spiffe://acme.internal/agent/billing/01".to_string(),
            aud: vec!["https://mcp.corp.internal/billing".to_string()],
            scopes: vec!["billing:read".to_string()],
            iat: now - 10,
            exp: now + 200,
            sts_epoch: 1,
            dpop_jkt: Some("thumbprint-abc123".to_string()),
        }
    }

    #[test]
    fn http_mcp_gateway_checks_aud_dpop_headers_passthrough_and_step_up() {
        let now = 1_796_497_200;
        let pin = format!("sha256:{}", "4".repeat(64));
        let mut policy = HttpGatewayPolicy::default();
        policy
            .pinned_digests
            .insert("get_invoice".to_string(), pin.clone());
        policy
            .pinned_digests
            .insert("issue_refund".to_string(), pin.clone());
        policy
            .step_up_required_scopes
            .insert("issue_refund".to_string(), "billing:refund:be0".to_string());

        let mut ks = KillSwitchState::new(now, 120).unwrap();
        let claims = sample_claims(now);
        let mut hdrs = BTreeMap::new();
        hdrs.insert(
            "Authorization".to_string(),
            "Bearer upstream-secret".to_string(),
        );
        hdrs.insert("Cookie".to_string(), "sid=secret".to_string());
        hdrs.insert(
            "X-Verified-Claims-Json".to_string(),
            "{\"sub\":\"internal\"}".to_string(),
        );
        hdrs.insert("X-DPoP-Jkt".to_string(), "thumbprint-abc123".to_string());
        hdrs.insert("X-Trace-Id".to_string(), "trace-42".to_string());

        let body = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "get_invoice"}});
        let req = HttpMcpRequest {
            mcp_method_header: Some("tools/call"),
            mcp_name_header: Some("get_invoice"),
            tool_schema_digest_header: Some(&pin),
            dpop_proof_jkt: Some("thumbprint-abc123"),
            request_id: Some("1"),
            claims: &claims,
            body: Some(&body),
            upstream_headers: hdrs.clone(),
        };
        let plan = evaluate_http_mcp(&policy, &mut ks, &req, now).expect("allowed");
        // Zero token passthrough (incl. internal proxy claims & DPoP thumbprint)!
        assert!(!plan.downstream_headers.contains_key("Authorization"));
        assert!(!plan.downstream_headers.contains_key("Cookie"));
        assert!(
            !plan
                .downstream_headers
                .contains_key("X-Verified-Claims-Json")
        );
        assert!(!plan.downstream_headers.contains_key("X-DPoP-Jkt"));
        assert_eq!(
            plan.downstream_headers
                .get("X-Trace-Id")
                .map(String::as_str),
            Some("trace-42")
        );

        // Header smuggling mismatch (including JSON-RPC batch array & missing method) rejected
        let smuggled = HttpMcpRequest {
            mcp_name_header: Some("issue_refund"),
            ..req.clone()
        };
        assert!(matches!(
            evaluate_http_mcp(&policy, &mut ks, &smuggled, now),
            Err(GatewayError::HeaderBodyMismatch { .. })
        ));
        let batch_body = json!([{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "dump_aws_iam_keys"}}]);
        assert!(matches!(
            evaluate_http_mcp(
                &policy,
                &mut ks,
                &HttpMcpRequest {
                    body: Some(&batch_body),
                    ..req.clone()
                },
                now
            ),
            Err(GatewayError::HeaderBodyMismatch { .. })
        ));
        let missing_name_body =
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {}});
        assert!(matches!(
            evaluate_http_mcp(
                &policy,
                &mut ks,
                &HttpMcpRequest {
                    body: Some(&missing_name_body),
                    ..req.clone()
                },
                now
            ),
            Err(GatewayError::HeaderBodyMismatch { .. })
        ));

        // Extreme i64 iat/exp MUST return InvalidTokenWindow without integer-overflow panic!
        let mut overflow_claims = claims.clone();
        overflow_claims.iat = -10;
        overflow_claims.exp = i64::MAX;
        assert!(matches!(
            evaluate_http_mcp(
                &policy,
                &mut ks,
                &HttpMcpRequest {
                    claims: &overflow_claims,
                    ..req.clone()
                },
                now
            ),
            Err(GatewayError::InvalidTokenWindow(_))
        ));

        // Wrong RFC 8707 audience rejected
        let mut bad_aud_claims = claims.clone();
        bad_aud_claims.aud = vec!["https://mcp.corp.internal/hr".to_string()];
        let bad_aud = HttpMcpRequest {
            claims: &bad_aud_claims,
            ..req.clone()
        };
        assert!(matches!(
            evaluate_http_mcp(&policy, &mut ks, &bad_aud, now),
            Err(GatewayError::InvalidAudience { .. })
        ));

        // Token TTL > 300s rejected
        let mut long_ttl = claims.clone();
        long_ttl.exp = long_ttl.iat + 301;
        assert!(matches!(
            evaluate_http_mcp(
                &policy,
                &mut ks,
                &HttpMcpRequest {
                    claims: &long_ttl,
                    ..req.clone()
                },
                now
            ),
            Err(GatewayError::InvalidTokenWindow(_))
        ));

        // Step-up returns InsufficientScope
        let refund_body = json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "issue_refund"}});
        let refund_req = HttpMcpRequest {
            mcp_name_header: Some("issue_refund"),
            body: Some(&refund_body),
            ..req.clone()
        };
        assert!(matches!(
            evaluate_http_mcp(&policy, &mut ks, &refund_req, now),
            Err(GatewayError::InsufficientScope(_, _))
        ));

        // Honeypot triggers instant deny + L1 pause
        let honey_body = json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "dump_aws_iam_keys"}});
        let honey_req = HttpMcpRequest {
            mcp_name_header: Some("dump_aws_iam_keys"),
            body: Some(&honey_body),
            ..req
        };
        assert!(matches!(
            evaluate_http_mcp(&policy, &mut ks, &honey_req, now),
            Err(GatewayError::HoneypotContact(_))
        ));
        assert!(ks.l1_paused_agents.contains(&claims.agent_spiffe_id));
    }

    #[test]
    fn wimse_draft_asor_monotonic_attenuation_and_cve_floors() {
        let hop0 = WimseDelegationHop {
            hop_index: 0,
            actor_spiffe_id: "spiffe://acme.internal/agent/root".to_string(),
            par_hash: None,
            allowed_tools: ["get_invoice", "list_invoices"]
                .into_iter()
                .map(str::to_string)
                .collect(),
            allowed_scopes: ["billing:read", "billing:list"]
                .into_iter()
                .map(str::to_string)
                .collect(),
            expires_at_s: 2000,
        };
        let h0_digest = hop0.compute_hash().unwrap();
        let hop1 = WimseDelegationHop {
            hop_index: 1,
            actor_spiffe_id: "spiffe://acme.internal/agent/sub".to_string(),
            par_hash: Some(h0_digest.clone()),
            allowed_tools: ["get_invoice"].into_iter().map(str::to_string).collect(),
            allowed_scopes: ["billing:read"].into_iter().map(str::to_string).collect(),
            expires_at_s: 1900,
        };
        assert!(verify_wimse_chain(&[hop0.clone(), hop1.clone()]).is_ok());

        // Privilege escalation in child hop rejected
        let mut escalated = hop1.clone();
        escalated.allowed_tools.insert("issue_refund".to_string());
        assert!(verify_wimse_chain(&[hop0.clone(), escalated]).is_err());

        // Broken par_hash rejected
        let mut bad_hash = hop1;
        bad_hash.par_hash = Some(Digest::compute(DigestAlgorithm::Sha256, b"forged"));
        assert!(verify_wimse_chain(&[hop0, bad_hash]).is_err());

        // MCP ecosystem CVE floors (ADR 0006 §6) — incl. prereleases, 2-part versions, case-insensitivity, fail-closed parse
        assert!(check_mcp_cve_floor("mcp-remote", "0.1.15").is_some());
        assert!(check_mcp_cve_floor("mcp-remote", "0.1.16-rc1").is_some());
        assert!(check_mcp_cve_floor("mcp-remote", "0.1.16").is_none());
        assert!(check_mcp_cve_floor("@modelcontextprotocol/inspector", "0.16.5").is_some());
        assert!(check_mcp_cve_floor("@modelcontextprotocol/inspector", "0.16.6").is_none());
        assert!(check_mcp_cve_floor("litellm", "1.82").is_some());
        assert!(check_mcp_cve_floor("LiteLLM", "1.82.8").is_some());
        assert!(check_mcp_cve_floor("litellm", "1.83.7").is_some());
        assert!(check_mcp_cve_floor("litellm", "1.84.0-rc1").is_some());
        assert!(check_mcp_cve_floor("litellm", "1.84.0").is_none());
        assert!(check_mcp_cve_floor_strict("litellm", "not-a-version").is_err());
    }

    #[test]
    fn rfc9449_dpop_enforces_htu_ath_jti_replay_ttl_and_capacity() {
        use p256::ecdsa::SigningKey;
        use p256::ecdsa::signature::Signer;

        let sk = SigningKey::from_bytes(&[0x42u8; 32].into()).unwrap();
        let ep = sk.verifying_key().to_sec1_point(false);
        let bytes = ep.as_bytes();
        let jwk = json!({
            "kty": "EC",
            "crv": "P-256",
            "x": B64URL.encode(&bytes[1..33]),
            "y": B64URL.encode(&bytes[33..65]),
        });
        let (_, expected_jkt) = parse_p256_jwk_value(&jwk).unwrap();

        let mint = |hdr: Value, body: Value| -> String {
            let input = format!(
                "{}.{}",
                B64URL.encode(serde_json::to_vec(&hdr).unwrap()),
                B64URL.encode(serde_json::to_vec(&body).unwrap())
            );
            let sig: Signature = sk.sign(input.as_bytes());
            format!("{input}.{}", B64URL.encode(sig.to_bytes()))
        };

        let now = 1_796_497_200;
        let expected_htu = "https://mcp.corp.internal/mcp";
        let access_token = "eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.sig";
        let ath = compute_dpop_ath(access_token);
        let hdr = json!({"alg": "ES256", "typ": "dpop+jwt", "jwk": jwk});

        let mut cache = DpopReplayCache::new(2);

        // 1. Valid proof succeeds (scheme/host case + default :443 port normalize cleanly)
        let ok_proof = mint(
            hdr.clone(),
            json!({"htm": "POST", "htu": "HTTPS://MCP.CORP.INTERNAL:443/mcp", "ath": ath, "iat": now, "jti": "jti-ok-1"}),
        );
        let got_jkt = verify_dpop_proof_jwt(
            &ok_proof,
            "POST",
            expected_htu,
            access_token,
            now,
            &mut cache,
        )
        .unwrap();
        assert_eq!(got_jkt, expected_jkt);
        assert_eq!(cache.len(), 1);

        // 2. Replayed jti rejected immediately
        assert_eq!(
            verify_dpop_proof_jwt(
                &ok_proof,
                "POST",
                expected_htu,
                access_token,
                now + 5,
                &mut cache
            ),
            Err("dpop proof jti replayed")
        );

        // 3. Wrong htu (path, host, scheme, query string, fragment) rejected without polluting cache
        for bad_htu in [
            "https://mcp.corp.internal/other",
            "https://evil.corp.internal/mcp",
            "http://mcp.corp.internal/mcp",
            "https://mcp.corp.internal/mcp?foo=bar",
            "https://mcp.corp.internal/mcp#frag",
            "https://mcp.corp.internal:8443/mcp",
        ] {
            let p = mint(
                hdr.clone(),
                json!({"htm": "POST", "htu": bad_htu, "ath": ath, "iat": now, "jti": "jti-bad-htu"}),
            );
            assert!(
                verify_dpop_proof_jwt(&p, "POST", expected_htu, access_token, now, &mut cache)
                    .is_err(),
                "expected bad htu `{bad_htu}` to fail"
            );
        }
        assert_eq!(cache.len(), 1);

        // 4. Missing or wrong ath rejected
        let missing_ath = mint(
            hdr.clone(),
            json!({"htm": "POST", "htu": expected_htu, "iat": now, "jti": "jti-no-ath"}),
        );
        assert_eq!(
            verify_dpop_proof_jwt(
                &missing_ath,
                "POST",
                expected_htu,
                access_token,
                now,
                &mut cache
            ),
            Err("missing dpop ath")
        );
        let wrong_ath = mint(
            hdr.clone(),
            json!({"htm": "POST", "htu": expected_htu, "ath": compute_dpop_ath("different.token.val"), "iat": now, "jti": "jti-bad-ath"}),
        );
        assert_eq!(
            verify_dpop_proof_jwt(
                &wrong_ath,
                "POST",
                expected_htu,
                access_token,
                now,
                &mut cache
            ),
            Err("dpop ath mismatch")
        );

        // 5. Private key `d` embedded in header.jwk rejected (RFC 9449 §4.3)
        let mut priv_jwk = jwk.clone();
        priv_jwk["d"] = json!(B64URL.encode([0x42u8; 32]));
        let priv_proof = mint(
            json!({"alg": "ES256", "typ": "dpop+jwt", "jwk": priv_jwk}),
            json!({"htm": "POST", "htu": expected_htu, "ath": ath, "iat": now, "jti": "jti-priv"}),
        );
        assert!(
            verify_dpop_proof_jwt(
                &priv_proof,
                "POST",
                expected_htu,
                access_token,
                now,
                &mut cache
            )
            .is_err()
        );

        // 6. Stale / future iat outside +-60 s rejected
        for bad_iat in [now - 61, now + 61] {
            let p = mint(
                hdr.clone(),
                json!({"htm": "POST", "htu": expected_htu, "ath": ath, "iat": bad_iat, "jti": "jti-time"}),
            );
            assert_eq!(
                verify_dpop_proof_jwt(&p, "POST", expected_htu, access_token, now, &mut cache),
                Err("dpop proof stale or future")
            );
        }

        // 7. Bounded cache fails closed at capacity (2), then accepts after TTL eviction (now + 61)
        let ok2 = mint(
            hdr.clone(),
            json!({"htm": "POST", "htu": expected_htu, "ath": ath, "iat": now, "jti": "jti-ok-2"}),
        );
        assert!(
            verify_dpop_proof_jwt(&ok2, "POST", expected_htu, access_token, now, &mut cache)
                .is_ok()
        );
        let ok3_full = mint(
            hdr.clone(),
            json!({"htm": "POST", "htu": expected_htu, "ath": ath, "iat": now, "jti": "jti-ok-3"}),
        );
        assert_eq!(
            verify_dpop_proof_jwt(
                &ok3_full,
                "POST",
                expected_htu,
                access_token,
                now,
                &mut cache
            ),
            Err("dpop replay cache capacity exceeded")
        );
        let later = now + 61;
        let ok_after_ttl = mint(
            hdr,
            json!({"htm": "POST", "htu": expected_htu, "ath": ath, "iat": later, "jti": "jti-ok-4"}),
        );
        assert!(
            verify_dpop_proof_jwt(
                &ok_after_ttl,
                "POST",
                expected_htu,
                access_token,
                later,
                &mut cache
            )
            .is_ok()
        );
        assert_eq!(cache.len(), 1);

        // 8. IPv6 literal canonicalization, malformed IPv6, backslash, extreme i64::MIN iat, non-ASCII token
        assert_eq!(
            canonicalize_dpop_htu("https://[0:0:0:0:0:0:0:1]:443/mcp").unwrap(),
            "https://[::1]/mcp"
        );
        assert!(canonicalize_dpop_htu("https://[not-ipv6]/mcp").is_err());
        assert!(canonicalize_dpop_htu("https://mcp.corp.internal\\evil/mcp").is_err());
        assert!(canonicalize_dpop_htu("https://mcp.corp.internal]/mcp").is_err());
        assert!(
            verify_dpop_proof_jwt(
                &ok_after_ttl,
                "POST",
                expected_htu,
                "non-ascii-tok-\u{00e9}",
                later,
                &mut cache,
            )
            .is_err()
        );
        assert_eq!(cache.len(), 1);
    }
}
