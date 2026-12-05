//! `MCP 2026-07-28` HTTP policy gateway (ADR 0003 §1-2, ADR 0006 §6).
//!
//! Enforces zero-body `Mcp-Method` / `Mcp-Name` routing headers, OAuth 2.1 + `RFC 8707` `aud`
//! audience binding, `RFC 9207` `iss`, `RFC 9449` DPoP thumbprint check, `<= 300 s` token TTL,
//! zero upstream token passthrough, `WIMSE draft-asor` monotonic `par_hash` attenuation,
//! pinned `<alg>:<hex>` tool schema digests, honeypot decoy detection, and `403 insufficient_scope`.

use crate::DEFAULT_HONEYPOT_TOOLS;
use aegis_core::{
    Digest, DigestAlgorithm, KillSwitchLevel, KillSwitchState, jcs_canonical_bytes_no_floats,
};
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use thiserror::Error;

/// Maximum delegated OAuth token TTL per ADR 0003 §5 / ADR 0004 §3 (`300 s`).
pub const MAX_DELEGATED_TOKEN_TTL_S: i64 = 300;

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

    // RFC 9449 DPoP sender-constrained token check.
    if policy.require_dpop {
        match (&req.claims.dpop_jkt, req.dpop_proof_jkt) {
            (Some(bound), Some(presented)) if !bound.is_empty() && bound == presented => {}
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

/// Parses an RFC 7517 P-256 EC public JWK object and computes its verifying key + RFC 7638 thumbprint.
pub fn parse_p256_jwk_value(v: &Value) -> Result<(VerifyingKey, String), &'static str> {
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

/// Verifies an RFC 9449 `DPoP` ES256 proof JWT and returns its RFC 7638 `jkt` thumbprint.
fn verify_dpop_proof_jwt(proof: &str, now_epoch_s: i64) -> Result<String, &'static str> {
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
    if payload.get("htm").and_then(Value::as_str) != Some("POST") {
        return Err("dpop htm must be POST");
    }
    let iat = payload
        .get("iat")
        .and_then(Value::as_i64)
        .ok_or("missing dpop iat")?;
    if (i128::from(now_epoch_s) - i128::from(iat)).abs() > 60 {
        return Err("dpop proof stale or future");
    }
    Ok(jkt)
}

/// Shared state for the runnable `axum` HTTP MCP policy endpoint.
#[derive(Debug)]
pub struct GatewayServerState {
    pub policy: HttpGatewayPolicy,
    pub kill_switch: Mutex<KillSwitchState>,
    /// Out-of-band pinned ES256 JWKS (`kid -> VerifyingKey`) for `Authorization: Bearer/DPoP <jwt>`.
    pub pinned_jwt_keys: BTreeMap<String, VerifyingKey>,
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
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let h_str = |name: &str| headers.get(name).and_then(|v| v.to_str().ok());
    let now_s = aegis_core::now_epoch_s();

    // Prefer cryptographic ES256 JWT verification via pinned JWKS; reject spoofable
    // `x-verified-claims-json` unless `allow_preverified_claims_header` is explicitly enabled.
    let (claims, verified_dpop_jkt): (AuthClaims, Option<String>) =
        if !state.pinned_jwt_keys.is_empty() {
            let Some(auth) = h_str("authorization") else {
                return (
                    StatusCode::UNAUTHORIZED,
                    Json(json!({"error": "missing Authorization token"})),
                )
                    .into_response();
            };
            let token = auth
                .strip_prefix("DPoP ")
                .or_else(|| auth.strip_prefix("Bearer "))
                .unwrap_or("");
            let claims = match verify_es256_access_jwt(token, &state.pinned_jwt_keys) {
                Ok(c) => c,
                Err(reason) => {
                    return (StatusCode::UNAUTHORIZED, Json(json!({"error": reason})))
                        .into_response();
                }
            };
            let dpop_jkt = match h_str("dpop") {
                Some(proof) => match verify_dpop_proof_jwt(proof, now_s) {
                    Ok(jkt) => Some(jkt),
                    Err(reason) => {
                        return (StatusCode::UNAUTHORIZED, Json(json!({"error": reason})))
                            .into_response();
                    }
                },
                None => None,
            };
            (claims, dpop_jkt)
        } else if state.allow_preverified_claims_header {
            let Some(claims_json) = h_str("x-verified-claims-json") else {
                return (
                    StatusCode::UNAUTHORIZED,
                    Json(json!({"error": "missing verified auth claims"})),
                )
                    .into_response();
            };
            let Ok(claims) = serde_json::from_str::<AuthClaims>(claims_json) else {
                return (
                    StatusCode::UNAUTHORIZED,
                    Json(json!({"error": "malformed auth claims"})),
                )
                    .into_response();
            };
            (claims, h_str("x-dpop-jkt").map(str::to_string))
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
        mcp_method_header: h_str("mcp-method"),
        mcp_name_header: h_str("mcp-name"),
        tool_schema_digest_header: h_str("x-mcp-tool-schema-digest"),
        dpop_proof_jkt: verified_dpop_jkt.as_deref(),
        request_id: h_str("x-request-id"),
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
            if let Ok(val) = HeaderValue::from_str(&format!(
                "Bearer error=\"insufficient_scope\", scope=\"{safe_scope}\""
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
}
