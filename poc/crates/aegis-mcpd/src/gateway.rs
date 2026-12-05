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

    // Check optional JSON-RPC body consistency against routing headers (blocks header smuggling).
    if let Some(body) = req.body {
        if let Some(bm) = body.get("method").and_then(Value::as_str)
            && bm != mcp_method
        {
            return Err(GatewayError::HeaderBodyMismatch {
                field: "method",
                header_val: mcp_method.to_string(),
                body_val: bm.to_string(),
            });
        }
        if mcp_method == "tools/call"
            && let Some(bn) = body
                .get("params")
                .and_then(|p| p.get("name"))
                .and_then(Value::as_str)
            && bn != mcp_name
        {
            return Err(GatewayError::HeaderBodyMismatch {
                field: "params.name",
                header_val: mcp_name.to_string(),
                body_val: bn.to_string(),
            });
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

    // Short-lived token window (<= 300 s, not expired).
    let ttl = req.claims.exp - req.claims.iat;
    if ttl <= 0 || ttl > MAX_DELEGATED_TOKEN_TTL_S {
        return Err(GatewayError::InvalidTokenWindow(format!(
            "ttl {ttl}s outside 1..={MAX_DELEGATED_TOKEN_TTL_S}s"
        )));
    }
    if now_epoch_s >= req.claims.exp {
        return Err(GatewayError::InvalidTokenWindow(
            "token expired".to_string(),
        ));
    }
    if req.claims.iat > now_epoch_s + 5 {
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

    // Zero token passthrough: strip caller Authorization, DPoP, and Cookie headers!
    let mut downstream_headers = BTreeMap::new();
    for (k, v) in &req.upstream_headers {
        let low = k.to_ascii_lowercase();
        if matches!(
            low.as_str(),
            "authorization" | "dpop" | "cookie" | "proxy-authorization" | "x-api-key"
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

pub fn check_mcp_cve_floor(package: &str, version: &str) -> Option<CveFloorViolation> {
    let parsed = parse_semver_triple(version)?;
    let (min, cve) = match package {
        "mcp-remote" => ((0, 1, 16), "CVE-2025-6514"),
        "@modelcontextprotocol/inspector" | "mcp-inspector" => {
            ((0, 16, 6), "CVE-2025-49596 / CVE-2025-58444")
        }
        "litellm" => ((1, 84, 0), "CVE-2026-30623 / Mar-2026 PyPI poison"),
        _ => return None,
    };
    if parsed < min {
        Some(CveFloorViolation {
            package: package.to_string(),
            installed: parsed,
            minimum: min,
            cve,
        })
    } else {
        None
    }
}

fn parse_semver_triple(raw: &str) -> Option<(u32, u32, u32)> {
    let trimmed = raw.trim().trim_start_matches('v');
    let base = trimmed.split(['-', '+']).next()?;
    let mut parts = base.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    let patch = parts.next()?.parse().ok()?;
    Some((major, minor, patch))
}

/// Shared state for the runnable `axum` HTTP MCP policy endpoint.
#[derive(Debug)]
pub struct GatewayServerState {
    pub policy: HttpGatewayPolicy,
    pub kill_switch: Mutex<KillSwitchState>,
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
    // POC header-supplied verified claims JSON (in production Agentgateway verifies JWT/mTLS first).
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
        dpop_proof_jkt: h_str("x-dpop-jkt"),
        request_id: h_str("x-request-id"),
        claims: &claims,
        body: Some(&body),
        upstream_headers,
    };
    let now_s = chrono::Utc::now().timestamp();
    let mut ks = state.kill_switch.lock().expect("kill switch lock");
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
            if let Ok(val) = HeaderValue::from_str(&format!(
                "Bearer error=\"insufficient_scope\", scope=\"{scope}\""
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
        // Zero token passthrough!
        assert!(!plan.downstream_headers.contains_key("Authorization"));
        assert!(!plan.downstream_headers.contains_key("Cookie"));
        assert_eq!(
            plan.downstream_headers
                .get("X-Trace-Id")
                .map(String::as_str),
            Some("trace-42")
        );

        // Header smuggling mismatch rejected
        let smuggled = HttpMcpRequest {
            mcp_name_header: Some("issue_refund"),
            ..req.clone()
        };
        assert!(matches!(
            evaluate_http_mcp(&policy, &mut ks, &smuggled, now),
            Err(GatewayError::HeaderBodyMismatch { .. })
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

        // MCP ecosystem CVE floors (ADR 0006 §6)
        assert!(check_mcp_cve_floor("mcp-remote", "0.1.15").is_some());
        assert!(check_mcp_cve_floor("mcp-remote", "0.1.16").is_none());
        assert!(check_mcp_cve_floor("@modelcontextprotocol/inspector", "0.16.5").is_some());
        assert!(check_mcp_cve_floor("@modelcontextprotocol/inspector", "0.16.6").is_none());
        assert!(check_mcp_cve_floor("litellm", "1.82.8").is_some());
        assert!(check_mcp_cve_floor("litellm", "1.83.7").is_some());
        assert!(check_mcp_cve_floor("litellm", "1.84.0").is_none());
    }
}
