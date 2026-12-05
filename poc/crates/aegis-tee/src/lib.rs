#![forbid(unsafe_code)]
//! Fail-closed `Trustee v0.23.0` / `veraison/rust-ear v0.6.0` EAR draft-04 composite CPU+GPU
//! JWT verifier (ADR 0010 Box 2).
//!
//! Enforces all mandatory fail-closed mitigations:
//! 1. **Ignores inline self-asserted `header.jwk`** (`broker.rs:374`) and resolves `kid` strictly
//!    against an out-of-band pinned `TrustedJwks` store (with optional hard reject of inline headers).
//! 2. **Explicitly enforces `iat`, `exp`, and `0 < exp - iat <= 300`** (`rust-ear` `from_jwt()`
//!    clears mandatory `exp` validation by default).
//! 3. **Rejects `ear_raw_evidence: null`** (`rust-ear v0.6.0` `src/ear/mod.rs:340`).
//! 4. **Cross-binds server-issued `challenge_nonce`** across `cpu0.runtime_data.challenge_nonce`,
//!    `cpu0.report_data == sha256(JCS(runtime_data))`, and `gpu0.spdm_nonce`.

use aegis_core::{Digest, DigestAlgorithm, jcs_canonical_bytes_no_floats};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use p256::ecdsa::signature::{Signer, Verifier};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

pub const TRUSTEE_EAT_PROFILE: &str = "tag:github.com,2024:confidential-containers/Trustee";
pub const DEFAULT_TRUSTEE_ISSUER: &str = "CoCo-Attestation-Service";
pub const MAX_EAR_TTL_SECONDS: i64 = 300;

/// All 8 required hyphenated AR4SI trustworthiness vector keys (`rust-ear v0.6.0`).
pub const EXPECTED_AR4SI_KEYS: &[&str] = &[
    "instance-identity",
    "configuration",
    "executables",
    "file-system",
    "hardware",
    "runtime-opaque",
    "storage-opaque",
    "sourced-data",
];

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum TeeError {
    #[error("malformed JWS compact serialization: {0}")]
    MalformedJwt(String),
    #[error("unsupported or unsafe JWS algorithm `{0}` (only pinned ES256 allowed)")]
    UnsupportedAlgorithm(String),
    #[error("inline JWS key header (`{0}`) rejected by strict policy")]
    InlineKeyHeaderRejected(&'static str),
    #[error("missing or unknown key id (`kid`) in out-of-band pinned JWKS: {0}")]
    UnknownPinnedKey(String),
    #[error("invalid pinned JWK for `{kid}`: {reason}")]
    InvalidPinnedJwk { kid: String, reason: String },
    #[error("ES256 signature verification failed against pinned JWKS")]
    SignatureInvalid,
    #[error("ear_raw_evidence must be omitted when absent (null rejected by rust-ear v0.6.0)")]
    NullRawEvidence,
    #[error("veraison rust-ear v0.6.0 deserialization failed: {0}")]
    RustEarParseFailed(String),
    #[error("JWT timing claim rejected: {0}")]
    InvalidTiming(String),
    #[error("unexpected claim `{claim}`: {reason}")]
    ClaimRejected { claim: &'static str, reason: String },
    #[error("submodule `{submod}` verification failed: {reason}")]
    SubmodRejected {
        submod: &'static str,
        reason: String,
    },
    #[error("challenge_nonce or report_data cryptographic cross-binding failed: {0}")]
    NonceBindingFailed(String),
}

/// Out-of-band pinned `Trustee` JWKS store keyed by `kid`.
#[derive(Debug, Clone, Default)]
pub struct TrustedJwks {
    keys: BTreeMap<String, VerifyingKey>,
}

impl TrustedJwks {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert_verifying_key(&mut self, kid: impl Into<String>, key: VerifyingKey) {
        self.keys.insert(kid.into(), key);
    }

    /// Parses and pins an RFC 7517 EC P-256 JWK JSON string under `kid` (validates curve membership).
    pub fn insert_p256_jwk(
        &mut self,
        kid: impl Into<String>,
        jwk_json: &str,
    ) -> Result<(), TeeError> {
        let kid_s = kid.into();
        let make_err = |msg: String| TeeError::InvalidPinnedJwk {
            kid: kid_s.clone(),
            reason: msg,
        };
        let v: Value = serde_json::from_str(jwk_json).map_err(|e| make_err(e.to_string()))?;
        if v.get("kty").and_then(Value::as_str) != Some("EC")
            || v.get("crv").and_then(Value::as_str) != Some("P-256")
        {
            return Err(make_err("expected kty=EC and crv=P-256".to_string()));
        }
        let x_b64 = v
            .get("x")
            .and_then(Value::as_str)
            .ok_or_else(|| make_err("missing JWK `x` coordinate".to_string()))?;
        let y_b64 = v
            .get("y")
            .and_then(Value::as_str)
            .ok_or_else(|| make_err("missing JWK `y` coordinate".to_string()))?;
        let x = B64URL
            .decode(x_b64.as_bytes())
            .map_err(|e| make_err(format!("invalid `x` base64url: {e}")))?;
        let y = B64URL
            .decode(y_b64.as_bytes())
            .map_err(|e| make_err(format!("invalid `y` base64url: {e}")))?;
        if x.len() != 32 || y.len() != 32 {
            return Err(make_err(
                "P-256 `x` and `y` coordinates must each be 32 bytes".to_string(),
            ));
        }
        let mut sec1 = [0u8; 65];
        sec1[0] = 0x04;
        sec1[1..33].copy_from_slice(&x);
        sec1[33..65].copy_from_slice(&y);
        let vk = VerifyingKey::from_sec1_bytes(&sec1)
            .map_err(|e| make_err(format!("invalid P-256 point: {e}")))?;
        self.keys.insert(kid_s, vk);
        Ok(())
    }

    pub fn get(&self, kid: &str) -> Option<&VerifyingKey> {
        self.keys.get(kid)
    }
}

#[derive(Debug, Clone)]
pub struct EarVerifierPolicy {
    pub expected_profile: String,
    pub expected_issuer: String,
    pub max_ttl_seconds: i64,
    pub max_clock_skew_seconds: i64,
    /// When `false` (default), inline `header.jwk` is ignored and verification runs strictly
    /// against `TrustedJwks` (matching ADR 0010 rule 1). When `true`, presence alone rejects.
    pub reject_inline_jwk_presence: bool,
    /// Minimum allowed AR4SI trustworthiness value (rejects contraindicated negative values).
    pub min_ar4si_score: i64,
    /// When `false` (default, production fail-closed), `veraison/rust-ear`'s own wall-clock
    /// `exp` check also runs on raw `payload_bytes`. Set `true` only when deterministically
    /// replaying archived historical fixtures at an explicit past `now_epoch_s`.
    pub allow_historical_clock: bool,
}

impl Default for EarVerifierPolicy {
    fn default() -> Self {
        Self {
            expected_profile: TRUSTEE_EAT_PROFILE.to_string(),
            expected_issuer: DEFAULT_TRUSTEE_ISSUER.to_string(),
            max_ttl_seconds: MAX_EAR_TTL_SECONDS,
            max_clock_skew_seconds: 5,
            reject_inline_jwk_presence: false,
            min_ar4si_score: 0,
            allow_historical_clock: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedCompositeAttestation {
    pub kid: String,
    pub issuer: String,
    pub eat_profile: String,
    pub iat: i64,
    pub exp: i64,
    pub cpu_tee_type: String,
    pub cpu_report_data: Digest,
    pub gpu_arch: String,
    pub bound_challenge_nonce: String,
    pub ignored_inline_jwk_header: bool,
    pub rust_ear_profile_verified: bool,
}

/// Helper for minting RFC 7515 compact `ES256` JWS tokens in tests and CLI verification demos.
pub fn sign_es256_jwt(
    signing_key: &SigningKey,
    kid: &str,
    payload: &Value,
    inline_jwk: Option<Value>,
) -> Result<String, TeeError> {
    let mut header = json!({
        "alg": "ES256",
        "typ": "JWT",
        "kid": kid,
    });
    if let Some(jwk) = inline_jwk {
        header["jwk"] = jwk;
    }
    let header_bytes =
        serde_json::to_vec(&header).map_err(|e| TeeError::MalformedJwt(e.to_string()))?;
    let payload_bytes =
        serde_json::to_vec(payload).map_err(|e| TeeError::MalformedJwt(e.to_string()))?;
    let signing_input = format!(
        "{}.{}",
        B64URL.encode(&header_bytes),
        B64URL.encode(&payload_bytes)
    );
    let sig: Signature = signing_key.sign(signing_input.as_bytes());
    let sig_b64 = B64URL.encode(sig.to_bytes());
    Ok(format!("{signing_input}.{sig_b64}"))
}

/// Fail-closed verification of a composite CPU (`cpu0`) + GPU (`gpu0`) EAR draft-04 JWT.
pub fn verify_composite_ear_jwt(
    jwt: &str,
    pinned_jwks: &TrustedJwks,
    policy: &EarVerifierPolicy,
    expected_challenge_nonce: &str,
    now_epoch_s: i64,
) -> Result<VerifiedCompositeAttestation, TeeError> {
    if expected_challenge_nonce.trim().is_empty() {
        return Err(TeeError::NonceBindingFailed(
            "expected_challenge_nonce must not be empty".to_string(),
        ));
    }

    let mut parts = jwt.split('.');
    let header_b64 = parts
        .next()
        .ok_or_else(|| TeeError::MalformedJwt("missing header segment".to_string()))?;
    let payload_b64 = parts
        .next()
        .ok_or_else(|| TeeError::MalformedJwt("missing payload segment".to_string()))?;
    let sig_b64 = parts
        .next()
        .ok_or_else(|| TeeError::MalformedJwt("missing signature segment".to_string()))?;
    if parts.next().is_some()
        || header_b64.is_empty()
        || payload_b64.is_empty()
        || sig_b64.is_empty()
    {
        return Err(TeeError::MalformedJwt(
            "JWS must contain exactly 3 non-empty dot-separated parts".to_string(),
        ));
    }

    let header_bytes = B64URL
        .decode(header_b64.as_bytes())
        .map_err(|e| TeeError::MalformedJwt(format!("header base64url: {e}")))?;
    let header: Value = serde_json::from_slice(&header_bytes)
        .map_err(|e| TeeError::MalformedJwt(format!("header JSON: {e}")))?;
    let header_obj = header
        .as_object()
        .ok_or_else(|| TeeError::MalformedJwt("header must be JSON object".to_string()))?;

    let alg = header_obj
        .get("alg")
        .and_then(Value::as_str)
        .ok_or_else(|| TeeError::UnsupportedAlgorithm("<missing>".to_string()))?;
    if alg != "ES256" {
        return Err(TeeError::UnsupportedAlgorithm(alg.to_string()));
    }

    // Rule 1: Never trust remote/inline key headers (`jku`, `x5u`, `x5c`, `jwk`) or unrecognized
    // RFC 7515 §4.1.11 `crit` critical header extensions.
    for forbidden in ["jku", "x5u", "x5c", "crit"] {
        if header_obj.contains_key(forbidden) {
            return Err(TeeError::InlineKeyHeaderRejected(forbidden));
        }
    }
    let ignored_inline_jwk_header = header_obj.contains_key("jwk");
    if ignored_inline_jwk_header && policy.reject_inline_jwk_presence {
        return Err(TeeError::InlineKeyHeaderRejected("jwk"));
    }

    let kid = header_obj
        .get("kid")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| TeeError::UnknownPinnedKey("<missing>".to_string()))?;
    let verifying_key = pinned_jwks
        .get(kid)
        .ok_or_else(|| TeeError::UnknownPinnedKey(kid.to_string()))?;

    let sig_bytes = B64URL
        .decode(sig_b64.as_bytes())
        .map_err(|e| TeeError::MalformedJwt(format!("signature base64url: {e}")))?;
    if sig_bytes.len() != 64 {
        return Err(TeeError::SignatureInvalid);
    }
    let signature = Signature::from_slice(&sig_bytes).map_err(|_| TeeError::SignatureInvalid)?;
    let signing_input = format!("{header_b64}.{payload_b64}");
    verifying_key
        .verify(signing_input.as_bytes(), &signature)
        .map_err(|_| TeeError::SignatureInvalid)?;

    // Parse payload JSON & explicitly reject `ear_raw_evidence: null`.
    let payload_bytes = B64URL
        .decode(payload_b64.as_bytes())
        .map_err(|e| TeeError::MalformedJwt(format!("payload base64url: {e}")))?;
    let payload: Value = serde_json::from_slice(&payload_bytes)
        .map_err(|e| TeeError::MalformedJwt(format!("payload JSON: {e}")))?;
    let obj = payload
        .as_object()
        .ok_or_else(|| TeeError::MalformedJwt("payload must be JSON object".to_string()))?;

    if let Some(raw_ev) = obj.get("ear_raw_evidence")
        && raw_ev.is_null()
    {
        return Err(TeeError::NullRawEvidence);
    }

    // Rule 2: Explicit `iat`, `exp`, and TTL <= 300s (rust-ear treats `exp` as optional).
    let iat = obj
        .get("iat")
        .and_then(Value::as_i64)
        .ok_or_else(|| TeeError::InvalidTiming("missing integer iat claim".to_string()))?;
    let exp = obj
        .get("exp")
        .and_then(Value::as_i64)
        .ok_or_else(|| TeeError::InvalidTiming("missing integer exp claim".to_string()))?;
    let ttl = exp.saturating_sub(iat);
    if ttl <= 0 || ttl > policy.max_ttl_seconds {
        return Err(TeeError::InvalidTiming(format!(
            "exp - iat ({ttl}s) must be within 1..={}s",
            policy.max_ttl_seconds
        )));
    }
    if now_epoch_s >= exp {
        return Err(TeeError::InvalidTiming(format!(
            "token expired (now={now_epoch_s} >= exp={exp})"
        )));
    }
    if iat > now_epoch_s.saturating_add(policy.max_clock_skew_seconds) {
        return Err(TeeError::InvalidTiming(format!(
            "token iat ({iat}) is in the future beyond {}s skew",
            policy.max_clock_skew_seconds
        )));
    }

    // Parse using real upstream `veraison/rust-ear v0.6.0` (`ear::Ear`) directly from
    // JSON bytes (zero-copy borrowed keys) to enforce exact wire fidelity.
    let parsed_ear: ear::Ear = if policy.allow_historical_clock {
        // Shift `exp` only for `ear::Ear::validate()`'s internal `SystemTime::now()` check
        // after our own explicit `now_epoch_s < exp` and `exp - iat <= 300` checks already passed.
        let mut wire_copy = payload.clone();
        let wall_now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(now_epoch_s);
        if exp <= wall_now {
            wire_copy["exp"] = json!(wall_now.saturating_add(ttl));
        }
        let wire_bytes =
            serde_json::to_vec(&wire_copy).map_err(|e| TeeError::MalformedJwt(e.to_string()))?;
        serde_json::from_slice(&wire_bytes)
            .map_err(|e| TeeError::RustEarParseFailed(e.to_string()))?
    } else {
        serde_json::from_slice(&payload_bytes)
            .map_err(|e| TeeError::RustEarParseFailed(e.to_string()))?
    };
    let rust_ear_profile_verified = parsed_ear.profile == policy.expected_profile;

    // Core profile, issuer, verifier_id, and affirming top-level status.
    let eat_profile = obj
        .get("eat_profile")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if eat_profile != policy.expected_profile || !rust_ear_profile_verified {
        return Err(TeeError::ClaimRejected {
            claim: "eat_profile",
            reason: format!(
                "expected `{}`, got `{eat_profile}`",
                policy.expected_profile
            ),
        });
    }
    let iss = obj.get("iss").and_then(Value::as_str).unwrap_or_default();
    if iss != policy.expected_issuer {
        return Err(TeeError::ClaimRejected {
            claim: "iss",
            reason: format!("expected `{}`, got `{iss}`", policy.expected_issuer),
        });
    }
    if !obj.get("ear_verifier_id").is_some_and(Value::is_object) {
        return Err(TeeError::ClaimRejected {
            claim: "ear_verifier_id",
            reason: "missing ear_verifier_id object".to_string(),
        });
    }
    if obj.get("ear_status").and_then(Value::as_str) != Some("affirming") {
        return Err(TeeError::ClaimRejected {
            claim: "ear_status",
            reason: "top-level ear_status must be `affirming`".to_string(),
        });
    }

    // Composite submodules: `cpu0` and `gpu0` are mandatory, and EVERY present submodule must be
    // `affirming` without `ear_raw_evidence: null` (prevents hiding a contraindicated `gpu1`).
    let submods = obj
        .get("submods")
        .and_then(Value::as_object)
        .ok_or(TeeError::ClaimRejected {
            claim: "submods",
            reason: "missing submods object".to_string(),
        })?;
    for (sub_name, sub_val) in submods {
        let Some(sub_obj) = sub_val.as_object() else {
            return Err(TeeError::ClaimRejected {
                claim: "submods",
                reason: format!("submodule `{sub_name}` must be a JSON object"),
            });
        };
        if sub_obj.get("ear_raw_evidence").is_some_and(Value::is_null) {
            return Err(TeeError::NullRawEvidence);
        }
        if sub_obj.get("ear_status").and_then(Value::as_str) != Some("affirming") {
            return Err(TeeError::ClaimRejected {
                claim: "submods",
                reason: format!("submodule `{sub_name}` ear_status must be `affirming`"),
            });
        }
    }
    let expected_ar4si: BTreeSet<&str> = EXPECTED_AR4SI_KEYS.iter().copied().collect();

    for name in ["cpu0", "gpu0"] {
        let mod_obj =
            submods
                .get(name)
                .and_then(Value::as_object)
                .ok_or(TeeError::SubmodRejected {
                    submod: name,
                    reason: "missing required submodule".to_string(),
                })?;
        if mod_obj.get("ear_status").and_then(Value::as_str) != Some("affirming") {
            return Err(TeeError::SubmodRejected {
                submod: name,
                reason: "ear_status must be `affirming`".to_string(),
            });
        }
        let tv = mod_obj
            .get("ear_trustworthiness_vector")
            .and_then(Value::as_object)
            .ok_or(TeeError::SubmodRejected {
                submod: name,
                reason: "missing ear_trustworthiness_vector".to_string(),
            })?;
        let keys: BTreeSet<&str> = tv.keys().map(String::as_str).collect();
        if keys != expected_ar4si {
            return Err(TeeError::SubmodRejected {
                submod: name,
                reason: "AR4SI trustworthiness vector must contain all 8 hyphenated keys"
                    .to_string(),
            });
        }
        for (k, v) in tv {
            let Some(score) = v.as_i64() else {
                return Err(TeeError::SubmodRejected {
                    submod: name,
                    reason: format!("AR4SI claim `{k}` must be an integer"),
                });
            };
            if score < policy.min_ar4si_score {
                return Err(TeeError::SubmodRejected {
                    submod: name,
                    reason: format!(
                        "AR4SI claim `{k}` score {score} < floor {}",
                        policy.min_ar4si_score
                    ),
                });
            }
        }
        let policies = mod_obj
            .get("ear_appraisal_policy_ids")
            .and_then(Value::as_array)
            .filter(|a| !a.is_empty())
            .ok_or(TeeError::SubmodRejected {
                submod: name,
                reason: "ear_appraisal_policy_ids must be non-empty".to_string(),
            })?;
        if policies
            .iter()
            .any(|p| p.as_str().is_none_or(str::is_empty))
        {
            return Err(TeeError::SubmodRejected {
                submod: name,
                reason: "ear_appraisal_policy_ids entries must be non-empty strings".to_string(),
            });
        }
    }

    // Rule 3: Cross-bind `challenge_nonce` across `cpu0` runtime_data, `report_data`, and `gpu0.spdm_nonce`.
    let cpu_claims = submods["cpu0"]
        .get("ear_attester_claims")
        .and_then(Value::as_object)
        .ok_or(TeeError::SubmodRejected {
            submod: "cpu0",
            reason: "missing ear_attester_claims".to_string(),
        })?;
    let cpu_tee_type = cpu_claims
        .get("tee_type")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or(TeeError::SubmodRejected {
            submod: "cpu0",
            reason: "missing tee_type".to_string(),
        })?
        .to_string();
    let runtime_data = cpu_claims
        .get("runtime_data")
        .ok_or_else(|| TeeError::NonceBindingFailed("cpu0 missing runtime_data".to_string()))?;
    let cpu_nonce = runtime_data
        .get("challenge_nonce")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            TeeError::NonceBindingFailed("cpu0 runtime_data missing challenge_nonce".to_string())
        })?;
    if cpu_nonce != expected_challenge_nonce {
        return Err(TeeError::NonceBindingFailed(format!(
            "cpu0 challenge_nonce `{cpu_nonce}` != expected `{expected_challenge_nonce}`"
        )));
    }
    let claimed_report_str = cpu_claims
        .get("report_data")
        .and_then(Value::as_str)
        .ok_or_else(|| TeeError::NonceBindingFailed("cpu0 missing report_data".to_string()))?;
    let claimed_report = Digest::parse(claimed_report_str)
        .map_err(|e| TeeError::NonceBindingFailed(format!("invalid cpu0 report_data: {e}")))?;
    let rd_jcs = jcs_canonical_bytes_no_floats(runtime_data)
        .map_err(|e| TeeError::NonceBindingFailed(format!("runtime_data JCS: {e}")))?;
    let expected_report = Digest::compute(DigestAlgorithm::Sha256, &rd_jcs);
    if claimed_report != expected_report {
        return Err(TeeError::NonceBindingFailed(format!(
            "cpu0 report_data mismatch: expected {expected_report}, got {claimed_report}"
        )));
    }
    let cpu_verifier_claims = submods["cpu0"]
        .get("ear_verifier_claims")
        .and_then(Value::as_object)
        .ok_or(TeeError::SubmodRejected {
            submod: "cpu0",
            reason: "missing ear_verifier_claims".to_string(),
        })?;
    let tcb_status = cpu_verifier_claims
        .get("tcb_status")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if !matches!(tcb_status, "UpToDate" | "SWHardeningNeeded") {
        return Err(TeeError::SubmodRejected {
            submod: "cpu0",
            reason: format!("cpu0 tcb_status `{tcb_status}` is not UpToDate/SWHardeningNeeded"),
        });
    }

    let gpu_claims = submods["gpu0"]
        .get("ear_attester_claims")
        .and_then(Value::as_object)
        .ok_or(TeeError::SubmodRejected {
            submod: "gpu0",
            reason: "missing ear_attester_claims".to_string(),
        })?;
    let gpu_arch = gpu_claims
        .get("gpu_arch")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or(TeeError::SubmodRejected {
            submod: "gpu0",
            reason: "missing gpu_arch".to_string(),
        })?
        .to_string();
    let gpu_nonce = gpu_claims
        .get("spdm_nonce")
        .and_then(Value::as_str)
        .ok_or_else(|| TeeError::NonceBindingFailed("gpu0 missing spdm_nonce".to_string()))?;
    if gpu_nonce != expected_challenge_nonce {
        return Err(TeeError::NonceBindingFailed(format!(
            "gpu0 spdm_nonce `{gpu_nonce}` != expected `{expected_challenge_nonce}` (possible mix-and-match CPU/GPU replay)"
        )));
    }
    if gpu_claims.get("rim_matched").and_then(Value::as_bool) != Some(true) {
        return Err(TeeError::SubmodRejected {
            submod: "gpu0",
            reason: "gpu0 rim_matched must be true".to_string(),
        });
    }
    let gpu_verifier_claims = submods["gpu0"]
        .get("ear_verifier_claims")
        .and_then(Value::as_object)
        .ok_or(TeeError::SubmodRejected {
            submod: "gpu0",
            reason: "missing ear_verifier_claims".to_string(),
        })?;
    if gpu_verifier_claims
        .get("ocsp_status")
        .and_then(Value::as_str)
        != Some("good")
    {
        return Err(TeeError::SubmodRejected {
            submod: "gpu0",
            reason: "gpu0 ocsp_status must be `good`".to_string(),
        });
    }

    Ok(VerifiedCompositeAttestation {
        kid: kid.to_string(),
        issuer: iss.to_string(),
        eat_profile: eat_profile.to_string(),
        iat,
        exp,
        cpu_tee_type,
        cpu_report_data: claimed_report,
        gpu_arch,
        bound_challenge_nonce: cpu_nonce.to_string(),
        ignored_inline_jwk_header,
        rust_ear_profile_verified,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const ADR10_NONCE: &str = "9c2e8b1a7f4d6035a2b81c4e9d0f3a72";
    const ADR10_IAT: i64 = 1_796_497_200;
    const ADR10_EXP: i64 = 1_796_497_500;

    fn adr10_ear_payload() -> Value {
        json!({
          "eat_profile": "tag:github.com,2024:confidential-containers/Trustee",
          "iss": "CoCo-Attestation-Service",
          "iat": ADR10_IAT,
          "exp": ADR10_EXP,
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
              "ear_appraisal_policy_ids": ["policy:aegismesh:tdx-sev-snp:v1"],
              "ear_attester_claims": {
                "tee_type": "tdx",
                "report_data": "sha256:b8664843aeb84be08610495f5e78e93fe4b6238094a2058b0f807e34f7cd94c5",
                "runtime_data": {
                  "challenge_nonce": ADR10_NONCE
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
              "ear_appraisal_policy_ids": ["policy:aegismesh:nvidia-cc-h100-b200:v1"],
              "ear_attester_claims": {
                "gpu_arch": "HOPPER",
                "spdm_nonce": ADR10_NONCE,
                "rim_matched": true
              },
              "ear_verifier_claims": {
                "ocsp_status": "good",
                "sdk_version": "2026.11.23"
              }
            }
          }
        })
    }

    fn key_from_byte(b: u8) -> SigningKey {
        SigningKey::from_bytes(&[b; 32].into()).expect("valid p256 scalar")
    }

    fn vk_to_jwk(vk: &VerifyingKey) -> Value {
        let ep = vk.to_sec1_point(false);
        let bytes = ep.as_bytes();
        assert_eq!(bytes.len(), 65);
        json!({
            "kty": "EC",
            "crv": "P-256",
            "x": B64URL.encode(&bytes[1..33]),
            "y": B64URL.encode(&bytes[33..65]),
        })
    }

    #[test]
    fn verifies_adr_0010_composite_ear_jwt_via_pinned_jwk_and_rust_ear() {
        let sk = key_from_byte(7);
        let jwk_str = serde_json::to_string(&vk_to_jwk(sk.verifying_key())).unwrap();
        let mut jwks = TrustedJwks::new();
        jwks.insert_p256_jwk("trustee-2026-q4", &jwk_str)
            .expect("pin jwk");

        // 1. Live wall-clock token verifies straight through default fail-closed policy (no clock shift).
        let wall_now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let mut live_payload = adr10_ear_payload();
        live_payload["iat"] = json!(wall_now - 10);
        live_payload["exp"] = json!(wall_now + 290);
        let live_jwt = sign_es256_jwt(&sk, "trustee-2026-q4", &live_payload, None).unwrap();
        let live_ok = verify_composite_ear_jwt(
            &live_jwt,
            &jwks,
            &EarVerifierPolicy::default(),
            ADR10_NONCE,
            wall_now,
        )
        .expect("live composite EAR JWT must verify cleanly under default policy");
        assert!(live_ok.rust_ear_profile_verified);
        assert_eq!(live_ok.cpu_tee_type, "tdx");
        assert_eq!(live_ok.gpu_arch, "HOPPER");
        assert!(!live_ok.ignored_inline_jwk_header);

        // 2. Exact frozen ADR 0010 payload verifies under explicit historical replay policy.
        let jwt = sign_es256_jwt(&sk, "trustee-2026-q4", &adr10_ear_payload(), None).unwrap();
        let hist_policy = EarVerifierPolicy {
            allow_historical_clock: true,
            ..EarVerifierPolicy::default()
        };
        let verified =
            verify_composite_ear_jwt(&jwt, &jwks, &hist_policy, ADR10_NONCE, ADR10_IAT + 60)
                .expect("ADR 0010 historical EAR JWT must verify cleanly");
        assert!(verified.rust_ear_profile_verified);
    }

    #[test]
    fn blocks_inline_spoofed_jwk_alg_none_expired_ttl_null_evidence_and_nonce_replay() {
        let trusted_sk = key_from_byte(11);
        let attacker_sk = key_from_byte(99);
        let mut jwks = TrustedJwks::new();
        jwks.insert_verifying_key("trustee-k1", *trusted_sk.verifying_key());
        let policy = EarVerifierPolicy {
            allow_historical_clock: true,
            ..EarVerifierPolicy::default()
        };
        let payload = adr10_ear_payload();

        // 1. Inline attacker header.jwk spoof (broker.rs:374) MUST FAIL!
        let attacker_jwk = vk_to_jwk(attacker_sk.verifying_key());
        let spoofed =
            sign_es256_jwt(&attacker_sk, "trustee-k1", &payload, Some(attacker_jwk)).unwrap();
        assert_eq!(
            verify_composite_ear_jwt(&spoofed, &jwks, &policy, ADR10_NONCE, ADR10_IAT + 10),
            Err(TeeError::SignatureInvalid)
        );

        // 2. Missing exp rejected (rust-ear clears exp by default)
        let mut no_exp = payload.clone();
        no_exp.as_object_mut().unwrap().remove("exp");
        let jwt_no_exp = sign_es256_jwt(&trusted_sk, "trustee-k1", &no_exp, None).unwrap();
        assert!(matches!(
            verify_composite_ear_jwt(&jwt_no_exp, &jwks, &policy, ADR10_NONCE, ADR10_IAT + 10),
            Err(TeeError::InvalidTiming(_))
        ));

        // 3. Expired token rejected
        let valid_jwt = sign_es256_jwt(&trusted_sk, "trustee-k1", &payload, None).unwrap();
        assert!(matches!(
            verify_composite_ear_jwt(&valid_jwt, &jwks, &policy, ADR10_NONCE, ADR10_EXP),
            Err(TeeError::InvalidTiming(_))
        ));

        // 4. TTL > 300s rejected
        let mut long_ttl = payload.clone();
        long_ttl["exp"] = json!(ADR10_IAT + 301);
        let jwt_long = sign_es256_jwt(&trusted_sk, "trustee-k1", &long_ttl, None).unwrap();
        assert!(matches!(
            verify_composite_ear_jwt(&jwt_long, &jwks, &policy, ADR10_NONCE, ADR10_IAT + 10),
            Err(TeeError::InvalidTiming(_))
        ));

        // 5. ear_raw_evidence: null rejected (rust-ear v0.6.0)
        let mut null_ev = payload.clone();
        null_ev["ear_raw_evidence"] = Value::Null;
        let jwt_null = sign_es256_jwt(&trusted_sk, "trustee-k1", &null_ev, None).unwrap();
        assert_eq!(
            verify_composite_ear_jwt(&jwt_null, &jwks, &policy, ADR10_NONCE, ADR10_IAT + 10),
            Err(TeeError::NullRawEvidence)
        );

        // 6. Mix-and-match GPU spdm_nonce replay rejected
        let mut bad_gpu_nonce = payload.clone();
        bad_gpu_nonce["submods"]["gpu0"]["ear_attester_claims"]["spdm_nonce"] =
            json!("deadbeefdeadbeefdeadbeefdeadbeef");
        let jwt_gpu = sign_es256_jwt(&trusted_sk, "trustee-k1", &bad_gpu_nonce, None).unwrap();
        assert!(matches!(
            verify_composite_ear_jwt(&jwt_gpu, &jwks, &policy, ADR10_NONCE, ADR10_IAT + 10),
            Err(TeeError::NonceBindingFailed(_))
        ));

        // 7. Tampered report_data rejected
        let mut bad_rd = payload.clone();
        bad_rd["submods"]["cpu0"]["ear_attester_claims"]["report_data"] =
            json!(format!("sha256:{}", "0".repeat(64)));
        let jwt_rd = sign_es256_jwt(&trusted_sk, "trustee-k1", &bad_rd, None).unwrap();
        assert!(matches!(
            verify_composite_ear_jwt(&jwt_rd, &jwks, &policy, ADR10_NONCE, ADR10_IAT + 10),
            Err(TeeError::NonceBindingFailed(_))
        ));

        // 8. Negative AR4SI score (contraindicated) rejected
        let mut neg_ar4si = payload;
        neg_ar4si["submods"]["cpu0"]["ear_trustworthiness_vector"]["hardware"] = json!(-99);
        let jwt_neg = sign_es256_jwt(&trusted_sk, "trustee-k1", &neg_ar4si, None).unwrap();
        assert!(matches!(
            verify_composite_ear_jwt(&jwt_neg, &jwks, &policy, ADR10_NONCE, ADR10_IAT + 10),
            Err(TeeError::SubmodRejected { submod: "cpu0", .. })
        ));

        // 9. alg: none rejected
        let none_hdr = B64URL.encode(br#"{"alg":"none","kid":"trustee-k1"}"#);
        let none_body = B64URL.encode(br#"{}"#);
        let none_sig = B64URL.encode([0u8; 64]);
        assert!(matches!(
            verify_composite_ear_jwt(
                &format!("{none_hdr}.{none_body}.{none_sig}"),
                &jwks,
                &policy,
                ADR10_NONCE,
                ADR10_IAT + 10
            ),
            Err(TeeError::UnsupportedAlgorithm(_))
        ));

        // 10. Benign inline header.jwk signed by REAL pinned key is ignored by default,
        // and hard-rejected when `reject_inline_jwk_presence = true`.
        let trusted_jwk = vk_to_jwk(trusted_sk.verifying_key());
        let with_inline = sign_es256_jwt(
            &trusted_sk,
            "trustee-k1",
            &adr10_ear_payload(),
            Some(trusted_jwk),
        )
        .unwrap();
        let ok_ignored =
            verify_composite_ear_jwt(&with_inline, &jwks, &policy, ADR10_NONCE, ADR10_IAT + 10)
                .expect("pinned key succeeds while ignoring inline jwk");
        assert!(ok_ignored.ignored_inline_jwk_header);

        let strict_policy = EarVerifierPolicy {
            reject_inline_jwk_presence: true,
            ..policy.clone()
        };
        assert_eq!(
            verify_composite_ear_jwt(
                &with_inline,
                &jwks,
                &strict_policy,
                ADR10_NONCE,
                ADR10_IAT + 10
            ),
            Err(TeeError::InlineKeyHeaderRejected("jwk"))
        );

        // 11. Remote `jku` header rejected; unknown `kid` rejected; future `iat` rejected.
        let jku_hdr = B64URL
            .encode(br#"{"alg":"ES256","kid":"trustee-k1","jku":"https://evil.example/jwks"}"#);
        assert_eq!(
            verify_composite_ear_jwt(
                &format!("{jku_hdr}.{none_body}.{none_sig}"),
                &jwks,
                &policy,
                ADR10_NONCE,
                ADR10_IAT + 10
            ),
            Err(TeeError::InlineKeyHeaderRejected("jku"))
        );
        let unknown_kid =
            sign_es256_jwt(&trusted_sk, "unknown-kid", &adr10_ear_payload(), None).unwrap();
        assert!(matches!(
            verify_composite_ear_jwt(&unknown_kid, &jwks, &policy, ADR10_NONCE, ADR10_IAT + 10),
            Err(TeeError::UnknownPinnedKey(_))
        ));
        assert!(matches!(
            verify_composite_ear_jwt(&valid_jwt, &jwks, &policy, ADR10_NONCE, ADR10_IAT - 60),
            Err(TeeError::InvalidTiming(_))
        ));

        // 12. Unrecognized RFC 7515 `crit` header rejected.
        let crit_hdr =
            B64URL.encode(br#"{"alg":"ES256","kid":"trustee-k1","crit":["b64"],"b64":false}"#);
        assert_eq!(
            verify_composite_ear_jwt(
                &format!("{crit_hdr}.{none_body}.{none_sig}"),
                &jwks,
                &policy,
                ADR10_NONCE,
                ADR10_IAT + 10
            ),
            Err(TeeError::InlineKeyHeaderRejected("crit"))
        );

        // 13. Extra non-affirming submodule (`gpu1`: `warning` or `contraindicated`) rejected.
        let mut extra_bad = adr10_ear_payload();
        extra_bad["submods"]["gpu1"] = extra_bad["submods"]["gpu0"].clone();
        extra_bad["submods"]["gpu1"]["ear_status"] = json!("contraindicated");
        let jwt_extra = sign_es256_jwt(&trusted_sk, "trustee-k1", &extra_bad, None).unwrap();
        let extra_res =
            verify_composite_ear_jwt(&jwt_extra, &jwks, &policy, ADR10_NONCE, ADR10_IAT + 10);
        assert!(extra_res.is_err(), "expected error, got {extra_res:?}");

        let mut extra_none = adr10_ear_payload();
        extra_none["submods"]["gpu1"] = extra_none["submods"]["gpu0"].clone();
        extra_none["submods"]["gpu1"]["ear_status"] = json!("none");
        let jwt_extra_none = sign_es256_jwt(&trusted_sk, "trustee-k1", &extra_none, None).unwrap();
        let extra_none_res =
            verify_composite_ear_jwt(&jwt_extra_none, &jwks, &policy, ADR10_NONCE, ADR10_IAT + 10);
        assert!(
            matches!(
                extra_none_res,
                Err(TeeError::ClaimRejected {
                    claim: "submods",
                    ..
                })
            ),
            "expected submods ClaimRejected, got {extra_none_res:?}"
        );

        // 14. Revoked / OutOfDate cpu0 TCB status rejected.
        let mut revoked_tcb = adr10_ear_payload();
        revoked_tcb["submods"]["cpu0"]["ear_verifier_claims"]["tcb_status"] = json!("Revoked");
        let jwt_rev = sign_es256_jwt(&trusted_sk, "trustee-k1", &revoked_tcb, None).unwrap();
        assert!(matches!(
            verify_composite_ear_jwt(&jwt_rev, &jwks, &policy, ADR10_NONCE, ADR10_IAT + 10),
            Err(TeeError::SubmodRejected { submod: "cpu0", .. })
        ));
    }
}
