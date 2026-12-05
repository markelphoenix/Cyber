#![forbid(unsafe_code)]
//! Shared core primitives for AegisMesh v2 Track B (ADRs 0001-0010).

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest as Sha2Digest, Sha256, Sha384, Sha512};
use sha3::Sha3_256;
use std::collections::BTreeSet;
use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

/// Returns current Unix timestamp in whole UTC seconds using only `std::time`.
pub fn now_epoch_s() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Formats a Unix UTC timestamp (seconds) as strict RFC 3339 `YYYY-MM-DDTHH:MM:SSZ`
/// without external date crates (Howard Hinnant civil-from-days algorithm).
pub fn format_utc_rfc3339(epoch_s: i64) -> String {
    let days = epoch_s.div_euclid(86_400);
    let secs_of_day = epoch_s.rem_euclid(86_400);
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };

    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// IEEE-754 double-precision safe integer ceiling (`2^53 - 1`) enforced by `merkle-flight-recorder-entry.schema.json`.
pub const MAX_SAFE_INT: u64 = 9_007_199_254_740_991;

/// Default maximum allowed authenticated clock skew (`100 ms` = `100,000 us`) per ADR 0005 and ADR 0010 Box 5.
pub const DEFAULT_MAX_CLOCK_SKEW_US: u64 = 100_000;

/// Threshold beyond which clock drift degrades blind-mode OCSF correlation (`1 s` = `1,000,000 us`).
pub const UNSYNC_CLOCK_SKEW_US: u64 = 1_000_000;

/// Minimum allowed L4 dead-man's switch heartbeat lease TTL in seconds (ADR 0003).
pub const MIN_L4_LEASE_SECONDS: u64 = 60;

/// Maximum allowed L4 dead-man's switch heartbeat lease TTL in seconds (ADR 0003).
pub const MAX_L4_LEASE_SECONDS: u64 = 300;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CoreError {
    #[error("invalid self-describing digest: {0}")]
    InvalidDigest(String),
    #[error("invalid keyed pseudonym: {0}")]
    InvalidPseudonym(String),
    #[error("floating-point number forbidden at {path}: {raw}")]
    FloatingPointForbidden { path: String, raw: String },
    #[error("RFC 8785 JCS canonicalization failed: {0}")]
    JcsError(String),
    #[error("invalid RFC 4648 padded base64: {0}")]
    InvalidBase64(String),
    #[error("invalid L4 heartbeat lease TTL {0}s (must be 60..=300s)")]
    InvalidLeaseTtl(u64),
    #[error(
        "insufficient WebAuthn L3 (BE=0, BS=0, UV=true) quorum: required {required}, valid distinct {got}"
    )]
    InsufficientQuorum { required: usize, got: usize },
    #[error("prohibited KMS DEK wrapping algorithm: {0} (ADR 0008 forbids RSA-OAEP BYOK/HYOK)")]
    ProhibitedKmsWrap(String),
    #[error("unsafe Kopia WORM configuration: {0}")]
    UnsafeWormConfig(String),
    #[error("OT hard lock violation: {0}")]
    OtHardLock(String),
}

/// Supported self-describing digest algorithms (ADR 0008 / ADR 0010 Box 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum DigestAlgorithm {
    #[serde(rename = "sha256")]
    Sha256,
    #[serde(rename = "sha384")]
    Sha384,
    #[serde(rename = "sha512")]
    Sha512,
    #[serde(rename = "sha3-256")]
    Sha3_256,
    #[serde(rename = "blake3")]
    Blake3,
}

impl DigestAlgorithm {
    pub fn prefix(self) -> &'static str {
        match self {
            Self::Sha256 => "sha256",
            Self::Sha384 => "sha384",
            Self::Sha512 => "sha512",
            Self::Sha3_256 => "sha3-256",
            Self::Blake3 => "blake3",
        }
    }

    pub fn expected_byte_len(self) -> usize {
        match self {
            Self::Sha256 | Self::Sha3_256 | Self::Blake3 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }

    pub fn expected_hex_len(self) -> usize {
        self.expected_byte_len() * 2
    }

    pub fn hash_raw(self, data: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha256 => Sha256::digest(data).to_vec(),
            Self::Sha384 => Sha384::digest(data).to_vec(),
            Self::Sha512 => Sha512::digest(data).to_vec(),
            Self::Sha3_256 => Sha3_256::digest(data).to_vec(),
            Self::Blake3 => blake3::hash(data).as_bytes().to_vec(),
        }
    }
}

/// Strict self-describing `<alg>:<lowercase-hex>` digest.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Digest {
    alg: DigestAlgorithm,
    hex_str: String,
    raw: Vec<u8>,
}

impl Digest {
    pub fn compute(alg: DigestAlgorithm, data: &[u8]) -> Self {
        let raw = alg.hash_raw(data);
        let hex_str = hex::encode(&raw);
        Self { alg, hex_str, raw }
    }

    pub fn from_raw(alg: DigestAlgorithm, raw: Vec<u8>) -> Result<Self, CoreError> {
        if raw.len() != alg.expected_byte_len() {
            return Err(CoreError::InvalidDigest(format!(
                "{} expects {} bytes, got {}",
                alg.prefix(),
                alg.expected_byte_len(),
                raw.len()
            )));
        }
        let hex_str = hex::encode(&raw);
        Ok(Self { alg, hex_str, raw })
    }

    /// Strict parse matching `docs/schemas/*.schema.json` `$defs.digest` (no trailing newline, lowercase hex only).
    pub fn parse(s: &str) -> Result<Self, CoreError> {
        if s.contains('\n') || s.contains('\r') {
            return Err(CoreError::InvalidDigest(
                "newline forbidden in digest".to_string(),
            ));
        }
        let Some((prefix, hex_part)) = s.split_once(':') else {
            return Err(CoreError::InvalidDigest(s.to_string()));
        };
        let alg = match prefix {
            "sha256" => DigestAlgorithm::Sha256,
            "sha384" => DigestAlgorithm::Sha384,
            "sha512" => DigestAlgorithm::Sha512,
            "sha3-256" => DigestAlgorithm::Sha3_256,
            "blake3" => DigestAlgorithm::Blake3,
            _ => return Err(CoreError::InvalidDigest(s.to_string())),
        };
        if hex_part.len() != alg.expected_hex_len() || !is_lowercase_hex(hex_part) {
            return Err(CoreError::InvalidDigest(s.to_string()));
        }
        let raw = hex::decode(hex_part).map_err(|_| CoreError::InvalidDigest(s.to_string()))?;
        Ok(Self {
            alg,
            hex_str: hex_part.to_string(),
            raw,
        })
    }

    /// Dual-read (`N-1`) parser per ADR 0010 Box 4 migration table: accepts either `<alg>:<hex>`
    /// or legacy bare 64-char lowercase hex (normalized to `sha256:<hex>`).
    pub fn parse_with_legacy_sha256_alias(s: &str) -> Result<Self, CoreError> {
        if s.contains(':') {
            Self::parse(s)
        } else if s.len() == 64 && is_lowercase_hex(s) {
            Self::parse(&format!("sha256:{s}"))
        } else {
            Err(CoreError::InvalidDigest(s.to_string()))
        }
    }

    pub fn algorithm(&self) -> DigestAlgorithm {
        self.alg
    }

    pub fn hex(&self) -> &str {
        &self.hex_str
    }

    pub fn raw_bytes(&self) -> &[u8] {
        &self.raw
    }

    pub fn as_prefixed_string(&self) -> String {
        format!("{}:{}", self.alg.prefix(), self.hex_str)
    }
}

impl fmt::Display for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.alg.prefix(), self.hex_str)
    }
}

impl Serialize for Digest {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.as_prefixed_string())
    }
}

impl<'de> Deserialize<'de> for Digest {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::parse(&s).map_err(serde::de::Error::custom)
    }
}

/// Strict keyed/salted pseudonym (`hmac-sha256:`, `hmac-sha384:`, `hmac-sha512:`, `blake3-keyed:`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct KeyedPseudonym(String);

impl KeyedPseudonym {
    pub fn parse(s: &str) -> Result<Self, CoreError> {
        if s.contains('\n') || s.contains('\r') {
            return Err(CoreError::InvalidPseudonym(
                "newline forbidden in pseudonym".to_string(),
            ));
        }
        let Some((prefix, hex_part)) = s.split_once(':') else {
            return Err(CoreError::InvalidPseudonym(s.to_string()));
        };
        let expected_len = match prefix {
            "hmac-sha256" | "blake3-keyed" => 64,
            "hmac-sha384" => 96,
            "hmac-sha512" => 128,
            _ => return Err(CoreError::InvalidPseudonym(s.to_string())),
        };
        if hex_part.len() != expected_len || !is_lowercase_hex(hex_part) {
            return Err(CoreError::InvalidPseudonym(s.to_string()));
        }
        Ok(Self(s.to_string()))
    }

    pub fn hmac_sha256(key: &[u8], subject: &[u8]) -> Result<Self, CoreError> {
        type HmacSha256 = Hmac<Sha256>;
        let mut mac = HmacSha256::new_from_slice(key)
            .map_err(|e| CoreError::InvalidPseudonym(e.to_string()))?;
        mac.update(subject);
        let tag = hex::encode(mac.finalize().into_bytes());
        Ok(Self(format!("hmac-sha256:{tag}")))
    }

    pub fn blake3_keyed(key: &[u8; 32], subject: &[u8]) -> Self {
        let tag = hex::encode(blake3::keyed_hash(key, subject).as_bytes());
        Self(format!("blake3-keyed:{tag}"))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for KeyedPseudonym {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Serialize for KeyedPseudonym {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for KeyedPseudonym {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::parse(&s).map_err(serde::de::Error::custom)
    }
}

pub fn is_lowercase_hex(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Strictly validates RFC 4648 padded base64 (exact multiple of 4, canonical padding, no newlines).
pub fn decode_strict_base64(s: &str) -> Result<Vec<u8>, CoreError> {
    if s.is_empty() || !s.len().is_multiple_of(4) || s.contains('\n') || s.contains('\r') {
        return Err(CoreError::InvalidBase64(
            "must be non-empty padded multiple-of-4 base64".to_string(),
        ));
    }
    BASE64_STD
        .decode(s.as_bytes())
        .map_err(|e| CoreError::InvalidBase64(e.to_string()))
}

/// Walks a JSON tree and fails if any floating-point number appears (including `1.0`).
pub fn assert_no_floats(value: &Value, path: &str) -> Result<(), CoreError> {
    match value {
        Value::Number(n) => {
            if !n.is_i64() && !n.is_u64() {
                return Err(CoreError::FloatingPointForbidden {
                    path: path.to_string(),
                    raw: n.to_string(),
                });
            }
            Ok(())
        }
        Value::Array(items) => {
            for (idx, item) in items.iter().enumerate() {
                assert_no_floats(item, &format!("{path}[{idx}]"))?;
            }
            Ok(())
        }
        Value::Object(map) => {
            for (k, v) in map {
                assert_no_floats(v, &format!("{path}.{k}"))?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// Produces RFC 8785 JCS canonical UTF-8 bytes after rejecting any floating-point numeric values.
pub fn jcs_canonical_bytes_no_floats(value: &Value) -> Result<Vec<u8>, CoreError> {
    assert_no_floats(value, "root")?;
    serde_jcs::to_vec(value).map_err(|e| CoreError::JcsError(e.to_string()))
}

/// Produces RFC 8785 JCS canonical UTF-8 bytes for arbitrary JSON values.
pub fn jcs_canonical_bytes(value: &Value) -> Result<Vec<u8>, CoreError> {
    serde_jcs::to_vec(value).map_err(|e| CoreError::JcsError(e.to_string()))
}

/// Asset rollout rings per ADR 0002.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum AssetRing {
    #[serde(rename = "dev")]
    Dev,
    #[serde(rename = "canary-5%")]
    Canary5Pct,
    #[serde(rename = "corp")]
    Corp,
    #[serde(rename = "prod")]
    Prod,
    #[serde(rename = "ot-critical")]
    OtCritical,
}

impl AssetRing {
    pub fn is_ot_locked(self) -> bool {
        matches!(self, Self::OtCritical)
    }

    pub fn is_production_it(self) -> bool {
        matches!(self, Self::Corp | Self::Prod)
    }
}

/// Purdue model hierarchy levels (`L0-L2` hard-locked passive per ADRs 0002, 0004, 0008).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum PurdueLevel {
    L0,
    L1,
    L2,
    L3,
    L4,
    L5,
}

impl PurdueLevel {
    pub fn is_hard_locked_passive(self) -> bool {
        matches!(self, Self::L0 | Self::L1 | Self::L2)
    }
}

/// Transaction-bound WebAuthn Level 3 (`BE=0, BS=0, UV=true`) assertion (ADR 0004 / ADR 0010).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebAuthnAssertion {
    pub approver_id: String,
    pub backup_eligible: bool,
    pub backup_state: bool,
    pub user_verified: bool,
    pub origin: String,
    pub target: String,
    pub action_hash: Digest,
    pub signature_b64: String,
}

impl WebAuthnAssertion {
    pub fn is_valid_for(&self, expected_action_hash: &Digest) -> bool {
        let valid_origin = self
            .origin
            .strip_prefix("https://")
            .is_some_and(|rest| !rest.is_empty() && !rest.starts_with('/'))
            && !self.origin.chars().any(char::is_whitespace);
        !self.approver_id.trim().is_empty()
            && !self.backup_eligible
            && !self.backup_state
            && self.user_verified
            && valid_origin
            && !self.target.trim().is_empty()
            && &self.action_hash == expected_action_hash
            && decode_strict_base64(&self.signature_b64).is_ok()
    }
}

/// Verifies `>= required` distinct approvers signed `expected_action_hash` with `BE=0, BS=0, UV=true`.
/// Normalizes `approver_id` via trim + ASCII lowercase so `"alice"` and `" Alice "` cannot spoof quorum.
pub fn verify_webauthn_quorum(
    assertions: &[WebAuthnAssertion],
    expected_action_hash: &Digest,
    required: usize,
) -> Result<usize, CoreError> {
    let mut distinct = BTreeSet::new();
    for assertion in assertions {
        if assertion.is_valid_for(expected_action_hash) {
            distinct.insert(assertion.approver_id.trim().to_ascii_lowercase());
        }
    }
    if distinct.len() < required {
        return Err(CoreError::InsufficientQuorum {
            required,
            got: distinct.len(),
        });
    }
    Ok(distinct.len())
}

/// Tiered kill-switch levels (`L0` to `L4`) per ADR 0003 §5 and ADR 0004 §3.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum KillSwitchLevel {
    #[serde(rename = "none")]
    None,
    L0,
    L1,
    L2,
    L3,
    L4,
}

impl KillSwitchLevel {
    pub fn as_schema_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::L0 => "L0",
            Self::L1 => "L1",
            Self::L2 => "L2",
            Self::L3 => "L3",
            Self::L4 => "L4",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KillSwitchDecision {
    Allow,
    /// Local offline read-only tool allowed while L4 lease expired; must buffer Merkle audit locally.
    AllowOfflineBufferedAudit,
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[error("kill switch {level:?} blocked request: {reason}")]
pub struct KillSwitchTripped {
    pub level: KillSwitchLevel,
    pub reason: String,
}

/// Runtime enforcement state for the five-level kill switch (`L0`-`L4`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KillSwitchState {
    pub l0_vetoed_request_ids: BTreeSet<String>,
    pub l1_paused_agents: BTreeSet<String>,
    pub l2_revoked_tools: BTreeSet<String>,
    pub l2_revoked_scopes: BTreeSet<String>,
    pub l3_tenant_epoch: u64,
    pub l3_halted: bool,
    pub l4_lease_expires_at_s: i64,
    pub l4_lease_ttl_s: u64,
}

impl KillSwitchState {
    pub fn new(now_epoch_s: i64, lease_ttl_s: u64) -> Result<Self, CoreError> {
        if !(MIN_L4_LEASE_SECONDS..=MAX_L4_LEASE_SECONDS).contains(&lease_ttl_s) {
            return Err(CoreError::InvalidLeaseTtl(lease_ttl_s));
        }
        Ok(Self {
            l0_vetoed_request_ids: BTreeSet::new(),
            l1_paused_agents: BTreeSet::new(),
            l2_revoked_tools: BTreeSet::new(),
            l2_revoked_scopes: BTreeSet::new(),
            l3_tenant_epoch: 1,
            l3_halted: false,
            l4_lease_expires_at_s: now_epoch_s.saturating_add(lease_ttl_s as i64),
            l4_lease_ttl_s: lease_ttl_s,
        })
    }

    pub fn veto_request_l0(&mut self, request_id: impl Into<String>) {
        self.l0_vetoed_request_ids.insert(request_id.into());
    }

    pub fn pause_agent_l1(&mut self, agent_spiffe_id: impl Into<String>) {
        self.l1_paused_agents.insert(agent_spiffe_id.into());
    }

    pub fn resume_agent_l1(&mut self, agent_spiffe_id: &str) -> bool {
        self.l1_paused_agents.remove(agent_spiffe_id)
    }

    pub fn revoke_tool_l2(&mut self, tool_name: impl Into<String>) {
        self.l2_revoked_tools.insert(tool_name.into());
    }

    pub fn revoke_scope_l2(&mut self, scope: impl Into<String>) {
        self.l2_revoked_scopes.insert(scope.into());
    }

    /// Triggers an L3 tenant emergency halt by incrementing the STS signing epoch.
    pub fn trigger_tenant_halt_l3(&mut self) -> u64 {
        self.l3_tenant_epoch = self.l3_tenant_epoch.saturating_add(1);
        self.l3_halted = true;
        self.l3_tenant_epoch
    }

    /// Clears L3 tenant halt only after verifying a dual-party WebAuthn L3 (`BE=0`) quorum.
    pub fn recover_tenant_halt_l3(
        &mut self,
        assertions: &[WebAuthnAssertion],
        recovery_action_hash: &Digest,
    ) -> Result<(), CoreError> {
        verify_webauthn_quorum(assertions, recovery_action_hash, 2)?;
        self.l3_halted = false;
        Ok(())
    }

    pub fn renew_heartbeat_l4(
        &mut self,
        now_epoch_s: i64,
        lease_ttl_s: u64,
    ) -> Result<(), CoreError> {
        if !(MIN_L4_LEASE_SECONDS..=MAX_L4_LEASE_SECONDS).contains(&lease_ttl_s) {
            return Err(CoreError::InvalidLeaseTtl(lease_ttl_s));
        }
        self.l4_lease_ttl_s = lease_ttl_s;
        self.l4_lease_expires_at_s = now_epoch_s.saturating_add(lease_ttl_s as i64);
        Ok(())
    }

    /// Evaluates kill-switch checks in priority order (`L3 -> L4 -> L1 -> L2 -> L0`).
    #[allow(clippy::too_many_arguments)]
    pub fn evaluate(
        &self,
        request_id: Option<&str>,
        agent_spiffe_id: &str,
        tool_name: &str,
        token_scopes: &[String],
        token_epoch: u64,
        now_epoch_s: i64,
        is_local_readonly: bool,
        allow_offline_local_readonly_carveout: bool,
    ) -> Result<KillSwitchDecision, KillSwitchTripped> {
        if self.l3_halted || token_epoch < self.l3_tenant_epoch {
            return Err(KillSwitchTripped {
                level: KillSwitchLevel::L3,
                reason: format!(
                    "tenant emergency halt or stale STS epoch (token={token_epoch}, current={})",
                    self.l3_tenant_epoch
                ),
            });
        }

        let lease_expired = now_epoch_s >= self.l4_lease_expires_at_s;
        if lease_expired && !(is_local_readonly && allow_offline_local_readonly_carveout) {
            return Err(KillSwitchTripped {
                level: KillSwitchLevel::L4,
                reason: "control-plane heartbeat lease expired (fail-closed)".to_string(),
            });
        }

        if self.l1_paused_agents.contains(agent_spiffe_id) {
            return Err(KillSwitchTripped {
                level: KillSwitchLevel::L1,
                reason: format!("agent {agent_spiffe_id} is paused"),
            });
        }

        if self.l2_revoked_tools.contains(tool_name) {
            return Err(KillSwitchTripped {
                level: KillSwitchLevel::L2,
                reason: format!("tool {tool_name} revoked by L2 capability policy"),
            });
        }

        for scope in token_scopes {
            if self.l2_revoked_scopes.contains(scope) {
                return Err(KillSwitchTripped {
                    level: KillSwitchLevel::L2,
                    reason: format!("scope {scope} revoked by L2 capability policy"),
                });
            }
        }

        if let Some(id) = request_id
            && self.l0_vetoed_request_ids.contains(id)
        {
            return Err(KillSwitchTripped {
                level: KillSwitchLevel::L0,
                reason: format!("request {id} vetoed"),
            });
        }

        if lease_expired {
            Ok(KillSwitchDecision::AllowOfflineBufferedAudit)
        } else {
            Ok(KillSwitchDecision::Allow)
        }
    }
}

/// Authenticated clock-sync telemetry matching `merkle-flight-recorder-entry.schema.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ClockSyncProtocol {
    #[serde(rename = "nts-ntp-rfc8915")]
    NtsNtpRfc8915,
    #[serde(rename = "ad-nt5ds-ms-sntp-via-nts-pdc")]
    AdNt5dsMsSntpViaNtsPdc,
    #[serde(rename = "ntp-over-openziti-mtls")]
    NtpOverOpenzitiMtls,
    #[serde(rename = "ptp-gps-airgap")]
    PtpGpsAirgap,
    #[serde(rename = "readonly-nts-probe")]
    ReadonlyNtsProbe,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ClockSyncStatus {
    #[serde(rename = "synchronized")]
    Synchronized,
    #[serde(rename = "degraded_gt_100ms")]
    DegradedGt100ms,
    #[serde(rename = "unsynchronized_gt_1s")]
    UnsynchronizedGt1s,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClockSync {
    pub protocol: ClockSyncProtocol,
    pub status: ClockSyncStatus,
    pub nts_authenticated: bool,
    pub estimated_skew_us: i64,
    pub max_allowed_skew_us: u64,
    pub stratum: u8,
}

impl ClockSync {
    pub fn evaluate(
        protocol: ClockSyncProtocol,
        nts_authenticated: bool,
        estimated_skew_us: i64,
        max_allowed_skew_us: u64,
        stratum: u8,
    ) -> Self {
        let abs_skew = estimated_skew_us.unsigned_abs();
        let status = if abs_skew > UNSYNC_CLOCK_SKEW_US {
            ClockSyncStatus::UnsynchronizedGt1s
        } else if abs_skew > max_allowed_skew_us {
            ClockSyncStatus::DegradedGt100ms
        } else {
            ClockSyncStatus::Synchronized
        };
        Self {
            protocol,
            status,
            nts_authenticated,
            estimated_skew_us,
            max_allowed_skew_us,
            stratum,
        }
    }
}

/// Approved DEK wrapping algorithms per ADR 0008 §3.2 (prohibits asymmetric `RSA-OAEP`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum KmsWrapAlgorithm {
    Aes256Symmetric,
    MlKem768,
    MlKem1024,
    RsaOaep,
}

impl KmsWrapAlgorithm {
    pub fn validate_policy(self) -> Result<(), CoreError> {
        match self {
            Self::RsaOaep => Err(CoreError::ProhibitedKmsWrap("RSA-OAEP".to_string())),
            Self::Aes256Symmetric | Self::MlKem768 | Self::MlKem1024 => Ok(()),
        }
    }
}

/// Validates off-host Kopia WORM replication safety rules per ADR 0010 Box 3.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum KopiaBackendKind {
    AwsS3ObjectLock,
    BackblazeB2S3Engine,
    BackblazeB2LegacyNative,
    RustFsS3ObjectLock,
    CephRgwS3ObjectLock,
    VersityGwS3ObjectLock,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KopiaWormConfig {
    pub backend: KopiaBackendKind,
    pub extend_object_locks: bool,
    pub denies_delete_object_version: bool,
    pub denies_bypass_governance_retention: bool,
    pub separated_writer_and_maintenance_iam: bool,
    pub max_remaining_retention_days_cap: Option<u32>,
}

impl KopiaWormConfig {
    pub fn validate(&self) -> Result<(), CoreError> {
        if !self.extend_object_locks {
            return Err(CoreError::UnsafeWormConfig(
                "MUST run `kopia maintenance set --extend-object-locks true` (OFF by default)"
                    .to_string(),
            ));
        }
        if self.backend == KopiaBackendKind::BackblazeB2LegacyNative {
            return Err(CoreError::UnsafeWormConfig(
                "Backblaze B2 Object Lock requires Kopia's S3-compatible engine, not legacy native B2"
                    .to_string(),
            ));
        }
        if !self.denies_delete_object_version || !self.denies_bypass_governance_retention {
            return Err(CoreError::UnsafeWormConfig(
                "IAM policy must explicitly DENY s3:DeleteObjectVersion and s3:BypassGovernanceRetention"
                    .to_string(),
            ));
        }
        if !self.separated_writer_and_maintenance_iam {
            return Err(CoreError::UnsafeWormConfig(
                "endpoint writer credentials must be separated from maintenance credentials"
                    .to_string(),
            ));
        }
        match self.max_remaining_retention_days_cap {
            None => Err(CoreError::UnsafeWormConfig(
                "missing IAM cap on s3:object-lock-remaining-retention-days (100-year billing DoS risk)"
                    .to_string(),
            )),
            Some(0) => Err(CoreError::UnsafeWormConfig(
                "retention day cap must be >= 1".to_string(),
            )),
            Some(days) if days > 3650 => Err(CoreError::UnsafeWormConfig(format!(
                "retention day cap {days} exceeds 3650d (10yr) safety ceiling"
            ))),
            Some(_) => Ok(()),
        }
    }
}

/// Thin versioned `/v1/` adapter contract per ADR 0005 §6 (`register`, `health`, `schema`, `revoke`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdapterRegistration {
    pub adapter_id: String,
    pub version: String,
    pub spdx_license: String,
    pub license_boundary: String,
    pub required_scopes: Vec<String>,
    pub out_of_process: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdapterHealth {
    pub alive: bool,
    pub queue_depth: usize,
    pub wal_fill_percent: u8,
    pub clock_status: ClockSyncStatus,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdapterSchemaInfo {
    pub ocsf_version: String,
    pub emitted_classes: Vec<u16>,
    pub consumed_classes: Vec<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdapterRevokeResult {
    pub adapter_id: String,
    pub leases_drained: usize,
    pub halted: bool,
}

pub trait AdapterV1 {
    fn register(&self) -> AdapterRegistration;
    fn health(&self) -> AdapterHealth;
    fn schema(&self) -> AdapterSchemaInfo;
    fn revoke(&mut self, reason: &str) -> AdapterRevokeResult;
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn digest_strict_and_legacy_alias() {
        let valid = format!("sha256:{}", "a".repeat(64));
        let d = Digest::parse(&valid).expect("valid sha256");
        assert_eq!(d.algorithm(), DigestAlgorithm::Sha256);
        assert_eq!(d.raw_bytes().len(), 32);

        assert!(Digest::parse(&format!("sha384:{}", "0".repeat(96))).is_ok());
        assert!(Digest::parse(&format!("sha512:{}", "f".repeat(128))).is_ok());
        assert!(Digest::parse(&format!("sha3-256:{}", "9".repeat(64))).is_ok());
        assert!(Digest::parse(&format!("blake3:{}", "b".repeat(64))).is_ok());

        // Reject uppercase, wrong length, md5, bare hex, trailing newline
        assert!(Digest::parse(&format!("sha256:{}", "A".repeat(64))).is_err());
        assert!(Digest::parse(&format!("sha256:{}", "a".repeat(63))).is_err());
        assert!(Digest::parse(&format!("md5:{}", "a".repeat(32))).is_err());
        assert!(Digest::parse(&"a".repeat(64)).is_err());
        assert!(Digest::parse(&format!("{valid}\n")).is_err());

        // Legacy N-1 dual-read accepts bare 64-hex and prefixes sha256:
        let migrated = Digest::parse_with_legacy_sha256_alias(&"c".repeat(64)).expect("legacy");
        assert_eq!(
            migrated.as_prefixed_string(),
            format!("sha256:{}", "c".repeat(64))
        );
    }

    #[test]
    fn keyed_pseudonym_validation_and_generation() {
        let p = KeyedPseudonym::hmac_sha256(b"tenant-key", b"alice@example.com").expect("hmac");
        assert!(p.as_str().starts_with("hmac-sha256:"));
        assert!(KeyedPseudonym::parse(p.as_str()).is_ok());
        assert!(KeyedPseudonym::parse(&format!("{p}\n")).is_err());
        assert!(KeyedPseudonym::parse(&format!("sha256:{}", "a".repeat(64))).is_err());

        let b3 = KeyedPseudonym::blake3_keyed(&[7u8; 32], b"bob@example.com");
        assert!(b3.as_str().starts_with("blake3-keyed:"));
        assert!(KeyedPseudonym::parse(b3.as_str()).is_ok());
    }

    #[test]
    fn jcs_rejects_floats_including_whole_floats() {
        let ok = json!({"b": 1, "a": -42});
        assert_eq!(
            jcs_canonical_bytes_no_floats(&ok).expect("jcs"),
            br#"{"a":-42,"b":1}"#
        );

        let bad_frac = json!({"skew": 1.5});
        assert!(matches!(
            jcs_canonical_bytes_no_floats(&bad_frac),
            Err(CoreError::FloatingPointForbidden { .. })
        ));

        let bad_whole_float: Value = serde_json::from_str(r#"{"skew": 1.0}"#).expect("json");
        assert!(matches!(
            jcs_canonical_bytes_no_floats(&bad_whole_float),
            Err(CoreError::FloatingPointForbidden { .. })
        ));

        // RFC 8785 §3.2.3: UTF-16 code unit ordering places U+1F600 (0xD83D 0xDE00) BEFORE U+FB33 (0xFB33),
        // opposite of raw UTF-8 byte order (0xF0 > 0xEF).
        let utf16_obj = json!({
            "\u{FB33}": 1,
            "\u{1F600}": 2,
            "\u{00E9}": 3,
            "\u{000D}": 4
        });
        let canon = String::from_utf8(jcs_canonical_bytes_no_floats(&utf16_obj).unwrap()).unwrap();
        assert_eq!(
            canon,
            "{\"\\r\":4,\"\u{00E9}\":3,\"\u{1F600}\":2,\"\u{FB33}\":1}"
        );
    }

    #[test]
    fn kill_switch_levels_and_l3_quorum_recovery() {
        assert!(KillSwitchState::new(1000, 59).is_err());
        assert!(KillSwitchState::new(1000, 301).is_err());

        let mut ks = KillSwitchState::new(1000, 120).expect("valid lease");
        let agent = "spiffe://acme.internal/agent/dev/bot1";
        let scopes = vec!["billing:read".to_string()];

        assert_eq!(
            ks.evaluate(
                Some("req-1"),
                agent,
                "get_invoice",
                &scopes,
                1,
                1050,
                false,
                true
            ),
            Ok(KillSwitchDecision::Allow)
        );

        // L0 single veto
        ks.veto_request_l0("req-1");
        assert_eq!(
            ks.evaluate(
                Some("req-1"),
                agent,
                "get_invoice",
                &scopes,
                1,
                1050,
                false,
                true
            )
            .unwrap_err()
            .level,
            KillSwitchLevel::L0
        );
        assert!(
            ks.evaluate(
                Some("req-2"),
                agent,
                "get_invoice",
                &scopes,
                1,
                1050,
                false,
                true
            )
            .is_ok()
        );

        // L2 revoked tool & scope
        ks.revoke_tool_l2("drop_table");
        assert_eq!(
            ks.evaluate(
                Some("req-2"),
                agent,
                "drop_table",
                &scopes,
                1,
                1050,
                false,
                true
            )
            .unwrap_err()
            .level,
            KillSwitchLevel::L2
        );
        ks.revoke_scope_l2("admin:write");
        assert_eq!(
            ks.evaluate(
                Some("req-2"),
                agent,
                "get_invoice",
                &["admin:write".to_string()],
                1,
                1050,
                false,
                true
            )
            .unwrap_err()
            .level,
            KillSwitchLevel::L2
        );

        // L1 pause & resume
        ks.pause_agent_l1(agent);
        assert_eq!(
            ks.evaluate(
                Some("req-2"),
                agent,
                "get_invoice",
                &scopes,
                1,
                1050,
                false,
                true
            )
            .unwrap_err()
            .level,
            KillSwitchLevel::L1
        );
        assert!(ks.resume_agent_l1(agent));

        // L4 expiry: fails closed for networked/side-effecting tools AND for ValidationRunner (carveout=false)
        assert_eq!(
            ks.evaluate(
                Some("req-2"),
                agent,
                "get_invoice",
                &scopes,
                1,
                1120,
                false,
                true
            )
            .unwrap_err()
            .level,
            KillSwitchLevel::L4
        );
        assert_eq!(
            ks.evaluate(
                Some("req-2"),
                agent,
                "read_local",
                &scopes,
                1,
                1120,
                true,
                false
            )
            .unwrap_err()
            .level,
            KillSwitchLevel::L4
        );
        // Carveout allows local read-only with buffered audit for aegis-mcpd
        assert_eq!(
            ks.evaluate(
                Some("req-2"),
                agent,
                "read_local",
                &scopes,
                1,
                1120,
                true,
                true
            ),
            Ok(KillSwitchDecision::AllowOfflineBufferedAudit)
        );

        // L3 emergency halt increments epoch & needs 2 distinct BE=0 approvers
        let epoch = ks.trigger_tenant_halt_l3();
        assert_eq!(epoch, 2);
        assert_eq!(
            ks.evaluate(
                Some("req-2"),
                agent,
                "read_local",
                &scopes,
                2,
                1050,
                true,
                true
            )
            .unwrap_err()
            .level,
            KillSwitchLevel::L3
        );
        let action_hash = Digest::compute(DigestAlgorithm::Sha256, b"recover-l3-epoch-2");
        let a1 = WebAuthnAssertion {
            approver_id: "alice".to_string(),
            backup_eligible: false,
            backup_state: false,
            user_verified: true,
            origin: "https://console.acme.internal".to_string(),
            target: "tenant-acme-prod".to_string(),
            action_hash: action_hash.clone(),
            signature_b64: "QUFBQUFBQUFBQUFBQUFBQQ==".to_string(),
        };
        // Duplicate same approver (including whitespace/case variants) rejected
        assert!(
            ks.recover_tenant_halt_l3(&[a1.clone(), a1.clone()], &action_hash)
                .is_err()
        );
        let mut a1_spoof = a1.clone();
        a1_spoof.approver_id = " Alice ".to_string();
        assert!(
            ks.recover_tenant_halt_l3(&[a1.clone(), a1_spoof], &action_hash)
                .is_err()
        );
        // Invalid HTTPS origin (empty host or whitespace) rejected
        let mut bad_origin = a1.clone();
        bad_origin.approver_id = "carol".to_string();
        bad_origin.origin = "https://".to_string();
        assert!(!bad_origin.is_valid_for(&action_hash));
        bad_origin.origin = "https://console.acme.internal evil".to_string();
        assert!(!bad_origin.is_valid_for(&action_hash));
        // Second approver with BE=1 rejected
        let mut a2 = a1.clone();
        a2.approver_id = "bob".to_string();
        a2.backup_eligible = true;
        assert!(
            ks.recover_tenant_halt_l3(&[a1.clone(), a2.clone()], &action_hash)
                .is_err()
        );
        // Valid BE=0 second approver clears halt, stale epoch 1 still rejected!
        a2.backup_eligible = false;
        ks.recover_tenant_halt_l3(&[a1, a2], &action_hash)
            .expect("quorum ok");
        assert_eq!(
            ks.evaluate(
                Some("req-2"),
                agent,
                "get_invoice",
                &scopes,
                1,
                1050,
                false,
                true
            )
            .unwrap_err()
            .level,
            KillSwitchLevel::L3
        );
        assert!(
            ks.evaluate(
                Some("req-2"),
                agent,
                "get_invoice",
                &scopes,
                2,
                1050,
                false,
                true
            )
            .is_ok()
        );
    }

    #[test]
    fn clock_sync_kms_and_kopia_worm_policies() {
        let sync = ClockSync::evaluate(ClockSyncProtocol::NtsNtpRfc8915, true, -99_999, 100_000, 2);
        assert_eq!(sync.status, ClockSyncStatus::Synchronized);
        let deg = ClockSync::evaluate(
            ClockSyncProtocol::AdNt5dsMsSntpViaNtsPdc,
            true,
            100_001,
            100_000,
            3,
        );
        assert_eq!(deg.status, ClockSyncStatus::DegradedGt100ms);
        let unsync = ClockSync::evaluate(
            ClockSyncProtocol::NtpOverOpenzitiMtls,
            false,
            -1_500_000,
            100_000,
            4,
        );
        assert_eq!(unsync.status, ClockSyncStatus::UnsynchronizedGt1s);

        assert!(KmsWrapAlgorithm::RsaOaep.validate_policy().is_err());
        assert!(KmsWrapAlgorithm::Aes256Symmetric.validate_policy().is_ok());
        assert!(KmsWrapAlgorithm::MlKem768.validate_policy().is_ok());

        let mut worm = KopiaWormConfig {
            backend: KopiaBackendKind::BackblazeB2S3Engine,
            extend_object_locks: false,
            denies_delete_object_version: true,
            denies_bypass_governance_retention: true,
            separated_writer_and_maintenance_iam: true,
            max_remaining_retention_days_cap: Some(2555),
        };
        assert!(worm.validate().is_err()); // default-OFF extend-object-locks
        worm.extend_object_locks = true;
        assert!(worm.validate().is_ok());
        worm.backend = KopiaBackendKind::BackblazeB2LegacyNative;
        assert!(worm.validate().is_err());
        worm.backend = KopiaBackendKind::RustFsS3ObjectLock;
        worm.max_remaining_retention_days_cap = Some(36_500); // 100yr billing DoS
        assert!(worm.validate().is_err());

        // Stdlib UTC RFC 3339 formatting (epoch, leap day, ADR 0010 timestamp)
        assert_eq!(format_utc_rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_utc_rfc3339(1_709_164_800), "2024-02-29T00:00:00Z");
        assert_eq!(format_utc_rfc3339(1_796_497_200), "2026-12-05T19:00:00Z");
    }
}
