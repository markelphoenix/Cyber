#![forbid(unsafe_code)]
//! Shared core primitives for AegisMesh v2 Track B (ADRs 0001-0010).

use base64::Engine;
use base64::engine::general_purpose::{
    STANDARD as BASE64_STD, URL_SAFE_NO_PAD as BASE64_URL_NO_PAD,
};
use ed25519_dalek::{
    Signature as Ed25519Signature, Signer as Ed25519Signer, SigningKey as Ed25519SigningKey,
    VerifyingKey as Ed25519VerifyingKey,
};
use hmac::{Hmac, KeyInit, Mac};
use p256::ecdsa::signature::Verifier as P256Verifier;
use p256::ecdsa::{
    Signature as P256Signature, SigningKey as P256SigningKey, VerifyingKey as P256VerifyingKey,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest as Sha2Digest, Sha256, Sha384, Sha512};
use sha3::Sha3_256;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

/// Constant-time byte-slice comparison (avoids early-exit timing side channels on equal-length tags/hashes).
pub fn constant_time_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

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
    #[error("invalid WebAuthn L3 assertion: {0}")]
    InvalidWebAuthnAssertion(String),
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

/// W3C WebAuthn §6.1 `authenticatorData` flag bit: User Present (`UP`).
pub const WEBAUTHN_FLAG_UP: u8 = 0x01;
/// W3C WebAuthn §6.1 `authenticatorData` flag bit: User Verified (`UV`).
pub const WEBAUTHN_FLAG_UV: u8 = 0x04;
/// W3C WebAuthn §6.1 `authenticatorData` flag bit: Backup Eligibility (`BE`). Must be `0` for hardware-bound keys.
pub const WEBAUTHN_FLAG_BE: u8 = 0x08;
/// W3C WebAuthn §6.1 `authenticatorData` flag bit: Backup State (`BS`). Must be `0` for non-synced keys.
pub const WEBAUTHN_FLAG_BS: u8 = 0x10;
/// W3C WebAuthn §6.1 `authenticatorData` flag bit: Attested credential data included (`AT`).
pub const WEBAUTHN_FLAG_AT: u8 = 0x40;
/// W3C WebAuthn §6.1 `authenticatorData` flag bit: Extension data included (`ED`).
pub const WEBAUTHN_FLAG_ED: u8 = 0x80;
/// Canonical WebAuthn Level 3 hardware-bound flag byte (`UP=1, UV=1, BE=0, BS=0`).
pub const WEBAUTHN_FLAGS_L3_HARDWARE: u8 = WEBAUTHN_FLAG_UP | WEBAUTHN_FLAG_UV;

/// Computes the canonical unpadded base64url WebAuthn challenge bound to a self-describing `action_hash`.
///
/// Encodes `action_hash.as_prefixed_string()` (e.g. `sha256:<hex>`) so the digest algorithm prefix
/// is cryptographically bound into `clientDataJSON.challenge` (prevents cross-algorithm confusion).
pub fn webauthn_challenge_b64url(action_hash: &Digest) -> String {
    BASE64_URL_NO_PAD.encode(action_hash.as_prefixed_string().as_bytes())
}

/// Enrolled WebAuthn L3 public credential key (`COSE alg -7` ES256 P-256 or `COSE alg -8` Ed25519).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "alg", rename_all = "UPPERCASE")]
pub enum WebAuthnPublicKey {
    /// NIST P-256 uncompressed 65-byte SEC1 public key (`0x04 || x || y`), RFC 4648 padded base64.
    Es256 {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        credential_id: Option<String>,
        public_key_b64: String,
    },
    /// Ed25519 32-byte public key, RFC 4648 padded base64.
    Ed25519 {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        credential_id: Option<String>,
        public_key_b64: String,
    },
}

impl WebAuthnPublicKey {
    pub fn from_p256_verifying_key(vk: &P256VerifyingKey, credential_id: Option<String>) -> Self {
        let ep = vk.to_sec1_point(false);
        Self::Es256 {
            credential_id,
            public_key_b64: BASE64_STD.encode(ep.as_bytes()),
        }
    }

    pub fn from_ed25519_verifying_key(
        vk: &Ed25519VerifyingKey,
        credential_id: Option<String>,
    ) -> Self {
        Self::Ed25519 {
            credential_id,
            public_key_b64: BASE64_STD.encode(vk.to_bytes()),
        }
    }

    pub fn credential_id(&self) -> Option<&str> {
        match self {
            Self::Es256 { credential_id, .. } | Self::Ed25519 { credential_id, .. } => {
                credential_id.as_deref()
            }
        }
    }

    /// Canonical counter key identifying this enrolled hardware credential for W3C WebAuthn
    /// Level 3 §7.2 monotonic `signCount` tracking.
    ///
    /// Scoped strictly to the credential algorithm and canonical RFC 4648 padded base64 public
    /// key rather than unsigned outer `approver_id` or `assertion.credential_id`, so a caller
    /// cannot bypass anti-cloning checks by altering `approver_id` casing/whitespace, omitting
    /// `credential_id`, or sharing one hardware key across multiple approver aliases.
    pub fn counter_key(&self) -> String {
        match self {
            Self::Es256 { public_key_b64, .. } => format!("es256:{}", public_key_b64.trim()),
            Self::Ed25519 { public_key_b64, .. } => format!("ed25519:{}", public_key_b64.trim()),
        }
    }
}

fn validate_sign_count_monotonic(stored: u32, new_count: u32) -> Result<(), CoreError> {
    // W3C WebAuthn Level 3 §7.2 step 21: if either stored or new_count is nonzero, require strict
    // monotonic increase (`new_count > stored`); permit `0 -> 0` for counterless authenticators.
    if (stored > 0 || new_count > 0) && new_count <= stored {
        return Err(CoreError::InvalidWebAuthnAssertion(format!(
            "WebAuthn signCount replay/regression detected (stored={stored}, got={new_count}; possible cloned authenticator)"
        )));
    }
    Ok(())
}

/// Relying-party WebAuthn Level 3 cryptographic verification policy with enrolled approver keys.
///
/// Default is empty (fail-closed: zero assertions accepted until `rp_id`, `expected_origin`,
/// and enrolled keys are explicitly configured).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebAuthnVerifierPolicy {
    pub rp_id: String,
    pub expected_origin: String,
    /// Map of normalized `approver_id` (trimmed ASCII lowercase) to enrolled hardware keys
    /// (supports multiple keys per approver for ADR 0007 §8 primary + offline backup passkeys).
    pub enrolled_keys: BTreeMap<String, Vec<WebAuthnPublicKey>>,
    /// Persisted last-verified `authenticatorData.signCount` per enrolled credential key
    /// (W3C WebAuthn Level 3 §7.2 anti-cloning monotonic counter).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub sign_counts: BTreeMap<String, u32>,
}

impl WebAuthnVerifierPolicy {
    pub fn new(rp_id: impl Into<String>, expected_origin: impl Into<String>) -> Self {
        Self {
            rp_id: rp_id.into(),
            expected_origin: expected_origin.into(),
            enrolled_keys: BTreeMap::new(),
            sign_counts: BTreeMap::new(),
        }
    }

    pub fn enroll(&mut self, approver_id: &str, key: WebAuthnPublicKey) {
        let normalized = approver_id.trim().to_ascii_lowercase();
        self.enrolled_keys.entry(normalized).or_default().push(key);
    }

    /// Returns the highest stored `signCount` for `credential_key` (trimmed), or `0` if none has
    /// been recorded. Taking the maximum across any untrimmed duplicate keys deserialized from
    /// external JSON keeps checks fail-closed.
    pub fn stored_sign_count(&self, credential_key: &str) -> u32 {
        let trimmed = credential_key.trim();
        if trimmed.is_empty() {
            return 0;
        }
        self.sign_counts
            .iter()
            .filter(|(k, _)| k.trim() == trimmed)
            .map(|(_, &v)| v)
            .max()
            .unwrap_or(0)
    }

    fn record_sign_count(&mut self, canonical_key: &str, new_count: u32) {
        if new_count == 0 {
            return;
        }
        self.sign_counts
            .retain(|k, _| k.trim() != canonical_key || k == canonical_key);
        self.sign_counts
            .insert(canonical_key.to_string(), new_count);
    }

    /// Enforces W3C WebAuthn Level 3 §7.2 monotonic anti-cloning `signCount` progression for
    /// `credential_key` (trimmed to prevent whitespace shadow buckets).
    ///
    /// If `stored > 0 || new_count > 0`, requires `new_count > stored` and persists `new_count`.
    /// Permits `0 -> 0` for authenticators that do not maintain a signature counter.
    pub fn check_and_update_sign_count(
        &mut self,
        credential_key: &str,
        new_count: u32,
    ) -> Result<u32, CoreError> {
        let trimmed = credential_key.trim();
        if trimmed.is_empty() {
            return Err(CoreError::InvalidWebAuthnAssertion(
                "credential_key must not be empty".to_string(),
            ));
        }
        let stored = self.stored_sign_count(trimmed);
        validate_sign_count_monotonic(stored, new_count)?;
        self.record_sign_count(trimmed, new_count);
        Ok(new_count)
    }

    /// Cryptographically verifies `assertion` against enrolled credentials AND enforces monotonic
    /// `signCount` progression per W3C WebAuthn Level 3 §7.2.
    ///
    /// Cryptographic verification completes before reading/updating `sign_counts`, so forged
    /// assertions cannot poison stored counters.
    pub fn verify_assertion_monotonic(
        &mut self,
        assertion: &WebAuthnAssertion,
        expected_action_hash: &Digest,
    ) -> Result<u32, CoreError> {
        let (counter_key, sign_count) = {
            let (matched_key, sign_count) =
                assertion.verify_with_policy_matched(expected_action_hash, self)?;
            (matched_key.counter_key(), sign_count)
        };
        self.check_and_update_sign_count(&counter_key, sign_count)
    }

    /// Atomically verifies `>= required` distinct enrolled approvers (using distinct hardware
    /// public keys) signed `expected_action_hash` with hardware-bound WebAuthn L3
    /// (`UP=1, UV=1, BE=0, BS=0`) AND monotonic `signCount`.
    ///
    /// Fails closed when `required == 0`. Staged counter updates are committed to `sign_counts`
    /// **only** when quorum is met, so a failed quorum attempt does not prematurely consume valid
    /// approvers' counters.
    pub fn verify_quorum_monotonic(
        &mut self,
        assertions: &[WebAuthnAssertion],
        expected_action_hash: &Digest,
        required: usize,
    ) -> Result<usize, CoreError> {
        if required == 0 {
            return Err(CoreError::InvalidWebAuthnAssertion(
                "required WebAuthn quorum must be at least 1".to_string(),
            ));
        }
        let mut distinct = BTreeSet::new();
        let mut distinct_keys = BTreeSet::new();
        let mut pending: BTreeMap<String, u32> = BTreeMap::new();
        for assertion in assertions {
            let normalized = assertion.approver_id.trim().to_ascii_lowercase();
            if distinct.contains(&normalized) {
                continue;
            }
            if let Ok((matched_key, sign_count)) =
                assertion.verify_with_policy_matched(expected_action_hash, self)
            {
                let counter_key = matched_key.counter_key();
                if distinct_keys.contains(&counter_key) {
                    continue;
                }
                let stored = self.stored_sign_count(&counter_key);
                if validate_sign_count_monotonic(stored, sign_count).is_ok() {
                    if sign_count > 0 {
                        pending.insert(counter_key.clone(), sign_count);
                    }
                    distinct_keys.insert(counter_key);
                    distinct.insert(normalized);
                }
            }
        }
        if distinct.len() < required {
            return Err(CoreError::InsufficientQuorum {
                required,
                got: distinct.len(),
            });
        }
        for (key, count) in pending {
            self.record_sign_count(&key, count);
        }
        Ok(distinct.len())
    }
}

fn is_valid_webauthn_dns_host(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 || host.starts_with('.') || host.ends_with('.') {
        return false;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    })
}

fn validate_webauthn_rp_and_origin(rp_id: &str, origin: &str) -> Result<(), CoreError> {
    if !is_valid_webauthn_dns_host(rp_id) {
        return Err(CoreError::InvalidWebAuthnAssertion(
            "invalid WebAuthn rp_id".to_string(),
        ));
    }
    let Some(authority) = origin.strip_prefix("https://") else {
        return Err(CoreError::InvalidWebAuthnAssertion(
            "origin must use https:// scheme".to_string(),
        ));
    };
    if authority.is_empty()
        || authority.chars().any(char::is_whitespace)
        || authority.contains(['/', '?', '#', '@', '\\'])
    {
        return Err(CoreError::InvalidWebAuthnAssertion(
            "origin must be a strict https://<host>[:<port>] authority".to_string(),
        ));
    }
    let host = match authority.split_once(':') {
        Some((h, port_str)) => {
            let port: u16 = port_str.parse().map_err(|_| {
                CoreError::InvalidWebAuthnAssertion("invalid port in origin".to_string())
            })?;
            if port == 0 {
                return Err(CoreError::InvalidWebAuthnAssertion(
                    "origin port must be non-zero".to_string(),
                ));
            }
            h
        }
        None => authority,
    };
    if !is_valid_webauthn_dns_host(host) {
        return Err(CoreError::InvalidWebAuthnAssertion(
            "origin host is not a valid lowercase DNS hostname".to_string(),
        ));
    }
    let host_matches_rp = host == rp_id || host.ends_with(&format!(".{rp_id}"));
    if !host_matches_rp {
        return Err(CoreError::InvalidWebAuthnAssertion(format!(
            "origin host `{host}` is not valid for rp_id `{rp_id}`"
        )));
    }
    Ok(())
}

fn build_webauthn_auth_data_and_client_json(
    rp_id: &str,
    origin: &str,
    action_hash: &Digest,
    flags: u8,
    sign_count: u32,
) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let rp_hash = Sha256::digest(rp_id.as_bytes());
    let mut auth_data = Vec::with_capacity(37);
    auth_data.extend_from_slice(&rp_hash);
    auth_data.push(flags);
    auth_data.extend_from_slice(&sign_count.to_be_bytes());

    let challenge = webauthn_challenge_b64url(action_hash);
    let client_data_json = serde_json::to_vec(&serde_json::json!({
        "type": "webauthn.get",
        "challenge": challenge,
        "origin": origin,
        "crossOrigin": false,
    }))
    .expect("serializing static WebAuthn clientDataJSON cannot fail");

    let client_hash = Sha256::digest(&client_data_json);
    let mut signed_payload = Vec::with_capacity(auth_data.len() + 32);
    signed_payload.extend_from_slice(&auth_data);
    signed_payload.extend_from_slice(&client_hash);
    (auth_data, client_data_json, signed_payload)
}

/// Transaction-bound WebAuthn Level 3 (`BE=0, BS=0, UV=true`) assertion (ADR 0004 / ADR 0010).
///
/// Carries raw `authenticatorData`, raw `clientDataJSON`, and the authenticator signature over
/// `authenticatorData || SHA-256(clientDataJSON)` per W3C WebAuthn §7.2.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebAuthnAssertion {
    pub approver_id: String,
    pub backup_eligible: bool,
    pub backup_state: bool,
    pub user_verified: bool,
    pub origin: String,
    pub target: String,
    pub action_hash: Digest,
    /// Raw W3C WebAuthn `authenticatorData` (`>= 37` bytes), RFC 4648 padded base64.
    pub authenticator_data_b64: String,
    /// Raw W3C WebAuthn `clientDataJSON` UTF-8 bytes, RFC 4648 padded base64.
    pub client_data_json_b64: String,
    /// Authenticator signature over `authenticatorData || SHA-256(clientDataJSON)`, RFC 4648 padded base64
    /// (ASN.1 DER ECDSA for `ES256` / 64-byte raw signature for `Ed25519`).
    pub signature_b64: String,
    /// Optional enrolled credential identifier selecting among an approver's keys.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_id: Option<String>,
}

impl WebAuthnAssertion {
    /// Signs a W3C WebAuthn assertion using NIST P-256 (`ES256`, ASN.1 DER signature).
    #[allow(clippy::too_many_arguments)]
    pub fn sign_es256(
        approver_id: impl Into<String>,
        target: impl Into<String>,
        rp_id: &str,
        origin: impl Into<String>,
        action_hash: Digest,
        flags: u8,
        sign_count: u32,
        credential_id: Option<String>,
        signing_key: &P256SigningKey,
    ) -> Self {
        let origin_s = origin.into();
        let (auth_data, client_data_json, signed_payload) =
            build_webauthn_auth_data_and_client_json(
                rp_id,
                &origin_s,
                &action_hash,
                flags,
                sign_count,
            );
        let sig: P256Signature = signing_key.sign(&signed_payload);
        let der = sig.to_der();
        Self {
            approver_id: approver_id.into(),
            backup_eligible: (flags & WEBAUTHN_FLAG_BE) != 0,
            backup_state: (flags & WEBAUTHN_FLAG_BS) != 0,
            user_verified: (flags & WEBAUTHN_FLAG_UV) != 0,
            origin: origin_s,
            target: target.into(),
            action_hash,
            authenticator_data_b64: BASE64_STD.encode(auth_data),
            client_data_json_b64: BASE64_STD.encode(client_data_json),
            signature_b64: BASE64_STD.encode(der.as_bytes()),
            credential_id,
        }
    }

    /// Signs a W3C WebAuthn assertion using `Ed25519` (`COSE alg -8`, 64-byte raw signature).
    #[allow(clippy::too_many_arguments)]
    pub fn sign_ed25519(
        approver_id: impl Into<String>,
        target: impl Into<String>,
        rp_id: &str,
        origin: impl Into<String>,
        action_hash: Digest,
        flags: u8,
        sign_count: u32,
        credential_id: Option<String>,
        signing_key: &Ed25519SigningKey,
    ) -> Self {
        let origin_s = origin.into();
        let (auth_data, client_data_json, signed_payload) =
            build_webauthn_auth_data_and_client_json(
                rp_id,
                &origin_s,
                &action_hash,
                flags,
                sign_count,
            );
        let sig: Ed25519Signature = signing_key.sign(&signed_payload);
        Self {
            approver_id: approver_id.into(),
            backup_eligible: (flags & WEBAUTHN_FLAG_BE) != 0,
            backup_state: (flags & WEBAUTHN_FLAG_BS) != 0,
            user_verified: (flags & WEBAUTHN_FLAG_UV) != 0,
            origin: origin_s,
            target: target.into(),
            action_hash,
            authenticator_data_b64: BASE64_STD.encode(auth_data),
            client_data_json_b64: BASE64_STD.encode(client_data_json),
            signature_b64: BASE64_STD.encode(sig.to_bytes()),
            credential_id,
        }
    }

    /// Cryptographically verifies this WebAuthn Level 3 assertion against an enrolled public key
    /// (`ES256` P-256 ASN.1 DER or strict `Ed25519`) over `authenticatorData || SHA-256(clientDataJSON)`.
    ///
    /// Returns the verified big-endian `signCount` from `authenticatorData[33..37]`.
    pub fn verify_with_key(
        &self,
        expected_action_hash: &Digest,
        rp_id: &str,
        expected_origin: &str,
        key: &WebAuthnPublicKey,
    ) -> Result<u32, CoreError> {
        validate_webauthn_rp_and_origin(rp_id, expected_origin)?;
        if self.approver_id.trim().is_empty() {
            return Err(CoreError::InvalidWebAuthnAssertion(
                "approver_id must not be empty".to_string(),
            ));
        }
        if self.target.trim().is_empty() {
            return Err(CoreError::InvalidWebAuthnAssertion(
                "target must not be empty".to_string(),
            ));
        }
        if self.backup_eligible || self.backup_state || !self.user_verified {
            return Err(CoreError::InvalidWebAuthnAssertion(
                "assertion metadata must enforce BE=0, BS=0, UV=true".to_string(),
            ));
        }
        if self.origin != expected_origin {
            return Err(CoreError::InvalidWebAuthnAssertion(
                "assertion origin mismatch".to_string(),
            ));
        }
        if &self.action_hash != expected_action_hash {
            return Err(CoreError::InvalidWebAuthnAssertion(
                "assertion action_hash mismatch".to_string(),
            ));
        }

        // 1. Validate authenticatorData (>= 37 bytes: rpIdHash[32] || flags[1] || signCount[4]).
        let auth_data = decode_strict_base64(&self.authenticator_data_b64).map_err(|e| {
            CoreError::InvalidWebAuthnAssertion(format!("invalid authenticator_data_b64: {e}"))
        })?;
        if auth_data.len() < 37 {
            return Err(CoreError::InvalidWebAuthnAssertion(format!(
                "authenticatorData too short: {} < 37 bytes",
                auth_data.len()
            )));
        }
        let expected_rp_hash = Sha256::digest(rp_id.as_bytes());
        if !constant_time_eq_bytes(&auth_data[..32], &expected_rp_hash) {
            return Err(CoreError::InvalidWebAuthnAssertion(
                "authenticatorData rpIdHash mismatch".to_string(),
            ));
        }
        let flags = auth_data[32];
        if (flags & WEBAUTHN_FLAG_UP) == 0 {
            return Err(CoreError::InvalidWebAuthnAssertion(
                "authenticatorData UP flag is not set".to_string(),
            ));
        }
        if (flags & WEBAUTHN_FLAG_UV) == 0 {
            return Err(CoreError::InvalidWebAuthnAssertion(
                "authenticatorData UV flag is not set (UV=true required)".to_string(),
            ));
        }
        if (flags & WEBAUTHN_FLAG_BE) != 0 {
            return Err(CoreError::InvalidWebAuthnAssertion(
                "authenticatorData BE flag is set (BE=0 hardware-bound key required)".to_string(),
            ));
        }
        if (flags & WEBAUTHN_FLAG_BS) != 0 {
            return Err(CoreError::InvalidWebAuthnAssertion(
                "authenticatorData BS flag is set (BS=0 non-synced key required)".to_string(),
            ));
        }
        if (flags & (WEBAUTHN_FLAG_AT | WEBAUTHN_FLAG_ED)) == 0 && auth_data.len() != 37 {
            return Err(CoreError::InvalidWebAuthnAssertion(format!(
                "authenticatorData has unexpected trailing bytes ({} != 37) without AT/ED flag",
                auth_data.len()
            )));
        }
        let sign_count =
            u32::from_be_bytes([auth_data[33], auth_data[34], auth_data[35], auth_data[36]]);

        // 2. Validate raw clientDataJSON UTF-8 payload (type, origin, crossOrigin, challenge).
        let client_data_raw = decode_strict_base64(&self.client_data_json_b64).map_err(|e| {
            CoreError::InvalidWebAuthnAssertion(format!("invalid client_data_json_b64: {e}"))
        })?;
        let client_data_str = std::str::from_utf8(&client_data_raw).map_err(|_| {
            CoreError::InvalidWebAuthnAssertion("clientDataJSON is not valid UTF-8".to_string())
        })?;
        let client_data: Value = serde_json::from_str(client_data_str).map_err(|_| {
            CoreError::InvalidWebAuthnAssertion("clientDataJSON is not valid JSON".to_string())
        })?;
        let cd_obj = client_data.as_object().ok_or_else(|| {
            CoreError::InvalidWebAuthnAssertion("clientDataJSON must be a JSON object".to_string())
        })?;
        if cd_obj.get("type").and_then(Value::as_str) != Some("webauthn.get") {
            return Err(CoreError::InvalidWebAuthnAssertion(
                "clientDataJSON.type must equal \"webauthn.get\"".to_string(),
            ));
        }
        if cd_obj.get("origin").and_then(Value::as_str) != Some(expected_origin) {
            return Err(CoreError::InvalidWebAuthnAssertion(
                "clientDataJSON.origin mismatch".to_string(),
            ));
        }
        if let Some(cross_origin) = cd_obj.get("crossOrigin")
            && cross_origin != &Value::Bool(false)
        {
            return Err(CoreError::InvalidWebAuthnAssertion(
                "clientDataJSON.crossOrigin must be false or absent".to_string(),
            ));
        }
        let challenge = cd_obj
            .get("challenge")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                CoreError::InvalidWebAuthnAssertion("missing clientDataJSON.challenge".to_string())
            })?;
        let expected_challenge = webauthn_challenge_b64url(expected_action_hash);
        if !constant_time_eq_bytes(challenge.as_bytes(), expected_challenge.as_bytes()) {
            return Err(CoreError::InvalidWebAuthnAssertion(
                "clientDataJSON.challenge does not match action_hash".to_string(),
            ));
        }

        // 3. Verify cryptographic signature over authenticatorData || SHA-256(clientDataJSON).
        let client_data_hash = Sha256::digest(&client_data_raw);
        let mut signed_payload = Vec::with_capacity(auth_data.len() + 32);
        signed_payload.extend_from_slice(&auth_data);
        signed_payload.extend_from_slice(&client_data_hash);

        let sig_bytes = decode_strict_base64(&self.signature_b64).map_err(|e| {
            CoreError::InvalidWebAuthnAssertion(format!("invalid signature_b64: {e}"))
        })?;
        match key {
            WebAuthnPublicKey::Es256 { public_key_b64, .. } => {
                let pk_bytes = decode_strict_base64(public_key_b64).map_err(|e| {
                    CoreError::InvalidWebAuthnAssertion(format!("invalid ES256 public key: {e}"))
                })?;
                if pk_bytes.len() != 65 || pk_bytes[0] != 0x04 {
                    return Err(CoreError::InvalidWebAuthnAssertion(
                        "ES256 public key must be 65-byte uncompressed SEC1".to_string(),
                    ));
                }
                let vk = P256VerifyingKey::from_sec1_bytes(&pk_bytes).map_err(|_| {
                    CoreError::InvalidWebAuthnAssertion("invalid P-256 curve point".to_string())
                })?;
                let sig = P256Signature::from_der(&sig_bytes).map_err(|_| {
                    CoreError::InvalidWebAuthnAssertion(
                        "invalid ASN.1 DER ES256 WebAuthn signature".to_string(),
                    )
                })?;
                vk.verify(&signed_payload, &sig).map_err(|_| {
                    CoreError::InvalidWebAuthnAssertion(
                        "ES256 WebAuthn signature verification failed".to_string(),
                    )
                })?;
            }
            WebAuthnPublicKey::Ed25519 { public_key_b64, .. } => {
                let pk_bytes = decode_strict_base64(public_key_b64).map_err(|e| {
                    CoreError::InvalidWebAuthnAssertion(format!("invalid Ed25519 public key: {e}"))
                })?;
                let pk_arr: [u8; 32] = pk_bytes.try_into().map_err(|_| {
                    CoreError::InvalidWebAuthnAssertion(
                        "Ed25519 public key must be 32 bytes".to_string(),
                    )
                })?;
                let vk = Ed25519VerifyingKey::from_bytes(&pk_arr).map_err(|_| {
                    CoreError::InvalidWebAuthnAssertion("invalid Ed25519 public key".to_string())
                })?;
                let sig = Ed25519Signature::from_slice(&sig_bytes).map_err(|_| {
                    CoreError::InvalidWebAuthnAssertion(
                        "Ed25519 WebAuthn signature must be 64 bytes".to_string(),
                    )
                })?;
                vk.verify_strict(&signed_payload, &sig).map_err(|_| {
                    CoreError::InvalidWebAuthnAssertion(
                        "Ed25519 WebAuthn signature verification failed".to_string(),
                    )
                })?;
            }
        }

        Ok(sign_count)
    }

    fn verify_with_policy_matched<'a>(
        &self,
        expected_action_hash: &Digest,
        policy: &'a WebAuthnVerifierPolicy,
    ) -> Result<(&'a WebAuthnPublicKey, u32), CoreError> {
        let normalized = self.approver_id.trim().to_ascii_lowercase();
        let matched_keys: Vec<&WebAuthnPublicKey> = policy
            .enrolled_keys
            .iter()
            .filter(|(k, _)| k.trim().to_ascii_lowercase() == normalized)
            .flat_map(|(_, v)| v.iter())
            .collect();
        if matched_keys.is_empty() {
            return Err(CoreError::InvalidWebAuthnAssertion(format!(
                "no enrolled WebAuthn key for approver `{}`",
                self.approver_id.trim()
            )));
        }
        let mut candidates: Vec<&WebAuthnPublicKey> = match self.credential_id.as_deref() {
            Some(cid) => matched_keys
                .into_iter()
                .filter(|k| k.credential_id() == Some(cid))
                .collect(),
            None => matched_keys,
        };
        if candidates.is_empty() {
            return Err(CoreError::InvalidWebAuthnAssertion(
                "no matching enrolled credential_id for approver".to_string(),
            ));
        }
        let mut last_err = CoreError::InvalidWebAuthnAssertion("no enrolled keys".to_string());
        for key in candidates.drain(..) {
            match self.verify_with_key(
                expected_action_hash,
                &policy.rp_id,
                &policy.expected_origin,
                key,
            ) {
                Ok(sign_count) => return Ok((key, sign_count)),
                Err(err) => last_err = err,
            }
        }
        Err(last_err)
    }

    /// Cryptographically verifies this assertion against an approver's enrolled credential(s) in `policy`.
    pub fn verify_with_policy(
        &self,
        expected_action_hash: &Digest,
        policy: &WebAuthnVerifierPolicy,
    ) -> Result<u32, CoreError> {
        self.verify_with_policy_matched(expected_action_hash, policy)
            .map(|(_, sign_count)| sign_count)
    }
}

/// Cryptographically verifies `>= required` distinct enrolled approvers (using distinct hardware
/// public keys) signed `expected_action_hash` with hardware-bound WebAuthn L3
/// (`UP=1, UV=1, BE=0, BS=0`).
///
/// Fails closed when `required == 0`. Normalizes `approver_id` via trim + ASCII lowercase and
/// deduplicates matched credential keys so aliases sharing one hardware key cannot spoof quorum.
pub fn verify_webauthn_quorum(
    assertions: &[WebAuthnAssertion],
    expected_action_hash: &Digest,
    required: usize,
    policy: &WebAuthnVerifierPolicy,
) -> Result<usize, CoreError> {
    if required == 0 {
        return Err(CoreError::InvalidWebAuthnAssertion(
            "required WebAuthn quorum must be at least 1".to_string(),
        ));
    }
    let mut distinct = BTreeSet::new();
    let mut distinct_keys = BTreeSet::new();
    for assertion in assertions {
        let normalized = assertion.approver_id.trim().to_ascii_lowercase();
        if distinct.contains(&normalized) {
            continue;
        }
        if let Ok((matched_key, _)) =
            assertion.verify_with_policy_matched(expected_action_hash, policy)
            && distinct_keys.insert(matched_key.counter_key())
        {
            distinct.insert(normalized);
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

    /// Clears L3 tenant halt only after cryptographically verifying a dual-party WebAuthn L3 (`BE=0`) quorum.
    pub fn recover_tenant_halt_l3(
        &mut self,
        assertions: &[WebAuthnAssertion],
        recovery_action_hash: &Digest,
        policy: &WebAuthnVerifierPolicy,
    ) -> Result<(), CoreError> {
        verify_webauthn_quorum(assertions, recovery_action_hash, 2, policy)?;
        self.l3_halted = false;
        Ok(())
    }

    /// Clears L3 tenant halt after cryptographically verifying a dual-party WebAuthn L3 (`BE=0`)
    /// quorum AND atomically enforcing W3C WebAuthn Level 3 §7.2 monotonic `signCount`.
    pub fn recover_tenant_halt_l3_monotonic(
        &mut self,
        assertions: &[WebAuthnAssertion],
        recovery_action_hash: &Digest,
        policy: &mut WebAuthnVerifierPolicy,
    ) -> Result<(), CoreError> {
        policy.verify_quorum_monotonic(assertions, recovery_action_hash, 2)?;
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
        let rp_id = "console.acme.internal";
        let origin = "https://console.acme.internal";
        let alice_sk = P256SigningKey::from_bytes(&[0x11u8; 32].into()).unwrap();
        let bob_sk = Ed25519SigningKey::from_bytes(&[0x22u8; 32]);
        let mut wa_policy = WebAuthnVerifierPolicy::new(rp_id, origin);
        wa_policy.enroll(
            "alice",
            WebAuthnPublicKey::from_p256_verifying_key(
                alice_sk.verifying_key(),
                Some("yk-alice-1".into()),
            ),
        );
        wa_policy.enroll(
            "bob",
            WebAuthnPublicKey::from_ed25519_verifying_key(
                &bob_sk.verifying_key(),
                Some("yk-bob-1".into()),
            ),
        );

        let a1 = WebAuthnAssertion::sign_es256(
            "alice",
            "tenant-acme-prod",
            rp_id,
            origin,
            action_hash.clone(),
            WEBAUTHN_FLAGS_L3_HARDWARE,
            7,
            Some("yk-alice-1".into()),
            &alice_sk,
        );
        // Empty policy fails closed
        assert!(
            ks.recover_tenant_halt_l3(
                std::slice::from_ref(&a1),
                &action_hash,
                &WebAuthnVerifierPolicy::default()
            )
            .is_err()
        );
        // Duplicate same approver (including whitespace/case variants) rejected
        assert!(
            ks.recover_tenant_halt_l3(&[a1.clone(), a1.clone()], &action_hash, &wa_policy)
                .is_err()
        );
        let mut a1_spoof = a1.clone();
        a1_spoof.approver_id = " Alice ".to_string();
        assert!(
            ks.recover_tenant_halt_l3(&[a1.clone(), a1_spoof], &action_hash, &wa_policy)
                .is_err()
        );
        // Invalid HTTPS origin (empty host, whitespace, suffix spoof) rejected
        let bad_origin_policy = WebAuthnVerifierPolicy::new(rp_id, "https://");
        assert!(
            a1.verify_with_policy(&action_hash, &bad_origin_policy)
                .is_err()
        );
        let bad_ws_policy =
            WebAuthnVerifierPolicy::new(rp_id, "https://console.acme.internal evil");
        assert!(a1.verify_with_policy(&action_hash, &bad_ws_policy).is_err());
        // Second approver signed with BE=1 in authenticatorData rejected (even if struct bool forged to false!)
        let mut a2_be1 = WebAuthnAssertion::sign_ed25519(
            "bob",
            "tenant-acme-prod",
            rp_id,
            origin,
            action_hash.clone(),
            WEBAUTHN_FLAGS_L3_HARDWARE | WEBAUTHN_FLAG_BE,
            1,
            Some("yk-bob-1".into()),
            &bob_sk,
        );
        a2_be1.backup_eligible = false;
        assert!(
            ks.recover_tenant_halt_l3(&[a1.clone(), a2_be1], &action_hash, &wa_policy)
                .is_err()
        );
        // Valid BE=0 Ed25519 second approver clears halt (ES256 + Ed25519 mixed quorum!), stale epoch 1 still rejected!
        let a2 = WebAuthnAssertion::sign_ed25519(
            "bob",
            "tenant-acme-prod",
            rp_id,
            origin,
            action_hash.clone(),
            WEBAUTHN_FLAGS_L3_HARDWARE,
            42,
            Some("yk-bob-1".into()),
            &bob_sk,
        );
        ks.recover_tenant_halt_l3(&[a1, a2], &action_hash, &wa_policy)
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

    #[test]
    fn webauthn_es256_and_ed25519_cryptographic_verification_and_tamper_rejection() {
        let action_hash = Digest::compute(DigestAlgorithm::Sha256, b"approve-validation-job-42");
        let other_hash = Digest::compute(DigestAlgorithm::Sha256, b"approve-validation-job-99");
        let rp_id = "acme.internal";
        let origin = "https://console.acme.internal:8443";

        let p256_sk = P256SigningKey::from_bytes(&[0x55u8; 32].into()).unwrap();
        let p256_wrong_sk = P256SigningKey::from_bytes(&[0x66u8; 32].into()).unwrap();
        let ed_sk = Ed25519SigningKey::from_bytes(&[0x77u8; 32]);
        let ed_wrong_sk = Ed25519SigningKey::from_bytes(&[0x88u8; 32]);

        let p256_pk = WebAuthnPublicKey::from_p256_verifying_key(
            p256_sk.verifying_key(),
            Some("k-es".into()),
        );
        let ed_pk = WebAuthnPublicKey::from_ed25519_verifying_key(
            &ed_sk.verifying_key(),
            Some("k-ed".into()),
        );

        // Positive ES256 & Ed25519 (subdomain console.acme.internal matches rp_id acme.internal)
        let es_ok = WebAuthnAssertion::sign_es256(
            "alice",
            "tenant-acme",
            rp_id,
            origin,
            action_hash.clone(),
            WEBAUTHN_FLAGS_L3_HARDWARE,
            15,
            Some("k-es".into()),
            &p256_sk,
        );
        assert_eq!(
            es_ok
                .verify_with_key(&action_hash, rp_id, origin, &p256_pk)
                .unwrap(),
            15
        );

        let ed_ok = WebAuthnAssertion::sign_ed25519(
            "bob",
            "tenant-acme",
            rp_id,
            origin,
            action_hash.clone(),
            WEBAUTHN_FLAGS_L3_HARDWARE,
            99,
            Some("k-ed".into()),
            &ed_sk,
        );
        assert_eq!(
            ed_ok
                .verify_with_key(&action_hash, rp_id, origin, &ed_pk)
                .unwrap(),
            99
        );

        // Tampered ES256 signature byte rejected
        let mut es_tampered = es_ok.clone();
        let mut sig_bytes = decode_strict_base64(&es_tampered.signature_b64).unwrap();
        let last = sig_bytes.len() - 1;
        sig_bytes[last] ^= 0x01;
        es_tampered.signature_b64 = BASE64_STD.encode(sig_bytes);
        assert!(
            es_tampered
                .verify_with_key(&action_hash, rp_id, origin, &p256_pk)
                .is_err()
        );

        // Tampered Ed25519 signature byte rejected
        let mut ed_tampered = ed_ok.clone();
        let mut ed_sig_bytes = decode_strict_base64(&ed_tampered.signature_b64).unwrap();
        ed_sig_bytes[10] ^= 0x80;
        ed_tampered.signature_b64 = BASE64_STD.encode(ed_sig_bytes);
        assert!(
            ed_tampered
                .verify_with_key(&action_hash, rp_id, origin, &ed_pk)
                .is_err()
        );

        // Dummy base64 signature rejected
        let mut dummy = es_ok.clone();
        dummy.signature_b64 = "QUFBQUFBQUFBQUFBQUFBQQ==".to_string();
        assert!(
            dummy
                .verify_with_key(&action_hash, rp_id, origin, &p256_pk)
                .is_err()
        );

        // Wrong signing key rejected for both ES256 and Ed25519
        let es_wrong_key = WebAuthnAssertion::sign_es256(
            "alice",
            "tenant-acme",
            rp_id,
            origin,
            action_hash.clone(),
            WEBAUTHN_FLAGS_L3_HARDWARE,
            1,
            Some("k-es".into()),
            &p256_wrong_sk,
        );
        assert!(
            es_wrong_key
                .verify_with_key(&action_hash, rp_id, origin, &p256_pk)
                .is_err()
        );
        let ed_wrong_key = WebAuthnAssertion::sign_ed25519(
            "bob",
            "tenant-acme",
            rp_id,
            origin,
            action_hash.clone(),
            WEBAUTHN_FLAGS_L3_HARDWARE,
            1,
            Some("k-ed".into()),
            &ed_wrong_sk,
        );
        assert!(
            ed_wrong_key
                .verify_with_key(&action_hash, rp_id, origin, &ed_pk)
                .is_err()
        );

        // Wrong RP ID hash, domain suffix confusion, wrong origin, wrong challenge/action_hash
        assert!(
            es_ok
                .verify_with_key(&action_hash, "other.internal", origin, &p256_pk)
                .is_err()
        );
        assert!(
            es_ok
                .verify_with_key(&action_hash, rp_id, "https://evilacme.internal", &p256_pk)
                .is_err()
        );
        assert!(
            es_ok
                .verify_with_key(&other_hash, rp_id, origin, &p256_pk)
                .is_err()
        );

        // Flag violations in signed authenticatorData: UV=0, UP=0, BE=1, BS=1
        for bad_flags in [
            WEBAUTHN_FLAG_UP,                              // UV=0
            WEBAUTHN_FLAG_UV,                              // UP=0
            WEBAUTHN_FLAGS_L3_HARDWARE | WEBAUTHN_FLAG_BE, // BE=1
            WEBAUTHN_FLAGS_L3_HARDWARE | WEBAUTHN_FLAG_BS, // BS=1
        ] {
            let mut bad = WebAuthnAssertion::sign_ed25519(
                "bob",
                "tenant-acme",
                rp_id,
                origin,
                action_hash.clone(),
                bad_flags,
                1,
                None,
                &ed_sk,
            );
            // Even if caller tampers the outer metadata booleans, raw authenticatorData flags block it
            bad.backup_eligible = false;
            bad.backup_state = false;
            bad.user_verified = true;
            assert!(
                bad.verify_with_key(&action_hash, rp_id, origin, &ed_pk)
                    .is_err(),
                "expected bad flags 0x{bad_flags:02x} to fail"
            );
        }

        // Wrong clientDataJSON.type ("webauthn.create") and crossOrigin=true rejected even when validly signed
        let rp_hash = Sha256::digest(rp_id.as_bytes());
        let mut auth = Vec::with_capacity(37);
        auth.extend_from_slice(&rp_hash);
        auth.push(WEBAUTHN_FLAGS_L3_HARDWARE);
        auth.extend_from_slice(&1u32.to_be_bytes());
        for bad_cd in [
            json!({"type": "webauthn.create", "challenge": webauthn_challenge_b64url(&action_hash), "origin": origin}),
            json!({"type": "webauthn.get", "challenge": webauthn_challenge_b64url(&action_hash), "origin": origin, "crossOrigin": true}),
            json!({"type": "webauthn.get", "challenge": webauthn_challenge_b64url(&other_hash), "origin": origin}),
        ] {
            let cd_bytes = serde_json::to_vec(&bad_cd).unwrap();
            let mut msg = auth.clone();
            msg.extend_from_slice(&Sha256::digest(&cd_bytes));
            let sig = ed_sk.sign(&msg);
            let bad_assertion = WebAuthnAssertion {
                approver_id: "bob".into(),
                backup_eligible: false,
                backup_state: false,
                user_verified: true,
                origin: origin.into(),
                target: "tenant-acme".into(),
                action_hash: action_hash.clone(),
                authenticator_data_b64: BASE64_STD.encode(&auth),
                client_data_json_b64: BASE64_STD.encode(&cd_bytes),
                signature_b64: BASE64_STD.encode(sig.to_bytes()),
                credential_id: None,
            };
            assert!(
                bad_assertion
                    .verify_with_key(&action_hash, rp_id, origin, &ed_pk)
                    .is_err()
            );
        }

        // Truncated authenticatorData (< 37 bytes) rejected
        let mut short_auth = ed_ok.clone();
        short_auth.authenticator_data_b64 = BASE64_STD.encode([0u8; 36]);
        assert!(
            short_auth
                .verify_with_key(&action_hash, rp_id, origin, &ed_pk)
                .is_err()
        );

        // Extended hardware authenticatorData with ED=1 extension bytes passes; unflagged trailing bytes rejected
        let cd_ok = serde_json::to_vec(&json!({
            "type": "webauthn.get",
            "challenge": webauthn_challenge_b64url(&action_hash),
            "origin": origin,
            "crossOrigin": false,
        }))
        .unwrap();
        let mut ext_auth = Vec::new();
        ext_auth.extend_from_slice(&rp_hash);
        ext_auth.push(WEBAUTHN_FLAGS_L3_HARDWARE | WEBAUTHN_FLAG_ED);
        ext_auth.extend_from_slice(&12u32.to_be_bytes());
        ext_auth.extend_from_slice(&[0xa1, 0x64, b'h', b'm', b'a', b'c', 0xf5]);
        let mut ext_msg = ext_auth.clone();
        ext_msg.extend_from_slice(&Sha256::digest(&cd_ok));
        let ext_sig = ed_sk.sign(&ext_msg);
        let ext_assertion = WebAuthnAssertion {
            approver_id: "bob".into(),
            backup_eligible: false,
            backup_state: false,
            user_verified: true,
            origin: origin.into(),
            target: "tenant-acme".into(),
            action_hash: action_hash.clone(),
            authenticator_data_b64: BASE64_STD.encode(&ext_auth),
            client_data_json_b64: BASE64_STD.encode(&cd_ok),
            signature_b64: BASE64_STD.encode(ext_sig.to_bytes()),
            credential_id: None,
        };
        assert_eq!(
            ext_assertion
                .verify_with_key(&action_hash, rp_id, origin, &ed_pk)
                .unwrap(),
            12
        );

        let mut unflagged_ext = ext_auth;
        unflagged_ext[32] = WEBAUTHN_FLAGS_L3_HARDWARE; // ED=0, AT=0 with trailing bytes!
        let mut unflagged_msg = unflagged_ext.clone();
        unflagged_msg.extend_from_slice(&Sha256::digest(&cd_ok));
        let unflagged_sig = ed_sk.sign(&unflagged_msg);
        let unflagged_assertion = WebAuthnAssertion {
            authenticator_data_b64: BASE64_STD.encode(&unflagged_ext),
            signature_b64: BASE64_STD.encode(unflagged_sig.to_bytes()),
            ..ext_assertion
        };
        assert!(
            unflagged_assertion
                .verify_with_key(&action_hash, rp_id, origin, &ed_pk)
                .is_err()
        );

        // Trailing garbage byte after valid ASN.1 DER ES256 signature rejected
        let mut trailing_der = es_ok.clone();
        let mut der_bytes = decode_strict_base64(&trailing_der.signature_b64).unwrap();
        der_bytes.push(0x00);
        trailing_der.signature_b64 = BASE64_STD.encode(der_bytes);
        assert!(
            trailing_der
                .verify_with_key(&action_hash, rp_id, origin, &p256_pk)
                .is_err()
        );

        // Malformed origin hosts (leading dot, double dot, bad label chars) rejected
        for bad_origin in [
            "https://.acme.internal",
            "https://foo..bar.acme.internal",
            "https://-bad.acme.internal",
            "https://evil%00.acme.internal",
        ] {
            assert!(
                es_ok
                    .verify_with_key(&action_hash, rp_id, bad_origin, &p256_pk)
                    .is_err(),
                "expected bad origin `{bad_origin}` to fail"
            );
        }

        // Deserialized WebAuthnVerifierPolicy with mixed-case approver key verifies, yet cannot spoof dual quorum
        let mixed_policy_json = json!({
            "rp_id": rp_id,
            "expected_origin": origin,
            "enrolled_keys": {
                "Alice": [p256_pk],
            }
        });
        let mixed_policy: WebAuthnVerifierPolicy =
            serde_json::from_value(mixed_policy_json).unwrap();
        assert_eq!(
            es_ok
                .verify_with_policy(&action_hash, &mixed_policy)
                .unwrap(),
            15
        );
        let mut es_alice_upper = es_ok.clone();
        es_alice_upper.approver_id = " ALICE ".into();
        assert!(
            verify_webauthn_quorum(&[es_ok, es_alice_upper], &action_hash, 2, &mixed_policy)
                .is_err()
        );
    }

    #[test]
    fn enforces_webauthn_l3_monotonic_sign_count_anti_cloning() {
        let rp_id = "acme.internal";
        let origin = "https://console.acme.internal";
        let action_hash = Digest::compute(DigestAlgorithm::Sha256, b"approve-l3-recovery");

        let alice_primary_sk = P256SigningKey::from_bytes(&[0x41u8; 32].into()).unwrap();
        let alice_primary_pk = WebAuthnPublicKey::from_p256_verifying_key(
            alice_primary_sk.verifying_key(),
            Some("yk-alice-primary".into()),
        );
        let alice_backup_sk = Ed25519SigningKey::from_bytes(&[0x42u8; 32]);
        let alice_backup_pk = WebAuthnPublicKey::from_ed25519_verifying_key(
            &alice_backup_sk.verifying_key(),
            Some("yk-alice-backup".into()),
        );
        let bob_sk = Ed25519SigningKey::from_bytes(&[0x43u8; 32]);
        let bob_pk = WebAuthnPublicKey::from_ed25519_verifying_key(&bob_sk.verifying_key(), None);

        let mut policy = WebAuthnVerifierPolicy::new(rp_id, origin);
        policy.enroll("alice", alice_primary_pk.clone());
        policy.enroll("bob", bob_pk.clone());

        // Low-level helper rejects empty/whitespace credential keys.
        assert!(policy.check_and_update_sign_count("", 1).is_err());
        assert!(policy.check_and_update_sign_count("   ", 0).is_err());

        // Permit 0 -> 0 for authenticators that do not maintain a signature counter (W3C WebAuthn §7.2).
        let alice_zero_a = WebAuthnAssertion::sign_es256(
            "alice",
            "tenant-acme",
            rp_id,
            origin,
            action_hash.clone(),
            WEBAUTHN_FLAGS_L3_HARDWARE,
            0,
            Some("yk-alice-primary".into()),
            &alice_primary_sk,
        );
        let alice_zero_b = alice_zero_a.clone();
        let primary_key = alice_primary_pk.counter_key();
        assert_eq!(policy.stored_sign_count(&primary_key), 0);
        // Quorum helpers fail closed on required == 0 without mutating sign_counts.
        assert!(
            policy
                .verify_quorum_monotonic(&[], &action_hash, 0)
                .is_err()
        );
        assert!(verify_webauthn_quorum(&[], &action_hash, 0, &policy).is_err());
        let alice_probe_9 = WebAuthnAssertion::sign_es256(
            "alice",
            "tenant-acme",
            rp_id,
            origin,
            action_hash.clone(),
            WEBAUTHN_FLAGS_L3_HARDWARE,
            9,
            Some("yk-alice-primary".into()),
            &alice_primary_sk,
        );
        assert!(
            policy
                .verify_quorum_monotonic(&[alice_probe_9], &action_hash, 0)
                .is_err()
        );
        assert_eq!(policy.stored_sign_count(&primary_key), 0);
        assert_eq!(
            policy
                .verify_assertion_monotonic(&alice_zero_a, &action_hash)
                .unwrap(),
            0
        );
        assert_eq!(
            policy
                .verify_assertion_monotonic(&alice_zero_b, &action_hash)
                .unwrap(),
            0
        );
        assert_eq!(policy.stored_sign_count(&primary_key), 0);
        // Empty sign_counts is omitted from serialized JSON for backwards compatibility.
        let empty_json = serde_json::to_value(&policy).unwrap();
        assert!(empty_json.get("sign_counts").is_none());

        // Transition 0 -> 5 succeeds and updates stored counter.
        let alice_5 = WebAuthnAssertion::sign_es256(
            "alice",
            "tenant-acme",
            rp_id,
            origin,
            action_hash.clone(),
            WEBAUTHN_FLAGS_L3_HARDWARE,
            5,
            Some("yk-alice-primary".into()),
            &alice_primary_sk,
        );
        assert_eq!(
            policy
                .verify_assertion_monotonic(&alice_5, &action_hash)
                .unwrap(),
            5
        );
        assert_eq!(policy.stored_sign_count(&primary_key), 5);

        // Replay (5 -> 5), regression (5 -> 4), and downgrade-to-zero (5 -> 0) MUST all fail.
        assert!(
            policy
                .verify_assertion_monotonic(&alice_5, &action_hash)
                .is_err()
        );
        // Bypass attempt: omit unsigned outer credential_id & alter approver_id casing/whitespace.
        let mut alice_5_stripped = alice_5.clone();
        alice_5_stripped.credential_id = None;
        alice_5_stripped.approver_id = "  ALICE ".into();
        assert!(
            policy
                .verify_assertion_monotonic(&alice_5_stripped, &action_hash)
                .is_err()
        );
        let alice_4 = WebAuthnAssertion::sign_es256(
            "alice",
            "tenant-acme",
            rp_id,
            origin,
            action_hash.clone(),
            WEBAUTHN_FLAGS_L3_HARDWARE,
            4,
            Some("yk-alice-primary".into()),
            &alice_primary_sk,
        );
        assert!(
            policy
                .verify_assertion_monotonic(&alice_4, &action_hash)
                .is_err()
        );
        assert!(
            policy
                .verify_assertion_monotonic(&alice_zero_a, &action_hash)
                .is_err()
        );
        assert_eq!(policy.stored_sign_count(&primary_key), 5);

        // Forged assertion with u32::MAX MUST fail signature check and NOT poison stored signCount.
        let mut forged_max = WebAuthnAssertion::sign_es256(
            "alice",
            "tenant-acme",
            rp_id,
            origin,
            action_hash.clone(),
            WEBAUTHN_FLAGS_L3_HARDWARE,
            u32::MAX,
            Some("yk-alice-primary".into()),
            &alice_primary_sk,
        );
        forged_max.signature_b64 = BASE64_STD.encode([0xAAu8; 64]);
        assert!(
            policy
                .verify_assertion_monotonic(&forged_max, &action_hash)
                .is_err()
        );
        assert_eq!(policy.stored_sign_count(&primary_key), 5);

        // Adding a backup key preserves primary counter and tracks the backup key independently.
        policy.enroll("alice", alice_backup_pk.clone());
        assert_eq!(policy.stored_sign_count(&primary_key), 5);
        let alice_backup_1 = WebAuthnAssertion::sign_ed25519(
            "alice",
            "tenant-acme",
            rp_id,
            origin,
            action_hash.clone(),
            WEBAUTHN_FLAGS_L3_HARDWARE,
            1,
            Some("yk-alice-backup".into()),
            &alice_backup_sk,
        );
        assert_eq!(
            policy
                .verify_assertion_monotonic(&alice_backup_1, &action_hash)
                .unwrap(),
            1
        );
        assert_eq!(policy.stored_sign_count(&primary_key), 5);
        assert_eq!(policy.stored_sign_count(&alice_backup_pk.counter_key()), 1);

        // Atomic quorum check: failed quorum (Alice replayed at 5, Bob fresh at 2) does NOT consume Bob's counter.
        let bob_2 = WebAuthnAssertion::sign_ed25519(
            "bob",
            "tenant-acme",
            rp_id,
            origin,
            action_hash.clone(),
            WEBAUTHN_FLAGS_L3_HARDWARE,
            2,
            None,
            &bob_sk,
        );
        assert_eq!(
            policy.verify_quorum_monotonic(&[alice_5.clone(), bob_2.clone()], &action_hash, 2),
            Err(CoreError::InsufficientQuorum {
                required: 2,
                got: 1,
            })
        );
        assert_eq!(policy.stored_sign_count(&bob_pk.counter_key()), 0);

        // Stale assertion followed by fresh assertion for the same approver skips stale and commits fresh.
        let alice_6 = WebAuthnAssertion::sign_es256(
            "alice",
            "tenant-acme",
            rp_id,
            origin,
            action_hash.clone(),
            WEBAUTHN_FLAGS_L3_HARDWARE,
            6,
            Some("yk-alice-primary".into()),
            &alice_primary_sk,
        );
        assert_eq!(
            policy
                .verify_quorum_monotonic(
                    &[alice_5.clone(), alice_6.clone(), bob_2.clone()],
                    &action_hash,
                    2
                )
                .unwrap(),
            2
        );
        assert_eq!(policy.stored_sign_count(&primary_key), 6);
        assert_eq!(policy.stored_sign_count(&bob_pk.counter_key()), 2);

        // JSON round-trip preserves sign_counts and still blocks replay after reload.
        let serialized = serde_json::to_string(&policy).unwrap();
        let mut reloaded: WebAuthnVerifierPolicy = serde_json::from_str(&serialized).unwrap();
        assert_eq!(
            reloaded.verify_quorum_monotonic(&[alice_6.clone(), bob_2.clone()], &action_hash, 2),
            Err(CoreError::InsufficientQuorum {
                required: 2,
                got: 0,
            })
        );

        // KillSwitchState::recover_tenant_halt_l3_monotonic enforces monotonic signCount on L3 recovery.
        let mut ks = KillSwitchState::new(1000, 120).unwrap();
        ks.trigger_tenant_halt_l3();
        assert!(
            ks.recover_tenant_halt_l3_monotonic(&[alice_6, bob_2], &action_hash, &mut reloaded)
                .is_err()
        );
        let alice_7 = WebAuthnAssertion::sign_es256(
            "alice",
            "tenant-acme",
            rp_id,
            origin,
            action_hash.clone(),
            WEBAUTHN_FLAGS_L3_HARDWARE,
            7,
            Some("yk-alice-primary".into()),
            &alice_primary_sk,
        );
        let bob_3 = WebAuthnAssertion::sign_ed25519(
            "bob",
            "tenant-acme",
            rp_id,
            origin,
            action_hash.clone(),
            WEBAUTHN_FLAGS_L3_HARDWARE,
            3,
            None,
            &bob_sk,
        );
        ks.recover_tenant_halt_l3_monotonic(
            &[alice_7.clone(), bob_3.clone()],
            &action_hash,
            &mut reloaded,
        )
        .expect("fresh monotonic L3 recovery quorum succeeds");
        ks.trigger_tenant_halt_l3();
        assert!(
            ks.recover_tenant_halt_l3_monotonic(&[alice_7, bob_3], &action_hash, &mut reloaded)
                .is_err()
        );

        // Shared hardware key across distinct approver aliases cannot bypass signCount OR dual quorum.
        let mut shared_policy = WebAuthnVerifierPolicy::new(rp_id, origin);
        shared_policy.enroll("alice", alice_primary_pk.clone());
        shared_policy.enroll("alice-alias", alice_primary_pk.clone());
        let mut alias_5 = alice_5.clone();
        alias_5.approver_id = "alice-alias".into();
        let alias_6 = WebAuthnAssertion::sign_es256(
            "alice-alias",
            "tenant-acme",
            rp_id,
            origin,
            action_hash.clone(),
            WEBAUTHN_FLAGS_L3_HARDWARE,
            6,
            Some("yk-alice-primary".into()),
            &alice_primary_sk,
        );
        assert_eq!(
            verify_webauthn_quorum(
                &[alice_5.clone(), alias_5.clone()],
                &action_hash,
                2,
                &shared_policy
            ),
            Err(CoreError::InsufficientQuorum {
                required: 2,
                got: 1,
            })
        );
        assert_eq!(
            shared_policy.verify_quorum_monotonic(&[alice_5.clone(), alias_6], &action_hash, 2),
            Err(CoreError::InsufficientQuorum {
                required: 2,
                got: 1,
            })
        );
        assert_eq!(shared_policy.stored_sign_count(&primary_key), 0);
        assert_eq!(
            shared_policy
                .verify_assertion_monotonic(&alice_5, &action_hash)
                .unwrap(),
            5
        );
        assert!(
            shared_policy
                .verify_assertion_monotonic(&alias_5, &action_hash)
                .is_err()
        );

        // Whitespace-padded credential_key cannot create shadow counter buckets, and untrimmed
        // duplicate JSON keys use fail-closed max and canonicalize on update.
        let mut ws_policy: WebAuthnVerifierPolicy = serde_json::from_value(json!({
            "rp_id": rp_id,
            "expected_origin": origin,
            "enrolled_keys": {},
            "sign_counts": {
                " cred-1 ": 10,
                "cred-1": 3
            }
        }))
        .unwrap();
        assert_eq!(ws_policy.stored_sign_count("cred-1"), 10);
        assert_eq!(ws_policy.stored_sign_count(" cred-1 "), 10);
        assert!(ws_policy.check_and_update_sign_count("cred-1", 5).is_err());
        assert!(
            ws_policy
                .check_and_update_sign_count(" cred-1 ", 10)
                .is_err()
        );
        assert_eq!(
            ws_policy
                .check_and_update_sign_count(" cred-1 ", 11)
                .unwrap(),
            11
        );
        assert_eq!(ws_policy.sign_counts.len(), 1);
        assert_eq!(ws_policy.sign_counts.get("cred-1"), Some(&11));
        assert!(ws_policy.check_and_update_sign_count("cred-1", 11).is_err());
        assert!(
            ws_policy
                .check_and_update_sign_count("cred-1\n", 11)
                .is_err()
        );

        // Non-canonical RFC 4648 base64 (non-zero trailing padding bits) is strictly rejected.
        assert!(decode_strict_base64("AB==").is_err());
        assert_eq!(decode_strict_base64("AA==").unwrap(), vec![0u8]);

        // u32::MAX saturation: advancing to u32::MAX succeeds, subsequent u32::MAX or 0 wraparound fails.
        assert_eq!(
            reloaded
                .check_and_update_sign_count(&primary_key, u32::MAX)
                .unwrap(),
            u32::MAX
        );
        assert!(
            reloaded
                .check_and_update_sign_count(&primary_key, u32::MAX)
                .is_err()
        );
        assert!(
            reloaded
                .check_and_update_sign_count(&primary_key, 0)
                .is_err()
        );
    }
}
