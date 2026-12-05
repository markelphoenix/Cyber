#![forbid(unsafe_code)]
//! RFC 8785 JCS + RFC 9162 Merkle AI Agent Flight Recorder and Draft 2020-12 schema verifier.
//!
//! Directly embeds the authoritative schemas from `docs/schemas/` at compile time so Track B
//! never drifts from Track A's governance contracts (ADR 0008, ADR 0009, ADR 0010 Box 4).

use aegis_core::{
    ClockSync, CoreError, Digest, DigestAlgorithm, KillSwitchLevel, MAX_SAFE_INT,
    decode_strict_base64, jcs_canonical_bytes_no_floats,
};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use ed25519_dalek::{Signature as Ed25519Sig, Signer, SigningKey, Verifier, VerifyingKey};
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Signer as PqcSigner, Verifier as PqcVerifier};
use jsonschema::{Draft, Validator};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::sync::OnceLock;
use thiserror::Error;

pub const MERKLE_SCHEMA_JSON: &str =
    include_str!("../../../../docs/schemas/merkle-flight-recorder-entry.schema.json");
pub const ADVR_SCHEMA_JSON: &str =
    include_str!("../../../../docs/schemas/anti-deepfake-verification-record.schema.json");

static MERKLE_VALIDATOR: OnceLock<Validator> = OnceLock::new();
static ADVR_VALIDATOR: OnceLock<Validator> = OnceLock::new();

#[derive(Debug, Error)]
pub enum RecorderError {
    #[error(transparent)]
    Core(#[from] CoreError),
    #[error("JSON Schema Draft 2020-12 validation failed: {0:?}")]
    SchemaValidation(Vec<String>),
    #[error("RFC 9162 invariant failed: {0}")]
    MerkleInvariant(String),
    #[error("signature error: {0}")]
    Signature(String),
    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
}

fn merkle_validator() -> &'static Validator {
    MERKLE_VALIDATOR.get_or_init(|| {
        let schema: Value =
            serde_json::from_str(MERKLE_SCHEMA_JSON).expect("embedded Merkle schema must be JSON");
        jsonschema::options()
            .with_draft(Draft::Draft202012)
            .should_validate_formats(true)
            .build(&schema)
            .expect("embedded Merkle schema must compile under Draft 2020-12")
    })
}

fn advr_validator() -> &'static Validator {
    ADVR_VALIDATOR.get_or_init(|| {
        let schema: Value =
            serde_json::from_str(ADVR_SCHEMA_JSON).expect("embedded ADVR schema must be JSON");
        jsonschema::options()
            .with_draft(Draft::Draft202012)
            .should_validate_formats(true)
            .build(&schema)
            .expect("embedded ADVR schema must compile under Draft 2020-12")
    })
}

/// Computes RFC 9162 §2.1 leaf hash: `H(0x00 || UTF-8(JCS(entry_core)))`.
pub fn rfc9162_leaf_digest(alg: DigestAlgorithm, jcs_bytes: &[u8]) -> Digest {
    let mut buf = Vec::with_capacity(1 + jcs_bytes.len());
    buf.push(0x00);
    buf.extend_from_slice(jcs_bytes);
    Digest::compute(alg, &buf)
}

/// Computes RFC 9162 §2.1 internal node hash: `H(0x01 || left_raw || right_raw)`.
pub fn rfc9162_node_digest(
    alg: DigestAlgorithm,
    left_raw: &[u8],
    right_raw: &[u8],
) -> Result<Digest, RecorderError> {
    let expected = alg.expected_byte_len();
    if left_raw.len() != expected || right_raw.len() != expected {
        return Err(RecorderError::MerkleInvariant(format!(
            "node children must each be {expected} raw bytes for {}",
            alg.prefix()
        )));
    }
    let mut buf = Vec::with_capacity(1 + left_raw.len() + right_raw.len());
    buf.push(0x01);
    buf.extend_from_slice(left_raw);
    buf.extend_from_slice(right_raw);
    Ok(Digest::compute(alg, &buf))
}

fn largest_power_of_two_less_than(n: usize) -> usize {
    debug_assert!(n >= 2);
    1usize << (usize::BITS - 1 - (n - 1).leading_zeros())
}

/// Computes RFC 9162 §2.1.1 Merkle Tree Hash (`MTH`) over pre-hashed leaf digests.
pub fn compute_merkle_root(
    alg: DigestAlgorithm,
    leaf_digests: &[Digest],
) -> Result<Digest, RecorderError> {
    if leaf_digests.is_empty() {
        return Err(RecorderError::MerkleInvariant(
            "cannot compute Merkle root of empty tree".to_string(),
        ));
    }
    if leaf_digests.iter().any(|d| d.algorithm() != alg) {
        return Err(RecorderError::MerkleInvariant(
            "all leaves in a tree must share the same digest algorithm".to_string(),
        ));
    }
    if leaf_digests.len() == 1 {
        return Ok(leaf_digests[0].clone());
    }
    let k = largest_power_of_two_less_than(leaf_digests.len());
    let left = compute_merkle_root(alg, &leaf_digests[..k])?;
    let right = compute_merkle_root(alg, &leaf_digests[k..])?;
    rfc9162_node_digest(alg, left.raw_bytes(), right.raw_bytes())
}

/// Generates an RFC 9162 §2.1.3 Merkle inclusion proof (`PATH(m, D[n])`).
pub fn compute_inclusion_proof(
    alg: DigestAlgorithm,
    leaf_digests: &[Digest],
    leaf_index: usize,
) -> Result<Vec<Digest>, RecorderError> {
    let n = leaf_digests.len();
    if n == 0 || leaf_index >= n {
        return Err(RecorderError::MerkleInvariant(format!(
            "leaf_index {leaf_index} out of bounds for tree_size {n}"
        )));
    }
    if n == 1 {
        return Ok(Vec::new());
    }
    let k = largest_power_of_two_less_than(n);
    if leaf_index < k {
        let mut path = compute_inclusion_proof(alg, &leaf_digests[..k], leaf_index)?;
        path.push(compute_merkle_root(alg, &leaf_digests[k..])?);
        Ok(path)
    } else {
        let mut path = compute_inclusion_proof(alg, &leaf_digests[k..], leaf_index - k)?;
        path.push(compute_merkle_root(alg, &leaf_digests[..k])?);
        Ok(path)
    }
}

/// Verifies an RFC 9162 §2.1.3.2 Merkle inclusion proof against `expected_root`.
pub fn verify_inclusion_proof(
    leaf_digest: &Digest,
    leaf_index: u64,
    tree_size: u64,
    proof: &[Digest],
    expected_root: &Digest,
) -> Result<(), RecorderError> {
    let alg = leaf_digest.algorithm();
    if expected_root.algorithm() != alg {
        return Err(RecorderError::MerkleInvariant(
            "root digest algorithm mismatch".to_string(),
        ));
    }
    if tree_size == 0 || leaf_index >= tree_size {
        return Err(RecorderError::MerkleInvariant(format!(
            "invalid inclusion query leaf_index={leaf_index} tree_size={tree_size}"
        )));
    }
    let mut fn_idx = leaf_index;
    let mut sn = tree_size - 1;
    let mut r = leaf_digest.clone();

    for p in proof {
        if sn == 0 {
            return Err(RecorderError::MerkleInvariant(
                "inclusion proof has extraneous sibling nodes".to_string(),
            ));
        }
        if p.algorithm() != alg {
            return Err(RecorderError::MerkleInvariant(
                "proof node digest algorithm mismatch".to_string(),
            ));
        }
        if (fn_idx & 1) == 1 || fn_idx == sn {
            r = rfc9162_node_digest(alg, p.raw_bytes(), r.raw_bytes())?;
            while (fn_idx & 1) == 0 && fn_idx != 0 {
                fn_idx >>= 1;
                sn >>= 1;
            }
        } else {
            r = rfc9162_node_digest(alg, r.raw_bytes(), p.raw_bytes())?;
        }
        fn_idx >>= 1;
        sn >>= 1;
    }

    if sn != 0 {
        return Err(RecorderError::MerkleInvariant(
            "inclusion proof truncated".to_string(),
        ));
    }
    if &r != expected_root {
        return Err(RecorderError::MerkleInvariant(format!(
            "inclusion proof root mismatch: computed {r}, expected {expected_root}"
        )));
    }
    Ok(())
}

fn subproof(
    alg: DigestAlgorithm,
    m: usize,
    leaves: &[Digest],
    b: bool,
) -> Result<Vec<Digest>, RecorderError> {
    let n = leaves.len();
    if m == n {
        if b {
            return Ok(Vec::new());
        }
        return Ok(vec![compute_merkle_root(alg, leaves)?]);
    }
    let k = largest_power_of_two_less_than(n);
    if m <= k {
        let mut p = subproof(alg, m, &leaves[..k], b)?;
        p.push(compute_merkle_root(alg, &leaves[k..])?);
        Ok(p)
    } else {
        let mut p = subproof(alg, m - k, &leaves[k..], false)?;
        p.push(compute_merkle_root(alg, &leaves[..k])?);
        Ok(p)
    }
}

/// Generates an RFC 9162 §2.1.4.1 Merkle consistency proof (`PROOF(first, D[second])`).
pub fn compute_consistency_proof(
    alg: DigestAlgorithm,
    leaf_digests: &[Digest],
    first_size: usize,
    second_size: usize,
) -> Result<Vec<Digest>, RecorderError> {
    if second_size > leaf_digests.len() || first_size == 0 || first_size > second_size {
        return Err(RecorderError::MerkleInvariant(format!(
            "invalid consistency proof sizes first={first_size}, second={second_size}, available={}",
            leaf_digests.len()
        )));
    }
    if first_size == second_size {
        return Ok(Vec::new());
    }
    subproof(alg, first_size, &leaf_digests[..second_size], true)
}

/// Verifies an RFC 9162 §2.1.4.2 Merkle consistency proof proving append-only extension from
/// `(first_size, first_root)` to `(second_size, second_root)`.
pub fn verify_consistency_proof(
    first_size: u64,
    second_size: u64,
    first_root: &Digest,
    second_root: &Digest,
    proof: &[Digest],
) -> Result<(), RecorderError> {
    let alg = first_root.algorithm();
    if second_root.algorithm() != alg {
        return Err(RecorderError::MerkleInvariant(
            "consistency proof root algorithm mismatch".to_string(),
        ));
    }
    if first_size == 0 || first_size > second_size {
        return Err(RecorderError::MerkleInvariant(format!(
            "invalid consistency sizes first={first_size} second={second_size}"
        )));
    }
    if first_size == second_size {
        if !proof.is_empty() {
            return Err(RecorderError::MerkleInvariant(
                "consistency proof for equal sizes must be empty".to_string(),
            ));
        }
        if first_root != second_root {
            return Err(RecorderError::MerkleInvariant(
                "roots differ for identical tree_size".to_string(),
            ));
        }
        return Ok(());
    }
    if proof.is_empty() {
        return Err(RecorderError::MerkleInvariant(
            "empty consistency proof for growing tree".to_string(),
        ));
    }

    let mut path: Vec<Digest> = Vec::with_capacity(proof.len() + 1);
    if first_size.is_power_of_two() {
        path.push(first_root.clone());
    }
    for node in proof {
        if node.algorithm() != alg {
            return Err(RecorderError::MerkleInvariant(
                "consistency proof node algorithm mismatch".to_string(),
            ));
        }
        path.push(node.clone());
    }

    let mut fn_idx = first_size - 1;
    let mut sn_idx = second_size - 1;
    while (fn_idx & 1) == 1 {
        fn_idx >>= 1;
        sn_idx >>= 1;
    }

    let mut fr = path[0].clone();
    let mut sr = path[0].clone();
    for c in &path[1..] {
        if sn_idx == 0 {
            return Err(RecorderError::MerkleInvariant(
                "consistency proof has extraneous sibling nodes".to_string(),
            ));
        }
        if (fn_idx & 1) == 1 || fn_idx == sn_idx {
            fr = rfc9162_node_digest(alg, c.raw_bytes(), fr.raw_bytes())?;
            sr = rfc9162_node_digest(alg, c.raw_bytes(), sr.raw_bytes())?;
            while (fn_idx & 1) == 0 && fn_idx != 0 {
                fn_idx >>= 1;
                sn_idx >>= 1;
            }
        } else {
            sr = rfc9162_node_digest(alg, sr.raw_bytes(), c.raw_bytes())?;
        }
        fn_idx >>= 1;
        sn_idx >>= 1;
    }

    if sn_idx != 0 || &fr != first_root || &sr != second_root {
        return Err(RecorderError::MerkleInvariant(
            "consistency proof failed root verification".to_string(),
        ));
    }
    Ok(())
}

fn check_no_trailing_newlines(value: &Value, path: &str, errors: &mut Vec<String>) {
    match value {
        Value::String(s) => {
            if s.ends_with('\n') || s.ends_with('\r') {
                errors.push(format!("{path}: string must not end with newline"));
            }
        }
        Value::Array(items) => {
            for (i, item) in items.iter().enumerate() {
                check_no_trailing_newlines(item, &format!("{path}[{i}]"), errors);
            }
        }
        Value::Object(map) => {
            for (k, v) in map {
                check_no_trailing_newlines(v, &format!("{path}.{k}"), errors);
            }
        }
        _ => {}
    }
}

/// Validates a JSON value against `anti-deepfake-verification-record.schema.json` (Draft 2020-12)
/// plus strict RFC 4648 base64 and trailing-newline checks.
pub fn verify_advr_json(instance: &Value) -> Result<(), RecorderError> {
    let mut errors: Vec<String> = advr_validator()
        .iter_errors(instance)
        .map(|e| format!("{}: {e}", e.instance_path()))
        .collect();
    check_no_trailing_newlines(instance, "$", &mut errors);

    if let Some(sigs) = instance.get("signature_set").and_then(Value::as_array) {
        for (idx, sig) in sigs.iter().enumerate() {
            if let Some(b64) = sig.get("sig_b64").and_then(Value::as_str)
                && let Err(e) = decode_strict_base64(b64)
            {
                errors.push(format!("$.signature_set[{idx}].sig_b64: {e}"));
            }
        }
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(RecorderError::SchemaValidation(errors))
    }
}

/// Validates a JSON value against `merkle-flight-recorder-entry.schema.json` (Draft 2020-12),
/// enforces zero floats in `entry_core`, `tree_size == leaf_index + 1`, strict base64,
/// and recomputes the RFC 9162 `0x00` leaf hash over RFC 8785 JCS bytes.
pub fn verify_merkle_entry_json(instance: &Value) -> Result<(usize, Digest), RecorderError> {
    let mut errors: Vec<String> = merkle_validator()
        .iter_errors(instance)
        .map(|e| format!("{}: {e}", e.instance_path()))
        .collect();
    check_no_trailing_newlines(instance, "$", &mut errors);

    if let Some(sigs) = instance.get("signature_set").and_then(Value::as_array) {
        for (idx, sig) in sigs.iter().enumerate() {
            if let Some(b64) = sig.get("sig_b64").and_then(Value::as_str)
                && let Err(e) = decode_strict_base64(b64)
            {
                errors.push(format!("$.signature_set[{idx}].sig_b64: {e}"));
            }
        }
    }

    if !errors.is_empty() {
        return Err(RecorderError::SchemaValidation(errors));
    }

    let core = instance
        .get("entry_core")
        .ok_or_else(|| RecorderError::MerkleInvariant("missing entry_core".to_string()))?;
    let leaf_index = core
        .get("leaf_index")
        .and_then(Value::as_u64)
        .ok_or_else(|| RecorderError::MerkleInvariant("invalid leaf_index".to_string()))?;
    let tree_size = core
        .get("tree_size")
        .and_then(Value::as_u64)
        .ok_or_else(|| RecorderError::MerkleInvariant("invalid tree_size".to_string()))?;
    if leaf_index > MAX_SAFE_INT || tree_size > MAX_SAFE_INT {
        return Err(RecorderError::MerkleInvariant(
            "leaf_index/tree_size exceeds 2^53 - 1".to_string(),
        ));
    }
    if tree_size != leaf_index + 1 {
        return Err(RecorderError::MerkleInvariant(format!(
            "tree_size ({tree_size}) must equal leaf_index + 1 ({})",
            leaf_index + 1
        )));
    }

    let claimed_leaf_str = instance
        .get("leaf_digest")
        .and_then(Value::as_str)
        .ok_or_else(|| RecorderError::MerkleInvariant("missing leaf_digest".to_string()))?;
    let claimed_leaf = Digest::parse(claimed_leaf_str)?;

    let jcs_bytes = jcs_canonical_bytes_no_floats(core)?;
    let recomputed = rfc9162_leaf_digest(claimed_leaf.algorithm(), &jcs_bytes);
    if recomputed != claimed_leaf {
        return Err(RecorderError::MerkleInvariant(format!(
            "leaf_digest mismatch: recomputed {recomputed}, claimed {claimed_leaf}"
        )));
    }

    if let Some(ckpt) = instance.get("checkpoint") {
        let ckpt_size = ckpt
            .get("tree_size")
            .and_then(Value::as_u64)
            .ok_or_else(|| {
                RecorderError::MerkleInvariant("invalid checkpoint.tree_size".to_string())
            })?;
        if ckpt_size < tree_size || ckpt_size > MAX_SAFE_INT {
            return Err(RecorderError::MerkleInvariant(format!(
                "checkpoint.tree_size ({ckpt_size}) must be within {tree_size}..={MAX_SAFE_INT}"
            )));
        }
        if ckpt_size == 1
            && let Some(root_str) = ckpt.get("root_digest").and_then(Value::as_str)
            && root_str != claimed_leaf_str
        {
            return Err(RecorderError::MerkleInvariant(
                "genesis checkpoint.root_digest must equal leaf_digest".to_string(),
            ));
        }
    }

    Ok((jcs_bytes.len(), recomputed))
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ActorRecord {
    pub agent_spiffe_id: String,
    pub sub: String,
    pub delegation_chain_digest: Digest,
    pub model_id: String,
    pub gateway_component: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct InvocationRecord {
    pub protocol: String,
    pub mcp_method: String,
    pub tool_name: String,
    pub prompt_template_digest: Digest,
    pub untrusted_input_digest: Digest,
    pub tool_schema_digest: Digest,
    pub argument_digest: Digest,
    pub result_digest: Option<Digest>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PolicyRecord {
    pub policy_bundle_digest: Digest,
    pub decision: String,
    pub kill_switch_level: KillSwitchLevel,
    pub reason_code: String,
    pub taint_labels: Vec<String>,
    pub side_effects: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ValidationRef {
    pub job_id: String,
    pub proof_digest: Digest,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EntryCore {
    pub entry_id: String,
    pub tenant_id: String,
    pub log_stream_id: String,
    pub leaf_index: u64,
    pub tree_size: u64,
    pub prev_entry_digest: Option<Digest>,
    pub timestamp_utc: String,
    pub clock_sync: ClockSync,
    pub actor: ActorRecord,
    pub invocation: InvocationRecord,
    pub policy: PolicyRecord,
    pub validation_ref: Option<ValidationRef>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Checkpoint {
    pub checkpoint_id: String,
    pub tree_size: u64,
    pub root_digest: Digest,
    pub issued_at: String,
    pub re_signed_with_slh_dsa: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DetachedSignature {
    pub alg: String,
    pub key_id: String,
    pub signed_at: String,
    pub scope: String,
    pub sig_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MerkleFlightRecorderEntry {
    pub schema_version: String,
    pub canonicalization: String,
    pub merkle_domain_separation: String,
    pub entry_core: EntryCore,
    pub leaf_digest: Digest,
    pub checkpoint: Checkpoint,
    pub signature_set: Vec<DetachedSignature>,
}

/// Dual classical (`Ed25519`, 64 B) + post-quantum (`FIPS 204 ML-DSA-65`, 3,309 B) checkpoint signer.
///
/// Uses deterministic `from_seed` key construction per ADR 0009 §3.2.
/// Note: pure-Rust `fips204` is used for the Track B POC; federal FIPS 140-3 builds swap to
/// `AWS-LC-FIPS v4.0` (`#5595`/`#5596`) via the `--features fips` build profile.
pub struct DualCheckpointSigner {
    ed_key_id: String,
    ed_signing: SigningKey,
    pqc_key_id: String,
    pqc_sk: ml_dsa_65::PrivateKey,
    pqc_pk: ml_dsa_65::PublicKey,
}

impl std::fmt::Debug for DualCheckpointSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DualCheckpointSigner")
            .field("ed_key_id", &self.ed_key_id)
            .field("pqc_key_id", &self.pqc_key_id)
            .finish_non_exhaustive()
    }
}

/// Public verification keys for dual `Ed25519 + ML-DSA-65` checkpoints.
pub struct DualCheckpointVerifier {
    pub ed_key_id: String,
    pub ed_verifying: VerifyingKey,
    pub pqc_key_id: String,
    pub pqc_pk: ml_dsa_65::PublicKey,
}

impl std::fmt::Debug for DualCheckpointVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DualCheckpointVerifier")
            .field("ed_key_id", &self.ed_key_id)
            .field("pqc_key_id", &self.pqc_key_id)
            .finish_non_exhaustive()
    }
}

impl DualCheckpointSigner {
    pub fn from_seeds(
        ed_key_id: impl Into<String>,
        ed_seed: [u8; 32],
        pqc_key_id: impl Into<String>,
        pqc_seed: [u8; 32],
    ) -> Self {
        let ed_signing = SigningKey::from_bytes(&ed_seed);
        let (pqc_pk, pqc_sk) = ml_dsa_65::KG::keygen_from_seed(&pqc_seed);
        Self {
            ed_key_id: ed_key_id.into(),
            ed_signing,
            pqc_key_id: pqc_key_id.into(),
            pqc_sk,
            pqc_pk,
        }
    }

    pub fn verifier(&self) -> DualCheckpointVerifier {
        DualCheckpointVerifier {
            ed_key_id: self.ed_key_id.clone(),
            ed_verifying: self.ed_signing.verifying_key(),
            pqc_key_id: self.pqc_key_id.clone(),
            pqc_pk: self.pqc_pk.clone(),
        }
    }

    /// Signs the canonical RFC 8785 JCS bytes of `checkpoint` with both `Ed25519` and
    /// OS-CSPRNG-hedged `FIPS 204 ML-DSA-65` (`getrandom`).
    pub fn sign_checkpoint(
        &self,
        checkpoint: &Checkpoint,
        signed_at: &str,
    ) -> Result<Vec<DetachedSignature>, RecorderError> {
        let mut hedging_seed = [0u8; 32];
        getrandom::fill(&mut hedging_seed).map_err(|e| {
            RecorderError::Signature(format!("OS CSPRNG entropy failed for ML-DSA-65: {e}"))
        })?;
        self.sign_checkpoint_with_hedging_seed(checkpoint, signed_at, hedging_seed)
    }

    /// Deterministic `ML-DSA-65` checkpoint signing helper **strictly for reproducible test vectors**.
    ///
    /// Production callers MUST use [`Self::sign_checkpoint`], which draws fresh 32-byte OS CSPRNG
    /// hedging entropy per signature (FIPS 204 §5.2 fault/side-channel defense).
    pub fn sign_checkpoint_deterministic_for_test_vector(
        &self,
        checkpoint: &Checkpoint,
        signed_at: &str,
        hedging_seed: [u8; 32],
    ) -> Result<Vec<DetachedSignature>, RecorderError> {
        self.sign_checkpoint_with_hedging_seed(checkpoint, signed_at, hedging_seed)
    }

    fn sign_checkpoint_with_hedging_seed(
        &self,
        checkpoint: &Checkpoint,
        signed_at: &str,
        hedging_seed: [u8; 32],
    ) -> Result<Vec<DetachedSignature>, RecorderError> {
        let ckpt_val = serde_json::to_value(checkpoint)?;
        let msg = jcs_canonical_bytes_no_floats(&ckpt_val)?;

        let ed_sig = self.ed_signing.sign(&msg);
        let pqc_sig = self
            .pqc_sk
            .try_sign_with_seed(&hedging_seed, &msg, b"aegismesh-ckpt-v2.4")
            .map_err(|e| RecorderError::Signature(format!("ML-DSA-65 sign failed: {e}")))?;
        debug_assert_eq!(ed_sig.to_bytes().len(), 64);
        debug_assert_eq!(pqc_sig.len(), ml_dsa_65::SIG_LEN);

        Ok(vec![
            DetachedSignature {
                alg: "Ed25519".to_string(),
                key_id: self.ed_key_id.clone(),
                signed_at: signed_at.to_string(),
                scope: "checkpoint_root".to_string(),
                sig_b64: BASE64_STD.encode(ed_sig.to_bytes()),
            },
            DetachedSignature {
                alg: "ML-DSA-65".to_string(),
                key_id: self.pqc_key_id.clone(),
                signed_at: signed_at.to_string(),
                scope: "checkpoint_root".to_string(),
                sig_b64: BASE64_STD.encode(pqc_sig),
            },
        ])
    }
}

impl DualCheckpointVerifier {
    pub fn verify_checkpoint(
        &self,
        checkpoint: &Checkpoint,
        sigs: &[DetachedSignature],
    ) -> Result<(), RecorderError> {
        let ckpt_val = serde_json::to_value(checkpoint)?;
        let msg = jcs_canonical_bytes_no_floats(&ckpt_val)?;

        let mut seen = std::collections::BTreeSet::new();
        for s in sigs {
            if !seen.insert((s.alg.as_str(), s.scope.as_str(), s.key_id.as_str())) {
                return Err(RecorderError::Signature(format!(
                    "duplicate signature entry for ({}, {}, {})",
                    s.alg, s.scope, s.key_id
                )));
            }
        }

        let ed = sigs
            .iter()
            .find(|s| {
                s.alg == "Ed25519" && s.scope == "checkpoint_root" && s.key_id == self.ed_key_id
            })
            .ok_or_else(|| {
                RecorderError::Signature("missing Ed25519 checkpoint_root signature".to_string())
            })?;
        let ed_bytes = decode_strict_base64(&ed.sig_b64)?;
        let ed_sig = Ed25519Sig::from_slice(&ed_bytes)
            .map_err(|e| RecorderError::Signature(format!("invalid Ed25519 sig bytes: {e}")))?;
        self.ed_verifying
            .verify(&msg, &ed_sig)
            .map_err(|e| RecorderError::Signature(format!("Ed25519 verification failed: {e}")))?;

        let pqc = sigs
            .iter()
            .find(|s| {
                s.alg == "ML-DSA-65" && s.scope == "checkpoint_root" && s.key_id == self.pqc_key_id
            })
            .ok_or_else(|| {
                RecorderError::Signature("missing ML-DSA-65 checkpoint_root signature".to_string())
            })?;
        let pqc_bytes = decode_strict_base64(&pqc.sig_b64)?;
        let pqc_arr: [u8; ml_dsa_65::SIG_LEN] = pqc_bytes.try_into().map_err(|v: Vec<u8>| {
            RecorderError::Signature(format!(
                "ML-DSA-65 signature must be {} bytes, got {}",
                ml_dsa_65::SIG_LEN,
                v.len()
            ))
        })?;
        if !self.pqc_pk.verify(&msg, &pqc_arr, b"aegismesh-ckpt-v2.4") {
            return Err(RecorderError::Signature(
                "ML-DSA-65 verification failed".to_string(),
            ));
        }

        // Verify pure public key serializes cleanly (sanity guard)
        let _pk_len = self.pqc_pk.clone().into_bytes().len();
        Ok(())
    }
}

/// Input bundle passed when appending a new flight-recorder event.
#[derive(Debug, Clone)]
pub struct NewFlightEvent {
    pub entry_id: String,
    pub checkpoint_id: String,
    pub timestamp_utc: String,
    pub clock_sync: ClockSync,
    pub actor: ActorRecord,
    pub invocation: InvocationRecord,
    pub policy: PolicyRecord,
    pub validation_ref: Option<ValidationRef>,
}

/// Append-only in-memory Merkle flight recorder enforcing Draft 2020-12 + RFC 9162 + dual signing.
#[derive(Debug)]
pub struct FlightRecorder {
    tenant_id: String,
    log_stream_id: String,
    alg: DigestAlgorithm,
    signer: DualCheckpointSigner,
    entries: Vec<MerkleFlightRecorderEntry>,
    leaf_digests: Vec<Digest>,
}

impl FlightRecorder {
    pub fn new(
        tenant_id: impl Into<String>,
        log_stream_id: impl Into<String>,
        alg: DigestAlgorithm,
        signer: DualCheckpointSigner,
    ) -> Self {
        Self {
            tenant_id: tenant_id.into(),
            log_stream_id: log_stream_id.into(),
            alg,
            signer,
            entries: Vec::new(),
            leaf_digests: Vec::new(),
        }
    }

    /// Rehydrates a persisted append-only flight recorder after strictly verifying the entire chain
    /// (schema, RFC 8785 JCS, RFC 9162 leaf/root hashes, tenant/stream match, and dual signatures).
    pub fn from_existing(
        tenant_id: impl Into<String>,
        log_stream_id: impl Into<String>,
        alg: DigestAlgorithm,
        signer: DualCheckpointSigner,
        entries: Vec<MerkleFlightRecorderEntry>,
    ) -> Result<Self, RecorderError> {
        let tenant_id = tenant_id.into();
        let log_stream_id = log_stream_id.into();
        if let Some(first) = entries.first() {
            if first.entry_core.tenant_id != tenant_id
                || first.entry_core.log_stream_id != log_stream_id
            {
                return Err(RecorderError::MerkleInvariant(
                    "persisted chain tenant_id/log_stream_id does not match recorder".to_string(),
                ));
            }
            if first.leaf_digest.algorithm() != alg {
                return Err(RecorderError::MerkleInvariant(
                    "persisted chain digest algorithm does not match recorder".to_string(),
                ));
            }
            let verifier = signer.verifier();
            Self::verify_chain(&entries, Some(&verifier))?;
        }
        let leaf_digests = entries.iter().map(|e| e.leaf_digest.clone()).collect();
        Ok(Self {
            tenant_id,
            log_stream_id,
            alg,
            signer,
            entries,
            leaf_digests,
        })
    }

    pub fn entries(&self) -> &[MerkleFlightRecorderEntry] {
        &self.entries
    }

    pub fn leaf_digests(&self) -> &[Digest] {
        &self.leaf_digests
    }

    pub fn verifier(&self) -> DualCheckpointVerifier {
        self.signer.verifier()
    }

    pub fn append(
        &mut self,
        event: NewFlightEvent,
    ) -> Result<&MerkleFlightRecorderEntry, RecorderError> {
        let leaf_index = self.entries.len() as u64;
        let tree_size = leaf_index + 1;
        if tree_size > MAX_SAFE_INT {
            return Err(RecorderError::MerkleInvariant(
                "tree_size exceeds IEEE-754 safe integer limit".to_string(),
            ));
        }
        let prev_entry_digest = self.leaf_digests.last().cloned();
        let entry_core = EntryCore {
            entry_id: event.entry_id,
            tenant_id: self.tenant_id.clone(),
            log_stream_id: self.log_stream_id.clone(),
            leaf_index,
            tree_size,
            prev_entry_digest,
            timestamp_utc: event.timestamp_utc.clone(),
            clock_sync: event.clock_sync,
            actor: event.actor,
            invocation: event.invocation,
            policy: event.policy,
            validation_ref: event.validation_ref,
        };

        let core_val = serde_json::to_value(&entry_core)?;
        let jcs_bytes = jcs_canonical_bytes_no_floats(&core_val)?;
        let leaf_digest = rfc9162_leaf_digest(self.alg, &jcs_bytes);

        let mut next_leaves = self.leaf_digests.clone();
        next_leaves.push(leaf_digest.clone());
        let root_digest = compute_merkle_root(self.alg, &next_leaves)?;

        let checkpoint = Checkpoint {
            checkpoint_id: event.checkpoint_id,
            tree_size,
            root_digest,
            issued_at: event.timestamp_utc.clone(),
            re_signed_with_slh_dsa: false,
        };
        let signature_set = self
            .signer
            .sign_checkpoint(&checkpoint, &event.timestamp_utc)?;

        let entry = MerkleFlightRecorderEntry {
            schema_version: "2.4.0".to_string(),
            canonicalization: "RFC8785-JCS".to_string(),
            merkle_domain_separation: "RFC9162".to_string(),
            entry_core,
            leaf_digest: leaf_digest.clone(),
            checkpoint,
            signature_set,
        };

        let entry_val = serde_json::to_value(&entry)?;
        verify_merkle_entry_json(&entry_val)?;

        self.leaf_digests = next_leaves;
        self.entries.push(entry);
        Ok(self.entries.last().expect("just pushed"))
    }

    pub fn inclusion_proof(&self, leaf_index: usize) -> Result<Vec<Digest>, RecorderError> {
        compute_inclusion_proof(self.alg, &self.leaf_digests, leaf_index)
    }

    /// Verifies the full append-only chain: schema, JCS + RFC 9162 leaf hash, prev_entry_digest links,
    /// Merkle tree roots at every checkpoint, and dual `Ed25519 + ML-DSA-65` signatures.
    pub fn verify_chain(
        entries: &[MerkleFlightRecorderEntry],
        verifier: Option<&DualCheckpointVerifier>,
    ) -> Result<Digest, RecorderError> {
        if entries.is_empty() {
            return Err(RecorderError::MerkleInvariant(
                "cannot verify empty chain".to_string(),
            ));
        }
        let alg = entries[0].leaf_digest.algorithm();
        let expected_tenant = entries[0].entry_core.tenant_id.as_str();
        let expected_stream = entries[0].entry_core.log_stream_id.as_str();
        let mut leaves = Vec::with_capacity(entries.len());

        for (idx, entry) in entries.iter().enumerate() {
            let val = serde_json::to_value(entry)?;
            let (_, recomputed_leaf) = verify_merkle_entry_json(&val)?;
            if entry.entry_core.tenant_id != expected_tenant
                || entry.entry_core.log_stream_id != expected_stream
            {
                return Err(RecorderError::MerkleInvariant(format!(
                    "entry {idx} spliced from different tenant/log_stream_id"
                )));
            }
            if recomputed_leaf.algorithm() != alg {
                return Err(RecorderError::MerkleInvariant(format!(
                    "entry {idx} changed digest algorithm"
                )));
            }
            if entry.entry_core.leaf_index != idx as u64 {
                return Err(RecorderError::MerkleInvariant(format!(
                    "non-monotonic leaf_index at {idx}: got {}",
                    entry.entry_core.leaf_index
                )));
            }
            let expected_prev = if idx == 0 { None } else { leaves.last() };
            if entry.entry_core.prev_entry_digest.as_ref() != expected_prev {
                return Err(RecorderError::MerkleInvariant(format!(
                    "broken prev_entry_digest link at leaf {idx}"
                )));
            }
            leaves.push(recomputed_leaf);

            let expected_root = compute_merkle_root(alg, &leaves)?;
            if entry.checkpoint.tree_size != (idx + 1) as u64 {
                return Err(RecorderError::MerkleInvariant(format!(
                    "checkpoint.tree_size mismatch at leaf {idx}"
                )));
            }
            if entry.checkpoint.root_digest != expected_root {
                return Err(RecorderError::MerkleInvariant(format!(
                    "checkpoint.root_digest mismatch at leaf {idx}: expected {expected_root}, got {}",
                    entry.checkpoint.root_digest
                )));
            }
            if let Some(v) = verifier {
                v.verify_checkpoint(&entry.checkpoint, &entry.signature_set)?;
            }
        }

        compute_merkle_root(alg, &leaves)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aegis_core::{ClockSyncProtocol, ClockSyncStatus};
    use serde_json::json;

    const ADR10_GENESIS_JCS_LEN: usize = 1558;
    const ADR10_GENESIS_LEAF: &str =
        "sha256:75edbf2843cb2155e4df4e39a7eb5533f57ba2d785bae2a8a05ea0b93f5e37d1";
    const ADR10_GENESIS_NODE: &str =
        "sha256:ea4495e642a44a5512342f9f2470ba7355311e923d55a644fc5c10c5a3060981";
    const TURN10_REF_LEAF: &str =
        "sha256:7e87cd62f4a6dbc2a399fe1591182e6c103c781dd7f90fce3cd6a66bea7b9434";
    const TURN10_REF_NODE: &str =
        "sha256:b59479b99b9432a85685634990d905a7e741f5ddcd202a190a68c047f8294145";

    fn adr10_genesis_vector() -> Value {
        json!({
          "schema_version": "2.4.0",
          "canonicalization": "RFC8785-JCS",
          "merkle_domain_separation": "RFC9162",
          "entry_core": {
            "actor": {
              "agent_spiffe_id": "spiffe://acme.internal/agent/tenant-acme-prod/billing-assistant",
              "delegation_chain_digest": format!("sha256:{}", "1".repeat(64)),
              "gateway_component": "agentgateway",
              "model_id": "claude-haiku-5-5",
              "sub": "user:alex.rivera@acme.internal"
            },
            "clock_sync": {
              "estimated_skew_us": 420,
              "max_allowed_skew_us": 100000,
              "nts_authenticated": true,
              "protocol": "nts-ntp-rfc8915",
              "status": "synchronized",
              "stratum": 2
            },
            "entry_id": "mfr-2026-12-05-000001",
            "invocation": {
              "argument_digest": format!("sha256:{}", "5".repeat(64)),
              "mcp_method": "tools/call",
              "prompt_template_digest": format!("sha256:{}", "2".repeat(64)),
              "protocol": "mcp-http-2026-07-28",
              "result_digest": format!("sha256:{}", "6".repeat(64)),
              "tool_name": "get_invoice_summary",
              "tool_schema_digest": format!("sha256:{}", "4".repeat(64)),
              "untrusted_input_digest": format!("sha256:{}", "3".repeat(64))
            },
            "leaf_index": 0,
            "log_stream_id": "stream-tenant-acme-prod-mcp-01",
            "policy": {
              "decision": "allow",
              "kill_switch_level": "none",
              "policy_bundle_digest": format!("sha256:{}", "7".repeat(64)),
              "reason_code": "policy_allow_pinned_schema",
              "side_effects": ["read_only_billing_api"],
              "taint_labels": ["TRUSTED_POLICY", "TOKENIZED_PII"]
            },
            "prev_entry_digest": null,
            "tenant_id": "tenant-acme-prod",
            "timestamp_utc": "2026-12-05T19:00:00Z",
            "tree_size": 1,
            "validation_ref": null
          },
          "leaf_digest": ADR10_GENESIS_LEAF,
          "checkpoint": {
            "checkpoint_id": "ckpt-2026-12-05-000001",
            "tree_size": 1,
            "root_digest": ADR10_GENESIS_LEAF,
            "issued_at": "2026-12-05T19:00:05Z",
            "re_signed_with_slh_dsa": false
          },
          "signature_set": [
            {
              "alg": "Ed25519",
              "key_id": "kms://acme-prod/merkle-ed25519-2026-q4",
              "signed_at": "2026-12-05T19:00:05Z",
              "scope": "checkpoint_root",
              "sig_b64": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="
            },
            {
              "alg": "ML-DSA-65",
              "key_id": "kms://acme-prod/merkle-mldsa65-2026-q4",
              "signed_at": "2026-12-05T19:00:05Z",
              "scope": "checkpoint_root",
              "sig_b64": "QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJC"
            }
          ]
        })
    }

    #[test]
    fn matches_adr_0010_genesis_vector_and_turn10_node_parity() {
        let vec = adr10_genesis_vector();
        let (jcs_len, leaf) = verify_merkle_entry_json(&vec).expect("genesis vector valid");
        assert_eq!(jcs_len, ADR10_GENESIS_JCS_LEN);
        assert_eq!(leaf.as_prefixed_string(), ADR10_GENESIS_LEAF);

        let node = rfc9162_node_digest(DigestAlgorithm::Sha256, leaf.raw_bytes(), leaf.raw_bytes())
            .expect("node");
        assert_eq!(node.as_prefixed_string(), ADR10_GENESIS_NODE);

        let t10 = Digest::parse(TURN10_REF_LEAF).expect("t10");
        let t10_node =
            rfc9162_node_digest(DigestAlgorithm::Sha256, t10.raw_bytes(), t10.raw_bytes())
                .expect("t10 node");
        assert_eq!(t10_node.as_prefixed_string(), TURN10_REF_NODE);

        // Tampering fails leaf check
        let mut tampered = vec.clone();
        tampered["entry_core"]["clock_sync"]["estimated_skew_us"] = json!(421);
        assert!(verify_merkle_entry_json(&tampered).is_err());

        // Trailing newline rejected
        let mut bad_nl = vec.clone();
        bad_nl["leaf_digest"] = json!(format!("{ADR10_GENESIS_LEAF}\n"));
        assert!(verify_merkle_entry_json(&bad_nl).is_err());

        // SLH-DSA re-sign flag without matching signature rejected
        let mut bad_resign = vec.clone();
        bad_resign["checkpoint"]["re_signed_with_slh_dsa"] = json!(true);
        assert!(verify_merkle_entry_json(&bad_resign).is_err());
    }

    #[test]
    fn append_chain_dual_pqc_signatures_and_inclusion_proofs() {
        let signer = DualCheckpointSigner::from_seeds(
            "kms://acme-prod/ed25519-01",
            [11u8; 32],
            "kms://acme-prod/mldsa65-01",
            [22u8; 32],
        );
        let mut rec = FlightRecorder::new(
            "tenant-acme-prod",
            "stream-mcp-01",
            DigestAlgorithm::Sha256,
            signer,
        );

        for i in 0..7usize {
            let entry = rec
                .append(NewFlightEvent {
                    entry_id: format!("mfr-2026-12-05-{i:06}"),
                    checkpoint_id: format!("ckpt-2026-12-05-{i:06}"),
                    timestamp_utc: format!("2026-12-05T19:00:0{i}Z"),
                    clock_sync: ClockSync {
                        protocol: ClockSyncProtocol::NtsNtpRfc8915,
                        status: ClockSyncStatus::Synchronized,
                        nts_authenticated: true,
                        estimated_skew_us: 250,
                        max_allowed_skew_us: 100_000,
                        stratum: 2,
                    },
                    actor: ActorRecord {
                        agent_spiffe_id: "spiffe://acme.internal/agent/prod/billing".to_string(),
                        sub: "user:alice@acme.internal".to_string(),
                        delegation_chain_digest: Digest::compute(DigestAlgorithm::Sha256, b"chain"),
                        model_id: "claude-haiku-5-5".to_string(),
                        gateway_component: "aegis-mcpd".to_string(),
                    },
                    invocation: InvocationRecord {
                        protocol: "mcp-stdio-2026-07-28".to_string(),
                        mcp_method: "tools/call".to_string(),
                        tool_name: format!("tool_{i}"),
                        prompt_template_digest: Digest::compute(DigestAlgorithm::Sha256, b"tmpl"),
                        untrusted_input_digest: Digest::compute(
                            DigestAlgorithm::Sha256,
                            format!("in-{i}").as_bytes(),
                        ),
                        tool_schema_digest: Digest::compute(DigestAlgorithm::Sha256, b"schema"),
                        argument_digest: Digest::compute(DigestAlgorithm::Sha256, b"args"),
                        result_digest: Some(Digest::compute(DigestAlgorithm::Sha256, b"res")),
                    },
                    policy: PolicyRecord {
                        policy_bundle_digest: Digest::compute(DigestAlgorithm::Sha256, b"pol"),
                        decision: "allow".to_string(),
                        kill_switch_level: KillSwitchLevel::None,
                        reason_code: "policy_allow_pinned_schema".to_string(),
                        taint_labels: vec!["TRUSTED_POLICY".to_string()],
                        side_effects: vec!["read_only".to_string()],
                    },
                    validation_ref: None,
                })
                .expect("append ok");

            // Confirm genuine 3,309-byte FIPS 204 ML-DSA-65 signature size (ADR 0008)
            let pqc_raw = decode_strict_base64(&entry.signature_set[1].sig_b64).expect("b64");
            assert_eq!(pqc_raw.len(), 3309);
            let ed_raw = decode_strict_base64(&entry.signature_set[0].sig_b64).expect("b64");
            assert_eq!(ed_raw.len(), 64);
        }

        let verifier = rec.verifier();
        let root = FlightRecorder::verify_chain(rec.entries(), Some(&verifier)).expect("chain ok");

        // Verify RFC 9162 inclusion proof for every leaf in the 7-leaf (non-power-of-two) tree
        for idx in 0..7usize {
            let proof = rec.inclusion_proof(idx).expect("proof");
            verify_inclusion_proof(&rec.leaf_digests()[idx], idx as u64, 7, &proof, &root)
                .expect("inclusion valid");
            // Wrong index must fail
            let wrong_idx = (idx + 1) % 7;
            assert!(
                verify_inclusion_proof(
                    &rec.leaf_digests()[idx],
                    wrong_idx as u64,
                    7,
                    &proof,
                    &root
                )
                .is_err()
            );
        }

        // Tampering a middle signature breaks chain verification
        let mut tampered = rec.entries().to_vec();
        tampered[3].signature_set[1].sig_b64 = BASE64_STD.encode(vec![0u8; 3309]);
        assert!(FlightRecorder::verify_chain(&tampered, Some(&verifier)).is_err());

        // Duplicate signature tuple rejected
        let mut dup_sig = rec.entries()[0].clone();
        let copy = dup_sig.signature_set[0].clone();
        dup_sig.signature_set.push(copy);
        assert!(
            verifier
                .verify_checkpoint(&dup_sig.checkpoint, &dup_sig.signature_set)
                .is_err()
        );

        // RFC 9162 §2.1.4 consistency proofs across all (first, second) pairs in 1..=7
        for first in 1..=7usize {
            let r1 =
                compute_merkle_root(DigestAlgorithm::Sha256, &rec.leaf_digests()[..first]).unwrap();
            for second in first..=7usize {
                let r2 =
                    compute_merkle_root(DigestAlgorithm::Sha256, &rec.leaf_digests()[..second])
                        .unwrap();
                let cp = compute_consistency_proof(
                    DigestAlgorithm::Sha256,
                    rec.leaf_digests(),
                    first,
                    second,
                )
                .unwrap();
                verify_consistency_proof(first as u64, second as u64, &r1, &r2, &cp)
                    .expect("consistency proof valid");
                if first < second {
                    let bad_root = Digest::compute(DigestAlgorithm::Sha256, b"split-view");
                    assert!(
                        verify_consistency_proof(first as u64, second as u64, &bad_root, &r2, &cp)
                            .is_err()
                    );
                }
            }
        }

        // Cross-stream splicing & checkpoint.tree_size < entry_core.tree_size rejected
        let mut small_ckpt = serde_json::to_value(&rec.entries()[3]).unwrap();
        small_ckpt["checkpoint"]["tree_size"] = json!(2);
        assert!(verify_merkle_entry_json(&small_ckpt).is_err());

        let mut spliced = rec.entries()[..2].to_vec();
        spliced[1].entry_core.log_stream_id = "stream-other".to_string();
        let s_jcs =
            jcs_canonical_bytes_no_floats(&serde_json::to_value(&spliced[1].entry_core).unwrap())
                .unwrap();
        spliced[1].leaf_digest = rfc9162_leaf_digest(DigestAlgorithm::Sha256, &s_jcs);
        spliced[1].checkpoint.root_digest = compute_merkle_root(
            DigestAlgorithm::Sha256,
            &[
                spliced[0].leaf_digest.clone(),
                spliced[1].leaf_digest.clone(),
            ],
        )
        .unwrap();
        assert!(FlightRecorder::verify_chain(&spliced, None).is_err());
    }

    #[test]
    fn validates_advr_draft_2020_12_rules() {
        let mut rec = json!({
            "schema_version": "2.4.0",
            "record_id": "advr-2026-12-05-cand01",
            "tenant_id": "tenant-acme-prod",
            "recorded_at": "2026-12-05T19:00:00Z",
            "subject_pseudonym": format!("hmac-sha256:{}", "1".repeat(64)),
            "pseudonym_key_id": "kms://acme-prod/pseudonym-2026-q4",
            "verification_context": "candidate_hiring",
            "applicable_regimes": ["US_IL_BIPA", "EU_GDPR"],
            "biometric_data_inline": false,
            "external_biometric_vault_ref": "vault://acme-biometric-us/entries/abc12345",
            "c2pa_provenance_status": "not_applicable_webrtc",
            "consent": {
                "obtained": true,
                "method": "electronic_signature",
                "recorded_at": "2026-12-05T18:55:00Z",
                "notice_version": "bipa-sb2979-v2.1",
                "retention_schedule_disclosed": true
            },
            "geo_opt_out": {
                "opted_out": false,
                "jurisdiction_code": "US-IL",
                "reason_code": null,
                "alternative_workflow_used": false
            },
            "liveness_check": {
                "executed": true,
                "provider_id": "vendor-liveness-v1",
                "modality": "nfc_document_and_passive_liveness",
                "risk_band": "low"
            },
            "hardware_integrity_signals": {
                "virtual_camera_detected": false,
                "ip_kvm_hid_edid_anomaly": false,
                "unauthorized_rmm_detected": false,
                "proxy_rtt_mismatch_ms": 12,
                "shipping_address_cluster_flag": false
            },
            "webauthn_l3": {
                "present": false,
                "backup_eligible": null,
                "backup_state": null,
                "user_verified": null,
                "origin": null,
                "target": null,
                "action_hash": null,
                "authenticator_aaguid": null
            },
            "retention": {
                "max_days": 1095,
                "destruction_trigger": "earlier_of_purpose_satisfied_or_3yr",
                "scheduled_purge_at": "2029-12-04T19:00:00Z"
            },
            "legal_guardrails": {
                "automated_sole_basis_rejection": false,
                "continuous_webcam_recording": false,
                "keystroke_logging": false
            },
            "outcome": {
                "decision": "verified",
                "human_reviewer_pseudonym": null,
                "reviewed_at": null,
                "rationale_code": "pass_baseline",
                "appeal_channel": {"available": false, "contact_uri": null, "window_days": null}
            },
            "signature_set": [{
                "alg": "Ed25519",
                "key_id": "kms://acme-prod/advr-ed25519",
                "signed_at": "2026-12-05T19:00:01Z",
                "sig_b64": "QUFBQUFBQUFBQUFBQUFBQQ=="
            }]
        });
        verify_advr_json(&rec).expect("valid ADVR");

        rec["biometric_data_inline"] = json!(true);
        assert!(verify_advr_json(&rec).is_err());
        rec["biometric_data_inline"] = json!(false);

        rec["retention"]["max_days"] = json!(1096);
        assert!(verify_advr_json(&rec).is_err());
    }

    #[test]
    fn default_mldsa65_signing_is_os_csprng_hedged_and_helper_is_deterministic() {
        let signer = DualCheckpointSigner::from_seeds(
            "kms://acme-prod/ed25519-01",
            [0x12u8; 32],
            "kms://acme-prod/mldsa65-01",
            [0x34u8; 32],
        );
        let verifier = signer.verifier();
        let ckpt = Checkpoint {
            checkpoint_id: "ckpt-2026-12-05-hedge".to_string(),
            tree_size: 1,
            root_digest: Digest::compute(DigestAlgorithm::Sha256, b"leaf-0"),
            issued_at: "2026-12-05T19:00:00Z".to_string(),
            re_signed_with_slh_dsa: false,
        };

        let s1 = signer
            .sign_checkpoint(&ckpt, "2026-12-05T19:00:00Z")
            .unwrap();
        let s2 = signer
            .sign_checkpoint(&ckpt, "2026-12-05T19:00:00Z")
            .unwrap();
        verifier.verify_checkpoint(&ckpt, &s1).unwrap();
        verifier.verify_checkpoint(&ckpt, &s2).unwrap();
        // Ed25519 is deterministic by RFC 8032; ML-DSA-65 MUST randomize via OS CSPRNG hedging!
        assert_eq!(s1[0].sig_b64, s2[0].sig_b64);
        assert_ne!(s1[1].sig_b64, s2[1].sig_b64);

        // Explicit test-vector helper produces reproducible ML-DSA-65 signatures
        let d1 = signer
            .sign_checkpoint_deterministic_for_test_vector(&ckpt, "2026-12-05T19:00:00Z", [0u8; 32])
            .unwrap();
        let d2 = signer
            .sign_checkpoint_deterministic_for_test_vector(&ckpt, "2026-12-05T19:00:00Z", [0u8; 32])
            .unwrap();
        verifier.verify_checkpoint(&ckpt, &d1).unwrap();
        assert_eq!(d1[1].sig_b64, d2[1].sig_b64);
        assert_ne!(s1[1].sig_b64, d1[1].sig_b64);
    }
}
