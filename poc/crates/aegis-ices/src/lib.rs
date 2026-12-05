#![forbid(unsafe_code)]
//! Plane 1 `API ICES` email inspection worker (ADR 0010 Box 1).
//!
//! Uses `stalwartlabs/mail-parser 1.0.4` (`Apache-2.0 OR MIT`) for memory-safe RFC 5322/MIME
//! parsing, verifies DKIMv2 `FIPS 204` **`ML-DSA-44`** (`2,420 B`) and `Ed25519` signatures,
//! evaluates deterministic attachment/URL/auth/YARA-like pattern rules, and defines the
//! out-of-process `Rspamd 4.3.2` HTTP `POST /checkv2` contract (never linking `librspamd-server`).
//!
//! Explicit non-goals (ADR 0010 Box 1): zero inline SMTP MX rewrites, zero custom MQL compiler.

use aegis_core::{
    AdapterHealth, AdapterRegistration, AdapterRevokeResult, AdapterSchemaInfo, AdapterV1,
    ClockSyncStatus, Digest, DigestAlgorithm, decode_strict_base64,
};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use ed25519_dalek::{Signature as EdSig, Signer, SigningKey, Verifier, VerifyingKey};
use fips204::ml_dsa_44;
use fips204::traits::{KeyGen, Signer as PqcSigner, Verifier as PqcVerifier};
use mail_parser::MessageParser;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::OnceLock;
use thiserror::Error;

const DKIMV2_CONTEXT: &[u8] = b"aegismesh-dkimv2-mldsa44";

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum IcesError {
    #[error("failed to parse RFC 5322 / MIME message")]
    ParseFailed,
    #[error("DKIMv2 verification failed: {0}")]
    DkimVerificationFailed(String),
    #[error("worker has been revoked/halted")]
    WorkerRevoked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthResult {
    Pass,
    Fail,
    SoftFail,
    None,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmailAuthPosture {
    pub spf: AuthResult,
    pub dkim: AuthResult,
    pub dmarc: AuthResult,
    pub arc: AuthResult,
    pub dkimv2_mldsa44_verified: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedAttachment {
    pub filename: String,
    pub content_type: String,
    pub size_bytes: usize,
    pub sha256: Digest,
    pub suspicious_extension: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EmailAction {
    Allow,
    BannerWarn,
    Quarantine,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmailInspectionReport {
    pub message_id: Option<String>,
    pub from_address: Option<String>,
    pub reply_to_address: Option<String>,
    pub subject: String,
    pub body_sha256: Digest,
    pub auth_posture: EmailAuthPosture,
    pub attachments: Vec<ParsedAttachment>,
    pub extracted_urls: Vec<String>,
    pub triggered_rules: Vec<String>,
    pub risk_score: u32,
    pub action: EmailAction,
    pub dmarc_grade: char,
}

/// Detached DKIMv2 signature header payload supporting `ML-DSA-44` (`2,420 B`) and `Ed25519` (`64 B`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DkimV2Signature {
    pub domain: String,
    pub selector: String,
    pub alg: String,
    pub body_hash: Digest,
    pub sig_b64: String,
}

fn canonical_dkimv2_input(
    from: &str,
    subject: &str,
    domain: &str,
    selector: &str,
    body_hash: &Digest,
) -> Vec<u8> {
    // Length-prefixed fields eliminate delimiter-injection ambiguity (e.g. `;s=` inside domain).
    let d = domain.trim().to_ascii_lowercase();
    let s = selector.trim();
    let bh = body_hash.as_prefixed_string();
    let f = from.trim().to_ascii_lowercase();
    let subj = subject.trim();
    format!(
        "v2|d={}:{d}|s={}:{s}|bh={}:{bh}|from={}:{f}|subject={}:{subj}",
        d.len(),
        s.len(),
        bh.len(),
        f.len(),
        subj.len()
    )
    .into_bytes()
}

fn canonical_body_digest(body_bytes: &[u8]) -> Digest {
    // Normalize CRLF -> LF so RFC 5322 wire bytes and decoded MIME text hash identically.
    let mut normalized = Vec::with_capacity(body_bytes.len());
    let mut i = 0;
    while i < body_bytes.len() {
        if body_bytes[i] == b'\r' && i + 1 < body_bytes.len() && body_bytes[i + 1] == b'\n' {
            normalized.push(b'\n');
            i += 2;
        } else {
            normalized.push(body_bytes[i]);
            i += 1;
        }
    }
    Digest::compute(DigestAlgorithm::Sha256, &normalized)
}

/// Signs canonical email metadata + body hash with OS-CSPRNG-hedged `FIPS 204` `ML-DSA-44`
/// (`2,420 B` signature, `getrandom` per FIPS 204 §5.2).
pub fn sign_dkimv2_mldsa44(
    seed: [u8; 32],
    domain: &str,
    selector: &str,
    from: &str,
    subject: &str,
    body_bytes: &[u8],
) -> Result<(ml_dsa_44::PublicKey, DkimV2Signature), IcesError> {
    let mut hedging_seed = [0u8; 32];
    getrandom::fill(&mut hedging_seed).map_err(|e| {
        IcesError::DkimVerificationFailed(format!("OS CSPRNG entropy failed for ML-DSA-44: {e}"))
    })?;
    sign_dkimv2_mldsa44_with_hedging_seed(
        seed,
        domain,
        selector,
        from,
        subject,
        body_bytes,
        hedging_seed,
    )
}

/// Deterministic `ML-DSA-44` DKIMv2 signing helper **strictly for reproducible test vectors**.
///
/// Production callers MUST use [`sign_dkimv2_mldsa44`], which draws fresh 32-byte OS CSPRNG
/// hedging entropy per signature (FIPS 204 §5.2 fault/side-channel defense).
pub fn sign_dkimv2_mldsa44_deterministic_for_test_vector(
    seed: [u8; 32],
    domain: &str,
    selector: &str,
    from: &str,
    subject: &str,
    body_bytes: &[u8],
    hedging_seed: [u8; 32],
) -> Result<(ml_dsa_44::PublicKey, DkimV2Signature), IcesError> {
    sign_dkimv2_mldsa44_with_hedging_seed(
        seed,
        domain,
        selector,
        from,
        subject,
        body_bytes,
        hedging_seed,
    )
}

fn sign_dkimv2_mldsa44_with_hedging_seed(
    seed: [u8; 32],
    domain: &str,
    selector: &str,
    from: &str,
    subject: &str,
    body_bytes: &[u8],
    hedging_seed: [u8; 32],
) -> Result<(ml_dsa_44::PublicKey, DkimV2Signature), IcesError> {
    let (pk, sk) = ml_dsa_44::KG::keygen_from_seed(&seed);
    let body_hash = canonical_body_digest(body_bytes);
    let input = canonical_dkimv2_input(from, subject, domain, selector, &body_hash);
    let sig = sk
        .try_sign_with_seed(&hedging_seed, &input, DKIMV2_CONTEXT)
        .map_err(|e| IcesError::DkimVerificationFailed(e.to_string()))?;
    debug_assert_eq!(sig.len(), ml_dsa_44::SIG_LEN);
    Ok((
        pk,
        DkimV2Signature {
            domain: domain.to_string(),
            selector: selector.to_string(),
            alg: "ml-dsa-44".to_string(),
            body_hash,
            sig_b64: BASE64_STD.encode(sig),
        },
    ))
}

/// Verifies a `DKIMv2` `ML-DSA-44` signature against the sender domain's public key and body bytes.
pub fn verify_dkimv2_mldsa44(
    pk: &ml_dsa_44::PublicKey,
    sig: &DkimV2Signature,
    from: &str,
    subject: &str,
    body_bytes: &[u8],
) -> Result<(), IcesError> {
    if sig.alg != "ml-dsa-44" {
        return Err(IcesError::DkimVerificationFailed(format!(
            "expected alg ml-dsa-44, got {}",
            sig.alg
        )));
    }
    let recomputed_bh = canonical_body_digest(body_bytes);
    if recomputed_bh != sig.body_hash {
        return Err(IcesError::DkimVerificationFailed(
            "body hash (bh=) mismatch".to_string(),
        ));
    }
    let raw = decode_strict_base64(&sig.sig_b64)
        .map_err(|e| IcesError::DkimVerificationFailed(e.to_string()))?;
    let arr: [u8; ml_dsa_44::SIG_LEN] = raw.try_into().map_err(|v: Vec<u8>| {
        IcesError::DkimVerificationFailed(format!(
            "ML-DSA-44 signature must be {} bytes, got {}",
            ml_dsa_44::SIG_LEN,
            v.len()
        ))
    })?;
    let input = canonical_dkimv2_input(from, subject, &sig.domain, &sig.selector, &sig.body_hash);
    if !pk.verify(&input, &arr, DKIMV2_CONTEXT) {
        return Err(IcesError::DkimVerificationFailed(
            "ML-DSA-44 signature verification failed".to_string(),
        ));
    }
    Ok(())
}

/// Signs and verifies classical `Ed25519` DKIMv2 signatures.
pub fn sign_dkimv2_ed25519(
    seed: [u8; 32],
    domain: &str,
    selector: &str,
    from: &str,
    subject: &str,
    body_bytes: &[u8],
) -> (VerifyingKey, DkimV2Signature) {
    let sk = SigningKey::from_bytes(&seed);
    let body_hash = canonical_body_digest(body_bytes);
    let input = canonical_dkimv2_input(from, subject, domain, selector, &body_hash);
    let sig = sk.sign(&input);
    (
        sk.verifying_key(),
        DkimV2Signature {
            domain: domain.to_string(),
            selector: selector.to_string(),
            alg: "ed25519-sha256".to_string(),
            body_hash,
            sig_b64: BASE64_STD.encode(sig.to_bytes()),
        },
    )
}

pub fn verify_dkimv2_ed25519(
    pk: &VerifyingKey,
    sig: &DkimV2Signature,
    from: &str,
    subject: &str,
    body_bytes: &[u8],
) -> Result<(), IcesError> {
    if sig.alg != "ed25519-sha256" {
        return Err(IcesError::DkimVerificationFailed(format!(
            "expected alg ed25519-sha256, got {}",
            sig.alg
        )));
    }
    let recomputed_bh = canonical_body_digest(body_bytes);
    if recomputed_bh != sig.body_hash {
        return Err(IcesError::DkimVerificationFailed(
            "body hash (bh=) mismatch".to_string(),
        ));
    }
    let raw = decode_strict_base64(&sig.sig_b64)
        .map_err(|e| IcesError::DkimVerificationFailed(e.to_string()))?;
    let ed_sig =
        EdSig::from_slice(&raw).map_err(|e| IcesError::DkimVerificationFailed(e.to_string()))?;
    let input = canonical_dkimv2_input(from, subject, &sig.domain, &sig.selector, &sig.body_hash);
    pk.verify(&input, &ed_sig)
        .map_err(|e| IcesError::DkimVerificationFailed(e.to_string()))
}

/// Optional out-of-process `Rspamd 4.3.2` HTTP `POST /checkv2` JSON response contract (ADR 0010 Box 1).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RspamdCheckV2Response {
    pub action: String,
    pub score: f64,
    pub required_score: f64,
    #[serde(default)]
    pub symbols: BTreeMap<String, RspamdSymbol>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RspamdSymbol {
    pub name: String,
    pub score: f64,
}

/// Deterministic YARA-style body/attachment byte pattern rule.
#[derive(Debug, Clone)]
pub struct BytePatternRule {
    pub rule_name: String,
    pub needle: String,
    pub weight: u32,
}

/// Permissive Rust OAuth ICES worker implementing the `/v1/` `AdapterV1` contract.
#[derive(Debug)]
pub struct IcesEmailWorker {
    pub custom_patterns: Vec<BytePatternRule>,
    pub protected_domains: Vec<String>,
    pub halted: bool,
    pub active_leases: usize,
}

impl Default for IcesEmailWorker {
    fn default() -> Self {
        Self {
            custom_patterns: vec![
                BytePatternRule {
                    rule_name: "device_code_phish_lure".to_string(),
                    needle: "microsoft.com/devicelogin".to_string(),
                    weight: 45,
                },
                BytePatternRule {
                    rule_name: "powershell_encoded_cmd".to_string(),
                    needle: "powershell -enc".to_string(),
                    weight: 50,
                },
            ],
            protected_domains: Vec::new(),
            halted: false,
            active_leases: 1,
        }
    }
}

impl AdapterV1 for IcesEmailWorker {
    fn register(&self) -> AdapterRegistration {
        AdapterRegistration {
            adapter_id: "aegis-ices-core".to_string(),
            version: "0.1.0".to_string(),
            spdx_license: "Apache-2.0".to_string(),
            license_boundary: "permissive-core (mail-parser 1.0.4 Apache-2.0 OR MIT; Rspamd out-of-proc HTTP only)"
                .to_string(),
            required_scopes: vec!["Mail.Read".to_string(), "Mail.ReadWrite.Quarantine".to_string()],
            out_of_process: false,
        }
    }

    fn health(&self) -> AdapterHealth {
        AdapterHealth {
            alive: !self.halted,
            queue_depth: 0,
            wal_fill_percent: 0,
            clock_status: ClockSyncStatus::Synchronized,
        }
    }

    fn schema(&self) -> AdapterSchemaInfo {
        AdapterSchemaInfo {
            ocsf_version: "1.9.0".to_string(),
            emitted_classes: vec![4002],
            consumed_classes: vec![],
        }
    }

    fn revoke(&mut self, _reason: &str) -> AdapterRevokeResult {
        let drained = self.active_leases;
        self.active_leases = 0;
        self.halted = true;
        AdapterRevokeResult {
            adapter_id: "aegis-ices-core".to_string(),
            leases_drained: drained,
            halted: true,
        }
    }
}

fn strip_rfc5322_comments(header: &str) -> String {
    let mut out = String::with_capacity(header.len());
    let mut depth = 0usize;
    let mut escaped = false;
    for ch in header.chars() {
        if escaped {
            if depth == 0 {
                out.push(ch);
            }
            escaped = false;
            continue;
        }
        if ch == '\\' && depth > 0 {
            escaped = true;
            continue;
        }
        match ch {
            '(' => {
                depth += 1;
                out.push(' ');
            }
            ')' if depth > 0 => {
                depth -= 1;
                out.push(' ');
            }
            _ if depth == 0 => out.push(ch),
            _ => {}
        }
    }
    out
}

fn auth_rank(r: AuthResult) -> u8 {
    match r {
        AuthResult::None => 0,
        AuthResult::Pass => 1,
        AuthResult::SoftFail => 2,
        AuthResult::Fail => 3,
    }
}

/// Parses RFC 8601 `Authentication-Results` tokens ignoring `(...)` comments, enforcing strict
/// token boundaries (blocking `x-dmarc=pass`), and returning the worst result (`Fail > SoftFail > Pass > None`).
fn parse_auth_token(header: &str, key: &str) -> AuthResult {
    let stripped = strip_rfc5322_comments(header).to_ascii_lowercase();
    let needle = format!("{key}=");
    let bytes = stripped.as_bytes();
    let mut worst = AuthResult::None;
    let mut start = 0usize;

    while let Some(rel) = stripped[start..].find(&needle) {
        let abs = start + rel;
        let left_boundary = abs == 0
            || bytes[abs - 1].is_ascii_whitespace()
            || matches!(bytes[abs - 1], b';' | b',');
        if left_boundary {
            let rest = &stripped[abs + needle.len()..];
            let val = rest
                .trim_start()
                .split(|c: char| !c.is_ascii_alphanumeric())
                .next()
                .unwrap_or("");
            let parsed = match val {
                "pass" => AuthResult::Pass,
                "softfail" => AuthResult::SoftFail,
                "fail" | "permerror" | "temperror" | "hardfail" => AuthResult::Fail,
                _ => AuthResult::None,
            };
            if auth_rank(parsed) > auth_rank(worst) {
                worst = parsed;
            }
        }
        start = abs + needle.len();
    }
    worst
}

fn is_dangerous_attachment(filename: &str) -> bool {
    // Flag Unicode BiDi override / RTLO spoofing (e.g. `invoice\u{202E}fdp.exe`).
    if filename.chars().any(|c| {
        matches!(
            c as u32,
            0x202A..=0x202E | 0x2066..=0x2069 | 0x200E | 0x200F
        )
    }) {
        return true;
    }
    // Trim trailing spaces and dots (Windows NTFS silently strips trailing dots on execution).
    let low = filename
        .trim()
        .trim_end_matches([' ', '.'])
        .to_ascii_lowercase();
    let bad_exts = [
        ".exe", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".jse", ".hta", ".iso", ".img",
        ".lnk", ".msi", ".dll", ".xlsm", ".docm", ".pptm", ".one",
    ];
    bad_exts.iter().any(|ext| low.ends_with(ext))
}

fn domains_aligned(from_domain: &str, dkim_domain: &str) -> bool {
    let f = from_domain.trim().to_ascii_lowercase();
    let d = dkim_domain.trim().to_ascii_lowercase();
    !f.is_empty() && !d.is_empty() && (f == d || f.ends_with(&format!(".{d}")))
}

fn extract_urls(text: &str) -> Vec<String> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r#"https?://[^\s<>"')\]}>]+"#).expect("valid url regex"));
    let mut seen = std::collections::BTreeSet::new();
    let mut urls = Vec::new();
    for m in re.find_iter(text) {
        let s = m.as_str();
        if seen.insert(s) {
            urls.push(s.to_string());
        }
    }
    urls
}

fn address_domain(addr: &str) -> Option<&str> {
    addr.rsplit_once('@').map(|(_, d)| d.trim())
}

impl IcesEmailWorker {
    /// Parses a raw RFC 5322 email via `mail-parser 1.0.4`, evaluates auth posture, optional
    /// `DKIMv2 ML-DSA-44` signature, attachment/URL/BEC heuristics, and optional out-of-proc `Rspamd`.
    pub fn inspect_raw_email(
        &self,
        raw_rfc5322: &[u8],
        dkimv2_check: Option<(&ml_dsa_44::PublicKey, &DkimV2Signature)>,
        rspamd_result: Option<&RspamdCheckV2Response>,
    ) -> Result<EmailInspectionReport, IcesError> {
        if self.halted {
            return Err(IcesError::WorkerRevoked);
        }
        let msg = MessageParser::default()
            .parse(raw_rfc5322)
            .ok_or(IcesError::ParseFailed)?;

        let message_id = msg.message_id().map(str::to_string);
        let from_address = msg
            .from()
            .and_then(|a| a.first())
            .and_then(|addr| addr.address())
            .map(|s| s.to_ascii_lowercase());
        let reply_to_address = msg
            .reply_to()
            .and_then(|a| a.first())
            .and_then(|addr| addr.address())
            .map(|s| s.to_ascii_lowercase());
        let subject = msg.subject().unwrap_or_default().to_string();

        // In mail-parser 1.0.4, text-only emails may appear in both body_text(0) and body_html(0)
        // (`PartRole::CopiedBody`). Extract primary text once for canonical DKIMv2 body hashing,
        // and collect ALL distinct text/plain + text/html MIME parts so multi-part splitting cannot evade rules.
        let primary_body = msg.body_text(0).map(|c| c.into_owned()).unwrap_or_default();
        let first_html = msg.body_html(0).map(|c| c.into_owned()).unwrap_or_default();
        let dkim_body = if !primary_body.is_empty() {
            primary_body.as_str()
        } else {
            first_html.as_str()
        };
        let mut seen_parts = std::collections::BTreeSet::new();
        let mut combined_body = String::new();
        let mut push_unique = |part: &str| {
            if !part.is_empty() && seen_parts.insert(part.to_string()) {
                if !combined_body.is_empty() {
                    combined_body.push('\n');
                }
                combined_body.push_str(part);
            }
        };
        let mut t_idx = 0usize;
        while let Some(part) = msg.body_text(t_idx) {
            push_unique(part.as_ref());
            t_idx += 1;
        }
        let mut h_idx = 0usize;
        while let Some(part) = msg.body_html(h_idx) {
            push_unique(part.as_ref());
            h_idx += 1;
        }
        let body_sha256 = canonical_body_digest(dkim_body.as_bytes());

        // Inspect Authentication-Results header(s).
        let auth_raw = msg
            .headers()
            .iter()
            .filter(|h| {
                h.name()
                    .as_str()
                    .eq_ignore_ascii_case("authentication-results")
            })
            .filter_map(|h| h.value().as_text())
            .collect::<Vec<_>>()
            .join("; ");

        let dkimv2_verified = dkimv2_check.map(|(pk, sig)| {
            verify_dkimv2_mldsa44(
                pk,
                sig,
                from_address.as_deref().unwrap_or(""),
                &subject,
                dkim_body.as_bytes(),
            )
            .is_ok()
        });

        let auth_posture = EmailAuthPosture {
            spf: parse_auth_token(&auth_raw, "spf"),
            dkim: parse_auth_token(&auth_raw, "dkim"),
            dmarc: parse_auth_token(&auth_raw, "dmarc"),
            arc: parse_auth_token(&auth_raw, "arc"),
            dkimv2_mldsa44_verified: dkimv2_verified,
        };

        let mut rules = Vec::new();
        let mut risk_score = 0u32;

        if auth_posture.dmarc == AuthResult::Fail {
            rules.push("auth_dmarc_fail".to_string());
            risk_score += 40;
        }
        if auth_posture.spf == AuthResult::Fail {
            rules.push("auth_spf_fail".to_string());
            risk_score += 20;
        }
        if auth_posture.dkim == AuthResult::Fail {
            rules.push("auth_dkim_fail".to_string());
            risk_score += 20;
        }
        if dkimv2_verified == Some(false) {
            rules.push("auth_dkimv2_mldsa44_invalid".to_string());
            risk_score += 45;
        } else if let (Some((_, sig)), Some(from_dom)) = (
            dkimv2_check,
            from_address.as_deref().and_then(address_domain),
        ) && !domains_aligned(from_dom, &sig.domain)
        {
            rules.push("auth_dkimv2_domain_unaligned".to_string());
            risk_score += 20;
        }

        // Protected-domain impersonation check (failed auth claiming a tenant-owned domain).
        if let Some(from_dom) = from_address.as_deref().and_then(address_domain)
            && self
                .protected_domains
                .iter()
                .any(|d| d.eq_ignore_ascii_case(from_dom))
            && (auth_posture.dmarc != AuthResult::Pass && dkimv2_verified != Some(true))
        {
            rules.push("protected_domain_unauthenticated".to_string());
            risk_score += 25;
        }

        // Cross-domain Reply-To mismatch (classic BEC indicator).
        if let (Some(from), Some(reply)) = (&from_address, &reply_to_address)
            && address_domain(from) != address_domain(reply)
        {
            rules.push("bec_reply_to_domain_mismatch".to_string());
            risk_score += 25;
        }

        // Urgent invoice/wire BEC lure phrase.
        let combined_low = format!("{subject}\n{combined_body}").to_ascii_lowercase();
        if (combined_low.contains("wire transfer") || combined_low.contains("updated bank details"))
            && (combined_low.contains("urgent") || combined_low.contains("immediately"))
        {
            rules.push("bec_urgent_wire_lure".to_string());
            risk_score += 35;
        }

        // Deterministic YARA-like body pattern matches.
        for pat in &self.custom_patterns {
            if combined_low.contains(&pat.needle.to_ascii_lowercase()) {
                rules.push(pat.rule_name.clone());
                risk_score += pat.weight;
            }
        }

        // URL inspection (IP-literal & punycode homograph IDN links — track independently without early break).
        let extracted_urls = extract_urls(&combined_body);
        static IP_URL_RE: OnceLock<Regex> = OnceLock::new();
        let ip_re = IP_URL_RE.get_or_init(|| {
            Regex::new(r"^https?://[0-9]{1,3}(?:\.[0-9]{1,3}){3}(?:[:/]|$)").unwrap()
        });
        let mut seen_ip_url = false;
        let mut seen_punycode = false;
        for url in &extracted_urls {
            let low = url.to_ascii_lowercase();
            if !seen_ip_url && ip_re.is_match(&low) {
                rules.push("url_ip_literal".to_string());
                risk_score += 30;
                seen_ip_url = true;
            }
            if !seen_punycode && low.contains("xn--") {
                rules.push("url_punycode_homograph".to_string());
                risk_score += 25;
                seen_punycode = true;
            }
        }

        // Attachments (extension, RTLO/BiDi spoofing, AND custom byte pattern matching).
        let mut attachments = Vec::new();
        for part in msg.attachments() {
            let filename = part.attachment_name().unwrap_or("unnamed.bin").to_string();
            let ct = part
                .content_type()
                .map(|c| match c.subtype() {
                    Some(sub) => format!("{}/{sub}", c.ctype()),
                    None => c.ctype().to_string(),
                })
                .unwrap_or_else(|| "application/octet-stream".to_string());
            let bytes = part.decoded();
            let suspicious = is_dangerous_attachment(&filename);
            if suspicious {
                rules.push(format!("attachment_dangerous_ext:{filename}"));
                risk_score += 55;
            }
            let att_low = String::from_utf8_lossy(bytes.as_ref()).to_ascii_lowercase();
            for pat in &self.custom_patterns {
                let tag = format!("attachment_pattern:{}", pat.rule_name);
                if !rules.contains(&tag) && att_low.contains(&pat.needle.to_ascii_lowercase()) {
                    rules.push(tag);
                    risk_score += pat.weight;
                }
            }
            attachments.push(ParsedAttachment {
                filename,
                content_type: ct,
                size_bytes: bytes.len(),
                sha256: Digest::compute(DigestAlgorithm::Sha256, bytes.as_ref()),
                suspicious_extension: suspicious,
            });
        }

        // Optional out-of-proc Rspamd /checkv2 symbol fusion (NaN-safe).
        if let Some(rs) = rspamd_result
            && ((rs.score.is_finite()
                && rs.required_score.is_finite()
                && rs.score >= rs.required_score)
                || rs.action.eq_ignore_ascii_case("reject"))
        {
            rules.push(format!("rspamd_action:{}", rs.action));
            risk_score += 40;
        }

        let action = if risk_score >= 60 {
            EmailAction::Quarantine
        } else if risk_score >= 25 {
            EmailAction::BannerWarn
        } else {
            EmailAction::Allow
        };

        let dmarc_grade = match (auth_posture.dmarc, auth_posture.dkim, auth_posture.spf) {
            (AuthResult::Pass, AuthResult::Pass, AuthResult::Pass) => 'A',
            (AuthResult::Pass, _, _) => 'B',
            (AuthResult::None, AuthResult::Pass, _) => 'C',
            (AuthResult::Fail, _, _) => 'F',
            _ => 'D',
        };

        Ok(EmailInspectionReport {
            message_id,
            from_address,
            reply_to_address,
            subject,
            body_sha256,
            auth_posture,
            attachments,
            extracted_urls,
            triggered_rules: rules,
            risk_score,
            action,
            dmarc_grade,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_benign_email_and_verifies_real_2420b_dkimv2_mldsa44() {
        let body = "Hello team,\r\nQuarterly board deck is ready.\r\n";
        let raw = format!(
            "From: CFO <cfo@acme.internal>\r\n\
             To: team@acme.internal\r\n\
             Subject: Q4 Board Deck\r\n\
             Message-ID: <msg-01@acme.internal>\r\n\
             Authentication-Results: mx.acme.internal; spf=pass; dkim=pass; dmarc=pass; arc=pass\r\n\
             Content-Type: text/plain; charset=utf-8\r\n\
             \r\n\
             {body}"
        );
        let parsed_body = "Hello team,\r\nQuarterly board deck is ready.\r\n";
        let (pk, sig) = sign_dkimv2_mldsa44(
            [42u8; 32],
            "acme.internal",
            "pqc2026",
            "cfo@acme.internal",
            "Q4 Board Deck",
            parsed_body.as_bytes(),
        )
        .expect("sign mldsa44");
        assert_eq!(decode_strict_base64(&sig.sig_b64).unwrap().len(), 2420);

        let worker = IcesEmailWorker::default();
        let report = worker
            .inspect_raw_email(raw.as_bytes(), Some((&pk, &sig)), None)
            .expect("inspect");
        assert_eq!(report.action, EmailAction::Allow);
        assert_eq!(report.dmarc_grade, 'A');
        assert_eq!(report.auth_posture.dkimv2_mldsa44_verified, Some(true));

        // Tampered body fails DKIMv2 ML-DSA-44 verification
        let tampered = raw.replace("Quarterly", "Urgent wire");
        let bad_report = worker
            .inspect_raw_email(tampered.as_bytes(), Some((&pk, &sig)), None)
            .expect("inspect");
        assert_eq!(bad_report.auth_posture.dkimv2_mldsa44_verified, Some(false));
        assert!(
            bad_report
                .triggered_rules
                .contains(&"auth_dkimv2_mldsa44_invalid".to_string())
        );
    }

    #[test]
    fn quarantines_bec_device_code_phish_with_dangerous_attachment() {
        let raw = concat!(
            "From: CEO <ceo@acme.internal>\r\n",
            "Reply-To: attacker@evil-billing.example\r\n",
            "To: ap@acme.internal\r\n",
            "Subject: URGENT updated bank details\r\n",
            "Authentication-Results: mx.acme.internal; spf=fail; dkim=fail; dmarc=fail\r\n",
            "MIME-Version: 1.0\r\n",
            "Content-Type: multipart/mixed; boundary=\"B1\"\r\n",
            "\r\n",
            "--B1\r\n",
            "Content-Type: text/plain; charset=utf-8\r\n",
            "\r\n",
            "Please approve this urgent wire transfer immediately and sign in at https://microsoft.com/devicelogin or http://198.51.100.4/pay\r\n",
            "--B1\r\n",
            "Content-Type: application/octet-stream; name=\"invoice.pdf.exe\"\r\n",
            "Content-Disposition: attachment; filename=\"invoice.pdf.exe\"\r\n",
            "Content-Transfer-Encoding: base64\r\n",
            "\r\n",
            "TVqQAAMAAAA=\r\n",
            "--B1--\r\n"
        );
        let mut worker = IcesEmailWorker::default();
        let report = worker
            .inspect_raw_email(raw.as_bytes(), None, None)
            .unwrap();
        assert_eq!(report.action, EmailAction::Quarantine);
        assert_eq!(report.dmarc_grade, 'F');
        assert_eq!(
            report.extracted_urls,
            vec![
                "https://microsoft.com/devicelogin".to_string(),
                "http://198.51.100.4/pay".to_string(),
            ]
        );
        assert!(report.attachments.len() == 1 && report.attachments[0].suspicious_extension);
        assert!(
            report
                .triggered_rules
                .contains(&"device_code_phish_lure".to_string())
        );
        assert!(
            report
                .triggered_rules
                .contains(&"bec_reply_to_domain_mismatch".to_string())
        );

        // AdapterV1 revoke stops processing
        let revoked = worker.revoke("L3 halt");
        assert!(revoked.halted);
        assert_eq!(
            worker.inspect_raw_email(raw.as_bytes(), None, None),
            Err(IcesError::WorkerRevoked)
        );
    }

    #[test]
    fn blocks_auth_header_spoofing_ed25519_alg_confusion_delimiter_collision_and_evasions() {
        // 1. Substring & RFC 5322 comment spoofing in Authentication-Results MUST NOT return Pass!
        assert_eq!(
            parse_auth_token("mx.acme; x-dmarc=pass; dmarc=fail", "dmarc"),
            AuthResult::Fail
        );
        assert_eq!(
            parse_auth_token("mx.acme; (dmarc=pass) dmarc=fail", "dmarc"),
            AuthResult::Fail
        );
        assert_eq!(
            parse_auth_token("mx.acme; spf=pass; spf=fail", "spf"),
            AuthResult::Fail
        );

        // 2. verify_dkimv2_ed25519 rejects wrong alg string (alg confusion guard)
        let (ed_pk, mut ed_sig) = sign_dkimv2_ed25519(
            [9u8; 32],
            "acme.internal",
            "s1",
            "a@acme.internal",
            "Hi",
            b"body",
        );
        verify_dkimv2_ed25519(&ed_pk, &ed_sig, "a@acme.internal", "Hi", b"body").unwrap();
        ed_sig.alg = "none".to_string();
        assert!(verify_dkimv2_ed25519(&ed_pk, &ed_sig, "a@acme.internal", "Hi", b"body").is_err());

        // 3. Length-prefixed canonical input prevents `;s=` delimiter collision
        let bh = canonical_body_digest(b"hello");
        assert_ne!(
            canonical_dkimv2_input("a@b", "sub", "a.com;s=b", "c", &bh),
            canonical_dkimv2_input("a@b", "sub", "a.com", "b;s=c", &bh),
        );

        // 4. Trailing dot & BiDi RTLO attachment filenames detected + attachment pattern scanned
        assert!(is_dangerous_attachment("invoice.pdf.exe."));
        assert!(is_dangerous_attachment("invoice\u{202E}fdp.exe"));

        // 5. Protected domain + both IP & punycode URLs scored + text attachment pattern hit
        let mut worker = IcesEmailWorker::default();
        worker.protected_domains.push("acme.internal".to_string());
        let att_b64 = BASE64_STD.encode(b"powershell -enc SQBFAFgA");
        let raw = format!(
            "From: ceo@acme.internal\r\n\
             To: staff@acme.internal\r\n\
             Subject: Note\r\n\
             Authentication-Results: mx.acme.internal; (dmarc=pass) x-dmarc=pass; dmarc=none\r\n\
             MIME-Version: 1.0\r\n\
             Content-Type: multipart/mixed; boundary=\"M2\"\r\n\
             \r\n\
             --M2\r\n\
             Content-Type: text/plain\r\n\
             \r\n\
             Visit http://198.51.100.9/a and https://xn--pple-43d.example/login\r\n\
             --M2\r\n\
             Content-Type: text/plain; name=\"notes.txt\"\r\n\
             Content-Disposition: attachment; filename=\"notes.txt\"\r\n\
             Content-Transfer-Encoding: base64\r\n\
             \r\n\
             {att_b64}\r\n\
             --M2--\r\n"
        );
        let rep = worker
            .inspect_raw_email(raw.as_bytes(), None, None)
            .unwrap();
        assert_eq!(rep.auth_posture.dmarc, AuthResult::None);
        assert!(rep.triggered_rules.contains(&"url_ip_literal".to_string()));
        assert!(
            rep.triggered_rules
                .contains(&"url_punycode_homograph".to_string())
        );
        assert!(
            rep.triggered_rules
                .contains(&"attachment_pattern:powershell_encoded_cmd".to_string())
        );
        assert!(
            rep.triggered_rules
                .contains(&"protected_domain_unauthenticated".to_string())
        );
        assert_eq!(rep.action, EmailAction::Quarantine);
    }

    #[test]
    fn default_dkimv2_mldsa44_signing_is_os_csprng_hedged_and_helper_is_deterministic() {
        let seed = [0x2Au8; 32];
        let body = b"Quarterly board deck is ready.\r\n";

        let (pk1, s1) = sign_dkimv2_mldsa44(
            seed,
            "acme.internal",
            "pqc2026",
            "cfo@acme.internal",
            "Q4 Board Deck",
            body,
        )
        .expect("first hedged mldsa44 sign");
        let (pk2, s2) = sign_dkimv2_mldsa44(
            seed,
            "acme.internal",
            "pqc2026",
            "cfo@acme.internal",
            "Q4 Board Deck",
            body,
        )
        .expect("second hedged mldsa44 sign");

        assert_eq!(decode_strict_base64(&s1.sig_b64).unwrap().len(), 2420);
        assert_eq!(decode_strict_base64(&s2.sig_b64).unwrap().len(), 2420);
        // FIPS 204 §5.2: fresh OS CSPRNG hedging entropy yields distinct signatures on identical input.
        assert_ne!(s1.sig_b64, s2.sig_b64);
        verify_dkimv2_mldsa44(&pk1, &s1, "cfo@acme.internal", "Q4 Board Deck", body).unwrap();
        verify_dkimv2_mldsa44(&pk2, &s2, "cfo@acme.internal", "Q4 Board Deck", body).unwrap();
        // Same key seed derives the same public key, so signatures cross-verify.
        verify_dkimv2_mldsa44(&pk1, &s2, "cfo@acme.internal", "Q4 Board Deck", body).unwrap();

        // Explicit test-vector helper produces reproducible 2,420 B ML-DSA-44 signatures.
        let (dpk, d1) = sign_dkimv2_mldsa44_deterministic_for_test_vector(
            seed,
            "acme.internal",
            "pqc2026",
            "cfo@acme.internal",
            "Q4 Board Deck",
            body,
            [0u8; 32],
        )
        .expect("first deterministic sign");
        let (_, d2) = sign_dkimv2_mldsa44_deterministic_for_test_vector(
            seed,
            "acme.internal",
            "pqc2026",
            "cfo@acme.internal",
            "Q4 Board Deck",
            body,
            [0u8; 32],
        )
        .expect("second deterministic sign");
        let (_, d3) = sign_dkimv2_mldsa44_deterministic_for_test_vector(
            seed,
            "acme.internal",
            "pqc2026",
            "cfo@acme.internal",
            "Q4 Board Deck",
            body,
            [0x55u8; 32],
        )
        .expect("distinct hedging seed deterministic sign");

        assert_eq!(decode_strict_base64(&d1.sig_b64).unwrap().len(), 2420);
        assert_eq!(decode_strict_base64(&d3.sig_b64).unwrap().len(), 2420);
        verify_dkimv2_mldsa44(&dpk, &d1, "cfo@acme.internal", "Q4 Board Deck", body).unwrap();
        verify_dkimv2_mldsa44(&dpk, &d3, "cfo@acme.internal", "Q4 Board Deck", body).unwrap();
        assert_eq!(d1.sig_b64, d2.sig_b64);
        assert_ne!(d1.sig_b64, d3.sig_b64);
        assert_ne!(s1.sig_b64, d1.sig_b64);
    }
}
