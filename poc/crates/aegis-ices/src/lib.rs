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
    format!(
        "d={domain};s={selector};bh={body_hash};from={};subject={}",
        from.trim().to_ascii_lowercase(),
        subject.trim()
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

/// Signs canonical email metadata + body hash with `FIPS 204` `ML-DSA-44` (`2,420 B` signature).
pub fn sign_dkimv2_mldsa44(
    seed: [u8; 32],
    domain: &str,
    selector: &str,
    from: &str,
    subject: &str,
    body_bytes: &[u8],
) -> Result<(ml_dsa_44::PublicKey, DkimV2Signature), IcesError> {
    let (pk, sk) = ml_dsa_44::KG::keygen_from_seed(&seed);
    let body_hash = canonical_body_digest(body_bytes);
    let input = canonical_dkimv2_input(from, subject, domain, selector, &body_hash);
    let sig = sk
        .try_sign_with_seed(&[0u8; 32], &input, DKIMV2_CONTEXT)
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

fn parse_auth_token(header: &str, key: &str) -> AuthResult {
    let low = header.to_ascii_lowercase();
    let needle = format!("{key}=");
    let Some(idx) = low.find(&needle) else {
        return AuthResult::None;
    };
    let rest = &low[idx + needle.len()..];
    let val = rest
        .split(|c: char| !c.is_ascii_alphanumeric())
        .next()
        .unwrap_or("");
    match val {
        "pass" => AuthResult::Pass,
        "softfail" => AuthResult::SoftFail,
        "fail" | "permerror" | "temperror" | "hardfail" => AuthResult::Fail,
        _ => AuthResult::None,
    }
}

fn is_dangerous_attachment(filename: &str) -> bool {
    let low = filename.trim().to_ascii_lowercase();
    let bad_exts = [
        ".exe", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".jse", ".hta", ".iso", ".img",
        ".lnk", ".msi", ".dll", ".xlsm", ".docm", ".pptm", ".one",
    ];
    bad_exts.iter().any(|ext| low.ends_with(ext))
}

fn extract_urls(text: &str) -> Vec<String> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r#"https?://[^\s<>"')\]}>]+"#).expect("valid url regex"));
    re.find_iter(text).map(|m| m.as_str().to_string()).collect()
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
        // and only append HTML if distinct from plain text.
        let primary_body = msg.body_text(0).map(|c| c.into_owned()).unwrap_or_default();
        let html_body = msg.body_html(0).map(|c| c.into_owned()).unwrap_or_default();
        let dkim_body = if !primary_body.is_empty() {
            primary_body.as_str()
        } else {
            html_body.as_str()
        };
        let mut combined_body = primary_body.clone();
        if !html_body.is_empty() && html_body != primary_body {
            if !combined_body.is_empty() {
                combined_body.push('\n');
            }
            combined_body.push_str(&html_body);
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

        // URL inspection (IP-literal & punycode homograph IDN links).
        let extracted_urls = extract_urls(&combined_body);
        static IP_URL_RE: OnceLock<Regex> = OnceLock::new();
        let ip_re = IP_URL_RE.get_or_init(|| {
            Regex::new(r"^https?://[0-9]{1,3}(?:\.[0-9]{1,3}){3}(?:[:/]|$)").unwrap()
        });
        for url in &extracted_urls {
            let low = url.to_ascii_lowercase();
            if ip_re.is_match(&low) {
                rules.push("url_ip_literal".to_string());
                risk_score += 30;
                break;
            }
            if low.contains("xn--") {
                rules.push("url_punycode_homograph".to_string());
                risk_score += 25;
                break;
            }
        }

        // Attachments.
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
            attachments.push(ParsedAttachment {
                filename,
                content_type: ct,
                size_bytes: bytes.len(),
                sha256: Digest::compute(DigestAlgorithm::Sha256, bytes.as_ref()),
                suspicious_extension: suspicious,
            });
        }

        // Optional out-of-proc Rspamd /checkv2 symbol fusion.
        if let Some(rs) = rspamd_result
            && rs.score >= rs.required_score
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
}
