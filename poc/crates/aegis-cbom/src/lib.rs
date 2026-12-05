#![forbid(unsafe_code)]
//! 5-feed `CycloneDX 1.7` (`ECMA-424`) CBOM normalizer and dimensionally valid Mosca engine (ADR 0008).

use aegis_core::KmsWrapAlgorithm;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;

/// Raw `X25519MLKEM768` key share length (`1,184 B` ML-KEM-768 + `32 B` X25519 = `1,216 B`).
pub const X25519_MLKEM768_SHARE_BYTES: usize = 1_216;
/// Standard Ethernet 1,500 B MTU TCP MSS (`1,460 B`).
pub const STANDARD_TCP_MSS_BYTES: usize = 1_460;

#[derive(Debug, Error, Clone, PartialEq)]
pub enum CbomError {
    #[error("retracted passive-wire overclaim rejected: {0}")]
    PassiveWireOverclaim(String),
    #[error("invalid Mosca duration or year parameter: {0}")]
    InvalidMoscaInput(String),
    #[error("prohibited KMS DEK wrapping algorithm: {0}")]
    ProhibitedKmsWrap(String),
}

/// The five canonical CBOM discovery feeds (ADR 0008 §1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CbomFeed {
    /// Feed A: `Zeek v9.0.2+` passive wire (`ssl.log:curve` + `ssl_extension_key_share`).
    ZeekPassiveWire,
    /// Feed B: `osquery` keystores, OS FIPS flags, eBPF uprobes.
    HostTelemetry,
    /// Feed C: Scoped IT active TLS 1.3 handshake probes + public CT logs (never Purdue L0-L2).
    ActiveCtProbe,
    /// Feed D: `cert-manager`, `SPIRE`, cloud KMS, `OpenBao`, HSM inventory APIs.
    PkiIdApi,
    /// Feed E: `cdxgen`, `CBOMkit`, `Kingfisher`, `Syft` library correlation.
    CiCdAdapter,
}

impl CbomFeed {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ZeekPassiveWire => "feed_a_zeek_passive_wire",
            Self::HostTelemetry => "feed_b_host_telemetry",
            Self::ActiveCtProbe => "feed_c_active_ct_probe",
            Self::PkiIdApi => "feed_d_pki_id_api",
            Self::CiCdAdapter => "feed_e_cicd_adapter",
        }
    }
}

/// Distinguishes tenant-controlled remediation from third-party vendor inquiries (ADR 0008 §4, ADR 0007 §10).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Ownership {
    YouControl,
    VendorManaged,
}

impl Ownership {
    pub fn label(self) -> &'static str {
        match self {
            Self::YouControl => "You Control",
            Self::VendorManaged => "Vendor Managed",
        }
    }
}

/// Determines whether secrecy/verifiability shelf life `X` enters the Mosca formula (ADR 0008 §4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssetCryptoClass {
    /// Key exchange, encrypted archives, wrapped DEKs -> `X + Y - Z`.
    Confidentiality,
    /// Code signing, firmware roots, 7+ yr WORM Merkle checkpoints -> `X + Y - Z`.
    LongLivedSignature,
    /// Short-lived TLS 1.3 leaf certs with zero post-handshake verification window -> `Y - Z`.
    EphemeralAuthCert,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MoscaBucket {
    ActNow,
    Plan,
    RoutineRenewal,
    Ephemeral,
}

impl MoscaBucket {
    pub fn label(self) -> &'static str {
        match self {
            Self::ActNow => "Act Now",
            Self::Plan => "Plan",
            Self::RoutineRenewal => "Routine Renewal",
            Self::Ephemeral => "Ephemeral",
        }
    }
}

/// Global regulatory mandate preset determining deadline `D` (ADR 0008 §4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RegulatoryMandate {
    UsEo14412Tls2030,
    UsEo14412Sig2031,
    UsEo14412Disallow2035,
    NsaCnsa2030,
    NsaCnsa2033,
    EuCirInventory2026,
    EuCirHighRisk2030,
    EuCirBroad2035,
    UkNcscDiscovery2028,
    UkNcscPriority2031,
    UkNcscComplete2035,
}

impl RegulatoryMandate {
    pub fn deadline_year(self) -> f64 {
        match self {
            Self::EuCirInventory2026 => 2026.0,
            Self::UkNcscDiscovery2028 => 2028.0,
            Self::UsEo14412Tls2030 | Self::NsaCnsa2030 | Self::EuCirHighRisk2030 => 2030.0,
            Self::UsEo14412Sig2031 | Self::UkNcscPriority2031 => 2031.0,
            Self::NsaCnsa2033 => 2033.0,
            Self::UsEo14412Disallow2035 | Self::EuCirBroad2035 | Self::UkNcscComplete2035 => 2035.0,
        }
    }
}

/// Computes nearest applicable regulatory deadline `D` across a tenant's active mandates.
pub fn nearest_deadline_year(mandates: &[RegulatoryMandate]) -> Option<f64> {
    mandates.iter().map(|m| m.deadline_year()).reduce(f64::min)
}

/// Dimensionally valid Mosca evaluation result (`X`, `Y`, `Z`, and `margin` all strictly in years).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MoscaScore {
    pub z_years: f64,
    pub margin_years: f64,
    pub formula: String,
    pub bucket: MoscaBucket,
}

/// Evaluates ADR 0008 §4 Mosca formula strictly in **years**:
/// - Confidentiality & Long-Lived Signatures: `margin = X + Y - Z`
/// - Ephemeral Auth-Only Certs: `margin = Y - Z` (`X` intentionally excluded!)
pub fn compute_mosca(
    class: AssetCryptoClass,
    x_shelf_life_years: f64,
    y_migration_years: f64,
    deadline_year_d: f64,
    t_now_year: f64,
    automated_acme_or_spire: bool,
) -> Result<MoscaScore, CbomError> {
    for (name, val) in [
        ("x_shelf_life_years", x_shelf_life_years),
        ("y_migration_years", y_migration_years),
        ("deadline_year_d", deadline_year_d),
        ("t_now_year", t_now_year),
    ] {
        if !val.is_finite() {
            return Err(CbomError::InvalidMoscaInput(format!(
                "{name} must be finite"
            )));
        }
    }
    if x_shelf_life_years < 0.0 || y_migration_years < 0.0 {
        return Err(CbomError::InvalidMoscaInput(
            "X and Y durations must be >= 0 years".to_string(),
        ));
    }

    let z_years = deadline_year_d - t_now_year;
    if !z_years.is_finite() {
        return Err(CbomError::InvalidMoscaInput(
            "Z = D - T_now overflowed f64".to_string(),
        ));
    }
    let (margin_years, formula) = match class {
        AssetCryptoClass::Confidentiality | AssetCryptoClass::LongLivedSignature => (
            x_shelf_life_years + y_migration_years - z_years,
            "X + Y - Z",
        ),
        AssetCryptoClass::EphemeralAuthCert => (y_migration_years - z_years, "Y - Z"),
    };
    if !margin_years.is_finite() {
        return Err(CbomError::InvalidMoscaInput(
            "Mosca margin overflowed f64".to_string(),
        ));
    }

    let bucket = if margin_years > 0.0 {
        MoscaBucket::ActNow
    } else if margin_years >= -2.0 {
        MoscaBucket::Plan
    } else if class == AssetCryptoClass::EphemeralAuthCert && automated_acme_or_spire {
        MoscaBucket::Ephemeral
    } else {
        MoscaBucket::RoutineRenewal
    };

    Ok(MoscaScore {
        z_years,
        margin_years,
        formula: formula.to_string(),
        bucket,
    })
}

/// Single cryptographic observation ingested from one of the 5 CBOM feeds.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CbomObservation {
    pub asset_id: String,
    pub name: String,
    pub source_feed: CbomFeed,
    pub sensor_tool: String,
    pub confidence_pct: u8,
    pub observed_at: String,
    pub algorithm: String,
    pub ownership: Ownership,
    pub crypto_class: AssetCryptoClass,
    pub is_quantum_safe: bool,
    pub automated_rotation: bool,
    pub x_shelf_life_years: f64,
    pub y_migration_years: f64,
    pub deadline_year_d: f64,
    #[serde(default)]
    pub claims_tls13_cert_expiry: bool,
    #[serde(default)]
    pub claims_fips_140_3_mode: bool,
    #[serde(default)]
    pub claims_key_share_kem: bool,
    #[serde(default)]
    pub kms_wrap_algorithm: Option<KmsWrapAlgorithm>,
    #[serde(default)]
    pub zeek_snaplen_bytes: Option<usize>,
    #[serde(default)]
    pub zeek_tcp_reassembly_enabled: Option<bool>,
}

/// Scored CBOM asset ready for CycloneDX 1.7 export and ADR 0007 progressive UI views.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScoredCbomAsset {
    pub observation: CbomObservation,
    pub mosca: MoscaScore,
    pub warnings: Vec<String>,
}

/// Summary partitioned strictly into `You Control` vs. `Vendor Managed` + Autopilot `% Quantum-Safe`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CbomSummary {
    pub total_assets: usize,
    pub priority_assets_excl_ephemeral: usize,
    pub quantum_safe_priority_assets: usize,
    pub quantum_safe_priority_pct: f64,
    pub you_control_count: usize,
    pub vendor_managed_count: usize,
    pub you_control_act_now: usize,
    pub vendor_managed_act_now: usize,
    pub ephemeral_hidden_count: usize,
}

/// Validates feed truthfulness (blocking the 3 retracted passive-wire overclaims from ADR 0008 §1),
/// checks KMS DEK wrapping policy, warns on Zeek snaplen truncation, and computes Mosca scores.
pub fn normalize_and_score(
    observations: &[CbomObservation],
    t_now_year: f64,
) -> Result<(Vec<ScoredCbomAsset>, CbomSummary), CbomError> {
    let mut scored = Vec::with_capacity(observations.len());

    for obs in observations {
        if obs.confidence_pct > 100 {
            return Err(CbomError::InvalidMoscaInput(format!(
                "asset `{}` confidence_pct {} exceeds 100",
                obs.asset_id, obs.confidence_pct
            )));
        }
        let tool_low = obs.sensor_tool.to_ascii_lowercase();

        // Guard 1: Suricata 8.0.8 cannot natively log TLS 1.3 / QUIC key_share NamedGroups.
        if tool_low.contains("suricata") && obs.claims_key_share_kem {
            return Err(CbomError::PassiveWireOverclaim(
                "Suricata 8.0.8 cannot natively log TLS 1.3/QUIC key_share NamedGroups; use Zeek v9.0.2+"
                    .to_string(),
            ));
        }
        // Guard 2: TLS 1.3 encrypts Certificate / CertificateVerify (RFC 8446 §4.4.2).
        if obs.source_feed == CbomFeed::ZeekPassiveWire && obs.claims_tls13_cert_expiry {
            return Err(CbomError::PassiveWireOverclaim(
                "TLS 1.3 certificates are encrypted on passive wire (RFC 8446 §4.4.2); use ACTIVE/CT or PKI/ID feed"
                    .to_string(),
            ));
        }
        // Guard 3: FIPS 140-3 module status is invisible on passive wire packets.
        if obs.source_feed == CbomFeed::ZeekPassiveWire && obs.claims_fips_140_3_mode {
            return Err(CbomError::PassiveWireOverclaim(
                "FIPS 140-3 module validation is invisible on passive wire packets; use HOST feed"
                    .to_string(),
            ));
        }
        // Guard 4: Prohibit RSA-OAEP BYOK/HYOK DEK wrapping (ADR 0008 §3.2).
        if let Some(wrap) = obs.kms_wrap_algorithm
            && wrap.validate_policy().is_err()
        {
            return Err(CbomError::ProhibitedKmsWrap(format!(
                "asset `{}` uses prohibited RSA-OAEP DEK wrapping; switch to AES-256 symmetric or ML-KEM",
                obs.asset_id
            )));
        }

        let mut warnings = Vec::new();
        if obs.source_feed == CbomFeed::ZeekPassiveWire {
            if let Some(snaplen) = obs.zeek_snaplen_bytes
                && snaplen <= STANDARD_TCP_MSS_BYTES
            {
                warnings.push(format!(
                    "Zeek snaplen {snaplen}B <= {STANDARD_TCP_MSS_BYTES}B MSS risks truncating {X25519_MLKEM768_SHARE_BYTES}B X25519MLKEM768 ClientHello"
                ));
            }
            if obs.zeek_tcp_reassembly_enabled == Some(false) {
                warnings.push(
                    "Zeek multi-segment TCP reassembly disabled; enable >1,460B MSS reassembly for X25519MLKEM768"
                        .to_string(),
                );
            }
        }
        if tool_low.contains("syft") && obs.source_feed == CbomFeed::CiCdAdapter {
            warnings.push(
                "Syft has 0 native CBOM support; pair with cdxgen or CBOMkit for crypto asset extraction"
                    .to_string(),
            );
        }

        let mosca = compute_mosca(
            obs.crypto_class,
            obs.x_shelf_life_years,
            obs.y_migration_years,
            obs.deadline_year_d,
            t_now_year,
            obs.automated_rotation,
        )?;
        scored.push(ScoredCbomAsset {
            observation: obs.clone(),
            mosca,
            warnings,
        });
    }

    let mut priority_total = 0usize;
    let mut priority_safe = 0usize;
    let mut you_control_count = 0usize;
    let mut vendor_managed_count = 0usize;
    let mut you_control_act_now = 0usize;
    let mut vendor_managed_act_now = 0usize;
    let mut ephemeral_hidden_count = 0usize;

    for item in &scored {
        match item.observation.ownership {
            Ownership::YouControl => {
                you_control_count += 1;
                if item.mosca.bucket == MoscaBucket::ActNow && !item.observation.is_quantum_safe {
                    you_control_act_now += 1;
                }
            }
            Ownership::VendorManaged => {
                vendor_managed_count += 1;
                if item.mosca.bucket == MoscaBucket::ActNow && !item.observation.is_quantum_safe {
                    vendor_managed_act_now += 1;
                }
            }
        }
        if item.mosca.bucket == MoscaBucket::Ephemeral {
            ephemeral_hidden_count += 1;
        } else {
            priority_total += 1;
            if item.observation.is_quantum_safe {
                priority_safe += 1;
            }
        }
    }

    let quantum_safe_priority_pct = if priority_total == 0 {
        100.0
    } else {
        (priority_safe as f64 / priority_total as f64) * 100.0
    };

    let summary = CbomSummary {
        total_assets: scored.len(),
        priority_assets_excl_ephemeral: priority_total,
        quantum_safe_priority_assets: priority_safe,
        quantum_safe_priority_pct,
        you_control_count,
        vendor_managed_count,
        you_control_act_now,
        vendor_managed_act_now,
        ephemeral_hidden_count,
    };

    Ok((scored, summary))
}

/// Exports normalized 5-feed CBOM records as a `CycloneDX 1.7` (`ECMA-424`) JSON document.
pub fn export_cyclonedx_1_7(
    tenant_id: &str,
    generated_at: &str,
    assets: &[ScoredCbomAsset],
) -> Value {
    let components: Vec<Value> = assets
        .iter()
        .map(|item| {
            let obs = &item.observation;
            let alg_up = obs.algorithm.to_ascii_uppercase();
            let is_symmetric_aead = alg_up.starts_with("AES-") || alg_up.starts_with("CHACHA20");
            let asset_type = match obs.crypto_class {
                AssetCryptoClass::EphemeralAuthCert => "certificate",
                AssetCryptoClass::LongLivedSignature => "algorithm",
                AssetCryptoClass::Confidentiality if is_symmetric_aead => "related-crypto-material",
                AssetCryptoClass::Confidentiality => "protocol",
            };
            let primitive = match obs.crypto_class {
                AssetCryptoClass::Confidentiality if is_symmetric_aead => "ae",
                AssetCryptoClass::Confidentiality => "kem",
                AssetCryptoClass::LongLivedSignature => "signature",
                AssetCryptoClass::EphemeralAuthCert => "pke",
            };
            json!({
                "type": "cryptographic-asset",
                "bom-ref": obs.asset_id,
                "name": obs.name,
                "cryptoProperties": {
                    "assetType": asset_type,
                    "algorithmProperties": {
                        "primitive": primitive,
                        "algorithmVariant": obs.algorithm,
                        "quantumSafe": obs.is_quantum_safe
                    }
                },
                "properties": [
                    {"name": "aegismesh:source_feed", "value": obs.source_feed.as_str()},
                    {"name": "aegismesh:sensor_tool", "value": obs.sensor_tool},
                    {"name": "aegismesh:confidence_pct", "value": obs.confidence_pct.to_string()},
                    {"name": "aegismesh:observed_at", "value": obs.observed_at},
                    {"name": "aegismesh:ownership", "value": obs.ownership.label()},
                    {"name": "aegismesh:mosca_formula", "value": item.mosca.formula},
                    {"name": "aegismesh:mosca_margin_years", "value": format!("{:.2}", item.mosca.margin_years)},
                    {"name": "aegismesh:mosca_bucket", "value": item.mosca.bucket.label()},
                ]
            })
        })
        .collect();

    json!({
        "$schema": "http://cyclonedx.org/schema/bom-1.7.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "version": 1,
        "metadata": {
            "timestamp": generated_at,
            "component": {
                "type": "application",
                "name": format!("aegismesh-cbom-{tenant_id}"),
                "version": "2.4.0"
            },
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "aegis-cbom",
                        "version": "0.1.0"
                    }
                ]
            }
        },
        "components": components
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_obs() -> CbomObservation {
        CbomObservation {
            asset_id: "tls-gateway-01".into(),
            name: "Edge TLS 1.3 gateway".into(),
            source_feed: CbomFeed::ZeekPassiveWire,
            sensor_tool: "zeek-9.0.2".into(),
            confidence_pct: 95,
            observed_at: "2026-12-05T19:00:00Z".into(),
            algorithm: "X25519".into(),
            ownership: Ownership::YouControl,
            crypto_class: AssetCryptoClass::Confidentiality,
            is_quantum_safe: false,
            automated_rotation: false,
            x_shelf_life_years: 7.0,
            y_migration_years: 2.0,
            deadline_year_d: 2030.0,
            claims_tls13_cert_expiry: false,
            claims_fips_140_3_mode: false,
            claims_key_share_kem: true,
            kms_wrap_algorithm: None,
            zeek_snaplen_bytes: Some(65_535),
            zeek_tcp_reassembly_enabled: Some(true),
        }
    }

    #[test]
    fn mosca_separates_confidentiality_from_ephemeral_auth_certs() {
        // Confidentiality at T_now=2026.9, D=2030.0 -> Z=3.1; X=7, Y=2 -> margin=+5.9 -> Act Now
        let conf = compute_mosca(
            AssetCryptoClass::Confidentiality,
            7.0,
            2.0,
            2030.0,
            2026.9,
            false,
        )
        .unwrap();
        assert_eq!(conf.formula, "X + Y - Z");
        assert_eq!(conf.bucket, MoscaBucket::ActNow);
        assert!(conf.margin_years > 5.0);

        // Same X=7 on automated 47d ephemeral TLS auth cert MUST exclude X -> Y-Z = 0.2 - 3.1 = -2.9 -> Ephemeral
        let eph = compute_mosca(
            AssetCryptoClass::EphemeralAuthCert,
            7.0,
            0.2,
            2030.0,
            2026.9,
            true,
        )
        .unwrap();
        assert_eq!(eph.formula, "Y - Z");
        assert_eq!(eph.bucket, MoscaBucket::Ephemeral);

        // Plan bucket boundary: -2.0 <= margin <= 0.0
        let plan = compute_mosca(
            AssetCryptoClass::LongLivedSignature,
            2.0,
            1.0,
            2031.0,
            2027.0,
            false,
        )
        .unwrap();
        assert_eq!(plan.margin_years, -1.0);
        assert_eq!(plan.bucket, MoscaBucket::Plan);

        // Nearest regulatory deadline helper
        assert_eq!(
            nearest_deadline_year(&[
                RegulatoryMandate::UsEo14412Disallow2035,
                RegulatoryMandate::UkNcscDiscovery2028,
                RegulatoryMandate::NsaCnsa2030,
            ]),
            Some(2028.0)
        );
    }

    #[test]
    fn rejects_three_retracted_passive_wire_overclaims_and_rsa_oaep_kms() {
        let mut suricata = sample_obs();
        suricata.sensor_tool = "suricata-8.0.8".into();
        assert!(matches!(
            normalize_and_score(&[suricata], 2026.9),
            Err(CbomError::PassiveWireOverclaim(_))
        ));

        let mut tls_cert = sample_obs();
        tls_cert.claims_tls13_cert_expiry = true;
        assert!(matches!(
            normalize_and_score(&[tls_cert], 2026.9),
            Err(CbomError::PassiveWireOverclaim(_))
        ));

        let mut fips_wire = sample_obs();
        fips_wire.claims_fips_140_3_mode = true;
        assert!(matches!(
            normalize_and_score(&[fips_wire], 2026.9),
            Err(CbomError::PassiveWireOverclaim(_))
        ));

        let mut rsa_kms = sample_obs();
        rsa_kms.source_feed = CbomFeed::PkiIdApi;
        rsa_kms.kms_wrap_algorithm = Some(KmsWrapAlgorithm::RsaOaep);
        assert!(matches!(
            normalize_and_score(&[rsa_kms], 2026.9),
            Err(CbomError::ProhibitedKmsWrap(_))
        ));
    }

    #[test]
    fn cyclonedx_export_zeek_snaplen_warning_and_ownership_split() {
        let mut o1 = sample_obs();
        o1.zeek_snaplen_bytes = Some(1460); // risks truncating 1,216 B X25519MLKEM768 ClientHello
        let mut o2 = sample_obs();
        o2.asset_id = "saas-idp".into();
        o2.ownership = Ownership::VendorManaged;
        o2.is_quantum_safe = true;
        o2.algorithm = "X25519MLKEM768".into();
        let mut o3 = sample_obs();
        o3.asset_id = "cert-47d".into();
        o3.source_feed = CbomFeed::ActiveCtProbe;
        o3.sensor_tool = "active-tls-probe".into();
        o3.crypto_class = AssetCryptoClass::EphemeralAuthCert;
        o3.automated_rotation = true;
        o3.y_migration_years = 0.1;

        let (scored, summary) = normalize_and_score(&[o1, o2, o3], 2026.9).unwrap();
        assert!(!scored[0].warnings.is_empty());
        assert_eq!(summary.ephemeral_hidden_count, 1);
        assert_eq!(summary.priority_assets_excl_ephemeral, 2);
        assert_eq!(summary.quantum_safe_priority_assets, 1);
        assert!((summary.quantum_safe_priority_pct - 50.0).abs() < 0.01);
        assert_eq!(summary.you_control_act_now, 1);
        assert_eq!(summary.vendor_managed_act_now, 0);

        let bom = export_cyclonedx_1_7("tenant-acme", "2026-12-05T19:00:00Z", &scored);
        assert_eq!(bom["bomFormat"], "CycloneDX");
        assert_eq!(bom["specVersion"], "1.7");
        assert_eq!(bom["components"].as_array().unwrap().len(), 3);

        // Edge cases: empty slice, negative duration, NaN / Inf rejected
        let (empty_scored, empty_sum) = normalize_and_score(&[], 2026.9).unwrap();
        assert!(empty_scored.is_empty());
        assert_eq!(empty_sum.quantum_safe_priority_pct, 100.0);
        assert!(
            compute_mosca(
                AssetCryptoClass::Confidentiality,
                -1.0,
                1.0,
                2030.0,
                2026.9,
                false
            )
            .is_err()
        );
        assert!(
            compute_mosca(
                AssetCryptoClass::Confidentiality,
                f64::NAN,
                1.0,
                2030.0,
                2026.9,
                false
            )
            .is_err()
        );
        assert!(
            compute_mosca(
                AssetCryptoClass::Confidentiality,
                f64::MAX,
                f64::MAX,
                2030.0,
                2026.9,
                false
            )
            .is_err()
        );
        let mut bad_conf = sample_obs();
        bad_conf.confidence_pct = 101;
        assert!(normalize_and_score(&[bad_conf], 2026.9).is_err());

        let mut sym = sample_obs();
        sym.source_feed = CbomFeed::PkiIdApi;
        sym.algorithm = "AES-256-GCM".into();
        sym.is_quantum_safe = true;
        let (sym_scored, _) = normalize_and_score(&[sym], 2026.9).unwrap();
        let sym_bom = export_cyclonedx_1_7("t", "2026-12-05T19:00:00Z", &sym_scored);
        assert_eq!(
            sym_bom["components"][0]["cryptoProperties"]["assetType"],
            "related-crypto-material"
        );
        assert_eq!(
            sym_bom["components"][0]["cryptoProperties"]["algorithmProperties"]["primitive"],
            "ae"
        );
    }
}
