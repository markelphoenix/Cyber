#![forbid(unsafe_code)]
//! Plug-and-play operator experience layer (ADR 0007 + ADR 0010 UX tie-ins).
//!
//! Covers:
//! - Immutable plain-English `ActionCard` contract + 1-click `< 2 s` Undo rollback
//! - 3-question business-preset onboarding wizard (auto-seeding Mosca `X`/`D`, BIPA, Kopia, NTS)
//! - Hard monthly cloud LLM spend-cap fallback ladder (never drops or auto-closes alerts)
//! - Mandatory 2-key `WebAuthn L3 (BE=0)` recovery guard
//! - Isolated MSP / 24/7 MDR 15-minute escalation hook (`Storm-0940` protection)
//! - Three progressive UI views (`Autopilot`, `GuidedOperator`, `SecOpsPower`) over one engine

use aegis_autonomy::{AutonomyError, PolicyAutonomyController, RollbackRecord};
use aegis_cbom::CbomSummary;
use aegis_core::{Digest, DigestAlgorithm, WebAuthnAssertion, WebAuthnVerifierPolicy};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Protocol acronyms strictly prohibited in `Autopilot View` text (ADR 0007 §2).
pub const AUTOPILOT_FORBIDDEN_ACRONYMS: &[&str] = &[
    "OCSF", "WIMSE", "SPIFFE", "CEL", "JA4", "CAEP", "RFC 9162", "JCS", "AR4SI", "OID",
];

#[derive(Debug, Error, Clone, PartialEq)]
pub enum UxError {
    #[error("Undo requires a non-empty plain-English reason for the audit trail")]
    MissingUndoReason,
    #[error("Undo requires a valid hardware-bound WebAuthn L3 (BE=0, BS=0, UV=true) assertion")]
    WebAuthnRequired,
    #[error("Autopilot text contains forbidden jargon acronym `{0}`")]
    AutopilotJargonLeak(&'static str),
    #[error(
        "cannot enable strict BE=0 admin lock without >= 2 independent recovery roots (found {0})"
    )]
    InsufficientRecoveryRoots(usize),
    #[error("invalid LLM spend cap or spend value: {0}")]
    InvalidSpendInput(&'static str),
    #[error("MSP/MDR partner isolation rule violated: {0}")]
    UnsafePartnerIsolation(&'static str),
    #[error("rollback error: {0}")]
    Rollback(#[from] AutonomyError),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecommendedAction {
    pub label: String,
    pub requires_webauthn_be0: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UndoActionSpec {
    pub label: String,
    pub target_state: String,
    pub rollback_sla_ms: u64,
    pub default_exception_ttl_hours: u32,
    pub requires_reason: bool,
    pub requires_webauthn_be0: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EscalationSpec {
    pub mdr_auto_escalate_after_minutes: u32,
    pub partner_connector_id: String,
}

/// Exact `ActionCard` JSON contract from ADR 0007 §5.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionCard {
    pub card_id: String,
    pub severity: String,
    pub status: String,
    pub headline: String,
    pub plain_summary: String,
    pub recommended_action: RecommendedAction,
    pub undo_action: UndoActionSpec,
    pub escalation: EscalationSpec,
    pub underlying_ocsf_uids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopedException {
    pub exception_id: String,
    pub card_id: String,
    pub rule_id: String,
    pub created_at_s: i64,
    pub expires_at_s: i64,
    pub reason: String,
    pub approved_by: String,
    pub silently_suppressed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UndoAuditReceipt {
    pub card_id: String,
    pub rollback: RollbackRecord,
    pub exception: ScopedException,
    pub audit_digest: Digest,
}

/// Verifies plain-English `Autopilot` text omits technical protocol acronyms.
pub fn lint_autopilot_vocabulary(text: &str) -> Result<(), UxError> {
    let upper = text.to_ascii_uppercase();
    for acronym in AUTOPILOT_FORBIDDEN_ACRONYMS {
        let needle = acronym.to_ascii_uppercase();
        if contains_word_or_phrase(&upper, &needle) {
            return Err(UxError::AutopilotJargonLeak(acronym));
        }
    }
    Ok(())
}

fn contains_word_or_phrase(haystack: &str, needle: &str) -> bool {
    let bytes = haystack.as_bytes();
    let mut start = 0;
    while let Some(pos) = haystack[start..].find(needle) {
        let abs = start + pos;
        let left_ok = abs == 0 || !bytes[abs - 1].is_ascii_alphanumeric();
        let right_idx = abs + needle.len();
        let right_ok = right_idx >= bytes.len() || !bytes[right_idx].is_ascii_alphanumeric();
        if left_ok && right_ok {
            return true;
        }
        let step = haystack[abs..].chars().next().map_or(1, char::len_utf8);
        start = abs + step;
    }
    false
}

/// Executes 1-click `< 2 s` `"Oops / Undo"` rollback without ever silently suppressing the alert.
///
/// When `card.undo_action.requires_webauthn_be0` is `true`, both `webauthn_assertion` AND
/// `webauthn_policy` MUST be supplied and pass cryptographic ES256/Ed25519 verification (fail-closed).
pub fn execute_one_click_undo(
    card: &ActionCard,
    controller: &mut PolicyAutonomyController,
    operator_reason: &str,
    webauthn_assertion: Option<&WebAuthnAssertion>,
    webauthn_policy: Option<&WebAuthnVerifierPolicy>,
    now_epoch_s: i64,
) -> Result<UndoAuditReceipt, UxError> {
    let mut staged = webauthn_policy.cloned();
    execute_one_click_undo_inner(
        card,
        controller,
        operator_reason,
        webauthn_assertion,
        staged.as_mut(),
        false,
        now_epoch_s,
    )
}

/// Executes 1-click `< 2 s` `"Oops / Undo"` rollback while also enforcing W3C WebAuthn Level 3
/// §7.2 monotonic anti-cloning `signCount` progression on `webauthn_policy`.
///
/// Counter updates are staged and committed to `webauthn_policy` **only** after the rollback
/// transition succeeds, so a failed rollback (e.g. rule already in `SIMULATE`) does not consume
/// the operator's `signCount`.
pub fn execute_one_click_undo_monotonic(
    card: &ActionCard,
    controller: &mut PolicyAutonomyController,
    operator_reason: &str,
    webauthn_assertion: Option<&WebAuthnAssertion>,
    webauthn_policy: Option<&mut WebAuthnVerifierPolicy>,
    now_epoch_s: i64,
) -> Result<UndoAuditReceipt, UxError> {
    execute_one_click_undo_inner(
        card,
        controller,
        operator_reason,
        webauthn_assertion,
        webauthn_policy,
        true,
        now_epoch_s,
    )
}

fn execute_one_click_undo_inner(
    card: &ActionCard,
    controller: &mut PolicyAutonomyController,
    operator_reason: &str,
    webauthn_assertion: Option<&WebAuthnAssertion>,
    webauthn_policy: Option<&mut WebAuthnVerifierPolicy>,
    enforce_monotonic: bool,
    now_epoch_s: i64,
) -> Result<UndoAuditReceipt, UxError> {
    if card.undo_action.requires_reason && operator_reason.trim().is_empty() {
        return Err(UxError::MissingUndoReason);
    }
    if card.undo_action.target_state != "SIMULATE" {
        return Err(UxError::Rollback(AutonomyError::InvalidTransition {
            from: controller.state,
            to: aegis_autonomy::AutonomyState::Rollback,
        }));
    }
    let expected_hash = Digest::compute(
        DigestAlgorithm::Sha256,
        format!("undo:{}:{}", card.card_id, controller.rule_id).as_bytes(),
    );
    let mut staged_policy: Option<WebAuthnVerifierPolicy> = None;
    let approver = if card.undo_action.requires_webauthn_be0 {
        let (Some(assertion), Some(policy)) = (webauthn_assertion, webauthn_policy.as_deref())
        else {
            return Err(UxError::WebAuthnRequired);
        };
        if enforce_monotonic {
            let mut candidate = policy.clone();
            if candidate
                .verify_assertion_monotonic(assertion, &expected_hash)
                .is_err()
            {
                return Err(UxError::WebAuthnRequired);
            }
            staged_policy = Some(candidate);
        } else if assertion
            .verify_with_policy(&expected_hash, policy)
            .is_err()
        {
            return Err(UxError::WebAuthnRequired);
        }
        assertion.approver_id.trim().to_string()
    } else {
        webauthn_assertion
            .map(|a| a.approver_id.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "operator-session".to_string())
    };

    let rollback = controller.force_operator_rollback(format!(
        "undo card {}: {}",
        card.card_id,
        operator_reason.trim()
    ))?;
    if let (Some(target_policy), Some(updated)) = (webauthn_policy, staged_policy) {
        *target_policy = updated;
    }
    let ttl_s = i64::from(card.undo_action.default_exception_ttl_hours) * 3_600;
    let exception = ScopedException {
        exception_id: format!("exc-{}-{}", card.card_id, now_epoch_s),
        card_id: card.card_id.clone(),
        rule_id: controller.rule_id.clone(),
        created_at_s: now_epoch_s,
        expires_at_s: now_epoch_s.saturating_add(ttl_s),
        reason: operator_reason.trim().to_string(),
        approved_by: approver,
        silently_suppressed: false, // Hard invariant: Undo logs & scopes, never silently drops!
    };
    let audit_digest = Digest::compute(
        DigestAlgorithm::Sha256,
        format!(
            "{}:{}:{}:{}",
            exception.exception_id,
            rollback.previous_bundle_digest,
            exception.approved_by,
            exception.reason
        )
        .as_bytes(),
    );

    Ok(UndoAuditReceipt {
        card_id: card.card_id.clone(),
        rollback,
        exception,
        audit_digest,
    })
}

/// Question 1 of the 3-question Day-0 onboarding wizard (ADR 0007 §3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IndustryPreset {
    RemoteAgencyBaseline,
    SaasStartup,
    HealthcareClinic,
    ManufacturingOt,
    PublicIssuerEuRegulated,
}

/// Question 2 of the 3-question Day-0 onboarding wizard.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CloudStack {
    Microsoft365,
    GoogleWorkspace,
    HybridM365AndGoogle,
}

/// Question 3 of the 3-question Day-0 onboarding wizard.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AutomationComfort {
    ObserveOnly,
    SafeAutopilot,
    Strict,
}

/// Versioned preset bundle auto-seeded from ONLY the 3 plain-language questions (zero extra PQC/ADR 0010 prompts).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TenantPresetBundle {
    pub bundle_version: String,
    pub preset_name: String,
    pub cloud_stack: CloudStack,
    pub automation: AutomationComfort,
    pub default_monthly_llm_cap_usd: f64,
    pub block_device_code_flow: bool,
    pub native_av_coexistence: bool,
    pub strict_vrl_phi_tokenization: bool,
    pub purdue_l0_l2_passive_lock: bool,
    pub require_dual_party_quorum: bool,
    pub bipa_max_retention_days: u32,
    pub kopia_extend_object_locks: bool,
    pub nts_max_skew_ms: u32,
    pub mosca_default_x_years: f64,
    pub mosca_default_deadline_year: f64,
    pub reporting_clocks: Vec<String>,
    pub compliance_tags: Vec<String>,
}

/// Compiles the 3-question wizard answers into an inspectable preset bundle (ADR 0007 §3).
pub fn run_three_question_wizard(
    industry: IndustryPreset,
    cloud_stack: CloudStack,
    automation: AutomationComfort,
) -> TenantPresetBundle {
    let (preset_name, llm_cap, phi_tok, dual_quorum, mosca_x, mosca_d, clocks, tags) =
        match industry {
            IndustryPreset::RemoteAgencyBaseline => (
                "Remote Agency / Baseline",
                25.0,
                false,
                false,
                3.0,
                2035.0,
                vec![],
                vec!["Cyber Insurance Baseline".to_string()],
            ),
            IndustryPreset::SaasStartup => (
                "SaaS Startup",
                75.0,
                false,
                false,
                5.0,
                2035.0,
                vec![],
                vec!["SOC 2".to_string(), "ISO/IEC 27001:2022".to_string()],
            ),
            IndustryPreset::HealthcareClinic => (
                "Healthcare / Clinic",
                100.0,
                true,
                false,
                7.0,
                2035.0,
                vec!["HIPAA Breach Notification".to_string()],
                vec!["HIPAA Privacy Final Rule (Jul 19, 2027)".to_string()],
            ),
            IndustryPreset::ManufacturingOt => (
                "Manufacturing / OT",
                150.0,
                false,
                true,
                10.0,
                2030.0,
                vec!["NIS2 24h/72h".to_string()],
                vec!["IEC 62443".to_string(), "NIS2".to_string()],
            ),
            IndustryPreset::PublicIssuerEuRegulated => (
                "Public Issuer / EU Regulated",
                250.0,
                true,
                true,
                7.0,
                2030.0,
                vec![
                    "ENISA SRP 24h early warning".to_string(),
                    "ENISA SRP 72h notification".to_string(),
                    "SEC 8-K Item 1.05 (4 business days)".to_string(),
                ],
                vec![
                    "EU CRA".to_string(),
                    "DORA".to_string(),
                    "NIS2".to_string(),
                    "SEC 8-K Item 1.05".to_string(),
                    "EU CIR".to_string(),
                ],
            ),
        };

    TenantPresetBundle {
        bundle_version: "2.4.0".to_string(),
        preset_name: preset_name.to_string(),
        cloud_stack,
        automation,
        default_monthly_llm_cap_usd: llm_cap,
        block_device_code_flow: true,
        native_av_coexistence: true,
        strict_vrl_phi_tokenization: phi_tok,
        // Structural non-overridable guard: Purdue L0-L2 stays hard-locked passive on every preset.
        purdue_l0_l2_passive_lock: true,
        require_dual_party_quorum: dual_quorum || automation == AutomationComfort::Strict,
        bipa_max_retention_days: 1_095,
        kopia_extend_object_locks: true,
        nts_max_skew_ms: 100,
        mosca_default_x_years: mosca_x,
        mosca_default_deadline_year: mosca_d,
        reporting_clocks: clocks,
        compliance_tags: tags,
    }
}

/// Deterministic monthly cloud LLM spend-cap fallback ladder (ADR 0007 §9).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LlmRoutingTier {
    /// `< 80%` spend: 90% fast (`Haiku/Luna`) + 10% strong (`Sonnet/Sol`) with 1h prompt cache.
    FullCascade,
    /// `80%..100%` spend: alert admin, keep cascade running.
    WarningThresholdCascade,
    /// `>= 100%` soft step 1 (burst grace / strong model disabled): fast model only (`Haiku/Luna`).
    FastModelOnly,
    /// `>= 100%` hard cap: Tier-A deterministic rules only; queue un-triaged `CRITICAL` to Action Card / MDR.
    TierADeterministicOnly,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SpendCapDecision {
    pub utilization_pct: f64,
    pub tier: LlmRoutingTier,
    pub alert_admin: bool,
    pub queue_critical_to_mdr: bool,
    /// Hard invariant: spend cap degradation NEVER drops or silently auto-closes alerts.
    pub drops_or_closes_alerts: bool,
}

pub fn evaluate_llm_spend_cap(
    monthly_cap_usd: f64,
    spent_usd: f64,
    fast_model_grace_remaining_usd: f64,
) -> Result<SpendCapDecision, UxError> {
    if !monthly_cap_usd.is_finite() || monthly_cap_usd <= 0.0 {
        return Err(UxError::InvalidSpendInput("monthly_cap_usd must be > 0"));
    }
    if !spent_usd.is_finite() || spent_usd < 0.0 {
        return Err(UxError::InvalidSpendInput("spent_usd must be >= 0"));
    }
    if !fast_model_grace_remaining_usd.is_finite() || fast_model_grace_remaining_usd < 0.0 {
        return Err(UxError::InvalidSpendInput(
            "fast_model_grace_remaining_usd must be >= 0",
        ));
    }
    let utilization_pct = (spent_usd / monthly_cap_usd) * 100.0;
    if !utilization_pct.is_finite() {
        return Err(UxError::InvalidSpendInput("utilization_pct overflowed f64"));
    }
    // Use exact integer ratio 5*spent < 4*cap when finite so values like (3.0, 2.4) hit 80% cleanly
    // instead of missing due to binary rounding (`3.0 * 0.80 == 2.4000000000000004`).
    let below_80_pct = {
        let lhs = spent_usd * 5.0;
        let rhs = monthly_cap_usd * 4.0;
        if lhs.is_finite() && rhs.is_finite() {
            lhs < rhs
        } else {
            (spent_usd / monthly_cap_usd) < 0.80
        }
    };
    let (tier, alert_admin, queue_critical_to_mdr) = if below_80_pct {
        (LlmRoutingTier::FullCascade, false, false)
    } else if spent_usd < monthly_cap_usd {
        (LlmRoutingTier::WarningThresholdCascade, true, false)
    } else if fast_model_grace_remaining_usd > 0.0 {
        (LlmRoutingTier::FastModelOnly, true, false)
    } else {
        (LlmRoutingTier::TierADeterministicOnly, true, true)
    };
    Ok(SpendCapDecision {
        utilization_pct,
        tier,
        alert_admin,
        queue_critical_to_mdr,
        drops_or_closes_alerts: false,
    })
}

/// Mandatory 2-key recovery check before enabling strict `BE=0` admin locks (ADR 0007 §8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecoveryRootKind {
    PrimaryHardwarePasskey,
    OfflineBackupHardwareKey,
    DeputyAdminCoOwner { hold_hours: u8 },
}

pub fn verify_two_key_recovery_ready(roots: &[RecoveryRootKind]) -> Result<(), UxError> {
    let has_primary = roots
        .iter()
        .any(|r| matches!(r, RecoveryRootKind::PrimaryHardwarePasskey));
    let has_independent_backup = roots.iter().any(|r| match r {
        RecoveryRootKind::OfflineBackupHardwareKey => true,
        RecoveryRootKind::DeputyAdminCoOwner { hold_hours } => (24..=72).contains(hold_hours),
        RecoveryRootKind::PrimaryHardwarePasskey => false,
    });
    if roots.len() < 2 || !has_primary || !has_independent_backup {
        return Err(UxError::InsufficientRecoveryRoots(roots.len()));
    }
    Ok(())
}

/// Co-managed MSP / 24/7 MDR escalation adapter enforcing `Storm-0940` isolation (ADR 0007 §6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MdrPartnerConfig {
    pub partner_connector_id: String,
    pub dedicated_per_tenant_app_registration: bool,
    pub time_bound_gdap_enabled: bool,
    pub separates_triage_from_tenant_delete: bool,
    pub hardware_bound_partner_mfa: bool,
    pub auto_escalate_minutes: u32,
    pub active: bool,
}

impl MdrPartnerConfig {
    pub fn validate_isolation(&self) -> Result<(), UxError> {
        if !self.dedicated_per_tenant_app_registration {
            return Err(UxError::UnsafePartnerIsolation(
                "shared multi-tenant god-keys forbidden; require dedicated per-tenant app registration",
            ));
        }
        if !self.time_bound_gdap_enabled {
            return Err(UxError::UnsafePartnerIsolation(
                "require time-bound GDAP least-privilege scopes",
            ));
        }
        if !self.separates_triage_from_tenant_delete {
            return Err(UxError::UnsafePartnerIsolation(
                "triage_and_contain must be separated from tenant_delete and kms_export",
            ));
        }
        if !self.hardware_bound_partner_mfa {
            return Err(UxError::UnsafePartnerIsolation(
                "partner principal requires hardware-bound MFA",
            ));
        }
        Ok(())
    }

    pub fn should_escalate_orphan_critical(&self, unacked_minutes: u32) -> bool {
        self.active && unacked_minutes >= self.auto_escalate_minutes
    }

    pub fn revoke_instant(&mut self) {
        self.active = false;
    }
}

/// Three progressive disclosure UI tiers sharing the exact same engine state (ADR 0007 §2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProgressiveView {
    Autopilot,
    GuidedOperator,
    SecOpsPower,
}

/// Renders the PQC & ADR 0010 Boxes 1-5 dashboard summary in the requested progressive vocabulary.
pub fn render_progressive_status(
    view: ProgressiveView,
    cbom: &CbomSummary,
    kopia_locks_extended: bool,
    drifted_hosts_gt_100ms: usize,
    profile_c_tee_verified: Option<bool>,
) -> Result<String, UxError> {
    let text = match view {
        ProgressiveView::Autopilot => {
            let backup = if kopia_locks_extended {
                "Off-Site Ransomware Backup Protected"
            } else {
                "Action Needed: Turn on off-site backup lock protection"
            };
            let clock = match drifted_hosts_gt_100ms {
                0 => String::new(),
                1 => " | 1 laptop has a drifted clock — click to fix".to_string(),
                n => format!(" | {n} laptops have drifted clocks — click to fix"),
            };
            let tee = match profile_c_tee_verified {
                Some(true) => " | Private AI Enclave Verified",
                Some(false) => " | Private AI Enclave Check Needed",
                None => "",
            };
            format!(
                "Quantum-Safe Priority Data: {:.0}% | {backup}{clock}{tee}",
                cbom.quantum_safe_priority_pct
            )
        }
        ProgressiveView::GuidedOperator => format!(
            "PQC Queue — You Control: {} ({} Act Now) | Vendor Managed: {} ({} Act Now) | Ephemeral certs hidden: {} | Kopia extend-object-locks: {} | Hosts >100ms skew: {}",
            cbom.you_control_count,
            cbom.you_control_act_now,
            cbom.vendor_managed_count,
            cbom.vendor_managed_act_now,
            cbom.ephemeral_hidden_count,
            kopia_locks_extended,
            drifted_hosts_gt_100ms
        ),
        ProgressiveView::SecOpsPower => {
            let tee = match profile_c_tee_verified {
                Some(true) => "verified",
                Some(false) => "unverified",
                None => "disabled",
            };
            format!(
                "CycloneDX 1.7 CBOM total={} priority={} safe={:.2}% (OCSF v1.9.0 / RFC 9162 Merkle / SPIFFE+WIMSE / NTS <=100ms drifted={}) kopia_extend_locks={} tee={tee}",
                cbom.total_assets,
                cbom.priority_assets_excl_ephemeral,
                cbom.quantum_safe_priority_pct,
                drifted_hosts_gt_100ms,
                kopia_locks_extended,
            )
        }
    };

    if view == ProgressiveView::Autopilot {
        lint_autopilot_vocabulary(&text)?;
    }
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aegis_autonomy::{
        AutonomyState, Gate1Evidence, Gate2Evidence, Gate3Evidence, ReplayMetrics,
    };
    use aegis_core::AssetRing;

    fn sample_card() -> ActionCard {
        ActionCard {
            card_id: "card-2026-12-05-0184".into(),
            severity: "HIGH".into(),
            status: "CONTAINED_REVERSIBLE".into(),
            headline: "Blocked an unusual sign-in and file export for Alex Rivera".into(),
            plain_summary: "Alex's account signed in from an unrecognized device 4,200 miles away. Access was paused automatically.".into(),
            recommended_action: RecommendedAction {
                label: "Keep blocked & send password reset".into(),
                requires_webauthn_be0: true,
            },
            undo_action: UndoActionSpec {
                label: "Oops — this was Alex traveling (restore access)".into(),
                target_state: "SIMULATE".into(),
                rollback_sla_ms: 2000,
                default_exception_ttl_hours: 24,
                requires_reason: true,
                requires_webauthn_be0: true,
            },
            escalation: EscalationSpec {
                mdr_auto_escalate_after_minutes: 15,
                partner_connector_id: "mdr-partner-primary".into(),
            },
            underlying_ocsf_uids: vec!["ocsf-3002-9f81c2".into()],
        }
    }

    #[test]
    fn action_card_one_click_undo_rolls_back_under_2s_with_audit_exception() {
        let card = sample_card();
        lint_autopilot_vocabulary(&card.headline).unwrap();
        lint_autopilot_vocabulary(&card.plain_summary).unwrap();

        let mut ctrl = PolicyAutonomyController::new(
            "rule-travel-01",
            AssetRing::Corp,
            None,
            Digest::compute(DigestAlgorithm::Sha256, b"new"),
            Digest::compute(DigestAlgorithm::Sha256, b"old"),
        );
        ctrl.promote_g1(&Gate1Evidence {
            schema_and_signature_valid: true,
            live_baseline_hours: 24,
            ocsf_24h_replay_coverage_pct: 100.0,
        })
        .unwrap();
        ctrl.promote_g2(&Gate2Evidence {
            replay: ReplayMetrics {
                total_events_in_window: 1000,
                matched_events: 0,
                benign_matched_events: 0,
                unique_assets: 0,
                est_fp_rate: 0.0,
                cpu_cost_us_per_event: 0.1,
                blast_radius_diff: 0,
            },
            smb_safe_autopilot: true,
            approved: true,
        })
        .unwrap();
        ctrl.promote_g3(&Gate3Evidence {
            soak_hours: 24,
            is_emergency_cisa_kev: false,
            app_error_rate_delta: 0.0,
            fix_and_prove_blocked: None,
        })
        .unwrap();
        let mut ctrl_b = ctrl.clone();
        ctrl_b.rule_id = "rule-travel-02".into();
        let mut ctrl_c = ctrl.clone();
        ctrl_c.rule_id = "rule-travel-03".into();

        // Missing reason rejected
        assert_eq!(
            execute_one_click_undo(&card, &mut ctrl, "  ", None, None, 1000),
            Err(UxError::MissingUndoReason)
        );
        // Missing WebAuthn BE=0 rejected
        assert_eq!(
            execute_one_click_undo(&card, &mut ctrl, "Verified travel", None, None, 1000),
            Err(UxError::WebAuthnRequired)
        );

        let hash = Digest::compute(
            DigestAlgorithm::Sha256,
            b"undo:card-2026-12-05-0184:rule-travel-01",
        );
        let sk = p256::ecdsa::SigningKey::from_bytes(&[0x31u8; 32].into()).unwrap();
        let mut policy =
            WebAuthnVerifierPolicy::new("console.acme.internal", "https://console.acme.internal");
        policy.enroll(
            "admin@acme.internal",
            aegis_core::WebAuthnPublicKey::from_p256_verifying_key(sk.verifying_key(), None),
        );
        let assertion = WebAuthnAssertion::sign_es256(
            "admin@acme.internal",
            "tenant-acme",
            "console.acme.internal",
            "https://console.acme.internal",
            hash,
            aegis_core::WEBAUTHN_FLAGS_L3_HARDWARE,
            1,
            None,
            &sk,
        );
        // Missing policy fails closed even with signed assertion
        assert_eq!(
            execute_one_click_undo(
                &card,
                &mut ctrl,
                "Verified travel",
                Some(&assertion),
                None,
                1000
            ),
            Err(UxError::WebAuthnRequired)
        );
        // Tampered signature rejected
        let mut tampered = assertion.clone();
        tampered.signature_b64 = "QUFBQUFBQUFBQUFBQUFBQQ==".into();
        assert_eq!(
            execute_one_click_undo(
                &card,
                &mut ctrl,
                "Verified travel",
                Some(&tampered),
                Some(&policy),
                1000
            ),
            Err(UxError::WebAuthnRequired)
        );
        let receipt = execute_one_click_undo(
            &card,
            &mut ctrl,
            "Verified travel",
            Some(&assertion),
            Some(&policy),
            1000,
        )
        .unwrap();
        assert!(receipt.rollback.within_sla);
        assert_eq!(ctrl.state, AutonomyState::Simulate);
        assert!(!receipt.exception.silently_suppressed);
        assert_eq!(receipt.exception.expires_at_s, 1000 + 24 * 3600);

        // Monotonic undo helper must NOT consume signCount when rollback transition fails (already Simulate).
        let pk = aegis_core::WebAuthnPublicKey::from_p256_verifying_key(sk.verifying_key(), None);
        let cred_key = pk.counter_key();
        let a_5 = WebAuthnAssertion::sign_es256(
            "admin@acme.internal",
            "tenant-acme",
            "console.acme.internal",
            "https://console.acme.internal",
            Digest::compute(
                DigestAlgorithm::Sha256,
                b"undo:card-2026-12-05-0184:rule-travel-01",
            ),
            aegis_core::WEBAUTHN_FLAGS_L3_HARDWARE,
            5,
            None,
            &sk,
        );
        assert!(matches!(
            execute_one_click_undo_monotonic(
                &card,
                &mut ctrl,
                "Already simulated",
                Some(&a_5),
                Some(&mut policy),
                1001
            ),
            Err(UxError::Rollback(_))
        ));
        assert_eq!(policy.stored_sign_count(&cred_key), 0);

        // Once in Enforce, signCount = 5 succeeds and replay/regression on another rule is blocked.
        let a_b5 = WebAuthnAssertion::sign_es256(
            "admin@acme.internal",
            "tenant-acme",
            "console.acme.internal",
            "https://console.acme.internal",
            Digest::compute(
                DigestAlgorithm::Sha256,
                b"undo:card-2026-12-05-0184:rule-travel-02",
            ),
            aegis_core::WEBAUTHN_FLAGS_L3_HARDWARE,
            5,
            None,
            &sk,
        );
        execute_one_click_undo_monotonic(
            &card,
            &mut ctrl_b,
            "Verified travel B",
            Some(&a_b5),
            Some(&mut policy),
            1002,
        )
        .expect("monotonic 0 -> 5 succeeds");
        assert_eq!(policy.stored_sign_count(&cred_key), 5);

        for stale_count in [5u32, 4, 0] {
            let stale = WebAuthnAssertion::sign_es256(
                "admin@acme.internal",
                "tenant-acme",
                "console.acme.internal",
                "https://console.acme.internal",
                Digest::compute(
                    DigestAlgorithm::Sha256,
                    b"undo:card-2026-12-05-0184:rule-travel-03",
                ),
                aegis_core::WEBAUTHN_FLAGS_L3_HARDWARE,
                stale_count,
                None,
                &sk,
            );
            assert_eq!(
                execute_one_click_undo_monotonic(
                    &card,
                    &mut ctrl_c,
                    "Stale counter",
                    Some(&stale),
                    Some(&mut policy),
                    1003
                ),
                Err(UxError::WebAuthnRequired)
            );
        }
        assert_eq!(ctrl_c.state, AutonomyState::Enforce);
    }

    #[test]
    fn wizard_spend_cap_ladder_two_key_recovery_and_progressive_views() {
        let clinic = run_three_question_wizard(
            IndustryPreset::HealthcareClinic,
            CloudStack::Microsoft365,
            AutomationComfort::SafeAutopilot,
        );
        assert!(clinic.strict_vrl_phi_tokenization);
        assert_eq!(clinic.mosca_default_x_years, 7.0);
        assert_eq!(clinic.bipa_max_retention_days, 1095);
        assert!(clinic.kopia_extend_object_locks);

        // Spend cap ladder
        assert_eq!(
            evaluate_llm_spend_cap(25.0, 10.0, 0.0).unwrap().tier,
            LlmRoutingTier::FullCascade
        );
        assert_eq!(
            evaluate_llm_spend_cap(25.0, 20.0, 0.0).unwrap().tier,
            LlmRoutingTier::WarningThresholdCascade
        );
        // Binary float boundary regression: 3.0 * 0.80 == 2.4000000000000004 must still hit 80% warning!
        assert_eq!(
            evaluate_llm_spend_cap(3.0, 2.4, 0.0).unwrap().tier,
            LlmRoutingTier::WarningThresholdCascade
        );
        assert!(evaluate_llm_spend_cap(1e-308, 1e308, 0.0).is_err());
        assert_eq!(
            evaluate_llm_spend_cap(25.0, 25.0, 5.0).unwrap().tier,
            LlmRoutingTier::FastModelOnly
        );
        let hard = evaluate_llm_spend_cap(25.0, 25.0, 0.0).unwrap();
        assert_eq!(hard.tier, LlmRoutingTier::TierADeterministicOnly);
        assert!(hard.queue_critical_to_mdr);
        assert!(!hard.drops_or_closes_alerts);

        // 2-key recovery
        assert!(
            verify_two_key_recovery_ready(&[RecoveryRootKind::PrimaryHardwarePasskey]).is_err()
        );
        assert!(
            verify_two_key_recovery_ready(&[
                RecoveryRootKind::PrimaryHardwarePasskey,
                RecoveryRootKind::OfflineBackupHardwareKey
            ])
            .is_ok()
        );

        // Autopilot jargon guard rejects raw acronyms
        assert!(lint_autopilot_vocabulary("Matched OCSF 3002 via CEL").is_err());

        let summary = CbomSummary {
            total_assets: 5,
            priority_assets_excl_ephemeral: 4,
            quantum_safe_priority_assets: 3,
            quantum_safe_priority_pct: 75.0,
            you_control_count: 3,
            vendor_managed_count: 2,
            you_control_act_now: 1,
            vendor_managed_act_now: 0,
            ephemeral_hidden_count: 1,
        };
        let ap = render_progressive_status(ProgressiveView::Autopilot, &summary, true, 0, None)
            .expect("autopilot clean");
        assert!(ap.contains("75%"));
        assert!(!ap.contains("OCSF"));
        let ap_one = render_progressive_status(ProgressiveView::Autopilot, &summary, true, 1, None)
            .expect("autopilot clean");
        assert!(ap_one.contains("1 laptop has a drifted clock"));

        let secops_verified =
            render_progressive_status(ProgressiveView::SecOpsPower, &summary, true, 0, Some(true))
                .expect("secops verified");
        assert!(secops_verified.ends_with(" tee=verified"));
        assert!(!secops_verified.contains("Some("));

        let secops_unverified =
            render_progressive_status(ProgressiveView::SecOpsPower, &summary, true, 0, Some(false))
                .expect("secops unverified");
        assert!(secops_unverified.ends_with(" tee=unverified"));
        assert!(!secops_unverified.contains("Some("));

        let secops_disabled =
            render_progressive_status(ProgressiveView::SecOpsPower, &summary, true, 0, None)
                .expect("secops disabled");
        assert!(secops_disabled.ends_with(" tee=disabled"));
        assert!(!secops_disabled.contains("None"));

        let mut mdr = MdrPartnerConfig {
            partner_connector_id: "mdr-1".into(),
            dedicated_per_tenant_app_registration: true,
            time_bound_gdap_enabled: true,
            separates_triage_from_tenant_delete: true,
            hardware_bound_partner_mfa: true,
            auto_escalate_minutes: 15,
            active: true,
        };
        mdr.validate_isolation().unwrap();
        assert!(mdr.should_escalate_orphan_critical(15));
        mdr.revoke_instant();
        assert!(!mdr.should_escalate_orphan_critical(30));
    }
}
