#![forbid(unsafe_code)]
//! Progressive autonomy state machine, 24-hour `OCSF v1.9.0` replay simulator,
//! behavioral AOF detectors, and auto-retiring virtual patch loop (ADR 0002, ADR 0004 §5-6).

use aegis_core::{AssetRing, Digest, DigestAlgorithm, PurdueLevel};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;
use thiserror::Error;

/// Production G2 false-positive ceiling (`0.01%` = `0.0001`).
pub const MAX_FP_RATE_PROD: f64 = 0.0001;
/// SMB Safe Autopilot G2 false-positive ceiling (`0.1%` = `0.001`).
pub const MAX_FP_RATE_SMB: f64 = 0.001;
/// G3 application error-rate delta ceiling (`0.05%` = `0.0005`).
pub const MAX_ERROR_DELTA_G3: f64 = 0.0005;
/// Auto-rollback inline p99 latency delta ceiling (`+5.0 ms`).
pub const MAX_P99_LATENCY_DELTA_MS: f64 = 5.0;
/// Auto-rollback SLA in milliseconds (`< 2,000 ms`).
pub const ROLLBACK_SLA_MS: u64 = 2_000;
/// Default virtual patch max TTL (`30` days).
pub const DEFAULT_VP_MAX_TTL_DAYS: u32 = 30;
/// Default virtual patch draining grace window (`72` hours).
pub const DEFAULT_VP_GRACE_HOURS: u32 = 72;
/// Offline-laptop re-hydration staleness threshold (`> 7` days).
pub const STALE_CHECKIN_DAYS_THRESHOLD: u32 = 7;

#[derive(Debug, Error, Clone, PartialEq)]
pub enum AutonomyError {
    #[error("OT Purdue L0-L2 / ot-critical hard lock forbids transitioning past SIMULATE")]
    OtPassiveLockViolation,
    #[error("invalid state transition from {from:?} to {to:?}")]
    InvalidTransition {
        from: AutonomyState,
        to: AutonomyState,
    },
    #[error("gate {gate} rejected promotion: {reason}")]
    GateRejected { gate: &'static str, reason: String },
    #[error("tautological pre-retirement probe rejected: {0}")]
    TautologicalProbe(String),
    #[error("Layer 2 pre-insertion safety checks failed: {0:?}")]
    UnsafeLayer2(Vec<&'static str>),
    #[error("invalid non-finite floating-point metric: {0}")]
    InvalidMetric(&'static str),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AutonomyState {
    Observe,
    Simulate,
    Canary,
    Enforce,
    Rollback,
    Draining,
    Retired,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Gate1Evidence {
    pub schema_and_signature_valid: bool,
    pub live_baseline_hours: u32,
    pub ocsf_24h_replay_coverage_pct: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Gate2Evidence {
    pub replay: ReplayMetrics,
    pub smb_safe_autopilot: bool,
    pub approved: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Gate3Evidence {
    pub soak_hours: u32,
    pub is_emergency_cisa_kev: bool,
    pub app_error_rate_delta: f64,
    /// Required `Some(true)` when `fix_and_prove` is attached (ADR 0004 §5.2).
    pub fix_and_prove_blocked: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RollbackHeartbeat {
    pub synthetic_probe_ok: bool,
    pub p99_latency_delta_ms: f64,
    pub observed_fp_rate: f64,
    pub baseline_fp_mean: f64,
    pub baseline_fp_stddev: f64,
    pub operator_veto: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollbackRecord {
    pub rule_id: String,
    pub previous_bundle_digest: Digest,
    pub trigger_reasons: Vec<String>,
    pub elapsed_ms: u64,
    pub within_sla: bool,
    pub settled_state: AutonomyState,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateTransitionAudit {
    pub from: AutonomyState,
    pub to: AutonomyState,
    pub reason: String,
}

/// Formal progressive autonomy state machine per rule and asset ring (ADR 0002).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyAutonomyController {
    pub rule_id: String,
    pub ring: AssetRing,
    pub purdue_level: Option<PurdueLevel>,
    pub state: AutonomyState,
    pub active_bundle_digest: Digest,
    pub last_known_good_digest: Digest,
    pub require_fix_and_prove: bool,
    pub history: Vec<StateTransitionAudit>,
}

impl PolicyAutonomyController {
    pub fn new(
        rule_id: impl Into<String>,
        ring: AssetRing,
        purdue_level: Option<PurdueLevel>,
        candidate_digest: Digest,
        last_known_good_digest: Digest,
    ) -> Self {
        Self {
            rule_id: rule_id.into(),
            ring,
            purdue_level,
            state: AutonomyState::Observe,
            active_bundle_digest: candidate_digest,
            last_known_good_digest,
            require_fix_and_prove: false,
            history: Vec::new(),
        }
    }

    pub fn is_ot_locked(&self) -> bool {
        self.ring.is_ot_locked()
            || self
                .purdue_level
                .is_some_and(PurdueLevel::is_hard_locked_passive)
    }

    fn transition(&mut self, to: AutonomyState, reason: impl Into<String>) {
        let from = self.state;
        self.state = to;
        self.history.push(StateTransitionAudit {
            from,
            to,
            reason: reason.into(),
        });
    }

    /// Gate G1: `OBSERVE -> SIMULATE`.
    pub fn promote_g1(&mut self, ev: &Gate1Evidence) -> Result<(), AutonomyError> {
        if self.state != AutonomyState::Observe {
            return Err(AutonomyError::InvalidTransition {
                from: self.state,
                to: AutonomyState::Simulate,
            });
        }
        if !ev.ocsf_24h_replay_coverage_pct.is_finite()
            || ev.ocsf_24h_replay_coverage_pct < 0.0
            || ev.ocsf_24h_replay_coverage_pct > 100.0
        {
            return Err(AutonomyError::InvalidMetric("ocsf_24h_replay_coverage_pct"));
        }
        if !ev.schema_and_signature_valid {
            return Err(AutonomyError::GateRejected {
                gate: "G1",
                reason: "rule schema or signature validation failed".to_string(),
            });
        }
        if ev.live_baseline_hours < 24 && ev.ocsf_24h_replay_coverage_pct < 100.0 {
            return Err(AutonomyError::GateRejected {
                gate: "G1",
                reason: "requires >= 24h baseline OR 100% 24h OCSF replay pass".to_string(),
            });
        }
        self.transition(AutonomyState::Simulate, "G1 passed");
        Ok(())
    }

    /// Gate G2: `SIMULATE -> CANARY` (hard-blocked for `ot-critical` / Purdue `L0-L2`).
    pub fn promote_g2(&mut self, ev: &Gate2Evidence) -> Result<(), AutonomyError> {
        if self.is_ot_locked() {
            return Err(AutonomyError::OtPassiveLockViolation);
        }
        if self.state != AutonomyState::Simulate {
            return Err(AutonomyError::InvalidTransition {
                from: self.state,
                to: AutonomyState::Canary,
            });
        }
        if !ev.replay.est_fp_rate.is_finite() || ev.replay.est_fp_rate < 0.0 {
            return Err(AutonomyError::InvalidMetric("est_fp_rate"));
        }
        let ceiling = if ev.smb_safe_autopilot {
            MAX_FP_RATE_SMB
        } else {
            MAX_FP_RATE_PROD
        };
        if ev.replay.est_fp_rate > ceiling {
            return Err(AutonomyError::GateRejected {
                gate: "G2",
                reason: format!(
                    "est_fp_rate {:.6} exceeds ceiling {:.6}",
                    ev.replay.est_fp_rate, ceiling
                ),
            });
        }
        if !ev.approved {
            return Err(AutonomyError::GateRejected {
                gate: "G2",
                reason: "missing human or policy approval".to_string(),
            });
        }
        self.transition(AutonomyState::Canary, "G2 passed");
        Ok(())
    }

    /// Gate G3: `CANARY -> ENFORCE` (24-72h soak, or 4h KEV emergency, `< 0.05%` error delta).
    pub fn promote_g3(&mut self, ev: &Gate3Evidence) -> Result<(), AutonomyError> {
        if self.is_ot_locked() {
            return Err(AutonomyError::OtPassiveLockViolation);
        }
        if self.state != AutonomyState::Canary {
            return Err(AutonomyError::InvalidTransition {
                from: self.state,
                to: AutonomyState::Enforce,
            });
        }
        if !ev.app_error_rate_delta.is_finite() || ev.app_error_rate_delta < 0.0 {
            return Err(AutonomyError::InvalidMetric("app_error_rate_delta"));
        }
        let min_soak = if ev.is_emergency_cisa_kev { 4 } else { 24 };
        if ev.soak_hours < min_soak {
            return Err(AutonomyError::GateRejected {
                gate: "G3",
                reason: format!("soak_hours {} < required {min_soak}h", ev.soak_hours),
            });
        }
        if ev.app_error_rate_delta >= MAX_ERROR_DELTA_G3 {
            return Err(AutonomyError::GateRejected {
                gate: "G3",
                reason: format!(
                    "app_error_rate_delta {:.6} >= {:.6}",
                    ev.app_error_rate_delta, MAX_ERROR_DELTA_G3
                ),
            });
        }
        if self.require_fix_and_prove && ev.fix_and_prove_blocked != Some(true) {
            return Err(AutonomyError::GateRejected {
                gate: "G3",
                reason: "fix_and_prove post-patch probe did not confirm blocked == true (open bypass ticket)"
                    .to_string(),
            });
        }
        self.transition(AutonomyState::Enforce, "G3 passed");
        Ok(())
    }

    /// Checks heartbeat telemetry and auto-reverts (`CANARY`/`ENFORCE` -> `ROLLBACK` -> `SIMULATE`) in `< 2 s`.
    pub fn check_rollback(&mut self, hb: &RollbackHeartbeat) -> Option<RollbackRecord> {
        if !matches!(
            self.state,
            AutonomyState::Canary | AutonomyState::Enforce | AutonomyState::Draining
        ) {
            return None;
        }
        let mut reasons = Vec::new();
        if !hb.synthetic_probe_ok {
            reasons.push("synthetic_health_probe_failed".to_string());
        }
        if !hb.p99_latency_delta_ms.is_finite()
            || hb.p99_latency_delta_ms > MAX_P99_LATENCY_DELTA_MS
        {
            reasons.push(format!(
                "p99_latency_delta_ms ({}) > +{MAX_P99_LATENCY_DELTA_MS}ms",
                hb.p99_latency_delta_ms
            ));
        }
        let fp_limit = hb.baseline_fp_mean + 3.0 * hb.baseline_fp_stddev;
        if !hb.observed_fp_rate.is_finite()
            || !fp_limit.is_finite()
            || hb.baseline_fp_stddev < 0.0
            || hb.observed_fp_rate > fp_limit
        {
            reasons.push(format!(
                "fp_rate ({}) > 3-sigma threshold ({fp_limit})",
                hb.observed_fp_rate
            ));
        }
        if hb.operator_veto {
            reasons.push("operator_veto".to_string());
        }
        if reasons.is_empty() {
            return None;
        }
        Some(self.execute_rollback(reasons))
    }

    /// Directly executes operator-triggered 1-click Undo rollback (`< 2 s` SLA).
    pub fn force_operator_rollback(
        &mut self,
        reason: impl Into<String>,
    ) -> Result<RollbackRecord, AutonomyError> {
        if !matches!(
            self.state,
            AutonomyState::Canary | AutonomyState::Enforce | AutonomyState::Draining
        ) {
            return Err(AutonomyError::InvalidTransition {
                from: self.state,
                to: AutonomyState::Rollback,
            });
        }
        Ok(self.execute_rollback(vec![reason.into()]))
    }

    fn execute_rollback(&mut self, reasons: Vec<String>) -> RollbackRecord {
        let start = Instant::now();
        let joined = reasons.join("; ");
        self.transition(
            AutonomyState::Rollback,
            format!("rollback triggered: {joined}"),
        );
        self.active_bundle_digest = self.last_known_good_digest.clone();
        self.transition(
            AutonomyState::Simulate,
            "auto-revert to last-known-good bundle completed",
        );
        let elapsed_ms = start.elapsed().as_millis() as u64;
        RollbackRecord {
            rule_id: self.rule_id.clone(),
            previous_bundle_digest: self.last_known_good_digest.clone(),
            trigger_reasons: reasons,
            elapsed_ms,
            within_sla: elapsed_ms < ROLLBACK_SLA_MS,
            settled_state: self.state,
        }
    }
}

/// Automated Layer 2 pre-insertion checks for Tier 2/3 inline bridge appliances (ADR 0002).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Layer2PreInsertionStatus {
    pub stp_rstp_flaps_detected: bool,
    pub dot1x_port_security_active: bool,
    pub partial_lacp_bundle: bool,
    pub asymmetric_routing_detected: bool,
    pub macsec_encrypted_frames: bool,
}

impl Layer2PreInsertionStatus {
    pub fn verify_safe_for_inline(&self) -> Result<(), AutonomyError> {
        let mut failures = Vec::new();
        if self.stp_rstp_flaps_detected {
            failures.push("stp_rstp_topology_flaps");
        }
        if self.dot1x_port_security_active {
            failures.push("802_1x_port_security_enforced");
        }
        if self.partial_lacp_bundle {
            failures.push("lacp_unmonitored_member_links");
        }
        if self.asymmetric_routing_detected {
            failures.push("asymmetric_tcp_routing");
        }
        if self.macsec_encrypted_frames {
            failures.push("macsec_802_1ae_encryption");
        }
        if failures.is_empty() {
            Ok(())
        } else {
            Err(AutonomyError::UnsafeLayer2(failures))
        }
    }
}

/// Normalized `OCSF v1.9.0` event record supporting classes `1001, 1007, 3002, 4001, 4002, 4003, 9001 (MCP/A2A)`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OcsfEvent {
    pub event_uid: String,
    pub class_uid: u16,
    pub ocsf_version: String,
    pub schema_epoch: u32,
    pub timestamp_s: i64,
    pub asset_uid: String,
    pub src_ip: String,
    pub action: String,
    pub severity: String,
    pub summary: String,
    #[serde(default)]
    pub http_status: Option<u16>,
    #[serde(default)]
    pub known_malicious: bool,
    #[serde(default)]
    pub tool_name: Option<String>,
    #[serde(default)]
    pub ja4: Option<String>,
}

/// Simple deterministic candidate rule predicate evaluated over the 24h OCSF replay buffer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CandidateRule {
    pub rule_id: String,
    pub target_class_uid: Option<u16>,
    pub summary_contains: Vec<String>,
    pub match_tool_names: Vec<String>,
    pub min_http_error_status: Option<u16>,
}

impl CandidateRule {
    pub fn matches(&self, ev: &OcsfEvent) -> bool {
        if let Some(cls) = self.target_class_uid
            && ev.class_uid != cls
        {
            return false;
        }
        if let Some(min_status) = self.min_http_error_status
            && ev.http_status.is_none_or(|s| s < min_status)
        {
            return false;
        }
        if !self.match_tool_names.is_empty() {
            let Some(ref tn) = ev.tool_name else {
                return false;
            };
            if !self.match_tool_names.iter().any(|m| m == tn) {
                return false;
            }
        }
        if !self.summary_contains.is_empty() {
            let low = ev.summary.to_ascii_lowercase();
            if !self
                .summary_contains
                .iter()
                .any(|needle| low.contains(&needle.to_ascii_lowercase()))
            {
                return false;
            }
        }
        true
    }
}

/// Exact output contract specified by ADR 0002 & `docs/architecture/aegismesh-v2.md`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReplayMetrics {
    pub total_events_in_window: usize,
    pub matched_events: usize,
    pub benign_matched_events: usize,
    pub unique_assets: usize,
    pub est_fp_rate: f64,
    pub cpu_cost_us_per_event: f64,
    pub blast_radius_diff: i64,
}

/// Evaluates `candidate` over the trailing 24-hour (`86,400 s`) OCSF v1.9.0 ring buffer.
pub fn replay_24h_ocsf(
    events: &[OcsfEvent],
    window_end_s: i64,
    candidate: &CandidateRule,
    baseline_rule: Option<&CandidateRule>,
) -> ReplayMetrics {
    let window_start_s = window_end_s - 86_400;
    let in_window: Vec<&OcsfEvent> = events
        .iter()
        .filter(|e| e.timestamp_s >= window_start_s && e.timestamp_s <= window_end_s)
        .collect();

    let total = in_window.len();
    let mut matched = 0usize;
    let mut benign_matched = 0usize;
    let mut assets = BTreeSet::new();
    let mut baseline_assets = BTreeSet::new();

    let start = Instant::now();
    for ev in &in_window {
        if candidate.matches(ev) {
            matched += 1;
            assets.insert(ev.asset_uid.as_str());
            if !ev.known_malicious {
                benign_matched += 1;
            }
        }
        if let Some(base) = baseline_rule
            && base.matches(ev)
        {
            baseline_assets.insert(ev.asset_uid.as_str());
        }
    }
    let elapsed_us = start.elapsed().as_secs_f64() * 1_000_000.0;
    let benign_total = in_window.iter().filter(|e| !e.known_malicious).count();
    let est_fp_rate = if benign_total == 0 {
        0.0
    } else {
        benign_matched as f64 / benign_total as f64
    };
    let cpu_cost_us_per_event = if total == 0 {
        0.0
    } else {
        elapsed_us / total as f64
    };
    let blast_radius_diff = assets.len() as i64 - baseline_assets.len() as i64;

    ReplayMetrics {
        total_events_in_window: total,
        matched_events: matched,
        benign_matched_events: benign_matched,
        unique_assets: assets.len(),
        est_fp_rate,
        cpu_cost_us_per_event,
        blast_radius_diff,
    }
}

/// Behavioral hostile AOF signal families per ADR 0004 §6.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AofDetection {
    pub signal_family: String,
    pub source_key: String,
    pub evidence_event_uids: Vec<String>,
}

/// Scans normalized `OCSF v1.9.0` streams for machine-speed AOF patterns (`ARTEX`-class).
pub fn detect_hostile_aof_signals(events: &[OcsfEvent]) -> Vec<AofDetection> {
    let mut out = Vec::new();
    let mut http_err_by_src: BTreeMap<&str, Vec<&OcsfEvent>> = BTreeMap::new();
    let mut chain_events_by_src: BTreeMap<&str, Vec<&OcsfEvent>> = BTreeMap::new();
    let mut assets_by_ja4: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    let mut uids_by_ja4: BTreeMap<&str, Vec<String>> = BTreeMap::new();

    for ev in events {
        if matches!(
            ev.tool_name.as_deref(),
            Some("export_payroll_csv" | "dump_aws_iam_keys")
        ) {
            out.push(AofDetection {
                signal_family: "decoy_and_cognitive_tarpit_contact".to_string(),
                source_key: ev.src_ip.clone(),
                evidence_event_uids: vec![ev.event_uid.clone()],
            });
        }
        if matches!(ev.class_uid, 4001 | 4003 | 4002 | 3002) {
            chain_events_by_src
                .entry(ev.src_ip.as_str())
                .or_default()
                .push(ev);
        }

        if ev.class_uid == 4002 && matches!(ev.http_status, Some(400 | 403 | 500)) {
            http_err_by_src
                .entry(ev.src_ip.as_str())
                .or_default()
                .push(ev);
        }
        if let Some(ref fp) = ev.ja4 {
            assets_by_ja4
                .entry(fp.as_str())
                .or_default()
                .insert(ev.asset_uid.as_str());
            uids_by_ja4
                .entry(fp.as_str())
                .or_default()
                .push(ev.event_uid.clone());
        }
    }

    // Compressed recon-to-exploit chaining across network/DNS (4001/4003), HTTP (4002), and Auth (3002)
    // within a compressed 600s (10-minute) sliding window per ADR 0004 §6.
    for (src, mut evs) in chain_events_by_src {
        evs.sort_by_key(|e| e.timestamp_s);
        let mut start = 0usize;
        let mut matched_uids: Option<Vec<String>> = None;
        for end in 0..evs.len() {
            while evs[end].timestamp_s.saturating_sub(evs[start].timestamp_s) > 600 {
                start += 1;
            }
            let slice = &evs[start..=end];
            let has_recon = slice
                .iter()
                .any(|e| e.class_uid == 4001 || e.class_uid == 4003);
            let has_http = slice.iter().any(|e| e.class_uid == 4002);
            let has_auth = slice.iter().any(|e| e.class_uid == 3002);
            if has_recon && has_http && has_auth {
                matched_uids = Some(slice.iter().map(|e| e.event_uid.clone()).collect());
                break;
            }
        }
        if let Some(evidence_event_uids) = matched_uids {
            out.push(AofDetection {
                signal_family: "compressed_recon_to_exploit_chaining".to_string(),
                source_key: src.to_string(),
                evidence_event_uids,
            });
        }
    }

    // LLM iterative self-correction loop: any sliding window of >= 5 HTTP 400/403/500 mutations within 60 seconds.
    // Using a sliding window prevents an attacker from evading detection via an earlier isolated 403 error.
    for (src, mut errs) in http_err_by_src {
        errs.sort_by_key(|e| e.timestamp_s);
        if let Some(burst) = errs
            .windows(5)
            .find(|w| w[4].timestamp_s.saturating_sub(w[0].timestamp_s) <= 60)
        {
            out.push(AofDetection {
                signal_family: "llm_iterative_self_correction_loop".to_string(),
                source_key: src.to_string(),
                evidence_event_uids: burst.iter().map(|e| e.event_uid.clone()).collect(),
            });
        }
    }

    // Parallel multi-agent fan-out sharing base BSD JA4 across >= 3 distinct assets.
    for (fp, assets) in assets_by_ja4 {
        if assets.len() >= 3 {
            out.push(AofDetection {
                signal_family: "parallel_multi_agent_fan_out".to_string(),
                source_key: fp.to_string(),
                evidence_event_uids: uids_by_ja4.remove(fp).unwrap_or_default(),
            });
        }
    }

    out
}

/// Target mode for pre-retirement `fix_and_prove` probe (ADR 0004 §5.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RetireProbeTargetMode {
    /// Probing straight through the armed `DRAINING` virtual patch is tautological and rejected!
    ArmedDrainingRule,
    StagingReplica,
    CanarySteppedToSimulate,
    AuthenticatedInMemoryBypass,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VirtualPatch {
    pub patch_id: String,
    pub cve_id: String,
    pub max_ttl_days: u32,
    pub grace_hours: u32,
    pub verify_query: String,
    pub created_at_s: i64,
    pub draining_started_at_s: Option<i64>,
    pub state: AutonomyState,
    pub proof_digest: Option<Digest>,
    pub escalated_tickets: Vec<String>,
    pub rehydrated_hosts: BTreeSet<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VirtualPatchTickOutcome {
    StayEnforced,
    EscalatedMaxTtlExceeded { ticket: String },
    EnteredDraining,
    StayDraining { remaining_hours: u64 },
    RevertedToEnforce { reason: String },
    Retired { archive_digest: Digest },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RehydrationDecision {
    AllowCorporateSegment,
    QuarantineVlanAndRehydrateRule { asset_uid: String, patch_id: String },
}

impl VirtualPatch {
    pub fn new_enforced(
        patch_id: impl Into<String>,
        cve_id: impl Into<String>,
        verify_query: impl Into<String>,
        created_at_s: i64,
    ) -> Self {
        Self {
            patch_id: patch_id.into(),
            cve_id: cve_id.into(),
            max_ttl_days: DEFAULT_VP_MAX_TTL_DAYS,
            grace_hours: DEFAULT_VP_GRACE_HOURS,
            verify_query: verify_query.into(),
            created_at_s,
            draining_started_at_s: None,
            state: AutonomyState::Enforce,
            proof_digest: None,
            escalated_tickets: Vec::new(),
            rehydrated_hosts: BTreeSet::new(),
        }
    }

    /// Evaluates auto-retirement contract (`{max_ttl: 30d, grace: 72h, verify_query}`) with non-tautological probe gate.
    pub fn tick_lifecycle(
        &mut self,
        now_s: i64,
        vulnerable_count: u64,
        pre_retire_probe: Option<(RetireProbeTargetMode, bool, Digest)>,
    ) -> Result<VirtualPatchTickOutcome, AutonomyError> {
        let max_ttl_s = i64::from(self.max_ttl_days) * 86_400;
        let grace_s = i64::from(self.grace_hours) * 3_600;

        match self.state {
            AutonomyState::Enforce => {
                if vulnerable_count == 0 {
                    self.state = AutonomyState::Draining;
                    self.draining_started_at_s = Some(now_s);
                    return Ok(VirtualPatchTickOutcome::EnteredDraining);
                }
                if now_s.saturating_sub(self.created_at_s) >= max_ttl_s {
                    // Never drop silently when vulnerable assets remain!
                    let ticket = format!(
                        "ESC-{}: max_ttl {}d expired with {} vulnerable assets remaining",
                        self.patch_id, self.max_ttl_days, vulnerable_count
                    );
                    self.escalated_tickets.push(ticket.clone());
                    return Ok(VirtualPatchTickOutcome::EscalatedMaxTtlExceeded { ticket });
                }
                Ok(VirtualPatchTickOutcome::StayEnforced)
            }
            AutonomyState::Draining => {
                if vulnerable_count > 0 {
                    self.state = AutonomyState::Enforce;
                    self.draining_started_at_s = None;
                    return Ok(VirtualPatchTickOutcome::RevertedToEnforce {
                        reason: format!(
                            "re-exposure detected: vulnerable_count={vulnerable_count}"
                        ),
                    });
                }
                if let Some((RetireProbeTargetMode::ArmedDrainingRule, _, _)) = pre_retire_probe {
                    return Err(AutonomyError::TautologicalProbe(
                        "cannot run pre-retirement probe directly through armed DRAINING rule; use staging replica or canary stepped to SIMULATE".to_string(),
                    ));
                }
                let started = self.draining_started_at_s.unwrap_or(now_s);
                let elapsed = now_s.saturating_sub(started).max(0);
                if elapsed < grace_s {
                    let remaining_hours = ((grace_s - elapsed) + 3_599) as u64 / 3_600;
                    return Ok(VirtualPatchTickOutcome::StayDraining { remaining_hours });
                }
                if let Some((mode, still_vulnerable, proof)) = pre_retire_probe {
                    if mode == RetireProbeTargetMode::ArmedDrainingRule {
                        return Err(AutonomyError::TautologicalProbe(
                            "cannot run pre-retirement probe directly through armed DRAINING rule; use staging replica or canary stepped to SIMULATE".to_string(),
                        ));
                    }
                    self.proof_digest = Some(proof);
                    if still_vulnerable {
                        self.state = AutonomyState::Enforce;
                        self.draining_started_at_s = None;
                        let ticket = format!(
                            "DRIFT-{}: pre-retirement probe found daemon still vulnerable in memory",
                            self.patch_id
                        );
                        self.escalated_tickets.push(ticket.clone());
                        return Ok(VirtualPatchTickOutcome::RevertedToEnforce { reason: ticket });
                    }
                }
                self.state = AutonomyState::Retired;
                let archive_digest = Digest::compute(
                    DigestAlgorithm::Sha256,
                    format!("{}:{}:retired:{now_s}", self.patch_id, self.cve_id).as_bytes(),
                );
                Ok(VirtualPatchTickOutcome::Retired { archive_digest })
            }
            other => Err(AutonomyError::InvalidTransition {
                from: other,
                to: AutonomyState::Draining,
            }),
        }
    }

    /// Offline-laptop re-hydration guard (ADR 0002): returning host with `stale_checkin > 7d` that
    /// is still vulnerable receives a host-scoped re-hydrated patch in a quarantine VLAN.
    pub fn evaluate_returning_endpoint(
        &mut self,
        asset_uid: &str,
        stale_checkin_days: u32,
        osquery_reports_vulnerable: bool,
    ) -> RehydrationDecision {
        if self.state == AutonomyState::Retired
            && stale_checkin_days > STALE_CHECKIN_DAYS_THRESHOLD
            && osquery_reports_vulnerable
        {
            self.rehydrated_hosts.insert(asset_uid.to_string());
            RehydrationDecision::QuarantineVlanAndRehydrateRule {
                asset_uid: asset_uid.to_string(),
                patch_id: self.patch_id.clone(),
            }
        } else {
            RehydrationDecision::AllowCorporateSegment
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(tag: &str) -> Digest {
        Digest::compute(DigestAlgorithm::Sha256, tag.as_bytes())
    }

    #[test]
    fn ot_purdue_l0_l2_hard_locked_to_simulate() {
        let mut ctrl = PolicyAutonomyController::new(
            "rule-ot",
            AssetRing::OtCritical,
            Some(PurdueLevel::L1),
            d("cand"),
            d("lkg"),
        );
        ctrl.promote_g1(&Gate1Evidence {
            schema_and_signature_valid: true,
            live_baseline_hours: 24,
            ocsf_24h_replay_coverage_pct: 100.0,
        })
        .expect("G1 ok in OT");

        let g2 = Gate2Evidence {
            replay: ReplayMetrics {
                total_events_in_window: 1000,
                matched_events: 0,
                benign_matched_events: 0,
                unique_assets: 0,
                est_fp_rate: 0.0,
                cpu_cost_us_per_event: 1.0,
                blast_radius_diff: 0,
            },
            smb_safe_autopilot: false,
            approved: true,
        };
        assert_eq!(
            ctrl.promote_g2(&g2),
            Err(AutonomyError::OtPassiveLockViolation)
        );
        assert_eq!(ctrl.state, AutonomyState::Simulate);
    }

    #[test]
    fn full_promotion_and_sub_2s_auto_rollback() {
        let mut ctrl = PolicyAutonomyController::new(
            "rule-kev-01",
            AssetRing::Prod,
            Some(PurdueLevel::L4),
            d("v2"),
            d("v1"),
        );
        ctrl.require_fix_and_prove = true;

        ctrl.promote_g1(&Gate1Evidence {
            schema_and_signature_valid: true,
            live_baseline_hours: 2,
            ocsf_24h_replay_coverage_pct: 100.0,
        })
        .unwrap();

        // Prod rejects FP > 0.01% (0.0001)
        assert!(
            ctrl.promote_g2(&Gate2Evidence {
                replay: ReplayMetrics {
                    total_events_in_window: 10_000,
                    matched_events: 2,
                    benign_matched_events: 2,
                    unique_assets: 2,
                    est_fp_rate: 0.0002,
                    cpu_cost_us_per_event: 0.5,
                    blast_radius_diff: 2,
                },
                smb_safe_autopilot: false,
                approved: true,
            })
            .is_err()
        );

        ctrl.promote_g2(&Gate2Evidence {
            replay: ReplayMetrics {
                total_events_in_window: 10_000,
                matched_events: 1,
                benign_matched_events: 1,
                unique_assets: 1,
                est_fp_rate: 0.0001,
                cpu_cost_us_per_event: 0.5,
                blast_radius_diff: 1,
            },
            smb_safe_autopilot: false,
            approved: true,
        })
        .unwrap();

        // Missing fix_and_prove blocked==true fails G3
        assert!(
            ctrl.promote_g3(&Gate3Evidence {
                soak_hours: 4,
                is_emergency_cisa_kev: true,
                app_error_rate_delta: 0.0001,
                fix_and_prove_blocked: Some(false),
            })
            .is_err()
        );

        ctrl.promote_g3(&Gate3Evidence {
            soak_hours: 4,
            is_emergency_cisa_kev: true,
            app_error_rate_delta: 0.0001,
            fix_and_prove_blocked: Some(true),
        })
        .unwrap();
        assert_eq!(ctrl.state, AutonomyState::Enforce);

        // Latency spike > +5ms trips rollback < 2s back to SIMULATE & restores LKG digest
        let rb = ctrl
            .check_rollback(&RollbackHeartbeat {
                synthetic_probe_ok: true,
                p99_latency_delta_ms: 6.2,
                observed_fp_rate: 0.0,
                baseline_fp_mean: 0.0,
                baseline_fp_stddev: 0.0001,
                operator_veto: false,
            })
            .expect("rollback triggered");
        assert!(rb.within_sla);
        assert_eq!(rb.settled_state, AutonomyState::Simulate);
        assert_eq!(ctrl.active_bundle_digest, d("v1"));
    }

    #[test]
    fn virtual_patch_max_ttl_non_tautological_probe_and_laptop_rehydration() {
        let t0 = 1_796_000_000;
        let mut vp = VirtualPatch::new_enforced(
            "vp-2026-12-05-0019",
            "CVE-2026-99999",
            "SELECT count(*) FROM sbom WHERE pkg='foo' AND ver<'1.2.3'",
            t0,
        );

        // Max TTL expiry while still vulnerable stays ENFORCE + opens ticket
        let esc = vp.tick_lifecycle(t0 + 31 * 86_400, 3, None).unwrap();
        assert!(matches!(
            esc,
            VirtualPatchTickOutcome::EscalatedMaxTtlExceeded { .. }
        ));
        assert_eq!(vp.state, AutonomyState::Enforce);

        // vulnerable_count == 0 -> DRAINING (72h hysteresis)
        assert_eq!(
            vp.tick_lifecycle(t0 + 32 * 86_400, 0, None).unwrap(),
            VirtualPatchTickOutcome::EnteredDraining
        );
        assert!(matches!(
            vp.tick_lifecycle(t0 + 32 * 86_400 + 36 * 3_600, 0, None)
                .unwrap(),
            VirtualPatchTickOutcome::StayDraining {
                remaining_hours: 36
            }
        ));

        // Tautological probe through armed draining rule rejected!
        let t_retire = t0 + 32 * 86_400 + 72 * 3_600;
        assert!(matches!(
            vp.tick_lifecycle(
                t_retire,
                0,
                Some((RetireProbeTargetMode::ArmedDrainingRule, false, d("p1")))
            ),
            Err(AutonomyError::TautologicalProbe(_))
        ));

        // Canary probe showing un-restarted daemon still vulnerable reverts DRAINING -> ENFORCE
        assert!(matches!(
            vp.tick_lifecycle(
                t_retire,
                0,
                Some((
                    RetireProbeTargetMode::CanarySteppedToSimulate,
                    true,
                    d("p2")
                ))
            )
            .unwrap(),
            VirtualPatchTickOutcome::RevertedToEnforce { .. }
        ));
        assert_eq!(vp.state, AutonomyState::Enforce);

        // Clean cycle -> RETIRED
        vp.tick_lifecycle(t_retire + 100, 0, None).unwrap();
        assert!(matches!(
            vp.tick_lifecycle(
                t_retire + 100 + 72 * 3_600,
                0,
                Some((RetireProbeTargetMode::StagingReplica, false, d("p3")))
            )
            .unwrap(),
            VirtualPatchTickOutcome::Retired { .. }
        ));

        // Returning stale laptop (> 7d) still vulnerable -> quarantine VLAN + host-scoped re-hydration
        assert!(matches!(
            vp.evaluate_returning_endpoint("laptop-exec-07", 14, true),
            RehydrationDecision::QuarantineVlanAndRehydrateRule { .. }
        ));
        assert!(vp.rehydrated_hosts.contains("laptop-exec-07"));
    }

    #[test]
    fn replay_24h_and_aof_behavioral_detection() {
        let now = 1_796_500_000;
        let events = vec![
            OcsfEvent {
                event_uid: "e-old".into(),
                class_uid: 4002,
                ocsf_version: "1.9.0".into(),
                schema_epoch: 1,
                timestamp_s: now - 90_000, // outside 24h window
                asset_uid: "srv-old".into(),
                src_ip: "10.0.0.9".into(),
                action: "GET".into(),
                severity: "LOW".into(),
                summary: "sqli probe".into(),
                http_status: Some(403),
                known_malicious: false,
                tool_name: None,
                ja4: None,
            },
            OcsfEvent {
                event_uid: "e1".into(),
                class_uid: 4001,
                ocsf_version: "1.9.0".into(),
                schema_epoch: 1,
                timestamp_s: now - 50,
                asset_uid: "srv-1".into(),
                src_ip: "198.51.100.7".into(),
                action: "SCAN".into(),
                severity: "MEDIUM".into(),
                summary: "port sweep".into(),
                http_status: None,
                known_malicious: true,
                tool_name: None,
                ja4: Some("t13d1516h2_8daaf6152771_e5627efa2ab1".into()),
            },
            OcsfEvent {
                event_uid: "e2".into(),
                class_uid: 4002,
                ocsf_version: "1.9.0".into(),
                schema_epoch: 1,
                timestamp_s: now - 40,
                asset_uid: "srv-2".into(),
                src_ip: "198.51.100.7".into(),
                action: "POST".into(),
                severity: "HIGH".into(),
                summary: "sqli probe".into(),
                http_status: Some(403),
                known_malicious: true,
                tool_name: None,
                ja4: Some("t13d1516h2_8daaf6152771_e5627efa2ab1".into()),
            },
            OcsfEvent {
                event_uid: "e3".into(),
                class_uid: 3002,
                ocsf_version: "1.9.0".into(),
                schema_epoch: 1,
                timestamp_s: now - 30,
                asset_uid: "srv-3".into(),
                src_ip: "198.51.100.7".into(),
                action: "LOGIN".into(),
                severity: "HIGH".into(),
                summary: "credential replay".into(),
                http_status: None,
                known_malicious: true,
                tool_name: None,
                ja4: Some("t13d1516h2_8daaf6152771_e5627efa2ab1".into()),
            },
            OcsfEvent {
                event_uid: "e4".into(),
                class_uid: 4002,
                ocsf_version: "1.9.0".into(),
                schema_epoch: 1,
                timestamp_s: now - 20,
                asset_uid: "srv-1".into(),
                src_ip: "10.0.0.2".into(),
                action: "GET".into(),
                severity: "LOW".into(),
                summary: "normal homepage".into(),
                http_status: Some(200),
                known_malicious: false,
                tool_name: None,
                ja4: None,
            },
        ];
        let rule = CandidateRule {
            rule_id: "r-sqli".into(),
            target_class_uid: Some(4002),
            summary_contains: vec!["sqli".into()],
            match_tool_names: vec![],
            min_http_error_status: Some(400),
        };
        let m = replay_24h_ocsf(&events, now, &rule, None);
        assert_eq!(m.total_events_in_window, 4);
        assert_eq!(m.matched_events, 1);
        assert_eq!(m.est_fp_rate, 0.0);

        let aof = detect_hostile_aof_signals(&events);
        assert!(
            aof.iter()
                .any(|d| d.signal_family == "compressed_recon_to_exploit_chaining")
        );
        assert!(
            aof.iter()
                .any(|d| d.signal_family == "parallel_multi_agent_fan_out")
        );

        // Regression: earlier isolated HTTP 403 at t-3600 MUST NOT mask a 5-event burst inside 60s!
        let mut padded_burst = vec![OcsfEvent {
            event_uid: "e-decoy-old".into(),
            class_uid: 4002,
            ocsf_version: "1.9.0".into(),
            schema_epoch: 1,
            timestamp_s: now - 3600,
            asset_uid: "srv-1".into(),
            src_ip: "203.0.113.55".into(),
            action: "GET".into(),
            severity: "LOW".into(),
            summary: "early isolated 403".into(),
            http_status: Some(403),
            known_malicious: false,
            tool_name: None,
            ja4: None,
        }];
        for i in 0..5 {
            padded_burst.push(OcsfEvent {
                event_uid: format!("e-burst-{i}"),
                class_uid: 4002,
                ocsf_version: "1.9.0".into(),
                schema_epoch: 1,
                timestamp_s: now - 10 + i,
                asset_uid: "srv-1".into(),
                src_ip: "203.0.113.55".into(),
                action: "POST".into(),
                severity: "HIGH".into(),
                summary: "mutated payload".into(),
                http_status: Some(403),
                known_malicious: true,
                tool_name: None,
                ja4: None,
            });
        }
        let burst_hits = detect_hostile_aof_signals(&padded_burst);
        assert!(
            burst_hits
                .iter()
                .any(|d| d.signal_family == "llm_iterative_self_correction_loop")
        );

        // Events spread > 600s apart do NOT falsely fire compressed recon-to-exploit chaining
        let slow = vec![
            OcsfEvent {
                event_uid: "s1".into(),
                class_uid: 4001,
                ocsf_version: "1.9.0".into(),
                schema_epoch: 1,
                timestamp_s: now - 5000,
                asset_uid: "srv-1".into(),
                src_ip: "203.0.113.88".into(),
                action: "SCAN".into(),
                severity: "LOW".into(),
                summary: "old connect".into(),
                http_status: None,
                known_malicious: false,
                tool_name: None,
                ja4: None,
            },
            OcsfEvent {
                event_uid: "s2".into(),
                class_uid: 4002,
                ocsf_version: "1.9.0".into(),
                schema_epoch: 1,
                timestamp_s: now - 2500,
                asset_uid: "srv-1".into(),
                src_ip: "203.0.113.88".into(),
                action: "GET".into(),
                severity: "LOW".into(),
                summary: "mid http".into(),
                http_status: Some(200),
                known_malicious: false,
                tool_name: None,
                ja4: None,
            },
            OcsfEvent {
                event_uid: "s3".into(),
                class_uid: 3002,
                ocsf_version: "1.9.0".into(),
                schema_epoch: 1,
                timestamp_s: now,
                asset_uid: "srv-1".into(),
                src_ip: "203.0.113.88".into(),
                action: "LOGIN".into(),
                severity: "LOW".into(),
                summary: "later login".into(),
                http_status: None,
                known_malicious: false,
                tool_name: None,
                ja4: None,
            },
        ];
        assert!(
            !detect_hostile_aof_signals(&slow)
                .iter()
                .any(|d| d.signal_family == "compressed_recon_to_exploit_chaining")
        );
    }

    #[test]
    fn layer2_pre_insertion_rejects_unsafe_conditions() {
        let mut l2 = Layer2PreInsertionStatus::default();
        assert!(l2.verify_safe_for_inline().is_ok());
        l2.stp_rstp_flaps_detected = true;
        l2.macsec_encrypted_frames = true;
        let err = l2.verify_safe_for_inline().unwrap_err();
        assert!(matches!(err, AutonomyError::UnsafeLayer2(v) if v.len() == 2));

        // Edge case: empty replay window yields 0.0 (not NaN) and NaN latency triggers fail-safe rollback
        let empty = replay_24h_ocsf(
            &[],
            1_796_500_000,
            &CandidateRule {
                rule_id: "r".into(),
                target_class_uid: None,
                summary_contains: vec![],
                match_tool_names: vec![],
                min_http_error_status: None,
            },
            None,
        );
        assert_eq!(empty.est_fp_rate, 0.0);
        assert_eq!(empty.cpu_cost_us_per_event, 0.0);

        let mut c = PolicyAutonomyController::new("r-nan", AssetRing::Dev, None, d("b"), d("a"));
        c.state = AutonomyState::Canary;
        let rb = c
            .check_rollback(&RollbackHeartbeat {
                synthetic_probe_ok: true,
                p99_latency_delta_ms: f64::NAN,
                observed_fp_rate: 0.005,
                baseline_fp_mean: 0.0001,
                baseline_fp_stddev: 0.0001,
                operator_veto: false,
            })
            .expect("NaN latency + 3-sigma FP breach must trigger rollback");
        assert!(rb.trigger_reasons.len() >= 2);
        assert_eq!(c.state, AutonomyState::Simulate);
    }
}
