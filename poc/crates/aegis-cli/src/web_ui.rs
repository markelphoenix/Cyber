//! Plug-and-play interactive Single-Box Web Console (`ADR 0007`).
//!
//! Serves a self-contained, air-gap-safe (zero external CDN assets) localhost web UI backed by
//! the real Rust workspace crates, with atomic fsynced JSON state + append-only dual-signed
//! (`Ed25519` + `ML-DSA-65`) Merkle NDJSON persistence, loopback-default binding, DNS-rebinding
//! `Host` validation, strict `Origin` / `Sec-Fetch-Site` same-origin checks on all `POST` routes,
//! and strict `Content-Security-Policy` headers (zero `'unsafe-inline'`).

use aegis_autonomy::{
    AutonomyState, CandidateRule, Gate1Evidence, Gate2Evidence, Gate3Evidence, OcsfEvent,
    PolicyAutonomyController, ReplayMetrics, detect_hostile_aof_signals, replay_24h_ocsf,
};
use aegis_cbom::{
    CbomObservation, CbomSummary, ScoredCbomAsset, export_cyclonedx_1_7, normalize_and_score,
};
use aegis_core::{
    AssetRing, ClockSync, ClockSyncProtocol, Digest, DigestAlgorithm, KillSwitchLevel,
    KillSwitchState, PurdueLevel, WEBAUTHN_FLAGS_L3_HARDWARE, WebAuthnAssertion, WebAuthnPublicKey,
    WebAuthnVerifierPolicy, decode_strict_base64, format_utc_rfc3339, now_epoch_s,
};
use aegis_ices::IcesEmailWorker;
use aegis_mcpd::gateway::check_mcp_cve_floor_strict;
use aegis_recorder::{
    ActorRecord, DualCheckpointSigner, FlightRecorder, InvocationRecord, MerkleFlightRecorderEntry,
    NewFlightEvent, PolicyRecord, compute_merkle_root, verify_inclusion_proof,
};
use aegis_ux::{
    ActionCard, AutomationComfort, CloudStack, EscalationSpec, IndustryPreset, ProgressiveView,
    RecommendedAction, ScopedException, TenantPresetBundle, UndoActionSpec, evaluate_llm_spend_cap,
    execute_one_click_undo_monotonic, lint_autopilot_vocabulary, render_progressive_status,
    run_three_question_wizard,
};
use aegis_validation::{
    AdmissionContext, HardDenySpec, RoeEnvelope, TargetAllowlist, ValidationError, ValidationJob,
    ValidationMode, VirtualPatchPhase, VirtualPatchRef, admit_validation_job,
};
use axum::extract::{DefaultBodyLimit, Path as AxumPath, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use p256::ecdsa::SigningKey as P256SigningKey;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

const INDEX_HTML: &str = include_str!("ui_assets/index.html");
const APP_CSS: &str = include_str!("ui_assets/app.css");
const APP_JS: &str = include_str!("ui_assets/app.js");
const SAMPLE_OCSF_NDJSON: &str = include_str!("../../../data/sample_ocsf_24h.ndjson");
const SAMPLE_CBOM_JSON: &str = include_str!("../../../data/sample_cbom_feeds.json");

const TENANT_ID: &str = "tenant-local-singlebox";
const LOG_STREAM_ID: &str = "stream-singlebox-console-01";
const ED_KEY_ID: &str = "kms://local/console-ed25519";
const PQC_KEY_ID: &str = "kms://local/console-mldsa65";
const LOCAL_WEBAUTHN_RP_ID: &str = "console.local.aegismesh";
const LOCAL_WEBAUTHN_ORIGIN: &str = "https://console.local.aegismesh";
const MAX_BODY_BYTES: usize = 512 * 1024;
const MAX_REASON_CHARS: usize = 500;
const CBOM_T_NOW_YEAR: f64 = 2026.93;

const CSP_HEADER_VALUE: &str = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'";

static TMP_WRITE_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Default state directory relative to working directory when `--state-dir` is omitted.
pub fn default_state_dir() -> PathBuf {
    PathBuf::from(".aegismesh-ui-state")
}

/// Validates a requested bind address, enforcing loopback-only binding unless `allow_non_loopback` is set.
pub fn parse_and_validate_bind_addr(
    raw: &str,
    allow_non_loopback: bool,
) -> Result<(SocketAddr, bool), String> {
    let addr: SocketAddr = raw
        .parse()
        .map_err(|e| format!("invalid --bind socket address `{raw}`: {e}"))?;
    let is_loopback = addr.ip().is_loopback();
    if !is_loopback && !allow_non_loopback {
        return Err(format!(
            "refusing to bind unauthenticated Single-Box console to non-loopback address {addr} (use 127.0.0.1:<port>, [::1]:<port>, or pass --allow-non-loopback explicitly)"
        ));
    }
    Ok((addr, is_loopback))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedKeys {
    ed25519_seed_hex: String,
    mldsa65_seed_hex: String,
    /// Local single-box enrolled ES256 passkey seeds used to simulate FIDO2 L3 (`BE=0`) signing
    /// through the real cryptographic `WebAuthnAssertion::verify_with_policy` verifier.
    approver_primary_p256_hex: String,
    approver_deputy_p256_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WizardSelection {
    pub industry: IndustryPreset,
    pub cloud_stack: CloudStack,
    pub automation: AutomationComfort,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpendCapState {
    pub monthly_cap_usd: f64,
    pub spent_usd: f64,
    pub fast_model_grace_remaining_usd: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManagedActionCard {
    pub card: ActionCard,
    pub rule_id: String,
    pub last_rollback_elapsed_ms: Option<u64>,
    pub last_audit_digest: Option<String>,
    pub last_merkle_entry_id: Option<String>,
    pub undone_at_utc: Option<String>,
    pub undone_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedConsoleState {
    version: u32,
    wizard_selection: WizardSelection,
    preset: TenantPresetBundle,
    spend_cap: SpendCapState,
    action_cards: Vec<ManagedActionCard>,
    controllers: BTreeMap<String, PolicyAutonomyController>,
    exceptions: Vec<ScopedException>,
    kopia_locks_extended: bool,
    drifted_hosts_gt_100ms: usize,
    profile_c_tee_verified: Option<bool>,
    merkle_seq: u64,
    #[serde(default)]
    last_merkle_root_digest: Option<String>,
    webauthn_sign_count: u32,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    webauthn_sign_counts: BTreeMap<String, u32>,
}

struct RuntimeKeys {
    ed_seed: [u8; 32],
    pqc_seed: [u8; 32],
    approver_primary: P256SigningKey,
    approver_deputy: P256SigningKey,
    webauthn_policy: WebAuthnVerifierPolicy,
}

impl std::fmt::Debug for RuntimeKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RuntimeKeys")
            .field("rp_id", &self.webauthn_policy.rp_id)
            .finish_non_exhaustive()
    }
}

impl RuntimeKeys {
    fn build_signer(&self) -> DualCheckpointSigner {
        DualCheckpointSigner::from_seeds(ED_KEY_ID, self.ed_seed, PQC_KEY_ID, self.pqc_seed)
    }
}

#[derive(Debug)]
struct InnerState {
    data: PersistedConsoleState,
    recorder: Option<FlightRecorder>,
    raw_entries: Vec<MerkleFlightRecorderEntry>,
    chain_error: Option<String>,
}

/// Shared state for the `aegisctl serve-ui` HTTP server.
#[derive(Debug)]
pub struct WebUiState {
    state_dir: PathBuf,
    enforce_loopback_host: bool,
    keys: RuntimeKeys,
    ocsf_events: Vec<OcsfEvent>,
    cbom_observations: Vec<CbomObservation>,
    cbom_scored: Vec<ScoredCbomAsset>,
    cbom_summary: CbomSummary,
    inner: Mutex<InnerState>,
}

fn generate_random_32() -> Result<[u8; 32], String> {
    let mut buf = [0u8; 32];
    getrandom::fill(&mut buf).map_err(|e| format!("OS CSPRNG error: {e}"))?;
    Ok(buf)
}

fn generate_random_p256_seed() -> Result<[u8; 32], String> {
    for _ in 0..16 {
        let candidate = generate_random_32()?;
        if P256SigningKey::from_bytes(&candidate.into()).is_ok() {
            return Ok(candidate);
        }
    }
    Err("failed to generate valid P-256 scalar from OS CSPRNG".to_string())
}

fn decode_hex_32(label: &str, raw: &str) -> Result<[u8; 32], String> {
    let bytes = hex::decode(raw.trim()).map_err(|e| format!("invalid hex in {label}: {e}"))?;
    bytes
        .try_into()
        .map_err(|_| format!("{label} must be exactly 32 bytes (64 hex chars)"))
}

fn write_file_atomic_fsync(
    path: &Path,
    bytes: &[u8],
    restrict_owner_only: bool,
) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| format!("missing parent directory for {}", path.display()))?;
    fs::create_dir_all(parent)
        .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
    let seq = TMP_WRITE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("state");
    let tmp_path = parent.join(format!(".{file_name}.{}.{seq}.tmp", std::process::id()));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        if restrict_owner_only {
            opts.mode(0o600);
        }
    }
    let _ = restrict_owner_only;

    let mut file = opts
        .open(&tmp_path)
        .map_err(|e| format!("failed to open temp file {}: {e}", tmp_path.display()))?;
    if let Err(e) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("failed to flush {}: {e}", tmp_path.display()));
    }
    drop(file);

    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "atomic rename {} -> {} failed: {e}",
            tmp_path.display(),
            path.display()
        ));
    }

    #[cfg(unix)]
    if let Ok(dir_file) = fs::File::open(parent) {
        let _ = dir_file.sync_all();
    }
    Ok(())
}

fn append_ndjson_line_fsync(path: &Path, line_json: &str) -> Result<(), String> {
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| format!("failed to open {}: {e}", path.display()))?;
    file.write_all(line_json.as_bytes())
        .and_then(|()| file.write_all(b"\n"))
        .and_then(|()| file.sync_all())
        .map_err(|e| format!("failed to append/fsync {}: {e}", path.display()))
}

fn load_or_create_keys(state_dir: &Path) -> Result<RuntimeKeys, String> {
    let keys_path = state_dir.join("signer_keys.json");
    let persisted = if keys_path.is_file() {
        let raw = fs::read_to_string(&keys_path)
            .map_err(|e| format!("failed to read {}: {e}", keys_path.display()))?;
        serde_json::from_str::<PersistedKeys>(&raw)
            .map_err(|e| format!("corrupt {}: {e}", keys_path.display()))?
    } else {
        let created = PersistedKeys {
            ed25519_seed_hex: hex::encode(generate_random_32()?),
            mldsa65_seed_hex: hex::encode(generate_random_32()?),
            approver_primary_p256_hex: hex::encode(generate_random_p256_seed()?),
            approver_deputy_p256_hex: hex::encode(generate_random_p256_seed()?),
        };
        let bytes = serde_json::to_vec_pretty(&created)
            .map_err(|e| format!("serialize keys failed: {e}"))?;
        write_file_atomic_fsync(&keys_path, &bytes, true)?;
        created
    };

    let ed_seed = decode_hex_32("ed25519_seed_hex", &persisted.ed25519_seed_hex)?;
    let pqc_seed = decode_hex_32("mldsa65_seed_hex", &persisted.mldsa65_seed_hex)?;
    let primary_bytes = decode_hex_32(
        "approver_primary_p256_hex",
        &persisted.approver_primary_p256_hex,
    )?;
    let deputy_bytes = decode_hex_32(
        "approver_deputy_p256_hex",
        &persisted.approver_deputy_p256_hex,
    )?;
    let approver_primary = P256SigningKey::from_bytes(&primary_bytes.into())
        .map_err(|_| "invalid persisted approver_primary P-256 key".to_string())?;
    let approver_deputy = P256SigningKey::from_bytes(&deputy_bytes.into())
        .map_err(|_| "invalid persisted approver_deputy P-256 key".to_string())?;

    let mut webauthn_policy =
        WebAuthnVerifierPolicy::new(LOCAL_WEBAUTHN_RP_ID, LOCAL_WEBAUTHN_ORIGIN);
    webauthn_policy.enroll(
        "local-admin@aegismesh.local",
        WebAuthnPublicKey::from_p256_verifying_key(
            approver_primary.verifying_key(),
            Some("local-yk-primary".to_string()),
        ),
    );
    webauthn_policy.enroll(
        "deputy-admin@aegismesh.local",
        WebAuthnPublicKey::from_p256_verifying_key(
            approver_deputy.verifying_key(),
            Some("local-yk-deputy".to_string()),
        ),
    );

    Ok(RuntimeKeys {
        ed_seed,
        pqc_seed,
        approver_primary,
        approver_deputy,
        webauthn_policy,
    })
}

fn promoted_enforced_controller(
    rule_id: &str,
    ring: AssetRing,
    active_tag: &[u8],
    lkg_tag: &[u8],
) -> PolicyAutonomyController {
    let mut ctrl = PolicyAutonomyController::new(
        rule_id,
        ring,
        None,
        Digest::compute(DigestAlgorithm::Sha256, active_tag),
        Digest::compute(DigestAlgorithm::Sha256, lkg_tag),
    );
    ctrl.promote_g1(&Gate1Evidence {
        schema_and_signature_valid: true,
        live_baseline_hours: 24,
        ocsf_24h_replay_coverage_pct: 100.0,
    })
    .expect("seeded G1 must pass");
    ctrl.promote_g2(&Gate2Evidence {
        replay: ReplayMetrics {
            total_events_in_window: 1_200,
            matched_events: 5,
            benign_matched_events: 0,
            unique_assets: 3,
            est_fp_rate: 0.0,
            cpu_cost_us_per_event: 0.12,
            blast_radius_diff: 0,
        },
        smb_safe_autopilot: true,
        approved: true,
    })
    .expect("seeded G2 must pass");
    ctrl.promote_g3(&Gate3Evidence {
        soak_hours: 24,
        is_emergency_cisa_kev: false,
        app_error_rate_delta: 0.0,
        fix_and_prove_blocked: None,
    })
    .expect("seeded G3 must pass");
    ctrl
}

fn build_initial_state() -> PersistedConsoleState {
    let selection = WizardSelection {
        industry: IndustryPreset::SaasStartup,
        cloud_stack: CloudStack::GoogleWorkspace,
        automation: AutomationComfort::SafeAutopilot,
    };
    let preset = run_three_question_wizard(
        selection.industry,
        selection.cloud_stack,
        selection.automation,
    );

    let mut controllers = BTreeMap::new();
    controllers.insert(
        "rule-travel-signin-01".to_string(),
        promoted_enforced_controller(
            "rule-travel-signin-01",
            AssetRing::Corp,
            b"bundle-travel-v2",
            b"bundle-travel-v1",
        ),
    );
    controllers.insert(
        "rule-billing-probe-02".to_string(),
        promoted_enforced_controller(
            "rule-billing-probe-02",
            AssetRing::Prod,
            b"bundle-billing-v2",
            b"bundle-billing-v1",
        ),
    );
    controllers.insert(
        "rule-device-code-03".to_string(),
        promoted_enforced_controller(
            "rule-device-code-03",
            AssetRing::Corp,
            b"bundle-devicecode-v2",
            b"bundle-devicecode-v1",
        ),
    );

    let cards = vec![
        ManagedActionCard {
            card: ActionCard {
                card_id: "card-2026-12-05-0184".to_string(),
                severity: "HIGH".to_string(),
                status: "CONTAINED_REVERSIBLE".to_string(),
                headline: "Paused an unusual sign-in and file export for Alex Rivera".to_string(),
                plain_summary: "Alex's account signed in from an unrecognized laptop 4,200 miles away after normal hours. New downloads were paused automatically and can be restored in under 2 seconds.".to_string(),
                recommended_action: RecommendedAction {
                    label: "Keep paused and send password reset".to_string(),
                    requires_webauthn_be0: true,
                },
                undo_action: UndoActionSpec {
                    label: "Undo / Allow — Alex is traveling".to_string(),
                    target_state: "SIMULATE".to_string(),
                    rollback_sla_ms: 2000,
                    default_exception_ttl_hours: 24,
                    requires_reason: true,
                    requires_webauthn_be0: true,
                },
                escalation: EscalationSpec {
                    mdr_auto_escalate_after_minutes: 15,
                    partner_connector_id: "mdr-partner-primary".to_string(),
                },
                underlying_ocsf_uids: vec!["ocsf-3002-01".to_string()],
            },
            rule_id: "rule-travel-signin-01".to_string(),
            last_rollback_elapsed_ms: None,
            last_audit_digest: None,
            last_merkle_entry_id: None,
            undone_at_utc: None,
            undone_reason: None,
        },
        ManagedActionCard {
            card: ActionCard {
                card_id: "card-2026-12-05-0185".to_string(),
                severity: "HIGH".to_string(),
                status: "CONTAINED_REVERSIBLE".to_string(),
                headline: "Blocked rapid automated probing against the billing website".to_string(),
                plain_summary: "An external source sent 5 broken database requests within 20 seconds across 3 servers. Traffic from that source was paused while regular customer logins kept working.".to_string(),
                recommended_action: RecommendedAction {
                    label: "Keep blocked for 24 hours".to_string(),
                    requires_webauthn_be0: true,
                },
                undo_action: UndoActionSpec {
                    label: "Undo / Allow — Authorized test".to_string(),
                    target_state: "SIMULATE".to_string(),
                    rollback_sla_ms: 2000,
                    default_exception_ttl_hours: 12,
                    requires_reason: true,
                    requires_webauthn_be0: true,
                },
                escalation: EscalationSpec {
                    mdr_auto_escalate_after_minutes: 15,
                    partner_connector_id: "mdr-partner-primary".to_string(),
                },
                underlying_ocsf_uids: vec![
                    "ocsf-4002-01".to_string(),
                    "ocsf-4002-02".to_string(),
                    "ocsf-4002-03".to_string(),
                    "ocsf-4002-04".to_string(),
                    "ocsf-4002-05".to_string(),
                ],
            },
            rule_id: "rule-billing-probe-02".to_string(),
            last_rollback_elapsed_ms: None,
            last_audit_digest: None,
            last_merkle_entry_id: None,
            undone_at_utc: None,
            undone_reason: None,
        },
        ManagedActionCard {
            card: ActionCard {
                card_id: "card-2026-12-05-0186".to_string(),
                severity: "CRITICAL".to_string(),
                status: "CONTAINED_REVERSIBLE".to_string(),
                headline: "Paused an AI assistant after it touched a decoy payroll tool".to_string(),
                plain_summary: "The billing assistant tried to open a trap file no real workflow ever uses. Its permissions were paused automatically and escalated for review.".to_string(),
                recommended_action: RecommendedAction {
                    label: "Keep assistant paused and inspect prompt".to_string(),
                    requires_webauthn_be0: true,
                },
                undo_action: UndoActionSpec {
                    label: "Undo / Allow — Restore monitoring mode".to_string(),
                    target_state: "SIMULATE".to_string(),
                    rollback_sla_ms: 2000,
                    default_exception_ttl_hours: 4,
                    requires_reason: true,
                    requires_webauthn_be0: true,
                },
                escalation: EscalationSpec {
                    mdr_auto_escalate_after_minutes: 15,
                    partner_connector_id: "mdr-partner-primary".to_string(),
                },
                underlying_ocsf_uids: vec!["ocsf-9001-01".to_string()],
            },
            rule_id: "rule-device-code-03".to_string(),
            last_rollback_elapsed_ms: None,
            last_audit_digest: None,
            last_merkle_entry_id: None,
            undone_at_utc: None,
            undone_reason: None,
        },
    ];

    // Compile/init sanity invariant: every seeded Autopilot card stays free of protocol jargon.
    for item in &cards {
        lint_autopilot_vocabulary(&item.card.headline).expect("seeded headline clean");
        lint_autopilot_vocabulary(&item.card.plain_summary).expect("seeded summary clean");
        lint_autopilot_vocabulary(&item.card.undo_action.label).expect("seeded undo label clean");
    }

    PersistedConsoleState {
        version: 1,
        wizard_selection: selection,
        spend_cap: SpendCapState {
            monthly_cap_usd: preset.default_monthly_llm_cap_usd,
            spent_usd: 42.0,
            fast_model_grace_remaining_usd: 10.0,
        },
        preset,
        action_cards: cards,
        controllers,
        exceptions: Vec::new(),
        kopia_locks_extended: true,
        drifted_hosts_gt_100ms: 0,
        profile_c_tee_verified: Some(true),
        merkle_seq: 0,
        last_merkle_root_digest: None,
        webauthn_sign_count: 1,
        webauthn_sign_counts: BTreeMap::new(),
    }
}

#[allow(clippy::too_many_arguments)]
fn make_flight_event(
    seq: u64,
    ts_utc: &str,
    sub: &str,
    protocol: &str,
    mcp_method: &str,
    tool_name: &str,
    decision: &str,
    kill_switch_level: KillSwitchLevel,
    reason_code: &str,
    arg_payload: &str,
    side_effects: Vec<String>,
) -> NewFlightEvent {
    let date = &ts_utc[..10];
    NewFlightEvent {
        entry_id: format!("mfr-{date}-{seq:06}"),
        checkpoint_id: format!("ckpt-{date}-{seq:06}"),
        timestamp_utc: ts_utc.to_string(),
        clock_sync: ClockSync::evaluate(ClockSyncProtocol::NtsNtpRfc8915, true, 310, 100_000, 2),
        actor: ActorRecord {
            agent_spiffe_id: "spiffe://local.aegismesh/console/singlebox/control-plane".to_string(),
            sub: sub.to_string(),
            delegation_chain_digest: Digest::compute(DigestAlgorithm::Sha256, b"singlebox-local"),
            model_id: "deterministic-control-plane".to_string(),
            gateway_component: "aegis-mcpd".to_string(),
        },
        invocation: InvocationRecord {
            protocol: protocol.to_string(),
            mcp_method: mcp_method.to_string(),
            tool_name: tool_name.to_string(),
            prompt_template_digest: Digest::compute(DigestAlgorithm::Sha256, b"console-policy-v2"),
            untrusted_input_digest: Digest::compute(
                DigestAlgorithm::Sha256,
                arg_payload.as_bytes(),
            ),
            tool_schema_digest: Digest::compute(DigestAlgorithm::Sha256, tool_name.as_bytes()),
            argument_digest: Digest::compute(DigestAlgorithm::Sha256, arg_payload.as_bytes()),
            result_digest: Some(Digest::compute(
                DigestAlgorithm::Sha256,
                format!("{decision}:{reason_code}").as_bytes(),
            )),
        },
        policy: PolicyRecord {
            policy_bundle_digest: Digest::compute(DigestAlgorithm::Sha256, b"aegismesh-v2.4.0"),
            decision: decision.to_string(),
            kill_switch_level,
            reason_code: reason_code.to_string(),
            taint_labels: vec!["TRUSTED_POLICY".to_string()],
            side_effects,
        },
        validation_ref: None,
    }
}

struct DiskMerkleCheck {
    raw_entries: Vec<MerkleFlightRecorderEntry>,
    recorder: Option<FlightRecorder>,
    chain_error: Option<String>,
}

fn load_and_verify_merkle_from_disk(
    merkle_path: &Path,
    keys: &RuntimeKeys,
    expected_min_len: u64,
    expected_anchor: Option<(u64, &str)>,
) -> DiskMerkleCheck {
    let mut raw_entries = Vec::new();
    if !merkle_path.is_file() {
        if expected_min_len > 0 {
            return DiskMerkleCheck {
                raw_entries,
                recorder: None,
                chain_error: Some(format!(
                    "Merkle audit log missing on disk (expected >= {expected_min_len} entries)"
                )),
            };
        }
        return DiskMerkleCheck {
            raw_entries,
            recorder: None,
            chain_error: None,
        };
    }

    let raw = match fs::read_to_string(merkle_path) {
        Ok(s) => s,
        Err(e) => {
            return DiskMerkleCheck {
                raw_entries,
                recorder: None,
                chain_error: Some(format!("failed to read {}: {e}", merkle_path.display())),
            };
        }
    };

    for (idx, line) in raw.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        match serde_json::from_str::<MerkleFlightRecorderEntry>(line) {
            Ok(entry) => raw_entries.push(entry),
            Err(e) => {
                return DiskMerkleCheck {
                    raw_entries,
                    recorder: None,
                    chain_error: Some(format!("merkle.ndjson line {} corrupt: {e}", idx + 1)),
                };
            }
        }
    }

    if raw_entries.is_empty() {
        if expected_min_len > 0 {
            return DiskMerkleCheck {
                raw_entries,
                recorder: None,
                chain_error: Some(format!(
                    "Merkle audit log truncated to 0 entries (expected >= {expected_min_len})"
                )),
            };
        }
        return DiskMerkleCheck {
            raw_entries,
            recorder: None,
            chain_error: None,
        };
    }

    if (raw_entries.len() as u64) < expected_min_len {
        return DiskMerkleCheck {
            raw_entries: raw_entries.clone(),
            recorder: None,
            chain_error: Some(format!(
                "Merkle audit log truncated: found {} entries, state.json recorded {expected_min_len}",
                raw_entries.len()
            )),
        };
    }

    let rec = match FlightRecorder::from_existing(
        TENANT_ID,
        LOG_STREAM_ID,
        DigestAlgorithm::Sha256,
        keys.build_signer(),
        raw_entries.clone(),
    ) {
        Ok(r) => r,
        Err(e) => {
            return DiskMerkleCheck {
                raw_entries,
                recorder: None,
                chain_error: Some(format!("Merkle chain integrity failure: {e}")),
            };
        }
    };

    if let Some((anchor_seq, want_root)) = expected_anchor
        && anchor_seq > 0
    {
        let anchor_idx = (anchor_seq - 1) as usize;
        let Some(anchor_entry) = raw_entries.get(anchor_idx) else {
            return DiskMerkleCheck {
                raw_entries: raw_entries.clone(),
                recorder: None,
                chain_error: Some(format!(
                    "Merkle audit log missing anchored seq {anchor_seq} (found {} entries)",
                    raw_entries.len()
                )),
            };
        };
        let got_root = anchor_entry.checkpoint.root_digest.as_prefixed_string();
        if got_root != want_root {
            return DiskMerkleCheck {
                raw_entries,
                recorder: None,
                chain_error: Some(format!(
                    "Merkle checkpoint root mismatch at seq {anchor_seq}: disk has {got_root}, state.json anchored {want_root}"
                )),
            };
        }
    }

    DiskMerkleCheck {
        raw_entries,
        recorder: Some(rec),
        chain_error: None,
    }
}

impl WebUiState {
    /// Opens or initializes persistent console state (`signer_keys.json`, `state.json`, `merkle.ndjson`).
    pub fn open(state_dir: PathBuf, enforce_loopback_host: bool) -> Result<Self, String> {
        fs::create_dir_all(&state_dir)
            .map_err(|e| format!("failed to create state dir {}: {e}", state_dir.display()))?;

        let keys = load_or_create_keys(&state_dir)?;
        let ocsf_events: Vec<OcsfEvent> = SAMPLE_OCSF_NDJSON
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str::<OcsfEvent>(l).map_err(|e| e.to_string()))
            .collect::<Result<_, _>>()?;
        let cbom_observations: Vec<CbomObservation> =
            serde_json::from_str(SAMPLE_CBOM_JSON).map_err(|e| e.to_string())?;
        let (cbom_scored, cbom_summary) =
            normalize_and_score(&cbom_observations, CBOM_T_NOW_YEAR).map_err(|e| e.to_string())?;

        let state_path = state_dir.join("state.json");
        let merkle_path = state_dir.join("merkle.ndjson");

        let mut data = if state_path.is_file() {
            let raw = fs::read_to_string(&state_path)
                .map_err(|e| format!("failed to read {}: {e}", state_path.display()))?;
            serde_json::from_str::<PersistedConsoleState>(&raw)
                .map_err(|e| format!("corrupt {}: {e}", state_path.display()))?
        } else {
            let fresh = build_initial_state();
            let bytes =
                serde_json::to_vec_pretty(&fresh).map_err(|e| format!("serialize state: {e}"))?;
            write_file_atomic_fsync(&state_path, &bytes, false)?;
            fresh
        };

        let anchor = data
            .last_merkle_root_digest
            .as_deref()
            .filter(|_| data.merkle_seq > 0)
            .map(|root| (data.merkle_seq, root));
        let checked =
            load_and_verify_merkle_from_disk(&merkle_path, &keys, data.merkle_seq, anchor);
        let mut raw_entries = checked.raw_entries;
        let (recorder, chain_error) = if let Some(err) = checked.chain_error {
            (None, Some(err))
        } else if raw_entries.is_empty() && data.merkle_seq == 0 {
            let mut rec = FlightRecorder::new(
                TENANT_ID,
                LOG_STREAM_ID,
                DigestAlgorithm::Sha256,
                keys.build_signer(),
            );
            let ts = format_utc_rfc3339(now_epoch_s());
            data.merkle_seq = data.merkle_seq.saturating_add(1);
            let e1 = rec
                .append(make_flight_event(
                    data.merkle_seq,
                    &ts,
                    "service:aegis-autonomy",
                    "camel-internal-v1",
                    "autonomy/contain",
                    "rule-travel-signin-01",
                    "deny",
                    KillSwitchLevel::None,
                    "auto_contain_reversible_signin",
                    "card-2026-12-05-0184:ocsf-3002-01",
                    vec!["reversible_session_pause".to_string()],
                ))
                .map_err(|e| format!("genesis Merkle append failed: {e}"))?
                .clone();
            append_ndjson_line_fsync(
                &merkle_path,
                &serde_json::to_string(&e1).map_err(|e| e.to_string())?,
            )?;
            raw_entries.push(e1);

            data.merkle_seq = data.merkle_seq.saturating_add(1);
            let e2 = rec
                .append(make_flight_event(
                    data.merkle_seq,
                    &ts,
                    "service:aegis-mcpd",
                    "mcp-stdio-2026-07-28",
                    "tools/call",
                    "export_payroll_csv",
                    "deny",
                    KillSwitchLevel::L1,
                    "honeypot_decoy_contact_l1_pause",
                    "card-2026-12-05-0186:ocsf-9001-01",
                    vec!["agent_l1_pause".to_string()],
                ))
                .map_err(|e| format!("second Merkle append failed: {e}"))?
                .clone();
            append_ndjson_line_fsync(
                &merkle_path,
                &serde_json::to_string(&e2).map_err(|e| e.to_string())?,
            )?;
            data.last_merkle_root_digest = Some(e2.checkpoint.root_digest.as_prefixed_string());
            raw_entries.push(e2);

            let bytes =
                serde_json::to_vec_pretty(&data).map_err(|e| format!("serialize state: {e}"))?;
            write_file_atomic_fsync(&state_path, &bytes, false)?;
            (Some(rec), None)
        } else {
            if let Some(last) = raw_entries.last()
                && (data.merkle_seq < raw_entries.len() as u64
                    || data.last_merkle_root_digest.is_none())
            {
                data.merkle_seq = raw_entries.len() as u64;
                data.last_merkle_root_digest =
                    Some(last.checkpoint.root_digest.as_prefixed_string());
            }
            (checked.recorder, None)
        };

        Ok(Self {
            state_dir,
            enforce_loopback_host,
            keys,
            ocsf_events,
            cbom_observations,
            cbom_scored,
            cbom_summary,
            inner: Mutex::new(InnerState {
                data,
                recorder,
                raw_entries,
                chain_error,
            }),
        })
    }

    fn persist_state_locked(&self, data: &PersistedConsoleState) -> Result<(), String> {
        let bytes = serde_json::to_vec_pretty(data).map_err(|e| format!("serialize state: {e}"))?;
        write_file_atomic_fsync(&self.state_dir.join("state.json"), &bytes, false)
    }

    fn append_merkle_locked(
        &self,
        inner: &mut InnerState,
        event: NewFlightEvent,
    ) -> Result<MerkleFlightRecorderEntry, String> {
        let Some(ref mut rec) = inner.recorder else {
            return Err(format!(
                "refusing to append onto corrupted Merkle chain: {}",
                inner
                    .chain_error
                    .as_deref()
                    .unwrap_or("unknown integrity error")
            ));
        };
        let entry = rec
            .append(event)
            .map_err(|e| format!("Merkle append failed: {e}"))?
            .clone();
        let line = serde_json::to_string(&entry).map_err(|e| e.to_string())?;
        if let Err(io_err) = append_ndjson_line_fsync(&self.state_dir.join("merkle.ndjson"), &line)
        {
            // Roll back the in-memory recorder so it never diverges from disk on I/O failure.
            inner.recorder = FlightRecorder::from_existing(
                TENANT_ID,
                LOG_STREAM_ID,
                DigestAlgorithm::Sha256,
                self.keys.build_signer(),
                inner.raw_entries.clone(),
            )
            .ok();
            return Err(io_err);
        }
        inner.raw_entries.push(entry.clone());
        Ok(entry)
    }

    pub fn webauthn_policy(&self) -> &WebAuthnVerifierPolicy {
        &self.keys.webauthn_policy
    }

    pub fn state_dir(&self) -> &Path {
        &self.state_dir
    }
}

fn parse_authority_parts(raw: &str) -> Option<(String, Option<u16>)> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f)
        || trimmed.contains(['/', '?', '#', '@', '\\'])
    {
        return None;
    }
    if let Some(after) = trimmed.strip_prefix('[') {
        let (v6, tail) = after.split_once(']')?;
        let parsed_v6: std::net::Ipv6Addr = v6.parse().ok()?;
        let port = if tail.is_empty() {
            None
        } else {
            let p_str = tail.strip_prefix(':')?;
            let p: u16 = p_str.parse().ok()?;
            if p == 0 {
                return None;
            }
            Some(p)
        };
        Some((format!("[{parsed_v6}]"), port))
    } else if let Some((h, p_str)) = trimmed.rsplit_once(':') {
        if h.is_empty() || h.contains([':', '[', ']']) {
            return None;
        }
        let p: u16 = p_str.parse().ok()?;
        if p == 0 {
            return None;
        }
        Some((h.to_ascii_lowercase(), Some(p)))
    } else {
        if trimmed.contains(['[', ']']) {
            return None;
        }
        Some((trimmed.to_ascii_lowercase(), None))
    }
}

fn single_header_str(
    headers: &HeaderMap,
    name: header::HeaderName,
) -> Result<Option<&str>, &'static str> {
    let mut vals = headers.get_all(name).iter();
    let Some(first) = vals.next() else {
        return Ok(None);
    };
    if vals.next().is_some() {
        return Err("duplicate security header rejected");
    }
    let s = first
        .to_str()
        .map_err(|_| "non-UTF-8 header value rejected")?;
    Ok(Some(s.trim()))
}

fn is_loopback_hostname(hostname: &str) -> bool {
    matches!(hostname, "127.0.0.1" | "localhost" | "[::1]")
}

fn validate_same_origin(
    headers: &HeaderMap,
    host_hostname: &str,
    host_port: Option<u16>,
) -> Result<(), &'static str> {
    if let Some(sfs) = single_header_str(headers, header::HeaderName::from_static("sec-fetch-site"))
        .map_err(|_| "invalid or duplicate Sec-Fetch-Site header")?
        && sfs != "same-origin"
    {
        return Err("cross-origin request blocked by Sec-Fetch-Site");
    }
    let origin_raw = single_header_str(headers, header::ORIGIN)
        .map_err(|_| "invalid or duplicate Origin header")?
        .filter(|s| !s.is_empty())
        .ok_or("missing Origin header on state-mutating request")?;
    if origin_raw.eq_ignore_ascii_case("null") {
        return Err("null Origin rejected");
    }
    let (scheme, origin_authority) = origin_raw
        .split_once("://")
        .ok_or("malformed Origin header")?;
    let default_port = if scheme.eq_ignore_ascii_case("http") {
        80u16
    } else if scheme.eq_ignore_ascii_case("https") {
        443u16
    } else {
        return Err("Origin scheme must be http or https");
    };
    let (orig_host, orig_port) = parse_authority_parts(origin_authority)
        .ok_or("Origin must contain scheme and host[:port] only")?;
    let norm_orig_port = orig_port.unwrap_or(default_port);
    let norm_host_port = host_port.unwrap_or(default_port);
    if orig_host != host_hostname || norm_orig_port != norm_host_port {
        return Err("cross-origin Origin header does not match Host");
    }
    Ok(())
}

async fn security_and_origin_middleware(
    State(state): State<Arc<WebUiState>>,
    req: Request,
    next: Next,
) -> Response {
    let host_str = match single_header_str(req.headers(), header::HOST) {
        Ok(Some(h)) if !h.is_empty() => h,
        Ok(_) => {
            return with_security_headers(
                (
                    StatusCode::BAD_REQUEST,
                    Json(json!({"error": "missing Host header"})),
                )
                    .into_response(),
                true,
            );
        }
        Err(reason) => {
            return with_security_headers(
                (StatusCode::BAD_REQUEST, Json(json!({"error": reason}))).into_response(),
                true,
            );
        }
    };
    let Some((hostname, host_port)) = parse_authority_parts(host_str) else {
        return with_security_headers(
            (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": "malformed Host header"})),
            )
                .into_response(),
            true,
        );
    };
    if state.enforce_loopback_host && !is_loopback_hostname(&hostname) {
        return with_security_headers(
            (
                StatusCode::FORBIDDEN,
                Json(json!({"error": "non-loopback Host header rejected (DNS rebinding guard)"})),
            )
                .into_response(),
            true,
        );
    }

    let is_api = req.uri().path().starts_with("/api/");
    if !matches!(*req.method(), Method::GET | Method::HEAD)
        && let Err(reason) = validate_same_origin(req.headers(), &hostname, host_port)
    {
        return with_security_headers(
            (StatusCode::FORBIDDEN, Json(json!({"error": reason}))).into_response(),
            true,
        );
    }

    let resp = next.run(req).await;
    with_security_headers(resp, is_api)
}

fn with_security_headers(mut resp: Response, no_store: bool) -> Response {
    let hdrs = resp.headers_mut();
    hdrs.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(CSP_HEADER_VALUE),
    );
    hdrs.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    hdrs.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    hdrs.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    if no_store {
        hdrs.insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("no-store, max-age=0"),
        );
    }
    resp
}

/// Builds the complete `axum::Router` for the Single-Box Web Console.
pub fn build_ui_router(state: Arc<WebUiState>) -> Router {
    Router::new()
        .route("/", get(serve_index))
        .route("/favicon.ico", get(serve_favicon))
        .route("/assets/app.css", get(serve_css))
        .route("/assets/app.js", get(serve_js))
        .route("/api/health", get(handle_health))
        .route("/api/state", get(handle_get_state))
        .route("/api/merkle", get(handle_get_merkle))
        .route("/api/merkle/verify", post(handle_verify_merkle))
        .route("/api/cbom/cyclonedx", get(handle_export_cyclonedx))
        .route("/api/wizard", post(handle_post_wizard))
        .route("/api/spend-cap", post(handle_post_spend_cap))
        .route("/api/action-cards/{card_id}/undo", post(handle_undo_card))
        .route("/api/replay", post(handle_post_replay))
        .route("/api/scan-email", post(handle_post_scan_email))
        .route("/api/check-cve", post(handle_post_check_cve))
        .route("/api/validate-roe", post(handle_post_validate_roe))
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            security_and_origin_middleware,
        ))
        .with_state(state)
}

/// Starts the `aegisctl serve-ui` HTTP server on the validated socket address.
pub async fn run_serve_ui(
    bind: &str,
    state_dir: Option<PathBuf>,
    allow_non_loopback: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let (addr, is_loopback) = parse_and_validate_bind_addr(bind, allow_non_loopback)?;
    let dir = state_dir.unwrap_or_else(default_state_dir);
    let state = Arc::new(WebUiState::open(dir.clone(), is_loopback)?);
    let listener = tokio::net::TcpListener::bind(addr).await?;
    let bound = listener.local_addr()?;
    eprintln!(
        "AegisMesh v2 Single-Box Console listening on http://{bound}/ (state-dir: {}, air-gap-safe, loopback-guard: {is_loopback})",
        dir.display()
    );
    axum::serve(listener, build_ui_router(state)).await?;
    Ok(())
}

async fn serve_index() -> Response {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
        INDEX_HTML,
    )
        .into_response()
}

async fn serve_favicon() -> Response {
    StatusCode::NO_CONTENT.into_response()
}

async fn serve_css() -> Response {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/css; charset=utf-8")],
        APP_CSS,
    )
        .into_response()
}

async fn serve_js() -> Response {
    (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            "application/javascript; charset=utf-8",
        )],
        APP_JS,
    )
        .into_response()
}

fn compute_health_score(
    data: &PersistedConsoleState,
    cbom: &CbomSummary,
    chain_valid: bool,
) -> (u8, &'static str, &'static str) {
    let mut score: i32 = 100;
    if !chain_valid {
        score -= 40;
    }
    if !data.kopia_locks_extended {
        score -= 20;
    }
    if data.drifted_hosts_gt_100ms > 0 {
        score -= (data.drifted_hosts_gt_100ms.min(4) as i32) * 5;
    }
    if cbom.you_control_act_now > 0 {
        score -= (cbom.you_control_act_now.min(4) as i32) * 4;
    }
    let simulated_count = data
        .controllers
        .values()
        .filter(|c| c.state == AutonomyState::Simulate)
        .count() as i32;
    score -= simulated_count * 3;
    let clamped = score.clamp(0, 100) as u8;
    let (grade, summary) = if clamped >= 85 {
        (
            "Protected",
            "Automatic defenses, backup locks, and tamper-evident records are healthy.",
        )
    } else if clamped >= 65 {
        (
            "Attention Needed",
            "Core defenses are running; review open action items or encryption upgrades.",
        )
    } else {
        (
            "Action Required",
            "An audit integrity or backup lock issue needs immediate operator attention.",
        )
    };
    (clamped, grade, summary)
}

async fn handle_health(State(state): State<Arc<WebUiState>>) -> Response {
    let inner = state
        .inner
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    Json(json!({
        "status": "ok",
        "state_dir": state.state_dir.display().to_string(),
        "merkle_entries": inner.raw_entries.len(),
        "chain_valid": inner.chain_error.is_none(),
        "chain_error": inner.chain_error,
        "loopback_guard": state.enforce_loopback_host,
    }))
    .into_response()
}

async fn handle_get_state(State(state): State<Arc<WebUiState>>) -> Response {
    let inner = state
        .inner
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let chain_valid = inner.chain_error.is_none();
    let (health_score, health_label, health_plain_summary) =
        compute_health_score(&inner.data, &state.cbom_summary, chain_valid);

    let autopilot_status = render_progressive_status(
        ProgressiveView::Autopilot,
        &state.cbom_summary,
        inner.data.kopia_locks_extended,
        inner.data.drifted_hosts_gt_100ms,
        inner.data.profile_c_tee_verified,
    )
    .unwrap_or_else(|_| "Status unavailable".to_string());
    let guided_status = render_progressive_status(
        ProgressiveView::GuidedOperator,
        &state.cbom_summary,
        inner.data.kopia_locks_extended,
        inner.data.drifted_hosts_gt_100ms,
        inner.data.profile_c_tee_verified,
    )
    .unwrap_or_else(|_| "Status unavailable".to_string());
    let secops_status = render_progressive_status(
        ProgressiveView::SecOpsPower,
        &state.cbom_summary,
        inner.data.kopia_locks_extended,
        inner.data.drifted_hosts_gt_100ms,
        inner.data.profile_c_tee_verified,
    )
    .unwrap_or_else(|_| "Status unavailable".to_string());

    let spend_decision = evaluate_llm_spend_cap(
        inner.data.spend_cap.monthly_cap_usd,
        inner.data.spend_cap.spent_usd,
        inner.data.spend_cap.fast_model_grace_remaining_usd,
    )
    .ok();

    let aof_signals = detect_hostile_aof_signals(&state.ocsf_events);
    let cards_enriched: Vec<Value> = inner
        .data
        .action_cards
        .iter()
        .map(|mc| {
            let rule_state = inner
                .data
                .controllers
                .get(&mc.rule_id)
                .map(|c| c.state)
                .unwrap_or(AutonomyState::Observe);
            let ring = inner
                .data
                .controllers
                .get(&mc.rule_id)
                .map(|c| c.ring);
            json!({
                "card": mc.card,
                "rule_id": mc.rule_id,
                "rule_state": rule_state,
                "asset_ring": ring,
                "can_undo": matches!(rule_state, AutonomyState::Canary | AutonomyState::Enforce | AutonomyState::Draining),
                "last_rollback_elapsed_ms": mc.last_rollback_elapsed_ms,
                "last_audit_digest": mc.last_audit_digest,
                "last_merkle_entry_id": mc.last_merkle_entry_id,
                "undone_at_utc": mc.undone_at_utc,
                "undone_reason": mc.undone_reason,
            })
        })
        .collect();

    let latest_root = inner
        .raw_entries
        .last()
        .map(|e| e.checkpoint.root_digest.as_prefixed_string());

    let enforced_rules = inner
        .data
        .controllers
        .values()
        .filter(|c| c.state == AutonomyState::Enforce)
        .count();
    let simulated_rules = inner
        .data
        .controllers
        .values()
        .filter(|c| c.state == AutonomyState::Simulate)
        .count();

    Json(json!({
        "health": {
            "score": health_score,
            "label": health_label,
            "plain_summary": health_plain_summary,
            "enforced_rules": enforced_rules,
            "simulated_rules": simulated_rules,
            "total_rules": inner.data.controllers.len(),
            "kopia_locks_extended": inner.data.kopia_locks_extended,
            "drifted_hosts_gt_100ms": inner.data.drifted_hosts_gt_100ms,
            "profile_c_tee_verified": inner.data.profile_c_tee_verified,
            "chain_valid": chain_valid,
            "chain_error": inner.chain_error,
        },
        "progressive_status": {
            "autopilot": autopilot_status,
            "guided_operator": guided_status,
            "secops_power": secops_status,
        },
        "wizard_selection": inner.data.wizard_selection,
        "preset": inner.data.preset,
        "spend_cap": inner.data.spend_cap,
        "spend_decision": spend_decision,
        "action_cards": cards_enriched,
        "exceptions": inner.data.exceptions,
        "cbom": {
            "t_now_year": CBOM_T_NOW_YEAR,
            "summary": state.cbom_summary,
            "scored_assets": state.cbom_scored,
            "observation_count": state.cbom_observations.len(),
        },
        "aof_detections": aof_signals,
        "ocsf_events": state.ocsf_events,
        "merkle_summary": {
            "tenant_id": TENANT_ID,
            "log_stream_id": LOG_STREAM_ID,
            "tree_size": inner.raw_entries.len(),
            "root_digest": latest_root,
            "chain_valid": chain_valid,
            "chain_error": inner.chain_error,
            "ed25519_key_id": ED_KEY_ID,
            "mldsa65_key_id": PQC_KEY_ID,
        },
        "webauthn_demo_mode": {
            "rp_id": LOCAL_WEBAUTHN_RP_ID,
            "origin": LOCAL_WEBAUTHN_ORIGIN,
            "enrolled_approvers": ["local-admin@aegismesh.local", "deputy-admin@aegismesh.local"],
            "note": "Local single-box mode enrolls persistent ES256 P-256 keys inside state-dir and executes full cryptographic W3C WebAuthn L3 assertion verification on every action.",
        },
    }))
    .into_response()
}

async fn handle_get_merkle(State(state): State<Arc<WebUiState>>) -> Response {
    let inner = state
        .inner
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let entries_view: Vec<Value> = inner
        .raw_entries
        .iter()
        .map(|e| {
            let ed_len = e
                .signature_set
                .iter()
                .find(|s| s.alg == "Ed25519")
                .and_then(|s| decode_strict_base64(&s.sig_b64).ok())
                .map(|b| b.len())
                .unwrap_or(0);
            let pqc_len = e
                .signature_set
                .iter()
                .find(|s| s.alg == "ML-DSA-65")
                .and_then(|s| decode_strict_base64(&s.sig_b64).ok())
                .map(|b| b.len())
                .unwrap_or(0);
            json!({
                "entry_id": e.entry_core.entry_id,
                "leaf_index": e.entry_core.leaf_index,
                "tree_size": e.entry_core.tree_size,
                "timestamp_utc": e.entry_core.timestamp_utc,
                "sub": e.entry_core.actor.sub,
                "protocol": e.entry_core.invocation.protocol,
                "mcp_method": e.entry_core.invocation.mcp_method,
                "tool_name": e.entry_core.invocation.tool_name,
                "decision": e.entry_core.policy.decision,
                "kill_switch_level": e.entry_core.policy.kill_switch_level,
                "reason_code": e.entry_core.policy.reason_code,
                "leaf_digest": e.leaf_digest.as_prefixed_string(),
                "prev_entry_digest": e.entry_core.prev_entry_digest.as_ref().map(Digest::as_prefixed_string),
                "checkpoint_root_digest": e.checkpoint.root_digest.as_prefixed_string(),
                "ed25519_sig_bytes": ed_len,
                "mldsa65_sig_bytes": pqc_len,
                "raw": e,
            })
        })
        .collect();

    Json(json!({
        "chain_valid": inner.chain_error.is_none(),
        "chain_error": inner.chain_error,
        "tree_size": inner.raw_entries.len(),
        "root_digest": inner.raw_entries.last().map(|e| e.checkpoint.root_digest.as_prefixed_string()),
        "entries": entries_view,
    }))
    .into_response()
}

async fn handle_verify_merkle(State(state): State<Arc<WebUiState>>) -> Response {
    let start = Instant::now();
    let mut inner = state
        .inner
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let merkle_path = state.state_dir.join("merkle.ndjson");
    let expected_min = inner.data.merkle_seq.max(inner.raw_entries.len() as u64);
    let anchor = inner
        .data
        .last_merkle_root_digest
        .as_deref()
        .filter(|_| inner.data.merkle_seq > 0)
        .map(|root| (inner.data.merkle_seq, root));
    let checked = load_and_verify_merkle_from_disk(&merkle_path, &state.keys, expected_min, anchor);
    if let Some(err) = checked.chain_error {
        inner.raw_entries = checked.raw_entries;
        inner.recorder = None;
        inner.chain_error = Some(err.clone());
        return (
            StatusCode::CONFLICT,
            Json(json!({
                "valid": false,
                "entries_checked": inner.raw_entries.len(),
                "error": err,
                "elapsed_ms": start.elapsed().as_millis() as u64,
            })),
        )
            .into_response();
    }
    if checked.raw_entries.is_empty() {
        let err = "cannot verify empty Merkle audit log".to_string();
        inner.recorder = None;
        inner.chain_error = Some(err.clone());
        return (
            StatusCode::CONFLICT,
            Json(json!({
                "valid": false,
                "entries_checked": 0,
                "error": err,
                "elapsed_ms": start.elapsed().as_millis() as u64,
            })),
        )
            .into_response();
    }

    let verifier = state.keys.build_signer().verifier();
    match FlightRecorder::verify_chain(&checked.raw_entries, Some(&verifier)) {
        Ok(root) => {
            let leaves: Vec<Digest> = checked
                .raw_entries
                .iter()
                .map(|e| e.leaf_digest.clone())
                .collect();
            let mut inclusion_proofs_checked = 0usize;
            for (idx, leaf) in leaves.iter().enumerate() {
                let proof =
                    aegis_recorder::compute_inclusion_proof(DigestAlgorithm::Sha256, &leaves, idx);
                match proof.and_then(|p| {
                    verify_inclusion_proof(leaf, idx as u64, leaves.len() as u64, &p, &root)
                }) {
                    Ok(()) => inclusion_proofs_checked += 1,
                    Err(e) => {
                        let msg = format!("inclusion proof {idx} failed: {e}");
                        inner.recorder = None;
                        inner.chain_error = Some(msg.clone());
                        return (
                            StatusCode::CONFLICT,
                            Json(json!({
                                "valid": false,
                                "error": msg,
                            })),
                        )
                            .into_response();
                    }
                }
            }
            let count = checked.raw_entries.len();
            inner.raw_entries = checked.raw_entries;
            inner.recorder = checked.recorder;
            inner.chain_error = None;
            let recomputed_mth = compute_merkle_root(DigestAlgorithm::Sha256, &leaves)
                .map(|d| d.as_prefixed_string())
                .unwrap_or_default();
            Json(json!({
                "valid": true,
                "entries_verified": count,
                "inclusion_proofs_verified": inclusion_proofs_checked,
                "root_digest": root.as_prefixed_string(),
                "recomputed_mth": recomputed_mth,
                "algorithms": ["Ed25519 (64 B)", "FIPS 204 ML-DSA-65 (3,309 B)"],
                "schema": "merkle-flight-recorder-entry.schema.json (Draft 2020-12)",
                "canonicalization": "RFC 8785 JCS (zero floats) + RFC 9162 domain separation",
                "elapsed_ms": start.elapsed().as_millis() as u64,
            }))
            .into_response()
        }
        Err(e) => {
            let msg = e.to_string();
            let count = checked.raw_entries.len();
            inner.raw_entries = checked.raw_entries;
            inner.recorder = None;
            inner.chain_error = Some(msg.clone());
            (
                StatusCode::CONFLICT,
                Json(json!({
                    "valid": false,
                    "entries_checked": count,
                    "error": msg,
                    "elapsed_ms": start.elapsed().as_millis() as u64,
                })),
            )
                .into_response()
        }
    }
}

async fn handle_export_cyclonedx(State(state): State<Arc<WebUiState>>, uri: Uri) -> Response {
    let ts = format_utc_rfc3339(now_epoch_s());
    let bom = export_cyclonedx_1_7(TENANT_ID, &ts, &state.cbom_scored);
    let download = uri
        .query()
        .is_some_and(|q| q.split('&').any(|part| part == "download=1"));
    let body = serde_json::to_string_pretty(&bom).unwrap_or_else(|_| "{}".to_string());
    let mut resp = (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/json; charset=utf-8")],
        body,
    )
        .into_response();
    if download {
        resp.headers_mut().insert(
            header::CONTENT_DISPOSITION,
            HeaderValue::from_static("attachment; filename=\"aegismesh-cbom-1.7.json\""),
        );
    }
    resp
}

#[derive(Debug, Deserialize)]
struct WizardRequest {
    industry: IndustryPreset,
    cloud_stack: CloudStack,
    automation: AutomationComfort,
}

async fn handle_post_wizard(
    State(state): State<Arc<WebUiState>>,
    Json(req): Json<WizardRequest>,
) -> Response {
    let bundle = run_three_question_wizard(req.industry, req.cloud_stack, req.automation);
    let mut inner = state
        .inner
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());

    let ts = format_utc_rfc3339(now_epoch_s());
    let next_seq = inner.data.merkle_seq.saturating_add(1);
    let arg_desc = format!(
        "wizard:{:?}:{:?}:{:?}",
        req.industry, req.cloud_stack, req.automation
    );
    let entry = match state.append_merkle_locked(
        &mut inner,
        make_flight_event(
            next_seq,
            &ts,
            "user:local-admin@aegismesh.local",
            "camel-internal-v1",
            "ux/apply_preset",
            "three_question_wizard",
            "allow",
            KillSwitchLevel::None,
            "wizard_preset_applied",
            &arg_desc,
            vec!["policy_preset_updated".to_string()],
        ),
    ) {
        Ok(e) => e,
        Err(err) => {
            return (StatusCode::CONFLICT, Json(json!({"error": err}))).into_response();
        }
    };

    let mut next_data = inner.data.clone();
    next_data.merkle_seq = next_seq;
    next_data.last_merkle_root_digest = Some(entry.checkpoint.root_digest.as_prefixed_string());
    next_data.wizard_selection = WizardSelection {
        industry: req.industry,
        cloud_stack: req.cloud_stack,
        automation: req.automation,
    };
    next_data.spend_cap.monthly_cap_usd = bundle.default_monthly_llm_cap_usd;
    next_data.preset = bundle.clone();

    if let Err(err) = state.persist_state_locked(&next_data) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": err})),
        )
            .into_response();
    }
    inner.data = next_data;

    let spend_decision = evaluate_llm_spend_cap(
        inner.data.spend_cap.monthly_cap_usd,
        inner.data.spend_cap.spent_usd,
        inner.data.spend_cap.fast_model_grace_remaining_usd,
    )
    .ok();

    Json(json!({
        "saved": true,
        "wizard_selection": inner.data.wizard_selection,
        "preset": bundle,
        "spend_cap": inner.data.spend_cap,
        "spend_decision": spend_decision,
        "merkle_entry_id": entry.entry_core.entry_id,
        "merkle_leaf_digest": entry.leaf_digest.as_prefixed_string(),
        "merkle_tree_size": inner.raw_entries.len(),
    }))
    .into_response()
}

#[derive(Debug, Deserialize)]
struct SpendCapRequest {
    monthly_cap_usd: f64,
    spent_usd: f64,
    #[serde(default)]
    fast_model_grace_remaining_usd: Option<f64>,
}

async fn handle_post_spend_cap(
    State(state): State<Arc<WebUiState>>,
    Json(req): Json<SpendCapRequest>,
) -> Response {
    let mut inner = state
        .inner
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let grace = req
        .fast_model_grace_remaining_usd
        .unwrap_or(inner.data.spend_cap.fast_model_grace_remaining_usd);
    if req.monthly_cap_usd > 100_000.0 || req.spent_usd > 100_000.0 || grace > 100_000.0 {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "spend values exceed single-box cap ceiling ($100,000)"})),
        )
            .into_response();
    }
    let decision = match evaluate_llm_spend_cap(req.monthly_cap_usd, req.spent_usd, grace) {
        Ok(d) => d,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": e.to_string()})),
            )
                .into_response();
        }
    };
    let mut next_data = inner.data.clone();
    next_data.spend_cap = SpendCapState {
        monthly_cap_usd: req.monthly_cap_usd,
        spent_usd: req.spent_usd,
        fast_model_grace_remaining_usd: grace,
    };
    if let Err(err) = state.persist_state_locked(&next_data) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": err})),
        )
            .into_response();
    }
    inner.data = next_data;
    Json(json!({
        "saved": true,
        "spend_cap": inner.data.spend_cap,
        "decision": decision,
    }))
    .into_response()
}

#[derive(Debug, Deserialize)]
struct UndoCardRequest {
    reason: String,
    #[serde(default)]
    webauthn_assertion: Option<WebAuthnAssertion>,
}

async fn handle_undo_card(
    State(state): State<Arc<WebUiState>>,
    AxumPath(card_id): AxumPath<String>,
    Json(req): Json<UndoCardRequest>,
) -> Response {
    let trimmed_reason = req.reason.trim();
    if trimmed_reason.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "Undo requires a non-empty plain-English reason for the audit log"})),
        )
            .into_response();
    }
    if trimmed_reason.chars().count() > MAX_REASON_CHARS {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": format!("reason exceeds {MAX_REASON_CHARS} characters")})),
        )
            .into_response();
    }

    let mut inner = state
        .inner
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if inner.recorder.is_none() {
        return (
            StatusCode::CONFLICT,
            Json(json!({"error": "cannot execute Undo while Merkle chain integrity check is failed"})),
        )
            .into_response();
    }

    let Some(card_idx) = inner
        .data
        .action_cards
        .iter()
        .position(|c| c.card.card_id == card_id)
    else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({"error": format!("unknown ActionCard `{card_id}`")})),
        )
            .into_response();
    };

    let card_snapshot = inner.data.action_cards[card_idx].card.clone();
    let rule_id = inner.data.action_cards[card_idx].rule_id.clone();

    let Some(mut ctrl_clone) = inner.data.controllers.get(&rule_id).cloned() else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": format!("missing autonomy controller for rule `{rule_id}`")})),
        )
            .into_response();
    };
    if !matches!(
        ctrl_clone.state,
        AutonomyState::Canary | AutonomyState::Enforce | AutonomyState::Draining
    ) {
        return (
            StatusCode::CONFLICT,
            Json(json!({
                "error": format!("rule `{rule_id}` is already in {:?} state (cannot Undo twice)", ctrl_clone.state),
                "rule_state": ctrl_clone.state,
            })),
        )
            .into_response();
    }

    let expected_hash = Digest::compute(
        DigestAlgorithm::Sha256,
        format!("undo:{card_id}:{rule_id}").as_bytes(),
    );
    let primary_cred_key = WebAuthnPublicKey::from_p256_verifying_key(
        state.keys.approver_primary.verifying_key(),
        Some("local-yk-primary".to_string()),
    )
    .counter_key();
    let mut policy_clone = state.keys.webauthn_policy.clone();
    policy_clone.sign_counts = inner.data.webauthn_sign_counts.clone();
    // Preserve monotonicity when upgrading legacy state.json files that predate per-key sign_counts.
    if inner.data.webauthn_sign_count > 1 && policy_clone.stored_sign_count(&primary_cred_key) == 0
    {
        policy_clone
            .sign_counts
            .insert(primary_cred_key.clone(), inner.data.webauthn_sign_count);
    }

    let assertion = match req.webauthn_assertion {
        Some(external) => external,
        None => {
            let base_count = inner
                .data
                .webauthn_sign_count
                .max(policy_clone.stored_sign_count(&primary_cred_key));
            let Some(next_count) = base_count.checked_add(1) else {
                return (
                    StatusCode::FORBIDDEN,
                    Json(json!({"error": "WebAuthn L3 signCount saturated at u32::MAX; re-enroll hardware credential"})),
                )
                    .into_response();
            };
            WebAuthnAssertion::sign_es256(
                "local-admin@aegismesh.local",
                TENANT_ID,
                LOCAL_WEBAUTHN_RP_ID,
                LOCAL_WEBAUTHN_ORIGIN,
                expected_hash,
                WEBAUTHN_FLAGS_L3_HARDWARE,
                next_count,
                Some("local-yk-primary".to_string()),
                &state.keys.approver_primary,
            )
        }
    };

    let now_s = now_epoch_s();
    let receipt = match execute_one_click_undo_monotonic(
        &card_snapshot,
        &mut ctrl_clone,
        trimmed_reason,
        Some(&assertion),
        Some(&mut policy_clone),
        now_s,
    ) {
        Ok(r) => r,
        Err(aegis_ux::UxError::WebAuthnRequired) => {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({"error": "WebAuthn L3 (BE=0, BS=0, UV=true) cryptographic signature or monotonic signCount verification failed"})),
            )
                .into_response();
        }
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": e.to_string()})),
            )
                .into_response();
        }
    };
    let next_sign_count = inner
        .data
        .webauthn_sign_count
        .max(policy_clone.stored_sign_count(&primary_cred_key));

    let ts_utc = format_utc_rfc3339(now_s);
    let next_seq = inner.data.merkle_seq.saturating_add(1);
    let arg_payload = format!(
        "card={card_id}|rule={rule_id}|reason={trimmed_reason}|audit={}",
        receipt.audit_digest
    );
    let merkle_entry = match state.append_merkle_locked(
        &mut inner,
        make_flight_event(
            next_seq,
            &ts_utc,
            &format!("user:{}", receipt.exception.approved_by),
            "camel-internal-v1",
            "autonomy/undo_rollback",
            &rule_id,
            "allow",
            KillSwitchLevel::None,
            "operator_one_click_undo_to_simulate",
            &arg_payload,
            vec![
                "rule_state_simulate".to_string(),
                "scoped_exception_created".to_string(),
            ],
        ),
    ) {
        Ok(e) => e,
        Err(err) => {
            return (StatusCode::CONFLICT, Json(json!({"error": err}))).into_response();
        }
    };

    let mut next_data = inner.data.clone();
    next_data.webauthn_sign_count = next_sign_count;
    next_data.webauthn_sign_counts = policy_clone.sign_counts;
    next_data.merkle_seq = next_seq;
    next_data.last_merkle_root_digest =
        Some(merkle_entry.checkpoint.root_digest.as_prefixed_string());
    next_data.controllers.insert(rule_id.clone(), ctrl_clone);
    next_data.exceptions.push(receipt.exception.clone());
    let mc = &mut next_data.action_cards[card_idx];
    mc.card.status = "RESTORED_TO_MONITOR".to_string();
    mc.last_rollback_elapsed_ms = Some(receipt.rollback.elapsed_ms);
    mc.last_audit_digest = Some(receipt.audit_digest.as_prefixed_string());
    mc.last_merkle_entry_id = Some(merkle_entry.entry_core.entry_id.clone());
    mc.undone_at_utc = Some(ts_utc);
    mc.undone_reason = Some(trimmed_reason.to_string());

    if let Err(err) = state.persist_state_locked(&next_data) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": err})),
        )
            .into_response();
    }
    inner.data = next_data;

    let ed_sig_bytes = decode_strict_base64(&merkle_entry.signature_set[0].sig_b64)
        .map(|b| b.len())
        .unwrap_or(0);
    let mldsa65_sig_bytes = decode_strict_base64(&merkle_entry.signature_set[1].sig_b64)
        .map(|b| b.len())
        .unwrap_or(0);

    Json(json!({
        "ok": true,
        "card_id": card_id,
        "rule_id": rule_id,
        "rule_state": AutonomyState::Simulate,
        "receipt": receipt,
        "merkle_entry_id": merkle_entry.entry_core.entry_id,
        "merkle_leaf_digest": merkle_entry.leaf_digest.as_prefixed_string(),
        "merkle_root_digest": merkle_entry.checkpoint.root_digest.as_prefixed_string(),
        "merkle_tree_size": inner.raw_entries.len(),
        "ed25519_sig_bytes": ed_sig_bytes,
        "mldsa65_sig_bytes": mldsa65_sig_bytes,
    }))
    .into_response()
}

#[derive(Debug, Deserialize)]
struct ReplayRequest {
    #[serde(default)]
    contains: String,
    #[serde(default)]
    class_uid: Option<u16>,
    #[serde(default)]
    min_http_error_status: Option<u16>,
    #[serde(default)]
    tool_name: Option<String>,
}

async fn handle_post_replay(
    State(state): State<Arc<WebUiState>>,
    Json(req): Json<ReplayRequest>,
) -> Response {
    let summary_contains = if req.contains.trim().is_empty() {
        Vec::new()
    } else {
        vec![req.contains.trim().to_string()]
    };
    let match_tool_names = match req.tool_name.as_deref().map(str::trim) {
        Some(t) if !t.is_empty() => vec![t.to_string()],
        _ => Vec::new(),
    };
    let rule = CandidateRule {
        rule_id: "ui-preview-candidate".to_string(),
        target_class_uid: req.class_uid,
        summary_contains,
        match_tool_names,
        min_http_error_status: req.min_http_error_status,
    };
    let window_end_s = state
        .ocsf_events
        .iter()
        .map(|e| e.timestamp_s)
        .max()
        .unwrap_or(0);
    let metrics = replay_24h_ocsf(&state.ocsf_events, window_end_s, &rule, None);
    let matched_events: Vec<&OcsfEvent> = state
        .ocsf_events
        .iter()
        .filter(|e| {
            e.timestamp_s >= window_end_s.saturating_sub(86_400) && e.timestamp_s <= window_end_s
        })
        .filter(|e| rule.matches(e))
        .collect();
    let g2_prod_ok = metrics.est_fp_rate <= aegis_autonomy::MAX_FP_RATE_PROD;
    let g2_smb_ok = metrics.est_fp_rate <= aegis_autonomy::MAX_FP_RATE_SMB;

    Json(json!({
        "rule": rule,
        "window_end_s": window_end_s,
        "metrics": metrics,
        "g2_prod_ceiling_pass": g2_prod_ok,
        "g2_smb_ceiling_pass": g2_smb_ok,
        "matched_events": matched_events,
    }))
    .into_response()
}

#[derive(Debug, Deserialize)]
struct ScanEmailRequest {
    raw_email: String,
}

async fn handle_post_scan_email(Json(req): Json<ScanEmailRequest>) -> Response {
    if req.raw_email.trim().is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "raw_email must not be empty"})),
        )
            .into_response();
    }
    let worker = IcesEmailWorker::default();
    match worker.inspect_raw_email(req.raw_email.as_bytes(), None, None) {
        Ok(report) => Json(json!({ "report": report })).into_response(),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": e.to_string()})),
        )
            .into_response(),
    }
}

#[derive(Debug, Deserialize)]
struct CheckCveRequest {
    package: String,
    version: String,
}

async fn handle_post_check_cve(Json(req): Json<CheckCveRequest>) -> Response {
    let pkg = req.package.trim();
    let ver = req.version.trim();
    if pkg.is_empty() || ver.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "package and version are required"})),
        )
            .into_response();
    }
    match check_mcp_cve_floor_strict(pkg, ver) {
        Ok(None) => Json(json!({
            "status": "ok",
            "package": pkg,
            "version": ver,
            "message": "Meets or exceeds minimum safe version floor (or package is unmonitored).",
        }))
        .into_response(),
        Ok(Some(v)) => Json(json!({
            "status": "vulnerable",
            "package": v.package,
            "installed": format!("{}.{}.{}", v.installed.0, v.installed.1, v.installed.2),
            "minimum": format!("{}.{}.{}", v.minimum.0, v.minimum.1, v.minimum.2),
            "cve": v.cve,
        }))
        .into_response(),
        Err(reason) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({
                "status": "invalid_version",
                "package": pkg,
                "version": ver,
                "error": reason,
            })),
        )
            .into_response(),
    }
}

#[derive(Debug, Deserialize)]
struct ValidateRoeRequest {
    #[serde(default)]
    job_id: Option<String>,
    engine_adapter: String,
    mode: ValidationMode,
    cidr: String,
    asset_rings: Vec<AssetRing>,
    #[serde(default = "default_true")]
    include_l0_l2_hard_deny: bool,
    #[serde(default = "default_true")]
    block_cloud_imds: bool,
    #[serde(default)]
    allow_third_party_egress: bool,
    #[serde(default = "default_one")]
    approver_count: u8,
    #[serde(default)]
    tamper_webauthn_signature: bool,
    #[serde(default)]
    allow_single_tenant_byo_agpl: bool,
    #[serde(default = "default_ttl")]
    ttl_seconds: u32,
}

fn default_true() -> bool {
    true
}
fn default_one() -> u8 {
    1
}
fn default_ttl() -> u32 {
    600
}

fn validation_error_category(err: &ValidationError) -> &'static str {
    match err {
        ValidationError::PurdueOtHardDeny => "purdue_l0_l2_hard_deny",
        ValidationError::HardDenyMissing(_) => "hard_deny_tampered",
        ValidationError::EgressDenied { .. } | ValidationError::InvalidCidr(_) => {
            "ssrf_egress_deny"
        }
        ValidationError::EngineAdapterRejected { .. } => "engine_adapter_rejected",
        ValidationError::QuorumFailed { .. } => "webauthn_quorum_failed",
        ValidationError::LeaseExpiredFailClosed => "kill_switch_l4_fail_closed",
        ValidationError::RoeViolation(_) => "roe_envelope_violation",
        ValidationError::BlindModeViolation(_) => "blind_mode_violation",
        ValidationError::HashError(_) => "hash_error",
    }
}

async fn handle_post_validate_roe(
    State(state): State<Arc<WebUiState>>,
    Json(req): Json<ValidateRoeRequest>,
) -> Response {
    let job_id = req
        .job_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("val-2026-12-05-ui01")
        .to_string();
    let purdue_levels = if req.include_l0_l2_hard_deny {
        vec![PurdueLevel::L0, PurdueLevel::L1, PurdueLevel::L2]
    } else {
        vec![PurdueLevel::L0]
    };
    let virtual_patch_ref = if req.mode == ValidationMode::FixAndProve {
        Some(VirtualPatchRef {
            patch_id: "vp-2026-12-05-0019".to_string(),
            phase: VirtualPatchPhase::PostPatch,
        })
    } else {
        None
    };

    let mut job = ValidationJob {
        job_id: job_id.clone(),
        tenant_id: TENANT_ID.to_string(),
        engine_adapter: req.engine_adapter.clone(),
        mode: req.mode,
        blind: req.mode == ValidationMode::BlindScoring,
        virtual_patch_ref,
        target_allowlist: TargetAllowlist {
            cidrs: if req.cidr.trim().is_empty() {
                vec![]
            } else {
                vec![req.cidr.trim().to_string()]
            },
            asset_rings: req.asset_rings,
        },
        hard_deny: HardDenySpec {
            asset_rings: vec![AssetRing::OtCritical],
            purdue_levels,
            block_cloud_imds: req.block_cloud_imds,
            allow_third_party_egress: req.allow_third_party_egress,
        },
        roe_envelope: RoeEnvelope {
            technique_scope: vec!["CVE-2026-99999-probe".to_string()],
            allow_persistence: false,
            allow_data_exfiltration: false,
            max_steps: 25,
            max_requests_per_sec: 5,
            max_llm_tokens: 50_000,
        },
        ttl_seconds: req.ttl_seconds,
        spiffe_id: format!("spiffe://local.aegismesh/validation/{TENANT_ID}/{job_id}"),
        wimse_chain_digest: Digest::compute(DigestAlgorithm::Sha256, b"ui-roe-chain"),
        approver_webauthn_assertions: Vec::new(),
    };

    let action_hash = match job.canonical_action_hash() {
        Ok(h) => h,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"admitted": false, "error": e.to_string()})),
            )
                .into_response();
        }
    };

    if req.approver_count >= 1 {
        let mut a1 = WebAuthnAssertion::sign_es256(
            "local-admin@aegismesh.local",
            TENANT_ID,
            LOCAL_WEBAUTHN_RP_ID,
            LOCAL_WEBAUTHN_ORIGIN,
            action_hash.clone(),
            WEBAUTHN_FLAGS_L3_HARDWARE,
            10,
            Some("local-yk-primary".to_string()),
            &state.keys.approver_primary,
        );
        if req.tamper_webauthn_signature
            && let Ok(mut sig) = decode_strict_base64(&a1.signature_b64)
            && let Some(last) = sig.last_mut()
        {
            *last ^= 0x01;
            a1.signature_b64 = BASE64_STD.encode(sig);
        }
        job.approver_webauthn_assertions.push(a1);
    }
    if req.approver_count >= 2 {
        job.approver_webauthn_assertions
            .push(WebAuthnAssertion::sign_es256(
                "deputy-admin@aegismesh.local",
                TENANT_ID,
                LOCAL_WEBAUTHN_RP_ID,
                LOCAL_WEBAUTHN_ORIGIN,
                action_hash.clone(),
                WEBAUTHN_FLAGS_L3_HARDWARE,
                20,
                Some("local-yk-deputy".to_string()),
                &state.keys.approver_deputy,
            ));
    }

    let now_s = now_epoch_s();
    let Ok(ks) = KillSwitchState::new(now_s, 120) else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": "failed to initialize kill-switch lease"})),
        )
            .into_response();
    };
    let ctx = AdmissionContext {
        ot_and_mgmt_deny_cidrs: vec!["10.99.0.0/16".parse().expect("static CIDR")],
        allow_single_tenant_byo_agpl: req.allow_single_tenant_byo_agpl,
        max_allowed_ttl_seconds: 3600,
        webauthn_policy: state.keys.webauthn_policy.clone(),
    };

    match admit_validation_job(&job, &ks, &ctx, now_s, 1) {
        Ok(receipt) => Json(json!({
            "admitted": true,
            "job_id": receipt.job_id,
            "action_hash": receipt.action_hash.as_prefixed_string(),
            "verified_approvers": receipt.verified_approvers,
            "requires_dual_quorum": receipt.requires_dual_quorum,
            "parsed_allowlist": receipt.parsed_allowlist.iter().map(ToString::to_string).collect::<Vec<_>>(),
        }))
        .into_response(),
        Err(err) => Json(json!({
            "admitted": false,
            "job_id": job.job_id,
            "action_hash": action_hash.as_prefixed_string(),
            "error_category": validation_error_category(&err),
            "error": err.to_string(),
        }))
        .into_response(),
    }
}
