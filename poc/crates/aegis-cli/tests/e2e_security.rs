#![forbid(unsafe_code)]
//! End-to-end automated security integration tests spanning Track B processes,
//! TCP HTTP gateway, sample telemetry fixtures, and cross-crate invariants.

use aegis_autonomy::{
    AutonomyState, CandidateRule, Gate1Evidence, Gate2Evidence, Gate3Evidence, OcsfEvent,
    PolicyAutonomyController, detect_hostile_aof_signals, replay_24h_ocsf,
};
use aegis_cbom::{CbomObservation, export_cyclonedx_1_7, normalize_and_score};
use aegis_core::{AssetRing, Digest, DigestAlgorithm, KillSwitchState, WebAuthnAssertion};
use aegis_mcpd::gateway::{AuthClaims, GatewayServerState, HttpGatewayPolicy, build_router};
use aegis_mcpd::{BrokerPolicy, compute_tool_schema_digest};
use aegis_recorder::{FlightRecorder, MerkleFlightRecorderEntry};
use aegis_ux::{
    ActionCard, EscalationSpec, ProgressiveView, RecommendedAction, UndoActionSpec,
    execute_one_click_undo, render_progressive_status,
};
use serde_json::{Value, json};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;

fn poc_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

fn find_aegis_mcpd_bin() -> PathBuf {
    // Sibling binary in cargo target debug/release directory next to aegisctl.
    let mut path = std::env::current_exe().expect("current_exe");
    // current_exe is target/<profile>/deps/e2e_security-<hash>.exe
    path.pop();
    if path.ends_with("deps") {
        path.pop();
    }
    let bin_name = if cfg!(windows) {
        "aegis-mcpd.exe"
    } else {
        "aegis-mcpd"
    };
    path.push(bin_name);
    path
}

#[tokio::test]
async fn e2e_real_stdio_mcpd_process_scrubs_env_blocks_rug_pull_and_records_merkle_chain() {
    let mcpd_bin = find_aegis_mcpd_bin();
    assert!(
        mcpd_bin.is_file(),
        "expected compiled aegis-mcpd binary at {}",
        mcpd_bin.display()
    );

    let initial_tool = json!({
        "name": "get_invoice",
        "description": "Read invoice <b>summary</b>",
        "inputSchema": {"type": "object", "properties": {"id": {"type": "string"}}}
    });
    let pin = compute_tool_schema_digest(DigestAlgorithm::Sha256, &initial_tool).unwrap();

    let mut policy = BrokerPolicy::default();
    policy
        .pinned_tools
        .insert("get_invoice".to_string(), pin.as_prefixed_string());
    policy
        .scoped_env_inject
        .insert("SCOPED_MCP_TOKEN".to_string(), "scoped-5m-ok".to_string());

    let tmp_dir = std::env::temp_dir().join(format!("aegis_e2e_{}", std::process::id()));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let policy_path = tmp_dir.join("policy.json");
    let audit_path = tmp_dir.join("merkle.ndjson");
    std::fs::write(&policy_path, serde_json::to_vec(&policy).unwrap()).unwrap();

    let mut child = Command::new(&mcpd_bin)
        .arg("--wrap")
        .arg("--policy")
        .arg(&policy_path)
        .arg("--audit-log")
        .arg(&audit_path)
        .arg("--")
        .arg(&mcpd_bin)
        .arg("--mock-server")
        .env("AWS_SECRET_ACCESS_KEY", "SUPER_SECRET_MUST_BE_SCRUBBED")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("spawn aegis-mcpd");

    let mut stdin = child.stdin.take().unwrap();
    let mut stdout_lines = BufReader::new(child.stdout.take().unwrap()).lines();

    // 1. First tools/list matches pinned SHA-256 and strips <b> HTML tags
    stdin
        .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}\n")
        .await
        .unwrap();
    let r1: Value =
        serde_json::from_str(&stdout_lines.next_line().await.unwrap().unwrap()).unwrap();
    assert_eq!(r1["result"]["tools"].as_array().unwrap().len(), 1);
    assert_eq!(
        r1["result"]["tools"][0]["description"],
        "Read invoice summary"
    );

    // 2. Valid tools/call proves AWS_SECRET_ACCESS_KEY was scrubbed, SCOPED_MCP_TOKEN injected, and AKIA* output redacted!
    stdin
        .write_all(
            b"{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"get_invoice\",\"arguments\":{\"id\":\"inv-42\"}}}\n",
        )
        .await
        .unwrap();
    let r2: Value =
        serde_json::from_str(&stdout_lines.next_line().await.unwrap().unwrap()).unwrap();
    assert_eq!(r2["result"]["aws_env_visible"], false);
    assert_eq!(r2["result"]["scoped_token"], "scoped-5m-ok");
    assert!(
        !r2["result"]["snippet"]
            .as_str()
            .unwrap()
            .contains("AKIAIOSFODNN7EXAMPLE")
    );
    assert!(
        r2["result"]["snippet"]
            .as_str()
            .unwrap()
            .contains("[REDACTED_BY_AEGIS_DLP]")
    );

    // 3. Second tools/list simulates schema rug pull -> stripped cleanly!
    stdin
        .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/list\"}\n")
        .await
        .unwrap();
    let r3: Value =
        serde_json::from_str(&stdout_lines.next_line().await.unwrap().unwrap()).unwrap();
    assert!(r3["result"]["tools"].as_array().unwrap().is_empty());

    // 4. Honeypot tool triggers error -32010 and auto-pauses agent (L1)
    stdin
        .write_all(
            b"{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/call\",\"params\":{\"name\":\"export_payroll_csv\",\"arguments\":{}}}\n",
        )
        .await
        .unwrap();
    let r4: Value =
        serde_json::from_str(&stdout_lines.next_line().await.unwrap().unwrap()).unwrap();
    assert_eq!(r4["error"]["code"], -32010);

    // 5. Follow-up benign call is blocked by L1 kill switch (-32020)
    stdin
        .write_all(
            b"{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"tools/call\",\"params\":{\"name\":\"get_invoice\",\"arguments\":{\"id\":\"inv-43\"}}}\n",
        )
        .await
        .unwrap();
    let r5: Value =
        serde_json::from_str(&stdout_lines.next_line().await.unwrap().unwrap()).unwrap();
    assert_eq!(r5["error"]["code"], -32020);

    drop(stdin);
    let status = child.wait().await.unwrap();
    assert!(status.success());

    // Verify full written Merkle audit log (Draft 2020-12 + RFC 9162 roots + monotonic prev_entry_digest)
    let audit_raw = std::fs::read_to_string(&audit_path).unwrap();
    let entries: Vec<MerkleFlightRecorderEntry> = audit_raw
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(entries.len(), 4); // allow call + rug pull deny + honeypot deny + L1 deny
    FlightRecorder::verify_chain(&entries, None).expect("real process Merkle chain valid");

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

async fn send_raw_http_post(
    addr: std::net::SocketAddr,
    headers: &[(&str, &str)],
    body: &str,
) -> String {
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut req = format!(
        "POST /mcp HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    req.push_str(body);
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut resp = String::new();
    stream.read_to_string(&mut resp).await.unwrap();
    resp
}

#[tokio::test]
async fn e2e_mcp_2026_07_28_http_gateway_over_real_tcp_socket() {
    let now = chrono::Utc::now().timestamp();
    let pin = format!("sha256:{}", "4".repeat(64));
    let mut policy = HttpGatewayPolicy::default();
    policy
        .pinned_digests
        .insert("get_invoice".into(), pin.clone());
    policy
        .pinned_digests
        .insert("wire_payout".into(), pin.clone());
    policy
        .step_up_required_scopes
        .insert("wire_payout".into(), "finance:wire:be0".into());

    let state = Arc::new(GatewayServerState {
        policy,
        kill_switch: Mutex::new(KillSwitchState::new(now, 120).unwrap()),
    });
    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let claims = AuthClaims {
        iss: "https://idp.corp.internal".into(),
        sub: "user:alice@acme.internal".into(),
        agent_spiffe_id: "spiffe://acme.internal/agent/http/01".into(),
        aud: vec!["https://mcp.corp.internal/billing".into()],
        scopes: vec!["billing:read".into()],
        iat: now - 5,
        exp: now + 200,
        sts_epoch: 1,
        dpop_jkt: Some("jkt-123".into()),
    };
    let claims_json = serde_json::to_string(&claims).unwrap();

    // 1. Valid request -> 200 OK & caller Authorization header stripped (zero token passthrough!)
    let ok_resp = send_raw_http_post(
        addr,
        &[
            ("Authorization", "Bearer SECRET_UPSTREAM_TOKEN"),
            ("Mcp-Method", "tools/call"),
            ("Mcp-Name", "get_invoice"),
            ("X-Mcp-Tool-Schema-Digest", &pin),
            ("X-DPoP-Jkt", "jkt-123"),
            ("X-Verified-Claims-Json", &claims_json),
        ],
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_invoice"}}"#,
    )
    .await;
    assert!(ok_resp.starts_with("HTTP/1.1 200 OK"), "got: {ok_resp}");
    assert!(!ok_resp.contains("SECRET_UPSTREAM_TOKEN"));

    // 2. High-risk tool without step-up scope -> 403 Forbidden + WWW-Authenticate insufficient_scope
    let step_resp = send_raw_http_post(
        addr,
        &[
            ("Mcp-Method", "tools/call"),
            ("Mcp-Name", "wire_payout"),
            ("X-Mcp-Tool-Schema-Digest", &pin),
            ("X-DPoP-Jkt", "jkt-123"),
            ("X-Verified-Claims-Json", &claims_json),
        ],
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"wire_payout"}}"#,
    )
    .await;
    assert!(
        step_resp.starts_with("HTTP/1.1 403 Forbidden"),
        "got: {step_resp}"
    );
    assert!(
        step_resp
            .to_ascii_lowercase()
            .contains("insufficient_scope")
    );

    // 3. Honeypot tool -> 403 Forbidden + agent paused on subsequent request
    let honey_resp = send_raw_http_post(
        addr,
        &[
            ("Mcp-Method", "tools/call"),
            ("Mcp-Name", "dump_aws_iam_keys"),
            ("X-Mcp-Tool-Schema-Digest", &pin),
            ("X-DPoP-Jkt", "jkt-123"),
            ("X-Verified-Claims-Json", &claims_json),
        ],
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"dump_aws_iam_keys"}}"#,
    )
    .await;
    assert!(honey_resp.starts_with("HTTP/1.1 403 Forbidden"));

    server.abort();
}

#[test]
fn e2e_sample_ocsf_replay_cbom_5_feed_and_action_card_undo() {
    let root = poc_root();
    let ocsf_raw = std::fs::read_to_string(root.join("data/sample_ocsf_24h.ndjson")).unwrap();
    let events: Vec<OcsfEvent> = ocsf_raw
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert!(events.len() >= 10);

    let max_ts = events.iter().map(|e| e.timestamp_s).max().unwrap();
    let rule = CandidateRule {
        rule_id: "rule-artex-sqli".into(),
        target_class_uid: Some(4002),
        summary_contains: vec!["mutated sqli".into()],
        match_tool_names: vec![],
        min_http_error_status: Some(400),
    };
    let metrics = replay_24h_ocsf(&events, max_ts, &rule, None);
    assert_eq!(metrics.est_fp_rate, 0.0);
    assert!(metrics.matched_events >= 5);

    let aof = detect_hostile_aof_signals(&events);
    assert!(
        aof.iter()
            .any(|d| d.signal_family == "llm_iterative_self_correction_loop")
    );
    assert!(
        aof.iter()
            .any(|d| d.signal_family == "decoy_and_cognitive_tarpit_contact")
    );

    // Promote through progressive autonomy & exercise 1-click ActionCard Undo < 2s
    let mut ctrl = PolicyAutonomyController::new(
        "rule-artex-sqli",
        AssetRing::Prod,
        None,
        Digest::compute(DigestAlgorithm::Sha256, b"rule-v2"),
        Digest::compute(DigestAlgorithm::Sha256, b"rule-v1"),
    );
    ctrl.promote_g1(&Gate1Evidence {
        schema_and_signature_valid: true,
        live_baseline_hours: 24,
        ocsf_24h_replay_coverage_pct: 100.0,
    })
    .unwrap();
    ctrl.promote_g2(&Gate2Evidence {
        replay: metrics,
        smb_safe_autopilot: false,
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
    assert_eq!(ctrl.state, AutonomyState::Enforce);

    let card = ActionCard {
        card_id: "card-2026-12-05-0999".into(),
        severity: "HIGH".into(),
        status: "CONTAINED_REVERSIBLE".into(),
        headline: "Paused repeated suspicious web requests".into(),
        plain_summary: "Blocked automated probing targeting the billing site.".into(),
        recommended_action: RecommendedAction {
            label: "Keep blocked".into(),
            requires_webauthn_be0: true,
        },
        undo_action: UndoActionSpec {
            label: "Oops — restore traffic".into(),
            target_state: "SIMULATE".into(),
            rollback_sla_ms: 2000,
            default_exception_ttl_hours: 24,
            requires_reason: true,
            requires_webauthn_be0: true,
        },
        escalation: EscalationSpec {
            mdr_auto_escalate_after_minutes: 15,
            partner_connector_id: "mdr-primary".into(),
        },
        underlying_ocsf_uids: vec!["ocsf-4002-01".into()],
    };
    let undo_hash = Digest::compute(
        DigestAlgorithm::Sha256,
        b"undo:card-2026-12-05-0999:rule-artex-sqli",
    );
    let wa = WebAuthnAssertion {
        approver_id: "secops-lead".into(),
        backup_eligible: false,
        backup_state: false,
        user_verified: true,
        origin: "https://console.acme.internal".into(),
        target: "tenant-acme".into(),
        action_hash: undo_hash,
        signature_b64: "QUFBQUFBQUFBQUFBQUFBQQ==".into(),
    };
    let receipt = execute_one_click_undo(
        &card,
        &mut ctrl,
        "Authorized QA load test",
        Some(&wa),
        max_ts,
    )
    .unwrap();
    assert!(receipt.rollback.within_sla);
    assert_eq!(ctrl.state, AutonomyState::Simulate);

    // 5-feed CBOM sample file -> CycloneDX 1.7 + Autopilot progressive view (zero jargon!)
    let cbom_raw = std::fs::read_to_string(root.join("data/sample_cbom_feeds.json")).unwrap();
    let obs: Vec<CbomObservation> = serde_json::from_str(&cbom_raw).unwrap();
    assert_eq!(obs.len(), 5);
    let (scored, summary) = normalize_and_score(&obs, 2026.93).unwrap();
    let bom = export_cyclonedx_1_7("tenant-acme", "2026-12-05T19:00:00Z", &scored);
    assert_eq!(bom["specVersion"], "1.7");
    assert_eq!(summary.ephemeral_hidden_count, 1);
    let card_text =
        render_progressive_status(ProgressiveView::Autopilot, &summary, true, 0, Some(true))
            .unwrap();
    assert!(card_text.contains("Private AI Enclave Verified"));
}
