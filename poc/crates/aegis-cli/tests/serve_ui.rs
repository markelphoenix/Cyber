#![forbid(unsafe_code)]
//! HTTP integration tests for the ADR 0007 Single-Box Web Console (`aegisctl serve-ui`).

use aegis_cli::web_ui::{WebUiState, build_ui_router, parse_and_validate_bind_addr};
use aegis_core::{Digest, DigestAlgorithm, WEBAUTHN_FLAGS_L3_HARDWARE, WebAuthnAssertion};
use aegis_recorder::{FlightRecorder, MerkleFlightRecorderEntry};
use aegis_ux::lint_autopilot_vocabulary;
use p256::ecdsa::SigningKey as P256SigningKey;
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::task::JoinHandle;

static DIR_COUNTER: AtomicU64 = AtomicU64::new(1);

fn fresh_temp_dir(label: &str) -> PathBuf {
    let n = DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("aegis_ui_it_{label}_{}_{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

struct HttpResponse {
    status_line: String,
    status_code: u16,
    headers_raw: String,
    body: String,
}

impl HttpResponse {
    fn json(&self) -> Value {
        serde_json::from_str(&self.body)
            .unwrap_or_else(|e| panic!("invalid JSON body ({e}): {}", self.body))
    }
}

async fn send_http(
    addr: SocketAddr,
    method: &str,
    path: &str,
    host_override: Option<&str>,
    extra_headers: &[(&str, &str)],
    body: &str,
) -> HttpResponse {
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let host_owned = addr.to_string();
    let host = host_override.unwrap_or(&host_owned);
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    req.push_str(body);
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    let text = String::from_utf8(raw).unwrap();
    let (head, body_part) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status_line = head.lines().next().unwrap_or("").to_string();
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    HttpResponse {
        status_line,
        status_code,
        headers_raw: head.to_string(),
        body: body_part.to_string(),
    }
}

async fn spawn_ui(state_dir: PathBuf) -> (SocketAddr, JoinHandle<()>) {
    let state = Arc::new(WebUiState::open(state_dir, true).expect("open ui state"));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, build_ui_router(state)).await;
    });
    (addr, handle)
}

#[test]
fn loopback_bind_guard_rejects_non_loopback_unless_opted_in() {
    assert!(parse_and_validate_bind_addr("127.0.0.1:8088", false).is_ok());
    assert!(parse_and_validate_bind_addr("[::1]:8088", false).is_ok());
    assert!(parse_and_validate_bind_addr("0.0.0.0:8088", false).is_err());
    assert!(parse_and_validate_bind_addr("192.168.1.10:8088", false).is_err());
    let (addr, is_lb) = parse_and_validate_bind_addr("0.0.0.0:8088", true).unwrap();
    assert_eq!(addr.port(), 8088);
    assert!(!is_lb);
}

#[tokio::test]
async fn serve_ui_static_assets_are_airgap_safe_strict_csp_and_jargon_free_in_autopilot() {
    let dir = fresh_temp_dir("assets");
    let (addr, srv) = spawn_ui(dir.clone()).await;

    let html = send_http(addr, "GET", "/", None, &[], "").await;
    assert_eq!(html.status_code, 200, "{}", html.status_line);
    let hdr_low = html.headers_raw.to_ascii_lowercase();
    assert!(hdr_low.contains("content-security-policy:"));
    assert!(hdr_low.contains("script-src 'self'"));
    assert!(!hdr_low.contains("unsafe-inline"));
    assert!(hdr_low.contains("x-frame-options: deny"));
    assert!(hdr_low.contains("x-content-type-options: nosniff"));
    // Zero external CDN references (no https:// or http:// script/link tags)
    assert!(!html.body.contains("https://"));
    assert!(!html.body.contains("http://"));

    // Verify Autopilot section HTML text omits ADR 0007 forbidden acronyms
    let start = html.body.find("id=\"view-autopilot\"").unwrap();
    let end = html.body.find("id=\"view-guided\"").unwrap();
    let autopilot_html = &html.body[start..end];
    // Strip tags before running the ADR 0007 vocabulary linter
    let mut plain = String::new();
    let mut in_tag = false;
    for ch in autopilot_html.chars() {
        match ch {
            '<' => {
                in_tag = true;
                plain.push(' ');
            }
            '>' => in_tag = false,
            _ if !in_tag => plain.push(ch),
            _ => {}
        }
    }
    lint_autopilot_vocabulary(&plain).expect("Autopilot HTML copy must omit protocol jargon");

    let css = send_http(addr, "GET", "/assets/app.css", None, &[], "").await;
    assert_eq!(css.status_code, 200);
    assert!(!css.body.contains("https://") && !css.body.contains("http://"));

    let js = send_http(addr, "GET", "/assets/app.js", None, &[], "").await;
    assert_eq!(js.status_code, 200);
    // Avoid untrusted innerHTML interpolation in UI code
    assert!(!js.body.contains("innerHTML"));

    // Verify /api/state autopilot progressive text & card copy pass jargon linter
    let st = send_http(addr, "GET", "/api/state", None, &[], "").await;
    assert_eq!(st.status_code, 200);
    let sj = st.json();
    lint_autopilot_vocabulary(sj["progressive_status"]["autopilot"].as_str().unwrap()).unwrap();
    assert_eq!(sj["merkle_summary"]["tree_size"], 2);
    assert_eq!(sj["merkle_summary"]["chain_valid"], true);

    // DNS rebinding guard: non-loopback Host header rejected on GET
    let rebind = send_http(
        addr,
        "GET",
        "/api/state",
        Some("attacker.example:8088"),
        &[],
        "",
    )
    .await;
    assert_eq!(rebind.status_code, 403);

    srv.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn serve_ui_origin_guard_blocks_cross_origin_missing_null_and_port_mismatch_posts() {
    let dir = fresh_temp_dir("origin");
    let (addr, srv) = spawn_ui(dir.clone()).await;
    let body =
        r#"{"industry":"healthcare_clinic","cloud_stack":"microsoft365","automation":"strict"}"#;

    // 1. Missing Origin -> 403
    let r_missing = send_http(
        addr,
        "POST",
        "/api/wizard",
        None,
        &[("Content-Type", "application/json")],
        body,
    )
    .await;
    assert_eq!(r_missing.status_code, 403);

    // 2. Cross-origin Origin -> 403
    let r_evil = send_http(
        addr,
        "POST",
        "/api/wizard",
        None,
        &[
            ("Content-Type", "application/json"),
            ("Origin", "http://evil.example"),
        ],
        body,
    )
    .await;
    assert_eq!(r_evil.status_code, 403);

    // 3. Subdomain / prefix spoof Origin -> 403
    let r_spoof = send_http(
        addr,
        "POST",
        "/api/wizard",
        None,
        &[
            ("Content-Type", "application/json"),
            ("Origin", "http://127.0.0.1.evil.example"),
        ],
        body,
    )
    .await;
    assert_eq!(r_spoof.status_code, 403);

    // 4. Null Origin (sandboxed iframe CSRF) -> 403
    let r_null = send_http(
        addr,
        "POST",
        "/api/wizard",
        None,
        &[("Content-Type", "application/json"), ("Origin", "null")],
        body,
    )
    .await;
    assert_eq!(r_null.status_code, 403);

    // 5. Wrong localhost port -> 403
    let r_port = send_http(
        addr,
        "POST",
        "/api/wizard",
        None,
        &[
            ("Content-Type", "application/json"),
            ("Origin", "http://127.0.0.1:9"),
        ],
        body,
    )
    .await;
    assert_eq!(r_port.status_code, 403);

    // 6. Sec-Fetch-Site: cross-site even with matching Origin -> 403
    let same_origin = format!("http://{addr}");
    let r_sfs = send_http(
        addr,
        "POST",
        "/api/wizard",
        None,
        &[
            ("Content-Type", "application/json"),
            ("Origin", &same_origin),
            ("Sec-Fetch-Site", "cross-site"),
        ],
        body,
    )
    .await;
    assert_eq!(r_sfs.status_code, 403);

    // 7. Non-loopback Host + matching Origin (DNS rebinding POST) -> 403
    let r_rebind = send_http(
        addr,
        "POST",
        "/api/wizard",
        Some("rebind.evil.example:8088"),
        &[
            ("Content-Type", "application/json"),
            ("Origin", "http://rebind.evil.example:8088"),
        ],
        body,
    )
    .await;
    assert_eq!(r_rebind.status_code, 403);

    // Confirm state was never mutated by any rejected POST
    let st = send_http(addr, "GET", "/api/state", None, &[], "")
        .await
        .json();
    assert_eq!(st["wizard_selection"]["industry"], "saas_startup");
    assert_eq!(st["merkle_summary"]["tree_size"], 2);

    srv.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn serve_ui_wizard_spend_cap_undo_persist_across_restart_and_verify_dual_pqc_merkle() {
    let dir = fresh_temp_dir("persist");

    // --- Boot 1 ---
    let (addr1, srv1) = spawn_ui(dir.clone()).await;
    let origin1 = format!("http://{addr1}");
    let post_hdrs = [
        ("Content-Type", "application/json"),
        ("Origin", origin1.as_str()),
        ("Sec-Fetch-Site", "same-origin"),
    ];

    // Apply 3-question wizard preset (Healthcare / M365 / Strict)
    let wiz = send_http(
        addr1,
        "POST",
        "/api/wizard",
        None,
        &post_hdrs,
        r#"{"industry":"healthcare_clinic","cloud_stack":"microsoft365","automation":"strict"}"#,
    )
    .await;
    assert_eq!(wiz.status_code, 200, "{}", wiz.body);
    let wj = wiz.json();
    assert_eq!(wj["preset"]["preset_name"], "Healthcare / Clinic");
    assert_eq!(wj["preset"]["strict_vrl_phi_tokenization"], true);
    assert_eq!(wj["preset"]["require_dual_party_quorum"], true);
    assert_eq!(wj["merkle_tree_size"], 3);

    // Invalid spend cap rejected with 400
    let bad_cap = send_http(
        addr1,
        "POST",
        "/api/spend-cap",
        None,
        &post_hdrs,
        r#"{"monthly_cap_usd":0,"spent_usd":10,"fast_model_grace_remaining_usd":0}"#,
    )
    .await;
    assert_eq!(bad_cap.status_code, 400);
    let neg_spent = send_http(
        addr1,
        "POST",
        "/api/spend-cap",
        None,
        &post_hdrs,
        r#"{"monthly_cap_usd":50,"spent_usd":-1,"fast_model_grace_remaining_usd":0}"#,
    )
    .await;
    assert_eq!(neg_spent.status_code, 400);

    // Valid spend cap reaching hard deterministic fallback
    let ok_cap = send_http(
        addr1,
        "POST",
        "/api/spend-cap",
        None,
        &post_hdrs,
        r#"{"monthly_cap_usd":50,"spent_usd":50,"fast_model_grace_remaining_usd":0}"#,
    )
    .await;
    assert_eq!(ok_cap.status_code, 200);
    let cj = ok_cap.json();
    assert_eq!(cj["decision"]["tier"], "TierADeterministicOnly");
    assert_eq!(cj["decision"]["drops_or_closes_alerts"], false);

    // ActionCard Undo error paths: unknown card -> 404, blank reason -> 400, forged external WebAuthn -> 403
    let u_404 = send_http(
        addr1,
        "POST",
        "/api/action-cards/nonexistent/undo",
        None,
        &post_hdrs,
        r#"{"reason":"test"}"#,
    )
    .await;
    assert_eq!(u_404.status_code, 404);

    let u_blank = send_http(
        addr1,
        "POST",
        "/api/action-cards/card-2026-12-05-0184/undo",
        None,
        &post_hdrs,
        r#"{"reason":"   "}"#,
    )
    .await;
    assert_eq!(u_blank.status_code, 400);

    let attacker_sk = P256SigningKey::from_bytes(&[0x99u8; 32].into()).unwrap();
    let expected_hash = Digest::compute(
        DigestAlgorithm::Sha256,
        b"undo:card-2026-12-05-0184:rule-travel-signin-01",
    );
    let forged_wa = WebAuthnAssertion::sign_es256(
        "local-admin@aegismesh.local",
        "tenant-local-singlebox",
        "console.local.aegismesh",
        "https://console.local.aegismesh",
        expected_hash,
        WEBAUTHN_FLAGS_L3_HARDWARE,
        999,
        Some("local-yk-primary".into()),
        &attacker_sk,
    );
    let u_forged = send_http(
        addr1,
        "POST",
        "/api/action-cards/card-2026-12-05-0184/undo",
        None,
        &post_hdrs,
        &json!({"reason": "Spoofed key attempt", "webauthn_assertion": forged_wa}).to_string(),
    )
    .await;
    assert_eq!(u_forged.status_code, 403, "{}", u_forged.body);

    // Legitimate 1-click Undo transitions rule -> SIMULATE and appends dual-signed Ed25519 + ML-DSA-65 Merkle entry
    let u_ok = send_http(
        addr1,
        "POST",
        "/api/action-cards/card-2026-12-05-0184/undo",
        None,
        &post_hdrs,
        r#"{"reason":"Confirmed Alex Rivera travel to Tokyo"}"#,
    )
    .await;
    assert_eq!(u_ok.status_code, 200, "{}", u_ok.body);
    let uj = u_ok.json();
    assert_eq!(uj["rule_state"], "SIMULATE");
    assert_eq!(uj["receipt"]["rollback"]["within_sla"], true);
    assert_eq!(uj["receipt"]["exception"]["silently_suppressed"], false);
    assert_eq!(uj["ed25519_sig_bytes"], 64);
    assert_eq!(uj["mldsa65_sig_bytes"], 3309);
    assert_eq!(uj["merkle_tree_size"], 4);

    // Repeating Undo on already-simulated rule -> 409 Conflict
    let u_dup = send_http(
        addr1,
        "POST",
        "/api/action-cards/card-2026-12-05-0184/undo",
        None,
        &post_hdrs,
        r#"{"reason":"Duplicate"}"#,
    )
    .await;
    assert_eq!(u_dup.status_code, 409);

    srv1.abort();

    // --- Boot 2 (Restart against same state_dir) ---
    let (addr2, srv2) = spawn_ui(dir.clone()).await;
    let origin2 = format!("http://{addr2}");
    let post_hdrs2 = [
        ("Content-Type", "application/json"),
        ("Origin", origin2.as_str()),
        ("Sec-Fetch-Site", "same-origin"),
    ];

    let st2 = send_http(addr2, "GET", "/api/state", None, &[], "")
        .await
        .json();
    assert_eq!(st2["wizard_selection"]["industry"], "healthcare_clinic");
    assert_eq!(st2["wizard_selection"]["cloud_stack"], "microsoft365");
    assert_eq!(st2["wizard_selection"]["automation"], "strict");
    assert_eq!(st2["spend_cap"]["monthly_cap_usd"], 50.0);
    assert_eq!(st2["spend_cap"]["spent_usd"], 50.0);
    assert_eq!(st2["action_cards"][0]["rule_state"], "SIMULATE");
    assert_eq!(st2["action_cards"][0]["can_undo"], false);
    assert_eq!(
        st2["action_cards"][0]["undone_reason"],
        "Confirmed Alex Rivera travel to Tokyo"
    );
    assert_eq!(st2["merkle_summary"]["tree_size"], 4);
    assert_eq!(st2["merkle_summary"]["chain_valid"], true);

    // Verify full Merkle chain + inclusion proofs via POST /api/merkle/verify
    let ver = send_http(addr2, "POST", "/api/merkle/verify", None, &post_hdrs2, "{}").await;
    assert_eq!(ver.status_code, 200, "{}", ver.body);
    let vj = ver.json();
    assert_eq!(vj["valid"], true);
    assert_eq!(vj["entries_verified"], 4);
    assert_eq!(vj["inclusion_proofs_verified"], 4);

    // Also verify merkle.ndjson directly from disk using aegis-recorder
    let ndjson = std::fs::read_to_string(dir.join("merkle.ndjson")).unwrap();
    let disk_entries: Vec<MerkleFlightRecorderEntry> = ndjson
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(disk_entries.len(), 4);
    FlightRecorder::verify_chain(&disk_entries, None).expect("disk chain structurally valid");

    // Test Guided Operator & SecOps Power interactive endpoints
    let replay = send_http(
        addr2,
        "POST",
        "/api/replay",
        None,
        &post_hdrs2,
        r#"{"contains":"mutated sqli","class_uid":4002,"min_http_error_status":400}"#,
    )
    .await;
    assert_eq!(replay.status_code, 200);
    let rj = replay.json();
    assert!(rj["metrics"]["matched_events"].as_u64().unwrap() >= 5);
    assert_eq!(rj["g2_prod_ceiling_pass"], true);

    let eml_bad = send_http(
        addr2,
        "POST",
        "/api/scan-email",
        None,
        &post_hdrs2,
        r#"{"raw_email":"   "}"#,
    )
    .await;
    assert_eq!(eml_bad.status_code, 400);

    let eml = send_http(
        addr2,
        "POST",
        "/api/scan-email",
        None,
        &post_hdrs2,
        &json!({
            "raw_email": "From: ceo@acme.internal\r\nReply-To: thief@evil.example\r\nSubject: URGENT wire\r\nAuthentication-Results: mx; dmarc=fail\r\n\r\nhttps://microsoft.com/devicelogin\r\n"
        })
        .to_string(),
    )
    .await;
    assert_eq!(eml.status_code, 200);
    assert_eq!(eml.json()["report"]["action"], "quarantine");

    let cve_vuln = send_http(
        addr2,
        "POST",
        "/api/check-cve",
        None,
        &post_hdrs2,
        r#"{"package":"litellm","version":"1.84.0-rc1"}"#,
    )
    .await;
    assert_eq!(cve_vuln.status_code, 200);
    assert_eq!(cve_vuln.json()["status"], "vulnerable");

    let cve_bad = send_http(
        addr2,
        "POST",
        "/api/check-cve",
        None,
        &post_hdrs2,
        r#"{"package":"litellm","version":"not-semver"}"#,
    )
    .await;
    assert_eq!(cve_bad.status_code, 422);

    let cbom_dl = send_http(
        addr2,
        "GET",
        "/api/cbom/cyclonedx?download=1",
        None,
        &[],
        "",
    )
    .await;
    assert_eq!(cbom_dl.status_code, 200);
    assert!(
        cbom_dl
            .headers_raw
            .to_ascii_lowercase()
            .contains("content-disposition: attachment")
    );
    assert_eq!(cbom_dl.json()["specVersion"], "1.7");

    // ValidationJob ROE admission tester: valid dev admitted, OT/IMDS/NAT64/scopeweaver/tampered denied
    let roe_ok = send_http(
        addr2,
        "POST",
        "/api/validate-roe",
        None,
        &post_hdrs2,
        r#"{"engine_adapter":"atomic-red-team/v1","mode":"fix_and_prove","cidr":"10.42.16.0/24","asset_rings":["dev"],"approver_count":1}"#,
    )
    .await;
    assert_eq!(roe_ok.status_code, 200);
    assert_eq!(roe_ok.json()["admitted"], true);

    for (payload, expected_cat) in [
        (
            r#"{"engine_adapter":"atomic-red-team/v1","mode":"read_only_probe","cidr":"10.42.16.0/24","asset_rings":["ot-critical"],"approver_count":2}"#,
            "purdue_l0_l2_hard_deny",
        ),
        (
            r#"{"engine_adapter":"atomic-red-team/v1","mode":"read_only_probe","cidr":"169.254.169.254/32","asset_rings":["dev"],"approver_count":1}"#,
            "ssrf_egress_deny",
        ),
        (
            r#"{"engine_adapter":"atomic-red-team/v1","mode":"read_only_probe","cidr":"64:ff9b::169.254.169.254/128","asset_rings":["dev"],"approver_count":1}"#,
            "ssrf_egress_deny",
        ),
        (
            r#"{"engine_adapter":"cskwork/scopeweaver/v0.9.6","mode":"read_only_probe","cidr":"10.42.16.0/24","asset_rings":["dev"],"approver_count":1,"allow_single_tenant_byo_agpl":true}"#,
            "engine_adapter_rejected",
        ),
        (
            r#"{"engine_adapter":"atomic-red-team/v1","mode":"fix_and_prove","cidr":"10.42.16.0/24","asset_rings":["dev"],"approver_count":1,"tamper_webauthn_signature":true}"#,
            "webauthn_quorum_failed",
        ),
    ] {
        let r = send_http(
            addr2,
            "POST",
            "/api/validate-roe",
            None,
            &post_hdrs2,
            payload,
        )
        .await;
        assert_eq!(r.status_code, 200);
        let j = r.json();
        assert_eq!(j["admitted"], false, "expected denial for {payload}");
        assert_eq!(j["error_category"], expected_cat);
    }

    srv2.abort();

    // --- Boot 3: Tampering merkle.ndjson on disk is detected and blocks further appends ---
    let mut tampered_lines: Vec<String> = std::fs::read_to_string(dir.join("merkle.ndjson"))
        .unwrap()
        .lines()
        .map(str::to_string)
        .collect();
    tampered_lines[1] = tampered_lines[1].replace("export_payroll_csv", "tampered_tool_name");
    std::fs::write(dir.join("merkle.ndjson"), tampered_lines.join("\n") + "\n").unwrap();

    let (addr3, srv3) = spawn_ui(dir.clone()).await;
    let origin3 = format!("http://{addr3}");
    let post_hdrs3 = [
        ("Content-Type", "application/json"),
        ("Origin", origin3.as_str()),
    ];
    let h3 = send_http(addr3, "GET", "/api/health", None, &[], "")
        .await
        .json();
    assert_eq!(h3["chain_valid"], false);
    let v3 = send_http(addr3, "POST", "/api/merkle/verify", None, &post_hdrs3, "{}").await;
    assert_eq!(v3.status_code, 409);
    // Refuses to append Undo onto tampered chain!
    let u3 = send_http(
        addr3,
        "POST",
        "/api/action-cards/card-2026-12-05-0185/undo",
        None,
        &post_hdrs3,
        r#"{"reason":"Should fail on corrupt chain"}"#,
    )
    .await;
    assert_eq!(u3.status_code, 409);

    srv3.abort();
    let _ = std::fs::remove_dir_all(&dir);
}
