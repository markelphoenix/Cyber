#![forbid(unsafe_code)]
//! End-to-end automated security integration tests spanning Track B processes,
//! TCP HTTP gateway, sample telemetry fixtures, and cross-crate invariants.

use aegis_autonomy::{
    AutonomyState, CandidateRule, Gate1Evidence, Gate2Evidence, Gate3Evidence, OcsfEvent,
    PolicyAutonomyController, detect_hostile_aof_signals, replay_24h_ocsf,
};
use aegis_cbom::{CbomObservation, export_cyclonedx_1_7, normalize_and_score};
use aegis_core::{
    AssetRing, Digest, DigestAlgorithm, KillSwitchState, WEBAUTHN_FLAGS_L3_HARDWARE,
    WebAuthnAssertion, WebAuthnPublicKey, WebAuthnVerifierPolicy,
};
use aegis_mcpd::gateway::{
    AuthClaims, DpopReplayCache, GatewayServerState, HttpGatewayPolicy, build_router,
    compute_dpop_ath,
};
use aegis_mcpd::{BrokerPolicy, compute_tool_schema_digest};
use aegis_recorder::{DualCheckpointSigner, FlightRecorder, MerkleFlightRecorderEntry};
use aegis_tee::sign_es256_jwt;
use aegis_ux::{
    ActionCard, EscalationSpec, ProgressiveView, RecommendedAction, UndoActionSpec,
    execute_one_click_undo, render_progressive_status,
};
use aegis_validation::{
    HardDenySpec, RoeEnvelope, TargetAllowlist, ValidationJob, ValidationMode, VirtualPatchPhase,
    VirtualPatchRef,
};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature as P256Sig, SigningKey as P256SigningKey, VerifyingKey as P256Vk};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;

fn find_workspace_bin(base: &str) -> PathBuf {
    let mut path = std::env::current_exe().expect("current_exe");
    path.pop();
    if path.ends_with("deps") {
        path.pop();
    }
    let bin_name = if cfg!(windows) {
        format!("{base}.exe")
    } else {
        base.to_string()
    };
    path.push(bin_name);
    path
}

fn p256_vk_to_jwk(vk: &P256Vk) -> (Value, String) {
    let ep = vk.to_sec1_point(false);
    let bytes = ep.as_bytes();
    let x = B64URL.encode(&bytes[1..33]);
    let y = B64URL.encode(&bytes[33..65]);
    let thumb_json = format!(r#"{{"crv":"P-256","kty":"EC","x":"{x}","y":"{y}"}}"#);
    let d = Digest::compute(DigestAlgorithm::Sha256, thumb_json.as_bytes());
    let jkt = B64URL.encode(d.raw_bytes());
    (json!({"kty": "EC", "crv": "P-256", "x": x, "y": y}), jkt)
}

fn sign_dpop_proof(
    sk: &P256SigningKey,
    jwk: &Value,
    htu: &str,
    access_token: &str,
    now: i64,
    jti: &str,
) -> String {
    let hdr = json!({"alg": "ES256", "typ": "dpop+jwt", "jwk": jwk});
    let ath = compute_dpop_ath(access_token);
    let body = json!({"htm": "POST", "htu": htu, "ath": ath, "iat": now, "jti": jti});
    let input = format!(
        "{}.{}",
        B64URL.encode(serde_json::to_vec(&hdr).unwrap()),
        B64URL.encode(serde_json::to_vec(&body).unwrap())
    );
    let sig: P256Sig = sk.sign(input.as_bytes());
    format!("{input}.{}", B64URL.encode(sig.to_bytes()))
}

fn poc_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

fn find_aegis_mcpd_bin() -> PathBuf {
    find_workspace_bin("aegis-mcpd")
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

    let ed_seed = [0x33u8; 32];
    let pqc_seed = [0x44u8; 32];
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
        .env("AEGIS_SIGNER_ED25519_SEED_HEX", "33".repeat(32))
        .env("AEGIS_SIGNER_MLDSA65_SEED_HEX", "44".repeat(32))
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

    // 3b. Regression: cached tools/call for get_invoice AFTER rug pull MUST be blocked (-32011)!
    stdin
        .write_all(
            b"{\"jsonrpc\":\"2.0\",\"id\":31,\"method\":\"tools/call\",\"params\":{\"name\":\"get_invoice\",\"arguments\":{\"id\":\"inv-99\"}}}\n",
        )
        .await
        .unwrap();
    let r3b: Value =
        serde_json::from_str(&stdout_lines.next_line().await.unwrap().unwrap()).unwrap();
    assert_eq!(r3b["error"]["code"], -32011);

    // 3c. Malformed client JSON returns -32700 without killing the broker process
    stdin.write_all(b"{not-valid-json\n").await.unwrap();
    let r3c: Value =
        serde_json::from_str(&stdout_lines.next_line().await.unwrap().unwrap()).unwrap();
    assert_eq!(r3c["error"]["code"], -32700);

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

    // Verify full written Merkle audit log INCLUDING dual Ed25519 + ML-DSA-65 checkpoint signatures!
    let audit_raw = std::fs::read_to_string(&audit_path).unwrap();
    let entries: Vec<MerkleFlightRecorderEntry> = audit_raw
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(entries.len(), 5); // allow + rug pull deny + quarantined call deny + honeypot deny + L1 deny
    let expected_verifier = DualCheckpointSigner::from_seeds(
        "kms://local/aegis-mcpd-ed25519",
        ed_seed,
        "kms://local/aegis-mcpd-mldsa65",
        pqc_seed,
    )
    .verifier();
    FlightRecorder::verify_chain(&entries, Some(&expected_verifier))
        .expect("real process dual-signed Merkle chain valid");

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn e2e_stdio_mcpd_handles_interleaved_server_notifications_without_pin_bypass() {
    let mcpd_bin = find_aegis_mcpd_bin();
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

    let tmp_dir = std::env::temp_dir().join(format!("aegis_e2e_notif_{}", std::process::id()));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let policy_path = tmp_dir.join("policy.json");
    std::fs::write(&policy_path, serde_json::to_vec(&policy).unwrap()).unwrap();

    let mut child = Command::new(&mcpd_bin)
        .arg("--wrap")
        .arg("--policy")
        .arg(&policy_path)
        .arg("--")
        .arg(&mcpd_bin)
        .arg("--mock-server")
        .arg("--mock-emit-notification")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("spawn aegis-mcpd");

    let mut stdin = child.stdin.take().unwrap();
    let mut stdout_lines = BufReader::new(child.stdout.take().unwrap()).lines();

    stdin
        .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}\n")
        .await
        .unwrap();
    // First line out is the DLP-redacted server-initiated notification
    let notif: Value =
        serde_json::from_str(&stdout_lines.next_line().await.unwrap().unwrap()).unwrap();
    assert_eq!(notif["method"], "notifications/progress");
    assert_eq!(notif["params"]["token"], "[REDACTED_BY_AEGIS_DLP]");

    // Second line out MUST be the matched id=1 tools/list response WITH unpinned_evil stripped!
    let list_resp: Value =
        serde_json::from_str(&stdout_lines.next_line().await.unwrap().unwrap()).unwrap();
    assert_eq!(list_resp["id"], 1);
    let tools = list_resp["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 1);
    assert_eq!(tools[0]["name"], "get_invoice");
    assert_eq!(tools[0]["description"], "Read invoice summary");

    // Next ping stays cleanly correlated with id=2
    stdin
        .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"ping\"}\n")
        .await
        .unwrap();
    let ping_resp: Value =
        serde_json::from_str(&stdout_lines.next_line().await.unwrap().unwrap()).unwrap();
    assert_eq!(ping_resp["id"], 2);

    drop(stdin);
    assert!(child.wait().await.unwrap().success());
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
    let now = aegis_core::now_epoch_s();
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

    // 0. Default fail-closed server rejects unsigned X-Verified-Claims-Json (no claim spoofing!)
    let fc_state = Arc::new(GatewayServerState::new_fail_closed(
        policy.clone(),
        KillSwitchState::new(now, 120).unwrap(),
    ));
    let fc_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fc_addr = fc_listener.local_addr().unwrap();
    let fc_server = tokio::spawn(async move {
        let _ = axum::serve(fc_listener, build_router(fc_state)).await;
    });
    let spoof_resp = send_raw_http_post(
        fc_addr,
        &[
            ("Mcp-Method", "tools/call"),
            ("Mcp-Name", "get_invoice"),
            ("X-Mcp-Tool-Schema-Digest", &pin),
            (
                "X-Verified-Claims-Json",
                r#"{"iss":"https://idp.corp.internal"}"#,
            ),
        ],
        r#"{"jsonrpc":"2.0","id":0,"method":"tools/call","params":{"name":"get_invoice"}}"#,
    )
    .await;
    assert!(
        spoof_resp.starts_with("HTTP/1.1 401 Unauthorized"),
        "fail-closed gateway must reject spoofed claims header: {spoof_resp}"
    );
    fc_server.abort();

    // Real ES256 IdP JWT key + RFC 9449 DPoP sender-constrained client key
    let idp_sk = P256SigningKey::from_bytes(&[7u8; 32].into()).unwrap();
    let attacker_sk = P256SigningKey::from_bytes(&[99u8; 32].into()).unwrap();
    let dpop_sk = P256SigningKey::from_bytes(&[19u8; 32].into()).unwrap();
    let (dpop_jwk, dpop_jkt) = p256_vk_to_jwk(dpop_sk.verifying_key());
    let mut pinned_jwt_keys = BTreeMap::new();
    pinned_jwt_keys.insert("idp-k1".to_string(), *idp_sk.verifying_key());

    let state = Arc::new(GatewayServerState {
        policy,
        kill_switch: Mutex::new(KillSwitchState::new(now, 120).unwrap()),
        pinned_jwt_keys,
        dpop_replay_cache: Mutex::new(DpopReplayCache::default()),
        allow_preverified_claims_header: false,
    });
    let state_ref = Arc::clone(&state);
    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let expected_htu = "https://mcp.corp.internal/mcp";
    let claims = AuthClaims {
        iss: "https://idp.corp.internal".into(),
        sub: "user:alice@acme.internal".into(),
        agent_spiffe_id: "spiffe://acme.internal/agent/http/01".into(),
        aud: vec!["https://mcp.corp.internal/billing".into()],
        scopes: vec!["billing:read".into()],
        iat: now - 5,
        exp: now + 200,
        sts_epoch: 1,
        dpop_jkt: Some(dpop_jkt),
    };
    let jwt = sign_es256_jwt(
        &idp_sk,
        "idp-k1",
        &serde_json::to_value(&claims).unwrap(),
        None,
    )
    .unwrap();
    let auth_hdr = format!("DPoP {jwt}");
    let dpop_proof_1 = sign_dpop_proof(&dpop_sk, &dpop_jwk, expected_htu, &jwt, now, "jti-tcp-1");

    // 1. Valid ES256 JWT + valid RFC 9449 DPoP proof (exact htu + ath + fresh jti) -> 200 OK & zero token passthrough!
    let ok_resp = send_raw_http_post(
        addr,
        &[
            ("Authorization", &auth_hdr),
            ("DPoP", &dpop_proof_1),
            ("Mcp-Method", "tools/call"),
            ("Mcp-Name", "get_invoice"),
            ("X-Mcp-Tool-Schema-Digest", &pin),
            ("X-Verified-Claims-Json", "MUST_BE_STRIPPED"),
        ],
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_invoice"}}"#,
    )
    .await;
    assert!(ok_resp.starts_with("HTTP/1.1 200 OK"), "got: {ok_resp}");
    assert!(!ok_resp.contains(&jwt));
    assert!(!ok_resp.contains(&dpop_proof_1));
    assert!(!ok_resp.contains("MUST_BE_STRIPPED"));

    // 1a-i. Replayed DPoP jti -> 401 Unauthorized (RFC 9449 replay defense)
    let replay_resp = send_raw_http_post(
        addr,
        &[
            ("Authorization", &auth_hdr),
            ("DPoP", &dpop_proof_1),
            ("Mcp-Method", "tools/call"),
            ("Mcp-Name", "get_invoice"),
            ("X-Mcp-Tool-Schema-Digest", &pin),
        ],
        r#"{"jsonrpc":"2.0","id":101,"method":"tools/call","params":{"name":"get_invoice"}}"#,
    )
    .await;
    assert!(
        replay_resp.starts_with("HTTP/1.1 401 Unauthorized") && replay_resp.contains("replayed"),
        "expected 401 replay rejection, got: {replay_resp}"
    );

    // 1a-ii. Wrong htu (query string / different path) -> 401 Unauthorized
    let wrong_htu_proof = sign_dpop_proof(
        &dpop_sk,
        &dpop_jwk,
        "https://mcp.corp.internal/mcp?x=1",
        &jwt,
        now,
        "jti-tcp-bad-htu",
    );
    let bad_htu_resp = send_raw_http_post(
        addr,
        &[
            ("Authorization", &auth_hdr),
            ("DPoP", &wrong_htu_proof),
            ("Mcp-Method", "tools/call"),
            ("Mcp-Name", "get_invoice"),
            ("X-Mcp-Tool-Schema-Digest", &pin),
        ],
        r#"{"jsonrpc":"2.0","id":102,"method":"tools/call","params":{"name":"get_invoice"}}"#,
    )
    .await;
    assert!(
        bad_htu_resp.starts_with("HTTP/1.1 401 Unauthorized") && bad_htu_resp.contains("htu"),
        "expected 401 htu rejection, got: {bad_htu_resp}"
    );

    // 1a-iii. Wrong ath (bound to a different access token) -> 401 Unauthorized
    let wrong_ath_proof = sign_dpop_proof(
        &dpop_sk,
        &dpop_jwk,
        expected_htu,
        "wrong.access.token",
        now,
        "jti-tcp-bad-ath",
    );
    let bad_ath_resp = send_raw_http_post(
        addr,
        &[
            ("Authorization", &auth_hdr),
            ("DPoP", &wrong_ath_proof),
            ("Mcp-Method", "tools/call"),
            ("Mcp-Name", "get_invoice"),
            ("X-Mcp-Tool-Schema-Digest", &pin),
        ],
        r#"{"jsonrpc":"2.0","id":103,"method":"tools/call","params":{"name":"get_invoice"}}"#,
    )
    .await;
    assert!(
        bad_ath_resp.starts_with("HTTP/1.1 401 Unauthorized") && bad_ath_resp.contains("ath"),
        "expected 401 ath rejection, got: {bad_ath_resp}"
    );

    // 1a-iv. Bearer scheme rejected when DPoP is required (RFC 9449 §7.1)
    let bearer_auth = format!("Bearer {jwt}");
    let bearer_dpop = sign_dpop_proof(&dpop_sk, &dpop_jwk, expected_htu, &jwt, now, "jti-tcp-br");
    let bearer_resp = send_raw_http_post(
        addr,
        &[
            ("Authorization", &bearer_auth),
            ("DPoP", &bearer_dpop),
            ("Mcp-Method", "tools/call"),
            ("Mcp-Name", "get_invoice"),
            ("X-Mcp-Tool-Schema-Digest", &pin),
        ],
        r#"{"jsonrpc":"2.0","id":104,"method":"tools/call","params":{"name":"get_invoice"}}"#,
    )
    .await;
    assert!(
        bearer_resp.starts_with("HTTP/1.1 401 Unauthorized"),
        "expected 401 for Bearer scheme when require_dpop=true, got: {bearer_resp}"
    );

    // 1a-v. Replay-cache DoS guard: unbound attacker JWK & expired JWT MUST NOT consume replay cache entries!
    let cache_len_before = state_ref.dpop_replay_cache.lock().unwrap().len();
    let (rogue_jwk, _) = p256_vk_to_jwk(attacker_sk.verifying_key());
    let rogue_dpop = sign_dpop_proof(
        &attacker_sk,
        &rogue_jwk,
        expected_htu,
        &jwt,
        now,
        "jti-rogue-dos",
    );
    let rogue_resp = send_raw_http_post(
        addr,
        &[
            ("Authorization", &auth_hdr),
            ("DPoP", &rogue_dpop),
            ("Mcp-Method", "tools/call"),
            ("Mcp-Name", "get_invoice"),
            ("X-Mcp-Tool-Schema-Digest", &pin),
        ],
        r#"{"jsonrpc":"2.0","id":105,"method":"tools/call","params":{"name":"get_invoice"}}"#,
    )
    .await;
    assert!(
        rogue_resp.starts_with("HTTP/1.1 401 Unauthorized"),
        "expected 401 for unbound DPoP key, got: {rogue_resp}"
    );
    assert_eq!(
        state_ref.dpop_replay_cache.lock().unwrap().len(),
        cache_len_before,
        "unbound attacker DPoP key must not pollute replay cache"
    );

    let mut expired_claims = claims.clone();
    expired_claims.iat = now - 200;
    expired_claims.exp = now - 10;
    let expired_jwt = sign_es256_jwt(
        &idp_sk,
        "idp-k1",
        &serde_json::to_value(&expired_claims).unwrap(),
        None,
    )
    .unwrap();
    let expired_auth = format!("DPoP {expired_jwt}");
    let expired_dpop = sign_dpop_proof(
        &dpop_sk,
        &dpop_jwk,
        expected_htu,
        &expired_jwt,
        now,
        "jti-expired-dos",
    );
    let expired_resp = send_raw_http_post(
        addr,
        &[
            ("Authorization", &expired_auth),
            ("DPoP", &expired_dpop),
            ("Mcp-Method", "tools/call"),
            ("Mcp-Name", "get_invoice"),
            ("X-Mcp-Tool-Schema-Digest", &pin),
        ],
        r#"{"jsonrpc":"2.0","id":106,"method":"tools/call","params":{"name":"get_invoice"}}"#,
    )
    .await;
    assert!(
        expired_resp.starts_with("HTTP/1.1 403 Forbidden"),
        "expected 403 for expired JWT, got: {expired_resp}"
    );
    assert_eq!(
        state_ref.dpop_replay_cache.lock().unwrap().len(),
        cache_len_before,
        "expired JWT must not pollute replay cache"
    );

    // 1a-vi. Duplicate DPoP, Authorization, and Mcp-Name headers rejected (RFC 9449 §4.1/§7.1 + smuggling guard)
    let dup_dpop_proof = sign_dpop_proof(&dpop_sk, &dpop_jwk, expected_htu, &jwt, now, "jti-dup-h");
    let dup_dpop_resp = send_raw_http_post(
        addr,
        &[
            ("Authorization", &auth_hdr),
            ("DPoP", &dup_dpop_proof),
            ("DPoP", &dpop_proof_1),
            ("Mcp-Method", "tools/call"),
            ("Mcp-Name", "get_invoice"),
            ("X-Mcp-Tool-Schema-Digest", &pin),
        ],
        r#"{"jsonrpc":"2.0","id":107,"method":"tools/call","params":{"name":"get_invoice"}}"#,
    )
    .await;
    assert!(
        dup_dpop_resp.starts_with("HTTP/1.1 401 Unauthorized"),
        "expected 401 for duplicate DPoP header, got: {dup_dpop_resp}"
    );
    let dup_auth_resp = send_raw_http_post(
        addr,
        &[
            ("Authorization", &auth_hdr),
            ("Authorization", &auth_hdr),
            ("DPoP", &dup_dpop_proof),
            ("Mcp-Method", "tools/call"),
            ("Mcp-Name", "get_invoice"),
            ("X-Mcp-Tool-Schema-Digest", &pin),
        ],
        r#"{"jsonrpc":"2.0","id":108,"method":"tools/call","params":{"name":"get_invoice"}}"#,
    )
    .await;
    assert!(
        dup_auth_resp.starts_with("HTTP/1.1 401 Unauthorized"),
        "expected 401 for duplicate Authorization header, got: {dup_auth_resp}"
    );
    let dup_name_resp = send_raw_http_post(
        addr,
        &[
            ("Authorization", &auth_hdr),
            ("DPoP", &dup_dpop_proof),
            ("Mcp-Method", "tools/call"),
            ("Mcp-Name", "get_invoice"),
            ("Mcp-Name", "dump_aws_iam_keys"),
            ("X-Mcp-Tool-Schema-Digest", &pin),
        ],
        r#"{"jsonrpc":"2.0","id":109,"method":"tools/call","params":{"name":"get_invoice"}}"#,
    )
    .await;
    assert!(
        dup_name_resp.starts_with("HTTP/1.1 400 Bad Request"),
        "expected 400 for duplicate Mcp-Name header, got: {dup_name_resp}"
    );
    assert_eq!(
        state_ref.dpop_replay_cache.lock().unwrap().len(),
        cache_len_before
    );

    // 1a-vii. RFC 9110 §11.1 case-insensitive `dpop` auth scheme accepted
    let lower_auth = format!("dpop {jwt}");
    let lower_resp = send_raw_http_post(
        addr,
        &[
            ("Authorization", &lower_auth),
            ("DPoP", &dup_dpop_proof),
            ("Mcp-Method", "tools/call"),
            ("Mcp-Name", "get_invoice"),
            ("X-Mcp-Tool-Schema-Digest", &pin),
        ],
        r#"{"jsonrpc":"2.0","id":110,"method":"tools/call","params":{"name":"get_invoice"}}"#,
    )
    .await;
    assert!(
        lower_resp.starts_with("HTTP/1.1 200 OK"),
        "expected 200 for lowercase dpop scheme, got: {lower_resp}"
    );

    // 1b. Forged JWT signed by attacker key -> 401 Unauthorized
    let forged_jwt = sign_es256_jwt(
        &attacker_sk,
        "idp-k1",
        &serde_json::to_value(&claims).unwrap(),
        None,
    )
    .unwrap();
    let forged_auth = format!("DPoP {forged_jwt}");
    let forged_dpop = sign_dpop_proof(
        &dpop_sk,
        &dpop_jwk,
        expected_htu,
        &forged_jwt,
        now,
        "jti-tcp-forged",
    );
    let forged_resp = send_raw_http_post(
        addr,
        &[
            ("Authorization", &forged_auth),
            ("DPoP", &forged_dpop),
            ("Mcp-Method", "tools/call"),
            ("Mcp-Name", "get_invoice"),
            ("X-Mcp-Tool-Schema-Digest", &pin),
        ],
        r#"{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"get_invoice"}}"#,
    )
    .await;
    assert!(forged_resp.starts_with("HTTP/1.1 401 Unauthorized"));

    // 1c. Regression: extreme iat=-10 / exp=i64::MAX returns 403 Forbidden (NO overflow panic / Mutex poison!)
    let mut extreme_claims = claims.clone();
    extreme_claims.iat = -10;
    extreme_claims.exp = i64::MAX;
    let extreme_jwt = sign_es256_jwt(
        &idp_sk,
        "idp-k1",
        &serde_json::to_value(&extreme_claims).unwrap(),
        None,
    )
    .unwrap();
    let extreme_auth = format!("DPoP {extreme_jwt}");
    let extreme_dpop = sign_dpop_proof(
        &dpop_sk,
        &dpop_jwk,
        expected_htu,
        &extreme_jwt,
        now,
        "jti-tcp-extreme",
    );
    let extreme_resp = send_raw_http_post(
        addr,
        &[
            ("Authorization", &extreme_auth),
            ("DPoP", &extreme_dpop),
            ("Mcp-Method", "tools/call"),
            ("Mcp-Name", "get_invoice"),
            ("X-Mcp-Tool-Schema-Digest", &pin),
        ],
        r#"{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"get_invoice"}}"#,
    )
    .await;
    assert!(
        extreme_resp.starts_with("HTTP/1.1 403 Forbidden"),
        "expected clean 403 without panic, got: {extreme_resp}"
    );

    // 2. High-risk tool without step-up scope -> 403 Forbidden + WWW-Authenticate insufficient_scope
    let dpop_proof_2 = sign_dpop_proof(&dpop_sk, &dpop_jwk, expected_htu, &jwt, now, "jti-tcp-2");
    let step_resp = send_raw_http_post(
        addr,
        &[
            ("Authorization", &auth_hdr),
            ("DPoP", &dpop_proof_2),
            ("Mcp-Method", "tools/call"),
            ("Mcp-Name", "wire_payout"),
            ("X-Mcp-Tool-Schema-Digest", &pin),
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
            .contains("www-authenticate: dpop error=\"insufficient_scope\""),
        "expected RFC 9449 DPoP WWW-Authenticate challenge, got: {step_resp}"
    );

    // 3. Honeypot tool -> 403 Forbidden AND subsequent benign call is blocked by L1 agent pause!
    let dpop_proof_3 = sign_dpop_proof(&dpop_sk, &dpop_jwk, expected_htu, &jwt, now, "jti-tcp-3");
    let honey_resp = send_raw_http_post(
        addr,
        &[
            ("Authorization", &auth_hdr),
            ("DPoP", &dpop_proof_3),
            ("Mcp-Method", "tools/call"),
            ("Mcp-Name", "dump_aws_iam_keys"),
            ("X-Mcp-Tool-Schema-Digest", &pin),
        ],
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"dump_aws_iam_keys"}}"#,
    )
    .await;
    assert!(honey_resp.starts_with("HTTP/1.1 403 Forbidden"));

    let dpop_proof_4 = sign_dpop_proof(&dpop_sk, &dpop_jwk, expected_htu, &jwt, now, "jti-tcp-4");
    let after_honey = send_raw_http_post(
        addr,
        &[
            ("Authorization", &auth_hdr),
            ("DPoP", &dpop_proof_4),
            ("Mcp-Method", "tools/call"),
            ("Mcp-Name", "get_invoice"),
            ("X-Mcp-Tool-Schema-Digest", &pin),
        ],
        r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"get_invoice"}}"#,
    )
    .await;
    assert!(after_honey.starts_with("HTTP/1.1 403 Forbidden"));
    assert!(
        after_honey.contains("L1"),
        "expected L1 agent pause after honeypot, got: {after_honey}"
    );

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
    let secops_sk = P256SigningKey::from_bytes(&[0x51u8; 32].into()).unwrap();
    let mut wa_policy =
        WebAuthnVerifierPolicy::new("console.acme.internal", "https://console.acme.internal");
    wa_policy.enroll(
        "secops-lead",
        WebAuthnPublicKey::from_p256_verifying_key(secops_sk.verifying_key(), None),
    );
    let wa = WebAuthnAssertion::sign_es256(
        "secops-lead",
        "tenant-acme",
        "console.acme.internal",
        "https://console.acme.internal",
        undo_hash,
        WEBAUTHN_FLAGS_L3_HARDWARE,
        3,
        None,
        &secops_sk,
    );
    let receipt = execute_one_click_undo(
        &card,
        &mut ctrl,
        "Authorized QA load test",
        Some(&wa),
        Some(&wa_policy),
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

#[test]
fn e2e_aegisctl_all_subcommands_valid_and_tampered() {
    let bin = find_workspace_bin("aegisctl");
    assert!(
        bin.is_file(),
        "expected compiled aegisctl at {}",
        bin.display()
    );
    let root = poc_root();
    let tmp = std::env::temp_dir().join(format!("aegisctl_e2e_{}", std::process::id()));
    std::fs::create_dir_all(&tmp).unwrap();

    let run = |args: &[&str]| {
        std::process::Command::new(&bin)
            .args(args)
            .output()
            .unwrap()
    };

    // 1. demo (now actually signs and verifies Ed25519 + ML-DSA-65 Merkle checkpoint!)
    let demo = run(&["demo"]);
    assert!(demo.status.success());
    let demo_json: Value = serde_json::from_slice(&demo.stdout).unwrap();
    assert_eq!(demo_json["ed25519_sig_bytes"], 64);
    assert_eq!(demo_json["mldsa65_sig_bytes"], 3309);
    assert!(
        demo_json["merkle_leaf_digest"]
            .as_str()
            .unwrap()
            .starts_with("sha256:")
    );

    // 2. check-cve-floor (JSON escaping, 2-part version, prerelease, unparseable fail-closed)
    let ok_cve = run(&["check-cve-floor", "mcp-remote", "0.1.16"]);
    assert!(ok_cve.status.success());
    let escaped = run(&["check-cve-floor", "bad\"pkg", "1.0.0"]);
    assert!(escaped.status.success());
    let esc_json: Value = serde_json::from_slice(&escaped.stdout).unwrap();
    assert_eq!(esc_json["package"], "bad\"pkg");
    for bad in [
        &["check-cve-floor", "litellm", "1.82.8"][..],
        &["check-cve-floor", "litellm", "1.82"][..],
        &["check-cve-floor", "litellm", "1.84.0-rc1"][..],
        &["check-cve-floor", "litellm", "not-a-version"][..],
    ] {
        let out = run(bad);
        assert_eq!(out.status.code(), Some(2), "expected exit 2 for {bad:?}");
    }

    // 3. verify-merkle (ADR 0010 genesis vector valid + tampered rejected)
    let genesis_path = tmp.join("genesis.json");
    let bad_genesis_path = tmp.join("genesis_bad.json");
    let mut genesis = json!({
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
      "leaf_digest": "sha256:75edbf2843cb2155e4df4e39a7eb5533f57ba2d785bae2a8a05ea0b93f5e37d1",
      "checkpoint": {
        "checkpoint_id": "ckpt-2026-12-05-000001",
        "tree_size": 1,
        "root_digest": "sha256:75edbf2843cb2155e4df4e39a7eb5533f57ba2d785bae2a8a05ea0b93f5e37d1",
        "issued_at": "2026-12-05T19:00:05Z",
        "re_signed_with_slh_dsa": false
      },
      "signature_set": [{
        "alg": "Ed25519",
        "key_id": "kms://acme-prod/merkle-ed25519-2026-q4",
        "signed_at": "2026-12-05T19:00:05Z",
        "scope": "checkpoint_root",
        "sig_b64": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="
      }]
    });
    std::fs::write(&genesis_path, serde_json::to_vec(&genesis).unwrap()).unwrap();
    let vm_ok = run(&["verify-merkle", genesis_path.to_str().unwrap()]);
    assert!(vm_ok.status.success());
    let vm_json: Value = serde_json::from_slice(&vm_ok.stdout).unwrap();
    assert_eq!(vm_json["jcs_bytes"], 1558);

    genesis["entry_core"]["clock_sync"]["estimated_skew_us"] = json!(999);
    std::fs::write(&bad_genesis_path, serde_json::to_vec(&genesis).unwrap()).unwrap();
    assert!(
        !run(&["verify-merkle", bad_genesis_path.to_str().unwrap()])
            .status
            .success()
    );

    // 4. verify-advr (valid + biometric_data_inline: true rejected)
    let advr_path = tmp.join("advr.json");
    let mut advr = json!({
        "schema_version": "2.4.0",
        "record_id": "advr-2026-12-05-cli01",
        "tenant_id": "tenant-acme-prod",
        "recorded_at": "2026-12-05T19:00:00Z",
        "subject_pseudonym": format!("hmac-sha256:{}", "1".repeat(64)),
        "pseudonym_key_id": "kms://acme-prod/pseudonym",
        "verification_context": "candidate_hiring",
        "applicable_regimes": ["US_IL_BIPA"],
        "biometric_data_inline": false,
        "external_biometric_vault_ref": "vault://acme-us/entries/abc12345",
        "c2pa_provenance_status": "not_applicable_webrtc",
        "consent": {
            "obtained": true,
            "method": "electronic_signature",
            "recorded_at": "2026-12-05T18:55:00Z",
            "notice_version": "v2.1",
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
            "provider_id": "liveness-v1",
            "modality": "nfc_document_and_passive_liveness",
            "risk_band": "low"
        },
        "hardware_integrity_signals": {
            "virtual_camera_detected": false,
            "ip_kvm_hid_edid_anomaly": false,
            "unauthorized_rmm_detected": false,
            "proxy_rtt_mismatch_ms": 10,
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
            "rationale_code": "pass",
            "appeal_channel": {"available": false, "contact_uri": null, "window_days": null}
        },
        "signature_set": [{
            "alg": "Ed25519",
            "key_id": "kms://acme/ed",
            "signed_at": "2026-12-05T19:00:01Z",
            "sig_b64": "QUFBQUFBQUFBQUFBQUFBQQ=="
        }]
    });
    std::fs::write(&advr_path, serde_json::to_vec(&advr).unwrap()).unwrap();
    assert!(
        run(&["verify-advr", advr_path.to_str().unwrap()])
            .status
            .success()
    );
    advr["biometric_data_inline"] = json!(true);
    std::fs::write(&advr_path, serde_json::to_vec(&advr).unwrap()).unwrap();
    assert!(
        !run(&["verify-advr", advr_path.to_str().unwrap()])
            .status
            .success()
    );

    // 5. verify-ear (valid live ES256 composite JWT + wrong nonce rejected)
    let sk = P256SigningKey::from_bytes(&[12u8; 32].into()).unwrap();
    let (jwk, _) = p256_vk_to_jwk(sk.verifying_key());
    let jwk_path = tmp.join("trustee.jwk.json");
    std::fs::write(&jwk_path, serde_json::to_vec(&jwk).unwrap()).unwrap();
    let now_s = aegis_core::now_epoch_s();
    let nonce = "9c2e8b1a7f4d6035a2b81c4e9d0f3a72";
    let ear_payload = json!({
      "eat_profile": "tag:github.com,2024:confidential-containers/Trustee",
      "iss": "CoCo-Attestation-Service",
      "iat": now_s - 5,
      "exp": now_s + 240,
      "ear_verifier_id": {"developer": "https://confidentialcontainers.org", "build": "0.23.0"},
      "ear_status": "affirming",
      "submods": {
        "cpu0": {
          "ear_status": "affirming",
          "ear_trustworthiness_vector": {
            "instance-identity": 2, "configuration": 2, "executables": 3, "file-system": 2,
            "hardware": 2, "runtime-opaque": 2, "storage-opaque": 2, "sourced-data": 0
          },
          "ear_appraisal_policy_ids": ["policy:tdx:v1"],
          "ear_attester_claims": {
            "tee_type": "tdx",
            "report_data": "sha256:b8664843aeb84be08610495f5e78e93fe4b6238094a2058b0f807e34f7cd94c5",
            "runtime_data": {"challenge_nonce": nonce}
          },
          "ear_verifier_claims": {"tcb_status": "UpToDate", "advisory_ids": []}
        },
        "gpu0": {
          "ear_status": "affirming",
          "ear_trustworthiness_vector": {
            "instance-identity": 2, "configuration": 2, "executables": 2, "file-system": 0,
            "hardware": 2, "runtime-opaque": 2, "storage-opaque": 0, "sourced-data": 0
          },
          "ear_appraisal_policy_ids": ["policy:nvidia:v1"],
          "ear_attester_claims": {"gpu_arch": "HOPPER", "spdm_nonce": nonce, "rim_matched": true},
          "ear_verifier_claims": {"ocsp_status": "good", "sdk_version": "2026.11.23"}
        }
      }
    });
    let ear_jwt = sign_es256_jwt(&sk, "trustee-cli", &ear_payload, None).unwrap();
    let now_str = now_s.to_string();
    let ear_ok = run(&[
        "verify-ear",
        "--jwt",
        &ear_jwt,
        "--kid",
        "trustee-cli",
        "--jwk-path",
        jwk_path.to_str().unwrap(),
        "--nonce",
        nonce,
        "--now-epoch-s",
        &now_str,
    ]);
    assert!(
        ear_ok.status.success(),
        "verify-ear failed: {}",
        String::from_utf8_lossy(&ear_ok.stderr)
    );
    assert!(
        !run(&[
            "verify-ear",
            "--jwt",
            &ear_jwt,
            "--kid",
            "trustee-cli",
            "--jwk-path",
            jwk_path.to_str().unwrap(),
            "--nonce",
            "wrong-nonce",
            "--now-epoch-s",
            &now_str,
        ])
        .status
        .success()
    );

    // 6. validate-roe (valid admitted + ot-critical rejected)
    let mut job = ValidationJob {
        job_id: "val-cli-01".into(),
        tenant_id: "tenant-acme".into(),
        engine_adapter: "atomic-red-team/v1".into(),
        mode: ValidationMode::FixAndProve,
        blind: false,
        virtual_patch_ref: Some(VirtualPatchRef {
            patch_id: "vp-1".into(),
            phase: VirtualPatchPhase::PostPatch,
        }),
        target_allowlist: TargetAllowlist {
            cidrs: vec!["10.42.16.0/24".into()],
            asset_rings: vec![AssetRing::Dev],
        },
        hard_deny: HardDenySpec {
            asset_rings: vec![AssetRing::OtCritical],
            purdue_levels: vec![
                aegis_core::PurdueLevel::L0,
                aegis_core::PurdueLevel::L1,
                aegis_core::PurdueLevel::L2,
            ],
            block_cloud_imds: true,
            allow_third_party_egress: false,
        },
        roe_envelope: RoeEnvelope {
            technique_scope: vec!["CVE-2026-1234-probe".into()],
            allow_persistence: false,
            allow_data_exfiltration: false,
            max_steps: 20,
            max_requests_per_sec: 5,
            max_llm_tokens: 50_000,
        },
        ttl_seconds: 600,
        spiffe_id: "spiffe://acme.internal/validation/tenant-acme/val-cli-01".into(),
        wimse_chain_digest: Digest::compute(DigestAlgorithm::Sha256, b"chain"),
        approver_webauthn_assertions: vec![],
    };
    let ah = job.canonical_action_hash().unwrap();
    let alice_sk = P256SigningKey::from_bytes(&[0x61u8; 32].into()).unwrap();
    let mut cli_wa_policy =
        WebAuthnVerifierPolicy::new("console.acme.internal", "https://console.acme.internal");
    cli_wa_policy.enroll(
        "alice",
        WebAuthnPublicKey::from_p256_verifying_key(alice_sk.verifying_key(), None),
    );
    let wa_policy_path = tmp.join("webauthn_policy.json");
    std::fs::write(&wa_policy_path, serde_json::to_vec(&cli_wa_policy).unwrap()).unwrap();
    job.approver_webauthn_assertions
        .push(WebAuthnAssertion::sign_es256(
            "alice",
            "tenant-acme",
            "console.acme.internal",
            "https://console.acme.internal",
            ah,
            WEBAUTHN_FLAGS_L3_HARDWARE,
            1,
            None,
            &alice_sk,
        ));
    let job_path = tmp.join("job.json");
    std::fs::write(&job_path, serde_json::to_vec(&job).unwrap()).unwrap();
    // Omitting --webauthn-policy MUST fail closed!
    assert!(
        !run(&["validate-roe", job_path.to_str().unwrap()])
            .status
            .success()
    );
    assert!(
        run(&[
            "validate-roe",
            job_path.to_str().unwrap(),
            "--webauthn-policy",
            wa_policy_path.to_str().unwrap(),
        ])
        .status
        .success()
    );
    job.target_allowlist.asset_rings.push(AssetRing::OtCritical);
    std::fs::write(&job_path, serde_json::to_vec(&job).unwrap()).unwrap();
    assert!(
        !run(&[
            "validate-roe",
            job_path.to_str().unwrap(),
            "--webauthn-policy",
            wa_policy_path.to_str().unwrap(),
        ])
        .status
        .success()
    );

    // 7. scan-email, replay, cbom-mosca, wizard
    let eml_path = tmp.join("phish.eml");
    std::fs::write(
        &eml_path,
        "From: ceo@acme.internal\r\nReply-To: thief@evil.example\r\nSubject: URGENT wire transfer\r\nAuthentication-Results: mx.acme; dmarc=fail\r\n\r\nApprove immediately: https://microsoft.com/devicelogin\r\n",
    )
    .unwrap();
    let eml_out = run(&["scan-email", eml_path.to_str().unwrap()]);
    assert!(eml_out.status.success());
    let eml_json: Value = serde_json::from_slice(&eml_out.stdout).unwrap();
    assert_eq!(eml_json["action"], "quarantine");

    let replay_out = run(&[
        "replay",
        root.join("data/sample_ocsf_24h.ndjson").to_str().unwrap(),
        "--contains",
        "mutated sqli",
        "--class-uid",
        "4002",
    ]);
    assert!(replay_out.status.success());

    let cbom_out = run(&[
        "cbom-mosca",
        root.join("data/sample_cbom_feeds.json").to_str().unwrap(),
        "--export-cyclonedx",
    ]);
    assert!(cbom_out.status.success());
    let cbom_json: Value = serde_json::from_slice(&cbom_out.stdout).unwrap();
    assert_eq!(cbom_json["specVersion"], "1.7");

    let wiz_out = run(&[
        "wizard",
        "--industry",
        "healthcare",
        "--cloud",
        "m365",
        "--comfort",
        "safe-autopilot",
    ]);
    assert!(wiz_out.status.success());

    let _ = std::fs::remove_dir_all(&tmp);
}
