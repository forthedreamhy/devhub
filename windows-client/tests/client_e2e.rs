use std::net::SocketAddr;
use std::time::Duration;

use axum::http::{HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse};
use axum::routing::{get, post};
use axum::{Json, Router};
use axum_server::tls_rustls::RustlsConfig;
use devhub_windows::config::{normalize_server_url, ClientConfig, ClientMode};
use devhub_windows::gateway::start_gateway;
use devhub_windows::tls_client::{probe_server, send_request};
use tempfile::TempDir;

async fn spawn_mock_https_devhub(
    subpath: &'static str,
) -> (SocketAddr, axum_server::Handle<SocketAddr>, String) {
    let certified =
        rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_string(), "localhost".to_string()])
            .expect("generate self-signed cert");
    let cert_pem = certified.cert.pem().into_bytes();
    let key_pem = certified.signing_key.serialize_pem().into_bytes();
    let expected_fp = devhub_windows::tls_client::cert_sha256_fingerprint(certified.cert.der());

    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let tls_cfg = RustlsConfig::from_pem(cert_pem, key_pem)
        .await
        .expect("build rustls server config");

    let app = Router::new()
        .route(
            &format!("{subpath}/healthz"),
            get(|| async { Json(serde_json::json!({ "status": "ok" })) }),
        )
        .route(
            &format!("{subpath}/"),
            get(move || async move {
                Html(format!(
                    "<!doctype html><html><head><base href=\"{subpath}/\"></head><body><h1>DevHub Mock</h1></body></html>"
                ))
            }),
        )
        .route(
            &format!("{subpath}/api/bugs"),
            post(|headers: HeaderMap, body: String| async move {
                let auth = headers
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                Json(serde_json::json!({
                    "created": true,
                    "auth": auth,
                    "echo": body,
                }))
            }),
        )
        .route(
            &format!("{subpath}/api/reports/weekly.xlsx"),
            get(|| async {
                let payload: Vec<u8> = vec![0x50, 0x4B, 0x03, 0x04, 0x14, 0x00, 0xDE, 0xAD, 0xBE, 0xEF];
                (
                    StatusCode::OK,
                    [
                        ("content-type", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"),
                        ("content-disposition", "attachment; filename=\"weekly.xlsx\""),
                    ],
                    payload,
                )
                    .into_response()
            }),
        );

    let std_listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind mock https port");
    let addr = std_listener.local_addr().expect("mock addr");
    let handle = axum_server::Handle::new();
    let srv_handle = handle.clone();
    tokio::spawn(async move {
        let _ = axum_server::from_tcp_rustls(std_listener, tls_cfg)
            .expect("from_tcp_rustls")
            .handle(srv_handle)
            .serve(app.into_make_service())
            .await;
    });

    // Wait briefly until TLS socket is ready
    tokio::time::sleep(Duration::from_millis(80)).await;
    (addr, handle, expected_fp)
}

#[test]
fn test_normalize_server_url_rules() {
    let t1 = normalize_server_url("192.168.1.50:8443/").expect("auto https");
    assert_eq!(t1.base_url, "https://192.168.1.50:8443");
    assert!(t1.use_tls);
    assert_eq!(t1.pin_key(), "192.168.1.50:8443");
    assert_eq!(t1.healthz_path(), "/healthz");
    assert_eq!(t1.upstream_path_and_query("/api/bugs?x=1"), "/api/bugs?x=1");

    let t2 = normalize_server_url("https://devhub.company.local/devhub/").expect("subpath");
    assert_eq!(t2.base_url, "https://devhub.company.local/devhub");
    assert_eq!(t2.port, 443);
    assert_eq!(t2.base_path, "/devhub");
    assert_eq!(t2.healthz_path(), "/devhub/healthz");
    assert_eq!(t2.upstream_path_and_query("/"), "/devhub/");
    assert_eq!(t2.upstream_path_and_query("/api/bugs"), "/devhub/api/bugs");
    assert_eq!(
        t2.upstream_path_and_query("/devhub/api/bugs"),
        "/devhub/api/bugs"
    );

    // Remote plaintext HTTP must be rejected
    assert!(normalize_server_url("http://192.168.1.50:8080").is_err());
    // Loopback plaintext HTTP is allowed for local testing
    assert!(normalize_server_url("http://127.0.0.1:8080").is_ok());
    // Credentials or whitespace in URL must be rejected
    assert!(normalize_server_url("https://admin:secret@192.168.1.50:8443").is_err());
    assert!(normalize_server_url("https://192.168.1.50:8443/bad path").is_err());
}

#[test]
fn test_client_config_persistence_and_recent_lru() {
    let dir = TempDir::new().expect("tempdir");
    let path = dir.path().join("nested").join("client.json");

    let mut cfg = ClientConfig::default();
    for i in 1..=10 {
        cfg.record_recent(&format!("https://10.0.0.{i}:8443"));
    }
    assert_eq!(cfg.recent_servers.len(), 8);
    assert_eq!(cfg.recent_servers[0], "https://10.0.0.10:8443");

    cfg.record_recent("https://10.0.0.5:8443");
    assert_eq!(cfg.recent_servers[0], "https://10.0.0.5:8443");
    cfg.remove_recent("https://10.0.0.5:8443");
    assert!(!cfg
        .recent_servers
        .iter()
        .any(|u| u == "https://10.0.0.5:8443"));

    cfg.mode = ClientMode::Remote;
    cfg.server_url = "https://10.0.0.10:8443".to_string();
    cfg.pinned_certs
        .insert("10.0.0.10:8443".to_string(), "AA:BB:CC".to_string());
    cfg.save(&path).expect("save config");

    let loaded = ClientConfig::load(&path);
    assert_eq!(loaded.server_url, "https://10.0.0.10:8443");
    assert_eq!(
        loaded
            .pinned_certs
            .get("10.0.0.10:8443")
            .map(String::as_str),
        Some("AA:BB:CC")
    );
    assert_eq!(
        loaded.active_upstream().map(|t| t.base_url),
        Some("https://10.0.0.10:8443".to_string())
    );
}

#[tokio::test]
async fn test_tls_probe_and_tofu_pin_mismatch() {
    let (addr, handle, expected_fp) = spawn_mock_https_devhub("").await;
    let url = format!("https://127.0.0.1:{}", addr.port());
    let target = normalize_server_url(&url).expect("target");

    // Initial probe without pin succeeds and captures SHA-256 fingerprint
    let res1 = probe_server(&target, None, true).await;
    assert!(res1.ok, "probe failed: {:?}", res1.error);
    assert!(res1.devhub_ok);
    assert_eq!(res1.cert_sha256.as_deref(), Some(expected_fp.as_str()));
    assert!(!res1.pin_mismatch);

    // Matching pin succeeds
    let res2 = probe_server(&target, Some(&expected_fp), true).await;
    assert!(res2.ok);
    assert_eq!(res2.pin_matched, Some(true));
    assert!(!res2.pin_mismatch);

    // Wrong pin triggers MITM warning
    let res3 = probe_server(&target, Some("00:11:22:33:44:55"), true).await;
    assert!(!res3.ok);
    assert_eq!(res3.pin_matched, Some(false));
    assert!(res3.pin_mismatch);

    handle.shutdown();
}

#[tokio::test]
async fn test_gateway_security_proxy_subpath_and_cert_pinning_e2e() {
    let (upstream_addr, upstream_handle, expected_fp) = spawn_mock_https_devhub("/devhub").await;
    let upstream_url = format!("https://127.0.0.1:{}/devhub", upstream_addr.port());

    let dir = TempDir::new().expect("tempdir");
    let cfg_path = dir.path().join("client.json");
    let gw = start_gateway(ClientConfig::default(), cfg_path.clone(), 0)
        .await
        .expect("start gateway");
    let gw_target = normalize_server_url(&gw.base_url).expect("gw target");

    // 1. Unconfigured root redirects to /__client/
    let uncfg = send_request(
        &gw_target,
        "GET",
        "/",
        &[],
        &[],
        None,
        true,
        Duration::from_secs(5),
    )
    .await
    .expect("get /");
    assert_eq!(uncfg.status, 307);
    assert!(uncfg
        .headers
        .iter()
        .any(|(k, v)| k.eq_ignore_ascii_case("location") && v == "/__client/"));

    // 2. Launcher UI renders with security headers
    let launcher = send_request(
        &gw_target,
        "GET",
        "/__client/",
        &[],
        &[],
        None,
        true,
        Duration::from_secs(5),
    )
    .await
    .expect("get launcher");
    assert_eq!(launcher.status, 200);
    let launcher_html = String::from_utf8_lossy(&launcher.body);
    assert!(launcher_html.contains("DevHub Windows 桌面客户端"));
    assert!(launcher_html.contains(&gw.csrf_token));

    // 3. Anti-DNS-rebinding rejects non-loopback Host header
    let mut bad_host_target = gw_target.clone();
    bad_host_target.host = "127.0.0.1".to_string();
    // Send raw HTTP/1.1 with forged Host header
    {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut s = tokio::net::TcpStream::connect(gw.addr).await.expect("tcp");
        s.write_all(b"GET /__client/api/status HTTP/1.1\r\nHost: evil.attacker.example\r\nConnection: close\r\n\r\n")
            .await
            .expect("write");
        let mut buf = Vec::new();
        s.read_to_end(&mut buf).await.expect("read");
        let text = String::from_utf8_lossy(&buf);
        assert!(
            text.starts_with("HTTP/1.1 403"),
            "expected 403, got: {text}"
        );
    }

    // 4. CSRF check rejects mutating client API without X-DevHub-Client-Token
    let no_csrf = send_request(
        &gw_target,
        "POST",
        "/__client/api/connect",
        &[("Content-Type".to_string(), "application/json".to_string())],
        format!(r#"{{"url":"{upstream_url}","allow_self_signed_tls":true}}"#).as_bytes(),
        None,
        true,
        Duration::from_secs(5),
    )
    .await
    .expect("post without csrf");
    assert_eq!(no_csrf.status, 403);

    // 5. Connect with valid CSRF token -> probes, pins SHA-256 cert, persists config
    let connected = send_request(
        &gw_target,
        "POST",
        "/__client/api/connect",
        &[
            ("Content-Type".to_string(), "application/json".to_string()),
            ("X-DevHub-Client-Token".to_string(), gw.csrf_token.clone()),
        ],
        format!(r#"{{"url":"{upstream_url}","allow_self_signed_tls":true}}"#).as_bytes(),
        None,
        true,
        Duration::from_secs(5),
    )
    .await
    .expect("post connect");
    assert_eq!(connected.status, 200);
    let saved = ClientConfig::load(&cfg_path);
    assert_eq!(saved.server_url, upstream_url);
    let pin_key = format!("127.0.0.1:{}", upstream_addr.port());
    assert_eq!(
        saved.pinned_certs.get(&pin_key).map(String::as_str),
        Some(expected_fp.as_str())
    );

    // 6. Proxied HTML rewrites <base href="/devhub/"> -> <base href="/"> and injects client bridge
    let html_resp = send_request(
        &gw_target,
        "GET",
        "/",
        &[],
        &[],
        None,
        true,
        Duration::from_secs(5),
    )
    .await
    .expect("proxy html");
    assert_eq!(html_resp.status, 200);
    let html_text = String::from_utf8_lossy(&html_resp.body);
    assert!(html_text.contains("<base href=\"/\">"));
    assert!(html_text.contains("__DEVHUB_DESKTOP_BRIDGE__"));

    // 7. Proxied JSON POST forwards Authorization & body cleanly
    let post_resp = send_request(
        &gw_target,
        "POST",
        "/api/bugs",
        &[
            ("Content-Type".to_string(), "application/json".to_string()),
            ("Authorization".to_string(), "Bearer tok-123".to_string()),
        ],
        br#"{"title":"crash"}"#,
        None,
        true,
        Duration::from_secs(5),
    )
    .await
    .expect("proxy api post");
    assert_eq!(post_resp.status, 200);
    let post_json: serde_json::Value = serde_json::from_slice(&post_resp.body).expect("json");
    assert_eq!(post_json["created"], true);
    assert_eq!(post_json["auth"], "Bearer tok-123");
    assert_eq!(post_json["echo"], r#"{"title":"crash"}"#);

    // 8. Proxied binary .xlsx download stays byte-for-byte intact
    let bin_resp = send_request(
        &gw_target,
        "GET",
        "/api/reports/weekly.xlsx",
        &[],
        &[],
        None,
        true,
        Duration::from_secs(5),
    )
    .await
    .expect("proxy xlsx");
    assert_eq!(bin_resp.status, 200);
    assert_eq!(
        bin_resp.body,
        vec![0x50, 0x4B, 0x03, 0x04, 0x14, 0x00, 0xDE, 0xAD, 0xBE, 0xEF]
    );
    assert!(bin_resp
        .headers
        .iter()
        .any(|(k, v)| k.eq_ignore_ascii_case("content-disposition") && v.contains("weekly.xlsx")));

    // 9. Tampered pin causes gateway to reject upstream with 502 TLS mismatch warning
    {
        let mut guard = gw.state.config.write().expect("write lock");
        guard
            .pinned_certs
            .insert(pin_key.clone(), "FF:FF:FF:FF".to_string());
    }
    let blocked_html = send_request(
        &gw_target,
        "GET",
        "/",
        &[("Accept".to_string(), "text/html".to_string())],
        &[],
        None,
        true,
        Duration::from_secs(5),
    )
    .await
    .expect("blocked html");
    assert_eq!(blocked_html.status, 502);
    assert!(String::from_utf8_lossy(&blocked_html.body).contains("TLS 证书指纹校验未通过"));

    let blocked_api = send_request(
        &gw_target,
        "GET",
        "/api/bugs",
        &[("Accept".to_string(), "application/json".to_string())],
        &[],
        None,
        true,
        Duration::from_secs(5),
    )
    .await
    .expect("blocked api");
    assert_eq!(blocked_api.status, 502);
    let err_json: serde_json::Value = serde_json::from_slice(&blocked_api.body).expect("err json");
    assert!(err_json["error"]
        .as_str()
        .unwrap_or("")
        .contains("指纹发生变化"));

    // 10. Explicit trust_new_cert=true updates pin and restores connectivity
    let retrust = send_request(
        &gw_target,
        "POST",
        "/__client/api/connect",
        &[
            ("Content-Type".to_string(), "application/json".to_string()),
            ("X-DevHub-Client-Token".to_string(), gw.csrf_token.clone()),
        ],
        format!(r#"{{"url":"{upstream_url}","allow_self_signed_tls":true,"trust_new_cert":true}}"#)
            .as_bytes(),
        None,
        true,
        Duration::from_secs(5),
    )
    .await
    .expect("retrust");
    assert_eq!(retrust.status, 200);

    let restored = send_request(
        &gw_target,
        "GET",
        "/",
        &[],
        &[],
        None,
        true,
        Duration::from_secs(5),
    )
    .await
    .expect("restored html");
    assert_eq!(restored.status, 200);

    gw.shutdown().await;
    upstream_handle.shutdown();
}
