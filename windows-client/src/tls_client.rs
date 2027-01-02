//! Pure-Rust TLS 1.2+ HTTP/1.1 upstream client with SHA-256 certificate
//! fingerprint extraction and TOFU (Trust On First Use) certificate pinning.
//!
//! Uses only `tokio-rustls` + `httparse` (zero external OpenSSL or heavy HTTP crates).

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    ClientConfig as RustlsClientConfig, DigitallySignedStruct, Error as TlsError, SignatureScheme,
};
use serde::Serialize;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::config::UpstreamTarget;

const MAX_RESPONSE_HEADER_BYTES: usize = 64 * 1024;
const MAX_RESPONSE_BODY_BYTES: usize = 64 * 1024 * 1024;

/// Structured result of probing a DevHub server (`/healthz` + TLS fingerprint).
#[derive(Debug, Clone, Serialize)]
pub struct ProbeResult {
    pub ok: bool,
    pub devhub_ok: bool,
    pub status_code: Option<u16>,
    pub latency_ms: u64,
    pub normalized_url: String,
    pub pin_key: String,
    pub cert_sha256: Option<String>,
    pub pin_matched: Option<bool>,
    pub pin_mismatch: bool,
    pub error: Option<String>,
}

/// Raw upstream HTTP response returned by [`send_request`].
#[derive(Debug)]
pub struct UpstreamResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub cert_sha256: Option<String>,
}

/// Format raw DER bytes of an X.509 certificate as colon-separated uppercase SHA-256 hex.
pub fn cert_sha256_fingerprint(der: &[u8]) -> String {
    let digest = Sha256::digest(der);
    digest
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// Custom rustls verifier supporting SHA-256 TOFU certificate pinning for intranet self-signed certs.
#[derive(Debug)]
struct TofuCertVerifier {
    expected_sha256: Option<String>,
    allow_unpinned: bool,
    observed_sha256: Arc<Mutex<Option<String>>>,
}

#[allow(deprecated)]
fn ring_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

impl ServerCertVerifier for TofuCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let actual = cert_sha256_fingerprint(end_entity.as_ref());
        if let Ok(mut guard) = self.observed_sha256.lock() {
            *guard = Some(actual.clone());
        }
        if let Some(expected) = &self.expected_sha256 {
            if actual.eq_ignore_ascii_case(expected.trim()) {
                return Ok(ServerCertVerified::assertion());
            }
            return Err(TlsError::General(format!(
                "服务器 TLS 证书指纹发生变化（期望 {expected}，实际 {actual}）"
            )));
        }
        if self.allow_unpinned {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(TlsError::General(format!(
                "尚未信任该服务器的自签名 TLS 证书（指纹：{actual}），请在客户端设置中确认信任"
            )))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &ring_provider().signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &ring_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        ring_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn build_tls_connector(
    expected_sha256: Option<String>,
    allow_unpinned: bool,
) -> (TlsConnector, Arc<Mutex<Option<String>>>) {
    let observed = Arc::new(Mutex::new(None));
    let verifier = Arc::new(TofuCertVerifier {
        expected_sha256,
        allow_unpinned,
        observed_sha256: observed.clone(),
    });
    let cfg = RustlsClientConfig::builder_with_provider(Arc::new(ring_provider()))
        .with_safe_default_protocol_versions()
        .expect("TLS 1.2/1.3 defaults")
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    (TlsConnector::from(Arc::new(cfg)), observed)
}

/// Send an HTTP/1.1 request to `target` over TLS 1.2+ (or loopback plaintext) with timeout.
#[allow(clippy::too_many_arguments)]
pub async fn send_request(
    target: &UpstreamTarget,
    method: &str,
    path_and_query: &str,
    headers: &[(String, String)],
    body: &[u8],
    expected_sha256: Option<String>,
    allow_unpinned: bool,
    timeout: Duration,
) -> Result<UpstreamResponse, String> {
    tokio::time::timeout(timeout, async {
        let stream = TcpStream::connect(target.socket_addr_string())
            .await
            .map_err(|e| format!("无法连接服务器 {}: {e}", target.socket_addr_string()))?;
        let _ = stream.set_nodelay(true);

        if target.use_tls {
            let (connector, observed) = build_tls_connector(expected_sha256, allow_unpinned);
            let server_name = ServerName::try_from(target.host.clone())
                .map_err(|_| format!("无效的 TLS 服务器主机名: {}", target.host))?;
            let mut tls = connector
                .connect(server_name, stream)
                .await
                .map_err(|e| format!("TLS 握手失败: {e}"))?;
            let cert_sha256 = observed.lock().ok().and_then(|g| g.clone());
            let (status, resp_headers, resp_body) =
                exchange_http1(&mut tls, target, method, path_and_query, headers, body).await?;
            Ok(UpstreamResponse {
                status,
                headers: resp_headers,
                body: resp_body,
                cert_sha256,
            })
        } else {
            let mut plain = stream;
            let (status, resp_headers, resp_body) =
                exchange_http1(&mut plain, target, method, path_and_query, headers, body).await?;
            Ok(UpstreamResponse {
                status,
                headers: resp_headers,
                body: resp_body,
                cert_sha256: None,
            })
        }
    })
    .await
    .map_err(|_| format!("连接服务器超时（{} 秒）", timeout.as_secs()))?
}

/// Probe a DevHub server's `/healthz` endpoint and capture its TLS SHA-256 certificate fingerprint.
pub async fn probe_server(
    target: &UpstreamTarget,
    pinned_sha256: Option<&str>,
    allow_self_signed: bool,
) -> ProbeResult {
    let started = Instant::now();
    let pin_key = target.pin_key();
    let healthz = target.healthz_path();

    // First inspect certificate fingerprint even if pin mismatches, so the UI can show both.
    let inspect_res = send_request(
        target,
        "GET",
        &healthz,
        &[("Accept".to_string(), "application/json".to_string())],
        &[],
        None,
        true,
        Duration::from_secs(6),
    )
    .await;

    let latency_ms = started.elapsed().as_millis() as u64;

    match inspect_res {
        Ok(resp) => {
            let devhub_ok = resp.status == 200
                && serde_json::from_slice::<serde_json::Value>(&resp.body)
                    .ok()
                    .and_then(|v| v.get("status").and_then(|s| s.as_str()).map(|s| s == "ok"))
                    .unwrap_or(false);

            let (pin_matched, pin_mismatch, err_msg) = match (pinned_sha256, &resp.cert_sha256) {
                (Some(expected), Some(actual)) => {
                    if expected.eq_ignore_ascii_case(actual) {
                        (Some(true), false, None)
                    } else {
                        (
                            Some(false),
                            true,
                            Some(format!(
                                "服务器 TLS 证书已变更！已固定指纹 {expected}，当前指纹 {actual}"
                            )),
                        )
                    }
                }
                (None, Some(_)) if !allow_self_signed => (
                    None,
                    false,
                    Some("当前未启用信任自签名证书，如需连接内网服务器请开启信任选项".to_string()),
                ),
                _ => (None, false, None),
            };

            let ok = resp.status == 200 && devhub_ok && !pin_mismatch && err_msg.is_none();
            let error = err_msg.or_else(|| {
                if resp.status != 200 {
                    Some(format!("服务器返回 HTTP {}", resp.status))
                } else if !devhub_ok {
                    Some("目标服务不是有效的 DevHub 实例（/healthz 校验失败）".to_string())
                } else {
                    None
                }
            });

            ProbeResult {
                ok,
                devhub_ok,
                status_code: Some(resp.status),
                latency_ms,
                normalized_url: target.base_url.clone(),
                pin_key,
                cert_sha256: resp.cert_sha256,
                pin_matched,
                pin_mismatch,
                error,
            }
        }
        Err(err) => ProbeResult {
            ok: false,
            devhub_ok: false,
            status_code: None,
            latency_ms,
            normalized_url: target.base_url.clone(),
            pin_key,
            cert_sha256: None,
            pin_matched: None,
            pin_mismatch: false,
            error: Some(err),
        },
    }
}

async fn exchange_http1<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    target: &UpstreamTarget,
    method: &str,
    path_and_query: &str,
    headers: &[(String, String)],
    body: &[u8],
) -> Result<(u16, Vec<(String, String)>, Vec<u8>), String> {
    let mut req_buf = Vec::with_capacity(512 + body.len());
    req_buf.extend_from_slice(format!("{method} {path_and_query} HTTP/1.1\r\n").as_bytes());
    req_buf.extend_from_slice(format!("Host: {}\r\n", target.host_header()).as_bytes());
    req_buf.extend_from_slice(b"Connection: close\r\n");

    let mut has_content_length = false;
    for (k, v) in headers {
        let lower = k.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "host" | "connection" | "transfer-encoding" | "accept-encoding" | "keep-alive" | "te"
        ) {
            continue;
        }
        if lower == "content-length" {
            has_content_length = true;
        }
        // Prevent CRLF header injection
        if k.contains('\r') || k.contains('\n') || v.contains('\r') || v.contains('\n') {
            continue;
        }
        req_buf.extend_from_slice(format!("{k}: {v}\r\n").as_bytes());
    }
    if !has_content_length && (!body.is_empty() || matches!(method, "POST" | "PUT" | "PATCH")) {
        req_buf.extend_from_slice(format!("Content-Length: {}\r\n", body.len()).as_bytes());
    }
    req_buf.extend_from_slice(b"\r\n");
    req_buf.extend_from_slice(body);

    stream
        .write_all(&req_buf)
        .await
        .map_err(|e| format!("发送请求失败: {e}"))?;
    stream
        .flush()
        .await
        .map_err(|e| format!("刷新请求失败: {e}"))?;

    // Read response header block
    let mut raw = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = find_header_end(&raw) {
            break pos;
        }
        if raw.len() >= MAX_RESPONSE_HEADER_BYTES {
            return Err("服务器响应头过大".to_string());
        }
        let n = stream
            .read(&mut tmp)
            .await
            .map_err(|e| format!("读取服务器响应失败: {e}"))?;
        if n == 0 {
            return Err("服务器提前关闭了连接".to_string());
        }
        raw.extend_from_slice(&tmp[..n]);
    };

    let mut parsed_headers = [httparse::EMPTY_HEADER; 128];
    let mut resp = httparse::Response::new(&mut parsed_headers);
    let status_val = match resp
        .parse(&raw[..header_end])
        .map_err(|e| format!("解析 HTTP 响应失败: {e}"))?
    {
        httparse::Status::Complete(_) => resp.code.unwrap_or(502),
        httparse::Status::Partial => return Err("服务器返回了不完整的 HTTP 响应头".to_string()),
    };

    let mut resp_headers = Vec::new();
    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;
    for h in resp.headers.iter() {
        let name = h.name.to_string();
        let val = String::from_utf8_lossy(h.value).trim().to_string();
        let lower = name.to_ascii_lowercase();
        if lower == "content-length" {
            if let Ok(len) = val.parse::<usize>() {
                content_length = Some(len);
            }
        } else if lower == "transfer-encoding" && val.to_ascii_lowercase().contains("chunked") {
            is_chunked = true;
        }
        resp_headers.push((name, val));
    }

    let mut body_buf = raw.split_off(header_end);
    if method.eq_ignore_ascii_case("HEAD") || matches!(status_val, 100..=199 | 204 | 304) {
        return Ok((status_val, resp_headers, Vec::new()));
    }

    let final_body = if is_chunked {
        read_chunked_body(stream, body_buf).await?
    } else if let Some(expected) = content_length {
        if expected > MAX_RESPONSE_BODY_BYTES {
            return Err("服务器响应体超过客户端安全上限".to_string());
        }
        while body_buf.len() < expected {
            let n = stream
                .read(&mut tmp)
                .await
                .map_err(|e| format!("读取响应体失败: {e}"))?;
            if n == 0 {
                break;
            }
            body_buf.extend_from_slice(&tmp[..n]);
        }
        body_buf.truncate(expected);
        body_buf
    } else {
        loop {
            if body_buf.len() > MAX_RESPONSE_BODY_BYTES {
                return Err("服务器响应体超过客户端安全上限".to_string());
            }
            let n = stream
                .read(&mut tmp)
                .await
                .map_err(|e| format!("读取响应体失败: {e}"))?;
            if n == 0 {
                break;
            }
            body_buf.extend_from_slice(&tmp[..n]);
        }
        body_buf
    };

    Ok((status_val, resp_headers, final_body))
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|idx| idx + 4)
}

async fn read_chunked_body<S: AsyncRead + Unpin>(
    stream: &mut S,
    mut buf: Vec<u8>,
) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut tmp = [0u8; 4096];
    let mut cursor = 0usize;

    loop {
        // Ensure we have a full chunk-size line ending in \r\n
        let line_end = loop {
            if let Some(rel) = buf[cursor..].windows(2).position(|w| w == b"\r\n") {
                break cursor + rel;
            }
            let n = stream
                .read(&mut tmp)
                .await
                .map_err(|e| format!("读取分块响应失败: {e}"))?;
            if n == 0 {
                return Err("分块传输响应意外结束".to_string());
            }
            buf.extend_from_slice(&tmp[..n]);
        };

        let size_line = String::from_utf8_lossy(&buf[cursor..line_end]);
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_size =
            usize::from_str_radix(size_hex, 16).map_err(|_| "分块长度格式无效".to_string())?;
        cursor = line_end + 2;

        if chunk_size == 0 {
            break;
        }
        if out.len().saturating_add(chunk_size) > MAX_RESPONSE_BODY_BYTES {
            return Err("服务器分块响应体超过客户端安全上限".to_string());
        }

        // Read chunk payload + trailing \r\n
        let needed = cursor + chunk_size + 2;
        while buf.len() < needed {
            let n = stream
                .read(&mut tmp)
                .await
                .map_err(|e| format!("读取分块内容失败: {e}"))?;
            if n == 0 {
                return Err("分块传输数据不完整".to_string());
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        out.extend_from_slice(&buf[cursor..cursor + chunk_size]);
        cursor += chunk_size + 2;

        // Periodically compact consumed prefix
        if cursor > 64 * 1024 {
            buf.drain(..cursor);
            cursor = 0;
        }
    }

    Ok(out)
}
