//! Shared wire types, bounded HTTP/1.1 framing, and RFC 9266 TLS 1.3 Channel Exporter helpers
//! for the `legion-pq-sidecar` reverse proxy and `legion-pq-live` client.

use std::collections::HashMap;
use std::sync::Arc;

use rustls::version::TLS13;
use rustls::{ClientConfig, ConnectionCommon, RootCertStore, ServerConfig, SideData};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::issuer::{IssuerPublicKey, SignedEpochRoot};
use crate::merkle::BucketSnapshot;
use crate::primitives::{DIGEST_ELEMS, DigestBytes, Secret248};
use crate::protocol::{AuthChallenge, ClientCredential};
use crate::stark::AuthProofBundle;

/// Official RFC 9266 / RFC 8446 §7.5 TLS 1.3 Exporter label for Legion-PQ channel binding.
pub const TLS_EXPORTER_LABEL: &[u8] = b"EXPORTER-legion-pq-auth-v1";

/// Hard DoS limit on incoming HTTP headers (`16 KiB`).
pub const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;

/// Hard DoS limit on incoming HTTP bodies (`384 KiB` — fits ~170 KiB STARK proof, blocks MB floods).
pub const MAX_HTTP_BODY_BYTES: usize = 384 * 1024;

/// Extract 32 bytes of RFC 9266 Exported Keying Material from an active TLS 1.3 connection.
pub fn extract_tls13_exporter<Data: SideData>(
    conn: &ConnectionCommon<Data>,
) -> Result<[u8; 32], String> {
    let mut ekm = [0u8; 32];
    conn.export_keying_material(&mut ekm, TLS_EXPORTER_LABEL, None)
        .map_err(|e| format!("TLS 1.3 exporter failed: {e}"))?;
    Ok(ekm)
}

/// Build a pure-Rust **TLS 1.3-only** `rustls::ServerConfig` from PEM cert & key files.
pub fn build_tls13_server_config(cert_pem_path: &str, key_pem_path: &str) -> Result<Arc<ServerConfig>, String> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert_pem_path)
        .map_err(|e| format!("open cert pem: {e}"))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("parse cert pem: {e}"))?;
    if certs.is_empty() {
        return Err("no certificates found in cert PEM".into());
    }
    let key = PrivateKeyDer::from_pem_file(key_pem_path)
        .map_err(|e| format!("parse key pem: {e}"))?;

    let provider = Arc::new(rustls_rustcrypto::provider());
    let cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&TLS13])
        .map_err(|e| format!("TLS 1.3 protocol config: {e}"))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| format!("TLS server cert/key mismatch: {e}"))?;
    Ok(Arc::new(cfg))
}

/// Build a pure-Rust **TLS 1.3-only** `rustls::ClientConfig` pinned strictly to `pinned_cert_pem_path`.
pub fn build_tls13_pinned_client_config(pinned_cert_pem_path: &str) -> Result<Arc<ClientConfig>, String> {
    let pem_bytes = std::fs::read(pinned_cert_pem_path)
        .map_err(|e| format!("read pinned cert file: {e}"))?;
    build_tls13_pinned_client_config_from_pem(&pem_bytes)
}

/// Build a pure-Rust **TLS 1.3-only** `rustls::ClientConfig` pinned strictly to in-memory PEM bytes.
pub fn build_tls13_pinned_client_config_from_pem(pem_bytes: &[u8]) -> Result<Arc<ClientConfig>, String> {
    let cert = CertificateDer::from_pem_slice(pem_bytes)
        .map_err(|e| format!("parse pinned cert pem: {e}"))?;
    let mut roots = RootCertStore::empty();
    roots
        .add(cert)
        .map_err(|e| format!("add pinned root cert: {e}"))?;

    let provider = Arc::new(rustls_rustcrypto::provider());
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&TLS13])
        .map_err(|e| format!("TLS 1.3 client config: {e}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

/// Provisioned client device wallet exported during enrollment (stored ONLY on client device).
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct ProvisionedWallet {
    pub user_secret_words: [u32; DIGEST_ELEMS],
    pub device_secret_words: [u32; DIGEST_ELEMS],
    pub attr_hash_words: [u32; DIGEST_ELEMS],
    pub leaf_index: u32,
    #[zeroize(skip)]
    pub verifier_domain: String,
    #[zeroize(skip)]
    pub issuer_pk: IssuerPublicKey,
}

impl ProvisionedWallet {
    pub fn from_credential(
        cred: &ClientCredential,
        verifier_domain: &str,
        issuer_pk: IssuerPublicKey,
    ) -> Self {
        Self {
            user_secret_words: cred.user_secret.to_words(),
            device_secret_words: cred.device_secret.to_words(),
            attr_hash_words: DigestBytes::from_digest(&cred.attr_hash).0,
            leaf_index: cred.leaf_index,
            verifier_domain: verifier_domain.to_string(),
            issuer_pk,
        }
    }

    pub fn to_credential(&self) -> Result<ClientCredential, String> {
        let user_secret = Secret248::from_words(self.user_secret_words)
            .ok_or_else(|| "non-canonical user_secret in wallet".to_string())?;
        let device_secret = Secret248::from_words(self.device_secret_words)
            .ok_or_else(|| "non-canonical device_secret in wallet".to_string())?;
        let attr_hash = DigestBytes(self.attr_hash_words)
            .to_digest()
            .ok_or_else(|| "non-canonical attr_hash in wallet".to_string())?;
        Ok(ClientCredential {
            user_secret,
            device_secret,
            attr_hash,
            leaf_index: self.leaf_index,
        })
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EpochSyncPayload {
    pub signed_epoch: SignedEpochRoot,
    pub bucket: BucketSnapshot,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LoginWireRequest {
    pub challenge_nonce: [u8; 32],
    pub proof_bundle: AuthProofBundle,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LoginWireResponse {
    pub session_id: [u8; 16],
    pub epoch_id: u32,
    pub root_key: [u8; 32],
    pub expires_at_unix: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ChallengeWireResponse {
    pub challenge: AuthChallenge,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RevokeWireRequest {
    pub leaf_index: u32,
}

/// Signed epoch + bucket update pushed from the offline `legion-issuer` to the public edge sidecar.
/// Authenticated 100% by NIST FIPS 205 `SLH-DSA` + `BucketSnapshot::verify_against_root`
/// (requires ZERO private keys or shared admin bearer secrets on the public sidecar!).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PublishEpochWireRequest {
    pub signed_epoch: SignedEpochRoot,
    pub buckets: Vec<BucketSnapshot>,
}

/// Zero-secret persistent disk state saved in `/data/verifier_state.bin` on the public edge sidecar.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SidecarPublicDiskState {
    pub current_epoch: SignedEpochRoot,
    pub buckets: HashMap<u32, BucketSnapshot>,
    pub verifier_snapshot: crate::protocol::VerifierPublicSnapshot,
}

/// Minimal, strictly memory-bounded HTTP/1.1 message.
#[derive(Debug)]
pub struct RawHttpRequest {
    pub method: String,
    pub path: String,
    pub headers: HashMap<String, String>,
    pub raw_header_block: Vec<u8>,
    pub body: Vec<u8>,
}

#[derive(Debug)]
pub struct RawHttpResponse {
    pub status_code: u16,
    pub reason: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

/// Read a single bounded HTTP/1.1 request from an async stream.
pub async fn read_http_request<S: AsyncRead + Unpin>(
    stream: &mut S,
) -> Result<Option<RawHttpRequest>, String> {
    let mut buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 4096];

    let header_end = loop {
        if let Some(pos) = find_header_end(&buf) {
            break pos;
        }
        if buf.len() >= MAX_HTTP_HEADER_BYTES {
            return Err("HTTP header exceeded 16 KiB limit".into());
        }
        let n = stream
            .read(&mut tmp)
            .await
            .map_err(|e| format!("read header: {e}"))?;
        if n == 0 {
            if buf.is_empty() {
                return Ok(None);
            }
            return Err("unexpected EOF inside HTTP headers".into());
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    let raw_header_block = buf[..header_end + 4].to_vec();
    let header_str = std::str::from_utf8(&buf[..header_end])
        .map_err(|_| "invalid UTF-8 in HTTP headers".to_string())?;
    let mut lines = header_str.split("\r\n");
    let req_line = lines.next().ok_or("empty HTTP request")?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next().ok_or("missing HTTP method")?.to_string();
    let path = parts.next().ok_or("missing HTTP path")?.to_string();

    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let content_len: usize = headers
        .get("content-length")
        .map(|s| s.parse::<usize>().map_err(|_| "invalid Content-Length".to_string()))
        .transpose()?
        .unwrap_or(0);

    if content_len > MAX_HTTP_BODY_BYTES {
        return Err(format!(
            "HTTP Content-Length {content_len} exceeds DoS ceiling {MAX_HTTP_BODY_BYTES}"
        ));
    }

    let already = buf.len() - (header_end + 4);
    let mut body = Vec::with_capacity(content_len);
    let take_initial = already.min(content_len);
    body.extend_from_slice(&buf[header_end + 4..header_end + 4 + take_initial]);

    while body.len() < content_len {
        let remaining = content_len - body.len();
        let read_cap = remaining.min(tmp.len());
        let n = stream
            .read(&mut tmp[..read_cap])
            .await
            .map_err(|e| format!("read body: {e}"))?;
        if n == 0 {
            return Err("unexpected EOF inside HTTP body".into());
        }
        body.extend_from_slice(&tmp[..n]);
    }

    Ok(Some(RawHttpRequest {
        method,
        path,
        headers,
        raw_header_block,
        body,
    }))
}

/// Write a `RawHttpResponse` over an async stream with explicit `Content-Length`.
pub async fn write_http_response<S: AsyncWrite + Unpin>(
    stream: &mut S,
    resp: &RawHttpResponse,
) -> Result<(), String> {
    let mut head = format!("HTTP/1.1 {} {}\r\n", resp.status_code, resp.reason);
    for (k, v) in &resp.headers {
        let kl = k.to_ascii_lowercase();
        if kl != "content-length" && kl != "transfer-encoding" && kl != "connection" {
            head.push_str(&format!("{k}: {v}\r\n"));
        }
    }
    head.push_str(&format!(
        "Content-Length: {}\r\nConnection: keep-alive\r\n\r\n",
        resp.body.len()
    ));
    stream
        .write_all(head.as_bytes())
        .await
        .map_err(|e| format!("write resp head: {e}"))?;
    if !resp.body.is_empty() {
        stream
            .write_all(&resp.body)
            .await
            .map_err(|e| format!("write resp body: {e}"))?;
    }
    stream.flush().await.map_err(|e| format!("flush: {e}"))
}

/// Read an HTTP/1.1 response (`Content-Length` or `Connection: close`) from an async stream.
pub async fn read_http_response<S: AsyncRead + Unpin>(
    stream: &mut S,
) -> Result<RawHttpResponse, String> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 8192];

    let header_end = loop {
        if let Some(pos) = find_header_end(&buf) {
            break pos;
        }
        if buf.len() >= 64 * 1024 {
            return Err("upstream response header too large".into());
        }
        let n = stream
            .read(&mut tmp)
            .await
            .map_err(|e| format!("read resp header: {e}"))?;
        if n == 0 {
            return Err("EOF reading HTTP response headers".into());
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    let header_str = std::str::from_utf8(&buf[..header_end])
        .map_err(|_| "invalid UTF-8 in response headers".to_string())?;
    let mut lines = header_str.split("\r\n");
    let status_line = lines.next().ok_or("empty status line")?;
    let mut sp = status_line.splitn(3, ' ');
    let _http_ver = sp.next().ok_or("missing HTTP version")?;
    let status_code: u16 = sp
        .next()
        .ok_or("missing status code")?
        .parse()
        .map_err(|_| "invalid status code")?;
    let reason = sp.next().unwrap_or("OK").to_string();

    let mut headers = Vec::new();
    let mut content_len: Option<usize> = None;
    let mut is_chunked = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let kt = k.trim();
            let vt = v.trim();
            if kt.eq_ignore_ascii_case("content-length") {
                content_len = vt.parse::<usize>().ok();
            }
            if kt.eq_ignore_ascii_case("transfer-encoding")
                && vt.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            }
            headers.push((kt.to_string(), vt.to_string()));
        }
    }

    let mut body = buf[header_end + 4..].to_vec();
    if let Some(cl) = content_len {
        if cl > 8 * 1024 * 1024 {
            return Err("response body > 8 MiB".into());
        }
        while body.len() < cl {
            let rem = cl - body.len();
            let cap = rem.min(tmp.len());
            let n = stream
                .read(&mut tmp[..cap])
                .await
                .map_err(|e| format!("read resp body: {e}"))?;
            if n == 0 {
                break;
            }
            body.extend_from_slice(&tmp[..n]);
        }
        body.truncate(cl);
    } else if is_chunked {
        // Read until connection closes (upstream proxied with Connection: close) and decode chunks.
        loop {
            if body.len() > 8 * 1024 * 1024 {
                break;
            }
            let n = stream
                .read(&mut tmp)
                .await
                .map_err(|e| format!("read chunked body: {e}"))?;
            if n == 0 {
                break;
            }
            body.extend_from_slice(&tmp[..n]);
        }
        body = decode_chunked_body(&body);
    } else {
        loop {
            if body.len() > 8 * 1024 * 1024 {
                break;
            }
            let n = stream
                .read(&mut tmp)
                .await
                .map_err(|e| format!("read eof body: {e}"))?;
            if n == 0 {
                break;
            }
            body.extend_from_slice(&tmp[..n]);
        }
    }

    Ok(RawHttpResponse {
        status_code,
        reason,
        headers,
        body,
    })
}

fn decode_chunked_body(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < raw.len() {
        let Some(rel_end) = raw[pos..].windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let size_str = match std::str::from_utf8(&raw[pos..pos + rel_end]) {
            Ok(s) => s.split(';').next().unwrap_or("").trim(),
            Err(_) => break,
        };
        let Ok(chunk_size) = usize::from_str_radix(size_str, 16) else {
            break;
        };
        pos += rel_end + 2;
        if chunk_size == 0 {
            break;
        }
        if pos + chunk_size > raw.len() {
            out.extend_from_slice(&raw[pos..]);
            break;
        }
        out.extend_from_slice(&raw[pos..pos + chunk_size]);
        pos += chunk_size + 2; // skip trailing \r\n
    }
    out
}

pub fn json_response(status_code: u16, reason: &str, json_body: String) -> RawHttpResponse {
    RawHttpResponse {
        status_code,
        reason: reason.to_string(),
        headers: vec![
            ("Content-Type".into(), "application/json".into()),
            (
                "X-Protected-By".into(),
                "Legion-PQ/0.1 (Plonky3-HidingFRI-103bit + FIPS205-SLH-DSA + BLAKE3-Ratchet)"
                    .into(),
            ),
        ],
        body: json_body.into_bytes(),
    }
}
