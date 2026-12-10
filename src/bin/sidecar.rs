//! `legion-pq-sidecar` — Zero-Secret Persistent Edge TLS 1.3 + RFC 9266 Channel-Bound
//! Post-Quantum Zero-Knowledge Reverse-Proxy Sidecar (with WebSocket Upgrade Tunneling).
//!
//! # Security Architecture (Zero Secrets on Edge Disk!)
//! - **Production Zero-Secret Mode (`LEGION_ISSUER_PK=<64-hex>`):**
//!   The edge sidecar holds **ZERO `SLH-DSA` private keys, ZERO admin tokens, and ZERO user lists**.
//!   It trusts only the configured 32-byte public `LEGION_ISSUER_PK`. Offline admins push new
//!   device enrollments or revocations via `POST /_legion/epoch/publish`, which is authenticated
//!   100% by **NIST FIPS 205 `SLH-DSA-SHAKE-128s`** + cryptographic `BucketSnapshot::verify_against_root`.
//!   Public epoch roots, $k$-anonymous buckets, and spent nullifiers are persisted atomically to
//!   `/data/verifier_state.bin` so restarts lose zero state and leak zero secrets if stolen.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use legion_pq::gateway::{
    ChallengeWireResponse, EpochSyncPayload, LoginWireRequest, LoginWireResponse,
    PublishEpochWireRequest, RawHttpRequest, RawHttpResponse, SidecarPublicDiskState,
    build_tls13_server_config, extract_tls13_exporter, json_response, read_http_request,
    read_http_response, write_http_response,
};
use legion_pq::issuer::{IssuerPublicKey, SignedEpochRoot};
use legion_pq::merkle::BucketSnapshot;
use legion_pq::protocol::{CompactSessionToken, LegionVerifier};
use legion_pq::stark::LegionStarkSystem;
use legion_pq::vault::write_atomic;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;
use tokio_rustls::TlsAcceptor;

struct EdgeState {
    verifier: LegionVerifier,
    current_epoch: Option<SignedEpochRoot>,
    buckets: HashMap<u32, BucketSnapshot>,
    state_file: PathBuf,
}

impl EdgeState {
    fn persist(&self) {
        let Some(ref ep) = self.current_epoch else {
            return;
        };
        let disk = SidecarPublicDiskState {
            current_epoch: ep.clone(),
            buckets: self.buckets.clone(),
            verifier_snapshot: self.verifier.export_public_snapshot(),
        };
        if let Ok(bytes) = postcard::to_allocvec(&disk) {
            if let Err(e) = write_atomic(&self.state_file, &bytes) {
                eprintln!("[legion-pq-sidecar] warning: failed persisting public state: {e}");
            }
        }
    }
}

struct SharedApp {
    stark: LegionStarkSystem,
    upstream_addr: String,
    proven_bits: usize,
    conjectured_bits: usize,
    issuer_pk: IssuerPublicKey,
    issuer_pk_hex: String,
    state: Mutex<EdgeState>,
}

enum NextAction {
    Respond(RawHttpResponse),
    WebSocketTunnel { upstream: TcpStream, initial_resp_bytes: Vec<u8> },
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn load_or_init_state(
    state_file: &Path,
    domain: &str,
    issuer_pk: &IssuerPublicKey,
) -> Result<EdgeState, String> {
    if state_file.exists() {
        let raw = std::fs::read(state_file).map_err(|e| format!("read state file: {e}"))?;
        let disk: SidecarPublicDiskState =
            postcard::from_bytes(&raw).map_err(|e| format!("decode state file: {e}"))?;
        // Cryptographically re-verify every persisted SLH-DSA epoch root and bucket on boot!
        let verifier =
            LegionVerifier::restore_public_snapshot(domain, issuer_pk, disk.verifier_snapshot)
                .map_err(|e| format!("persisted verifier state failed cryptographic check: {e}"))?;
        issuer_pk
            .verify_epoch_root(&disk.current_epoch)
            .map_err(|e| format!("persisted current_epoch failed SLH-DSA check: {e}"))?;
        for b in disk.buckets.values() {
            b.verify_against_root(&disk.current_epoch.header.merkle_root)
                .map_err(|e| format!("persisted bucket failed Merkle root check: {e}"))?;
        }
        println!(
            "[legion-pq-sidecar] Restored verified zero-secret state from {} (Epoch #{}, {} active leaves)",
            state_file.display(),
            disk.current_epoch.header.epoch_id,
            disk.current_epoch.header.active_count
        );
        Ok(EdgeState {
            verifier,
            current_epoch: Some(disk.current_epoch),
            buckets: disk.buckets,
            state_file: state_file.to_path_buf(),
        })
    } else {
        println!(
            "[legion-pq-sidecar] Initialized clean zero-secret verifier (waiting for signed epoch push)"
        );
        Ok(EdgeState {
            verifier: LegionVerifier::new(domain, issuer_pk.clone()),
            current_epoch: None,
            buckets: HashMap::new(),
            state_file: state_file.to_path_buf(),
        })
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let listen_addr =
        std::env::var("LEGION_LISTEN").unwrap_or_else(|_| "0.0.0.0:9443".to_string());
    let upstream_addr =
        std::env::var("LEGION_UPSTREAM").unwrap_or_else(|_| "127.0.0.1:8501".to_string());
    let domain =
        std::env::var("LEGION_DOMAIN").unwrap_or_else(|_| "app.legion-pq.internal".to_string());
    let data_dir =
        PathBuf::from(std::env::var("LEGION_DATA_DIR").unwrap_or_else(|_| "/var/lib/legion-pq".into()));
    let cert_path = std::env::var("LEGION_CERT")
        .unwrap_or_else(|_| data_dir.join("cert.pem").to_string_lossy().into_owned());
    let key_path = std::env::var("LEGION_KEY")
        .unwrap_or_else(|_| data_dir.join("key.pem").to_string_lossy().into_owned());

    let issuer_pk_hex = std::env::var("LEGION_ISSUER_PK")
        .or_else(|_| {
            std::fs::read_to_string(data_dir.join("issuer_pk.hex")).map(|s| s.trim().to_string())
        })
        .map_err(|_| {
            "Missing LEGION_ISSUER_PK env var (or /data/issuer_pk.hex). Run `legion-issuer init` offline first."
        })?;

    let issuer_pk_bytes = hex::decode(issuer_pk_hex.trim())
        .map_err(|_| "LEGION_ISSUER_PK must be valid 64-char hex (32-byte FIPS 205 public key)")?;
    if issuer_pk_bytes.len() != 32 {
        return Err("LEGION_ISSUER_PK must decode to 32 bytes".into());
    }
    let issuer_pk = IssuerPublicKey {
        bytes: issuer_pk_bytes,
    };

    std::fs::create_dir_all(&data_dir)?;
    let state_file = data_dir.join("verifier_state.bin");

    println!("[legion-pq-sidecar] Running transparent STARK preprocessing...");
    let stark = LegionStarkSystem::setup()?;
    let sec = stark.security_report()?;
    println!(
        "[legion-pq-sidecar] STARK ready: {} proven bits (list-dec), {} conjectured bits | Zero secrets on edge!",
        sec.proven_list_decoding_bits, sec.conjectured_bits
    );

    let edge_state = load_or_init_state(&state_file, &domain, &issuer_pk)?;

    let tls_cfg = build_tls13_server_config(&cert_path, &key_path)?;
    let acceptor = TlsAcceptor::from(tls_cfg);
    let listener = TcpListener::bind(&listen_addr).await?;

    println!(
        "[legion-pq-sidecar] LIVE on TLS 1.3 https://{listen_addr} -> shielding http://{upstream_addr}"
    );

    let app = Arc::new(SharedApp {
        stark,
        upstream_addr,
        proven_bits: sec.proven_list_decoding_bits,
        conjectured_bits: sec.conjectured_bits,
        issuer_pk,
        issuer_pk_hex: issuer_pk_hex.trim().to_string(),
        state: Mutex::new(edge_state),
    });

    loop {
        let (tcp, peer_addr) = match listener.accept().await {
            Ok(pair) => pair,
            Err(e) => {
                eprintln!("[legion-pq-sidecar] accept error: {e}");
                continue;
            }
        };
        let _ = tcp.set_nodelay(true);
        let acceptor = acceptor.clone();
        let app = app.clone();

        tokio::spawn(async move {
            let mut tls_stream = match acceptor.accept(tcp).await {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("[legion-pq-sidecar] TLS 1.3 handshake error from {peer_addr}: {e}");
                    return;
                }
            };

            let tls_ekm = match extract_tls13_exporter(tls_stream.get_ref().1) {
                Ok(ekm) => ekm,
                Err(e) => {
                    eprintln!("[legion-pq-sidecar] RFC 9266 exporter failed: {e}");
                    return;
                }
            };

            loop {
                let req = match read_http_request(&mut tls_stream).await {
                    Ok(Some(r)) => r,
                    Ok(None) => break,
                    Err(e) => {
                        let resp = json_response(
                            400,
                            "Bad Request",
                            serde_json::json!({ "error": e }).to_string(),
                        );
                        let _ = write_http_response(&mut tls_stream, &resp).await;
                        break;
                    }
                };

                match handle_request(&app, &tls_ekm, req).await {
                    NextAction::Respond(resp) => {
                        if write_http_response(&mut tls_stream, &resp).await.is_err() {
                            break;
                        }
                    }
                    NextAction::WebSocketTunnel {
                        mut upstream,
                        initial_resp_bytes,
                    } => {
                        if tls_stream.write_all(&initial_resp_bytes).await.is_ok()
                            && tls_stream.flush().await.is_ok()
                        {
                            let _ = tokio::io::copy_bidirectional(&mut tls_stream, &mut upstream)
                                .await;
                        }
                        break;
                    }
                }
            }
        });
    }
}

async fn handle_request(app: &SharedApp, tls_ekm: &[u8; 32], req: RawHttpRequest) -> NextAction {
    let now = unix_now();

    // 1. Public cryptographic posture endpoint
    if req.method == "GET" && req.path == "/_legion/status" {
        let st = app.state.lock().await;
        let (epoch_id, active_creds, root_hex) = match st.current_epoch {
            Some(ref ep) => (
                ep.header.epoch_id,
                ep.header.active_count,
                ep.header.merkle_root.to_hex(),
            ),
            None => (0, 0, "awaiting_initial_epoch_push".to_string()),
        };
        let body = serde_json::json!({
            "service": "Legion-PQ Post-Quantum Zero-Trust Shield",
            "status": if epoch_id > 0 { "active" } else { "awaiting_epoch" },
            "edge_key_custody": "zero-secrets-on-edge (offline FIPS 205 SLH-DSA authority)",
            "session_ratchet": "BLAKE3 64-byte forward-secure 64-packet sliding window",
            "transport": "TLS 1.3 + RFC 9266 Exporter Channel Binding",
            "proven_soundness_bits": app.proven_bits,
            "conjectured_soundness_bits": app.conjectured_bits,
            "epoch_id": epoch_id,
            "active_credentials": active_creds,
            "epoch_merkle_root": root_hex,
            "slh_dsa_issuer_pk": app.issuer_pk_hex,
            "protected_upstream": app.upstream_addr,
        });
        return NextAction::Respond(json_response(200, "OK", body.to_string()));
    }

    // 2. Receive SLH-DSA-Signed Epoch Push from Offline `legion-issuer` (Zero Shared Secrets!)
    if req.method == "POST" && req.path == "/_legion/epoch/publish" {
        let pub_req: PublishEpochWireRequest = match postcard::from_bytes(&req.body) {
            Ok(r) => r,
            Err(e) => {
                return NextAction::Respond(json_response(
                    400,
                    "Bad Request",
                    serde_json::json!({ "error": format!("malformed epoch publish payload: {e}") })
                        .to_string(),
                ));
            }
        };

        // Cryptographically verify every uploaded bucket against the SLH-DSA-signed Merkle root
        for b in &pub_req.buckets {
            if let Err(e) = b.verify_against_root(&pub_req.signed_epoch.header.merkle_root) {
                return NextAction::Respond(json_response(
                    400,
                    "Bad Request",
                    serde_json::json!({ "error": format!("bucket failed Merkle root check: {e}") })
                        .to_string(),
                ));
            }
        }

        let mut st = app.state.lock().await;
        if let Err(e) = st.verifier.ingest_epoch_root(pub_req.signed_epoch.clone()) {
            return NextAction::Respond(json_response(
                401,
                "Unauthorized",
                serde_json::json!({
                    "error": "Epoch publish rejected",
                    "reason": e.to_string(),
                })
                .to_string(),
            ));
        }

        let new_id = pub_req.signed_epoch.header.epoch_id;
        let active = pub_req.signed_epoch.header.active_count;
        let root_hex = pub_req.signed_epoch.header.merkle_root.to_hex();

        let mut map = HashMap::with_capacity(pub_req.buckets.len());
        for b in pub_req.buckets {
            map.insert(b.bucket_id, b);
        }
        st.current_epoch = Some(pub_req.signed_epoch);
        st.buckets = map;
        st.persist();

        return NextAction::Respond(json_response(
            200,
            "OK",
            serde_json::json!({
                "published_epoch_id": new_id,
                "active_credentials": active,
                "merkle_root": root_hex,
            })
            .to_string(),
        ));
    }

    // 3. k-Anonymous Bucket + FIPS 205 Signed Epoch Root sync
    if req.method == "GET" && req.path.starts_with("/_legion/epoch") {
        let bucket_id: u32 = req
            .path
            .split("bucket=")
            .nth(1)
            .and_then(|s| s.split('&').next())
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);

        let st = app.state.lock().await;
        let Some(ref signed_epoch) = st.current_epoch else {
            return NextAction::Respond(json_response(
                503,
                "Service Unavailable",
                serde_json::json!({ "error": "no signed epoch published yet" }).to_string(),
            ));
        };
        let Some(bucket) = st.buckets.get(&bucket_id).cloned() else {
            return NextAction::Respond(json_response(
                404,
                "Not Found",
                serde_json::json!({ "error": format!("bucket {bucket_id} not populated") })
                    .to_string(),
            ));
        };

        let payload = EpochSyncPayload {
            signed_epoch: signed_epoch.clone(),
            bucket,
        };
        return match postcard::to_allocvec(&payload) {
            Ok(bytes) => NextAction::Respond(RawHttpResponse {
                status_code: 200,
                reason: "OK".into(),
                headers: vec![
                    ("Content-Type".into(), "application/octet-stream".into()),
                    ("X-Protected-By".into(), "Legion-PQ/0.1".into()),
                ],
                body: bytes,
            }),
            Err(e) => NextAction::Respond(json_response(
                500,
                "Internal Server Error",
                serde_json::json!({ "error": e.to_string() }).to_string(),
            )),
        };
    }

    // 4. Issue TLS 1.3 Channel-Bound Challenge
    if req.method == "POST" && req.path == "/_legion/challenge" {
        let mut st = app.state.lock().await;
        return match st.verifier.issue_challenge(tls_ekm, now, 60) {
            Ok(challenge) => {
                let wire = ChallengeWireResponse { challenge };
                NextAction::Respond(json_response(
                    200,
                    "OK",
                    serde_json::to_string(&wire).unwrap(),
                ))
            }
            Err(e) => NextAction::Respond(json_response(
                400,
                "Bad Request",
                serde_json::json!({ "error": e.to_string() }).to_string(),
            )),
        };
    }

    // 5. Verify Hash-Only ZK-STARK Proof & Bootstrap 64-Byte Sliding-Window Ratchet
    if req.method == "POST" && req.path == "/_legion/login" {
        let _ = &app.issuer_pk;
        let login_req: LoginWireRequest = match postcard::from_bytes(&req.body) {
            Ok(r) => r,
            Err(e) => {
                return NextAction::Respond(json_response(
                    400,
                    "Bad Request",
                    serde_json::json!({ "error": format!("malformed login payload: {e}") })
                        .to_string(),
                ));
            }
        };

        let mut st = app.state.lock().await;
        return match st.verifier.verify_login(
            &app.stark,
            &login_req.challenge_nonce,
            &login_req.proof_bundle,
            now,
            3600,
        ) {
            Ok(grant) => {
                // Persist spent nullifier immediately so restarts never allow replay!
                st.persist();
                let wire = LoginWireResponse {
                    session_id: grant.session_id,
                    epoch_id: grant.epoch_id,
                    root_key: grant.root_key,
                    expires_at_unix: grant.expires_at_unix,
                };
                NextAction::Respond(json_response(
                    200,
                    "OK",
                    serde_json::to_string(&wire).unwrap(),
                ))
            }
            Err(e) => NextAction::Respond(json_response(
                401,
                "Unauthorized",
                serde_json::json!({
                    "error": "ZK-STARK login rejected",
                    "reason": e.to_string(),
                })
                .to_string(),
            )),
        };
    }

    // 6. All Upstream Application Routes (HTTP + WebSocket Upgrades):
    //    Gate with 64-Byte Signal-Style Forward-Secure Sliding-Window Ratchet!
    let Some(token_hex) = req.headers.get("x-legion-token") else {
        return NextAction::Respond(json_response(
            401,
            "Unauthorized",
            serde_json::json!({
                "error": "Blocked by Legion-PQ Post-Quantum Zero-Trust Shield",
                "reason": "Missing 64-byte X-Legion-Token header",
            })
            .to_string(),
        ));
    };

    let Ok(raw_vec) = hex::decode(token_hex) else {
        return NextAction::Respond(json_response(
            401,
            "Unauthorized",
            serde_json::json!({ "error": "Invalid X-Legion-Token hex" }).to_string(),
        ));
    };
    let Ok(raw_arr): Result<[u8; 64], _> = raw_vec.try_into() else {
        return NextAction::Respond(json_response(
            401,
            "Unauthorized",
            serde_json::json!({ "error": "X-Legion-Token must be exactly 64 bytes" }).to_string(),
        ));
    };

    let token = CompactSessionToken::from_bytes(&raw_arr);
    let req_ctx = format!("{} {}", req.method, req.path);

    {
        let mut st = app.state.lock().await;
        if let Err(e) = st
            .verifier
            .verify_session_request(&token, req_ctx.as_bytes(), now)
        {
            return NextAction::Respond(json_response(
                401,
                "Unauthorized",
                serde_json::json!({
                    "error": "Blocked by Legion-PQ Session Ratchet",
                    "reason": e.to_string(),
                })
                .to_string(),
            ));
        }
    }

    let is_ws_upgrade = req
        .headers
        .get("upgrade")
        .map(|u| u.eq_ignore_ascii_case("websocket"))
        .unwrap_or(false);

    if is_ws_upgrade {
        upgrade_websocket_to_upstream(&app.upstream_addr, &req).await
    } else {
        NextAction::Respond(proxy_to_upstream(&app.upstream_addr, &req).await)
    }
}

async fn upgrade_websocket_to_upstream(upstream_addr: &str, req: &RawHttpRequest) -> NextAction {
    let mut upstream = match TcpStream::connect(upstream_addr).await {
        Ok(s) => s,
        Err(e) => {
            return NextAction::Respond(json_response(
                502,
                "Bad Gateway",
                serde_json::json!({ "error": format!("ws upstream connect failed: {e}") })
                    .to_string(),
            ));
        }
    };
    let _ = upstream.set_nodelay(true);

    let mut forward = format!(
        "{} {} HTTP/1.1\r\nHost: {}\r\n",
        req.method, req.path, upstream_addr
    );
    for (k, v) in &req.headers {
        if k != "host" && k != "x-legion-token" {
            forward.push_str(&format!("{k}: {v}\r\n"));
        }
    }
    forward.push_str("\r\n");

    if let Err(e) = upstream.write_all(forward.as_bytes()).await {
        return NextAction::Respond(json_response(
            502,
            "Bad Gateway",
            serde_json::json!({ "error": format!("ws upstream write failed: {e}") }).to_string(),
        ));
    }

    let mut resp_buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 2048];
    loop {
        if resp_buf.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
        if resp_buf.len() > 16 * 1024 {
            return NextAction::Respond(json_response(
                502,
                "Bad Gateway",
                serde_json::json!({ "error": "ws upgrade response too large" }).to_string(),
            ));
        }
        match upstream.read(&mut tmp).await {
            Ok(0) | Err(_) => {
                return NextAction::Respond(json_response(
                    502,
                    "Bad Gateway",
                    serde_json::json!({ "error": "ws upstream closed during handshake" })
                        .to_string(),
                ));
            }
            Ok(n) => resp_buf.extend_from_slice(&tmp[..n]),
        }
    }

    NextAction::WebSocketTunnel {
        upstream,
        initial_resp_bytes: resp_buf,
    }
}

async fn proxy_to_upstream(upstream_addr: &str, req: &RawHttpRequest) -> RawHttpResponse {
    let mut upstream = match TcpStream::connect(upstream_addr).await {
        Ok(s) => s,
        Err(e) => {
            return json_response(
                502,
                "Bad Gateway",
                serde_json::json!({ "error": format!("upstream connect failed: {e}") }).to_string(),
            );
        }
    };

    let mut forward = format!(
        "{} {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n",
        req.method, req.path, upstream_addr
    );
    for (k, v) in &req.headers {
        if k != "host" && k != "connection" && k != "x-legion-token" && k != "content-length" {
            forward.push_str(&format!("{k}: {v}\r\n"));
        }
    }
    if !req.body.is_empty() {
        forward.push_str(&format!("Content-Length: {}\r\n", req.body.len()));
    }
    forward.push_str("\r\n");

    if let Err(e) = upstream.write_all(forward.as_bytes()).await {
        return json_response(
            502,
            "Bad Gateway",
            serde_json::json!({ "error": format!("upstream write failed: {e}") }).to_string(),
        );
    }
    if !req.body.is_empty() && upstream.write_all(&req.body).await.is_err() {
        return json_response(
            502,
            "Bad Gateway",
            serde_json::json!({ "error": "upstream body write failed" }).to_string(),
        );
    }

    match read_http_response(&mut upstream).await {
        Ok(mut resp) => {
            resp.headers.push((
                "X-Protected-By".into(),
                "Legion-PQ/0.1 (Plonky3-HidingFRI-103bit + FIPS205-SLH-DSA + BLAKE3-SlidingRatchet)"
                    .into(),
            ));
            resp
        }
        Err(e) => json_response(
            502,
            "Bad Gateway",
            serde_json::json!({ "error": format!("upstream read failed: {e}") }).to_string(),
        ),
    }
}
