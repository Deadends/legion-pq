//! `legion-pq-live` — Live internet end-to-end verification & red-team runner for the
//! Zero-Secret Edge Architecture (`Offline Encrypted SLH-DSA Authority` + `64-Packet Sliding Ratchet`).

use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use legion_pq::gateway::{
    ChallengeWireResponse, EpochSyncPayload, LoginWireRequest, LoginWireResponse,
    PublishEpochWireRequest, RawHttpResponse, build_tls13_pinned_client_config_from_pem,
    extract_tls13_exporter, read_http_response,
};
use legion_pq::issuer::EpochIssuer;
use legion_pq::protocol::SessionGrant;
use legion_pq::stark::LegionStarkSystem;
use legion_pq::vault::{
    CLIENT_KEYFILE_AAD, EncryptedClientBundle, ISSUER_VAULT_AAD, OfflineAdminVault, open_encrypted,
};
use rustls::ClientConfig;
use rustls_pki_types::ServerName;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

struct TlsSession {
    stream: TlsStream<TcpStream>,
    host: String,
    ekm: [u8; 32],
}

impl TlsSession {
    async fn connect(
        tls_cfg: &Arc<ClientConfig>,
        addr: &str,
        sni_name: &str,
    ) -> Result<Self, String> {
        let tcp = TcpStream::connect(addr)
            .await
            .map_err(|e| format!("TCP connect {addr}: {e}"))?;
        let _ = tcp.set_nodelay(true);
        let connector = TlsConnector::from(tls_cfg.clone());
        let server_name = ServerName::try_from(sni_name.to_string())
            .map_err(|e| format!("invalid SNI {sni_name}: {e}"))?;
        let stream = connector
            .connect(server_name, tcp)
            .await
            .map_err(|e| format!("TLS 1.3 handshake failed: {e}"))?;
        let ekm = extract_tls13_exporter(stream.get_ref().1)?;
        Ok(Self {
            stream,
            host: addr.to_string(),
            ekm,
        })
    }

    async fn request(
        &mut self,
        method: &str,
        path: &str,
        extra_headers: &[(&str, &str)],
        body: &[u8],
    ) -> Result<RawHttpResponse, String> {
        let mut head = format!(
            "{method} {path} HTTP/1.1\r\nHost: {}\r\nConnection: keep-alive\r\n",
            self.host
        );
        for (k, v) in extra_headers {
            head.push_str(&format!("{k}: {v}\r\n"));
        }
        head.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));
        self.stream
            .write_all(head.as_bytes())
            .await
            .map_err(|e| format!("write head: {e}"))?;
        if !body.is_empty() {
            self.stream
                .write_all(body)
                .await
                .map_err(|e| format!("write body: {e}"))?;
        }
        self.stream
            .flush()
            .await
            .map_err(|e| format!("flush: {e}"))?;
        read_http_response(&mut self.stream).await
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let remote_addr =
        std::env::var("LEGION_REMOTE").unwrap_or_else(|_| "127.0.0.1:9443".to_string());
    let vault_path = std::env::var("LEGION_VAULT")
        .unwrap_or_else(|_| "live_creds/issuer.vault".to_string());
    let key1_path = std::env::var("LEGION_KEY1")
        .unwrap_or_else(|_| "live_creds/device_1.legionkey".to_string());
    let key2_path = std::env::var("LEGION_KEY2")
        .unwrap_or_else(|_| "live_creds/device_2.legionkey".to_string());
    let vault_pass = std::env::var("LEGION_VAULT_PASS")
        .map_err(|_| "set LEGION_VAULT_PASS env var for offline admin vault")?;
    let key_pass = std::env::var("LEGION_KEY_PASS")
        .map_err(|_| "set LEGION_KEY_PASS env var for encrypted .legionkey bundles")?;

    println!("=============================================================================");
    println!("  LEGION-PQ HARDENED ZERO-SECRET-EDGE LIVE VERIFICATION");
    println!("  Target: https://{remote_addr} (Zero secrets on edge server disk)");
    println!("=============================================================================\n");

    let stark = LegionStarkSystem::setup()?;
    let b1: EncryptedClientBundle = open_encrypted(
        &std::fs::read(&key1_path)?,
        key_pass.as_bytes(),
        CLIENT_KEYFILE_AAD,
    )?;
    let b2: EncryptedClientBundle = open_encrypted(
        &std::fs::read(&key2_path)?,
        key_pass.as_bytes(),
        CLIENT_KEYFILE_AAD,
    )?;
    let tls_cfg = build_tls13_pinned_client_config_from_pem(b1.pinned_ca_pem.as_bytes())?;
    let sni_name = b1.wallet.verifier_domain.clone();
    let dev1 = b1.wallet.to_credential()?;
    let dev2 = b2.wallet.to_credential()?;

    // 1. Posture Check
    let t0 = Instant::now();
    let mut conn = TlsSession::connect(&tls_cfg, &remote_addr, &sni_name).await?;
    let status_resp = conn.request("GET", "/_legion/status", &[], &[]).await?;
    assert_eq!(status_resp.status_code, 200);
    println!(
        "[PASS 1/7] Zero-Secret Edge TLS 1.3 + RFC 9266 Exporter ({:.1} ms)\n           {}\n",
        t0.elapsed().as_secs_f64() * 1000.0,
        String::from_utf8_lossy(&status_resp.body)
    );

    // 2. Unauthenticated Scanner Blocked
    let unauth = conn.request("GET", "/", &[], &[]).await?;
    assert_eq!(unauth.status_code, 401);
    println!("[PASS 2/7] Unauthenticated scanner blocked (HTTP 401)\n");

    // 3. ZK-STARK Login using Argon2id+ChaCha20 decrypted `.legionkey`
    let ep_resp = conn
        .request(
            "GET",
            &format!("/_legion/epoch?bucket={}", dev1.bucket_id()),
            &[],
            &[],
        )
        .await?;
    assert_eq!(ep_resp.status_code, 200);
    let sync: EpochSyncPayload = postcard::from_bytes(&ep_resp.body)?;
    b1.wallet.issuer_pk.verify_epoch_root(&sync.signed_epoch)?;

    let ch_resp = conn.request("POST", "/_legion/challenge", &[], &[]).await?;
    let ch_wire: ChallengeWireResponse = serde_json::from_slice(&ch_resp.body)?;
    let proof_bundle = dev1.authenticate(
        &stark,
        &sync.bucket,
        &ch_wire.challenge,
        &conn.ekm,
        &sni_name,
        0,
    )?;
    let login_bytes = postcard::to_allocvec(&LoginWireRequest {
        challenge_nonce: ch_wire.challenge.nonce,
        proof_bundle,
    })?;
    let login_resp = conn
        .request(
            "POST",
            "/_legion/login",
            &[("Content-Type", "application/octet-stream")],
            &login_bytes,
        )
        .await?;
    assert_eq!(login_resp.status_code, 200);
    let grant: LoginWireResponse = serde_json::from_slice(&login_resp.body)?;
    let mut ratchet = SessionGrant {
        session_id: grant.session_id,
        epoch_id: grant.epoch_id,
        root_key: grant.root_key,
        expires_at_unix: grant.expires_at_unix,
    }
    .into_client_ratchet();
    println!("[PASS 3/7] Live ZK-STARK Login via encrypted .legionkey succeeded!\n");

    // 4. Out-of-Order Parallel Browser Simulation (#2 -> #0 -> #3 -> #1) via 64-Packet Sliding Window!
    let t0_hex = hex::encode(ratchet.next_request_token(b"GET /_stcore/health").to_bytes());
    let t1_hex = hex::encode(ratchet.next_request_token(b"GET /").to_bytes());
    let t2_hex = hex::encode(ratchet.next_request_token(b"GET /_stcore/health").to_bytes());
    let t3_hex = hex::encode(ratchet.next_request_token(b"GET /").to_bytes());

    // Send OUT OF ORDER (#2 first, then #0, then #3, then #1)!
    for (label, path, tok) in [
        ("#2", "/_stcore/health", &t2_hex),
        ("#0", "/_stcore/health", &t0_hex),
        ("#3", "/", &t3_hex),
        ("#1", "/", &t1_hex),
    ] {
        let r = conn
            .request("GET", path, &[("X-Legion-Token", tok)], &[])
            .await?;
        assert_eq!(r.status_code, 200, "out-of-order packet {label} failed");
    }
    println!(
        "[PASS 4/7] Signal-Style 64-Packet Sliding Window handled out-of-order requests (#2 -> #0 -> #3 -> #1) -> all HTTP 200!\n"
    );

    // 5. Replaying any consumed out-of-order token (#0 or #2) STILL caught 100%!
    let rep0 = conn
        .request("GET", "/_stcore/health", &[("X-Legion-Token", &t0_hex)], &[])
        .await?;
    let rep2 = conn
        .request("GET", "/_stcore/health", &[("X-Legion-Token", &t2_hex)], &[])
        .await?;
    assert_eq!(rep0.status_code, 401);
    assert_eq!(rep2.status_code, 401);
    println!("[PASS 5/7] Replayed tokens (#0 & #2) caught 100% after sliding-window consumption!\n");

    // 6. Active MITM TLS 1.3 Channel Hijack Blocked
    let mut attacker = TlsSession::connect(&tls_cfg, &remote_addr, &sni_name).await?;
    let ch_b: ChallengeWireResponse = serde_json::from_slice(
        &attacker
            .request("POST", "/_legion/challenge", &[], &[])
            .await?
            .body,
    )?;
    let bad_proof = dev1.authenticate(&stark, &sync.bucket, &ch_b.challenge, &conn.ekm, &sni_name, 1)?;
    let bad_login = attacker
        .request(
            "POST",
            "/_legion/login",
            &[("Content-Type", "application/octet-stream")],
            &postcard::to_allocvec(&LoginWireRequest {
                challenge_nonce: ch_b.challenge.nonce,
                proof_bundle: bad_proof,
            })?,
        )
        .await?;
    assert_eq!(bad_login.status_code, 401);
    println!("[PASS 6/7] Active MITM TLS 1.3 Channel Hijack blocked (HTTP 401)!\n");

    // 7. Offline SLH-DSA Revocation Push (ZERO Admin Secret on Server!)
    let vault: OfflineAdminVault = open_encrypted(
        &std::fs::read(&vault_path)?,
        vault_pass.as_bytes(),
        ISSUER_VAULT_AAD,
    )?;
    let mut issuer = EpochIssuer::from_vault_snapshot(&vault.issuer_snapshot)?;
    issuer.revoke_credential_leaf(dev1.leaf_index)?;
    let new_epoch = issuer.publish_epoch(unix_now(), 86_400)?;
    let push_bytes = postcard::to_allocvec(&PublishEpochWireRequest {
        signed_epoch: new_epoch,
        buckets: vec![issuer.export_bucket(0)?],
    })?;
    let push_resp = conn
        .request(
            "POST",
            "/_legion/epoch/publish",
            &[("Content-Type", "application/octet-stream")],
            &push_bytes,
        )
        .await?;
    assert_eq!(push_resp.status_code, 200);

    // Revoked dev1 rejected; unrevoked dev2 succeeds!
    let sync_new: EpochSyncPayload = postcard::from_bytes(
        &conn
            .request("GET", "/_legion/epoch?bucket=0", &[], &[])
            .await?
            .body,
    )?;
    let ch_rev: ChallengeWireResponse = serde_json::from_slice(
        &conn.request("POST", "/_legion/challenge", &[], &[]).await?.body,
    )?;
    let rev_proof = dev1.authenticate(&stark, &sync_new.bucket, &ch_rev.challenge, &conn.ekm, &sni_name, 0)?;
    let rev_resp = conn
        .request(
            "POST",
            "/_legion/login",
            &[("Content-Type", "application/octet-stream")],
            &postcard::to_allocvec(&LoginWireRequest {
                challenge_nonce: ch_rev.challenge.nonce,
                proof_bundle: rev_proof,
            })?,
        )
        .await?;
    assert_eq!(rev_resp.status_code, 401);

    let ch_ok: ChallengeWireResponse = serde_json::from_slice(
        &conn.request("POST", "/_legion/challenge", &[], &[]).await?.body,
    )?;
    let ok_proof = dev2.authenticate(&stark, &sync_new.bucket, &ch_ok.challenge, &conn.ekm, &sni_name, 0)?;
    let ok_resp = conn
        .request(
            "POST",
            "/_legion/login",
            &[("Content-Type", "application/octet-stream")],
            &postcard::to_allocvec(&LoginWireRequest {
                challenge_nonce: ch_ok.challenge.nonce,
                proof_bundle: ok_proof,
            })?,
        )
        .await?;
    assert_eq!(ok_resp.status_code, 200);
    println!(
        "[PASS 7/7] Offline FIPS 205 SLH-DSA Revocation Push verified (Zero server secrets; dev1=401, dev2=200)!\n"
    );

    println!("=============================================================================");
    println!("  ALL 7 HARDENED ZERO-SECRET-EDGE & SLIDING-WINDOW PHASES PASSED!");
    println!("=============================================================================");
    Ok(())
}
