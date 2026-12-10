//! `legion-connect` — Hardened Local Loopback (`127.0.0.1`) Browser & App Connector.
//!
//! Decrypts an `Argon2id + ChaCha20-Poly1305` sealed `.legionkey` in RAM, performs the ~50 ms
//! hash-only ZK-STARK login over pinned TLS 1.3 + RFC 9266 Channel Binding, and proxies local
//! browser HTTP + WebSocket requests (`http://127.0.0.1:<port>`) using 64-byte BLAKE3 forward-secure
//! ratcheting tokens.
//!
//! # Local Hardening Guarantees
//! 1. **Strict Loopback Binding:** Refuses non-loopback `--local` addresses unless `--allow-lan`
//!    is explicitly passed, blocking coffee-shop Wi-Fi neighbors.
//! 2. **Cross-Origin / Evil-Tab Guard:** Rejects `Sec-Fetch-Site: cross-site` and foreign `Origin`
//!    headers (`403 Forbidden`) and enforces an automatic `HttpOnly; SameSite=Strict` local
//!    bootstrap cookie so third-party browser tabs cannot ride the local connector.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use legion_pq::gateway::{
    ChallengeWireResponse, EpochSyncPayload, LoginWireRequest, LoginWireResponse, RawHttpRequest,
    RawHttpResponse, build_tls13_pinned_client_config_from_pem, extract_tls13_exporter,
    json_response, read_http_request, read_http_response, write_http_response,
};
use legion_pq::issuer::IssuerPublicKey;
use legion_pq::protocol::{ClientCredential, SessionGrant, SessionRatchet};
use legion_pq::stark::LegionStarkSystem;
use legion_pq::vault::{CLIENT_KEYFILE_AAD, EncryptedClientBundle, open_encrypted};
use rand::Rng;
use rand::SeedableRng;
use rand::rngs::{StdRng, SysRng};
use rustls::ClientConfig;
use rustls_pki_types::ServerName;
use subtle::ConstantTimeEq;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use zeroize::Zeroize;

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn arg_val(args: &[String], flag: &str) -> Option<String> {
    args.windows(2)
        .find(|w| w[0] == flag)
        .map(|w| w[1].clone())
}

struct ConnectorContext {
    remote_addr: String,
    verifier_domain: String,
    issuer_pk: IssuerPublicKey,
    credential: ClientCredential,
    tls_cfg: Arc<ClientConfig>,
    stark: LegionStarkSystem,
    local_port: u16,
    local_csrf_cookie: String,
    ratchet: Mutex<Option<(SessionRatchet, u64)>>,
}

async fn open_tls(ctx: &ConnectorContext) -> Result<(TlsStream<TcpStream>, [u8; 32]), String> {
    let tcp = TcpStream::connect(&ctx.remote_addr)
        .await
        .map_err(|e| format!("TCP connect {}: {e}", ctx.remote_addr))?;
    let _ = tcp.set_nodelay(true);
    let connector = TlsConnector::from(ctx.tls_cfg.clone());
    let sni = ServerName::try_from(ctx.verifier_domain.clone())
        .map_err(|e| format!("SNI {}: {e}", ctx.verifier_domain))?;
    let tls = connector
        .connect(sni, tcp)
        .await
        .map_err(|e| format!("TLS 1.3 handshake: {e}"))?;
    let ekm = extract_tls13_exporter(tls.get_ref().1)?;
    Ok((tls, ekm))
}

async fn raw_tls_req(
    tls: &mut TlsStream<TcpStream>,
    host: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> Result<RawHttpResponse, String> {
    let mut head = format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: keep-alive\r\n");
    for (k, v) in headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));
    tls.write_all(head.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    if !body.is_empty() {
        tls.write_all(body).await.map_err(|e| e.to_string())?;
    }
    tls.flush().await.map_err(|e| e.to_string())?;
    read_http_response(tls).await
}

async fn establish_fresh_ratchet(ctx: &ConnectorContext) -> Result<(SessionRatchet, u64), String> {
    let now = unix_now();
    // Perform fresh ~50 ms ZK-STARK login over pinned TLS 1.3 + RFC 9266 Exporter!
    let (mut tls, ekm) = open_tls(ctx).await?;
    let ep_resp = raw_tls_req(
        &mut tls,
        &ctx.remote_addr,
        "GET",
        &format!("/_legion/epoch?bucket={}", ctx.credential.bucket_id()),
        &[],
        &[],
    )
    .await?;
    if ep_resp.status_code != 200 {
        return Err(format!(
            "epoch sync HTTP {}: {}",
            ep_resp.status_code,
            String::from_utf8_lossy(&ep_resp.body)
        ));
    }
    let sync: EpochSyncPayload =
        postcard::from_bytes(&ep_resp.body).map_err(|e| format!("decode epoch: {e}"))?;
    ctx.issuer_pk
        .verify_epoch_root(&sync.signed_epoch)
        .map_err(|e| format!("SLH-DSA epoch verify: {e}"))?;

    let ch_resp = raw_tls_req(
        &mut tls,
        &ctx.remote_addr,
        "POST",
        "/_legion/challenge",
        &[],
        &[],
    )
    .await?;
    if ch_resp.status_code != 200 {
        return Err(format!(
            "challenge HTTP {}: {}",
            ch_resp.status_code,
            String::from_utf8_lossy(&ch_resp.body)
        ));
    }
    let ch_wire: ChallengeWireResponse =
        serde_json::from_slice(&ch_resp.body).map_err(|e| e.to_string())?;

    let slot = (now % 16) as u32;
    let proof_bundle = ctx
        .credential
        .authenticate(
            &ctx.stark,
            &sync.bucket,
            &ch_wire.challenge,
            &ekm,
            &ctx.verifier_domain,
            slot,
        )
        .map_err(|e| format!("ZK-STARK prove: {e}"))?;

    let login_bytes = postcard::to_allocvec(&LoginWireRequest {
        challenge_nonce: ch_wire.challenge.nonce,
        proof_bundle,
    })
    .map_err(|e| e.to_string())?;

    let login_resp = raw_tls_req(
        &mut tls,
        &ctx.remote_addr,
        "POST",
        "/_legion/login",
        &[("Content-Type", "application/octet-stream")],
        &login_bytes,
    )
    .await?;
    if login_resp.status_code != 200 {
        return Err(format!(
            "ZK login rejected (HTTP {}): {}",
            login_resp.status_code,
            String::from_utf8_lossy(&login_resp.body)
        ));
    }
    let grant_wire: LoginWireResponse =
        serde_json::from_slice(&login_resp.body).map_err(|e| e.to_string())?;
    let new_ratchet = SessionGrant {
        session_id: grant_wire.session_id,
        epoch_id: grant_wire.epoch_id,
        root_key: grant_wire.root_key,
        expires_at_unix: grant_wire.expires_at_unix,
    }
    .into_client_ratchet();

    Ok((new_ratchet, grant_wire.expires_at_unix))
}

async fn warmup_session(ctx: &ConnectorContext) -> Result<(), String> {
    let mut guard = ctx.ratchet.lock().await;
    let pair = establish_fresh_ratchet(ctx).await?;
    *guard = Some(pair);
    Ok(())
}

async fn ensure_ratchet_token(
    ctx: &ConnectorContext,
    request_ctx: &[u8],
) -> Result<String, String> {
    let now = unix_now();
    let mut guard = ctx.ratchet.lock().await;

    if let Some((ref mut r, exp)) = *guard {
        if now + 15 < exp {
            let tok = r.next_request_token(request_ctx);
            return Ok(hex::encode(tok.to_bytes()));
        }
    }

    let (mut new_ratchet, exp) = establish_fresh_ratchet(ctx).await?;
    let tok = new_ratchet.next_request_token(request_ctx);
    *guard = Some((new_ratchet, exp));
    Ok(hex::encode(tok.to_bytes()))
}

fn check_browser_origin_and_csrf(
    ctx: &ConnectorContext,
    req: &RawHttpRequest,
) -> Result<bool, RawHttpResponse> {
    // 1. Block cross-site browser requests from malicious third-party tabs!
    if let Some(sfs) = req.headers.get("sec-fetch-site") {
        if sfs.eq_ignore_ascii_case("cross-site") {
            return Err(json_response(
                403,
                "Forbidden",
                serde_json::json!({"error":"Blocked cross-site browser request to local Legion connector"}).to_string(),
            ));
        }
    }

    if let Some(origin) = req.headers.get("origin") {
        let allowed_a = format!("http://127.0.0.1:{}", ctx.local_port);
        let allowed_b = format!("http://localhost:{}", ctx.local_port);
        if !origin.eq_ignore_ascii_case(&allowed_a) && !origin.eq_ignore_ascii_case(&allowed_b) {
            return Err(json_response(
                403,
                "Forbidden",
                serde_json::json!({"error":"Blocked foreign Origin header"}).to_string(),
            ));
        }
    }

    // 2. Check if local SameSite=Strict cookie is already present
    let mut has_valid_cookie = false;
    if let Some(cookie_hdr) = req.headers.get("cookie") {
        for part in cookie_hdr.split(';') {
            if let Some((k, v)) = part.trim().split_once('=') {
                if k.trim() == "__legion_local" {
                    let vb = v.trim().as_bytes();
                    let expected = ctx.local_csrf_cookie.as_bytes();
                    if vb.len() == expected.len() && bool::from(vb.ct_eq(expected)) {
                        has_valid_cookie = true;
                    }
                }
            }
        }
    }

    // Allow initial top-level GET navigation (which sets the SameSite=Strict cookie);
    // require the cookie on all non-GET mutations or WebSocket upgrades from browsers!
    let is_ws = req
        .headers
        .get("upgrade")
        .map(|u| u.eq_ignore_ascii_case("websocket"))
        .unwrap_or(false);
    let is_browser = req.headers.contains_key("user-agent")
        && (req.headers.contains_key("sec-fetch-mode") || req.headers.contains_key("origin"));

    if is_browser && !has_valid_cookie && (req.method != "GET" || is_ws) {
        return Err(json_response(
            403,
            "Forbidden",
            serde_json::json!({"error":"Missing SameSite=Strict local bootstrap cookie; open top-level page first"}).to_string(),
        ));
    }

    Ok(!has_valid_cookie)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    let remote_addr = arg_val(&args, "--server")
        .or_else(|| std::env::var("LEGION_REMOTE").ok())
        .ok_or("missing --server <host:port>")?;
    let key_path = arg_val(&args, "--key")
        .or_else(|| std::env::var("LEGION_KEYFILE").ok())
        .ok_or("missing --key <device.legionkey>")?;
    let local_bind =
        arg_val(&args, "--local").unwrap_or_else(|| "127.0.0.1:18501".to_string());
    let allow_lan = args.iter().any(|a| a == "--allow-lan");

    let sock_addr: SocketAddr = local_bind
        .parse()
        .map_err(|_| format!("invalid --local address '{local_bind}' (expected 127.0.0.1:PORT)"))?;
    if !sock_addr.ip().is_loopback() && !allow_lan {
        return Err(
            "Refusing to bind non-loopback address without --allow-lan (security protection against LAN neighbors)"
                .into(),
        );
    }

    let mut key_pass = if let Some(p) = arg_val(&args, "--key-pass") {
        p.into_bytes()
    } else {
        std::env::var("LEGION_KEY_PASS")
            .map(|s| s.into_bytes())
            .map_err(|_| "missing passphrase: set LEGION_KEY_PASS or --key-pass <pass>")?
    };

    let raw_keyfile = std::fs::read(&key_path)?;
    let bundle: EncryptedClientBundle =
        open_encrypted(&raw_keyfile, &key_pass, CLIENT_KEYFILE_AAD)?;
    key_pass.zeroize();

    let tls_cfg = build_tls13_pinned_client_config_from_pem(bundle.pinned_ca_pem.as_bytes())?;
    let credential = bundle.wallet.to_credential()?;
    let stark = LegionStarkSystem::setup()?;

    let mut rng = StdRng::try_from_rng(&mut SysRng)?;
    let mut csrf_bytes = [0u8; 32];
    rng.fill_bytes(&mut csrf_bytes);
    let local_csrf_cookie = hex::encode(csrf_bytes);

    let ctx = Arc::new(ConnectorContext {
        remote_addr: remote_addr.clone(),
        verifier_domain: bundle.wallet.verifier_domain.clone(),
        issuer_pk: bundle.wallet.issuer_pk.clone(),
        credential,
        tls_cfg,
        stark,
        local_port: sock_addr.port(),
        local_csrf_cookie,
        ratchet: Mutex::new(None),
    });

    // Eagerly perform initial ZK-STARK login at startup so misconfigurations/revocations show immediately,
    // and retain the ready `counter = 0` forward-secure ratchet for the first browser request!
    println!("[legion-connect] Authenticating to https://{remote_addr} with hash-only ZK-STARK...");
    warmup_session(&ctx)
        .await
        .map_err(|e| format!("initial ZK-STARK authentication failed: {e}"))?;
    let listener = TcpListener::bind(sock_addr).await?;
    println!(
        "[legion-connect] READY -> Open http://{sock_addr} in your browser (shielded tunnel to https://{remote_addr})"
    );

    loop {
        let (mut local_tcp, _) = listener.accept().await?;
        let _ = local_tcp.set_nodelay(true);
        let ctx = ctx.clone();

        tokio::spawn(async move {
            let mut cached_tls: Option<TlsStream<TcpStream>> = None;
            loop {
                let req = match read_http_request(&mut local_tcp).await {
                    Ok(Some(r)) => r,
                    Ok(None) | Err(_) => break,
                };

                let need_set_cookie = match check_browser_origin_and_csrf(&ctx, &req) {
                    Ok(need) => need,
                    Err(forbid_resp) => {
                        let _ = write_http_response(&mut local_tcp, &forbid_resp).await;
                        break;
                    }
                };

                let req_ctx_str = format!("{} {}", req.method, req.path);
                let token_hex = match ensure_ratchet_token(&ctx, req_ctx_str.as_bytes()).await {
                    Ok(t) => t,
                    Err(e) => {
                        let resp = json_response(
                            502,
                            "Bad Gateway",
                            serde_json::json!({ "legion_connect_error": e }).to_string(),
                        );
                        let _ = write_http_response(&mut local_tcp, &resp).await;
                        break;
                    }
                };

                let is_ws = req
                    .headers
                    .get("upgrade")
                    .map(|u| u.eq_ignore_ascii_case("websocket"))
                    .unwrap_or(false);

                if is_ws {
                    let mut remote_tls = match cached_tls.take() {
                        Some(s) => s,
                        None => match open_tls(&ctx).await {
                            Ok((s, _)) => s,
                            Err(e) => {
                                let resp = json_response(
                                    502,
                                    "Bad Gateway",
                                    serde_json::json!({ "tls_error": e }).to_string(),
                                );
                                let _ = write_http_response(&mut local_tcp, &resp).await;
                                break;
                            }
                        },
                    };

                    // Normalize `Origin` to `http://127.0.0.1:<remote_port>` after passing local CSRF/Origin
                    // verification so upstream frameworks like Tornado/Streamlit `check_origin` succeed
                    // regardless of whether the user opened `localhost` or a custom `--local` port.
                    let remote_port = ctx
                        .remote_addr
                        .rsplit_once(':')
                        .map(|(_, p)| p)
                        .unwrap_or("8501");

                    let mut fwd = format!(
                        "{} {} HTTP/1.1\r\nHost: {}\r\nX-Legion-Token: {}\r\n",
                        req.method, req.path, ctx.remote_addr, token_hex
                    );
                    for (k, v) in &req.headers {
                        if k == "origin" {
                            fwd.push_str(&format!("origin: http://127.0.0.1:{remote_port}\r\n"));
                        } else if k != "host" && k != "x-legion-token" {
                            fwd.push_str(&format!("{k}: {v}\r\n"));
                        }
                    }
                    fwd.push_str("\r\n");
                    if remote_tls.write_all(fwd.as_bytes()).await.is_ok()
                        && remote_tls.flush().await.is_ok()
                    {
                        let _ =
                            tokio::io::copy_bidirectional(&mut local_tcp, &mut remote_tls).await;
                    }
                    break;
                } else {
                    let mut extra: Vec<(String, String)> = Vec::new();
                    for (k, v) in &req.headers {
                        if k != "host"
                            && k != "connection"
                            && k != "content-length"
                            && k != "x-legion-token"
                        {
                            extra.push((k.clone(), v.clone()));
                        }
                    }
                    extra.push(("X-Legion-Token".into(), token_hex));
                    let extra_refs: Vec<(&str, &str)> =
                        extra.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();

                    // Try reused keep-alive TLS stream first; reconnect once transparently if idle-closed.
                    let mut resp_res = if let Some(mut tls) = cached_tls.take() {
                        match raw_tls_req(
                            &mut tls,
                            &ctx.remote_addr,
                            &req.method,
                            &req.path,
                            &extra_refs,
                            &req.body,
                        )
                        .await
                        {
                            Ok(r) => {
                                cached_tls = Some(tls);
                                Ok(r)
                            }
                            Err(_) => Err("reused_closed".to_string()),
                        }
                    } else {
                        Err("no_cached".to_string())
                    };

                    if resp_res.is_err() {
                        // Need a fresh token if the previous write partially failed on a dead socket,
                        // or reuse if we hadn't written yet (`no_cached`).
                        let retry_tok = if resp_res.as_ref().err().map(|s| s.as_str()) == Some("reused_closed") {
                            match ensure_ratchet_token(&ctx, req_ctx_str.as_bytes()).await {
                                Ok(t) => Some(t),
                                Err(e) => {
                                    let resp = json_response(
                                        502,
                                        "Bad Gateway",
                                        serde_json::json!({ "legion_connect_error": e }).to_string(),
                                    );
                                    let _ = write_http_response(&mut local_tcp, &resp).await;
                                    break;
                                }
                            }
                        } else {
                            None
                        };

                        if let Some(new_t) = retry_tok {
                            if let Some(last) = extra.last_mut() {
                                last.1 = new_t;
                            }
                        }
                        let retry_refs: Vec<(&str, &str)> =
                            extra.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();

                        let mut fresh_tls = match open_tls(&ctx).await {
                            Ok((s, _)) => s,
                            Err(e) => {
                                let resp = json_response(
                                    502,
                                    "Bad Gateway",
                                    serde_json::json!({ "tls_error": e }).to_string(),
                                );
                                let _ = write_http_response(&mut local_tcp, &resp).await;
                                break;
                            }
                        };

                        resp_res = match raw_tls_req(
                            &mut fresh_tls,
                            &ctx.remote_addr,
                            &req.method,
                            &req.path,
                            &retry_refs,
                            &req.body,
                        )
                        .await
                        {
                            Ok(r) => {
                                cached_tls = Some(fresh_tls);
                                Ok(r)
                            }
                            Err(e) => Err(e),
                        };
                    }

                    match resp_res {
                        Ok(mut resp) => {
                            if need_set_cookie {
                                resp.headers.push((
                                    "Set-Cookie".into(),
                                    format!(
                                        "__legion_local={}; HttpOnly; SameSite=Strict; Path=/",
                                        ctx.local_csrf_cookie
                                    ),
                                ));
                            }
                            if write_http_response(&mut local_tcp, &resp).await.is_err() {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
            }
        });
    }
}
