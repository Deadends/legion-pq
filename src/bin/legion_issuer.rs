//! `legion-issuer` — Offline Encrypted NIST FIPS 205 `SLH-DSA` Admin Authority CLI.
//!
//! Keeps the `SLH-DSA` signing key **100% offline** on the administrator's machine inside an
//! `Argon2id (64 MiB) + ChaCha20-Poly1305` encrypted vault—never on the public edge server.
//!
//! # Commands
//! ```text
//! legion-issuer init    --vault issuer.vault --domain app.example.com [--ttl 2592000]
//! legion-issuer add     --vault issuer.vault --label alice-laptop --out alice.legionkey --ca ca.pem [--push edge.example.com:9443]
//! legion-issuer revoke  --vault issuer.vault --label alice-laptop [--ca ca.pem --push edge.example.com:9443]
//! legion-issuer publish --vault issuer.vault --ca ca.pem --push edge.example.com:9443 [--ttl 2592000]
//! legion-issuer list    --vault issuer.vault
//! ```
//! Passphrases are read from `LEGION_VAULT_PASS` and `LEGION_KEY_PASS` environment variables
//! (or `--vault-pass` / `--key-pass` CLI flags) and zeroized from RAM after use.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use legion_pq::gateway::{
    ProvisionedWallet, PublishEpochWireRequest, build_tls13_pinned_client_config,
    read_http_response,
};
use legion_pq::issuer::EpochIssuer;
use legion_pq::merkle::BUCKET_DEPTH;
use legion_pq::primitives::hash_bytes_to_digest;
use legion_pq::protocol::ClientCredential;
use legion_pq::vault::{
    CLIENT_KEYFILE_AAD, DeviceRecord, EncryptedClientBundle, ISSUER_VAULT_AAD, OfflineAdminVault,
    open_encrypted, seal_encrypted, write_atomic,
};
use rustls_pki_types::ServerName;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use zeroize::Zeroize;

/// Default signed epoch validity (`30 days` = `2,592,000` seconds; override via `--ttl <secs>`).
/// Note: revocations still take effect immediately upon `legion-issuer revoke --push`, because the
/// edge sidecar enforces monotonic `epoch_id` rollover as soon as a newer epoch is pushed.
const DEFAULT_EPOCH_TTL_SECS: u64 = 30 * 86_400;

fn parse_ttl(args: &[String]) -> Result<u64, String> {
    match arg_val(args, "--ttl") {
        Some(s) => s
            .parse::<u64>()
            .map_err(|_| format!("invalid --ttl '{s}' (expected seconds)")),
        None => Ok(DEFAULT_EPOCH_TTL_SECS),
    }
}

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

fn require_pass(args: &[String], flag: &str, env_key: &str) -> Result<Vec<u8>, String> {
    if let Some(v) = arg_val(args, flag) {
        return Ok(v.into_bytes());
    }
    std::env::var(env_key)
        .map(|s| s.into_bytes())
        .map_err(|_| format!("missing passphrase: set {env_key} env var or pass {flag} <pass>"))
}

async fn push_epoch_to_edge(
    remote_addr: &str,
    sni_domain: &str,
    ca_pem_path: &str,
    req: &PublishEpochWireRequest,
) -> Result<String, String> {
    let tls_cfg = build_tls13_pinned_client_config(ca_pem_path)?;
    let tcp = TcpStream::connect(remote_addr)
        .await
        .map_err(|e| format!("TCP connect {remote_addr}: {e}"))?;
    let connector = TlsConnector::from(tls_cfg);
    let sni = ServerName::try_from(sni_domain.to_string())
        .map_err(|e| format!("invalid SNI {sni_domain}: {e}"))?;
    let mut tls = connector
        .connect(sni, tcp)
        .await
        .map_err(|e| format!("TLS 1.3 handshake: {e}"))?;

    let body = postcard::to_allocvec(req).map_err(|e| e.to_string())?;
    let head = format!(
        "POST /_legion/epoch/publish HTTP/1.1\r\nHost: {remote_addr}\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    tls.write_all(head.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    tls.write_all(&body).await.map_err(|e| e.to_string())?;
    tls.flush().await.map_err(|e| e.to_string())?;

    let resp = read_http_response(&mut tls).await?;
    let txt = String::from_utf8_lossy(&resp.body).into_owned();
    if resp.status_code != 200 {
        return Err(format!("edge rejected epoch push (HTTP {}): {txt}", resp.status_code));
    }
    Ok(txt)
}

fn export_populated_buckets(
    issuer: &EpochIssuer,
    devices: &BTreeMap<String, DeviceRecord>,
) -> Result<Vec<legion_pq::merkle::BucketSnapshot>, String> {
    let mut bucket_ids = BTreeSet::new();
    bucket_ids.insert(0);
    for dev in devices.values() {
        bucket_ids.insert(dev.leaf_index >> BUCKET_DEPTH);
    }
    let mut out = Vec::with_capacity(bucket_ids.len());
    for bid in bucket_ids {
        out.push(issuer.export_bucket(bid).map_err(|e| e.to_string())?);
    }
    Ok(out)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    let cmd = args.get(1).map(|s| s.as_str()).unwrap_or("help");

    match cmd {
        "init" => {
            let vault_path =
                arg_val(&args, "--vault").unwrap_or_else(|| "issuer.vault".to_string());
            let domain = arg_val(&args, "--domain")
                .unwrap_or_else(|| "app.legion-pq.internal".to_string());
            let mut pass = require_pass(&args, "--vault-pass", "LEGION_VAULT_PASS")?;

            let mut issuer = EpochIssuer::generate()?;
            let ttl = parse_ttl(&args)?;
            // Sign initial empty Epoch #1
            let _ = issuer.publish_epoch(unix_now(), ttl)?;
            let pk_hex = hex::encode(issuer.public_key().bytes);

            let vault = OfflineAdminVault {
                verifier_domain: domain.clone(),
                issuer_snapshot: issuer.to_vault_snapshot(),
                devices: BTreeMap::new(),
            };
            let sealed = seal_encrypted(&vault, &pass, ISSUER_VAULT_AAD)?;
            pass.zeroize();
            write_atomic(Path::new(&vault_path), &sealed)?;

            println!("Initialized encrypted offline FIPS 205 SLH-DSA vault: {vault_path}");
            println!("Domain: {domain}");
            println!("LEGION_ISSUER_PK={pk_hex}");
        }
        "add" => {
            let vault_path =
                arg_val(&args, "--vault").unwrap_or_else(|| "issuer.vault".to_string());
            let label = arg_val(&args, "--label").ok_or("missing --label <device-name>")?;
            let out_path =
                arg_val(&args, "--out").unwrap_or_else(|| format!("{label}.legionkey"));
            let ca_path = arg_val(&args, "--ca").ok_or("missing --ca <ca.pem>")?;
            let mut vault_pass = require_pass(&args, "--vault-pass", "LEGION_VAULT_PASS")?;
            let mut key_pass = require_pass(&args, "--key-pass", "LEGION_KEY_PASS")?;

            let raw = std::fs::read(&vault_path)?;
            let mut vault: OfflineAdminVault =
                open_encrypted(&raw, &vault_pass, ISSUER_VAULT_AAD)?;
            if vault.devices.contains_key(&label) {
                vault_pass.zeroize();
                key_pass.zeroize();
                return Err(format!("device label '{label}' already exists in vault").into());
            }

            let mut issuer = EpochIssuer::from_vault_snapshot(&vault.issuer_snapshot)?;
            let attr = hash_bytes_to_digest("ATTRS", format!("device={label}").as_bytes());
            let (mut cred, leaf) = ClientCredential::generate(attr)?;
            cred.leaf_index = issuer.register_credential_leaf(leaf)?;

            let now = unix_now();
            let ttl = parse_ttl(&args)?;
            let signed_epoch = issuer.publish_epoch(now, ttl)?;
            vault.devices.insert(
                label.clone(),
                DeviceRecord {
                    label: label.clone(),
                    leaf_index: cred.leaf_index,
                    active: true,
                    enrolled_at_unix: now,
                },
            );
            vault.issuer_snapshot = issuer.to_vault_snapshot();

            // Write encrypted client `.legionkey`
            let ca_pem = std::fs::read_to_string(&ca_path)?;
            let client_bundle = EncryptedClientBundle {
                wallet: ProvisionedWallet::from_credential(
                    &cred,
                    &vault.verifier_domain,
                    issuer.public_key(),
                ),
                pinned_ca_pem: ca_pem,
            };
            let sealed_client = seal_encrypted(&client_bundle, &key_pass, CLIENT_KEYFILE_AAD)?;
            key_pass.zeroize();
            write_atomic(Path::new(&out_path), &sealed_client)?;

            // Re-seal updated offline admin vault
            let sealed_vault = seal_encrypted(&vault, &vault_pass, ISSUER_VAULT_AAD)?;
            vault_pass.zeroize();
            write_atomic(Path::new(&vault_path), &sealed_vault)?;

            println!(
                "Enrolled '{label}' (blind leaf #{}) -> encrypted keyfile: {out_path} (Epoch #{})",
                cred.leaf_index, signed_epoch.header.epoch_id
            );

            if let Some(remote) = arg_val(&args, "--push") {
                let buckets = export_populated_buckets(&issuer, &vault.devices)?;
                let push_req = PublishEpochWireRequest {
                    signed_epoch,
                    buckets,
                };
                let resp =
                    push_epoch_to_edge(&remote, &vault.verifier_domain, &ca_path, &push_req)
                        .await?;
                println!("Pushed signed Epoch Root to edge {remote}: {resp}");
            }
        }
        "revoke" => {
            let vault_path =
                arg_val(&args, "--vault").unwrap_or_else(|| "issuer.vault".to_string());
            let label = arg_val(&args, "--label").ok_or("missing --label <device-name>")?;
            let mut vault_pass = require_pass(&args, "--vault-pass", "LEGION_VAULT_PASS")?;

            let raw = std::fs::read(&vault_path)?;
            let mut vault: OfflineAdminVault =
                open_encrypted(&raw, &vault_pass, ISSUER_VAULT_AAD)?;
            let rec = vault
                .devices
                .get_mut(&label)
                .ok_or_else(|| format!("unknown device label '{label}'"))?;
            let leaf_idx = rec.leaf_index;
            rec.active = false;

            let mut issuer = EpochIssuer::from_vault_snapshot(&vault.issuer_snapshot)?;
            let ttl = parse_ttl(&args)?;
            issuer.revoke_credential_leaf(leaf_idx)?;
            let signed_epoch = issuer.publish_epoch(unix_now(), ttl)?;
            vault.issuer_snapshot = issuer.to_vault_snapshot();

            let sealed_vault = seal_encrypted(&vault, &vault_pass, ISSUER_VAULT_AAD)?;
            vault_pass.zeroize();
            write_atomic(Path::new(&vault_path), &sealed_vault)?;

            println!(
                "Revoked '{label}' (leaf #{leaf_idx}) -> signed Epoch #{}",
                signed_epoch.header.epoch_id
            );

            if let Some(remote) = arg_val(&args, "--push") {
                let ca_path = arg_val(&args, "--ca").ok_or("missing --ca <ca.pem> for --push")?;
                let buckets = export_populated_buckets(&issuer, &vault.devices)?;
                let push_req = PublishEpochWireRequest {
                    signed_epoch,
                    buckets,
                };
                let resp =
                    push_epoch_to_edge(&remote, &vault.verifier_domain, &ca_path, &push_req)
                        .await?;
                println!("Pushed revocation Epoch Root to edge {remote}: {resp}");
            }
        }
        "publish" => {
            let vault_path =
                arg_val(&args, "--vault").unwrap_or_else(|| "issuer.vault".to_string());
            let ttl = parse_ttl(&args)?;
            let mut vault_pass = require_pass(&args, "--vault-pass", "LEGION_VAULT_PASS")?;

            let raw = std::fs::read(&vault_path)?;
            let mut vault: OfflineAdminVault =
                open_encrypted(&raw, &vault_pass, ISSUER_VAULT_AAD)?;
            let mut issuer = EpochIssuer::from_vault_snapshot(&vault.issuer_snapshot)?;
            let signed_epoch = issuer.publish_epoch(unix_now(), ttl)?;
            vault.issuer_snapshot = issuer.to_vault_snapshot();

            let sealed_vault = seal_encrypted(&vault, &vault_pass, ISSUER_VAULT_AAD)?;
            vault_pass.zeroize();
            write_atomic(Path::new(&vault_path), &sealed_vault)?;

            println!(
                "Signed fresh Epoch #{} (TTL={}s, active leaves={})",
                signed_epoch.header.epoch_id,
                ttl,
                signed_epoch.header.active_count
            );

            if let Some(remote) = arg_val(&args, "--push") {
                let ca_path = arg_val(&args, "--ca").ok_or("missing --ca <ca.pem> for --push")?;
                let buckets = export_populated_buckets(&issuer, &vault.devices)?;
                let push_req = PublishEpochWireRequest {
                    signed_epoch,
                    buckets,
                };
                let resp =
                    push_epoch_to_edge(&remote, &vault.verifier_domain, &ca_path, &push_req)
                        .await?;
                println!("Pushed signed Epoch Root to edge {remote}: {resp}");
            }
        }
        "list" => {
            let vault_path =
                arg_val(&args, "--vault").unwrap_or_else(|| "issuer.vault".to_string());
            let mut vault_pass = require_pass(&args, "--vault-pass", "LEGION_VAULT_PASS")?;
            let raw = std::fs::read(&vault_path)?;
            let vault: OfflineAdminVault = open_encrypted(&raw, &vault_pass, ISSUER_VAULT_AAD)?;
            vault_pass.zeroize();
            println!(
                "Vault domain: {} | Current epoch: {}",
                vault.verifier_domain, vault.issuer_snapshot.current_epoch
            );
            for rec in vault.devices.values() {
                println!(
                    "  - {:<20} leaf=#{:<6} status={}",
                    rec.label,
                    rec.leaf_index,
                    if rec.active { "ACTIVE" } else { "REVOKED" }
                );
            }
        }
        _ => {
            println!("Usage: legion-issuer <init|add|revoke|publish|list> [options]");
        }
    }
    Ok(())
}
