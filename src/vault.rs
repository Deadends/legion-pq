//! Password-authenticated encrypted storage (`Argon2id` + `ChaCha20-Poly1305` AEAD) for:
//! 1. **Offline Admin Issuer Vault (`issuer.vault`)** — holds the NIST FIPS 205 `SLH-DSA` signing
//!    key and labeled device registry **offline** (never deployed to the public edge sidecar!).
//! 2. **Client Device Keyfile (`<device>.legionkey`)** — holds the user's 248-bit hash secrets
//!    and pinned TLS root CA certificate encrypted at rest on the operator's laptop.

use std::collections::BTreeMap;
use std::path::Path;

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use rand::Rng;
use rand::SeedableRng;
use rand::rngs::{StdRng, SysRng};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::gateway::ProvisionedWallet;
use crate::issuer::IssuerVaultSnapshot;

const MAGIC_HEADER: &[u8; 14] = b"LEGION_ENC_V1\0";
pub const ISSUER_VAULT_AAD: &[u8] = b"LEGION-PQ-OFFLINE-ISSUER-VAULT-V1";
pub const CLIENT_KEYFILE_AAD: &[u8] = b"LEGION-PQ-CLIENT-KEYFILE-V1";

/// Memory-hard Argon2id parameters: 64 MiB RAM, 3 iterations, 1 lane -> 32-byte key.
const ARGON2_M_COST_KIB: u32 = 64 * 1024;
const ARGON2_T_COST: u32 = 3;
const ARGON2_P_COST: u32 = 1;

#[derive(Debug, Error)]
pub enum VaultError {
    #[error("empty passphrase is not permitted")]
    EmptyPassphrase,
    #[error("OS CSPRNG error: {0}")]
    Rng(String),
    #[error("Argon2id key derivation error: {0}")]
    Kdf(String),
    #[error("AEAD encryption failed")]
    Encrypt,
    #[error("decryption failed (wrong passphrase or tampered file)")]
    Decrypt,
    #[error("invalid encrypted container format")]
    InvalidFormat,
    #[error("serialization error: {0}")]
    Serialization(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

fn derive_aead_key(passphrase: &[u8], salt: &[u8; 16]) -> Result<[u8; 32], VaultError> {
    if passphrase.is_empty() {
        return Err(VaultError::EmptyPassphrase);
    }
    let params = Params::new(ARGON2_M_COST_KIB, ARGON2_T_COST, ARGON2_P_COST, Some(32))
        .map_err(|e| VaultError::Kdf(e.to_string()))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = [0u8; 32];
    argon2
        .hash_password_into(passphrase, salt, &mut key)
        .map_err(|e| VaultError::Kdf(e.to_string()))?;
    Ok(key)
}

/// Encrypt any serializable secret structure with `Argon2id (64 MiB)` + `ChaCha20-Poly1305` + `aad`.
///
/// Binary container layout:
/// `MAGIC_HEADER (14 B) || salt (16 B) || nonce (12 B) || ciphertext_with_16B_poly1305_tag`
pub fn seal_encrypted<T: Serialize>(
    value: &T,
    passphrase: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, VaultError> {
    let mut rng =
        StdRng::try_from_rng(&mut SysRng).map_err(|e| VaultError::Rng(e.to_string()))?;
    let mut salt = [0u8; 16];
    let mut nonce_bytes = [0u8; 12];
    rng.fill_bytes(&mut salt);
    rng.fill_bytes(&mut nonce_bytes);

    let mut raw_key = derive_aead_key(passphrase, &salt)?;
    let mut plaintext =
        postcard::to_allocvec(value).map_err(|e| VaultError::Serialization(e.to_string()))?;

    let cipher = ChaCha20Poly1305::new(Key::from_slice(&raw_key));
    raw_key.zeroize();

    let ciphertext_res = cipher.encrypt(
        Nonce::from_slice(&nonce_bytes),
        Payload {
            msg: &plaintext,
            aad,
        },
    );
    plaintext.zeroize();

    let ciphertext = ciphertext_res.map_err(|_| VaultError::Encrypt)?;

    let mut out = Vec::with_capacity(14 + 16 + 12 + ciphertext.len());
    out.extend_from_slice(MAGIC_HEADER);
    out.extend_from_slice(&salt);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Decrypt and authenticate an `Argon2id` + `ChaCha20-Poly1305` sealed container.
pub fn open_encrypted<T: DeserializeOwned>(
    container: &[u8],
    passphrase: &[u8],
    aad: &[u8],
) -> Result<T, VaultError> {
    // 14 header + 16 salt + 12 nonce + 16 tag = minimum 58 bytes
    if container.len() < 58 || &container[0..14] != MAGIC_HEADER {
        return Err(VaultError::InvalidFormat);
    }
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&container[14..30]);
    let nonce_slice = &container[30..42];
    let ciphertext = &container[42..];

    let mut raw_key = derive_aead_key(passphrase, &salt)?;
    let cipher = ChaCha20Poly1305::new(Key::from_slice(&raw_key));
    raw_key.zeroize();

    let mut plaintext = cipher
        .decrypt(
            Nonce::from_slice(nonce_slice),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| VaultError::Decrypt)?;

    let parsed =
        postcard::from_bytes::<T>(&plaintext).map_err(|e| VaultError::Serialization(e.to_string()));
    plaintext.zeroize();
    parsed
}

/// Atomic write-temp-and-rename helper so crash/power-loss never corrupts vault or state files.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), VaultError> {
    let tmp_path = path.with_extension("tmp");
    std::fs::write(&tmp_path, bytes)?;
    std::fs::rename(&tmp_path, path)?;
    Ok(())
}

/// Metadata entry for an enrolled device inside the offline admin vault.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DeviceRecord {
    pub label: String,
    pub leaf_index: u32,
    pub active: bool,
    pub enrolled_at_unix: u64,
}

/// Complete offline admin authority vault (encrypted on the admin's laptop via `ISSUER_VAULT_AAD`).
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct OfflineAdminVault {
    #[zeroize(skip)]
    pub verifier_domain: String,
    pub issuer_snapshot: IssuerVaultSnapshot,
    #[zeroize(skip)]
    pub devices: BTreeMap<String, DeviceRecord>,
}

/// Self-contained encrypted `.legionkey` bundle handed to an enrolled client device.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct EncryptedClientBundle {
    pub wallet: ProvisionedWallet,
    #[zeroize(skip)]
    pub pinned_ca_pem: String,
}
