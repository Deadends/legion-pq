//! Post-quantum, 100% hash-based Epoch Root Authority using **NIST FIPS 205 (SLH-DSA)**.
//!
//! Instead of signing every individual user credential (which forces verifying bulky PQ signatures
//! inside ZK circuits or causes 4 KB cookie / 8 KB HTTP header JWT bloat), the Issuer commits all
//! active credentials into the depth-20 `EpochMerkleTree` and signs **ONE 32-byte Epoch Root**
//! per epoch using `SLH-DSA-SHAKE-128s` (pure SHAKE256 hash-based signatures, 7,856 bytes,
//! zero lattices, zero elliptic curves, zero RSA).

use fips205::slh_dsa_shake_128s::{
    PK_LEN as SLH_PK_LEN, PrivateKey, PublicKey, SIG_LEN as SLH_SIG_LEN, SK_LEN as SLH_SK_LEN,
    try_keygen,
};
use fips205::traits::{SerDes, Signer, Verifier};
use p3_baby_bear::BabyBear;
use p3_field::PrimeField32;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::merkle::{BucketSnapshot, EpochMerkleTree, MerkleError};
use crate::primitives::{Digest, DigestBytes};

/// Explicit FIPS 205 context string preventing cross-protocol signature replay.
pub const EPOCH_SIG_CONTEXT: &[u8] = b"LEGION-PQ-EPOCH-HEADER-V1";

#[derive(Debug, Error)]
pub enum IssuerError {
    #[error("FIPS 205 SLH-DSA key generation failed: {0}")]
    KeyGen(String),
    #[error("FIPS 205 SLH-DSA signing failed: {0}")]
    Signing(String),
    #[error("invalid SLH-DSA public key bytes")]
    InvalidPublicKey,
    #[error("invalid SLH-DSA private key bytes")]
    InvalidPrivateKey,
    #[error("invalid SLH-DSA signature length: expected {SLH_SIG_LEN}, got {0}")]
    InvalidSignatureLength(usize),
    #[error("SLH-DSA signature verification failed")]
    InvalidSignature,
    #[error("epoch_id {0} exceeds canonical BabyBear field modulus")]
    EpochOverflow(u32),
    #[error("merkle tree error: {0}")]
    Merkle(#[from] MerkleError),
}

/// Public Epoch Root Header broadcast once per epoch (e.g. every 10 minutes).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EpochHeader {
    pub epoch_id: u32,
    pub merkle_root: DigestBytes,
    pub active_count: u32,
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
}

impl EpochHeader {
    /// Canonical deterministic byte encoding signed by SLH-DSA.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(56);
        buf.extend_from_slice(&self.epoch_id.to_le_bytes());
        buf.extend_from_slice(&self.merkle_root.to_le_bytes());
        buf.extend_from_slice(&self.active_count.to_le_bytes());
        buf.extend_from_slice(&self.issued_at_unix.to_le_bytes());
        buf.extend_from_slice(&self.expires_at_unix.to_le_bytes());
        buf
    }
}

/// Signed Epoch Root Package distributed to verifiers and CDNs.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SignedEpochRoot {
    pub header: EpochHeader,
    /// NIST FIPS 205 `SLH-DSA-SHAKE-128s` signature (`7,856` bytes, 100% hash-based).
    pub slh_dsa_signature: Vec<u8>,
}

/// Serializable issuer verifying key (32 bytes for `SLH-DSA-SHAKE-128s`!).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IssuerPublicKey {
    pub bytes: Vec<u8>,
}

impl IssuerPublicKey {
    /// Verify a `SignedEpochRoot` under NIST FIPS 205 `SLH-DSA-SHAKE-128s`.
    pub fn verify_epoch_root(&self, signed: &SignedEpochRoot) -> Result<(), IssuerError> {
        let pk_arr: [u8; SLH_PK_LEN] = self
            .bytes
            .as_slice()
            .try_into()
            .map_err(|_| IssuerError::InvalidPublicKey)?;
        let pk = PublicKey::try_from_bytes(pk_arr).map_err(|_| IssuerError::InvalidPublicKey)?;

        let sig_arr: [u8; SLH_SIG_LEN] = signed
            .slh_dsa_signature
            .as_slice()
            .try_into()
            .map_err(|_| IssuerError::InvalidSignatureLength(signed.slh_dsa_signature.len()))?;

        let msg = signed.header.canonical_bytes();
        if pk.verify(&msg, &sig_arr, EPOCH_SIG_CONTEXT) {
            Ok(())
        } else {
            Err(IssuerError::InvalidSignature)
        }
    }
}

/// Stateful Epoch Authority managing active credentials, revocations, and SLH-DSA root signing.
pub struct EpochIssuer {
    sk: PrivateKey,
    pk: PublicKey,
    tree: EpochMerkleTree,
    current_epoch: u32,
}

impl EpochIssuer {
    /// Generate a fresh NIST FIPS 205 `SLH-DSA-SHAKE-128s` issuer keypair and empty epoch tree.
    pub fn generate() -> Result<Self, IssuerError> {
        let (pk, sk) = try_keygen().map_err(|e| IssuerError::KeyGen(e.to_string()))?;
        Ok(Self {
            sk,
            pk,
            tree: EpochMerkleTree::new(),
            current_epoch: 0,
        })
    }

    /// Export the compact 32-byte SLH-DSA verifying key.
    pub fn public_key(&self) -> IssuerPublicKey {
        IssuerPublicKey {
            bytes: self.pk.clone().into_bytes().to_vec(),
        }
    }

    /// Register a blind credential-device leaf commitment (`Poseidon2(DOM_LEAF, u_sec, d_sec, attr)`).
    ///
    /// Notice: The issuer NEVER learns `user_secret` or `device_secret`!
    pub fn register_credential_leaf(&mut self, leaf: Digest) -> Result<u32, IssuerError> {
        Ok(self.tree.insert_leaf(leaf)?)
    }

    /// Revoke an active credential or stolen device leaf immediately.
    /// Takes effect as soon as `publish_epoch()` signs the updated root.
    pub fn revoke_credential_leaf(&mut self, leaf_index: u32) -> Result<(), IssuerError> {
        Ok(self.tree.revoke_leaf(leaf_index)?)
    }

    /// Export a k-anonymous 1,024-leaf bucket snapshot for offline client path computation.
    pub fn export_bucket(&self, bucket_id: u32) -> Result<BucketSnapshot, IssuerError> {
        Ok(self.tree.export_bucket(bucket_id)?)
    }

    /// Advance the epoch counter and sign the current Merkle root with FIPS 205 SLH-DSA.
    pub fn publish_epoch(
        &mut self,
        issued_at_unix: u64,
        ttl_seconds: u64,
    ) -> Result<SignedEpochRoot, IssuerError> {
        let next_epoch = self
            .current_epoch
            .checked_add(1)
            .ok_or(IssuerError::EpochOverflow(u32::MAX))?;
        if next_epoch >= BabyBear::ORDER_U32 {
            return Err(IssuerError::EpochOverflow(next_epoch));
        }
        self.current_epoch = next_epoch;
        let header = EpochHeader {
            epoch_id: self.current_epoch,
            merkle_root: DigestBytes::from_digest(&self.tree.root()),
            active_count: self.tree.active_count(),
            issued_at_unix,
            expires_at_unix: issued_at_unix.saturating_add(ttl_seconds),
        };
        let msg = header.canonical_bytes();
        // `hedged = true` mixes fresh OS entropy into deterministic signing to resist fault attacks.
        let sig = self
            .sk
            .try_sign(&msg, EPOCH_SIG_CONTEXT, true)
            .map_err(|e| IssuerError::Signing(e.to_string()))?;

        Ok(SignedEpochRoot {
            header,
            slh_dsa_signature: sig.to_vec(),
        })
    }

    pub fn current_epoch(&self) -> u32 {
        self.current_epoch
    }

    pub fn tree(&self) -> &EpochMerkleTree {
        &self.tree
    }

    /// Export full state for offline Argon2id + ChaCha20-Poly1305 encrypted vault persistence.
    pub fn to_vault_snapshot(&self) -> IssuerVaultSnapshot {
        IssuerVaultSnapshot {
            sk_bytes: self.sk.clone().into_bytes().to_vec(),
            pk_bytes: self.pk.clone().into_bytes().to_vec(),
            current_epoch: self.current_epoch,
            next_slot: self.tree.next_slot(),
            active_leaves: self.tree.export_active_leaves(),
        }
    }

    /// Restore `EpochIssuer` from an unlocked offline encrypted vault snapshot.
    pub fn from_vault_snapshot(snap: &IssuerVaultSnapshot) -> Result<Self, IssuerError> {
        let sk_arr: [u8; SLH_SK_LEN] = snap
            .sk_bytes
            .as_slice()
            .try_into()
            .map_err(|_| IssuerError::InvalidPrivateKey)?;
        let pk_arr: [u8; SLH_PK_LEN] = snap
            .pk_bytes
            .as_slice()
            .try_into()
            .map_err(|_| IssuerError::InvalidPublicKey)?;
        let sk = PrivateKey::try_from_bytes(sk_arr).map_err(|_| IssuerError::InvalidPrivateKey)?;
        let pk = PublicKey::try_from_bytes(pk_arr).map_err(|_| IssuerError::InvalidPublicKey)?;
        if snap.current_epoch >= BabyBear::ORDER_U32 {
            return Err(IssuerError::EpochOverflow(snap.current_epoch));
        }
        let tree = EpochMerkleTree::from_active_leaves(snap.next_slot, &snap.active_leaves)?;
        Ok(Self {
            sk,
            pk,
            tree,
            current_epoch: snap.current_epoch,
        })
    }
}

/// Plaintext snapshot of the offline `EpochIssuer` (zeroized automatically on drop;
/// NEVER written to disk unencrypted — always sealed via `crate::vault::seal_encrypted`).
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct IssuerVaultSnapshot {
    pub sk_bytes: Vec<u8>,
    pub pk_bytes: Vec<u8>,
    pub current_epoch: u32,
    pub next_slot: u32,
    #[zeroize(skip)]
    pub active_leaves: Vec<(u32, DigestBytes)>,
}
