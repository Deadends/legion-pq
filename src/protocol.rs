//! End-to-end Legion-PQ Authentication Protocol:
//! - RFC 9266 TLS 1.3 Channel Binding (`EXPORTER-legion-pq-auth-v1` + server nonce)
//! - SLH-DSA Epoch Root verification with grace-window epoch rotation
//! - Spent-nullifier replay protection & in-circuit anonymous rate limiting
//! - Post-login 64-byte **BLAKE3 Forward-Secure Session Ratchet** (solves JWT 4 KB cookie / 8 KB header bloat)

use std::collections::{HashMap, HashSet};

use p3_baby_bear::BabyBear;
use p3_field::PrimeField32;
use rand::Rng;
use rand::rngs::SysRng;
use rand::SeedableRng;
use rand::rngs::StdRng;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::air::AuthWitness;
use crate::issuer::{IssuerError, IssuerPublicKey, SignedEpochRoot};
use crate::merkle::{BUCKET_DEPTH, BucketSnapshot, MerkleError};
use crate::primitives::{
    Digest, DigestBytes, MAX_LOGINS_PER_EPOCH, Secret248, compute_credential_leaf,
    hash_bytes_to_digest,
};
use crate::stark::{AuthProofBundle, LegionStarkSystem, StarkError};

const TLS_BINDING_CONTEXT: &str = "LEGION-PQ-TLS13-EXPORTER-CHANNEL-BINDING-V1";
const DOMAIN_HASH_CONTEXT: &str = "LEGION-PQ-VERIFIER-DOMAIN-V1";
const RATCHET_STEP_CONTEXT: &str = "LEGION-PQ-SESSION-RATCHET-STEP-V1";
const RATCHET_MSG_KEY_CONTEXT: &str = "LEGION-PQ-SESSION-MSG-KEY-V1";
const RATCHET_MAC_CONTEXT: &str = "LEGION-PQ-SESSION-REQ-MAC-V1";
const SESSION_ROOT_KDF_CONTEXT: &str = "LEGION-PQ-SESSION-ROOT-KEY-V1";

/// Maximum out-of-order jump / skipped one-time message keys retained per session
/// (Signal Double-Ratchet style: tolerates parallel browser tabs & Wi-Fi packet reordering
/// while catching 100% of replays and preserving forward secrecy).
pub const SLIDING_WINDOW_SIZE: usize = 64;

/// Maximum lifetime (seconds) of an unconsumed skipped message key before automatic zeroization.
pub const SKIPPED_KEY_TTL_SECS: u64 = 15;

/// Maximum concurrent unconsumed challenges kept in memory to prevent challenge-flood DoS.
pub const MAX_PENDING_CHALLENGES: usize = 65_536;

#[derive(Debug, Error)]
pub enum ProtocolError {
    #[error("issuer signature verification failed: {0}")]
    Issuer(#[from] IssuerError),
    #[error("STARK proof error: {0}")]
    Stark(#[from] StarkError),
    #[error("merkle error: {0}")]
    Merkle(#[from] MerkleError),
    #[error("epoch {0} is unknown or expired")]
    UnknownOrExpiredEpoch(u32),
    #[error("epoch {0} is not strictly newer than current latest epoch {1} (rollback/replay)")]
    EpochRollback(u32, u32),
    #[error("pending challenge table at capacity ({MAX_PENDING_CHALLENGES})")]
    ChallengeCapacityExceeded,
    #[error("proof epoch_root does not match signed epoch {0}")]
    EpochRootMismatch(u32),
    #[error("proof domain_hash does not match this verifier")]
    DomainMismatch,
    #[error("proof channel_binding does not match active TLS challenge")]
    ChannelBindingMismatch,
    #[error("challenge nonce unknown, already consumed, or expired")]
    InvalidChallenge,
    #[error("nullifier already spent in epoch {0} (replay or rate-slot reuse)")]
    NullifierReplayed(u32),
    #[error("rate_slot {0} exceeds per-epoch limit {MAX_LOGINS_PER_EPOCH}")]
    RateLimitExceeded(u32),
    #[error("unknown or expired session")]
    InvalidSession,
    #[error("session ratchet counter mismatch (replay or out-of-order request)")]
    RatchetDesync,
    #[error("session request MAC verification failed")]
    InvalidSessionMac,
    #[error("OS RNG error: {0}")]
    Rng(String),
}

/// Derive a 248-bit `channel_binding` digest from a TLS 1.3 Exported Keying Material token
/// (RFC 9266 / `TLS-Exporter("EXPORTER-legion-pq-auth-v1", "", 32)`), server challenge nonce,
/// and epoch ID.
///
/// Injecting this digest as a public input of the STARK proof cryptographically binds the
/// authentication proof to THIS exact encrypted TLS 1.3 connection.
pub fn derive_channel_binding(
    tls_exporter_ekm: &[u8; 32],
    server_nonce: &[u8; 32],
    epoch_id: u32,
) -> Digest {
    let mut input = Vec::with_capacity(68);
    input.extend_from_slice(tls_exporter_ekm);
    input.extend_from_slice(server_nonce);
    input.extend_from_slice(&epoch_id.to_le_bytes());
    hash_bytes_to_digest(TLS_BINDING_CONTEXT, &input)
}

/// Derive a verifier's canonical 248-bit `domain_hash` (e.g., `"api.bank.example.com"`).
pub fn derive_domain_hash(verifier_domain: &str) -> Digest {
    hash_bytes_to_digest(DOMAIN_HASH_CONTEXT, verifier_domain.as_bytes())
}

/// Client-side self-custodial post-quantum credential wallet (100% hash-based secrets).
#[derive(Clone, Debug)]
pub struct ClientCredential {
    pub user_secret: Secret248,
    pub device_secret: Secret248,
    pub attr_hash: Digest,
    pub leaf_index: u32,
}

impl ClientCredential {
    /// Generate a brand new hash-only client credential + device secret from OS CSPRNG.
    pub fn generate(attr_commitment: Digest) -> Result<(Self, Digest), ProtocolError> {
        let mut rng =
            StdRng::try_from_rng(&mut SysRng).map_err(|e| ProtocolError::Rng(e.to_string()))?;
        let user_secret = Secret248::random(&mut rng);
        let device_secret = Secret248::random(&mut rng);
        let leaf = compute_credential_leaf(
            &user_secret.to_field_elements(),
            &device_secret.to_field_elements(),
            &attr_commitment,
        );
        Ok((
            Self {
                user_secret,
                device_secret,
                attr_hash: attr_commitment,
                leaf_index: 0,
            },
            leaf,
        ))
    }

    /// Which k-anonymous 1,024-leaf bucket contains this credential.
    pub fn bucket_id(&self) -> u32 {
        self.leaf_index >> BUCKET_DEPTH
    }

    /// Generate a complete channel-bound, zero-knowledge authentication proof bundle
    /// using an offline k-anonymous bucket snapshot.
    pub fn authenticate(
        &self,
        stark: &LegionStarkSystem,
        bucket: &BucketSnapshot,
        challenge: &AuthChallenge,
        tls_exporter_ekm: &[u8; 32],
        verifier_domain: &str,
        rate_slot: u32,
    ) -> Result<AuthProofBundle, ProtocolError> {
        if rate_slot >= MAX_LOGINS_PER_EPOCH {
            return Err(ProtocolError::RateLimitExceeded(rate_slot));
        }
        let merkle_path = bucket.compute_client_path(self.leaf_index)?;
        let domain_hash = derive_domain_hash(verifier_domain);
        let channel_binding =
            derive_channel_binding(tls_exporter_ekm, &challenge.nonce, challenge.epoch_id);

        let witness = AuthWitness {
            user_secret: self.user_secret.to_field_elements(),
            device_secret: self.device_secret.to_field_elements(),
            attr_hash: self.attr_hash,
            merkle_path,
            leaf_index: self.leaf_index,
            domain_hash,
            channel_binding,
            epoch_id: challenge.epoch_id,
            rate_slot,
        };

        Ok(stark.prove(&witness)?)
    }
}

/// Fresh one-time server challenge issued over an active TLS 1.3 connection.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AuthChallenge {
    pub nonce: [u8; 32],
    pub epoch_id: u32,
    pub expires_at_unix: u64,
}

/// Compact **64-byte** forward-secure authenticated session request token.
///
/// Replaces multi-kilobyte ML-DSA / SLH-DSA JWTs in HTTP `Authorization` headers and cookies!
/// - `session_id` : 16 bytes
/// - `counter`    : 8 bytes (monotonic anti-replay step)
/// - `mac`        : 32 bytes (BLAKE3 keyed MAC over request method/path/body hash + counter)
/// - `flags`      : 8 bytes (version + epoch tag)
///
/// Total wire size: **64 bytes** (base64url = 86 chars — 50x smaller than ML-DSA JWTs!).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompactSessionToken {
    pub session_id: [u8; 16],
    pub counter: u64,
    pub mac: [u8; 32],
    pub epoch_id: u32,
    pub version: u32,
}

impl CompactSessionToken {
    /// Exact 64-byte binary wire serialization.
    pub fn to_bytes(&self) -> [u8; 64] {
        let mut out = [0u8; 64];
        out[0..16].copy_from_slice(&self.session_id);
        out[16..24].copy_from_slice(&self.counter.to_le_bytes());
        out[24..56].copy_from_slice(&self.mac);
        out[56..60].copy_from_slice(&self.epoch_id.to_le_bytes());
        out[60..64].copy_from_slice(&self.version.to_le_bytes());
        out
    }

    pub fn from_bytes(bytes: &[u8; 64]) -> Self {
        let mut session_id = [0u8; 16];
        session_id.copy_from_slice(&bytes[0..16]);
        let counter = u64::from_le_bytes(bytes[16..24].try_into().unwrap());
        let mut mac = [0u8; 32];
        mac.copy_from_slice(&bytes[24..56]);
        let epoch_id = u32::from_le_bytes(bytes[56..60].try_into().unwrap());
        let version = u32::from_le_bytes(bytes[60..64].try_into().unwrap());
        Self {
            session_id,
            counter,
            mac,
            epoch_id,
            version,
        }
    }
}

/// Single-use per-counter MAC key parked temporarily when a higher counter arrives first.
/// Automatically zeroized on consumption, eviction, or drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
struct SkippedMsgKey {
    counter: u64,
    msg_key: [u8; 32],
    expires_at_unix: u64,
}

/// Signal-style Forward-Secure BLAKE3 Symmetric Session Ratchet with 64-Packet Sliding Window.
///
/// - Main chain step: `(msg_key_c, chain_key_{c+1}) = BLAKE3_KDF(chain_key_c)`, erasing `chain_key_c`.
/// - Out-of-order tolerance: If counter `c + k` (`k <= 64`) arrives before `c`, the verifier
///   authenticates `c + k` *before* mutating state (preventing unauthenticated jump DoS!), caches
///   single-use `msg_key_c .. msg_key_{c+k-1}` for up to 15s, and deletes + zeroizes each skipped
///   key the instant its delayed packet arrives.
/// - Replay guarantee: Because every `msg_key_i` is deleted immediately upon first valid use,
///   100% of replayed tokens are rejected (`ProtocolError::RatchetDesync`).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SessionRatchet {
    session_id: [u8; 16],
    epoch_id: u32,
    counter: u64,
    key: [u8; 32],
    expires_at_unix: u64,
    skipped: Vec<SkippedMsgKey>,
}

impl SessionRatchet {
    fn new(session_id: [u8; 16], epoch_id: u32, root_key: [u8; 32], expires_at_unix: u64) -> Self {
        Self {
            session_id,
            epoch_id,
            counter: 0,
            key: root_key,
            expires_at_unix,
            skipped: Vec::new(),
        }
    }

    pub fn session_id(&self) -> [u8; 16] {
        self.session_id
    }

    pub fn counter(&self) -> u64 {
        self.counter
    }

    #[inline]
    fn derive_step(
        chain_key: &[u8; 32],
        session_id: &[u8; 16],
        counter: u64,
    ) -> ([u8; 32], [u8; 32]) {
        let mut mk_hasher = blake3::Hasher::new_keyed(chain_key);
        mk_hasher.update(RATCHET_MSG_KEY_CONTEXT.as_bytes());
        mk_hasher.update(session_id);
        mk_hasher.update(&counter.to_le_bytes());
        let msg_key = *mk_hasher.finalize().as_bytes();

        let mut ck_hasher = blake3::Hasher::new_keyed(chain_key);
        ck_hasher.update(RATCHET_STEP_CONTEXT.as_bytes());
        ck_hasher.update(session_id);
        ck_hasher.update(&counter.to_le_bytes());
        let next_chain_key = *ck_hasher.finalize().as_bytes();

        (msg_key, next_chain_key)
    }

    #[inline]
    fn compute_mac_with_msg_key(
        msg_key: &[u8; 32],
        session_id: &[u8; 16],
        epoch_id: u32,
        counter: u64,
        request_context: &[u8],
    ) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new_keyed(msg_key);
        hasher.update(RATCHET_MAC_CONTEXT.as_bytes());
        hasher.update(session_id);
        hasher.update(&epoch_id.to_le_bytes());
        hasher.update(&counter.to_le_bytes());
        hasher.update(request_context);
        *hasher.finalize().as_bytes()
    }

    /// Client-side: mint the next 64-byte request token, zeroize both the one-time message key
    /// and previous chain key immediately, and advance counter.
    pub fn next_request_token(&mut self, request_context: &[u8]) -> CompactSessionToken {
        let ctr = self.counter;
        let (mut msg_key, next_chain_key) = Self::derive_step(&self.key, &self.session_id, ctr);
        let mac = Self::compute_mac_with_msg_key(
            &msg_key,
            &self.session_id,
            self.epoch_id,
            ctr,
            request_context,
        );
        msg_key.zeroize();
        self.key.zeroize();
        self.key = next_chain_key;
        self.counter += 1;

        CompactSessionToken {
            session_id: self.session_id,
            counter: ctr,
            mac,
            epoch_id: self.epoch_id,
            version: 1,
        }
    }

    /// Server-side: verify a 64-byte request token in constant time with Signal-style
    /// 64-packet out-of-order tolerance and strict one-time key deletion.
    pub fn verify_and_advance(
        &mut self,
        token: &CompactSessionToken,
        request_context: &[u8],
        now_unix: u64,
    ) -> Result<(), ProtocolError> {
        if now_unix > self.expires_at_unix {
            return Err(ProtocolError::InvalidSession);
        }
        if token.session_id != self.session_id || token.epoch_id != self.epoch_id {
            return Err(ProtocolError::InvalidSession);
        }

        // Purge expired skipped keys first (ZeroizeOnDrop wipes their bytes).
        self.skipped.retain(|entry| entry.expires_at_unix >= now_unix);

        if token.counter == self.counter {
            // Fast path: exact in-order arrival. Authenticate BEFORE mutating chain state!
            let (mut msg_key, mut next_chain_key) =
                Self::derive_step(&self.key, &self.session_id, token.counter);
            let expected = Self::compute_mac_with_msg_key(
                &msg_key,
                &self.session_id,
                self.epoch_id,
                token.counter,
                request_context,
            );
            msg_key.zeroize();

            if bool::from(expected.ct_eq(&token.mac)) {
                self.key.zeroize();
                self.key = next_chain_key;
                self.counter += 1;
                Ok(())
            } else {
                next_chain_key.zeroize();
                Err(ProtocolError::InvalidSessionMac)
            }
        } else if token.counter > self.counter {
            // Out-of-order ahead jump: bound window strictly to prevent CPU-exhaustion DoS.
            let gap = token.counter - self.counter;
            if gap > SLIDING_WINDOW_SIZE as u64 {
                return Err(ProtocolError::RatchetDesync);
            }

            // Tentatively derive intermediate skipped keys + target key WITHOUT mutating `self` yet.
            let mut cur_ck = self.key;
            let mut tentative_skipped = Vec::with_capacity(gap as usize);
            let expires_at = now_unix.saturating_add(SKIPPED_KEY_TTL_SECS);

            for step_ctr in self.counter..token.counter {
                let (mk, next_ck) = Self::derive_step(&cur_ck, &self.session_id, step_ctr);
                cur_ck.zeroize();
                cur_ck = next_ck;
                tentative_skipped.push(SkippedMsgKey {
                    counter: step_ctr,
                    msg_key: mk,
                    expires_at_unix: expires_at,
                });
            }

            let (mut target_mk, mut final_ck) =
                Self::derive_step(&cur_ck, &self.session_id, token.counter);
            cur_ck.zeroize();

            let expected = Self::compute_mac_with_msg_key(
                &target_mk,
                &self.session_id,
                self.epoch_id,
                token.counter,
                request_context,
            );
            target_mk.zeroize();

            if !bool::from(expected.ct_eq(&token.mac)) {
                final_ck.zeroize();
                // `tentative_skipped` drops here -> ZeroizeOnDrop wipes all tentative keys; `self` unchanged!
                return Err(ProtocolError::InvalidSessionMac);
            }

            // Valid MAC! Commit chain jump and park skipped one-time keys bounded to SLIDING_WINDOW_SIZE.
            self.key.zeroize();
            self.key = final_ck;
            self.counter = token.counter + 1;
            self.skipped.extend(tentative_skipped);
            if self.skipped.len() > SLIDING_WINDOW_SIZE {
                let excess = self.skipped.len() - SLIDING_WINDOW_SIZE;
                self.skipped.drain(0..excess); // Dropped entries auto-zeroize!
            }
            Ok(())
        } else {
            // Delayed packet (`token.counter < self.counter`) OR replay attack!
            let Some(pos) = self
                .skipped
                .iter()
                .position(|entry| entry.counter == token.counter)
            else {
                // Already consumed (REPLAY!) or evicted outside window.
                return Err(ProtocolError::RatchetDesync);
            };

            let expected = Self::compute_mac_with_msg_key(
                &self.skipped[pos].msg_key,
                &self.session_id,
                self.epoch_id,
                token.counter,
                request_context,
            );

            if bool::from(expected.ct_eq(&token.mac)) {
                // Consume and permanently destroy this one-time key (ZeroizeOnDrop)!
                let _consumed = self.skipped.swap_remove(pos);
                Ok(())
            } else {
                // Do NOT burn the parked key on an invalid MAC so a spoofed packet can't DoS
                // the legitimate delayed packet still in flight!
                Err(ProtocolError::InvalidSessionMac)
            }
        }
    }
}

/// Session bootstrap grant returned to client upon successful STARK verification.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SessionGrant {
    pub session_id: [u8; 16],
    pub epoch_id: u32,
    pub root_key: [u8; 32],
    pub expires_at_unix: u64,
}

impl SessionGrant {
    pub fn into_client_ratchet(self) -> SessionRatchet {
        SessionRatchet::new(self.session_id, self.epoch_id, self.root_key, self.expires_at_unix)
    }
}

/// Verifier-side pending challenge bound to a specific TLS 1.3 connection exporter.
struct PendingChallenge {
    channel_binding: DigestBytes,
    epoch_id: u32,
    expires_at_unix: u64,
}

/// Complete Legion-PQ Verifier (runs on banking API gateway / enterprise auth sidecar).
pub struct LegionVerifier {
    verifier_domain: String,
    domain_hash: DigestBytes,
    issuer_pk: IssuerPublicKey,
    /// Accepted signed epoch headers (e.g., current + previous grace epoch).
    accepted_epochs: HashMap<u32, SignedEpochRoot>,
    latest_epoch_id: u32,
    /// One-time active TLS-bound challenges (`nonce -> PendingChallenge`).
    pending_challenges: HashMap<[u8; 32], PendingChallenge>,
    /// Spent nullifiers per epoch (`(epoch_id, scope_nullifier)`).
    spent_nullifiers: HashSet<(u32, DigestBytes)>,
    /// Active post-login ratcheted sessions (`session_id -> SessionRatchet`).
    sessions: HashMap<[u8; 16], SessionRatchet>,
}

impl LegionVerifier {
    pub fn new(verifier_domain: impl Into<String>, issuer_pk: IssuerPublicKey) -> Self {
        let domain = verifier_domain.into();
        let domain_hash = DigestBytes::from_digest(&derive_domain_hash(&domain));
        Self {
            verifier_domain: domain,
            domain_hash,
            issuer_pk,
            accepted_epochs: HashMap::new(),
            latest_epoch_id: 0,
            pending_challenges: HashMap::new(),
            spent_nullifiers: HashSet::new(),
            sessions: HashMap::new(),
        }
    }

    pub fn domain(&self) -> &str {
        &self.verifier_domain
    }

    /// Ingest and cryptographically verify a new SLH-DSA-signed Epoch Root from the Issuer.
    ///
    /// Enforces strict monotonicity (`epoch_id > latest_epoch_id`) and canonical BabyBear bound
    /// (`epoch_id < BabyBear::ORDER_U32`), preventing epoch-rollback attacks that attempt to
    /// resurrect pruned nullifier sets or revoked credentials.
    pub fn ingest_epoch_root(&mut self, signed: SignedEpochRoot) -> Result<(), ProtocolError> {
        let eid = signed.header.epoch_id;
        if eid <= self.latest_epoch_id {
            return Err(ProtocolError::EpochRollback(eid, self.latest_epoch_id));
        }
        if eid >= BabyBear::ORDER_U32 {
            return Err(ProtocolError::UnknownOrExpiredEpoch(eid));
        }
        self.issuer_pk.verify_epoch_root(&signed)?;
        self.latest_epoch_id = eid;
        self.accepted_epochs.insert(eid, signed);
        // Prune expired epochs older than `latest - 1` (keep 1 grace epoch for rotation).
        let min_keep = self.latest_epoch_id.saturating_sub(1);
        self.accepted_epochs.retain(|&id, _| id >= min_keep);
        self.spent_nullifiers.retain(|(id, _)| *id >= min_keep);
        Ok(())
    }

    /// Issue a fresh challenge bound to the client's active TLS 1.3 Exported Keying Material.
    pub fn issue_challenge(
        &mut self,
        tls_exporter_ekm: &[u8; 32],
        now_unix: u64,
        ttl_seconds: u64,
    ) -> Result<AuthChallenge, ProtocolError> {
        let epoch = self
            .accepted_epochs
            .get(&self.latest_epoch_id)
            .ok_or(ProtocolError::UnknownOrExpiredEpoch(self.latest_epoch_id))?;
        if now_unix > epoch.header.expires_at_unix {
            return Err(ProtocolError::UnknownOrExpiredEpoch(self.latest_epoch_id));
        }

        // Opportunistically evict expired challenges and enforce hard DoS capacity ceiling.
        if self.pending_challenges.len() >= MAX_PENDING_CHALLENGES {
            self.pending_challenges
                .retain(|_, ch| ch.expires_at_unix >= now_unix);
            if self.pending_challenges.len() >= MAX_PENDING_CHALLENGES {
                return Err(ProtocolError::ChallengeCapacityExceeded);
            }
        }

        let mut rng =
            StdRng::try_from_rng(&mut SysRng).map_err(|e| ProtocolError::Rng(e.to_string()))?;
        let mut nonce = [0u8; 32];
        rng.fill_bytes(&mut nonce);

        let epoch_id = self.latest_epoch_id;
        let channel_binding = DigestBytes::from_digest(&derive_channel_binding(
            tls_exporter_ekm,
            &nonce,
            epoch_id,
        ));
        let expires_at_unix = now_unix.saturating_add(ttl_seconds);

        self.pending_challenges.insert(
            nonce,
            PendingChallenge {
                channel_binding,
                epoch_id,
                expires_at_unix,
            },
        );

        Ok(AuthChallenge {
            nonce,
            epoch_id,
            expires_at_unix,
        })
    }

    /// Verify a zero-knowledge `AuthProofBundle` against the active TLS challenge,
    /// burn its nullifier, and issue a 64-byte forward-secure session ratchet.
    pub fn verify_login(
        &mut self,
        stark: &LegionStarkSystem,
        challenge_nonce: &[u8; 32],
        bundle: &AuthProofBundle,
        now_unix: u64,
        session_ttl_seconds: u64,
    ) -> Result<SessionGrant, ProtocolError> {
        // 1. Consume challenge nonce atomically (prevents challenge replay).
        let pending = self
            .pending_challenges
            .remove(challenge_nonce)
            .ok_or(ProtocolError::InvalidChallenge)?;
        if now_unix > pending.expires_at_unix {
            return Err(ProtocolError::InvalidChallenge);
        }

        let pi = &bundle.public_inputs;

        // 2. Check epoch validity & signed root match.
        if pi.epoch_id != pending.epoch_id {
            return Err(ProtocolError::UnknownOrExpiredEpoch(pi.epoch_id));
        }
        let signed_epoch = self
            .accepted_epochs
            .get(&pi.epoch_id)
            .ok_or(ProtocolError::UnknownOrExpiredEpoch(pi.epoch_id))?;
        if now_unix > signed_epoch.header.expires_at_unix {
            return Err(ProtocolError::UnknownOrExpiredEpoch(pi.epoch_id));
        }
        if pi.epoch_root != signed_epoch.header.merkle_root {
            return Err(ProtocolError::EpochRootMismatch(pi.epoch_id));
        }

        // 3. Check domain & TLS 1.3 channel binding match.
        if pi.domain_hash != self.domain_hash {
            return Err(ProtocolError::DomainMismatch);
        }
        if pi.channel_binding != pending.channel_binding {
            return Err(ProtocolError::ChannelBindingMismatch);
        }

        // 4. Reject already-spent nullifier before running STARK verification (DoS-resistant).
        let nullifier_key = (pi.epoch_id, pi.scope_nullifier);
        if self.spent_nullifiers.contains(&nullifier_key) {
            return Err(ProtocolError::NullifierReplayed(pi.epoch_id));
        }

        // 5. Verify the hash-only Zero-Knowledge Hiding-FRI STARK proof!
        stark.verify(bundle)?;

        // 6. Burn nullifier permanently for this epoch.
        self.spent_nullifiers.insert(nullifier_key);

        // 7. Mint a 64-byte forward-secure BLAKE3 session ratchet cryptographically bound
        //    to both 256-bit OS entropy AND the verified ZK proof transcript.
        let mut rng =
            StdRng::try_from_rng(&mut SysRng).map_err(|e| ProtocolError::Rng(e.to_string()))?;
        let mut session_id = [0u8; 16];
        let mut entropy_seed = [0u8; 32];
        rng.fill_bytes(&mut session_id);
        rng.fill_bytes(&mut entropy_seed);

        let mut kdf = blake3::Hasher::new_derive_key(SESSION_ROOT_KDF_CONTEXT);
        kdf.update(&entropy_seed);
        kdf.update(&session_id);
        kdf.update(&pi.channel_tag.to_le_bytes());
        kdf.update(&pi.channel_binding.to_le_bytes());
        kdf.update(&pi.scope_nullifier.to_le_bytes());
        let root_key = *kdf.finalize().as_bytes();
        entropy_seed.zeroize();

        let expires_at_unix = now_unix.saturating_add(session_ttl_seconds);

        let server_ratchet = SessionRatchet::new(session_id, pi.epoch_id, root_key, expires_at_unix);
        self.sessions.insert(session_id, server_ratchet);

        Ok(SessionGrant {
            session_id,
            epoch_id: pi.epoch_id,
            root_key,
            expires_at_unix,
        })
    }

    /// Authenticate a subsequent API request using a compact 64-byte forward-secure session token.
    pub fn verify_session_request(
        &mut self,
        token: &CompactSessionToken,
        request_context: &[u8],
        now_unix: u64,
    ) -> Result<(), ProtocolError> {
        let ratchet = self
            .sessions
            .get_mut(&token.session_id)
            .ok_or(ProtocolError::InvalidSession)?;
        ratchet.verify_and_advance(token, request_context, now_unix)
    }

    /// Immediately terminate a session (logout / anomaly kill).
    pub fn revoke_session(&mut self, session_id: &[u8; 16]) {
        self.sessions.remove(session_id);
    }

    /// Export 100%-public / zero-secret verifier state (`accepted_epochs` + `spent_nullifiers`)
    /// so a public edge sidecar survives container restarts without storing ANY private keys
    /// or user identities on disk.
    pub fn export_public_snapshot(&self) -> VerifierPublicSnapshot {
        let mut epochs: Vec<SignedEpochRoot> = self.accepted_epochs.values().cloned().collect();
        epochs.sort_by_key(|e| e.header.epoch_id);
        let spent_nullifiers: Vec<(u32, DigestBytes)> =
            self.spent_nullifiers.iter().copied().collect();
        VerifierPublicSnapshot {
            verifier_domain: self.verifier_domain.clone(),
            issuer_pk: self.issuer_pk.clone(),
            accepted_epochs: epochs,
            spent_nullifiers,
        }
    }

    /// Restore a `LegionVerifier` from its zero-secret disk snapshot, re-verifying every
    /// `SignedEpochRoot` against `issuer_pk` under NIST FIPS 205 SLH-DSA.
    pub fn restore_public_snapshot(
        expected_domain: &str,
        expected_issuer_pk: &IssuerPublicKey,
        snap: VerifierPublicSnapshot,
    ) -> Result<Self, ProtocolError> {
        if snap.verifier_domain != expected_domain || snap.issuer_pk != *expected_issuer_pk {
            return Err(ProtocolError::DomainMismatch);
        }
        let mut v = Self::new(expected_domain, expected_issuer_pk.clone());
        let mut sorted_epochs = snap.accepted_epochs;
        sorted_epochs.sort_by_key(|e| e.header.epoch_id);
        for ep in sorted_epochs {
            v.ingest_epoch_root(ep)?;
        }
        let min_keep = v.latest_epoch_id.saturating_sub(1);
        for (eid, nul) in snap.spent_nullifiers {
            if eid >= min_keep && eid <= v.latest_epoch_id {
                v.spent_nullifiers.insert((eid, nul));
            }
        }
        Ok(v)
    }
}

/// Zero-secret public snapshot persisted to `/data/verifier_state.bin` on the edge sidecar.
///
/// Contains **zero private keys, zero passwords, and zero user secrets**—stealing this file
/// gives an attacker nothing beyond public epoch roots and already-burned one-time nullifiers.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VerifierPublicSnapshot {
    pub verifier_domain: String,
    pub issuer_pk: IssuerPublicKey,
    pub accepted_epochs: Vec<SignedEpochRoot>,
    pub spent_nullifiers: Vec<(u32, DigestBytes)>,
}
