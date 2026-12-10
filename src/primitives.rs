//! Core hash-only cryptographic primitives for Legion-PQ.
//!
//! All in-circuit hashing uses **Poseidon2** over the 31-bit **BabyBear** prime field
//! (`p = 2^31 - 2^27 + 1`) with width `W = 16`, S-box degree `alpha = 7`, `R_F = 8` full rounds,
//! `R_P = 13` partial rounds, and Plonky3's audited Grain-LFSR round constants.
//!
//! Every hash call operates in **domain-separated capacity-tagged sponge mode** (rate = 8 elements
//! = 248 bits, capacity = 8 elements = 248 bits), preventing leaf/node confusion, cross-level
//! subtree splicing, and permutation-inversion attacks.

use p3_baby_bear::{
    BABYBEAR_POSEIDON2_HALF_FULL_ROUNDS, BABYBEAR_POSEIDON2_PARTIAL_ROUNDS_16,
    BABYBEAR_POSEIDON2_RC_16_EXTERNAL_FINAL, BABYBEAR_POSEIDON2_RC_16_EXTERNAL_INITIAL,
    BABYBEAR_POSEIDON2_RC_16_INTERNAL, BabyBear, Poseidon2BabyBear,
};
use p3_field::{PrimeCharacteristicRing, PrimeField32};
use p3_poseidon2::ExternalLayerConstants;
use p3_poseidon2_air::RoundConstants;
use p3_symmetric::Permutation;
use rand::Rng;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Width of the Poseidon2 permutation state.
pub const POSEIDON2_WIDTH: usize = 16;

/// Digest / secret width in BabyBear elements (8 * 31 = 248 bits).
pub const DIGEST_ELEMS: usize = 8;

/// Depth of the Epoch Active Merkle Tree (2^20 = 1,048,576 active credential-device slots).
pub const MERKLE_DEPTH: usize = 20;

/// Bit-width of the per-epoch anonymous rate-limiting slot (`0..16` logins per epoch).
pub const RATE_SLOT_BITS: usize = 4;

/// Maximum number of anonymous authentications per user per verifier domain per epoch.
pub const MAX_LOGINS_PER_EPOCH: u32 = 1 << RATE_SLOT_BITS;

/// S-box degree for BabyBear Poseidon2 (`x^7`).
pub const POSEIDON2_SBOX_DEGREE: u64 = 7;

/// Optimal intermediate registers for degree-7 S-box (keeps AIR constraint degree <= 3).
pub const POSEIDON2_SBOX_REGISTERS: usize = 1;

/// Half full rounds (`R_F / 2 = 4`, so `R_F = 8`).
pub const POSEIDON2_HALF_FULL_ROUNDS: usize = BABYBEAR_POSEIDON2_HALF_FULL_ROUNDS;

/// Partial rounds for width-16 BabyBear Poseidon2 (`R_P = 13`).
pub const POSEIDON2_PARTIAL_ROUNDS: usize = BABYBEAR_POSEIDON2_PARTIAL_ROUNDS_16;

/// Domain separation tag for credential-device leaf commitments.
pub const DOM_LEAF: u32 = 1;

/// Domain separation tag for Merkle tree internal nodes (paired with `capacity[1] = level`).
pub const DOM_MERKLE: u32 = 2;

/// Domain separation tag for scoped, rate-limited authentication nullifiers.
pub const DOM_NULLIFIER: u32 = 3;

/// Domain separation tag for TLS channel-binding tags.
pub const DOM_CHANNEL: u32 = 4;

/// A 248-bit hash digest represented as 8 BabyBear field elements.
pub type Digest = [BabyBear; DIGEST_ELEMS];

/// Canonical zero digest (used for empty/revoked Merkle leaves).
pub const ZERO_DIGEST: Digest = [BabyBear::ZERO; DIGEST_ELEMS];

/// A 248-bit secret key (user secret or device secret) automatically zeroized on drop.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct Secret248 {
    words: [u32; DIGEST_ELEMS],
}

impl Secret248 {
    /// Sample a uniform 248-bit secret in `BabyBear^8` from a cryptographic RNG.
    pub fn random<R: Rng + ?Sized>(rng: &mut R) -> Self {
        // Rejection-sample uniformly into `[0, p)` where `p = BabyBear::ORDER_U32`.
        let p = BabyBear::ORDER_U32;
        let mask: u32 = 0x7FFF_FFFF; // 31-bit mask since p < 2^31
        let mut words = [0u32; DIGEST_ELEMS];
        for w in &mut words {
            loop {
                let candidate = rng.next_u32() & mask;
                if candidate < p {
                    *w = candidate;
                    break;
                }
            }
        }
        Self { words }
    }

    /// Derive a deterministic `Secret248` from arbitrary seed bytes + domain label using BLAKE3 XOF.
    /// Useful for hardware-backed / key-derived device secrets without elliptic curves.
    pub fn derive_from_seed(domain: &str, seed: &[u8]) -> Self {
        let mut hasher = blake3::Hasher::new_derive_key(domain);
        hasher.update(seed);
        let mut xof = hasher.finalize_xof();
        let p = BabyBear::ORDER_U32;
        let mask: u32 = 0x7FFF_FFFF;
        let mut words = [0u32; DIGEST_ELEMS];
        for w in &mut words {
            loop {
                let mut buf = [0u8; 4];
                xof.fill(&mut buf);
                let candidate = u32::from_le_bytes(buf) & mask;
                if candidate < p {
                    *w = candidate;
                    break;
                }
            }
        }
        Self { words }
    }

    /// Convert into field elements for witness generation.
    pub fn to_field_elements(&self) -> Digest {
        core::array::from_fn(|i| BabyBear::new(self.words[i]))
    }

    /// Export canonical u32 limbs for encrypted/local client wallet storage.
    pub fn to_words(&self) -> [u32; DIGEST_ELEMS] {
        self.words
    }

    /// Reconstruct from canonical u32 limbs (`< BabyBear::ORDER_U32`).
    pub fn from_words(words: [u32; DIGEST_ELEMS]) -> Option<Self> {
        let p = BabyBear::ORDER_U32;
        if words.iter().any(|&w| w >= p) {
            return None;
        }
        Some(Self { words })
    }
}

impl core::fmt::Debug for Secret248 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Secret248([REDACTED])")
    }
}

/// Serializable representation of a `Digest` (8 canonical u32 limbs in `[0, p)`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DigestBytes(pub [u32; DIGEST_ELEMS]);

impl DigestBytes {
    pub fn from_digest(d: &Digest) -> Self {
        Self(core::array::from_fn(|i| d[i].as_canonical_u32()))
    }

    pub fn to_digest(&self) -> Option<Digest> {
        let p = BabyBear::ORDER_U32;
        if self.0.iter().any(|&w| w >= p) {
            return None;
        }
        Some(core::array::from_fn(|i| BabyBear::new(self.0[i])))
    }

    pub fn to_le_bytes(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (i, &w) in self.0.iter().enumerate() {
            out[i * 4..(i + 1) * 4].copy_from_slice(&w.to_le_bytes());
        }
        out
    }

    pub fn to_hex(&self) -> String {
        hex::encode(self.to_le_bytes())
    }
}

/// Hash arbitrary bytes into a uniform 248-bit `Digest` (`BabyBear^8`) via BLAKE3 XOF.
/// Used for domain names (`"bank.example.com"`), TLS 1.3 exporters, and attribute bundles.
pub fn hash_bytes_to_digest(domain_context: &str, data: &[u8]) -> Digest {
    Secret248::derive_from_seed(domain_context, data).to_field_elements()
}

/// Construct the canonical Poseidon2 width-16 permutation for BabyBear using audited Grain-LFSR constants.
pub fn canonical_poseidon2_perm() -> Poseidon2BabyBear<POSEIDON2_WIDTH> {
    let external = ExternalLayerConstants::new(
        BABYBEAR_POSEIDON2_RC_16_EXTERNAL_INITIAL.to_vec(),
        BABYBEAR_POSEIDON2_RC_16_EXTERNAL_FINAL.to_vec(),
    );
    Poseidon2BabyBear::new(external, BABYBEAR_POSEIDON2_RC_16_INTERNAL.to_vec())
}

/// Construct the matching `RoundConstants` for `p3-poseidon2-air` so the AIR and native hasher
/// are guaranteed bit-for-bit identical.
pub fn canonical_poseidon2_air_constants() -> RoundConstants<
    BabyBear,
    POSEIDON2_WIDTH,
    POSEIDON2_HALF_FULL_ROUNDS,
    POSEIDON2_PARTIAL_ROUNDS,
> {
    RoundConstants::new(
        BABYBEAR_POSEIDON2_RC_16_EXTERNAL_INITIAL,
        BABYBEAR_POSEIDON2_RC_16_INTERNAL,
        BABYBEAR_POSEIDON2_RC_16_EXTERNAL_FINAL,
    )
}

/// Single Poseidon2-16 permutation using the canonical constants.
#[inline]
pub fn poseidon2_permute(input: [BabyBear; POSEIDON2_WIDTH]) -> [BabyBear; POSEIDON2_WIDTH] {
    let perm = canonical_poseidon2_perm();
    perm.permute(input)
}

/// 2-block domain-separated Sponge hash (rate = 8, capacity = 8).
///
/// ```text
/// s1 = P([a[0..8], dom, tag, 0, 0, 0, 0, 0, 0])
/// s2 = P([s1[0..8] + b[0..8], s1[8..16]])
/// out = s2[0..8]
/// ```
pub fn sponge_hash_2(dom: u32, tag: u32, a: &Digest, b: &Digest) -> Digest {
    let perm = canonical_poseidon2_perm();
    let mut state = [BabyBear::ZERO; POSEIDON2_WIDTH];
    state[..DIGEST_ELEMS].copy_from_slice(a);
    state[DIGEST_ELEMS] = BabyBear::from_u32(dom);
    state[DIGEST_ELEMS + 1] = BabyBear::from_u32(tag);
    perm.permute_mut(&mut state);

    for i in 0..DIGEST_ELEMS {
        state[i] += b[i];
    }
    perm.permute_mut(&mut state);

    let mut out = ZERO_DIGEST;
    out.copy_from_slice(&state[..DIGEST_ELEMS]);
    out
}

/// 3-block domain-separated Sponge hash (rate = 8, capacity = 8).
///
/// ```text
/// s1 = P([a[0..8], dom, tag, 0, 0, 0, 0, 0, 0])
/// s2 = P([s1[0..8] + b[0..8], s1[8..16]])
/// s3 = P([s2[0..8] + c[0..8], s2[8..16]])
/// out = s3[0..8]
/// ```
pub fn sponge_hash_3(dom: u32, tag: u32, a: &Digest, b: &Digest, c: &Digest) -> Digest {
    let perm = canonical_poseidon2_perm();
    let mut state = [BabyBear::ZERO; POSEIDON2_WIDTH];
    state[..DIGEST_ELEMS].copy_from_slice(a);
    state[DIGEST_ELEMS] = BabyBear::from_u32(dom);
    state[DIGEST_ELEMS + 1] = BabyBear::from_u32(tag);
    perm.permute_mut(&mut state);

    for i in 0..DIGEST_ELEMS {
        state[i] += b[i];
    }
    perm.permute_mut(&mut state);

    for i in 0..DIGEST_ELEMS {
        state[i] += c[i];
    }
    perm.permute_mut(&mut state);

    let mut out = ZERO_DIGEST;
    out.copy_from_slice(&state[..DIGEST_ELEMS]);
    out
}

/// Compute a credential-device leaf commitment for the Epoch Active Merkle Tree.
pub fn compute_credential_leaf(
    user_secret: &Digest,
    device_secret: &Digest,
    attr_hash: &Digest,
) -> Digest {
    sponge_hash_3(DOM_LEAF, 0, user_secret, device_secret, attr_hash)
}

/// Compute a Merkle internal node at `level` (`0..MERKLE_DEPTH`).
pub fn compute_merkle_node(level: u32, left: &Digest, right: &Digest) -> Digest {
    sponge_hash_2(DOM_MERKLE, level, left, right)
}

/// Compute the scoped, rate-limited, unlinkable nullifier for `(user, domain, epoch, rate_slot)`.
pub fn compute_scope_nullifier(
    user_secret: &Digest,
    domain_hash: &Digest,
    epoch_id: u32,
    rate_slot: u32,
) -> Digest {
    assert!(
        rate_slot < MAX_LOGINS_PER_EPOCH,
        "rate_slot must be < MAX_LOGINS_PER_EPOCH"
    );
    let mut slot_block = ZERO_DIGEST;
    slot_block[0] = BabyBear::from_u32(rate_slot);
    sponge_hash_3(DOM_NULLIFIER, epoch_id, user_secret, domain_hash, &slot_block)
}

/// Compute the TLS channel-binding tag tying `(user_secret, device_secret)` to `channel_binding`.
pub fn compute_channel_tag(
    user_secret: &Digest,
    device_secret: &Digest,
    epoch_id: u32,
    channel_binding: &Digest,
) -> Digest {
    sponge_hash_3(DOM_CHANNEL, epoch_id, user_secret, device_secret, channel_binding)
}
