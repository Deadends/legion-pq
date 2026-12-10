//! **Legion-PQ** — Hash-Only Post-Quantum Anonymous Credentials & Zero-Knowledge Authentication
//! with Built-In Zero-Knowledge Revocation.
//!
//! # Zero Classical or Lattice Assumptions
//! Every cryptographic assumption in Legion-PQ reduces solely to symmetric hash functions:
//! - **In-circuit ZK constraints:** Poseidon2 over BabyBear (`p = 2^31 - 2^27 + 1`, width 16,
//!   Grain-LFSR constants, domain-separated capacity-tagged sponge).
//! - **Zero-knowledge STARK PCS:** Plonky3 `HidingFriPcs` (ePrint 2024/1037) +
//!   `MerkleTreeHidingMmcs` (248-bit OS-seeded leaf salts, ePrint 2016/116) over **Keccak-256**
//!   with degree-5 BabyBear extension field (155-bit challenge space).
//! - **Epoch root authority:** NIST **FIPS 205 `SLH-DSA-SHAKE-128s`** (stateless hash-based
//!   signatures).
//! - **Post-login session continuity:** 64-byte **BLAKE3** forward-secure key ratchet with
//!   constant-time MAC verification and `ZeroizeOnDrop`.

pub mod air;
pub mod gateway;
pub mod issuer;
pub mod merkle;
pub mod primitives;
pub mod protocol;
pub mod stark;
pub mod vault;
