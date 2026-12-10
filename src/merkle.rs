#![allow(clippy::needless_range_loop)] // Explicit tree-level index loops match specification notation (level ∈ 0..20).

//! Sparse Depth-20 Epoch Active Merkle Tree with instant ZK revocation and
//! k-anonymous bucketed subtree export.
//!
//! # Solving the Merkle-Path Privacy Leak
//! In naive Merkle-based anonymous auth, asking the server for `merkle_path(leaf_index)` right
//! before logging in leaks `leaf_index` by IP/timing correlation.
//!
//! Legion-PQ partitions the depth-20 tree (`2^20 = 1,048,576` leaves) into:
//! - **Top Tree (depth 10 = `1,024` bucket roots):** 32 KB total, broadcast/cached publicly.
//! - **Buckets (each depth 10 = `1,024` leaves):** 32 KB each. A client downloads its entire
//!   bucket (or via CDN/OHTTP) and computes its own 20-level Merkle path **completely offline**
//!   without ever revealing `leaf_index` to the issuer or verifier.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::primitives::{
    Digest, DigestBytes, MERKLE_DEPTH, ZERO_DIGEST, compute_merkle_node,
};

/// Depth of each k-anonymous leaf bucket (`2^10 = 1,024` leaves per bucket = 32 KB).
pub const BUCKET_DEPTH: usize = 10;
pub const BUCKET_SIZE: usize = 1 << BUCKET_DEPTH; // 1,024
pub const NUM_BUCKETS: usize = 1 << (MERKLE_DEPTH - BUCKET_DEPTH); // 1,024
pub const MAX_LEAVES: u32 = 1 << MERKLE_DEPTH; // 1,048,576

#[derive(Debug, Error)]
pub enum MerkleError {
    #[error("leaf index {0} exceeds tree capacity {MAX_LEAVES}")]
    IndexOutOfRange(u32),
    #[error("bucket id {0} exceeds number of buckets {NUM_BUCKETS}")]
    BucketOutOfRange(u32),
    #[error("tree is full ({MAX_LEAVES} active leaves)")]
    TreeFull,
    #[error("invalid digest encoding in bucket snapshot")]
    InvalidDigest,
}

/// Precomputed default hash at each height `0..=MERKLE_DEPTH` for an empty subtree.
/// `zero_hashes[0] = ZERO_DIGEST`; `zero_hashes[l+1] = compute_merkle_node(l, z[l], z[l])`.
#[derive(Clone, Debug)]
struct ZeroHashes([Digest; MERKLE_DEPTH + 1]);

impl ZeroHashes {
    fn compute() -> Self {
        let mut z = [ZERO_DIGEST; MERKLE_DEPTH + 1];
        for level in 0..MERKLE_DEPTH {
            z[level + 1] = compute_merkle_node(level as u32, &z[level], &z[level]);
        }
        Self(z)
    }

    #[inline]
    fn at(&self, height: usize) -> Digest {
        self.0[height]
    }
}

/// A k-anonymous 1,024-leaf bucket snapshot + its top-tree authentication path (depth 10).
///
/// Clients fetch this (~32 KB) from a CDN / OHTTP relay and derive their exact 20-level
/// Merkle proof locally without ever telling any server which of the 1,024 leaves is theirs.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BucketSnapshot {
    pub bucket_id: u32,
    pub epoch_root: DigestBytes,
    /// Non-empty `(offset_in_bucket, leaf_digest)` pairs (compact sparse wire encoding;
    /// omitted offsets are `ZERO_DIGEST`).
    pub populated_leaves: Vec<(u16, DigestBytes)>,
    /// Authentication path from this bucket's root (level 10) up to `epoch_root` (level 20).
    pub top_path: Vec<DigestBytes>,
}

impl BucketSnapshot {
    /// Compute the full 20-level Merkle path for `leaf_index` completely offline on the client!
    pub fn compute_client_path(&self, leaf_index: u32) -> Result<[Digest; MERKLE_DEPTH], MerkleError> {
        if leaf_index >= MAX_LEAVES {
            return Err(MerkleError::IndexOutOfRange(leaf_index));
        }
        let expected_bucket = leaf_index >> BUCKET_DEPTH;
        if expected_bucket != self.bucket_id {
            return Err(MerkleError::BucketOutOfRange(expected_bucket));
        }
        if self.top_path.len() != MERKLE_DEPTH - BUCKET_DEPTH {
            return Err(MerkleError::InvalidDigest);
        }

        // Reconstruct the 1,024-leaf bucket locally in RAM (~32 KB).
        let mut layer = vec![ZERO_DIGEST; BUCKET_SIZE];
        for (offset, digest_bytes) in &self.populated_leaves {
            let idx = *offset as usize;
            if idx >= BUCKET_SIZE {
                return Err(MerkleError::InvalidDigest);
            }
            layer[idx] = digest_bytes.to_digest().ok_or(MerkleError::InvalidDigest)?;
        }

        let mut path = [ZERO_DIGEST; MERKLE_DEPTH];
        let mut local_idx = (leaf_index & ((BUCKET_SIZE as u32) - 1)) as usize;

        // Bottom 10 levels inside the bucket.
        for level in 0..BUCKET_DEPTH {
            let sibling_idx = local_idx ^ 1;
            path[level] = layer[sibling_idx];

            let next_len = layer.len() / 2;
            let mut next_layer = Vec::with_capacity(next_len);
            for pair in 0..next_len {
                next_layer.push(compute_merkle_node(
                    level as u32,
                    &layer[2 * pair],
                    &layer[2 * pair + 1],
                ));
            }
            layer = next_layer;
            local_idx /= 2;
        }

        // Top 10 levels from bucket root to epoch root.
        for (i, sib_bytes) in self.top_path.iter().enumerate() {
            path[BUCKET_DEPTH + i] = sib_bytes.to_digest().ok_or(MerkleError::InvalidDigest)?;
        }

        Ok(path)
    }

    /// Cryptographically verify that this `BucketSnapshot` hashes up to `expected_root`.
    ///
    /// Used by the zero-secret public edge sidecar when accepting a new epoch push so an
    /// attacker cannot pair a corrupted bucket with a validly SLH-DSA-signed `EpochHeader`.
    pub fn verify_against_root(&self, expected_root: &DigestBytes) -> Result<(), MerkleError> {
        if self.bucket_id >= NUM_BUCKETS as u32 {
            return Err(MerkleError::BucketOutOfRange(self.bucket_id));
        }
        if self.epoch_root != *expected_root {
            return Err(MerkleError::InvalidDigest);
        }
        if self.top_path.len() != MERKLE_DEPTH - BUCKET_DEPTH {
            return Err(MerkleError::InvalidDigest);
        }

        let mut layer = vec![ZERO_DIGEST; BUCKET_SIZE];
        for (offset, digest_bytes) in &self.populated_leaves {
            let idx = *offset as usize;
            if idx >= BUCKET_SIZE {
                return Err(MerkleError::InvalidDigest);
            }
            layer[idx] = digest_bytes.to_digest().ok_or(MerkleError::InvalidDigest)?;
        }

        for level in 0..BUCKET_DEPTH {
            let next_len = layer.len() / 2;
            let mut next_layer = Vec::with_capacity(next_len);
            for pair in 0..next_len {
                next_layer.push(compute_merkle_node(
                    level as u32,
                    &layer[2 * pair],
                    &layer[2 * pair + 1],
                ));
            }
            layer = next_layer;
        }

        let mut cur = layer[0];
        let mut cur_idx = self.bucket_id;
        for (i, sib_bytes) in self.top_path.iter().enumerate() {
            let sib = sib_bytes.to_digest().ok_or(MerkleError::InvalidDigest)?;
            let level = (BUCKET_DEPTH + i) as u32;
            cur = if (cur_idx & 1) == 0 {
                compute_merkle_node(level, &cur, &sib)
            } else {
                compute_merkle_node(level, &sib, &cur)
            };
            cur_idx >>= 1;
        }

        if DigestBytes::from_digest(&cur) == *expected_root {
            Ok(())
        } else {
            Err(MerkleError::InvalidDigest)
        }
    }
}

/// Sparse Depth-20 Poseidon2 Merkle Tree representing all active (non-revoked) credentials
/// for an epoch.
#[derive(Clone, Debug)]
pub struct EpochMerkleTree {
    zeros: ZeroHashes,
    /// Map of `(height, node_index) -> Digest` for non-zero nodes only.
    nodes: HashMap<(usize, u32), Digest>,
    next_slot: u32,
    active_count: u32,
}

impl EpochMerkleTree {
    pub fn new() -> Self {
        Self {
            zeros: ZeroHashes::compute(),
            nodes: HashMap::new(),
            next_slot: 0,
            active_count: 0,
        }
    }

    /// Current 248-bit Poseidon2 Merkle root of the epoch tree.
    pub fn root(&self) -> Digest {
        self.node(MERKLE_DEPTH, 0)
    }

    pub fn active_count(&self) -> u32 {
        self.active_count
    }

    pub fn next_slot(&self) -> u32 {
        self.next_slot
    }

    /// Export sorted active `(leaf_index, DigestBytes)` entries for offline encrypted vault storage.
    pub fn export_active_leaves(&self) -> Vec<(u32, DigestBytes)> {
        let mut out: Vec<(u32, DigestBytes)> = self
            .nodes
            .iter()
            .filter_map(|(&(height, idx), digest)| {
                if height == 0 {
                    Some((idx, DigestBytes::from_digest(digest)))
                } else {
                    None
                }
            })
            .collect();
        out.sort_by_key(|&(idx, _)| idx);
        out
    }

    /// Reconstruct an `EpochMerkleTree` from persisted `next_slot` and active leaves.
    pub fn from_active_leaves(
        next_slot: u32,
        leaves: &[(u32, DigestBytes)],
    ) -> Result<Self, MerkleError> {
        if next_slot > MAX_LEAVES {
            return Err(MerkleError::IndexOutOfRange(next_slot));
        }
        let mut tree = Self::new();
        tree.next_slot = next_slot;
        for &(idx, ref db) in leaves {
            if idx >= next_slot {
                return Err(MerkleError::IndexOutOfRange(idx));
            }
            let d = db.to_digest().ok_or(MerkleError::InvalidDigest)?;
            tree.set_leaf(idx, d)?;
        }
        Ok(tree)
    }

    #[inline]
    fn node(&self, height: usize, index: u32) -> Digest {
        self.nodes
            .get(&(height, index))
            .copied()
            .unwrap_or_else(|| self.zeros.at(height))
    }

    /// Insert a new active credential-device leaf at the next available slot.
    pub fn insert_leaf(&mut self, leaf: Digest) -> Result<u32, MerkleError> {
        if self.next_slot >= MAX_LEAVES {
            return Err(MerkleError::TreeFull);
        }
        let idx = self.next_slot;
        self.next_slot += 1;
        self.set_leaf(idx, leaf)?;
        Ok(idx)
    }

    /// Set a leaf at `index` and update the 20 ancestor nodes in O(MERKLE_DEPTH).
    pub fn set_leaf(&mut self, index: u32, leaf: Digest) -> Result<(), MerkleError> {
        if index >= MAX_LEAVES {
            return Err(MerkleError::IndexOutOfRange(index));
        }

        let was_active = self.nodes.contains_key(&(0, index));
        let is_active = leaf != ZERO_DIGEST;
        match (was_active, is_active) {
            (false, true) => self.active_count += 1,
            (true, false) => self.active_count = self.active_count.saturating_sub(1),
            _ => {}
        }

        if is_active {
            self.nodes.insert((0, index), leaf);
        } else {
            self.nodes.remove(&(0, index));
        }

        let mut cur_idx = index;
        for level in 0..MERKLE_DEPTH {
            let parent_idx = cur_idx >> 1;
            let left = self.node(level, parent_idx << 1);
            let right = self.node(level, (parent_idx << 1) | 1);
            let parent = compute_merkle_node(level as u32, &left, &right);
            if parent == self.zeros.at(level + 1) {
                self.nodes.remove(&(level + 1, parent_idx));
            } else {
                self.nodes.insert((level + 1, parent_idx), parent);
            }
            cur_idx = parent_idx;
        }

        Ok(())
    }

    /// Instantly revoke a credential or stolen device by zeroing its leaf.
    ///
    /// Once the issuer publishes the new signed Epoch Root, the revoked credential can no
    /// longer produce a valid STARK inclusion proof—with ZERO blacklist leakage.
    pub fn revoke_leaf(&mut self, index: u32) -> Result<(), MerkleError> {
        self.set_leaf(index, ZERO_DIGEST)
    }

    /// Export a k-anonymous 1,024-leaf bucket snapshot for privacy-preserving client sync.
    pub fn export_bucket(&self, bucket_id: u32) -> Result<BucketSnapshot, MerkleError> {
        if bucket_id >= NUM_BUCKETS as u32 {
            return Err(MerkleError::BucketOutOfRange(bucket_id));
        }
        let start = bucket_id << BUCKET_DEPTH;
        let end = start + (BUCKET_SIZE as u32);

        let mut populated_leaves = Vec::new();
        for leaf_idx in start..end {
            if let Some(&digest) = self.nodes.get(&(0, leaf_idx)) {
                populated_leaves.push(((leaf_idx - start) as u16, DigestBytes::from_digest(&digest)));
            }
        }

        // Top authentication path from height = BUCKET_DEPTH (10) up to MERKLE_DEPTH (20).
        let mut top_path = Vec::with_capacity(MERKLE_DEPTH - BUCKET_DEPTH);
        let mut cur_idx = bucket_id;
        for level in BUCKET_DEPTH..MERKLE_DEPTH {
            let sib = self.node(level, cur_idx ^ 1);
            top_path.push(DigestBytes::from_digest(&sib));
            cur_idx >>= 1;
        }

        Ok(BucketSnapshot {
            bucket_id,
            epoch_root: DigestBytes::from_digest(&self.root()),
            populated_leaves,
            top_path,
        })
    }

    /// Direct path lookup (for testing/benchmarking; production clients use `export_bucket`).
    pub fn merkle_path(&self, index: u32) -> Result<[Digest; MERKLE_DEPTH], MerkleError> {
        if index >= MAX_LEAVES {
            return Err(MerkleError::IndexOutOfRange(index));
        }
        let mut path = [ZERO_DIGEST; MERKLE_DEPTH];
        let mut cur_idx = index;
        for level in 0..MERKLE_DEPTH {
            path[level] = self.node(level, cur_idx ^ 1);
            cur_idx >>= 1;
        }
        Ok(path)
    }
}

impl Default for EpochMerkleTree {
    fn default() -> Self {
        Self::new()
    }
}

/// Standalone native Merkle verification helper (matches AIR constraints bit-for-bit).
pub fn verify_merkle_path_native(
    leaf: &Digest,
    path: &[Digest; MERKLE_DEPTH],
    index: u32,
    expected_root: &Digest,
) -> bool {
    let mut cur = *leaf;
    for level in 0..MERKLE_DEPTH {
        let dir = (index >> level) & 1;
        cur = if dir == 0 {
            compute_merkle_node(level as u32, &cur, &path[level])
        } else {
            compute_merkle_node(level as u32, &path[level], &cur)
        };
    }
    cur == *expected_root
}
