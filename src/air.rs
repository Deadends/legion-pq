#![allow(clippy::needless_range_loop)] // Explicit column/register index ranges keep AIR constraints directly auditable.

//! `LegionPqAuthAir` — Degree-3 Algebraic Intermediate Representation (AIR) for
//! hash-only post-quantum anonymous credentials with built-in zero-knowledge revocation.
//!
//! # Circuit Statement
//! Given public inputs:
//! - `epoch_root[0..8]`      : Issuer's SLH-DSA-signed Epoch Active Merkle Tree root
//! - `scope_nullifier[0..8]` : One-time unlinkable nullifier for `(user, domain, epoch, rate_slot)`
//! - `channel_tag[0..8]`     : Binding of `(user_secret, device_secret)` to the TLS 1.3 channel
//! - `domain_hash[0..8]`     : Verifier application domain separator
//! - `channel_binding[0..8]` : Hash of TLS 1.3 RFC 9266 Exporter + server nonce
//! - `epoch_id`              : Active epoch number
//!
//! The prover demonstrates knowledge of hidden witnesses
//! `(user_secret, device_secret, attr_hash, merkle_path[20], leaf_index, rate_slot)` such that:
//! 1. `leaf = Sponge3(DOM_LEAF, 0, user_secret, device_secret, attr_hash)`
//! 2. `MerkleVerify_20(leaf, merkle_path, leaf_index) == epoch_root`
//!    (each level `l ∈ 0..20` binds `DOM_MERKLE` and `l` into the sponge capacity;
//!    each direction bit is strictly constrained boolean: `b * (1 - b) == 0`)
//! 3. `rate_slot = b0 + 2*b1 + 4*b2 + 8*b3` with `b_j * (1 - b_j) == 0` (`rate_slot ∈ [0, 15]`)
//! 4. `scope_nullifier == Sponge3(DOM_NULLIFIER, epoch_id, user_secret, domain_hash, [rate_slot, 0..0])`
//! 5. `channel_tag == Sponge3(DOM_CHANNEL, epoch_id, user_secret, device_secret, channel_binding)`
//! 6. The exact same `user_secret` and `device_secret` are enforced across all stages via
//!    row-to-row persistence constraints (`next.u_sec == local.u_sec`, `next.d_sec == local.d_sec`).
//!
//! Maximum constraint degree is **3** across all constraints (Poseidon2 S-box with 1 intermediate
//! register + preprocessed-gated degree-2 Merkle conditional swap).

use core::borrow::{Borrow, BorrowMut};
use core::mem::{MaybeUninit, size_of};

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_baby_bear::{BabyBear, GenericPoseidon2LinearLayersBabyBear};
use p3_field::{PrimeCharacteristicRing, PrimeField32, PrimeField64};
use p3_matrix::dense::RowMajorMatrix;
use p3_poseidon2_air::{
    Poseidon2Air, Poseidon2Cols, generate_trace_rows_for_perm, num_cols as poseidon2_num_cols,
};
use p3_uni_stark::SubAirBuilder;
use serde::{Deserialize, Serialize};

use crate::primitives::{
    DIGEST_ELEMS, DOM_CHANNEL, DOM_LEAF, DOM_MERKLE, DOM_NULLIFIER, Digest, DigestBytes,
    MAX_LOGINS_PER_EPOCH, MERKLE_DEPTH, POSEIDON2_HALF_FULL_ROUNDS, POSEIDON2_PARTIAL_ROUNDS,
    POSEIDON2_SBOX_DEGREE, POSEIDON2_SBOX_REGISTERS, POSEIDON2_WIDTH, RATE_SLOT_BITS, ZERO_DIGEST,
    canonical_poseidon2_air_constants, compute_channel_tag, compute_credential_leaf,
    compute_merkle_node, compute_scope_nullifier, poseidon2_permute,
};

/// Base trace height (`log2 = 7`, `128` rows).
///
/// With `HidingFriPcs` (`is_zk = 1`), Plonky3 automatically doubles the commitment domain to
/// `256` rows, providing generous hiding budget for 80+ FRI queries and >100-bit proven
/// zero-knowledge soundness while keeping proving time in tens of milliseconds.
pub const BASE_TRACE_LOG_HEIGHT: usize = 7;
pub const BASE_TRACE_HEIGHT: usize = 1 << BASE_TRACE_LOG_HEIGHT; // 128

/// Number of public BabyBear field elements exposed by `LegionPqAuthAir`.
pub const PUBLIC_VALUES_LEN: usize = 5 * DIGEST_ELEMS + 1; // 41

/// Concrete inner Poseidon2 AIR embedded in `LegionPqAuthAir`.
pub type InnerPoseidon2Air = Poseidon2Air<
    BabyBear,
    GenericPoseidon2LinearLayersBabyBear,
    POSEIDON2_WIDTH,
    POSEIDON2_SBOX_DEGREE,
    POSEIDON2_SBOX_REGISTERS,
    POSEIDON2_HALF_FULL_ROUNDS,
    POSEIDON2_PARTIAL_ROUNDS,
>;

/// Number of columns occupied by the embedded Poseidon2 permutation AIR.
pub const POSEIDON2_COLS: usize = poseidon2_num_cols::<
    POSEIDON2_WIDTH,
    POSEIDON2_SBOX_DEGREE,
    POSEIDON2_SBOX_REGISTERS,
    POSEIDON2_HALF_FULL_ROUNDS,
    POSEIDON2_PARTIAL_ROUNDS,
>();

/// Main execution trace row layout (`#[repr(C)]`, zero padding).
#[repr(C)]
pub struct AuthTraceRow<T> {
    /// Embedded Poseidon2 permutation columns (`0..POSEIDON2_COLS`).
    pub poseidon: Poseidon2Cols<
        T,
        POSEIDON2_WIDTH,
        POSEIDON2_SBOX_DEGREE,
        POSEIDON2_SBOX_REGISTERS,
        POSEIDON2_HALF_FULL_ROUNDS,
        POSEIDON2_PARTIAL_ROUNDS,
    >,
    /// Persistent `user_secret` enforced equal across all rows (`0..127`).
    pub u_sec: [T; DIGEST_ELEMS],
    /// Persistent `device_secret` enforced equal across all rows (`0..127`).
    pub d_sec: [T; DIGEST_ELEMS],
    /// Stage-local auxiliary 248-bit value (`attr_hash`, Merkle `sibling`, or carried `right`).
    pub aux: [T; DIGEST_ELEMS],
    /// Boolean direction bit for Merkle conditional swap (`dir_bit * (1 - dir_bit) == 0`).
    pub dir_bit: T,
    /// Binary decomposition bits of `rate_slot ∈ [0, 15]` (`b_j * (1 - b_j) == 0`).
    pub slot_bits: [T; RATE_SLOT_BITS],
}

/// Total number of columns in the main trace.
pub const NUM_AUTH_COLS: usize = size_of::<AuthTraceRow<u8>>();

impl<T> Borrow<AuthTraceRow<T>> for [T] {
    fn borrow(&self) -> &AuthTraceRow<T> {
        debug_assert_eq!(self.len(), NUM_AUTH_COLS);
        let (prefix, shorts, suffix) = unsafe { self.align_to::<AuthTraceRow<T>>() };
        debug_assert!(prefix.is_empty());
        debug_assert!(suffix.is_empty());
        debug_assert_eq!(shorts.len(), 1);
        &shorts[0]
    }
}

impl<T> BorrowMut<AuthTraceRow<T>> for [T] {
    fn borrow_mut(&mut self) -> &mut AuthTraceRow<T> {
        debug_assert_eq!(self.len(), NUM_AUTH_COLS);
        let (prefix, shorts, suffix) = unsafe { self.align_to_mut::<AuthTraceRow<T>>() };
        debug_assert!(prefix.is_empty());
        debug_assert!(suffix.is_empty());
        debug_assert_eq!(shorts.len(), 1);
        &mut shorts[0]
    }
}

/// Publicly committed preprocessed schedule row (`#[repr(C)]`, 12 columns).
///
/// The verifier independently generates and commits to this exact table via `setup_preprocessed`,
/// making it impossible for a malicious prover to skip Merkle levels, tamper with level tags,
/// or suppress public output checks.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct PreprocessedRow<T> {
    /// Transition `r -> r+1`: absorb `local.d_sec` into sponge rate.
    pub absorb_dsec: T,
    /// Transition `r -> r+1`: absorb `local.aux` into sponge rate.
    pub absorb_aux: T,
    /// Transition `r -> r+1`: Merkle conditional swap of `(local.poseidon_out, local.aux)` by `dir_bit`.
    pub merkle_a: T,
    /// Public Merkle level index (`0..20`) injected into `next.poseidon.inputs[9]` when `merkle_a == 1`.
    pub merkle_level: T,
    /// Row `r`: assert `local.poseidon_out[0..8] == public.epoch_root`.
    pub check_root: T,
    /// Row `r`: start nullifier sponge with `(u_sec, DOM_NULLIFIER, public.epoch_id)`.
    pub start_nullifier: T,
    /// Transition `r -> r+1`: absorb `public.domain_hash` into sponge rate.
    pub absorb_domain: T,
    /// Transition `r -> r+1`: absorb bit-decomposed `rate_slot` into sponge rate[0].
    pub absorb_slot: T,
    /// Row `r`: assert `local.poseidon_out[0..8] == public.scope_nullifier`.
    pub check_nullifier: T,
    /// Row `r`: start channel-binding sponge with `(u_sec, DOM_CHANNEL, public.epoch_id)`.
    pub start_channel: T,
    /// Transition `r -> r+1`: absorb `public.channel_binding` into sponge rate.
    pub absorb_channel: T,
    /// Row `r`: assert `local.poseidon_out[0..8] == public.channel_tag`.
    pub check_channel: T,
}

/// Number of preprocessed selector columns.
pub const NUM_PREPROCESSED_COLS: usize = size_of::<PreprocessedRow<u8>>();

impl<T> Borrow<PreprocessedRow<T>> for [T] {
    fn borrow(&self) -> &PreprocessedRow<T> {
        debug_assert_eq!(self.len(), NUM_PREPROCESSED_COLS);
        let (prefix, shorts, suffix) = unsafe { self.align_to::<PreprocessedRow<T>>() };
        debug_assert!(prefix.is_empty());
        debug_assert!(suffix.is_empty());
        debug_assert_eq!(shorts.len(), 1);
        &shorts[0]
    }
}

impl<T> BorrowMut<PreprocessedRow<T>> for [T] {
    fn borrow_mut(&mut self) -> &mut PreprocessedRow<T> {
        debug_assert_eq!(self.len(), NUM_PREPROCESSED_COLS);
        let (prefix, shorts, suffix) = unsafe { self.align_to_mut::<PreprocessedRow<T>>() };
        debug_assert!(prefix.is_empty());
        debug_assert!(suffix.is_empty());
        debug_assert_eq!(shorts.len(), 1);
        &mut shorts[0]
    }
}

/// Structured public inputs for an authentication proof.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthPublicInputs {
    pub epoch_root: DigestBytes,
    pub scope_nullifier: DigestBytes,
    pub channel_tag: DigestBytes,
    pub domain_hash: DigestBytes,
    pub channel_binding: DigestBytes,
    pub epoch_id: u32,
}

impl AuthPublicInputs {
    /// Flatten into the 41 BabyBear field elements expected by `LegionPqAuthAir`.
    /// Rejects non-canonical field limbs (`>= BabyBear::ORDER_U32`), including `epoch_id`,
    /// preventing modular wraparound collisions (`epoch_id` vs `epoch_id + p`).
    pub fn to_field_vec(&self) -> Option<Vec<BabyBear>> {
        if self.epoch_id >= BabyBear::ORDER_U32 {
            return None;
        }
        let mut pis = Vec::with_capacity(PUBLIC_VALUES_LEN);
        pis.extend_from_slice(&self.epoch_root.to_digest()?);
        pis.extend_from_slice(&self.scope_nullifier.to_digest()?);
        pis.extend_from_slice(&self.channel_tag.to_digest()?);
        pis.extend_from_slice(&self.domain_hash.to_digest()?);
        pis.extend_from_slice(&self.channel_binding.to_digest()?);
        pis.push(BabyBear::new(self.epoch_id));
        Some(pis)
    }
}

/// Private witness supplied exclusively to the client-side STARK prover.
///
/// Automatically volatile-zeroizes all secret limbs (`user_secret`, `device_secret`,
/// `attr_hash`, `merkle_path`, `leaf_index`, `rate_slot`) on drop.
#[derive(Clone)]
pub struct AuthWitness {
    pub user_secret: Digest,
    pub device_secret: Digest,
    pub attr_hash: Digest,
    pub merkle_path: [Digest; MERKLE_DEPTH],
    pub leaf_index: u32,
    pub domain_hash: Digest,
    pub channel_binding: Digest,
    pub epoch_id: u32,
    pub rate_slot: u32,
}

impl core::fmt::Debug for AuthWitness {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("AuthWitness([REDACTED])")
    }
}

impl Drop for AuthWitness {
    fn drop(&mut self) {
        for elem in &mut self.user_secret {
            unsafe { core::ptr::write_volatile(elem, BabyBear::ZERO) };
        }
        for elem in &mut self.device_secret {
            unsafe { core::ptr::write_volatile(elem, BabyBear::ZERO) };
        }
        for elem in &mut self.attr_hash {
            unsafe { core::ptr::write_volatile(elem, BabyBear::ZERO) };
        }
        for sib in &mut self.merkle_path {
            for elem in sib {
                unsafe { core::ptr::write_volatile(elem, BabyBear::ZERO) };
            }
        }
        unsafe {
            core::ptr::write_volatile(&mut self.leaf_index, 0);
            core::ptr::write_volatile(&mut self.rate_slot, 0);
        }
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    }
}

impl AuthWitness {
    /// Compute the exact deterministic public inputs matching this witness.
    pub fn compute_public_inputs(&self) -> AuthPublicInputs {
        assert!(
            self.rate_slot < MAX_LOGINS_PER_EPOCH,
            "rate_slot out of range"
        );
        assert!(
            self.leaf_index < (1u32 << MERKLE_DEPTH),
            "leaf_index out of range"
        );

        let leaf = compute_credential_leaf(&self.user_secret, &self.device_secret, &self.attr_hash);
        let mut cur = leaf;
        for level in 0..MERKLE_DEPTH {
            let dir = (self.leaf_index >> level) & 1;
            let sib = self.merkle_path[level];
            cur = if dir == 0 {
                compute_merkle_node(level as u32, &cur, &sib)
            } else {
                compute_merkle_node(level as u32, &sib, &cur)
            };
        }

        let scope_nullifier = compute_scope_nullifier(
            &self.user_secret,
            &self.domain_hash,
            self.epoch_id,
            self.rate_slot,
        );
        let channel_tag = compute_channel_tag(
            &self.user_secret,
            &self.device_secret,
            self.epoch_id,
            &self.channel_binding,
        );

        AuthPublicInputs {
            epoch_root: DigestBytes::from_digest(&cur),
            scope_nullifier: DigestBytes::from_digest(&scope_nullifier),
            channel_tag: DigestBytes::from_digest(&channel_tag),
            domain_hash: DigestBytes::from_digest(&self.domain_hash),
            channel_binding: DigestBytes::from_digest(&self.channel_binding),
            epoch_id: self.epoch_id,
        }
    }
}

/// Build the deterministic preprocessed schedule matrix (`128 × 12`).
pub fn build_preprocessed_trace<F: PrimeField64>() -> RowMajorMatrix<F> {
    let mut values = F::zero_vec(BASE_TRACE_HEIGHT * NUM_PREPROCESSED_COLS);
    let (prefix, rows, suffix) = unsafe { values.align_to_mut::<PreprocessedRow<F>>() };
    assert!(prefix.is_empty() && suffix.is_empty() && rows.len() == BASE_TRACE_HEIGHT);

    // Row 0 -> 1: absorb device_secret
    rows[0].absorb_dsec = F::ONE;
    // Row 1 -> 2: absorb attr_hash (in aux)
    rows[1].absorb_aux = F::ONE;

    // Merkle path: 20 levels across rows 2..=42
    for level in 0..MERKLE_DEPTH {
        let r_swap = 2 + 2 * level;
        let r_absorb = 3 + 2 * level;
        rows[r_swap].merkle_a = F::ONE;
        rows[r_swap].merkle_level = F::from_usize(level);
        rows[r_absorb].absorb_aux = F::ONE;
    }

    // Row 42: assert computed Merkle root == public epoch_root
    let root_row = 2 + 2 * MERKLE_DEPTH; // 42
    rows[root_row].check_root = F::ONE;

    // Rows 43..=45: scoped rate-limited nullifier
    rows[43].start_nullifier = F::ONE;
    rows[43].absorb_domain = F::ONE;
    rows[44].absorb_slot = F::ONE;
    rows[45].check_nullifier = F::ONE;

    // Rows 46..=48: TLS channel-binding tag
    rows[46].start_channel = F::ONE;
    rows[46].absorb_dsec = F::ONE;
    rows[47].absorb_channel = F::ONE;
    rows[48].check_channel = F::ONE;

    // Rows 49..127 remain all-zero (padding rows; Poseidon2 still constrained).
    RowMajorMatrix::new(values, NUM_PREPROCESSED_COLS)
}

/// Helper to fill a single row's Poseidon2 witness columns from its 16-element input.
#[inline]
fn fill_poseidon_row(
    row: &mut AuthTraceRow<BabyBear>,
    input: [BabyBear; POSEIDON2_WIDTH],
    constants: &p3_poseidon2_air::RoundConstants<
        BabyBear,
        POSEIDON2_WIDTH,
        POSEIDON2_HALF_FULL_ROUNDS,
        POSEIDON2_PARTIAL_ROUNDS,
    >,
) -> [BabyBear; POSEIDON2_WIDTH] {
    // SAFETY: `Poseidon2Cols<BabyBear, ...>` and `Poseidon2Cols<MaybeUninit<BabyBear>, ...>`
    // have identical `#[repr(C)]` layout, and `generate_trace_rows_for_perm` initializes every field.
    let uninit_ptr = (&mut row.poseidon as *mut _)
        as *mut Poseidon2Cols<
            MaybeUninit<BabyBear>,
            POSEIDON2_WIDTH,
            POSEIDON2_SBOX_DEGREE,
            POSEIDON2_SBOX_REGISTERS,
            POSEIDON2_HALF_FULL_ROUNDS,
            POSEIDON2_PARTIAL_ROUNDS,
        >;
    unsafe {
        generate_trace_rows_for_perm::<
            BabyBear,
            GenericPoseidon2LinearLayersBabyBear,
            POSEIDON2_WIDTH,
            POSEIDON2_SBOX_DEGREE,
            POSEIDON2_SBOX_REGISTERS,
            POSEIDON2_HALF_FULL_ROUNDS,
            POSEIDON2_PARTIAL_ROUNDS,
        >(&mut *uninit_ptr, input, constants);
    }
    let out = row.poseidon.ending_full_rounds[POSEIDON2_HALF_FULL_ROUNDS - 1].post;
    debug_assert_eq!(out, poseidon2_permute(input));
    out
}

/// Generate the complete `128 × NUM_AUTH_COLS` execution trace for `LegionPqAuthAir`.
pub fn generate_auth_trace(witness: &AuthWitness) -> RowMajorMatrix<BabyBear> {
    assert!(
        witness.rate_slot < MAX_LOGINS_PER_EPOCH,
        "rate_slot must be < {MAX_LOGINS_PER_EPOCH}"
    );
    assert!(
        witness.leaf_index < (1u32 << MERKLE_DEPTH),
        "leaf_index must be < 2^{MERKLE_DEPTH}"
    );

    let constants = canonical_poseidon2_air_constants();
    let mut values = BabyBear::zero_vec(BASE_TRACE_HEIGHT * NUM_AUTH_COLS);
    let (prefix, rows, suffix) = unsafe { values.align_to_mut::<AuthTraceRow<BabyBear>>() };
    assert!(prefix.is_empty() && suffix.is_empty() && rows.len() == BASE_TRACE_HEIGHT);

    // Populate persistent secret columns across ALL rows.
    for row in rows.iter_mut() {
        row.u_sec = witness.user_secret;
        row.d_sec = witness.device_secret;
    }

    // --- Stage 1: Credential Leaf (Rows 0..=2) ---
    let mut in0 = [BabyBear::ZERO; POSEIDON2_WIDTH];
    in0[..DIGEST_ELEMS].copy_from_slice(&witness.user_secret);
    in0[DIGEST_ELEMS] = BabyBear::from_u32(DOM_LEAF);
    let out0 = fill_poseidon_row(&mut rows[0], in0, &constants);

    let mut in1 = out0;
    for i in 0..DIGEST_ELEMS {
        in1[i] += witness.device_secret[i];
    }
    rows[1].aux = witness.attr_hash;
    let out1 = fill_poseidon_row(&mut rows[1], in1, &constants);

    let mut in2 = out1;
    for i in 0..DIGEST_ELEMS {
        in2[i] += witness.attr_hash[i];
    }
    let mut current_state = fill_poseidon_row(&mut rows[2], in2, &constants);

    // --- Stage 2: Depth-20 Merkle Membership (Rows 2..=42) ---
    for level in 0..MERKLE_DEPTH {
        let r_swap = 2 + 2 * level;
        let r_absorb = 3 + 2 * level;
        let r_parent = 4 + 2 * level;

        let dir = (witness.leaf_index >> level) & 1;
        let sibling = witness.merkle_path[level];
        rows[r_swap].aux = sibling;
        rows[r_swap].dir_bit = BabyBear::from_u32(dir);

        let mut cur_digest = ZERO_DIGEST;
        cur_digest.copy_from_slice(&current_state[..DIGEST_ELEMS]);

        let (left, right) = if dir == 0 {
            (cur_digest, sibling)
        } else {
            (sibling, cur_digest)
        };

        let mut in_a = [BabyBear::ZERO; POSEIDON2_WIDTH];
        in_a[..DIGEST_ELEMS].copy_from_slice(&left);
        in_a[DIGEST_ELEMS] = BabyBear::from_u32(DOM_MERKLE);
        in_a[DIGEST_ELEMS + 1] = BabyBear::from_usize(level);
        rows[r_absorb].aux = right;
        let out_a = fill_poseidon_row(&mut rows[r_absorb], in_a, &constants);

        let mut in_b = out_a;
        for i in 0..DIGEST_ELEMS {
            in_b[i] += right[i];
        }
        current_state = fill_poseidon_row(&mut rows[r_parent], in_b, &constants);
    }

    // --- Stage 3: Scoped Rate-Limited Nullifier (Rows 43..=45) ---
    let mut in43 = [BabyBear::ZERO; POSEIDON2_WIDTH];
    in43[..DIGEST_ELEMS].copy_from_slice(&witness.user_secret);
    in43[DIGEST_ELEMS] = BabyBear::from_u32(DOM_NULLIFIER);
    in43[DIGEST_ELEMS + 1] = BabyBear::from_u32(witness.epoch_id);
    let out43 = fill_poseidon_row(&mut rows[43], in43, &constants);

    let mut in44 = out43;
    for i in 0..DIGEST_ELEMS {
        in44[i] += witness.domain_hash[i];
    }
    for bit_idx in 0..RATE_SLOT_BITS {
        rows[44].slot_bits[bit_idx] = BabyBear::from_u32((witness.rate_slot >> bit_idx) & 1);
    }
    let out44 = fill_poseidon_row(&mut rows[44], in44, &constants);

    let mut in45 = out44;
    in45[0] += BabyBear::from_u32(witness.rate_slot);
    let _out45 = fill_poseidon_row(&mut rows[45], in45, &constants);

    // --- Stage 4: TLS Channel-Binding Tag (Rows 46..=48) ---
    let mut in46 = [BabyBear::ZERO; POSEIDON2_WIDTH];
    in46[..DIGEST_ELEMS].copy_from_slice(&witness.user_secret);
    in46[DIGEST_ELEMS] = BabyBear::from_u32(DOM_CHANNEL);
    in46[DIGEST_ELEMS + 1] = BabyBear::from_u32(witness.epoch_id);
    let out46 = fill_poseidon_row(&mut rows[46], in46, &constants);

    let mut in47 = out46;
    for i in 0..DIGEST_ELEMS {
        in47[i] += witness.device_secret[i];
    }
    let out47 = fill_poseidon_row(&mut rows[47], in47, &constants);

    let mut in48 = out47;
    for i in 0..DIGEST_ELEMS {
        in48[i] += witness.channel_binding[i];
    }
    let _out48 = fill_poseidon_row(&mut rows[48], in48, &constants);

    // --- Padding Rows (49..128): valid zero-input Poseidon2 permutations ---
    let zero_in = [BabyBear::ZERO; POSEIDON2_WIDTH];
    for row in &mut rows[49..BASE_TRACE_HEIGHT] {
        let _ = fill_poseidon_row(row, zero_in, &constants);
    }

    RowMajorMatrix::new(values, NUM_AUTH_COLS)
}

/// The complete Legion-PQ STARK AIR.
#[derive(Clone)]
pub struct LegionPqAuthAir {
    poseidon2: InnerPoseidon2Air,
}

impl LegionPqAuthAir {
    pub fn new() -> Self {
        Self {
            poseidon2: InnerPoseidon2Air::new(canonical_poseidon2_air_constants()),
        }
    }
}

impl Default for LegionPqAuthAir {
    fn default() -> Self {
        Self::new()
    }
}

impl BaseAir<BabyBear> for LegionPqAuthAir {
    fn width(&self) -> usize {
        NUM_AUTH_COLS
    }

    fn preprocessed_width(&self) -> usize {
        NUM_PREPROCESSED_COLS
    }

    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<BabyBear>> {
        Some(build_preprocessed_trace::<BabyBear>())
    }

    fn preprocessed_next_row_columns(&self) -> Vec<usize> {
        vec![]
    }

    fn num_public_values(&self) -> usize {
        PUBLIC_VALUES_LEN
    }

    fn max_constraint_degree(&self) -> Option<usize> {
        Some(3)
    }
}

impl<AB: AirBuilder<F = BabyBear>> Air<AB> for LegionPqAuthAir {
    fn eval(&self, builder: &mut AB) {
        // 1. Enforce audited Poseidon2-16 permutation constraints on every row.
        {
            let mut sub_builder =
                SubAirBuilder::<AB, InnerPoseidon2Air, AB::Var>::new(builder, 0..POSEIDON2_COLS);
            self.poseidon2.eval(&mut sub_builder);
        }

        let main = builder.main();
        let local: &AuthTraceRow<AB::Var> = main.current_slice().borrow();
        let next: &AuthTraceRow<AB::Var> = main.next_slice().borrow();
        let prep: PreprocessedRow<AB::Var> = *builder.preprocessed().current_slice().borrow();

        // Copy public inputs into fixed arrays so we don't hold an immutable borrow on `builder`.
        let pis = builder.public_values();
        let pub_epoch_root: [AB::Expr; DIGEST_ELEMS] = core::array::from_fn(|i| pis[i].into());
        let pub_nullifier: [AB::Expr; DIGEST_ELEMS] =
            core::array::from_fn(|i| pis[DIGEST_ELEMS + i].into());
        let pub_channel_tag: [AB::Expr; DIGEST_ELEMS] =
            core::array::from_fn(|i| pis[2 * DIGEST_ELEMS + i].into());
        let pub_domain_hash: [AB::Expr; DIGEST_ELEMS] =
            core::array::from_fn(|i| pis[3 * DIGEST_ELEMS + i].into());
        let pub_channel_binding: [AB::Expr; DIGEST_ELEMS] =
            core::array::from_fn(|i| pis[4 * DIGEST_ELEMS + i].into());
        let pub_epoch_id: AB::Expr = pis[5 * DIGEST_ELEMS].into();

        let local_out = &local.poseidon.ending_full_rounds[POSEIDON2_HALF_FULL_ROUNDS - 1].post;

        // 2. Unconditional boolean constraints (degree 2):
        //    dir_bit ∈ {0, 1} and slot_bits[j] ∈ {0, 1}.
        builder.assert_bool(local.dir_bit);
        for j in 0..RATE_SLOT_BITS {
            builder.assert_bool(local.slot_bits[j]);
        }

        // 3. Global secret persistence (degree 2):
        //    Guarantees the exact same `(user_secret, device_secret)` is used in leaf,
        //    nullifier, and channel-binding stages.
        {
            let mut when_trans = builder.when_transition();
            for i in 0..DIGEST_ELEMS {
                when_trans.assert_eq(next.u_sec[i], local.u_sec[i]);
                when_trans.assert_eq(next.d_sec[i], local.d_sec[i]);
            }
        }

        // 4. First row boundary: Leaf Sponge initialization (degree 2).
        {
            let mut first = builder.when_first_row();
            for i in 0..DIGEST_ELEMS {
                first.assert_eq(local.poseidon.inputs[i], local.u_sec[i]);
            }
            first.assert_eq(
                local.poseidon.inputs[DIGEST_ELEMS],
                AB::Expr::from_u32(DOM_LEAF),
            );
            for i in (DIGEST_ELEMS + 1)..POSEIDON2_WIDTH {
                first.assert_zero(local.poseidon.inputs[i]);
            }
        }

        // 5. Sponge absorb `d_sec` (Rows 0->1 and 46->47, degree 2).
        {
            let mut when = builder.when(prep.absorb_dsec);
            for i in 0..DIGEST_ELEMS {
                when.assert_eq(next.poseidon.inputs[i], local_out[i] + local.d_sec[i]);
            }
            for i in DIGEST_ELEMS..POSEIDON2_WIDTH {
                when.assert_eq(next.poseidon.inputs[i], local_out[i]);
            }
        }

        // 6. Sponge absorb `aux` (Row 1->2 for attr_hash; Rows 3+2l -> 4+2l for Merkle right child, degree 2).
        {
            let mut when = builder.when(prep.absorb_aux);
            for i in 0..DIGEST_ELEMS {
                when.assert_eq(next.poseidon.inputs[i], local_out[i] + local.aux[i]);
            }
            for i in DIGEST_ELEMS..POSEIDON2_WIDTH {
                when.assert_eq(next.poseidon.inputs[i], local_out[i]);
            }
        }

        // 7. Merkle conditional swap & level-tagged capacity init (Rows 2+2l -> 3+2l, degree 3).
        {
            let mut when = builder.when(prep.merkle_a);
            let bit: AB::Expr = local.dir_bit.into();
            for i in 0..DIGEST_ELEMS {
                let cur: AB::Expr = local_out[i].into();
                let sib: AB::Expr = local.aux[i].into();
                // left = cur + bit * (sib - cur)
                let left = cur.clone() + bit.clone() * (sib.clone() - cur.clone());
                // right = sib + bit * (cur - sib)
                let right = sib.clone() + bit.clone() * (cur - sib);

                when.assert_eq(next.poseidon.inputs[i], left);
                when.assert_eq(next.aux[i], right);
            }
            when.assert_eq(
                next.poseidon.inputs[DIGEST_ELEMS],
                AB::Expr::from_u32(DOM_MERKLE),
            );
            when.assert_eq(next.poseidon.inputs[DIGEST_ELEMS + 1], prep.merkle_level);
            for i in (DIGEST_ELEMS + 2)..POSEIDON2_WIDTH {
                when.assert_zero(next.poseidon.inputs[i]);
            }
        }

        // 8. Public Epoch Root verification (Row 42, degree 2).
        {
            let mut when = builder.when(prep.check_root);
            for i in 0..DIGEST_ELEMS {
                when.assert_eq(local_out[i], pub_epoch_root[i].clone());
            }
        }

        // 9. Scoped Nullifier stage (Rows 43..=45, degree 2).
        {
            let mut when = builder.when(prep.start_nullifier);
            for i in 0..DIGEST_ELEMS {
                when.assert_eq(local.poseidon.inputs[i], local.u_sec[i]);
            }
            when.assert_eq(
                local.poseidon.inputs[DIGEST_ELEMS],
                AB::Expr::from_u32(DOM_NULLIFIER),
            );
            when.assert_eq(local.poseidon.inputs[DIGEST_ELEMS + 1], pub_epoch_id.clone());
            for i in (DIGEST_ELEMS + 2)..POSEIDON2_WIDTH {
                when.assert_zero(local.poseidon.inputs[i]);
            }
        }
        {
            let mut when = builder.when(prep.absorb_domain);
            for i in 0..DIGEST_ELEMS {
                when.assert_eq(
                    next.poseidon.inputs[i],
                    local_out[i] + pub_domain_hash[i].clone(),
                );
            }
            for i in DIGEST_ELEMS..POSEIDON2_WIDTH {
                when.assert_eq(next.poseidon.inputs[i], local_out[i]);
            }
        }
        {
            let mut when = builder.when(prep.absorb_slot);
            // Reconstruct rate_slot = b0 + 2*b1 + 4*b2 + 8*b3 (linear, bits already constrained boolean).
            let mut rate_slot = AB::Expr::ZERO;
            for j in 0..RATE_SLOT_BITS {
                let weight = AB::Expr::from_u32(1u32 << j);
                let bit: AB::Expr = local.slot_bits[j].into();
                rate_slot += weight * bit;
            }
            when.assert_eq(next.poseidon.inputs[0], local_out[0] + rate_slot);
            for i in 1..POSEIDON2_WIDTH {
                when.assert_eq(next.poseidon.inputs[i], local_out[i]);
            }
        }
        {
            let mut when = builder.when(prep.check_nullifier);
            for i in 0..DIGEST_ELEMS {
                when.assert_eq(local_out[i], pub_nullifier[i].clone());
            }
        }

        // 10. TLS Channel-Binding Tag stage (Rows 46..=48, degree 2).
        {
            let mut when = builder.when(prep.start_channel);
            for i in 0..DIGEST_ELEMS {
                when.assert_eq(local.poseidon.inputs[i], local.u_sec[i]);
            }
            when.assert_eq(
                local.poseidon.inputs[DIGEST_ELEMS],
                AB::Expr::from_u32(DOM_CHANNEL),
            );
            when.assert_eq(local.poseidon.inputs[DIGEST_ELEMS + 1], pub_epoch_id);
            for i in (DIGEST_ELEMS + 2)..POSEIDON2_WIDTH {
                when.assert_zero(local.poseidon.inputs[i]);
            }
        }
        {
            let mut when = builder.when(prep.absorb_channel);
            for i in 0..DIGEST_ELEMS {
                when.assert_eq(
                    next.poseidon.inputs[i],
                    local_out[i] + pub_channel_binding[i].clone(),
                );
            }
            for i in DIGEST_ELEMS..POSEIDON2_WIDTH {
                when.assert_eq(next.poseidon.inputs[i], local_out[i]);
            }
        }
        {
            let mut when = builder.when(prep.check_channel);
            for i in 0..DIGEST_ELEMS {
                when.assert_eq(local_out[i], pub_channel_tag[i].clone());
            }
        }
    }
}
