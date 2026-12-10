//! Hash-only, statistically zero-knowledge post-quantum STARK prover & verifier
//! built on Plonky3 v0.8.0 (`HidingFriPcs` + `MerkleTreeHidingMmcs` + Keccak-256 + BabyBear EF5).
//!
//! # Security Design
//! - **Zero-Knowledge (Hiding):**
//!   - Every FRI Merkle leaf is salted with `SALT_ELEMS = 8` BabyBear elements (248 bits of
//!     OS-seeded CSPRNG entropy) per ePrint 2016/116.
//!   - Every committed polynomial is masked via `HidingFriPcs` with `Challenge::DIMENSION = 5`
//!     uniform OS-seeded random codewords per ePrint 2024/1037 §4.2.
//! - **Post-Quantum Soundness:**
//!   - Outer PCS commitments and Fiat-Shamir transcript use **Keccak-256 / Keccak-f[1600]**
//!     (NIST SHA-3 family, 256-bit digests, 128-bit collision resistance).
//!   - Challenge field is `BinomialExtensionField<BabyBear, 5>` (155-bit field), avoiding the
//!     field-size soundness cap of smaller extensions.
//!   - Exact proven (ePrint 2024/1553 + 2026/2056) and conjectured (ePrint 2025/2010) security
//!     bits are computed programmatically via `p3-uni-stark`'s `StarkSecurityParams`.

use p3_baby_bear::BabyBear;
use p3_challenger::{HashChallenger, SerializingChallenger32};
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2DitParallel;
use p3_field::coset::TwoAdicMultiplicativeCoset;
use p3_field::extension::BinomialExtensionField;
use p3_field::PrimeCharacteristicRing;
use p3_fri::{FriParameters, HidingFriPcs};
use p3_keccak::{Keccak256Hash, KeccakF};
use p3_merkle_tree::MerkleTreeHidingMmcs;
use p3_symmetric::{CompressionFunctionFromHasher, PaddingFreeSponge, SerializingHasher};
use p3_uni_stark::{
    AirLayout, ConjecturedSecurity, GrindingSites, OpeningShape, PreprocessedProverData,
    PreprocessedVerifierKey, Proof, ProvenSecurity, StarkConfig, StarkGenericConfig,
    StarkSecurityParams, prove_with_preprocessed, setup_preprocessed, verify_with_preprocessed,
};
use rand::SeedableRng;
use rand::rngs::{StdRng, SysRng};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::air::{
    AuthPublicInputs, AuthWitness, BASE_TRACE_LOG_HEIGHT, LegionPqAuthAir, generate_auth_trace,
};

/// Base field: 31-bit BabyBear (`2^31 - 2^27 + 1`).
pub type Val = BabyBear;

/// Extension challenge field: degree-5 extension over BabyBear (155-bit field).
pub type Challenge = BinomialExtensionField<Val, 5>;

/// Number of base-field elements per challenge (used for `HidingFriPcs` masking).
pub const CHALLENGE_EXT_DEGREE: usize = 5;

/// Per-leaf salt elements in `MerkleTreeHidingMmcs` (8 * 31 = 248 bits of OS entropy).
pub const MMCS_SALT_ELEMS: usize = 8;

/// FRI blowup factor (`2^4 = 16`, rate `rho = 1/16`).
/// Gives 2.0 proven Johnson list-decoding bits per query (ePrint 2024/1553 + 2026/2056).
pub const FRI_LOG_BLOWUP: usize = 4;

/// Number of FRI queries.
/// Budget check for `HidingFriPcs`: `2 * (44 + 5 * 2) = 108 <= 128` (base trace height).
/// Achieves >= 100 bits PROVEN list-decoding soundness and 128 bits CONJECTURED soundness.
pub const FRI_NUM_QUERIES: usize = 44;

/// Merkle cap height (`2^5 = 32` cap nodes) to prune upper Merkle authentication paths across queries.
pub const MMCS_CAP_HEIGHT: usize = 5;

/// Log2 FRI folding arity (`2^2 = 4`-ary folding halves commit-phase round openings).
pub const FRI_MAX_LOG_ARITY: usize = 2;

/// Log2 final FRI polynomial length.
pub const FRI_LOG_FINAL_POLY_LEN: usize = 2;

/// Grinding bits before sampling FRI queries (adds 16 bits of soundness in a few milliseconds).
pub const FRI_QUERY_POW_BITS: usize = 16;

type ByteHash = Keccak256Hash;
type U64Hash = PaddingFreeSponge<KeccakF, 25, 17, 4>;
type FieldHash = SerializingHasher<U64Hash>;
type Compress = CompressionFunctionFromHasher<U64Hash, 2, 4>;

pub type ZkValHidingMmcs = MerkleTreeHidingMmcs<
    [Val; p3_keccak::VECTOR_LEN],
    [u64; p3_keccak::VECTOR_LEN],
    FieldHash,
    Compress,
    StdRng,
    2,
    4,
    MMCS_SALT_ELEMS,
>;
pub type ZkChallengeHidingMmcs = ExtensionMmcs<Val, Challenge, ZkValHidingMmcs>;
pub type Dft = Radix2DitParallel<Val>;
pub type ZkHidingPcs = HidingFriPcs<Val, Dft, ZkValHidingMmcs, ZkChallengeHidingMmcs, StdRng>;
pub type ZkChallenger = SerializingChallenger32<Val, HashChallenger<u8, ByteHash, 32>>;
pub type LegionStarkConfig = StarkConfig<ZkHidingPcs, Challenge, ZkChallenger>;
pub type LegionStarkProof = Proof<LegionStarkConfig>;

/// Hard O(1) wire-size ceiling (`256 KiB`) enforced BEFORE deserializing untrusted STARK proofs,
/// preventing pre-authentication memory-exhaustion DoS attacks.
pub const MAX_PROOF_BYTES: usize = 256 * 1024;

/// Errors produced during STARK setup, proving, serialization, or verification.
#[derive(Debug, Error)]
pub enum StarkError {
    #[error("OS CSPRNG failure: {0}")]
    Rng(String),
    #[error("preprocessed setup failed: {0}")]
    Setup(String),
    #[error("STARK proof generation failed: {0}")]
    Proving(String),
    #[error("STARK proof verification failed: {0}")]
    Verification(String),
    #[error("invalid public inputs (non-canonical BabyBear limb)")]
    InvalidPublicInputs,
    #[error("proof size {0} bytes exceeds DoS limit {MAX_PROOF_BYTES} bytes")]
    ProofTooLarge(usize),
    #[error("serialization error: {0}")]
    Serialization(String),
}

/// Complete serialized zero-knowledge authentication proof bundle sent from client to verifier.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AuthProofBundle {
    pub public_inputs: AuthPublicInputs,
    /// Postcard-serialized Plonky3 Hiding-FRI STARK proof.
    pub stark_proof_bytes: Vec<u8>,
}

/// Quantitative soundness & zero-knowledge security report computed directly from `p3-security`.
#[derive(Clone, Debug)]
pub struct SecurityReport {
    pub proven_unique_decoding_bits: usize,
    pub proven_list_decoding_bits: usize,
    pub conjectured_bits: usize,
    pub num_constraints: usize,
    pub max_constraint_degree: usize,
    pub trace_width: usize,
    pub preprocessed_width: usize,
    pub base_trace_height: usize,
    pub zk_domain_height: usize,
    pub hiding_salt_bits: usize,
    pub challenge_field_bits: usize,
}

/// Fixed canonical seed used EXCLUSIVELY for committing the 100%-public deterministic
/// preprocessed selector schedule (`build_preprocessed_trace`), ensuring every prover and
/// verifier machine independently derives the exact same `PreprocessedVerifierKey` commitment
/// with zero network coordination, while `prove()` uses fresh `SysRng` OS entropy per proof.
const PUBLIC_PREPROCESSED_COMMIT_SEED_A: [u8; 32] = *b"LEGION-PQ-PUBLIC-PREPROC-MMCS-V1";
const PUBLIC_PREPROCESSED_COMMIT_SEED_B: [u8; 32] = *b"LEGION-PQ-PUBLIC-PREPROC-PCS--V1";

fn make_stark_config_with_rngs(rng_mmcs: StdRng, rng_pcs: StdRng) -> LegionStarkConfig {
    let byte_hash = ByteHash {};
    let u64_hash = U64Hash::new(KeccakF {});
    let field_hash = FieldHash::new(u64_hash);
    let compress = Compress::new(u64_hash);

    let val_mmcs = ZkValHidingMmcs::new(field_hash, compress, MMCS_CAP_HEIGHT, rng_mmcs);
    let challenge_mmcs = ZkChallengeHidingMmcs::new(val_mmcs.clone());
    let dft = Dft::default();

    let fri_params = FriParameters {
        log_blowup: FRI_LOG_BLOWUP,
        log_final_poly_len: FRI_LOG_FINAL_POLY_LEN,
        max_log_arity: FRI_MAX_LOG_ARITY,
        num_queries: FRI_NUM_QUERIES,
        batch_proof_of_work_bits: 0,
        commit_proof_of_work_bits: 0,
        query_proof_of_work_bits: FRI_QUERY_POW_BITS,
        mmcs: challenge_mmcs,
    };

    let pcs = ZkHidingPcs::new(dft, val_mmcs, fri_params, CHALLENGE_EXT_DEGREE, rng_pcs);
    let challenger = ZkChallenger::from_hasher(vec![], byte_hash);
    LegionStarkConfig::new(pcs, challenger)
}

/// Build a fresh OS-seeded `LegionStarkConfig` for proving or verification.
///
/// Every prover call gets a fresh OS CSPRNG seed so hiding masks and leaf salts are never reused.
pub fn make_stark_config() -> Result<LegionStarkConfig, StarkError> {
    let rng_mmcs = StdRng::try_from_rng(&mut SysRng)
        .map_err(|e| StarkError::Rng(format!("mmcs rng: {e}")))?;
    let rng_pcs = StdRng::try_from_rng(&mut SysRng)
        .map_err(|e| StarkError::Rng(format!("pcs rng: {e}")))?;
    Ok(make_stark_config_with_rngs(rng_mmcs, rng_pcs))
}

/// Reusable transparent setup keys (deterministic commitment to the public preprocessed schedule).
///
/// There is **NO trusted setup** and **NO toxic waste**: anyone can independently call
/// `LegionStarkSystem::setup()` and obtain the exact same `PreprocessedVerifierKey`.
pub struct LegionStarkSystem {
    air: LegionPqAuthAir,
    prover_data: PreprocessedProverData<LegionStarkConfig>,
    verifier_key: PreprocessedVerifierKey<LegionStarkConfig>,
}

impl LegionStarkSystem {
    /// Perform deterministic transparent preprocessing setup (takes ~4 milliseconds).
    ///
    /// Uses a canonical fixed seed exclusively for the public preprocessed schedule commitment so
    /// any client and server on different machines derive the exact same `PreprocessedVerifierKey`
    /// bit-for-bit without network transfer.
    pub fn setup() -> Result<Self, StarkError> {
        let air = LegionPqAuthAir::new();
        let setup_config = make_stark_config_with_rngs(
            StdRng::from_seed(PUBLIC_PREPROCESSED_COMMIT_SEED_A),
            StdRng::from_seed(PUBLIC_PREPROCESSED_COMMIT_SEED_B),
        );
        let (prover_data, verifier_key) =
            setup_preprocessed::<LegionStarkConfig, _>(&setup_config, &air, BASE_TRACE_LOG_HEIGHT)
                .map_err(|e| StarkError::Setup(format!("{e:?}")))?
                .ok_or_else(|| StarkError::Setup("missing preprocessed trace".into()))?;

        Ok(Self {
            air,
            prover_data,
            verifier_key,
        })
    }

    /// Generate a fresh, statistically zero-knowledge, hash-only post-quantum STARK proof.
    pub fn prove(&self, witness: &AuthWitness) -> Result<AuthProofBundle, StarkError> {
        let public_inputs = witness.compute_public_inputs();
        let pis = public_inputs
            .to_field_vec()
            .ok_or(StarkError::InvalidPublicInputs)?;
        let trace = generate_auth_trace(witness);

        // Fresh OS-seeded config ensures single-use hiding masks per proof.
        let config = make_stark_config()?;
        let proof = prove_with_preprocessed(
            &config,
            &self.air,
            trace,
            &pis,
            Some(&self.prover_data),
        )
        .map_err(|e| StarkError::Proving(format!("{e:?}")))?;

        let stark_proof_bytes = postcard::to_allocvec(&proof)
            .map_err(|e| StarkError::Serialization(e.to_string()))?;

        Ok(AuthProofBundle {
            public_inputs,
            stark_proof_bytes,
        })
    }

    /// Verify a zero-knowledge STARK proof against its claimed public inputs.
    pub fn verify(&self, bundle: &AuthProofBundle) -> Result<(), StarkError> {
        if bundle.stark_proof_bytes.len() > MAX_PROOF_BYTES {
            return Err(StarkError::ProofTooLarge(bundle.stark_proof_bytes.len()));
        }
        let pis = bundle
            .public_inputs
            .to_field_vec()
            .ok_or(StarkError::InvalidPublicInputs)?;
        let proof: LegionStarkProof = postcard::from_bytes(&bundle.stark_proof_bytes)
            .map_err(|e| StarkError::Serialization(e.to_string()))?;

        let config = make_stark_config()?;
        verify_with_preprocessed(
            &config,
            &self.air,
            &proof,
            &pis,
            Some(&self.verifier_key),
        )
        .map_err(|e| StarkError::Verification(format!("{e:?}")))
    }

    /// Compute formal proven & conjectured security bounds via Plonky3's `p3-security`.
    pub fn security_report(&self) -> Result<SecurityReport, StarkError> {
        let config = make_stark_config()?;
        let is_zk = config.is_zk();
        let zk_degree_bits = BASE_TRACE_LOG_HEIGHT + is_zk;

        // Reconstruct FriParameters solely to extract its FriRegime & GrindingSites.
        let byte_hash = ByteHash {};
        let u64_hash = U64Hash::new(KeccakF {});
        let val_mmcs = ZkValHidingMmcs::new(
            FieldHash::new(u64_hash),
            Compress::new(u64_hash),
            MMCS_CAP_HEIGHT,
            StdRng::try_from_rng(&mut SysRng).map_err(|e| StarkError::Rng(e.to_string()))?,
        );
        let challenge_mmcs = ZkChallengeHidingMmcs::new(val_mmcs);
        let fri = FriParameters {
            log_blowup: FRI_LOG_BLOWUP,
            log_final_poly_len: FRI_LOG_FINAL_POLY_LEN,
            max_log_arity: FRI_MAX_LOG_ARITY,
            num_queries: FRI_NUM_QUERIES,
            batch_proof_of_work_bits: 0,
            commit_proof_of_work_bits: 0,
            query_proof_of_work_bits: FRI_QUERY_POW_BITS,
            mmcs: challenge_mmcs,
        };
        let _ = byte_hash;

        let layout = AirLayout::from_air::<Val>(&self.air);
        let trace_domain =
            TwoAdicMultiplicativeCoset::new(Val::ONE, BASE_TRACE_LOG_HEIGHT)
                .ok_or_else(|| StarkError::Setup("invalid trace domain".into()))?;
        let grinding = GrindingSites {
            out_of_domain: config.ood_proof_of_work_bits(),
            ..fri.grinding_sites()
        };

        // BabyBear^5 has 5 * 31 = 155 bits; Keccak-256 has 128-bit collision resistance.
        let params = StarkSecurityParams::from_air::<Val, Challenge, _>(
            fri.security_regime(),
            &self.air,
            layout,
            trace_domain,
            155,
            128,
            2, // local + next rotations
            OpeningShape::hiding(CHALLENGE_EXT_DEGREE),
            grinding,
        );

        let proven = ProvenSecurity::compute_from_proof(zk_degree_bits, &params);
        let conjectured = ConjecturedSecurity::compute_from_params(&params, zk_degree_bits);

        Ok(SecurityReport {
            proven_unique_decoding_bits: proven.unique_decoding_bits,
            proven_list_decoding_bits: proven.list_decoding_bits,
            conjectured_bits: conjectured.security_bits,
            num_constraints: params.num_constraints,
            max_constraint_degree: params.air_max_constraint_degree,
            trace_width: layout.main_width,
            preprocessed_width: layout.preprocessed_width,
            base_trace_height: 1 << BASE_TRACE_LOG_HEIGHT,
            zk_domain_height: 1 << zk_degree_bits,
            hiding_salt_bits: MMCS_SALT_ELEMS * 31,
            challenge_field_bits: 155,
        })
    }

    /// Borrow the underlying AIR (useful for adversarial trace-tampering tests).
    pub fn air(&self) -> &LegionPqAuthAir {
        &self.air
    }

    /// Borrow preprocessed prover data (useful for adversarial soundness tests).
    pub fn prover_data(&self) -> &PreprocessedProverData<LegionStarkConfig> {
        &self.prover_data
    }

    /// Borrow preprocessed verifier key (useful for adversarial soundness tests).
    pub fn verifier_key(&self) -> &PreprocessedVerifierKey<LegionStarkConfig> {
        &self.verifier_key
    }
}
