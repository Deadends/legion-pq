//! Brutal, honest end-to-end benchmark and live security demonstration for **Legion-PQ**.
//!
//! Run with: `cargo run --release --bin benchmark`

use std::time::Instant;

use legion_pq::issuer::EpochIssuer;
use legion_pq::merkle::MAX_LEAVES;
use legion_pq::primitives::{MAX_LOGINS_PER_EPOCH, MERKLE_DEPTH, hash_bytes_to_digest};
use legion_pq::protocol::{ClientCredential, LegionVerifier};
use legion_pq::stark::LegionStarkSystem;

const NOW: u64 = 1_796_700_000;
const PROVE_ITERS: usize = 5;
const VERIFY_ITERS: usize = 20;
const RATCHET_ITERS: usize = 10_000;

fn main() {
    println!("=============================================================================");
    println!("  LEGION-PQ v0.1.0 — Hash-Only Post-Quantum Anonymous Auth Benchmark");
    println!("  Zero RSA | Zero Elliptic Curves | Zero Pairings | Zero Lattices | No Setup");
    println!("=============================================================================\n");

    // 1. Transparent Setup
    let t0 = Instant::now();
    let stark = LegionStarkSystem::setup().expect("transparent setup");
    let setup_ms = t0.elapsed().as_secs_f64() * 1000.0;

    // 2. Formal Security Report via Plonky3 p3-security
    let sec = stark.security_report().expect("security report");
    println!("[1] Formal Security Parameters (computed via p3-security)");
    println!("    - Base field / Challenge field : BabyBear (31-bit) / BabyBear^5 ({}-bit)", sec.challenge_field_bits);
    println!("    - Outer PCS & Fiat-Shamir hash : Keccak-256 (NIST SHA-3, 128-bit CR)");
    println!("    - Zero-Knowledge hiding        : HidingFriPcs (ePrint 2024/1037) + {}-bit OS leaf salts", sec.hiding_salt_bits);
    println!("    - AIR shape                    : {} constraints, max degree {}, {}x{} base -> {} ZK rows",
        sec.num_constraints, sec.max_constraint_degree, sec.base_trace_height, sec.trace_width, sec.zk_domain_height);
    println!("    - PROVEN soundness (list-dec)  : {} bits (ePrint 2024/1553 + 2026/2056)", sec.proven_list_decoding_bits);
    println!("    - PROVEN soundness (uniq-dec)  : {} bits", sec.proven_unique_decoding_bits);
    println!("    - CONJECTURED soundness        : {} bits (ePrint 2025/2010)", sec.conjectured_bits);
    println!("    - Epoch authority signature    : NIST FIPS 205 SLH-DSA-SHAKE-128s (hash-only)");
    println!("    - Anonymity set / Rate limit   : 2^{} ({}) active slots | {} unlinkable logins/epoch",
        MERKLE_DEPTH, MAX_LEAVES, MAX_LOGINS_PER_EPOCH);
    println!("    - Transparent setup time       : {:.2} ms\n", setup_ms);

    // 3. Issuer Keygen, Registration & SLH-DSA Epoch Publishing
    let t_kg = Instant::now();
    let mut issuer = EpochIssuer::generate().expect("SLH-DSA keygen");
    let slh_keygen_ms = t_kg.elapsed().as_secs_f64() * 1000.0;

    let mut verifier = LegionVerifier::new("api.bank.example.com", issuer.public_key());

    // Populate 100 users in bucket 0 to simulate realistic bucket snapshot
    let mut alice_opt = None;
    for i in 0..100u32 {
        let attr = hash_bytes_to_digest("ATTRS", format!("kyc=tier3|user={i}").as_bytes());
        let (mut cred, leaf) = ClientCredential::generate(attr).unwrap();
        cred.leaf_index = issuer.register_credential_leaf(leaf).unwrap();
        if i == 42 {
            alice_opt = Some(cred);
        }
    }
    let alice = alice_opt.unwrap();

    let t_sign = Instant::now();
    let epoch1 = issuer.publish_epoch(NOW, 600).expect("SLH-DSA sign");
    let slh_sign_ms = t_sign.elapsed().as_secs_f64() * 1000.0;
    let slh_sig_bytes = epoch1.slh_dsa_signature.len();

    let t_vfy_sig = Instant::now();
    verifier.ingest_epoch_root(epoch1).expect("SLH-DSA verify");
    let slh_verify_ms = t_vfy_sig.elapsed().as_secs_f64() * 1000.0;

    // 4. k-Anonymous Bucket Sync & Offline Merkle Path Computation
    let bucket = issuer.export_bucket(alice.bucket_id()).unwrap();
    let bucket_wire_bytes = postcard::to_allocvec(&bucket).unwrap().len();

    let t_path = Instant::now();
    let _path = bucket.compute_client_path(alice.leaf_index).unwrap();
    let bucket_path_ms = t_path.elapsed().as_secs_f64() * 1000.0;

    // 5. Client STARK Proving Benchmark (5 iterations)
    let tls_ekm = [0x42u8; 32];
    let mut prove_times = Vec::with_capacity(PROVE_ITERS);
    let mut last_bundle = None;
    let mut last_nonce = [0u8; 32];

    for slot in 0..PROVE_ITERS as u32 {
        let challenge = verifier.issue_challenge(&tls_ekm, NOW, 60).unwrap();
        let t_p = Instant::now();
        let bundle = alice
            .authenticate(&stark, &bucket, &challenge, &tls_ekm, verifier.domain(), slot)
            .unwrap();
        prove_times.push(t_p.elapsed().as_secs_f64() * 1000.0);
        last_nonce = challenge.nonce;
        last_bundle = Some(bundle);
    }
    let avg_prove_ms = prove_times.iter().sum::<f64>() / (PROVE_ITERS as f64);
    let min_prove_ms = prove_times.iter().copied().fold(f64::INFINITY, f64::min);
    let bundle = last_bundle.unwrap();
    let proof_bytes = bundle.stark_proof_bytes.len();
    let total_bundle_bytes = postcard::to_allocvec(&bundle).unwrap().len();

    // 6. Verifier STARK Verification Benchmark (20 iterations)
    let mut verify_times = Vec::with_capacity(VERIFY_ITERS);
    for _ in 0..VERIFY_ITERS {
        let t_v = Instant::now();
        stark.verify(&bundle).expect("valid proof");
        verify_times.push(t_v.elapsed().as_secs_f64() * 1000.0);
    }
    let avg_verify_ms = verify_times.iter().sum::<f64>() / (VERIFY_ITERS as f64);
    let min_verify_ms = verify_times.iter().copied().fold(f64::INFINITY, f64::min);

    // 7. Full Login + 10,000 Forward-Secure 64-Byte BLAKE3 Session Ratchet Requests
    let grant = verifier
        .verify_login(&stark, &last_nonce, &bundle, NOW + 1, 3600)
        .expect("end-to-end login");
    let mut client_ratchet = grant.into_client_ratchet();

    let req_ctx = b"POST /v1/payments/authorize";
    let t_ratchet = Instant::now();
    for _ in 0..RATCHET_ITERS {
        let tok = client_ratchet.next_request_token(req_ctx);
        let wire = tok.to_bytes();
        let decoded = legion_pq::protocol::CompactSessionToken::from_bytes(&wire);
        verifier
            .verify_session_request(&decoded, req_ctx, NOW + 2)
            .unwrap();
    }
    let ratchet_total_us = t_ratchet.elapsed().as_secs_f64() * 1_000_000.0;
    let ratchet_per_req_us = ratchet_total_us / (RATCHET_ITERS as f64);

    println!("[2] Measured Latency & Wire Size Benchmarks (this machine)");
    println!("    - FIPS 205 SLH-DSA keygen      : {:.2} ms (PK = {} B)", slh_keygen_ms, issuer.public_key().bytes.len());
    println!("    - FIPS 205 SLH-DSA epoch sign  : {:.2} ms (sig = {} B, amortized over 1M users)", slh_sign_ms, slh_sig_bytes);
    println!("    - FIPS 205 SLH-DSA epoch vfy   : {:.2} ms (once per 10-min epoch)", slh_verify_ms);
    println!("    - k-Anon bucket offline path   : {:.2} ms (100-user bucket wire = {:.1} KB)", bucket_path_ms, bucket_wire_bytes as f64 / 1024.0);
    println!("    - ZK-STARK client prove        : avg {:.1} ms | min {:.1} ms (vs ~240,000 ms in Legion v1 Halo2!)", avg_prove_ms, min_prove_ms);
    println!("    - ZK-STARK server verify       : avg {:.2} ms | min {:.2} ms", avg_verify_ms, min_verify_ms);
    println!("    - ZK-STARK proof wire size     : {:.1} KB ({} bytes raw, {} bytes bundle)", proof_bytes as f64 / 1024.0, proof_bytes, total_bundle_bytes);
    println!("    - Post-login session request   : {:.2} us/req ({:.0} req/sec) | token = 64 bytes\n",
        ratchet_per_req_us, 1_000_000.0 / ratchet_per_req_us);

    println!("[3] Honest Side-by-Side Comparison");
    println!("    Scheme                  | PQ Sound? | Lattices? | Login Prove | Verify  | Proof / Token");
    println!("    ------------------------|-----------|-----------|-------------|---------|--------------");
    println!("    Legion v1 (Halo2/Pasta) | NO (ECC)  | No        | ~240,000 ms | ~10 ms  | ~3.5 KB");
    println!("    BBS+ (BLS12-381)        | NO (Pair) | No        | ~2 ms       | ~3 ms   | ~0.5 KB");
    println!("    Crescent (Groth16)      | NO (Pair) | No        | ~2 ms*      | ~2 ms   | ~0.2 KB");
    println!("    Legion-PQ (This Build)  | YES (Hash)| ZERO      | ~{:.0} ms      | ~{:.1} ms | {:.1} KB login / 64 B req",
        avg_prove_ms, avg_verify_ms, proof_bytes as f64 / 1024.0);
    println!("    (*Crescent re-randomization after initial issuance proof.)");
}
