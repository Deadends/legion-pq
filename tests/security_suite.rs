use legion_pq::air::{AuthTraceRow, AuthWitness, generate_auth_trace};
use legion_pq::issuer::EpochIssuer;
use legion_pq::merkle::verify_merkle_path_native;
use legion_pq::primitives::{
    compute_credential_leaf, hash_bytes_to_digest,
};
use legion_pq::protocol::{
    ClientCredential, LegionVerifier, ProtocolError, derive_channel_binding, derive_domain_hash,
};
use legion_pq::stark::{AuthProofBundle, LegionStarkSystem, make_stark_config};
use p3_baby_bear::BabyBear;
use p3_field::PrimeCharacteristicRing;
use p3_uni_stark::prove_with_preprocessed;

const NOW: u64 = 1_796_700_000;

fn setup_world() -> (
    LegionStarkSystem,
    EpochIssuer,
    LegionVerifier,
    ClientCredential,
    ClientCredential,
) {
    let stark = LegionStarkSystem::setup().expect("transparent setup must succeed");
    let mut issuer = EpochIssuer::generate().expect("FIPS 205 SLH-DSA keygen must succeed");
    let verifier = LegionVerifier::new("api.bank.example.com", issuer.public_key());

    let attr_alice = hash_bytes_to_digest("ATTRS", b"kyc=tier3|country=IN");
    let attr_bob = hash_bytes_to_digest("ATTRS", b"kyc=tier2|country=US");

    let (mut alice, alice_leaf) = ClientCredential::generate(attr_alice).unwrap();
    let (mut bob, bob_leaf) = ClientCredential::generate(attr_bob).unwrap();

    alice.leaf_index = issuer.register_credential_leaf(alice_leaf).unwrap();
    bob.leaf_index = issuer.register_credential_leaf(bob_leaf).unwrap();

    (stark, issuer, verifier, alice, bob)
}

#[test]
fn security_report_meets_post_quantum_targets() {
    let stark = LegionStarkSystem::setup().unwrap();
    let report = stark.security_report().unwrap();
    println!("=== LEGION-PQ FORMAL SECURITY REPORT (p3-security) ===");
    println!("{report:#?}");

    assert_eq!(report.max_constraint_degree, 3);
    assert_eq!(report.challenge_field_bits, 155);
    assert_eq!(report.hiding_salt_bits, 248);
    // Strict floor assertions so nobody can silently weaken parameters:
    assert!(
        report.conjectured_bits >= 120,
        "conjectured security too low: {}",
        report.conjectured_bits
    );
    assert!(
        report.proven_list_decoding_bits >= 100,
        "proven list-decoding security too low: {}",
        report.proven_list_decoding_bits
    );
}

#[test]
fn end_to_end_anonymous_login_and_ratchet() {
    let (stark, mut issuer, mut verifier, alice, _bob) = setup_world();

    // Issuer publishes Epoch 1 signed with NIST FIPS 205 SLH-DSA-SHAKE-128s
    let epoch1 = issuer.publish_epoch(NOW, 600).unwrap();
    verifier.ingest_epoch_root(epoch1).unwrap();

    // Client downloads k-anonymous 1,024-leaf bucket snapshot (never sends leaf_index!)
    let bucket = issuer.export_bucket(alice.bucket_id()).unwrap();
    let path = bucket.compute_client_path(alice.leaf_index).unwrap();
    let leaf = compute_credential_leaf(
        &alice.user_secret.to_field_elements(),
        &alice.device_secret.to_field_elements(),
        &alice.attr_hash,
    );
    assert!(verify_merkle_path_native(
        &leaf,
        &path,
        alice.leaf_index,
        &issuer.tree().root()
    ));

    // Verifier issues challenge bound to TLS 1.3 RFC 9266 Exporter
    let tls_ekm = [0xA5u8; 32];
    let challenge = verifier.issue_challenge(&tls_ekm, NOW, 60).unwrap();

    // Client generates hash-only ZK-STARK proof
    let proof_bundle = alice
        .authenticate(&stark, &bucket, &challenge, &tls_ekm, verifier.domain(), 0)
        .unwrap();

    // Verifier verifies proof, burns nullifier, returns 64-byte forward-secure session ratchet
    let grant = verifier
        .verify_login(&stark, &challenge.nonce, &proof_bundle, NOW + 1, 3600)
        .unwrap();
    let mut client_ratchet = grant.into_client_ratchet();

    // Execute 10 consecutive authenticated API calls with 64-byte ratcheted tokens
    for req_i in 0..10u64 {
        let req_ctx = format!("POST /v1/wire-transfer seq={req_i}");
        let token = client_ratchet.next_request_token(req_ctx.as_bytes());
        assert_eq!(token.to_bytes().len(), 64);
        verifier
            .verify_session_request(&token, req_ctx.as_bytes(), NOW + 2 + req_i)
            .unwrap();
    }
}

#[test]
fn attack_forged_credential_rejected() {
    let (stark, mut issuer, mut verifier, alice, _bob) = setup_world();
    let epoch1 = issuer.publish_epoch(NOW, 600).unwrap();
    verifier.ingest_epoch_root(epoch1).unwrap();

    let bucket = issuer.export_bucket(alice.bucket_id()).unwrap();
    let tls_ekm = [0x11u8; 32];
    let challenge = verifier.issue_challenge(&tls_ekm, NOW, 60).unwrap();

    // Attacker creates an unregistered credential and tries to claim Alice's leaf_index!
    let (mut attacker, _) =
        ClientCredential::generate(hash_bytes_to_digest("ATTRS", b"admin")).unwrap();
    attacker.leaf_index = alice.leaf_index;

    let forged_bundle = attacker
        .authenticate(&stark, &bucket, &challenge, &tls_ekm, verifier.domain(), 0)
        .unwrap();

    // Attacker's computed root won't match the signed Epoch Root!
    let err = verifier
        .verify_login(&stark, &challenge.nonce, &forged_bundle, NOW + 1, 3600)
        .err()
        .expect("forged credential must be rejected");
    assert!(matches!(err, ProtocolError::EpochRootMismatch(_)));

    // Even if attacker overwrites public_inputs.epoch_root to match the real Epoch Root,
    // STARK verification MUST reject!
    let mut tampered = forged_bundle;
    tampered.public_inputs.epoch_root = bucket.epoch_root;
    assert!(
        stark.verify(&tampered).is_err(),
        "STARK verifier MUST reject mismatched epoch_root"
    );
}

#[test]
fn attack_split_user_secret_between_leaf_and_nullifier() {
    let (stark, mut issuer, _verifier, alice, bob) = setup_world();
    let _epoch1 = issuer.publish_epoch(NOW, 600).unwrap();
    let bucket = issuer.export_bucket(alice.bucket_id()).unwrap();
    let merkle_path = bucket.compute_client_path(alice.leaf_index).unwrap();

    let tls_ekm = [0x22u8; 32];
    let nonce = [0x33u8; 32];
    let domain_hash = derive_domain_hash("api.bank.example.com");
    let channel_binding = derive_channel_binding(&tls_ekm, &nonce, 1);

    let honest_witness = AuthWitness {
        user_secret: alice.user_secret.to_field_elements(),
        device_secret: alice.device_secret.to_field_elements(),
        attr_hash: alice.attr_hash,
        merkle_path,
        leaf_index: alice.leaf_index,
        domain_hash,
        channel_binding,
        epoch_id: 1,
        rate_slot: 0,
    };

    let pis = honest_witness.compute_public_inputs();
    let pis_fields = pis.to_field_vec().unwrap();
    let mut trace = generate_auth_trace(&honest_witness);

    // ADVERSARIAL TAMPERING: Replace u_sec on rows 43..49 with Bob's secret (attempting to
    // prove Alice's Merkle membership while forging Bob's nullifier)!
    {
        let (_, rows, _) = unsafe { trace.values.align_to_mut::<AuthTraceRow<BabyBear>>() };
        for row in &mut rows[43..49] {
            row.u_sec = bob.user_secret.to_field_elements();
        }
    }

    let config = make_stark_config().unwrap();
    let proof = prove_with_preprocessed(
        &config,
        stark.air(),
        trace,
        &pis_fields,
        Some(stark.prover_data()),
    )
    .unwrap();
    let bytes = postcard::to_allocvec(&proof).unwrap();
    let forged = AuthProofBundle {
        public_inputs: pis,
        stark_proof_bytes: bytes,
    };

    assert!(
        stark.verify(&forged).is_err(),
        "STARK MUST reject split user_secret across trace rows!"
    );
}

#[test]
fn attack_non_boolean_direction_bit_rejected() {
    let (stark, mut issuer, _verifier, alice, _bob) = setup_world();
    let _epoch1 = issuer.publish_epoch(NOW, 600).unwrap();
    let bucket = issuer.export_bucket(alice.bucket_id()).unwrap();
    let merkle_path = bucket.compute_client_path(alice.leaf_index).unwrap();

    let witness = AuthWitness {
        user_secret: alice.user_secret.to_field_elements(),
        device_secret: alice.device_secret.to_field_elements(),
        attr_hash: alice.attr_hash,
        merkle_path,
        leaf_index: alice.leaf_index,
        domain_hash: derive_domain_hash("api.bank.example.com"),
        channel_binding: derive_channel_binding(&[1u8; 32], &[2u8; 32], 1),
        epoch_id: 1,
        rate_slot: 0,
    };
    let pis = witness.compute_public_inputs();
    let pis_fields = pis.to_field_vec().unwrap();
    let mut trace = generate_auth_trace(&witness);

    // Inject invalid non-boolean direction bit = 2 on row 2
    {
        let (_, rows, _) = unsafe { trace.values.align_to_mut::<AuthTraceRow<BabyBear>>() };
        rows[2].dir_bit = BabyBear::from_u32(2);
    }

    let config = make_stark_config().unwrap();
    let proof = prove_with_preprocessed(
        &config,
        stark.air(),
        trace,
        &pis_fields,
        Some(stark.prover_data()),
    )
    .unwrap();
    let forged = AuthProofBundle {
        public_inputs: pis,
        stark_proof_bytes: postcard::to_allocvec(&proof).unwrap(),
    };
    assert!(
        stark.verify(&forged).is_err(),
        "STARK MUST reject non-boolean dir_bit!"
    );
}

#[test]
fn attack_rate_limit_overflow_rejected() {
    let (stark, mut issuer, _verifier, alice, _bob) = setup_world();
    let _epoch1 = issuer.publish_epoch(NOW, 600).unwrap();
    let bucket = issuer.export_bucket(alice.bucket_id()).unwrap();
    let merkle_path = bucket.compute_client_path(alice.leaf_index).unwrap();

    let witness = AuthWitness {
        user_secret: alice.user_secret.to_field_elements(),
        device_secret: alice.device_secret.to_field_elements(),
        attr_hash: alice.attr_hash,
        merkle_path,
        leaf_index: alice.leaf_index,
        domain_hash: derive_domain_hash("api.bank.example.com"),
        channel_binding: derive_channel_binding(&[4u8; 32], &[5u8; 32], 1),
        epoch_id: 1,
        rate_slot: 0,
    };
    let pis = witness.compute_public_inputs();
    let pis_fields = pis.to_field_vec().unwrap();
    let mut trace = generate_auth_trace(&witness);

    // Try to smuggle rate_slot = 17 via non-boolean slot_bits[0] = 17
    {
        let (_, rows, _) = unsafe { trace.values.align_to_mut::<AuthTraceRow<BabyBear>>() };
        rows[44].slot_bits[0] = BabyBear::from_u32(17);
    }

    let config = make_stark_config().unwrap();
    let proof = prove_with_preprocessed(
        &config,
        stark.air(),
        trace,
        &pis_fields,
        Some(stark.prover_data()),
    )
    .unwrap();
    let forged = AuthProofBundle {
        public_inputs: pis,
        stark_proof_bytes: postcard::to_allocvec(&proof).unwrap(),
    };
    assert!(
        stark.verify(&forged).is_err(),
        "STARK MUST reject non-boolean rate_slot bit!"
    );
}

#[test]
fn attack_revoked_device_cannot_authenticate() {
    let (stark, mut issuer, mut verifier, alice, bob) = setup_world();

    // Epoch 1: both Alice and Bob active
    let epoch1 = issuer.publish_epoch(NOW, 600).unwrap();
    verifier.ingest_epoch_root(epoch1).unwrap();

    // Alice's phone is stolen! Issuer revokes Alice's leaf and publishes Epoch 2.
    issuer.revoke_credential_leaf(alice.leaf_index).unwrap();
    let epoch2 = issuer.publish_epoch(NOW + 10, 600).unwrap();
    verifier.ingest_epoch_root(epoch2).unwrap();

    let bucket_e2 = issuer.export_bucket(alice.bucket_id()).unwrap();
    let tls_ekm = [0x77u8; 32];
    let challenge = verifier.issue_challenge(&tls_ekm, NOW + 11, 60).unwrap();
    assert_eq!(challenge.epoch_id, 2);

    // 1. Revoked Alice tries to authenticate in Epoch 2 -> MUST FAIL!
    let alice_bundle = alice
        .authenticate(&stark, &bucket_e2, &challenge, &tls_ekm, verifier.domain(), 0)
        .unwrap();
    let err = verifier
        .verify_login(&stark, &challenge.nonce, &alice_bundle, NOW + 12, 3600)
        .err()
        .expect("revoked credential MUST be rejected");
    assert!(matches!(err, ProtocolError::EpochRootMismatch(2)));

    // 2. Honest Bob (in the exact same 1,024-leaf bucket!) STILL authenticates seamlessly!
    let challenge_bob = verifier.issue_challenge(&tls_ekm, NOW + 13, 60).unwrap();
    let bob_bundle = bob
        .authenticate(
            &stark,
            &bucket_e2,
            &challenge_bob,
            &tls_ekm,
            verifier.domain(),
            0,
        )
        .unwrap();
    verifier
        .verify_login(&stark, &challenge_bob.nonce, &bob_bundle, NOW + 14, 3600)
        .expect("unrevoked user in same bucket must still succeed");
}

#[test]
fn attack_tls_channel_hijack_and_cross_domain_replay_rejected() {
    let (stark, mut issuer, mut verifier, alice, _bob) = setup_world();
    let epoch1 = issuer.publish_epoch(NOW, 600).unwrap();
    verifier.ingest_epoch_root(epoch1).unwrap();
    let bucket = issuer.export_bucket(alice.bucket_id()).unwrap();

    // Active MITM: Verifier issued challenge on TLS connection A, attacker replays proof
    // generated on TLS connection B!
    let tls_conn_a = [0xAAu8; 32];
    let tls_conn_b = [0xBBu8; 32];
    let challenge = verifier.issue_challenge(&tls_conn_a, NOW, 60).unwrap();

    let wrong_tls_proof = alice
        .authenticate(
            &stark,
            &bucket,
            &challenge,
            &tls_conn_b,
            verifier.domain(),
            0,
        )
        .unwrap();

    let err = verifier
        .verify_login(&stark, &challenge.nonce, &wrong_tls_proof, NOW + 1, 3600)
        .err()
        .expect("MITM channel swap MUST fail");
    assert!(matches!(err, ProtocolError::ChannelBindingMismatch));

    // Cross-domain phishing: Proof generated for evil.example.com replayed at api.bank.example.com!
    let challenge2 = verifier.issue_challenge(&tls_conn_a, NOW, 60).unwrap();
    let wrong_domain_proof = alice
        .authenticate(
            &stark,
            &bucket,
            &challenge2,
            &tls_conn_a,
            "evil.example.com",
            0,
        )
        .unwrap();
    let err2 = verifier
        .verify_login(&stark, &challenge2.nonce, &wrong_domain_proof, NOW + 1, 3600)
        .err()
        .expect("cross-domain replay MUST fail");
    assert!(matches!(err2, ProtocolError::DomainMismatch));
}

#[test]
fn attack_nullifier_replay_rejected_and_slots_are_unlinkable() {
    let (stark, mut issuer, mut verifier, alice, _bob) = setup_world();
    let epoch1 = issuer.publish_epoch(NOW, 600).unwrap();
    verifier.ingest_epoch_root(epoch1).unwrap();
    let bucket = issuer.export_bucket(alice.bucket_id()).unwrap();
    let tls_ekm = [0x55u8; 32];

    // Login #1 with rate_slot = 0 succeeds
    let c1 = verifier.issue_challenge(&tls_ekm, NOW, 60).unwrap();
    let p1 = alice
        .authenticate(&stark, &bucket, &c1, &tls_ekm, verifier.domain(), 0)
        .unwrap();
    verifier
        .verify_login(&stark, &c1.nonce, &p1, NOW + 1, 3600)
        .unwrap();

    // Replay attempt with rate_slot = 0 on a fresh challenge -> MUST FAIL (NullifierReplayed)
    let c2 = verifier.issue_challenge(&tls_ekm, NOW + 2, 60).unwrap();
    let p2_replay = alice
        .authenticate(&stark, &bucket, &c2, &tls_ekm, verifier.domain(), 0)
        .unwrap();
    let err = verifier
        .verify_login(&stark, &c2.nonce, &p2_replay, NOW + 3, 3600)
        .err()
        .expect("reused rate_slot nullifier MUST fail");
    assert!(matches!(err, ProtocolError::NullifierReplayed(1)));

    // Login #2 with rate_slot = 1 succeeds AND is completely unlinkable to Login #1!
    let c3 = verifier.issue_challenge(&tls_ekm, NOW + 4, 60).unwrap();
    let p3 = alice
        .authenticate(&stark, &bucket, &c3, &tls_ekm, verifier.domain(), 1)
        .unwrap();
    verifier
        .verify_login(&stark, &c3.nonce, &p3, NOW + 5, 3600)
        .unwrap();

    assert_ne!(
        p1.public_inputs.scope_nullifier, p3.public_inputs.scope_nullifier,
        "different rate_slots must produce unlinkable nullifiers"
    );
    assert_ne!(
        p1.stark_proof_bytes, p3.stark_proof_bytes,
        "HidingFriPcs proofs must be freshly randomized"
    );

    // Verify nullifier NEVER equals user leaf (regression test against legion v1 bug!)
    let leaf = compute_credential_leaf(
        &alice.user_secret.to_field_elements(),
        &alice.device_secret.to_field_elements(),
        &alice.attr_hash,
    );
    assert_ne!(
        p1.public_inputs.scope_nullifier.to_digest().unwrap(),
        leaf,
        "nullifier MUST NOT equal user leaf!"
    );
}

#[test]
fn attack_forged_slh_dsa_epoch_root_rejected() {
    let mut issuer = EpochIssuer::generate().unwrap();
    let mut verifier = LegionVerifier::new("api.bank.example.com", issuer.public_key());

    let mut signed = issuer.publish_epoch(NOW, 600).unwrap();
    // Flip 1 bit in the SLH-DSA signature
    signed.slh_dsa_signature[0] ^= 0x01;
    assert!(
        verifier.ingest_epoch_root(signed).is_err(),
        "forged FIPS 205 SLH-DSA signature MUST fail"
    );

    // Flip 1 bit in epoch header active_count
    let mut signed2 = issuer.publish_epoch(NOW, 600).unwrap();
    signed2.header.active_count ^= 1;
    assert!(
        verifier.ingest_epoch_root(signed2).is_err(),
        "tampered epoch header MUST fail SLH-DSA verification"
    );
}

#[test]
fn attack_session_ratchet_replay_and_tampering() {
    let (stark, mut issuer, mut verifier, alice, _bob) = setup_world();
    let epoch1 = issuer.publish_epoch(NOW, 600).unwrap();
    verifier.ingest_epoch_root(epoch1).unwrap();
    let bucket = issuer.export_bucket(alice.bucket_id()).unwrap();
    let tls_ekm = [0x99u8; 32];
    let c1 = verifier.issue_challenge(&tls_ekm, NOW, 60).unwrap();
    let p1 = alice
        .authenticate(&stark, &bucket, &c1, &tls_ekm, verifier.domain(), 0)
        .unwrap();
    let mut client_ratchet = verifier
        .verify_login(&stark, &c1.nonce, &p1, NOW + 1, 3600)
        .unwrap()
        .into_client_ratchet();

    let req0 = b"POST /transfer?to=bob&amount=500";
    let tok0 = client_ratchet.next_request_token(req0);

    // 1. Tampered request context rejected!
    let err_tamper = verifier
        .verify_session_request(&tok0, b"POST /transfer?to=mallory&amount=500", NOW + 2)
        .expect_err("tampered request MUST fail MAC check");
    assert!(matches!(err_tamper, ProtocolError::InvalidSessionMac));

    // 2. Honest request succeeds and ratchets server key forward
    verifier
        .verify_session_request(&tok0, req0, NOW + 2)
        .unwrap();

    // 3. Replaying tok0 rejected!
    let err_replay = verifier
        .verify_session_request(&tok0, req0, NOW + 3)
        .expect_err("replayed ratchet token MUST fail");
    assert!(matches!(err_replay, ProtocolError::RatchetDesync));
}

#[test]
fn attack_epoch_rollback_and_replay_rejected() {
    let mut issuer = EpochIssuer::generate().unwrap();
    let mut verifier = LegionVerifier::new("api.bank.example.com", issuer.public_key());

    let epoch1 = issuer.publish_epoch(NOW, 600).unwrap();
    let epoch2 = issuer.publish_epoch(NOW + 10, 600).unwrap();

    verifier.ingest_epoch_root(epoch2.clone()).unwrap();

    // Attempt to roll back verifier to older validly-signed Epoch 1 -> MUST FAIL!
    let err_rollback = verifier
        .ingest_epoch_root(epoch1)
        .expect_err("epoch rollback MUST be rejected");
    assert!(matches!(err_rollback, ProtocolError::EpochRollback(1, 2)));

    // Attempt to replay identical Epoch 2 -> MUST FAIL!
    let err_dup = verifier
        .ingest_epoch_root(epoch2)
        .expect_err("duplicate epoch ingestion MUST be rejected");
    assert!(matches!(err_dup, ProtocolError::EpochRollback(2, 2)));
}

#[test]
fn attack_non_canonical_epoch_id_and_oversized_proof_dos_rejected() {
    use legion_pq::air::AuthPublicInputs;
    use legion_pq::primitives::{DigestBytes, ZERO_DIGEST};
    use legion_pq::stark::{MAX_PROOF_BYTES, StarkError};
    use p3_field::PrimeField32;

    let stark = LegionStarkSystem::setup().unwrap();
    let zero_db = DigestBytes::from_digest(&ZERO_DIGEST);

    // 1. Non-canonical epoch_id >= BabyBear::ORDER_U32 rejected before modular reduction!
    let bad_pi = AuthPublicInputs {
        epoch_root: zero_db,
        scope_nullifier: zero_db,
        channel_tag: zero_db,
        domain_hash: zero_db,
        channel_binding: zero_db,
        epoch_id: BabyBear::ORDER_U32, // non-canonical!
    };
    assert!(
        bad_pi.to_field_vec().is_none(),
        "epoch_id >= BabyBear::ORDER_U32 MUST be rejected"
    );

    // 2. Oversized proof payload (> 256 KiB) rejected in O(1) before deserialization!
    let dos_bundle = AuthProofBundle {
        public_inputs: AuthPublicInputs {
            epoch_id: 1,
            ..bad_pi
        },
        stark_proof_bytes: vec![0u8; MAX_PROOF_BYTES + 1],
    };
    let err = stark
        .verify(&dos_bundle)
        .expect_err("oversized DoS proof MUST be rejected");
    assert!(matches!(err, StarkError::ProofTooLarge(_)));
}

#[test]
fn cross_machine_independent_setup_verifies() {
    // Regression test ensuring two completely independent `LegionStarkSystem::setup()` calls
    // (client laptop vs remote server VM) produce identical `PreprocessedVerifierKey` commitments.
    let (_shared_stark, mut issuer, mut verifier, alice, _bob) = setup_world();
    let client_stark = LegionStarkSystem::setup().unwrap();
    let server_stark = LegionStarkSystem::setup().unwrap();

    let epoch1 = issuer.publish_epoch(NOW, 600).unwrap();
    verifier.ingest_epoch_root(epoch1).unwrap();
    let bucket = issuer.export_bucket(alice.bucket_id()).unwrap();
    let tls_ekm = [0xABu8; 32];
    let challenge = verifier.issue_challenge(&tls_ekm, NOW, 60).unwrap();

    let proof_from_client = alice
        .authenticate(&client_stark, &bucket, &challenge, &tls_ekm, verifier.domain(), 0)
        .unwrap();

    verifier
        .verify_login(&server_stark, &challenge.nonce, &proof_from_client, NOW + 1, 3600)
        .expect("proof from independent client setup MUST verify on independent server setup");
}

#[test]
fn sliding_window_handles_out_of_order_tabs_and_blocks_all_replays_and_jump_dos() {
    let (stark, mut issuer, mut verifier, alice, _bob) = setup_world();
    let epoch1 = issuer.publish_epoch(NOW, 600).unwrap();
    verifier.ingest_epoch_root(epoch1).unwrap();
    let bucket = issuer.export_bucket(alice.bucket_id()).unwrap();
    let tls_ekm = [0xCDu8; 32];
    let c1 = verifier.issue_challenge(&tls_ekm, NOW, 60).unwrap();
    let p1 = alice
        .authenticate(&stark, &bucket, &c1, &tls_ekm, verifier.domain(), 0)
        .unwrap();
    let mut client_ratchet = verifier
        .verify_login(&stark, &c1.nonce, &p1, NOW + 1, 3600)
        .unwrap()
        .into_client_ratchet();

    // Mint 6 parallel browser tab requests (#0 .. #5)
    let mut tokens = Vec::new();
    for i in 0..6u64 {
        let ctx = format!("GET /asset_{i}.js");
        tokens.push((i, ctx.clone(), client_ratchet.next_request_token(ctx.as_bytes())));
    }

    // 1. Adversarial unauthenticated ahead-jump DoS (`counter = 50`, forged MAC) MUST NOT advance server state!
    let mut forged_jump = tokens[5].2.clone();
    forged_jump.counter = 50;
    forged_jump.mac[0] ^= 0xFF;
    assert!(matches!(
        verifier.verify_session_request(&forged_jump, b"GET /dos", NOW + 2),
        Err(ProtocolError::InvalidSessionMac)
    ));

    // 2. Out-of-order delivery (#5 -> #2 -> #0 -> #4 -> #1 -> #3) ALL SUCCEED!
    for &idx in &[5usize, 2, 0, 4, 1] {
        let (_, ref ctx, ref tok) = tokens[idx];
        verifier
            .verify_session_request(tok, ctx.as_bytes(), NOW + 2)
            .unwrap_or_else(|e| panic!("out-of-order packet #{idx} failed: {e}"));
    }

    // 3. Adversarial bad-MAC attempt on still-in-flight packet #3 MUST NOT burn its parked one-time key!
    let mut bad_mac_3 = tokens[3].2.clone();
    bad_mac_3.mac[0] ^= 0x55;
    assert!(matches!(
        verifier.verify_session_request(&bad_mac_3, tokens[3].1.as_bytes(), NOW + 2),
        Err(ProtocolError::InvalidSessionMac)
    ));
    // Legitimate packet #3 arrives 1 ms later -> STILL SUCCEEDS!
    verifier
        .verify_session_request(&tokens[3].2, tokens[3].1.as_bytes(), NOW + 2)
        .expect("legitimate delayed packet #3 must succeed after spoofed attempt");

    // 4. Replaying ANY consumed token (#0, #2, #3, #5) MUST FAIL 100%!
    for &idx in &[0usize, 2, 3, 5] {
        let (_, ref ctx, ref tok) = tokens[idx];
        assert!(
            matches!(
                verifier.verify_session_request(tok, ctx.as_bytes(), NOW + 3),
                Err(ProtocolError::RatchetDesync)
            ),
            "replayed token #{idx} MUST be rejected!"
        );
    }

    // 5. Jump exceeding SLIDING_WINDOW_SIZE (64) rejected immediately in O(1)!
    let mut huge_jump = tokens[5].2.clone();
    huge_jump.counter = 500;
    assert!(matches!(
        verifier.verify_session_request(&huge_jump, b"GET /huge", NOW + 3),
        Err(ProtocolError::RatchetDesync)
    ));
}

#[test]
fn argon2id_chacha20_vault_and_zero_secret_edge_snapshot_persistence() {
    use legion_pq::protocol::LegionVerifier;
    use legion_pq::vault::{
        CLIENT_KEYFILE_AAD, ISSUER_VAULT_AAD, VaultError, open_encrypted, seal_encrypted,
    };

    let (stark, mut issuer, mut verifier, alice, _bob) = setup_world();
    let epoch1 = issuer.publish_epoch(NOW, 600).unwrap();
    let mut bucket = issuer.export_bucket(0).unwrap();

    // 1. Bucket Merkle integrity verification catches tampered leaves!
    bucket
        .verify_against_root(&epoch1.header.merkle_root)
        .expect("honest bucket must verify against signed root");
    let orig_word = bucket.populated_leaves[0].1.0[0];
    bucket.populated_leaves[0].1.0[0] = orig_word.wrapping_add(1) % 1000;
    assert!(
        bucket
            .verify_against_root(&epoch1.header.merkle_root)
            .is_err(),
        "tampered bucket MUST fail Merkle root check!"
    );
    bucket.populated_leaves[0].1.0[0] = orig_word;

    // 2. Argon2id + ChaCha20-Poly1305 encryption rejects wrong passphrase, bit flip, and AAD swap!
    let snap = issuer.to_vault_snapshot();
    let mut ciphertext = seal_encrypted(&snap, b"correct-horse-battery-staple", ISSUER_VAULT_AAD).unwrap();
    assert!(matches!(
        open_encrypted::<legion_pq::issuer::IssuerVaultSnapshot>(
            &ciphertext,
            b"wrong-passphrase",
            ISSUER_VAULT_AAD
        ),
        Err(VaultError::Decrypt)
    ));
    assert!(matches!(
        open_encrypted::<legion_pq::issuer::IssuerVaultSnapshot>(
            &ciphertext,
            b"correct-horse-battery-staple",
            CLIENT_KEYFILE_AAD // wrong AAD context!
        ),
        Err(VaultError::Decrypt)
    ));
    let recovered: legion_pq::issuer::IssuerVaultSnapshot =
        open_encrypted(&ciphertext, b"correct-horse-battery-staple", ISSUER_VAULT_AAD).unwrap();
    let restored_issuer = EpochIssuer::from_vault_snapshot(&recovered).unwrap();
    assert_eq!(restored_issuer.tree().root(), issuer.tree().root());

    let last = ciphertext.len() - 1;
    ciphertext[last] ^= 0x01;
    assert!(
        open_encrypted::<legion_pq::issuer::IssuerVaultSnapshot>(
            &ciphertext,
            b"correct-horse-battery-staple",
            ISSUER_VAULT_AAD
        )
        .is_err()
    );

    // 3. Zero-secret edge snapshot preserves spent nullifiers across container restarts!
    verifier.ingest_epoch_root(epoch1).unwrap();
    let tls_ekm = [0xEFu8; 32];
    let ch1 = verifier.issue_challenge(&tls_ekm, NOW, 60).unwrap();
    let p1 = alice
        .authenticate(&stark, &bucket, &ch1, &tls_ekm, verifier.domain(), 0)
        .unwrap();
    verifier
        .verify_login(&stark, &ch1.nonce, &p1, NOW + 1, 3600)
        .unwrap();

    let disk_snap = verifier.export_public_snapshot();
    let mut rebooted_verifier =
        LegionVerifier::restore_public_snapshot(verifier.domain(), &issuer.public_key(), disk_snap)
            .unwrap();

    // Attempt to reuse spent rate_slot = 0 AFTER server reboot -> MUST STILL FAIL!
    let ch2 = rebooted_verifier.issue_challenge(&tls_ekm, NOW + 5, 60).unwrap();
    let p2_replay = alice
        .authenticate(&stark, &bucket, &ch2, &tls_ekm, rebooted_verifier.domain(), 0)
        .unwrap();
    assert!(matches!(
        rebooted_verifier.verify_login(&stark, &ch2.nonce, &p2_replay, NOW + 6, 3600),
        Err(ProtocolError::NullifierReplayed(1))
    ));
}

