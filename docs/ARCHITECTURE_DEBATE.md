# Legion-PQ: Cryptographic Architecture & Adversarial Design Debate

This document records the design decisions, red-team critiques, and honest tradeoffs behind **Legion-PQ**. Every architectural choice was stress-tested against the standard objections raised by senior applied cryptographers.

---

## 1. Why Legion v1 (Halo2 on Pasta Curves) Was the Wrong Tool

An honest cryptography review of `legion` v1 exposed four fatal flaws:

1. **Not Post-Quantum Sound:** Halo2 over Pasta curves (`Pallas`/`Vesta`) relies on the Elliptic Curve Discrete Logarithm Problem (ECDLP)—broken by Shor's algorithm on the exact same day as RSA. Wrapping a Halo2 proof in an external ML-DSA signature does *not* restore soundness (a quantum attacker can forge the inner proof without knowing credentials).
2. **Worst-of-Both-Worlds Performance:** Taking ~4 minutes (`k=16` in WASM) for classical elliptic-curve security loses by **10,000x** against classical anonymous credentials (**BBS+**, **Microsoft Crescent / Groth16**, **PrivacyPass**, **Ring VRFs**), all of which run in 1–5 ms with 64–500 byte proofs.
3. **Circuit Soundness & Privacy Bugs:**
   - Missing copy constraints (`assign_advice` instead of `copy_advice`) broke Merkle path soundness.
   - `nullifier == Poseidon(username, password) == user_leaf` broke unlinkability and multi-login.
   - Exposing per-user `device_merkle_root` as a public input broke the 1-of-1M anonymity set.
   - Requesting `/merkle-path?tree_index=42` right before login leaked identity via IP/timing correlation.
4. **Scope Confusion:** Trying to replace TLS 1.3 transport encryption (`X25519 + ML-KEM-768 + AES-256-GCM`) with a ZK proof is mathematically impossible (*Impagliazzo–Rudich black-box separation* between one-way functions and key agreement).

---

## 2. The Exact Unsolved Industry Gap Targeted by Legion-PQ

| Layer | Industry Status (Late 2026) | Legion-PQ Scope |
| :--- | :--- | :--- |
| **Transport Encryption** | **Solved** (`X25519 + ML-KEM-768` / NIST `HQC` + `AES-256-GCM`) | **Do not replace.** Run on top of TLS 1.3 and bind to its RFC 9266 Exporter. |
| **Server Certificates** | **Solved / Deploying** (Google/IETF **Merkle Tree Certificates**) | Compatible with MTC; uses the same amortized Merkle-root insight for user credentials. |
| **Classical Anonymous Auth** | **Solved** (PrivacyPass, BBS+, Microsoft Crescent/Groth16, Ring VRFs) | Classical pairing/ECC schemes lack **post-quantum soundness**. |
| **PQ-Sound Anonymous Credentials + ZK Revocation** | **UNSOLVED GAP** (EU eIDAS 2.0, banking KYC, digital wallets) | **Legion-PQ's core mission.** |

---

## 3. Red-Team Debate on Every Design Decision

### Decision A: Hash-Only STARK (`Plonky3 HidingFriPcs`) vs. Lattice Anonymous Credentials vs. Groth16/BBS+
- **Objection:** *"Why not BBS+ or Groth16? They're 500 bytes and 2 ms, and you only need PQ anonymity, not PQ soundness!"*
- **Rebuttal:** Statistical zero-knowledge gives PQ *anonymity* today, **not** PQ *soundness*. Once CRQCs exist, BBS+ (BLS12-381), Groth16 (BN254/BLS12-381), Blind RSA, and Ring VRFs suffer **total real-time credential forgery**. Because banking PKI and national identity systems require 5–10 years to migrate (Mosca's Theorem), building new long-lived credential infrastructure on pairings in 2026 creates immediate deprecation debt.
- **Objection:** *"Why not lattice-based anonymous credentials (Module-SIS/LWE)?"*
- **Rebuttal:** Lattice credentials share the exact same structured-lattice assumption as ML-KEM and ML-DSA (monoculture risk). By building authentication on **hash-only STARKs + NIST FIPS 205 SLH-DSA**, Legion-PQ achieves **zero RSA, zero elliptic curves, zero pairings, and zero lattices** for identity soundness.
- **Honest Tradeoff Accepted:** STARK proofs are larger (~60–110 KB) than BBS+ (500 B). Therefore, Legion-PQ **NEVER** puts a STARK proof on every HTTP request—it runs **once per login** (~tens of ms native) and bootstraps a **64-byte BLAKE3 forward-secure session ratchet** for all subsequent requests (solving the 4 KB cookie / 8 KB HTTP header JWT bloat problem too!).

### Decision B: True Statistical Zero-Knowledge (`HidingFriPcs` + `MerkleTreeHidingMmcs`)
- **Objection:** *"Vanilla FRI/STARKs are succinct arguments, NOT zero-knowledge—out-of-domain openings leak linear combinations of witness columns!"*
- **Resolution:** Legion-PQ refuses non-hiding FRI. Every proof uses:
  1. `MerkleTreeHidingMmcs` salting every Merkle leaf with **8 BabyBear elements (248 bits)** of fresh OS CSPRNG entropy (ePrint 2016/116).
  2. `HidingFriPcs` masking every committed trace & quotient polynomial with `Challenge::DIMENSION = 5` uniform OS-seeded random codewords, enforcing the exact Lagrange masking budget $N \ge 2 \cdot (\text{num\_queries} + d \cdot \text{points})$ (ePrint 2024/1037 §4.2).
  3. Fresh `StdRng::try_from_rng(&mut SysRng)` per proof so no mask is ever reused.

### Decision C: Outer PCS Hash = **Keccak-256 (SHA-3)** vs. Poseidon2
- **Debate:** Using Poseidon2 inside the AIR is essential for constraint efficiency (100x fewer rows than SHA-3). However, using Poseidon2 for the *outer* FRI Merkle commitments and Fiat-Shamir challenger exposes the entire PCS to algebraic cryptanalysis of Poseidon2.
- **Resolution:** On a compact 128-row base trace (256-row ZK domain), **Keccak-256** (`p3-keccak`) adds only a few milliseconds while anchoring outer FRI soundness and Fiat-Shamir in **NIST SHA-3** (256-bit digest, 128-bit collision resistance, decades of non-algebraic cryptanalysis).

### Decision D: Degree-5 BabyBear Extension Field (`155-bit`) vs. Degree-4 (`124-bit`)
- **Debate:** Degree-4 BabyBear ($p^4 \approx 2^{124}$) hits a field-size ceiling in formal round-by-round soundness bounds (ePrint 2024/1553 & 2026/2056) once batching losses are subtracted.
- **Resolution:** `BinomialExtensionField<BabyBear, 5>` ($p^5 \approx 2^{155}$, where $\omega = 2$ makes `mul_w` a single addition!) eliminates the field-size bottleneck so both **proven** and **conjectured** security remain high.

### Decision E: Single Epoch Active Tree + SLH-DSA Root vs. Separate Device Tree + Per-User Signatures
- **Debate:**
  - Putting `ML-DSA` or `SLH-DSA` verification inside a STARK circuit bloats proving time and proof size drastically.
  - Keeping a separate per-user `device_merkle_root` as a public input (as in `legion` v1) completely deanonymizes the user.
- **Resolution:** Combine `(user_secret, device_secret, attr_hash)` into a single domain-separated leaf in a **depth-20 Epoch Active Merkle Tree** ($2^{20} = 1,048,576$ slots). The Issuer signs **ONE 32-byte Epoch Root** per epoch (e.g., every 10 minutes) using **NIST FIPS 205 `SLH-DSA-SHAKE-128s`** (7,856 bytes amortized across 1M+ users).
  - **Revocation:** Zero the leaf in the next epoch root. Zero-knowledge, instant on epoch roll, no RSA/pairing accumulator needed.
  - **Merkle Path Privacy:** Partition the tree into 1,024 **$k$-anonymous buckets** of 1,024 leaves each (~32 KB). Clients fetch their bucket via CDN/OHTTP and compute their 20-level path completely offline.

### Decision F: Domain-Separated Capacity-Tagged Sponge (Preventing Subtree Splicing & Confusion)
- Every in-circuit Poseidon2 hash runs as a 2- or 3-permutation sponge (rate = 8 elements = 248 bits, capacity = 8 elements = 248 bits) with distinct domain tags (`DOM_LEAF = 1`, `DOM_MERKLE = 2`, `DOM_NULLIFIER = 3`, `DOM_CHANNEL = 4`) and explicit Merkle `level ∈ 0..20` in `capacity[1]`.
- Because `HidingFriPcs` already requires 128 base rows (256 ZK rows) for its hiding budget, using full domain-separated sponges across 49 active rows costs **zero extra trace height**.

### Decision G: Strict Cross-Stage Secret Persistence & In-Circuit Rate-Limit Range Proof
- `user_secret` and `device_secret` sit in persistent trace columns constrained by `next == local` on every transition `0..127`. A prover cannot mix credentials between the Merkle leaf, the nullifier, and the TLS channel tag.
- `rate_slot ∈ [0, 15]` is decomposed into 4 boolean-constrained bits (`b * (1 - b) == 0`), allowing up to 16 unlinkable logins per epoch per verifier domain while making replay or rate-limit overflow mathematically impossible.
