# Security Policy & Cryptographic Audit Posture

## Current Audit Status (Honest Disclosure)

**Legion-PQ `v0.1.0`** is an open-source reference implementation composed from audited/standardized cryptographic primitives (`Plonky3 v0.8.0`, `fips205 v0.5.0` NIST SLH-DSA, `blake3`, `argon2`, `chacha20poly1305`, `rustls`). However, the composed protocol and custom `LegionPqAuthAir` circuit have **not yet undergone an independent third-party cryptographic audit** and should not be deployed as the sole control for regulated financial or life-safety systems without external review.

## Formal Soundness & Zero-Knowledge Guarantees

- **Post-Quantum Credential & Proof Soundness:** `100%` symmetric hash assumptions (`Keccak-256`, `SHAKE256`, `BabyBear Poseidon2`, `BLAKE3`) — zero RSA, zero elliptic curves, zero bilinear pairings, zero lattices, zero trusted setup.
- **Programmatically Verified Soundness (`p3-security`):**
  - **Proven Johnson List-Decoding Soundness (`ePrint 2024/1553` + `2026/2056`):** `103 bits`
  - **Conjectured Random-Words Soundness (`ePrint 2025/2010`):** `128 bits`
- **Statistical Zero-Knowledge:** `HidingFriPcs` (`ePrint 2024/1037`) + `MerkleTreeHidingMmcs` (`248-bit` OS-seeded leaf salts, `ePrint 2016/116`).
- **Key Custody Separation:**
  - `legion-pq-sidecar` stores **zero private keys, zero admin tokens, and zero user identities** in memory or on `/data`.
  - `legion-issuer` keeps the FIPS 205 `SLH-DSA` signing key offline inside an `Argon2id (64 MiB) + ChaCha20-Poly1305` AEAD vault.
  - `legion-connect` encrypts device credentials at rest (`Argon2id + ChaCha20-Poly1305`), binds exclusively to `127.0.0.1` by default, and enforces `Sec-Fetch-Site` / `Origin` / `SameSite=Strict` browser CSRF protections.

## Outer TLS 1.3 Note

Legion-PQ runs on top of TLS 1.3 and binds ZK proofs to RFC 9266 Exported Keying Material (`EXPORTER-legion-pq-auth-v1`). The built-in pure-Rust `rustls-rustcrypto` provider uses classical TLS 1.3 key exchange (`X25519`/`P-256`) for `FROM scratch` musl portability; deployments requiring post-quantum transport confidentiality (`X25519MLKEM768`) should terminate or tunnel via `rustls` (`aws-lc-rs`) or Cloudflare PQ-TLS while preserving RFC 9266 channel binding.

## Reporting a Vulnerability

Please report suspected vulnerabilities privately via GitHub Security Advisories rather than public issues.
