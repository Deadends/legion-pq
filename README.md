# Legion-PQ

[![CI & Container Build](https://github.com/Deadends/legion-pq/actions/workflows/ci.yml/badge.svg)](https://github.com/Deadends/legion-pq/actions/workflows/ci.yml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)
[![Status: v0.1.0 Experimental](https://img.shields.io/badge/status-v0.1.0%20experimental%20%2F%20pre--audit-amber.svg)](#what-is-not-done-yet-blunt-limitations)

**Hash-only post-quantum anonymous credentials, zero-knowledge device revocation, and a zero-secret edge TLS 1.3 reverse-proxy sidecar.**

- **Cryptographic assumptions for identity soundness:** Symmetric hashes only (`Keccak-256` / SHA-3, `NIST FIPS 205 SLH-DSA-SHAKE-128s`, `BabyBear Poseidon2`, `BLAKE3`). **Zero RSA, zero elliptic curves, zero pairings, zero lattices, zero trusted setup.**
- **Formal STARK soundness (`p3-security`):** **103-bit proven** (Johnson list-decoding, ePrint 2024/1553 + 2026/2056) / **128-bit conjectured** (ePrint 2025/2010), with statistical zero-knowledge via `HidingFriPcs` + `MerkleTreeHidingMmcs` (248-bit OS-seeded leaf salts).
- **Runtime footprint:** `3.8 MB` static musl Linux binary (`FROM scratch` container, non-root `UID 65532`, no shell, ~`3.7 MB` RSS RAM at idle).

---

## 1. What Problem This Actually Solves (and What It Does Not)

Most "zero-knowledge auth" projects either solve a fake problem or collapse under basic cryptographic review. Here is the exact boundary of what Legion-PQ does:

### What it does **NOT** do
- **It does not replace TLS 1.3 transport encryption.** Modern web sessions already protect data-in-transit against harvest-now-decrypt-later attacks using `X25519 + ML-KEM-768 + AES-256-GCM`. You cannot replace key exchange with a zero-knowledge proof (Impagliazzo–Rudich separation). Legion-PQ runs **on top of TLS 1.3** and binds every login proof to the active TLS connection's RFC 9266 Exported Keying Material (`EXPORTER-legion-pq-auth-v1`).

### What it **DOES** solve
1. **Post-quantum-sound anonymous credentials with instant ZK revocation:**
   Classical anonymous credentials (`BBS+`, `Groth16` / Microsoft Crescent, `PrivacyPass`, `Ring VRFs`) run in 2 ms with <500 B proofs, and you should use them if you only care about classical soundness. Their weakness is that once a cryptographically relevant quantum computer breaks elliptic curves and pairings, an attacker can **forge arbitrary valid credentials in real time**. Lattice-based credentials avoid Shor's algorithm, but share the exact same structured-lattice (`Module-LWE/SIS`) monoculture as `ML-KEM` and `ML-DSA`. Legion-PQ anchors credential soundness strictly in hash functions (`Plonky3` STARKs + `FIPS 205 SLH-DSA`).
2. **Zero secrets on the public edge server:**
   Traditional auth gateways hold session signing keys, OAuth secrets, admin API tokens, or password hashes on the internet-facing server. `legion-pq-sidecar` stores **zero private keys, zero admin bearer tokens, and zero user lists** in RAM or on disk. The `SLH-DSA` signing key lives exclusively offline on the administrator's machine inside an `Argon2id (64 MiB) + ChaCha20-Poly1305` vault. Even a full disk snapshot of the public VM reveals only public Merkle roots and spent nullifiers.
3. **Eliminating replayable static session cookies and PQ signature bloat:**
   Putting a 170 KB STARK proof or multi-kilobyte post-quantum JWT on every HTTP request breaks browser cookie/header limits and kills throughput. Legion-PQ runs the STARK proof **once per login (~50 ms)** and bootstraps a **64-byte Signal-style BLAKE3 forward-secure sliding-window ratchet** (`0.70 µs/req`). Every HTTP request carries a single-use per-counter MAC bound to the HTTP method and path—tolerating up to 64 out-of-order parallel browser requests while rejecting 100% of captured token replays.

---

## 2. Where to Use It — and Where NOT to Use It

| Scenario | Fit | Why |
| :--- | :--- | :--- |
| **Private trading consoles, internal dashboards, admin panels** (Streamlit, FastAPI, Grafana, internal tools on cloud VMs) | **Strong fit** | Drop-in reverse proxy requires zero changes to the upstream app, exposes zero unauthenticated app surface to internet scanners, and uses ~3.7 MB RAM. |
| **Compartmentalized / privacy-sensitive operator portals** | **Strong fit** | The edge verifier proves *"an active, non-revoked device authenticated"* without learning *which* enrolled device logged in (`k`-anonymous 1,024-leaf bucket sync + unlinkable scoped nullifiers). |
| **Zero-secret edge deployments on untrusted VPS / cloud hosts** | **Strong fit** | Full VM compromise leaks zero signing keys, zero user tables, and zero reusable bearer cookies. |
| **Post-quantum anonymous credential R&D** | **Strong fit** | Clean ~3,500-line Rust reference implementation using Plonky3 `v0.8` `HidingFriPcs` + NIST FIPS 205 `SLH-DSA`. |
| **Public consumer websites needing zero-install phone/browser login** | **Bad fit today** | Clients currently must run the local `legion_connect` binary with a `.legionkey` file. There is no in-browser WebAssembly prover yet. |
| **High-throughput HTTP/2 or gRPC microservices** | **Not supported yet** | The built-in reverse proxy currently speaks bounded **HTTP/1.1 + WebSocket upgrades** (`101 Switching Protocols`) only. |
| **Regulated financial / medical / life-safety production as sole control** | **Do not use yet** | `v0.1.0` has not undergone an independent third-party cryptographic or network-parser audit. |

---

## 3. Architecture & Protocol Flow

```text
  Offline Admin (`legion_issuer`)
    │  Holds FIPS 205 SLH-DSA-SHAKE-128s signing key in Argon2id + ChaCha20-Poly1305 vault
    │  Maintains Depth-20 Poseidon2 Epoch Active Tree (1,048,576 credential slots)
    │  Enrolls or revokes a device -> signs ONE 32-byte Epoch Root (7,856 B signature)
    │  Pushes signed root + k-anonymous 1,024-leaf buckets over TLS 1.3 (zero shared admin secret)
    ▼
  Public Edge (`sidecar` — FROM scratch, UID 65532, ~3.7 MB RAM, ZERO secrets on disk)
    │  Verifies SLH-DSA signature against static 32-byte LEGION_ISSUER_PK
    │  Persists public epoch root, buckets, and spent nullifiers to /data/verifier_state.bin
    ▲
    │  1. Sync 1,024-leaf bucket (~4–32 KB) & compute 20-level Merkle path offline
    │  2. Request TLS 1.3 RFC 9266 Exporter-bound challenge
    │  3. Prove in ~50 ms (Plonky3 Hiding-FRI STARK, 169.4 KB, 479 degree-3 constraints):
    │       • leaf = Sponge3(DOM_LEAF, u_sec, d_sec, attr_hash) ∈ signed Epoch Root
    │       • rate_slot ∈ [0..15] (in-circuit 4-bit boolean range proof)
    │       • scope_nullifier = Sponge3(DOM_NULLIFIER, epoch, u_sec, domain_hash, rate_slot)
    │       • channel_tag = Sponge3(DOM_CHANNEL, epoch, u_sec, d_sec, tls13_channel_binding)
    │  4. Receive SessionGrant -> step 64-byte BLAKE3 64-packet sliding-window ratchet per request
    │
  Client Device (`legion_connect`)
    │  Decrypts `.legionkey` in RAM (ZeroizeOnDrop), binds local loopback (127.0.0.1),
    │  enforces Sec-Fetch-Site / Origin / SameSite=Strict CSRF guards, and tunnels
    │  standard browser HTTP/1.1 + WebSockets seamlessly to the shielded upstream app.
```

---

## 4. Adapting Legion-PQ to Any Existing Web App

**Upstream code changes required: zero.** Any web application that listens on `127.0.0.1:<port>` (or inside an isolated Docker network) and speaks HTTP/1.1 + WebSockets works behind `sidecar` untouched.

| Binary | Runs on | Role & Secret Custody |
| :--- | :--- | :--- |
| `legion_issuer` | Admin workstation (offline) | Initializes authority, issues encrypted `.legionkey` files, revokes lost devices, pushes SLH-DSA-signed epochs |
| `sidecar` | Public VM / Docker / K8s pod | Terminates TLS 1.3, verifies STARK proofs & 64-byte ratchet tokens, proxies HTTP/1.1 + WebSockets (**holds zero secrets**) |
| `legion_connect` | Authorized client laptop | Unlocks `.legionkey` in memory and exposes a hardened `http://127.0.0.1:<port>` tunnel for Chrome/Firefox/CLI tools |

### Option A: Docker Compose (`FROM scratch` sidecar)

Your upstream container publishes **no ports** to the host; the only way in is through `legion-sidecar` on port `9443`.

```bash
# 1. Build the CLI tools locally (or download from GitHub Releases)
cargo build --release --bin legion_issuer --bin legion_connect

# 2. On your offline admin machine: initialize the encrypted SLH-DSA authority vault
export LEGION_VAULT_PASS="<strong-admin-vault-passphrase>"
./target/release/legion_issuer init --vault issuer.vault --domain app.legion.local
# -> Prints: LEGION_ISSUER_PK=<64-char hex>

# 3. Generate TLS 1.3 certificates (or use ACME/internal PKI) and launch compose.yaml
sh scripts/gen-certs.sh app.legion.local 127.0.0.1
# Move certs/ca_key.pem offline immediately after generating leaf certs.
LEGION_ISSUER_PK=<64-char hex> docker compose up -d --build

# 4. Enroll a user device and push Signed Epoch #2 to the edge sidecar
export LEGION_KEY_PASS="<strong-device-key-passphrase>"
./target/release/legion_issuer add \
  --vault issuer.vault \
  --label alice-laptop \
  --out alice.legionkey \
  --ca certs/ca.pem \
  --push 127.0.0.1:9443

# 5. On the user's laptop: start the local zero-trust connector
LEGION_KEY_PASS="<strong-device-key-passphrase>" ./target/release/legion_connect \
  --server 127.0.0.1:9443 \
  --key alice.legionkey \
  --local 127.0.0.1:18501
# -> Open http://127.0.0.1:18501 in any browser (HTTP + WebSockets work natively).
```

### Day-2 Operations (Revocation & Epoch Renewal)

```bash
# Instant revocation when a laptop is lost or an operator leaves (takes effect immediately on push):
./target/release/legion_issuer revoke \
  --vault issuer.vault \
  --label alice-laptop \
  --ca certs/ca.pem \
  --push edge.example.com:9443

# Periodic epoch root refresh (default TTL is 30 days; override via --ttl <seconds>):
./target/release/legion_issuer publish \
  --vault issuer.vault \
  --ca certs/ca.pem \
  --push edge.example.com:9443

# Audit enrolled & revoked blind leaf indices in the offline vault:
./target/release/legion_issuer list --vault issuer.vault
```

### Option B: Bare-Metal Linux VM (`3.8 MB` static musl binary)

1. Bind your existing web app (`uvicorn`, `streamlit`, `node`, `grafana`, `go`) strictly to `127.0.0.1:8501` and close public firewall bypass ports (`80`, direct `8501`).
2. Cross-compile or download the static `sidecar` binary (`cargo build --release --target x86_64-unknown-linux-musl --bin sidecar`).
3. Run `sidecar` under `systemd` with `LEGION_ISSUER_PK=<64-hex>`, `LEGION_UPSTREAM=127.0.0.1:8501`, `LEGION_LISTEN=0.0.0.0:9443`, and `LEGION_DATA_DIR=/var/lib/legion-pq`.

---

## 5. Measured Benchmarks & Formal Soundness

Measured on a **2-core consumer laptop CPU** (`Intel Core i3-1115G4 @ 3.00 GHz`, `rustc 1.100.1`, `--release`, `lto = "thin"`). Reproduce on your own hardware with `cargo run --release --bin benchmark`.

| Metric | Legion v1 (`Halo2` / Pasta) | Classical `BBS+` / `Crescent` | **Legion-PQ (`v0.1.0`)** |
| :--- | :--- | :--- | :--- |
| **Post-Quantum Sound?** | **No** (Pasta ECDLP) | **No** (Elliptic pairings) | **Yes (100% hash-only)** |
| **Lattice Assumptions?** | None | None | **None** |
| **Trusted Setup Required?** | No | No (`BBS+`) / Yes (`Groth16`) | **No (transparent deterministic)** |
| **Formal Soundness (`p3-security`)** | Unverified (had underconstrained bugs) | ~128-bit classical | **103-bit proven / 128-bit conjectured** |
| **Zero-Knowledge Hiding** | Broken (`nullifier == leaf`) | Statistical ZK | **`HidingFriPcs` + 248-bit OS leaf salts** |
| **Client Login Prove Latency** | ~240,000 ms (~4 min WASM) | ~2 ms | **37.7 ms min / 50.3 ms avg** |
| **Server Login Verify Latency** | ~10 ms | ~2–3 ms | **2.42 ms min / 2.65 ms avg** |
| **Login Proof Wire Size** | ~3.5 KB | ~0.2–0.5 KB | **169.4 KB** *(once per session)* |
| **Per-Request Auth Overhead** | Static session ID | Cookie / JWT | **64 bytes (`0.70 µs/req`, 1.43M req/s)** |
| **Zero-Knowledge Revocation** | Leaked per-user device root | Requires pairing accumulator | **Built-in (Depth-20 Epoch Active Tree)** |
| **Edge Server Secrets at Rest** | Session keys / DB | Verifier keys / session secrets | **Zero secrets (`~3.7 MB` RSS RAM)** |

---

## 6. Verification & Adversarial Test Coverage

Run the full 16-test adversarial soundness and protocol security suite:

```bash
cargo test --release --test security_suite -- --nocapture
cargo run --release --bin benchmark
```

What is actually tested and verified today:
- **16/16 adversarial unit & integration tests (`tests/security_suite.rs`):**
  - Unregistered credential forgery & tampered `epoch_root` public input rejection
  - Raw STARK execution-trace witness splitting (`user_secret` swapped mid-trace between Merkle leaf rows and nullifier rows)
  - Non-boolean Merkle `dir_bit` injection (`dir_bit = 2`) and rate-limit overflow (`slot_bits[0] = 17`)
  - Forged `SLH-DSA` epoch signatures, monotonic epoch-rollback attacks, non-canonical `epoch_id >= BabyBear::ORDER_U32`, and pre-deserialization `>256 KiB` proof DoS payloads
  - Instant device revocation across epoch transitions while unrevoked devices in the same bucket continue undisturbed
  - Active MITM TLS 1.3 RFC 9266 Exporter channel hijacking and cross-domain phishing replay
  - Nullifier replay rejection and unlinkability across rate slots (`0..15`), domains, and epochs
  - Signal-style 64-packet sliding-window out-of-order browser burst handling, 100% consumed-token replay rejection, and unauthenticated counter-jump DoS protection
  - Cross-machine deterministic STARK preprocessing (`setup_preprocessed`) and zero-secret disk snapshot persistence across sidecar restarts
- **Live internet validation:** Verified end-to-end from a Windows laptop over WAN to an Ubuntu 24.04 cloud VM (`952 MiB` RAM) shielding a live Python/Uvicorn/Streamlit application (HTML + static bundles + `101 Switching Protocols` WebSockets).

---

## 7. What Is NOT Done Yet (Blunt Limitations)

Do not adopt Legion-PQ blind to its current engineering limits:

1. **No independent third-party audit yet:** While `Plonky3`, `fips205`, `blake3`, `argon2`, `chacha20poly1305`, and `rustls` are established crates, our 479-constraint `LegionPqAuthAir` (`src/air.rs`), protocol state machine (`src/protocol.rs`), and minimal HTTP/1.1 framing (`src/gateway.rs`) have **not** been audited by an external cryptography firm.
2. **Client binary required (`legion_connect`):** Browsers do not natively speak RFC 9266 exporter-bound STARK challenges or 64-byte ratcheting headers. Until an in-browser WebAssembly prover + Service Worker / OAuth-bridge mode is built, every user device needs `legion_connect` and its `.legionkey` file.
3. **169.4 KB login proof size:** Hash-based FRI STARKs are ~300x larger on the wire than pairing-based Groth16/BBS+ proofs. This cost is paid **once per login** (~50 ms CPU, 169 KB upload), after which requests are 64 bytes. Migrating the polynomial commitment scheme from FRI to **WHIR** (`whir-p3` once stabilized) is expected to cut login proof size to ~40–65 KB and verification below 0.5 ms.
4. **Outer TLS 1.3 key exchange in the `FROM scratch` build:** To compile a zero-C-dependency static musl binary, `src/gateway.rs` uses `rustls-rustcrypto`, which negotiates classical ECDHE (`X25519` / `P-256`) for outer TLS 1.3 transport encryption while keeping *authentication soundness* 100% hash-based post-quantum. Deployments requiring post-quantum transport confidentiality (`X25519MLKEM768`) today should build `rustls` with `aws-lc-rs` or terminate behind a PQ-TLS edge that forwards RFC 9266 bindings.
5. **HTTP/1.1 + WebSockets only:** The built-in reverse proxy does not yet proxy HTTP/2, HTTP/3, or raw gRPC streams, and buffers non-WebSocket HTTP responses up to `8 MiB`.

---

## 8. Repository Layout

```text
src/
  primitives.rs        # BabyBear Poseidon2-16 domain-separated sponge, Grain-LFSR constants, Secret248
  air.rs               # Degree-3 LegionPqAuthAir (479 constraints, embedded Poseidon2Air, schedule columns)
  stark.rs             # Plonky3 HidingFriPcs + MerkleTreeHidingMmcs (Keccak-256, BabyBear^5) + p3-security
  merkle.rs            # Sparse depth-20 Epoch Active Merkle Tree + k-anonymous 1,024-leaf BucketSnapshot
  issuer.rs            # NIST FIPS 205 SLH-DSA-SHAKE-128s Epoch Root Authority
  protocol.rs          # RFC 9266 channel binding, nullifier guard, 64-packet sliding-window BLAKE3 ratchet
  vault.rs             # Argon2id (64 MiB) + ChaCha20-Poly1305 AEAD encrypted offline vault & .legionkey
  gateway.rs           # Pure-Rust TLS 1.3 config, RFC 9266 exporter, bounded HTTP/1.1 framing
  bin/
    sidecar.rs         # Zero-secret edge TLS 1.3 + WebSocket reverse-proxy sidecar
    legion_issuer.rs   # Offline encrypted admin authority CLI (init, add, revoke, publish, list)
    legion_connect.rs  # Hardened 127.0.0.1 loopback browser HTTP + WebSocket connector
    benchmark.rs       # Formal p3-security soundness report + hardware latency benchmark runner
    live_client.rs     # 7-phase live network verification & adversarial regression runner
tests/
  security_suite.rs    # 16 adversarial soundness, forgery, MITM, replay, revocation & ratchet tests
docs/
  CRYPTOGRAPHIC_SPECIFICATION.md   # Formal mathematical & constraint specification
  ARCHITECTURE_DEBATE.md           # Design debate vs. BBS+, Groth16/Crescent, PrivacyPass, lattices & Halo2
Dockerfile             # Multi-stage static musl build -> FROM scratch non-root (UID 65532) runtime image
compose.yaml           # Drop-in zero-exposed-port Docker Compose deployment template
SECURITY.md            # Audit disclosure, soundness parameters & vulnerability reporting policy
```

---

## License

Licensed under either of:

- **Apache License, Version 2.0** ([LICENSE-APACHE](LICENSE-APACHE) or http://www.apache.org/licenses/LICENSE-2.0)
- **MIT License** ([LICENSE-MIT](LICENSE-MIT) or http://opensource.org/licenses/MIT)

at your option.
