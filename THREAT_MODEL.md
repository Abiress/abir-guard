# Abir-Guard Threat Model

**Version:** 4.4 Validation Programme (`v4.3.2` codebase + v4.4 hardening)  
**Date:** 2026-12-14  
**Organization:** Artificial Quantum Dyson Intelligence Private Limited (AQDI) — https://aqdi.world  
**Author:** Abir Maheshwari (Founder & Managing Director, AQDI · india@aqdi.world)  
**Classification:** Public

---

## 1. System Overview

Abir-Guard is a quantum-resistant encryption vault for AI agent memory. It implements NIST-standard Post-Quantum Cryptography (PQC) to protect sensitive agent data — API keys, credentials, banking data, and proprietary IP — from Harvest Now, Decrypt Later (HNDL) attacks.

### 1.1 Components

| Component | Trust Level | Location |
|-----------|-------------|----------|
| Local OS Kernel | Trusted | Host machine |
| Abir-Guard Vault | Trusted | User-space application |
| AI Agent (LangChain/CrewAI) | Partially Trusted | User-space |
| LLM Provider (OpenAI/Anthropic) | **Untrusted** | External API |
| Network (MCP transport) | **Untrusted** | Local/External |
| Filesystem (encrypted data) | **Untrusted** | Disk storage |
| Remote Attestation Verifier | Partially Trusted | External/internal service |

### 1.2 Lifecycle & Assurance Security Controls

| Component | Trust Level | Purpose |
|-----------|-------------|---------|
| CRL (Revocation List) | Trusted | Tamper-evident key revocation via HMAC-SHA256 signatures |
| Key Rotation Manager | Trusted | Automated key lifecycle management with version retention |
| Strict NIST Profile Validator | Trusted | Policy enforcement gate blocking non-NIST algorithms (uncertified software check, not CMVP FIPS 140-3 validated) |
| Experimental Timing Hardening | Partially Trusted | Experimental Laplace noise injection & monotonic latency watchdog (not a proven side-channel defense) |
| Attestation Verifier | Partially Trusted | Fail-closed runtime integrity verification |

---

## 2. Trust Boundaries

```
┌─────────────────────────────────────────────────────────────┐
│                    TRUSTED ZONE (Local OS)                   │
│                                                             │
│  ┌──────────────┐    ┌──────────────┐    ┌───────────────┐  │
│  │  OS Kernel   │────│ Abir-Guard   │────│ AI Agent      │  │
│  │  (RAM, RNG)  │    │   Vault      │    │ (LangChain)   │  │
│  └──────────────┘    └──────────────┘    └───────────────┘  │
│         │                    │                    │          │
│         │              ┌─────┴──────┐             │          │
│         │              │ Encryption │             │          │
│         │              │ Engine     │             │          │
│         │              └─────┬──────┘             │          │
│         │              ┌─────┴──────┐             │          │
│         │              │ Runtime    │             │          │
│         │              │ Security   │             │          │
│         │              │ CRL/Attest │             │          │
│         │              └────────────┘             │          │
└─────────┼──────────────────┼──────────────────────┼──────────┘
          │                  │                      │
          ▼                  ▼                      ▼
    ┌──────────┐    ┌──────────────────┐    ┌──────────────┐
    │ Hardware │    │  Disk Storage    │    │ LLM Provider │
    │ (TPM)    │    │  (ciphertext)    │    │ (UNTRUSTED)  │
    └──────────┘    └──────────────────┘    └──────────────┘
```

### 2.1 Trusted Components

- **Local OS Kernel:** Provides entropy (`/dev/urandom`, `CryptGenRandom`), process isolation, and memory protection.
- **Abir-Guard Vault:** The sole component that handles plaintext keys and performs cryptographic operations.
- **CRL / Key Rotation / FIPS Validator:** Internal security gates that operate on trusted key state.

### 2.2 Untrusted Components

- **LLM Provider:** Treated as adversarial. No plaintext secrets are ever transmitted.
- **Network:** MCP transport (stdio or HTTP) is considered observable. All secrets are encrypted before transmission.
- **Filesystem:** Encrypted data at rest is assumed accessible. Without the vault's in-memory keys, ciphertext is computationally infeasible to decrypt.

---

## 3. Threat Actors

| Actor | Capability | Goal | Mitigation |
|-------|-----------|------|------------|
| **Passive Eavesdropper** | Monitor network/disk logs | Harvest encrypted data for future quantum decryption | ML-KEM-1024 (quantum-resistant) |
| **Active MITM** | Intercept/modify MCP traffic | Inject commands or replace ciphertext | AES-256-GCM authenticated encryption |
| **Compromised LLM** | Access agent conversation history | Extract API keys from plaintext memory | Zero-token exposure design |
| **Side-Channel Attacker** | Measure timing/power/cache | Derive keys from encryption latency | Experimental latency watchdog + timing jitter (requires external verification; underlying OS/C/Rust libs govern constant-time execution) |
| **Insider Threat** | Access development environment | Introduce backdoors or weaken crypto | Code review, GPG-signed commits, audit chain |
| **Key Compromise** | Stolen or leaked key material | Decrypt historical ciphertext | CRL revocation + auto key rotation |
| **Runtime Tampering** | Modify vault binary or environment | Bypass encryption or extract keys | Remote attestation + environment sanity checks |
| **Algorithm Policy Downgrade** | Force classical fallback or unapproved ciphers | Weaken cryptographic strength | Strict profile mode + `fips_mode` fail-closed gate blocks classical fallback |
| **Rootkit/Malware** | Full OS-level compromise | Extract keys from RAM | **Not mitigated** (see assumptions) |

---

## 4. Security Assumptions

### 4.1 In-Scope Assumptions

1. **Local RAM is clean:** The user's machine is not compromised by a kernel-level rootkit that reads arbitrary memory pages.
2. **Entropy sources are honest:** OS-level RNGs (`/dev/urandom`, `CryptGenRandom`) are not backdoored.
3. **Correct implementation:** Cryptographic primitives (AES-GCM, SHA-256, X25519, ML-DSA-65) are correctly implemented by underlying libraries.
4. **User controls the vault:** The vault runs with appropriate user-level permissions.
5. **Differential privacy parameters are set correctly:** Epsilon values are within the recommended range (0.1–1.0) for cryptographic applications.
6. **Attestation verifier has known-good baselines:** Binary hashes and environment profiles are registered before verification begins.

### 4.2 Out-of-Scope (Not Protected)

1. **Physical access attacks:** Cold-boot attacks, DMA extraction from running hardware.
2. **Compromised OS:** Kernel rootkits or hypervisor-level malware can read any user-space memory.
3. **Social engineering:** Phishing, keyloggers, credential theft outside the vault's scope.
4. **Supply chain attacks:** Compromised upstream dependencies (mitigated by Dependabot and lock files).

---

## 5. Cryptographic Design

### 5.1 Hybrid KEM Architecture

```
┌──────────────────────────────────────────────────────┐
│              Hybrid Key Encapsulation                 │
│                                                      │
│  ML-KEM-1024 (NIST FIPS 203)  +  X25519 (Classical) │
│                                                      │
│  Security: Both must be broken to compromise          │
│  - If ML-KEM weakened → X25519 holds                │
│  - If X25519 broken (quantum) → ML-KEM holds        │
└──────────────────────────────────────────────────────┘
                          │
                          ▼
┌──────────────────────────────────────────────────────┐
│              Key Derivation (Argon2id)               │
│                                                      │
│  Input: Passphrase + random salt                     │
│  Params: 64MB memory, 3 iterations, 4 parallelism   │
│  Output: 256-bit AES key                            │
└──────────────────────────────────────────────────────┘
                          │
                          ▼
┌──────────────────────────────────────────────────────┐
│              Envelope Encryption                     │
│                                                      │
│  Algorithm: AES-256-GCM (NIST FIPS 197)             │
│  Nonce: 96-bit random (per-message unique)          │
│  Auth Tag: 128-bit (integrity + authenticity)       │
└──────────────────────────────────────────────────────┘
```

### 5.2 ML-DSA-65 Digital Signatures (NIST FIPS 204)

- **Security Category 3** (equivalent to AES-192)
- **Constant-time signing** to prevent timing side-channels
- **Key sizes**: 4032 bytes (signing), 1952 bytes (verifying), 3309 bytes (signature)
- **Vault storage**: Signing keys encrypted with Argon2id + AES-256-GCM

### 5.3 Zero-Copy Memory Policy

**Core Philosophy:** *Never store the raw key and the plaintext data in the same memory page.*

| Operation | Memory Behavior |
|-----------|----------------|
| Key Generation | Keys generated in isolated heap allocation |
| Encryption | Plaintext → ciphertext; key zeroized after use |
| Decryption | Ciphertext → plaintext in isolated buffer; key zeroized after use |
| Key Rotation | Old keys wiped from memory before new keys generated |
| Cache | Encrypted data only; never plaintext in cache |

### 5.4 Memory Zeroization

- **Python:** `cryptography` library handles internal zeroization; key lifetime minimized
- **Rust:** `zeroize` crate with `Zeroize` and `ZeroizeOnDrop` traits

---

## 6. Key Lifecycle & Compliance Controls

### 6.1 Key Revocation (CRL)

**Threat:** A compromised key remains valid indefinitely, allowing an attacker to decrypt historical data.

**Mitigation:**
- HMAC-SHA256 signed revocation list
- Tamper detection: any modification to entries invalidates the signature
- Revocation reasons tracked: compromised, rotated, retired, policy
- Revoked keys are rejected by encryption and decryption operations

**Residual Risk:** If the revocation key itself is compromised, an attacker could create fake CRL entries or remove legitimate revocations. Mitigation: store revocation key in HSM or protected memory.

### 6.2 Automatic Key Rotation

**Threat:** Long-lived keys accumulate usage, increasing the attack surface for statistical cryptanalysis and key compromise.

**Mitigation:**
- Time-based expiry: keys automatically expire after configurable lifetime
- Usage-based expiry: keys expire after N operations (encrypt + decrypt)
- Expired keys are marked, new keys generated, and old keys wiped from memory
- Metadata tracks created_at, last_used_at, operation counts

**Residual Risk:** Rotation does not re-encrypt historical ciphertext. If a pre-rotation key is compromised, data encrypted before rotation is still readable.

### 6.3 Strict NIST-Algorithm Profile Mode

> **Assurance Disclosure:** Software strict-profile enforcement selects NIST-standardized algorithms (`ML-KEM`, `ML-DSA`, `SLH-DSA`, `AES-256-GCM`, `SHA-2`/`SHA-3`/`SHAKE`). Abir Guard does **not** hold a NIST CMVP FIPS 140-3 module certificate.

**Threat:** Non-approved, legacy, or downgraded algorithms reduce cryptographic strength.

**Mitigation:**
- Blocks silent classical fallbacks (e.g., X25519 fallback disabled across all `MLKEM1024` instances once `enable_fips_mode()` is active)
- Enforces minimum AES key length (256 bits) and 96-bit nonces
- Restricts hashing in compliance profiles to `SHA-256`, `SHA-384`, `SHA-512`, `SHA3-256`, `SHA3-384`, `SHA3-512`, and `SHAKE-128/256` (`BLAKE3` excluded from NIST/CNSA profiles)
- Requires minimum passphrase length enforcement for key derivation
- Logs policy enforcement checks to the immutable audit chain

**Algorithm Alignment (Software Implementation):**
- Encryption: `AES-256-GCM` / `AES-256-GCM-SIV` (SP 800-38D / RFC 8452)
- NIST-Aligned Key Derivation: `HKDF-SHA256` / `HKDF-SHA384` (SP 800-56C) & `PBKDF2-HMAC`
- Non-FIPS Password Hashing (General Profiles Only): `Argon2id` (memory-hard; explicitly **not** FIPS-approved)
- Hashing: `SHA-256`, `SHA-384`, `SHA-512`, `SHA3-256`, `SHA3-384`, `SHA3-512`, `SHAKE-128/256`
- Digital Signatures: `ML-DSA-44/65/87` (FIPS 204), `SLH-DSA` (FIPS 205)
- KEM: `ML-KEM-512/768/1024` (FIPS 203)
- RNG: OS CSPRNG (`/dev/urandom`, OS `getrandom`)

### 6.4 Experimental Timing & Entropy Obfuscation

> **Assurance Disclosure:** Mixing Laplace noise into software timing samples (`DifferentialEntropyCollector`) and enforcing a 200 ms latency threshold (`Security Watchdog`) are **experimental hardening techniques only**. They do **not** constitute proven constant-time side-channel protection.

**Mitigation & Bounds:**
- Calibrated Laplace noise mixed with OS CSPRNG (`/dev/urandom`, OS `getrandom`) via SHA-256 post-processing
- Constant-time comparison functions (`hmac.compare_digest`, `subtle::ConstantTimeEq`) prevent branching timing leaks on MAC/tag verification
- Random delay injection is intended strictly for experimental research workflows

### 6.5 Remote Attestation

**Threat:** An attacker modifies the vault binary, injects malicious libraries (LD_PRELOAD), or tampers with the runtime environment to extract keys.

**Mitigation:**
- Binary integrity check: SHA-256 hash of running binary verified against known-good baseline
- Environment sanity: LD_PRELOAD, PYTHONPATH, PYTHONINSPECT checked for suspicious values
- Memory canaries: Random values verified to detect memory tampering
- Challenge-response: Fresh attestation challenges prevent replay attacks
- Freshness window: Challenges expire after 5 minutes

**Residual Risk:** If the known-good binary hash is never registered (first-run scenario), attestation defaults to accepting any binary. Attacker with physical access can modify the binary before the initial hash is captured.

---

## 7. Experimental Latency Watchdog (`200 ms`)

### 7.1 Monotonic Latency Threshold

The Python ML-KEM wrapper includes an **experimental latency watchdog** (`HANDSHAKE_TIMEOUT = 200 ms`):

```python
if elapsed > HANDSHAKE_TIMEOUT:  # 200ms
    raise SecurityException("Latency anomaly detected")
```

**Scope & Limitations:** Intended only to detect extreme external process stalls during ML-KEM calls; it is **not** a validated countermeasure against cache-timing, power, or microarchitectural side channels, and may reject slow environments under heavy CPU load.

---

## 8. MCP Security Model

### 8.1 Transport Security

| Transport | Encryption | Threat Model |
|-----------|-----------|--------------|
| stdio | Process isolation | Same-machine only; OS enforces boundaries |
| HTTP (local) | None (plaintext) | Loopback only; network sniffer can observe |
| HTTP (remote) | TLS optional | Remote transport requires TLS certificate |

### 8.2 HTTP Hardening

| Protection | Implementation |
|---|---|
| Authentication | Bearer token (HMAC constant-time comparison) |
| Rate Limiting | 100 requests/minute per IP, token bucket |
| Body Size Limit | 1MB max, 413 on overflow |
| Default Binding | `127.0.0.1` (require `--public` for `0.0.0.0`) |
| TLS Support | Optional SSL cert/key, TLSv1.2+ minimum |
| Security Headers | `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Cache-Control: no-store` |

### 8.3 Data Flow

```
Agent Request → [Plaintext data] → Abir-Guard → [Encrypt locally] → [Ciphertext only] → Agent Memory
                                                                                               │
                                                                                               ▼
                                                                                          LLM Provider
                                                                                       (Never sees plaintext)
```

**Critical Property:** The LLM provider never receives plaintext secrets.

---

## 9. Dependency Security

| Layer | Dependency | Update Mechanism | Risk if Outdated |
|-------|-----------|------------------|------------------|
| Python | `cryptography` | Dependabot | CVE in AES/SHA implementations |
| Python | `argon2-cffi` | Dependabot | KDF vulnerabilities |
| Rust | `aes-gcm`, `sha3`, `hkdf`, `fips204` | `cargo update` | Cryptographic vulnerabilities |
| Rust | `zeroize` | `cargo update` | Sensitive data not properly wiped |
| Build | Rust toolchain | rustup | Compiler-level vulnerabilities |
| Go | Standard library (`crypto/*`) | `go mod tidy` | Stdlib CVEs |

### 9.1 Supply Chain Protections

- **`Cargo.lock`** pinned for reproducible Rust builds
- **`go.sum`** pinned for reproducible Go builds
- **Dependabot** configured for automated dependency updates
- **Secret scanning** (`detect-secrets` & regex audits) enabled to prevent credential leakage
- **Release checksums & SBOM (`SHA256SUMS.txt`, CycloneDX JSON)** verify build provenance

---

## 10. Current Capabilities & Known Limitations (`v4.4 Validation Baseline`)

| Area | Current State | Limitation / Mitigation |
|------|---------------|-------------------------|
| PQC Key Exchange & Signatures | `ML-KEM-512/768/1024` (FIPS 203 with Section 7.2 `< 3329` modulus check), `ML-DSA-44/65/87` (FIPS 204), `SLH-DSA` (FIPS 205), `Merkle-OTS` active in Rust & Python (`pqcrypto`); `HybridKem` binds real `ml_pk` into `HKDF-SHA384`; pure-Go `NewPQCVault()` (`crypto/mlkem`) + `ML-DSA-44/65/87` (`circl/sign/mldsa`); JS `NoblePQCProvider` (`@noble/post-quantum`) fails closed under `requirePq: true` | Go SDK supports `ML-DSA` (`44/65/87`) while `SLH-DSA` remains Python/Rust; JS classical fallback remains opt-in (`requirePq: false`) only |
| File HSM (`abir_hsm.py`), Vault Rotation & CRL | Encrypted via AES-256-GCM + HKDF-SHA256 (`0o600` atomic writes, `O_NOFOLLOW`, explicit salt required without `/etc/machine-id` fallback); `Vault.migrate_ciphertext` blocks downgrades; `RevocationList` signs empty CRLs and requires `>=16B` HMAC key | Compromised old versions remain readable until explicit revocation via CRL; `Merkle-Ots` relies on filesystem `state_file` unless placed on hardware monotonic counters |
| Prompt Injection, MCP & Gateway Boundaries | URL schemes + 302 redirects blocked (`hashicorp_vault.py`); HTTP/ASGI enforce pre-auth per-IP & per-key rate limits, UTF-8 Bearer/signature checks, combined mTLS+Bearer auth, NFKC/confusable/`Mn`/`Mc`/depth-bounded tool screening (`mcp_security.py`), wildcard cross-server deny, single-use `jti` `SecretBroker` tokens, and stripped STDIO environments | Keyword prompt screen is defense-in-depth, not a semantic firewall |
| TEE / QKD / Hardware Modules & Blockchain | SGX/TrustZone quotes, BB84 QKD channel, and smart-contract anchors run as software simulations; `ModelWeightEncryptor` requires explicit KMS provider; `HardwareEnclave` binds `key_id|platform` AAD; `YubiKeyManager` verifies Ed25519 signatures fail-closed without hardcoded PIN | Simulated subsystems require explicit test opt-in (`allow_insecure_mock=True` / `allow_simulated=True`) and vendor hardware drivers for production hardware attestation |
| Space & Energy Domain Protocols (Experimental) | Application-layer models inspired by CCSDS SDLS (with exact 8/16/32/64-bit integer range checks and `u32` leaf-index bounds), IEC 62351 / DNP3-SA, GF(256) FEC, HMAC-bound `DerPrivateAggregator`, and non-zero-slot `TESLA` chains | **Experimental — not validated against formal CCSDS/IEC/DNP3 test specs.** Local filesystem `state_file` cannot detect VM snapshot rollbacks |
| External Validation | Types A & B internal automated + adversarial testing, SAST (`bandit`), audits (`cargo audit`, `pip-audit`, `npm audit`), Go race/fuzz, CycloneDX SBOM + CBOM, and ML-DSA-87 `EVIDENCE_MANIFEST.json` complete under [docs/v4.4/](docs/v4.4/INTERNAL_SECURITY_ASSESSMENT_REPORT.md); audit scope in [THIRD_PARTY_AUDIT_BRIEF.md](THIRD_PARTY_AUDIT_BRIEF.md) | **Type C independent external penetration test and Type D CMVP FIPS 140-3 / NSA CNSA 2.0 certifications have NOT been performed yet** |

---

## 10.1 Known Limits & Operational Constraints (v4.4 Assessment)

1. **Idle-Connection Exhaustion & Same-IP NAT Tradeoff (~300 Sockets):** Without per-IP connection caps (`McpHttpServer` max total = 64, default `max_connections_per_ip=16`) and an upstream reverse proxy (Nginx/Envoy/Caddy), a single peer holding ~300 idle TCP sockets can trigger ~9–10s connection refusal until `request_timeout` reclaims slots. Note also that `max_connections_per_ip` buckets by peer source IP: an attacker behind the **same NAT or corporate proxy IP** can fill that IP's `16`-socket quota and refuse legitimate co-located users until idle timeout reclaim. Always terminate external traffic behind a reverse proxy with `trusted_proxy_ips` configured and upstream connection limits per identity/IP.
2. **Merkle-OTS Rollback Risk:** `MerkleOtsSigner` / `MerkleOtsKeypair` state rollback via VM snapshots or disk backup restores cannot be detected by local `state_file` persistence unless wired to `counter_hook` or TPM NV monotonic counters.
3. **KeywordPromptScreen Heuristic Scope:** `KeywordPromptScreen` is a 7-regex heuristic pre-filter only (`50.0% TPR / 50.0% FPR` on a 24-sample evaluation set in [BENCHMARK_RESULTS/keyword_screen_eval.json](BENCHMARK_RESULTS/keyword_screen_eval.json)); security relies on Vault key isolation, `ToolManifestRegistry`, `SecretBroker`, and HMAC prompt signing.
4. **Uncached Go SDK Verification Requirement:** Running Go SDK checks without `-count=1` can reuse cached unit passes from prior builds; formal evidence runs use `go test -count=1 -v -race ./...`.
5. **Compromise-Resilient Vault (`ResilientVault`), Mobile Adversary & Correlation (`\rho`) Assumptions:**
   - **Development vs. Production Custodian Isolation (`AG-D02`):** `LocalVaultCustodian` instances run inside the same OS process/heap and are classified strictly as **development/testing mode** (`custody_classification == "DEVELOPMENT_IN_PROCESS"`). `ResilientVault(..., production_mode=True)` (or `ABIR_GUARD_ENV=production`) fails closed with `ProductionIsolationError` unless all custodians provide independent process/host isolation (`RemoteServiceCustodian` / hardware custody across separate cloud accounts, credentials, and admins).
   - **Mobile Adversary & Staged Two-Phase Refresh (`AG-D01`):** `refresh_shares()` stages zero-constant polynomial deltas via `prepare_refresh` before committing (`commit_refresh`) with atomic coordinator tx state (`_pending_refresh`) and `resume_pending_refresh()` recovery, rolling back partial prepares so `old_gen` quorum survives faults/timeouts.
   - **Verified Epoch Destruction (`AG-D03`):** `destroy_epoch()` revokes slot keys under valid `RevocationReason.RETIRED`, verifies CRL entries + key deletion, blocks previously copied `Ciphertext` handles (`_vault.retrieve`), and raises `EpochDestructionError` on any custodian revocation failure without reporting false success.
   - **Best-Effort Python Memory Clearing & Host RAM Assembly (`AG-D04`):** Python `_best_effort_clear_bytearray()` overwrites temporary mutable `bytearray` buffers only; immutable `bytes` (`K`, `sk`, `dek`, `plaintext`) and C-extension crypto heap allocations remain subject to CPython GC until native Rust (`zeroize`) or HSM/enclave execution is used. `reveal()` still transiently assembles `K` and `sk` in requesting-host RAM.
   - **Correlated Failures Dominate ($\rho$):** As quantified in [docs/ABIRATICS.md](docs/ABIRATICS.md), shared cloud accounts, shared IAM/SSO tenants, or shared CI/CD across $\ge t$ custodians raises epoch breach probability disproportionately relative to shorter rotation periods.
   - **Verifiable Shares & Write Authentication:** `ResilientVault` avoids Shor-vulnerable discrete-log VSS and pairs ML-DSA-87 manifest signatures with salted `SHA3-256` share commitments plus ML-DSA record authentication. See verified results in [docs/RESILIENCE_MATRIX.md](docs/RESILIENCE_MATRIX.md).

---

## 11. Audit Trail

| Date | Change | Author |
|------|--------|--------|
| 2026-05-03 | Initial threat model (v1.0.0) | Abir Maheshwari |
| 2026-05-04 | v2.0.0–v3.0.0: ML-DSA-65, Shamir, Argon2id, CRL, rotation, FIPS mode, Go SDK | Abir Maheshwari |
| 2026-12-13 | v3.4.0–v3.6.0: Cryptographic profiles, FIPS 203/204/205, AES-256-GCM-SIV, Space/Energy/Telecom/V2X suites, fail-closed simulation guards, persisted Merkle-OTS state, AQDI security hardening | Abir Maheshwari (AQDI) |
| 2026-12-14 | v4.4 Security Validation Programme: FIPS 203 Sec 7.2 ek validation, YubiKey Ed25519 + ModelWeight + CRL + TESLA + Attestation + SDLS + JS `PQCAdapter` fixes, pre-auth MCP gateway hardening, SBOM/CBOM & ML-DSA-87 evidence manifest | Abir Maheshwari (AQDI) |

---

**This document should be reviewed and updated whenever the architecture, dependencies, or threat landscape changes.**
