# Compromise-Resilient Vault Attack & Verification Matrix

- **Generated (UTC):** `2026-12-14T12:38:59Z`
- **Commit SHA:** `1511f948d8905491579407a257a6ebd5bd4ce929`
- **Source Script:** [generate_resilience_matrix.py](../scripts/generate_resilience_matrix.py)
- **Execution Log:** [resilience_matrix.log](../SECURITY_TEST_LOGS/resilience_matrix.log)
- **Default Profile:** Hybrid `ML-KEM-1024 + X25519` (`public_key = 1600 B`, `kem_ct = 1600 B`), `AES-256-GCM`, `HKDF-SHA384`, `ML-DSA-87` write auth & salted `SHA3-256` commitments.

> [!NOTE]
> Threshold boundary note: when `t` custodian shares + approval are obtained, `reveal()` reconstructs `K` and the epoch KEM secret key transiently in host RAM for decapsulation. Enclave/HSM threshold decryption remains open research.

| Attack / Scenario | Attacker Has | Attacker Learns | Verdict |
|---|---|---|---|
| A1 outsider | public_key, record, sealed_sk, random shares | nothing (ShareVerificationError) | **SAFE (fails closed)** |
| A2 storage theft | all 5 custodian sealed blobs, no custodian keys | nothing (ValueError) | **SAFE (fails closed)** |
| A3 two custodians hacked (t-1) | t-1 shares + public data | 500/500 random keys fit identically; reveal rejected | **SAFE (info-theoretic for shares alone)** |
| A3b t-1 + sealed_sk oracle | t-1 shares + AES-256-GCM wrapped sk blob | computational AES-256 search (Grover ~2^128 evals ~ 1.1e+13 yr @ 1e18/s) | **SAFE (computational AES-256, NOT unconditional)** |
| A4 threshold compromised (t) | t=3 legitimate custodian releases + approval | plaintext revealed (design threshold + RAM assembly) | **BOUNDARY (by design; enclave/HSM threshold decapsulation future work)** |
| A5 malicious custodian | 2 honest + 1 corrupt share (modified y) | nothing; culprit identified: ['custodian-3'] | **SAFE (PQ SHA3-256 commitment identifies culprit)** |
| A6 data/AAD tamper | t shares + altered ciphertext / renamed record | nothing (ML-DSA + AES-GCM reject both) | **SAFE** |
| Record forgery (public_key only) | public KEM key + rogue ML-DSA writer key | nothing (RecordAuthenticationError) | **SAFE (write authentication required)** |
| Proactive refresh & replay | stale pre-refresh / mixed-generation shares | nothing (generation + commitment mismatch) | **SAFE** |
| A7a old data + old shares (pre-destroy) | t old shares + copied Epoch-1 ciphertext | plaintext exposed (rotation cannot un-leak copied ciphertext) | **LIMIT (pre-destroy copy)** |
| A7b new data + old shares | t old Epoch-1 shares + Epoch-2 ciphertext | nothing (epoch mismatch) | **SAFE (post-compromise recovery)** |
| A7c mixed-epoch shares | 2 Epoch-1 shares + 1 Epoch-2 share | nothing (epoch mismatch) | **SAFE** |
| Post-destroy Epoch 1 | Epoch-1 shares + Epoch-1 record after destroy_epoch(1) | nothing (EpochError) | **SAFE (epoch secret destroyed)** |
| Strict mode default-deny | valid t shares without approval_hook | denied (ApprovalDeniedError) | **SAFE** |
