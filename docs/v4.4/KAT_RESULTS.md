# Cryptographic Known-Answer Test (KAT) Results (Workstream B)

**Canonical Vector Source:** [tests/vectors/crypto_vectors.json](../../tests/vectors/crypto_vectors.json), [tests/vectors/envelope_v2_vectors.json](../../tests/vectors/envelope_v2_vectors.json)  
**Verified By Logs:** `SECURITY_TEST_LOGS/pytest_full.log`, `cargo_test_release.log`, `go_race_fuzz.log`, `js_sdk_test.log`

| Algorithm / Standard | Vector / Check Scope | SDKs Verified | Exit Status |
|---|---|---|---|
| **FIPS 180-4 / 202** (`SHA-256`, `SHA-384`, `SHA-512`, `SHA3-256` over `"abc"`) | Known NIST message digests | Python, Rust, Go, JS | **PASSED (0)** |
| **SP 800-132** (`PBKDF2-HMAC-SHA256`, 100k iters) | Canonical derived hex vector | Python, Rust, Go, JS | **PASSED (0)** |
| **SP 800-56Cr2 Hybrid Transcript KDF** (`HKDF-SHA384`) | Length-prefixed `ml_ss\|\|x_ss\|\|context\|\|pk\|\|ct` (`7a716d03...`) | Python, Rust, Go, JS | **PASSED (0)** |
| **FIPS 203 `ML-KEM-512` / `768` / `1024`** | Encapsulation key modulus `< 3329` check (Sec 7.2), malformed CT/SK length rejection, round-trip shared secret match | Python (`pqcrypto`), Rust (`ml-kem`), Go (`crypto/mlkem`), JS (`@noble/post-quantum`) | **PASSED (0)** |
| **FIPS 204 `ML-DSA-44` / `65` / `87`** | Cross-SDK signature generated in Python verified in Rust, Go (`circl`), and JS (`@noble/post-quantum`), plus tamper rejection | Python, Rust, Go, JS | **PASSED (0)** |
| **FIPS 205 `SLH-DSA`** | Keygen, sign, verify, and tampered message rejection (`SLH-DSA-SHA2-128f` / `128s` / `256f`) | Python (`pqcrypto`), Rust (`fips205`), JS (`@noble/post-quantum`) | **PASSED (0)** |
| **AES-256-GCM / GCM-SIV & Envelope v2** | Cross-SDK canonical ciphertext + tag (`ABIR-GUARD-INTEROP-VECTOR-2026`), AAD metadata tamper rejection, strict 12B nonce | Python, Rust, Go, JS | **PASSED (0)** |
