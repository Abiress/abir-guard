# Cryptographic Known-Answer Test (KAT) Results (Workstream B)

**Canonical Vector Source:** [tests/vectors/crypto_vectors.json](../../tests/vectors/crypto_vectors.json), [tests/vectors/envelope_v2_vectors.json](../../tests/vectors/envelope_v2_vectors.json), and official NIST `ACVP-Server` FIPS 203 `ML-KEM-keyGen-FIPS203` / `ML-KEM-encapDecap-FIPS203` (`scripts/test_mlkem_acvp.py`)  
**Verified By Logs:** `SECURITY_TEST_LOGS/acvp_mlkem_kat.log`, `pytest_full.log`, `cargo_test_release.log`, `go_race_fuzz.log`, `js_sdk_test.log`

> [!NOTE]
> **ACVP Scope & Non-Certification Notice:** All NIST ACVP vector checks below are **self-run automated tests**, **NOT** a NIST CAVP or CMVP certificate.
> - Official NIST ML-KEM JSON files contain **240 vectors** (`ML-KEM-keyGen-FIPS203`: 75; `ML-KEM-encapDecap-FIPS203`: 165, including 30 `decapsulationKeyCheck`).
> - Python `abir_guard.ml_kem` runs **`decapsulation` (30)**, **`encapsulationKeyCheck` (30)**, and **`decapsulationKeyCheck` (30)** (`_validate_mlkem_dk`, added in Part F3); because Python uses `pqcrypto` (PQClean wrapper without seed injection), these validate the upstream PQClean implementation plus `abir_guard`'s key/ciphertext/modulus/hash checks.
> - `keyGen` (75) and `encapsulation` (75) ran against third-party `@noble/post-quantum` in `sdk/js` (alongside JS `ML-DSA` `keyGen` 75 / `sigGen` 45 / `sigVer` 45 and `SLH-DSA` `keyGen` 120 / `sigVer` 168; see [docs/ACVP_COVERAGE.md](../ACVP_COVERAGE.md) for full details and unsupported context/prehash interfaces).
> - Note on Python `pqcrypto 0.4.0`: `SLH-DSA` bindings wrap pre-final SPHINCS+ R3.1 (`sphincs_*_simple`), NOT final FIPS 205 wire format (caught by ACVP `SLH-DSA-sigVer` test `tcId=65`; only `@noble/post-quantum` runs final FIPS 205 ACVP vectors).
> - **No NIST ACVP vectors have been run for `AES-GCM` or `HKDF`** (custom cross-SDK KATs only).
> - **Self-run test vectors ONLY — NOT a CAVP or CMVP certificate.**

| Algorithm / Standard | Vector / Check Scope | SDKs Verified | Exit Status |
|---|---|---|---|
| **FIPS 180-4 / 202** (`SHA-256`, `SHA-384`, `SHA-512`, `SHA3-256` over `"abc"`) | Known NIST message digests | Python, Rust, Go, JS | **PASSED (0)** |
| **SP 800-132** (`PBKDF2-HMAC-SHA256`, 100k iters) | Canonical derived hex vector | Python, Rust, Go, JS | **PASSED (0)** |
| **SP 800-56Cr2 Hybrid Transcript KDF** (`HKDF-SHA384`) | Length-prefixed `ml_ss\|\|x_ss\|\|context\|\|pk\|\|ct` (`7a716d03...`) | Python, Rust, Go, JS | **PASSED (0)** |
| **FIPS 203 `ML-KEM-512` / `768` / `1024` (NIST ACVP Self-Test)** | All **240/240** locked NIST ACVP vectors (`acvp_vectors.lock`): Python `abir_guard.ml_kem` (`pqcrypto`/PQClean + Sec 7.2/7.3 checks) ran `decapsulation` (**30/30**) + `encapsulationKeyCheck` (**30/30**) + `decapsulationKeyCheck` (**30/30**); JS `@noble/post-quantum` ran `keyGen` (**75/75**), `encapsulation` (**75/75**), `decapsulation` (**30/30**); 1-bit CT tamper rejection | Python (`abir_guard.ml_kem`), JS (`@noble/post-quantum`) | **PASSED (240/240 self-test; not CAVP cert)** |
| **FIPS 204 `ML-DSA-44` / `65` / `87` (NIST ACVP + Interop)** | JS `@noble/post-quantum`: `keyGen` (**75/75**), deterministic pure-external `sigGen` (**45/45**; 315 hedged/ctx/prehash skipped), pure-external `sigVer` (**45/45**; 135 skipped); Python `PqcSigner`: empty-ctx pure external `sigVer` (**4/4**; 176 ctx/prehash skipped) + 4-SDK cross-verify KAT | Python, Rust, Go (`circl`), JS (`@noble/post-quantum`) | **PARTIAL ACVP PASSED (`169` vectors run, 0 failed)** |
| **FIPS 205 `SLH-DSA` (NIST ACVP + Interop)** | JS `@noble/post-quantum`: `keyGen` (**120/120** across 12 param sets), pure-external `sigVer` (**168/168**; 336 prehash/internal skipped); Python `pqcrypto 0.4.0` uses pre-final SPHINCS+ R3.1 (skipped unless `slh_dsa_*`) + internal sign/verify KATs | JS (`@noble/post-quantum`) for ACVP; Python/Rust internal | **PARTIAL ACVP PASSED (`288` JS vectors run; `pqcrypto 0.4` SPHINCS+ caveat)** |
| **AES-256-GCM / GCM-SIV & Envelope v2** | Custom cross-SDK canonical ciphertext + tag (`ABIR-GUARD-INTEROP-VECTOR-2026`), AAD metadata tamper rejection, strict 12B nonce; **NIST ACVP AES-GCM vectors NOT YET RUN** | Python, Rust, Go, JS | **INTERNAL KAT PASS (ACVP PENDING)** |
