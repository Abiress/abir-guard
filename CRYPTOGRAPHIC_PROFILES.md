# Cryptographic Profiles Specification (`CRYPTOGRAPHIC_PROFILES.md`)

**Organization:** Artificial Quantum Dyson Intelligence Private Limited ([AQDI](https://aqdi.world))  
**Implementations:** [abir_guard/profiles.py](abir_guard/profiles.py) · [src/profiles.rs](src/profiles.rs)

---

## Profile Definitions

| Profile ID | Tier | KEM | Signatures | AEAD | Hash / HKDF | Password KDF | PQ Required | Hardware Target |
|---|---|---|---|---|---|---|---|---|
| `ABIR-GUARD-STANDARD` | 1 | `X25519` | `Ed25519` | `AES-256-GCM` | `SHA-256` / `HKDF-SHA256` | `Argon2id` | No | Optional |
| `ABIR-GUARD-HYBRID` | 2 | `ML-KEM-1024 + X25519` (HKDF-SHA384 combiner) | `ML-DSA-65` | `AES-256-GCM` | `SHA-384` / `HKDF-SHA384` | `Argon2id` | **Yes** | Optional |
| `ABIR-GUARD-POST-QUANTUM` | 3 | `ML-KEM-1024` | `ML-DSA-65` | `AES-256-GCM` | `SHA3-384` / `HKDF-SHA384` | `PBKDF2-HMAC-SHA384` | **Yes** | Optional |
| `ABIR-GUARD-HIGH-ASSURANCE` | 4 | `ML-KEM-1024` | `ML-DSA-87` | `AES-256-GCM` | `SHA-512` / `HKDF-SHA512` | `PBKDF2-HMAC-SHA512` | **Yes** | **Required** |
| `ABIR-GUARD-CNSA-2.0-INTEROP` | 5 | `ML-KEM-1024` | `ML-DSA-87` | `AES-256-GCM` | `SHA-384` / `HKDF-SHA384` | `PBKDF2-HMAC-SHA384` | **Yes** | **Required** |

---

## Policy & Anti-Downgrade Rules

1. **No Silent Fallback:** Selecting any profile with `require_pq=True` (`tier >= 2`) raises `ProfileDowngradeError` if initialized with `require_pq=False` or if PQ libraries are unavailable.
2. **Negotiation Enforcement:** `validate_negotiation(required_id, offered_id)` rejects any lower security tier, missing post-quantum mandate, or missing CNSA 2.0 parameter alignment.
3. **KDF Separation:** `Argon2id` is intentionally excluded from FIPS/PBKDF2 profiles (`tier >= 3`) and is explicitly documented as non-FIPS.
4. **Normative Non-Certification Notice:** Every profile sets `cmvp_validated = False` and `nsa_approved = False`. `ABIR-GUARD-CNSA-2.0-INTEROP` provides parameter alignment against [NSA CNSA 2.0 guidance](https://www.nsa.gov/Portals/75/documents/CNSA%20Suite%20documents%2009-2026/CSI_CNSA_2.0_FAQ_.pdf) (`ML-KEM-1024`, `ML-DSA-87`, `AES-256`, `SHA-384/SHA-512`) and must never be claimed as NSA-approved or CMVP-validated without independent laboratory accreditation.
