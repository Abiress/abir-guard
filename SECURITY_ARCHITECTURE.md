# Security Architecture (`SECURITY_ARCHITECTURE.md`)

**Organization:** Artificial Quantum Dyson Intelligence Private Limited ([AQDI](https://aqdi.world)), India  
**Creator:** Abir Maheshwari · **Version:** `v3.6.0`

---

## Trust Boundaries & Layered Design

1. **Application & Agent Layer:** LangChain (`langchain.py`), CrewAI (`crewai.py`), MCP JSON-RPC / HTTP Gateway (`mcp_gateway.rs`, `mcp_http.py`), Prompt Injection Shield (`prompt_injection_shield.py`), Multi-Tenant RBAC (`rbac.py`).
2. **Profile & Policy Gate (`profiles.py`, `profiles.rs`):** Enforces explicit algorithm suite selection (`STANDARD` through `CNSA-2.0-INTEROP`), blocks downgrade negotiation, and separates FIPS-aligned PBKDF2 from non-FIPS Argon2id.
3. **Key Establishment & Signatures:** NIST FIPS 203 ML-KEM-512/768/1024, transcript-bound HKDF-SHA384 Hybrid X25519+ML-KEM, NIST FIPS 204 ML-DSA-44/65/87, NIST FIPS 205 SLH-DSA, and Winternitz-SHA256 Merkle-OTS.
4. **Symmetric AEAD & Hashing:** AES-256-GCM, nonce-misuse-resistant AES-256-GCM-SIV, ChaCha20-Poly1305; dedicated SHA-256/384/512, SHA3-256/384/512, SHAKE-128/256, and optional non-NIST BLAKE3.
5. **Lifecycle, Attestation & Audit:** Version-retaining key rotation (`Vault._key_versions` / `_kem_secret_versions`), length-prefixed HMAC-SHA256 CRLs (`revocation.py` / `revocation.rs`), fail-closed runtime integrity (`attestation.py`), canary honeypot keys, 200 ms latency watchdog, and SHA-256 hash-chained audit logs.
6. **Domain Protocols:** Space & NatSatCom (`space_satcom`), Energy & Smart Grid (`energy_grid`), Telecom `SUCI-PQC`, Avionics/V2X `TESLA`, and `PqDoubleRatchet` (`critical_domains`).
