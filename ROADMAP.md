# Abir Guard Engineering Roadmap (`ROADMAP.md`)

**Organization:** Artificial Quantum Dyson Intelligence Private Limited ([AQDI](https://aqdi.world))  
**Repository:** https://github.com/Abiress/abir-guard

---

## Released (`v4.3.0` – `v4.3.2`)

- **Red-Team Security Hardening & Claims Alignment (`v4.3.2`):** Eliminated `Vault.retrieve()` 300s attestation challenge self-DoS, moved TLS handshakes off the main acceptor thread into bounded worker threads, enforced combined mTLS + API/OAuth2 auth (fixing OR-fallback bypass), hardened `OAuth21TokenValidator` (`exp` `NaN`/`bool` + `nbf`), switched `mcp_asgi` to authorize & rate-limit before body buffering + reject negative `Content-Length`, wired `HybridKem` to `HKDF-SHA384` `derive_transcript_key()` & profile KDF hashes into `Vault`, preserved per-message KEM wrapping under `Vault(fips_mode=True)`, added thread locks to `Vault`/`AuditLogger`/`McpHttpHandler`/`SignedAuditLog`, persisted `SignedAuditLog` ML-DSA keypairs across restarts with chain-verified recovery & escaped CEF output, hardened `screen_tool_metadata` (NFKC/homoglyph/schema) & `StdioSandboxRunner` path/env checks, added single-use `jti` + signature-first verification in `SecretBroker`, and replaced `panic!` in Rust `quantum_kernel::encrypt`.
- **Production ASGI/WSGI Gateway, JS/Go Parity & Packaging (`v4.3.1`):** Added dependency-free PEP 3333 WSGI & ASGI 3.0 gateway (`mcp_asgi.py` for `uvicorn`/`gunicorn`), JS FIPS 205 `SLH-DSA` + `GF(251)` base-251 Shamir (`abir_guard.js`), Go `GF(251)` base-251 Shamir (`sdk/go/shamir.go`), end-to-end MCP agent example (`examples/mcp_agent_end_to_end.py`), anchored `Cargo.toml` packaging, and GHCR container publishing (`ghcr.io/abiress/abir-guard`).
- **Hybrid Default & MCP/Supply-Chain/Readiness Milestone (`v4.3.0`):** Promoted `Vault()` and `McpServer()` default to **Hybrid `ML-KEM-1024 + X25519` (`use_pq=True`)** with classical public-key HKDF binding and zero-downtime `migrate_ciphertext()`; added signed MCP tool manifests (`ToolManifestRegistry`), description Unicode screening, `SecretBroker` capability tokens, `ServerPolicyEnforcer`, `StdioSandboxRunner`, mandatory HTTP auth with mTLS/OAuth2.1/per-key rate limits/`/metrics`, append-only ML-DSA signed JSONL audit log + CEF/OTLP SIEM exporters, SHA-pinned CI workflows with SLSA provenance + CycloneDX CBOM, `abir-guard scan` / `init` / `protect-file` / `unprotect-file` / `scan-secrets` CLIs, corporate `AdminSsoGuard`, and compliance/air-gapped guides.
- **Previously Shipped (`v3.6.0`–`v4.2.2`):** `mcp_http` `ThreadingHTTPServer`/timeout/concurrency/`/audit` closure, `shamir.rs` binary base-251 pairs, `Vault` `v2` AAD metadata binding, `KeywordPromptScreen` honest naming + TPR/FPR benchmark, `pqcrypto 0.4.x`+`1.0.x` dual compat, `HSMKeyStore(backend="pkcs11")` + `TPM2Sealer.production_factory`, `./scripts/verify_reproducible_audit.sh`, 4-SDK `ML-DSA-87` & `HKDF-SHA384` KAT parity, and [THIRD_PARTY_AUDIT_BRIEF.md](THIRD_PARTY_AUDIT_BRIEF.md).

## Next Milestones

1. **Accredited Third-Party Cryptographic & Penetration Audit:** Engage an independent security assessor starting with the **Core Vault, KEM lifecycle, SecretBroker, and MCP gateway** ([THIRD_PARTY_AUDIT_BRIEF.md](THIRD_PARTY_AUDIT_BRIEF.md)).
2. **CMVP FIPS 140-3 Module Boundary & India STQC PQC Evaluation:** Isolate core crypto calls behind an accredited validated C/Rust FIPS module and attach finalized national PQC providers via `PluggableKemProvider`.
3. **FN-DSA Tracking & Trusted Publishing Environments:** Track NIST FIPS 206 (`FN-DSA`) and finalize OIDC Trusted Publisher environments on PyPI and crates.io.
