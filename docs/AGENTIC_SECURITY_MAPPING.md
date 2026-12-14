# OWASP Top 10 for Agentic Applications (2026) & CSA MCP Guidance Mapping

**Project:** Abir Guard (pre-audit open-source toolkit)  
**Organization:** Artificial Quantum Dyson Intelligence Private Limited ([AQDI](https://aqdi.world)), India  

> **Honest Scope Notice:** Abir Guard provides deterministic cryptographic and gateway enforcement primitives for securing agent state, credentials, and MCP boundaries. Semantic reasoning attacks (e.g., persuasive benign-looking social engineering inside natural-language prompts) cannot be solved by regex keyword filters alone; gaps are explicitly marked below.

---

## 1. OWASP Top 10 for Agentic Applications (2026) Mapping

| ID / Risk Area | Abir Guard Control | Module(s) | Status | Known Gaps & Limitations |
|---|---|---|---|---|
| **Goal Hijack / Prompt Injection** | `KeywordPromptScreen` (7-regex heuristic pre-filter), `sign_prompt` / `verify_prompt_signature` (HMAC-SHA256), `screen_tool_description` (invisible Unicode + instruction match) | `prompt_injection_shield.py`, `mcp_security.py` | **Partial (Deterministic HMAC; Heuristic Text)** | Measured 50% TPR / 50% FPR on labeled keyword eval (`benchmarks/eval_keyword_screen.py`). Does not catch paraphrases or adversarial multi-turn semantic hijacks; rely on signed prompts and least privilege. |
| **Tool Misuse & Supply-Chain Rug Pulls** | `ToolManifestRegistry` pins canonical SHA-256 + ML-DSA-87 (or HMAC) signature at approval time and blocks runtime schema/description drift (`RugPullDetectedError`); `StdioSandboxRunner` enforces allowlist + `shell=False` + stripped env | `mcp_security.py` | **Implemented & Tested** | Does not replace OS container/seccomp/AppArmor isolation for untrusted binary MCP servers. |
| **Privilege & Excessive Agency / Cross-Server Leakage** | `ServerPolicyEnforcer` (default-deny `(source, target, tool)` matrix + per-server credential namespaces) + `RbacManager` | `mcp_security.py`, `rbac.py` | **Implemented & Tested** | Enforced only on calls routed through the gateway; direct host network calls from unsandboxed tools are outside gateway scope. |
| **Identity & Authentication Spoofing** | Mandatory HTTP auth (`api_key`, `OAuth21TokenValidator` HS256/introspection, optional `mTLS` `CERT_REQUIRED`), case-insensitive `Bearer` parsing, `SecretBroker` short-lived `aud`/`scope`-bound `CapabilityToken`s | `mcp_http.py`, `secret_broker.py` | **Implemented & Tested** | OAuth validation uses symmetric HS256 or caller-supplied introspection hook unless integrated with external JWKS IdP. |
| **Secret Exposure in Agent Memory / Prompts** | `Vault` per-message `v2` AES-256-GCM AAD envelopes + `SecretBroker` (agents hold scoped capability tokens instead of raw secrets) + log `redact_secrets()` | `__init__.py`, `secret_broker.py`, `mcp_http.py` | **Implemented & Tested** | Python process memory cannot offer hard page-level protection guarantees (`mlock`/enclave); OS/swap isolation remains operator duty. |
| **Insecure Communication & DoS** | `ThreadingHTTPServer`, `10s` socket timeout, `max_connections` cap (`64`), `1 MB` body limit, per-IP and per-key `RateLimiter` | `mcp_http.py` | **Implemented & Tested** | Not a reverse proxy; public internet deployments should place gunicorn/uvicorn + nginx/Envoy TLS termination in front. |
| **Insufficient Logging & Forensics** | `SignedAuditLog` append-only SHA-256 chained + ML-DSA-87/HMAC JSONL log, `export_json`/`export_cef`/`export_otlp_json`, `abir-guard verify-audit` | `audit_siem.py`, `__init__.py` | **Implemented & Tested** | External WORM storage or remote SIEM forwarding is required so a host-root attacker cannot truncate disk files prior to sync. |
| **Unbounded / Corrupt Memory State** | Versioned key rotation retaining prior versions, HMAC-SHA256 CRL (`revoke_key`), fail-closed `AttestationVerifier` | `__init__.py`, `revocation.py`, `rotation.py`, `attestation.py` | **Implemented & Tested** | Local in-process `AttestationVerifier` checks code baseline rather than remote hardware TPM PCR quotes unless `TPM2Sealer` / remote verifier is used. |
| **Model & Supply-Chain Integrity** | `ModelWeightEncryptor`, pinned CI action SHAs, `cargo audit`, `pip-audit`, `npm audit`, CycloneDX SBOM + CBOM | `model_weight_encryption.py`, `.github/workflows/ci-cd.yml` | **Implemented & Tested** | GitHub OIDC Trusted Publishing and release reviewers require repository-admin setup in GitHub Environments. |

---

## 2. Cloud Security Alliance (CSA) MCP Security Guidance Mapping

| CSA MCP Control Domain | Abir Guard Implementation | Status |
|---|---|---|
| **Tool Metadata Integrity & Anti-Rug-Pull** | `ToolManifestRegistry.approve_and_pin()` + `verify_before_invoke()` (`ML-DSA-87` / SHA-256 pin) | **Implemented & Tested** |
| **Tool Poisoning Pre-Screening** | `screen_tool_description()` checks invisible/bidi Unicode (`U+200B..U+202E`, tags), instructions, and size bounds | **Implemented & Tested** |
| **Scoped Least-Privilege Credentials** | `SecretBroker.issue_token()` (`jti`, `aud`, `scope`, `exp`, instant `revoke_token` / `revoke_secret`) | **Implemented & Tested** |
| **Cross-Server Blast-Radius Containment** | `ServerPolicyEnforcer` per-server secret buckets + explicit allow/deny tool call matrix | **Implemented & Tested** |
| **Safe Local STDIO Transport** | `validate_stdio_command()` allowlist, metacharacter filter, `shell=False`, `build_minimal_stdio_env()` | **Implemented & Tested** |
| **Gateway Auth, Transport & Quotas** | Mandatory auth default (`allow_unauthenticated=False`), optional mTLS (`ssl_ca_cert`), `OAuth21TokenValidator`, per-IP + per-key rate limits | **Implemented & Tested** |
| **SIEM Auditability & Non-Repudiation** | `SignedAuditLog` (`fsync`, CEF/OTLP export, `verify-audit` CLI) | **Implemented & Tested** |
