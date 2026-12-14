# Internal Adversarial Penetration Testing Report (Workstream D & E)

**Classification:** **(B) Internal Adversarial Security Assessment** (NOT an independent external third-party penetration test)  
**Target Scope:** Local `McpHttpServer`, `create_asgi_app`/`create_wsgi_app`, `McpServer`, `SecretBroker`, `ToolManifestRegistry`, `AdminSsoGuard`, `VaultTransitClient`, `Vault`, `SdlsSpaceFrameSeal`, `DerPrivateAggregator`, `RevocationList`, `AttestationVerifier`, `YubiKeyManager`, and Rust/Go/JS SDK entrypoints.

---

## 1. Attack Scenarios Tested & Outcomes

| Attack Vector | Target | Outcome After Remediation | Verification Test |
|---|---|---|---|
| **Single idle unauthenticated TCP socket DoS** | `McpHttpServer` | **Blocked** (`ThreadingHTTPServer` + `timeout=10.0` + `max_connections=64`) | `test_p0_gates.py` |
| **Non-ASCII Bearer / X-Api-Key (`"é"`) handler crash (`TypeError`)** | `mcp_http.py`, `mcp_asgi.py`, `prompt_injection_shield.py` | **Blocked** (UTF-8 encoding before `hmac.compare_digest` -> HTTP `401`) | `test_vuln_fixes.py` |
| **Pre-auth rate-limit bypass & `audit_log` flooding** | `POST /` & `GET /audit` in HTTP & ASGI | **Blocked** (per-IP `RateLimiter` executes **before** auth -> HTTP `429`) | `test_vuln_fixes.py` |
| **Duplicate `X-Forwarded-For` / `Transfer-Encoding: gzip, chunked` smuggling** | `mcp_http.py` | **Blocked** (`get_all()` + non-identity TE -> HTTP `400`) | `test_vuln_fixes.py` |
| **Runtime FIPS downgrade via JSON-RPC `{"method": "fips_mode"}`** | `McpServer` | **Blocked** (`PermissionError` / JSON-RPC `-32603`) | `test_vuln_fixes.py` |
| **Combining diacritic / Greek confusable prompt & schema depth DoS** | `mcp_security.py`, `PromptInjectionShield` | **Blocked** (`Mn`/`Mc` stripping + uppercase confusables + bounded iterative schema depth) | `test_v44_validation.py`, `test_vuln_fixes.py` |
| **`JAVA_TOOL_OPTIONS` / proxy env injection & wildcard cross-server deny bypass** | `mcp_security.py` | **Blocked** (expanded forbidden env keys, safe `PATH`, wildcard deny matrix priority) | `test_v44_validation.py` |
| **HTTP 302 SSRF redirect & `X-Vault-Token` leak** | `VaultTransitClient` (`hashicorp_vault.py`) | **Blocked** (`_NoRedirectHandler` refuses redirects) | `test_vuln_fixes.py` |
| **Unkeyed CRL wipe (`{"entries":[],"signature":""}`)** | `RevocationList` (Python & Rust) | **Blocked** (empty CRL HMAC-signed at init; empty sig rejected) | `test_vuln_fixes.py`, `src/revocation.rs` |
| **TESLA `slot=0` public-anchor forgery & `usize::MAX` loop DoS** | `src/critical_domains.rs` | **Blocked** (`slot == 0 || slot > 1_000_000` rejected) | `src/critical_domains.rs` |
| **Attestation `NaN` timestamp & challenge replay** | `AttestationVerifier` | **Blocked** (finite numeric check + single-use challenge `.pop()` + HMAC) | `test_vuln_fixes.py` |
| **Ed25519 signature bypass (`always return True`)** | `YubiKeyManager.verify` | **Blocked** (`Ed25519PublicKey.verify` wired + fail-closed `else: return False`) | `test_vuln_fixes.py` |
| **Symlink overwrite / world-readable `0o644` decrypted secrets** | `cli_files.py`, `abir_hsm.py`, `crypto_store.py` | **Blocked** (`is_symlink()` check + atomic `0o600` `O_NOFOLLOW` writes) | `test_vuln_fixes.py` |
| **OWASP API1 BOLA (cross-tenant `/v1/vault/<id>` access)** | `mcp_http.py`, `mcp_asgi.py`, `McpServer` | **Blocked** (`tenant_keys`/OAuth claim scoping returns HTTP `403 Forbidden`; missing keys return `404`) | `test_prelaunch_api.py`, `owasp_api_curl.log` |
| **OWASP API2 `alg:none` & expired JWT acceptance** | `OAuth21TokenValidator` (`mcp_http.py`) | **Blocked** (strict `alg == "HS256"` check & finite `exp` window return HTTP `401`) | `test_prelaunch_api.py`, `owasp_api_curl.log` |
| **OWASP API4/8/9 `/v1/health` flood, missing HSTS/CSP & JSON traceback leak** | `mcp_http.py`, `mcp_asgi.py` | **Blocked** (200 rapid `curl` calls -> `91×200 / 109×429`; `HEAD` over TLS sends HSTS/CSP/`nosniff`; malformed JSON returns sanitized HTTP `400`) | `test_prelaunch_api.py`, `owasp_api_curl.log`, `load_test_50vu.log` |

## 2. Explicit Scope Boundaries
- No third-party endpoints or hosted cloud accounts were probed.
- Hardware TPM2/YubiKey/SGX drivers were tested using deterministic fake/unit abstractions where physical security chips were absent on the Linux test host.
- External black-box/white-box penetration testing by an independent organization has **not** yet occurred.
