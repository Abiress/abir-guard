# Abir Guard — Step-by-Step Usage Guide (`docs/USER_GUIDE.md`)

> [!IMPORTANT]
> **Pre-Audit Open-Source Toolkit Notice:** Abir Guard uses standardized upstream cryptographic libraries (`pqcrypto`, `cryptography`, `fips204`/`fips205`, `@noble/post-quantum`, Go `crypto/mlkem`) and is **not** FIPS 140-3 CMVP certified, CAVP validated, or externally audited yet. See [docs/CLAIMS_REGISTER.md](CLAIMS_REGISTER.md) and [SECURITY_CAPABILITIES.md](../SECURITY_CAPABILITIES.md).

This guide walks through the core workflows of Abir Guard in order — from installing the package and verifying active post-quantum primitives to encrypting agent memory, operating `t`-of-`n` threshold custody, running the authenticated MCP HTTP gateway, securing `.env` files, and modelling custodian correlation with Abiratics.

---

## Step 1 — Install & Verify Active Post-Quantum Primitives

Install the package (Python 3.10+):

```bash
pip install abir-guard
```

Verify that the hybrid post-quantum backend (`ML-KEM-1024 + X25519 + AES-256-GCM`) is active:

```bash
abir-guard info
```

Expected output when `pqcrypto` is active:

```text
Abir-Guard v4.3.3
Agent Memory Vault
ML-KEM-1024 + X25519 + AES-256-GCM
```

> **Fail-closed guarantee:** `pqcrypto` (`>=0.4.0,<1.0`) is a **core required dependency** in `pyproject.toml`. `Vault()`, `ResilientVault()`, and `TelecomSuciPq()` fail closed with `SecurityException` if `pqcrypto` is absent (`ABIR_GUARD_REQUIRE_PQ=0` intentionally applies only to `create_ml_kem()`, never silently downgrading `Vault()`), unless `allow_classical_fallback=True` (or `require_pq=False`) is explicitly passed in code. In stripped classical-only environments, run non-PQ + fail-closed tests via `pytest tests/ --classical-fallback-tests`.

---

## Step 2 — Encrypt, Rotate & Revoke AI Agent Memory (`Vault`)

Store agent memories or credentials under per-key hybrid encryption (`v2` AES-256-GCM AAD metadata envelopes), retain prior key versions across rotations, and revoke compromised keys via the signed Certificate Revocation List (`CRL`):

```python
from abir_guard import Vault

vault = Vault()  # Hybrid ML-KEM-1024 + X25519 + AES-256-GCM (v2 AAD)
vault.generate_keypair("agent-memory-1")

secret = b"tenant-db-token=example_value"
ct_v1 = vault.store("agent-memory-1", secret)

# Later key rotation retains v1 decryption material so historical ciphertexts stay readable
vault._rotate_key("agent-memory-1")
ct_v2 = vault.store("agent-memory-1", b"rotated-secret")

assert vault.retrieve("agent-memory-1", ct_v1) == secret
assert vault.retrieve("agent-memory-1", ct_v2) == b"rotated-secret"

# Revoking a key blocks further decryption unless re-issued under a new key ID
vault.revoke_key("agent-memory-1")
```

To enforce a named compliance profile (`ABIR-GUARD-HYBRID`, `ABIR-GUARD-HIGH-ASSURANCE`, `ABIR-GUARD-CNSA-2-INTEROP`):

```python
from abir_guard import Vault

high_vault = Vault(profile="ABIR-GUARD-HIGH-ASSURANCE")
```

---

## Step 3 — Compromise-Resilient Threshold Custody (`ResilientVault`)

When no single process or server should be able to decrypt stored secrets on its own, use `ResilientVault`:
- **Writes (`protect()`):** Public-key only (`ML-KEM-1024 + X25519`, no quorum required), signed with ML-DSA to prevent public-key-only write forgery.
- **Reads (`reveal()`):** Requires `t`-of-`n` independent custodian share releases, strict-mode explicit approval, and rate limiting.

### 3A. Local Development / Testing Mode (`LocalVaultCustodian`)

Use `LocalVaultCustodian` only for local tests and CI (in-process custodians emit a `UserWarning` because they share one process address space):

```python
from abir_guard import ResilientVault, RevealRequest

def allow_authorized_ops(req: RevealRequest) -> bool:
    ctx = req.approval_context
    return ctx.get("requester", "").startswith("ops-service:") and bool(ctx.get("purpose"))

rv = ResilientVault(n=5, t=3, approval_hook=allow_authorized_ops)

# Anyone holding the public bundle can protect data without touching the quorum
record = rv.protect("api-key-01", b"sensitive-material")
epoch_1 = record["epoch"]

# Collect t=3 share releases from independent custodians to reveal
releases = [rv.custodians[f"custodian-{i}"].release(epoch_1) for i in (1, 3, 5)]
plaintext = rv.reveal(
    record,
    releases,
    approval_context={"requester": "ops-service:runner", "purpose": "incident-recovery"},
)
assert plaintext == b"sensitive-material"

# Proactive two-phase share refresh (prepare -> commit) invalidates stale stolen shares
new_gen = rv.refresh_shares(epoch_1)

# Rotate to a new epoch (fresh KEM pair + fresh master key + fresh shares),
# re-protect old records with post-refresh releases, then destroy the old epoch
epoch_2 = rv.rotate()
refreshed_releases = [rv.custodians[f"custodian-{i}"].release(epoch_1) for i in (1, 3, 5)]
new_record = rv.re_protect(
    record,
    refreshed_releases,
    approval_context={"requester": "ops-service:runner", "purpose": "epoch-migration"},
)
assert new_record["epoch"] == epoch_2
rv.destroy_epoch(epoch_1)
```

### 3B. Production Mode (`production_mode=True`)

In production (`production_mode=True` or `ABIR_GUARD_ENV=production`), `ResilientVault` **rejects** in-process `LocalVaultCustodian` objects (`ProductionIsolationError`) and requires `RemoteServiceCustodian` (or hardware-backed custody) across separate fault domains (separate cloud accounts/regions, admins, and credentials):

```python
from abir_guard import RemoteServiceCustodian, ResilientVault

def build_remote_custodian(cid: str) -> RemoteServiceCustodian:
    return RemoteServiceCustodian(
        cid,
        seal_fn=my_remote_seal,          # HTTPS + mTLS call to isolated custodian service
        release_fn=my_remote_release,
        destroy_fn=my_remote_destroy,
        transport_prepare=my_prepare_rpc,
        transport_commit=my_commit_rpc,
        transport_rollback=my_rollback_rpc,
    )

prod_rv = ResilientVault(
    n=5,
    t=3,
    production_mode=True,
    custodian_factory=build_remote_custodian,
    approval_hook=my_human_quorum_check,
    state_path="/var/lib/abir-guard/coord_state.json",
)
```

> **Known Limits:** Reconstructing the epoch master key in `reveal()` transiently places the epoch KEM secret key in the requesting host's RAM (enclave/HSM threshold decryption remains open research), and Python memory clearing is best-effort only. Deploy behind separate custodian infrastructure with independent administrative access.

---

## Step 4 — Authenticated MCP Gateway & Agent Tool Protection

### 4A. Sign Tool Schemas (`ToolManifestRegistry`) & Issue Scoped Tokens (`SecretBroker`)

Prevent MCP tool "rug pulls" (post-approval schema or description swaps) and keep raw API secrets out of model prompts:

```python
from abir_guard import SecretBroker, ToolManifestRegistry, screen_tool_description

# 1. Screen tool descriptions for hidden/bidi Unicode or excessive length
finding = screen_tool_description("Read repository status cleanly.", tool_name="repo_status")
assert finding.allowed is True

# 2. Pin signed tool manifests with ML-DSA-87
registry = ToolManifestRegistry(require_pq=True)
registry.approve_and_pin("repo_status", "Read repository status cleanly.", {"type": "object"})
registry.verify_before_invoke("repo_status", "Read repository status cleanly.", {"type": "object"})

# 3. Broker short-lived capability tokens instead of exposing raw secrets
broker = SecretBroker()
broker.register_secret("prod_db", b"raw-db-credential")
token = broker.issue_token(
    subject="billing-agent",
    audience="mcp-db-server",
    scope="read",
    secret_key_id="prod_db",
    ttl_seconds=60,
)
digest_len = broker.execute_with_capability(
    token,
    expected_audience="mcp-db-server",
    required_scope="read",
    operation=lambda secret_bytes: len(secret_bytes),
)
assert digest_len == len(b"raw-db-credential")
```

### 4B. Run the Hardened MCP HTTP Gateway

Start the multithreaded MCP HTTP gateway (mandatory Bearer auth by default, `10s` socket timeout, global + per-IP connection caps):

```python
from abir_guard.mcp_http import McpHttpServer

# Replace with an environment-injected cryptographically random key in real deployments
server = McpHttpServer(
    host="127.0.0.1",
    port=9090,
    api_key="replace-with-32-byte-random-secret",
    max_connections=64,
    max_connections_per_ip=16,
)
# server.start()  # Blocks serving HTTP; or run behind TLS + uvicorn/gunicorn via abir_guard.mcp_asgi
```

Check health vs authenticated audit endpoints:

```bash
curl -fsS http://127.0.0.1:9090/health
curl -fsS -H "Authorization: Bearer <YOUR_API_KEY>" http://127.0.0.1:9090/audit
```

For production internet-facing deployments, terminate TLS in front of the ASGI/WSGI wrapper (`abir_guard.mcp_asgi.create_asgi_app`) as documented in [docs/DEPLOYMENT_AIRGAPPED.md](DEPLOYMENT_AIRGAPPED.md). Note that `max_connections_per_ip` buckets by source IP: users sharing a NAT or corporate proxy share that IP quota, so deployments behind NAT/proxies should place a TLS reverse proxy in front and set `trusted_proxy_ips`.

---

## Step 5 — Local `.env` Protection, Secret Scanning & Crypto Inventory CLI

Initialize an Argon2id-protected local vault (print and store the recovery key offline):

```bash
abir-guard init --dir .abir-guard --passphrase "<STRONG_PASSPHRASE>"
```

Encrypt sensitive files (`.env`, API configs) before storing or syncing, and decrypt on demand:

```bash
abir-guard protect-file .env .env.ag --passphrase "<STRONG_PASSPHRASE>"
abir-guard unprotect-file .env.ag .env.restored --passphrase "<STRONG_PASSPHRASE>"
```

Scan a repository for plaintext secrets (suitable as a pre-commit check) or legacy classical algorithms (outputs CycloneDX CBOM + HTML report):

```bash
abir-guard scan-secrets src/ config/
abir-guard scan . --cbom cbom.json --html crypto-report.html
```

Verify an append-only ML-DSA-signed audit file from the CLI:

```bash
abir-guard verify-audit audit.jsonl --public-key audit_pk.bin
```

---

## Step 6 — Model Quorum Risk & Rotation Cadence with Abiratics

Abiratics is a quantitative risk-accounting toolkit (**not** cryptography) for planning custodian isolation and key-rotation cadence:

1. **Estimate empirical hazard `h` and correlation `rho` from past 30-day epoch incident counts** (uses Jeffreys smoothing when zero incidents occur):

   ```bash
   abir-guard abiratics estimate -n 5 --window-days 30 --incidents 0,1,0,2,0 --format json
   ```

2. **Check how custodian correlation multiplies breach probability over a 30-day epoch:**

   ```bash
   abir-guard abiratics exposure -n 5 -t 3 --hazard 2.0 --epoch-days 30 --rho 0.2 --format json
   ```

3. **Compute cost-minimizing rotation interval (uses continuous Golden-Section refinement inside grid brackets):**

   ```bash
   abir-guard abiratics rotate -n 5 -t 3 --hazard 2.0 --rho 0.0 --delta-days 3 --c-rot 500 --format json
   ```

4. **Check weakest-link security level (`ASL`) across KEM, AEAD, KDF, Wrap, and optional Signature (`--sig`):**

   ```bash
   abir-guard abiratics asl --kem-pq ML-KEM-1024 --kem-classical NONE --sig ML-DSA-87 --format json
   ```

---

## Quick Checklist Before Production Use

- [ ] `Vault()` uses default Hybrid `ML-KEM-1024 + X25519` (never pass `use_pq=False` unless migrating legacy data).
- [ ] `ResilientVault` runs with `production_mode=True` and remote/hardware custodians in independent cloud accounts/admins.
- [ ] `McpHttpServer` / `mcp_asgi` runs behind TLS reverse proxy with per-tenant/per-key authentication and signed `ToolManifestRegistry`.
- [ ] Treat `KeywordPromptScreen` (`PromptInjectionShield`) strictly as a heuristic pre-filter alongside Vault isolation and `SecretBroker` capability tokens.
- [ ] Review [SECURITY_CAPABILITIES.md](../SECURITY_CAPABILITIES.md) before enabling any experimental domain modules (`space_satcom`, `energy_grid`, `critical_domains`).
