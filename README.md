# Abir-Guard v4.3.3 — Pre-Audit Open-Source Post-Quantum Security Vault for AI Agents & Infrastructure

<p align="center">
  <strong>Abir Guard — Pre-audit open-source post-quantum cryptographic security toolkit for AI agents, encrypted memory, MCP tool gateways, and infrastructure.</strong>
</p>

<p align="center">
  Developed by <a href="https://aqdi.world">Artificial Quantum Dyson Intelligence Private Limited (AQDI)</a>, India · Created by Abir Maheshwari (Founder &amp; Managing Director, AQDI)
</p>

<p align="center">
  <a href="https://github.com/Abiress/abir-guard/actions/workflows/ci-cd.yml"><img src="https://github.com/Abiress/abir-guard/actions/workflows/ci-cd.yml/badge.svg?branch=master" alt="CI/CD Status"></a>
  <a href="https://github.com/Abiress/abir-guard/releases"><img src="https://img.shields.io/badge/version-4.3.3-blue?style=for-the-badge&logo=github" alt="Version 4.3.3"></a>
  <a href="https://pypi.org/project/abir-guard/"><img src="https://img.shields.io/pypi/v/abir-guard?style=for-the-badge&logo=pypi&logoColor=white&label=PyPI" alt="PyPI"></a>
  <a href="https://crates.io/crates/abir_guard"><img src="https://img.shields.io/crates/v/abir_guard?style=for-the-badge&logo=rust&logoColor=white&label=crates.io" alt="crates.io"></a>
  <a href="https://github.com/Abiress/abir-guard"><img src="https://img.shields.io/badge/Python-3.10%2B-green?style=for-the-badge&logo=python" alt="Python 3.10+"></a>
  <a href="https://github.com/Abiress/abir-guard"><img src="https://img.shields.io/badge/Rust-1.85%2B-orange?style=for-the-badge&logo=rust" alt="Rust 1.85+"></a>
  <a href="https://github.com/Abiress/abir-guard"><img src="https://img.shields.io/badge/Go-1.25%2B-cyan?style=for-the-badge&logo=go" alt="Go 1.25+"></a>
  <a href="https://github.com/Abiress/abir-guard"><img src="https://img.shields.io/badge/Node.js-20.19%2B-darkgreen?style=for-the-badge&logo=node.js" alt="Node.js 20.19+"></a>
</p>

<p align="center">
  <a href="https://github.com/Abiress/abir-guard/blob/master/abir_guard/ml_kem.py"><img src="https://img.shields.io/badge/ML--KEM-FIPS%20203%20(512%2F768%2F1024)-orange?style=flat-square" alt="ML-KEM FIPS 203"></a>
  <a href="https://github.com/Abiress/abir-guard/blob/master/abir_guard/pqc_signatures.py"><img src="https://img.shields.io/badge/ML--DSA%20%26%20SLH--DSA-FIPS%20204%2F205-green?style=flat-square" alt="ML-DSA and SLH-DSA"></a>
  <a href="https://github.com/Abiress/abir-guard/blob/master/abir_guard/profiles.py"><img src="https://img.shields.io/badge/Profiles-Hybrid%20%2B%20CNSA%202.0%20Interop-success?style=flat-square" alt="Cryptographic Profiles"></a>
  <a href="https://github.com/Abiress/abir-guard/blob/master/abir_guard/space_satcom.py"><img src="https://img.shields.io/badge/Space%20%26%20NatSatCom-SDLS%20%2B%20GF(256)-blue?style=flat-square" alt="Space and NatSatCom"></a>
  <a href="https://github.com/Abiress/abir-guard/blob/master/abir_guard/energy_grid.py"><img src="https://img.shields.io/badge/Energy%20Grid-IEC%2062351%20%2B%20DER-teal?style=flat-square" alt="Energy and Smart Grid"></a>
  <a href="https://github.com/Abiress/abir-guard/blob/master/LICENSE"><img src="https://img.shields.io/badge/License-MIT-lightgrey?style=flat-square" alt="MIT License"></a>
</p>

<p align="center">
  <a href="https://github.com/Abiress/abir-guard/actions/workflows/ci-cd.yml"><img src="https://img.shields.io/badge/Rust-220%20lib%20%2B%204%20CLI%2Fdoc%20passing-orange?style=flat-square&logo=rust" alt="Rust tests"></a>
  <a href="https://github.com/Abiress/abir-guard/actions/workflows/ci-cd.yml"><img src="https://img.shields.io/badge/Python-297%20tests%20verified-yellow?style=flat-square&logo=python" alt="Python tests"></a>
  <a href="https://github.com/Abiress/abir-guard/actions/workflows/ci-cd.yml"><img src="https://img.shields.io/badge/Go-24%20tests%20%2B%20Fuzz%20passing-cyan?style=flat-square&logo=go" alt="Go SDK"></a>
  <a href="BENCHMARKS.md"><img src="https://img.shields.io/badge/Benchmarks-Reproducible%20v3.6.0-brightgreen?style=flat-square" alt="Benchmarks"></a>
</p>

<p align="center">
  <a href="docs/TEST_STATUS.md"><img src="https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/Abiress/abir-guard/badges/badges/tests.json&style=flat-square" alt="Multi-SDK Tests Status"></a>
  <a href="docs/ACVP_COVERAGE.md"><img src="https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/Abiress/abir-guard/badges/badges/acvp_mlkem.json&style=flat-square" alt="ACVP ML-KEM Self-Test"></a>
  <a href=".github/workflows/nightly-assurance.yml"><img src="https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/Abiress/abir-guard/badges/badges/nightly.json&style=flat-square" alt="Last Nightly Check"></a>
  <a href="SECURITY_TEST_LOGS/cargo_audit.log"><img src="https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/Abiress/abir-guard/badges/badges/dep_audit.json&style=flat-square" alt="Dependency Audit"></a>
  <a href="docs/v4.4/EVIDENCE_MANIFEST.md"><img src="https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/Abiress/abir-guard/badges/badges/release_sig.json&style=flat-square" alt="Evidence Signature"></a>
</p>

<p align="center">
  <a href="THIRD_PARTY_AUDIT_BRIEF.md"><img src="https://img.shields.io/badge/external%20audit-pending-lightgrey?style=flat-square" alt="External Audit Pending"></a>
  <a href="docs/CERTIFICATION_ROADMAP.md"><img src="https://img.shields.io/badge/CAVP-not%20validated-yellow?style=flat-square" alt="CAVP Not Validated"></a>
  <a href="docs/CERTIFICATION_ROADMAP.md"><img src="https://img.shields.io/badge/FIPS%20140--3-not%20certified-lightgrey?style=flat-square" alt="FIPS 140-3 Not Certified"></a>
  <a href="docs/CLAIMS_REGISTER.md"><img src="https://img.shields.io/badge/scope-pre--audit%20open%20source-lightgrey?style=flat-square" alt="Pre-Audit Open Source"></a>
</p>

---

## Status at a Glance

> [!NOTE]
> **Plain `pip install` & Fail-Closed Default:** On `v4.3.2` (PyPI), plain `pip install abir-guard` without a PQ backend (`abir-guard[pqcrypto]`) fell back to classical X25519 unless strict mode (`require_pq=True`) was enabled. On `v4.3.3+` / `master`, `pqcrypto` is now a core dependency in `pyproject.toml` **and** default `Vault()` fails closed if no PQ backend is installed unless `allow_classical_fallback=True` is explicitly passed.

| Area | Honest Status (Backed by Evidence) | Verification Source |
|---|---|---|
| **External Security Audit** | **Pending** (not externally audited) | [THIRD_PARTY_AUDIT_BRIEF.md](THIRD_PARTY_AUDIT_BRIEF.md) |
| **Algorithm / FIPS Certification** | **Not certified** (no CAVP / CMVP / NSA approval) | [docs/CERTIFICATION_ROADMAP.md](docs/CERTIFICATION_ROADMAP.md) |
| **NIST ACVP Self-Tests** | **Self-tested only** (`240/240` ML-KEM + ML-DSA/SLH-DSA subset verified in CI) — *not a CAVP cert* | [SECURITY_TEST_LOGS/acvp_mlkem_kat.log](SECURITY_TEST_LOGS/acvp_mlkem_kat.log) · [docs/ACVP_COVERAGE.md](docs/ACVP_COVERAGE.md) |
| **Internal Test Suites (`master`)** | Automated Python (`297 passed, 1 skipped` + `297 passed` no-pqc CI leg), Rust (`220` lib + 4 bin/doc), Go (`24 -race` + fuzz), JS (`js_phase5_ok`) | [docs/TEST_STATUS.md](docs/TEST_STATUS.md) · [CI Workflows](.github/workflows/) |
| **Prompt Screening** | Heuristic 7-regex filter (`50.0% TPR / 50.0% FPR` on 24 prompts) | [BENCHMARK_RESULTS/keyword_screen_eval.json](BENCHMARK_RESULTS/keyword_screen_eval.json) |
| **Evidence Manifest** | Signed (`ML-DSA-87`), pre-release manifest pins logs/reports; release workflow pins source+tarball+SBOM | [docs/v4.4/EVIDENCE_MANIFEST.md](docs/v4.4/EVIDENCE_MANIFEST.md) |

---

## Start Here (2-Minute TL;DR)

Abir Guard's primary focus is **encrypting AI agent memory and tool credentials** (`Vault`), **gating MCP tool calls** (`McpServer` / `McpHttpServer`), and **running HMAC-authenticated prompt screening with a lightweight keyword pre-filter** (`KeywordPromptScreen` / deprecated alias `PromptInjectionShield`), with cross-language SDKs in Python, Rust, Go, and JavaScript/TypeScript.

> **`v4.3.0+` Default `Vault()` Hybrid Upgrade:** `Vault()` and `McpServer()` default to **Hybrid `ML-KEM-1024 + X25519`** (`use_pq=True`, with `v2` AES-256-GCM AAD metadata binding and key-bound classical X25519 HKDF). On `master` (Part F1), `pqcrypto` is a core dependency and `Vault()` fails closed (`SecurityException`) if no PQ library is available unless `allow_classical_fallback=True` (or `use_pq=False`) is explicitly passed. Explicit classical opt-in emits a loud warning. See [docs/MIGRATION_V4_3.md](docs/MIGRATION_V4_3.md).

> **Keyword Screen Heuristic Disclaimer:** `KeywordPromptScreen` (alias `PromptInjectionShield`) is a **7-regex heuristic pre-filter**, **not** a prompt-injection firewall. On our labeled benchmark (`BENCHMARK_RESULTS/keyword_screen_eval.json`), it measured **50.0% detection rate (`7/14`)** and **50.0% false-positive rate (`5/10`)**. Meaningful protection comes from `Vault` key isolation, signed tool manifests (`mcp_security`), capability tokens (`secret_broker`), and HMAC prompt signing.

> **Core vs. Experimental Scope:** Standardized cryptographic primitives (`ML-KEM`, `ML-DSA`, `SLH-DSA`, `AES-256-GCM`, `SHA-2/3`, `HKDF`) come from upstream libraries (`cryptography`, `pqcrypto`, `ml-kem`, `fips204`, `fips205`, Go stdlib `crypto/mlkem`, `circl`, `@noble/post-quantum`). Domain protocol suites (Space/SatCom, Energy Grid, Telecom SUCI, TESLA, GF(251) Shamir, GF(256) FEC) and simulation abstractions (QKD, commitment compliance demo, enclave quotes) are **experimental / not externally validated** — see [SECURITY_CAPABILITIES.md](SECURITY_CAPABILITIES.md).

---

## Table of Contents

- [Overview](#overview)
- [System Architecture](#system-architecture)
- [Encryption & Envelope Flow](#encryption--envelope-flow)
- [Prerequisites & Installation](#prerequisites--installation)
- [Dependencies](#dependencies)
- [Quick Start](#quick-start)
- [Python SDK](#python-sdk)
- [MCP Server & Agent Integrations](#mcp-server--agent-integrations)
- [Rust CLI & Library](#rust-cli--library)
- [Go SDK](#go-sdk)
- [JavaScript SDK](#javascript-sdk)
- [Enterprise Cloud, HSM & Kubernetes](#enterprise-cloud-hsm--kubernetes)
- [Compliance, Governance & Red-Team Validation](#compliance-governance--red-team-validation)
- [Hardware Keystores & Rust Core Modules](#hardware-keystores--rust-core-modules)
- [Experimental Domain & Research Modules (Non-Core)](#experimental-domain--research-modules-non-core)
  - [Experimental Domain Modules: Space & NatSatCom](#experimental-domain-modules-space--natsatcom)
  - [Experimental Domain Modules: Energy, Telecom & Tactical Protocols](#experimental-domain-modules-energy-telecom--tactical-protocols)
  - [Experimental Protocol Extensions (`Telco`, `TESLA`, `Ratchet`)](#experimental-protocol-extensions-telco-tesla-ratchet)
  - [Experimental Research & Simulation Abstractions (`QKD`, `Commitments`, `Enclave`)](#experimental-research--simulation-abstractions-qkd-commitments-enclave)
- [Docker Deployment](#docker-deployment)
- [Security Properties & Quantum Readiness](#security-properties--quantum-readiness)
- [Assurance & Security Status](#assurance--security-status)
- [Benchmarks](#benchmarks)
- [Full-Stack Repository Layout](#full-stack-repository-layout)
- [Technical Research](#technical-research)
- [Release Milestones](#release-milestones)
- [Contributing & Governance](#contributing--governance)
- [License](#license)

---

## Overview

### What Is Abir Guard?

Abir Guard is an open-source **post-quantum cryptographic security infrastructure** developed under **Artificial Quantum Dyson Intelligence Private Limited (AQDI)** ([aqdi.world](https://aqdi.world)), India, by **Abir Maheshwari** (Founder & Managing Director, AQDI). Rather than acting as a single-purpose wrapper around symmetric ciphers, Abir Guard provides an inspectable, multi-language cryptographic stack spanning Python, Rust, Go, and JavaScript to protect sensitive data against both today's memory/credential attacks and future *Harvest Now, Decrypt Later (HNDL)* adversaries powered by cryptographically relevant quantum computers.

Abir Guard focuses on **four primary production planes** plus clearly separated experimental domain modules:
1. **Autonomous AI Agents, MCP Gateways & Prompt Screening (Core Focus):** Isolating long-lived API keys, secrets, conversation state, and tool credentials behind per-message authenticated `v2` AES-256-GCM envelopes (`Vault`, with `key_id`, `key_version`, and `kem_ciphertext` bound into AAD), authenticated MCP JSON-RPC / multi-threaded HTTP servers (`McpServer`, `McpHttpServer` with idle-socket timeout and bounded concurrency), HMAC-SHA256 prompt verification + heuristic 7-regex keyword pre-screening (`KeywordPromptScreen` / alias `PromptInjectionShield`), canary honeypot keys, and multi-tenant RBAC. See [examples/secure_mcp_agent.py](examples/secure_mcp_agent.py).
2. **Post-Quantum Core & Cryptographic Profiles (Core Focus):** Explicit, policy-enforced cryptographic profiles across NIST FIPS 203 (`ML-KEM-512/768/1024`), FIPS 204 (`ML-DSA-44/65/87`), FIPS 205 (`SLH-DSA`), FIPS 180-4 / FIPS 202 hashes (`SHA-2`, `SHA-3`, `SHAKE`), and AEAD ciphers (`AES-256-GCM`, `AES-256-GCM-SIV`, `ChaCha20-Poly1305`) with zero silent PQ-to-classical downgrade.
3. **Enterprise Cloud, KMS, HSM & Kubernetes:** AWS/GCP KMS envelope adapters, HashiCorp Vault Transit integration, TPM 2.0 sealing, YubiKey FIDO2/PIV integration, Kubernetes sidecar/rotation specifications, and OpenTelemetry instrumentation.
4. **Experimental Domain & Simulation Modules (Non-Core, Frozen Pending Core Audit):** Separately grouped application-layer domain suites (Space/NatSatCom, Energy Grid, Telecom/TESLA/Ratchet, `GF(251)` Shamir) and software simulations (`QKD`, hash commitments, enclave facades) — excluded from core production guarantees until the core vault, hybrid KEM, and MCP gateway receive an independent review.

### Design Principles & Engineering Guarantees

- **Standards Over Custom Primitives:** All production key establishment, signatures, AEADs, hashes, and KDFs use audited algorithms (`ML-KEM`, `ML-DSA`, `SLH-DSA`, `X25519`, `AES-GCM`, `AES-GCM-SIV`, `ChaCha20-Poly1305`, `SHA-2`, `SHA-3`, `SHAKE`, `HKDF`, `PBKDF2`, `Argon2id`) from vetted upstream implementations rather than bespoke cryptographic schemes.
- **No Silent Cryptographic Downgrade:** Selecting a strict post-quantum profile (`ABIR-GUARD-HYBRID`, `POST-QUANTUM`, `HIGH-ASSURANCE`, `CNSA-2.0-INTEROP`) or `require_pq=True` fails closed with explicit exceptions if PQC bindings are absent.
- **Key Lifecycle & Historical Decryption Integrity:** Automatic key rotation increments key versions and retains prior versioned private secrets (`(key_id, key_version)`) so existing ciphertexts remain readable until `remove_keypair()` or `revoke_key()` purges them and updates the HMAC-SHA256 CRL.
- **Memory Discipline & Experimental Hardening:** Rust modules use ownership boundaries and `zeroize` wiping (note: Python `Vault` holds managed heap `bytes`/base64 dicts without hardware RAM zeroization guarantees); experimental hardening features include a `200 ms` monotonic latency watchdog on Python ML-KEM wrappers (`SecurityException`) and calibrated Laplace noise mixing in `differential_privacy.py` (neither is a proven constant-time side-channel countermeasure).
- **Transparent Classification:** Every capability is explicitly classified in [SECURITY_CAPABILITIES.md](SECURITY_CAPABILITIES.md) so implemented PQC primitives are never confused with software-simulated TEE, BB84 QKD, blockchain, or ZK-commitment modules, and standardized profiles are never misrepresented as CMVP-validated or NSA-approved.

### Core Capability Matrix

| Capability | Implementation |
|---|---|
| **Post-Quantum Core** | ML-KEM-512 / 768 / 1024 (FIPS 203 via `pqcrypto` 0.4.0 / `ml-kem`), ML-DSA-44 / 65 / 87 (FIPS 204 via `fips204`), SLH-DSA (FIPS 205 via `fips205` / `pqcrypto`), Winternitz-SHA256 Merkle-OTS; transcript-bound Hybrid X25519 + ML-KEM (`HKDF-SHA384`); AES-256-GCM, AES-256-GCM-SIV, ChaCha20-Poly1305 AEAD; dedicated `SHA-2`, `SHA-3`, `SHAKE` & optional non-NIST `BLAKE3` hashing; explicit `profiles` (`STANDARD`..`CNSA-2.0-INTEROP`). |
| **Multi-Language Stack** | Python 3.10+, Rust 1.85+, Go 1.25+ (`crypto/mlkem` + `circl` ML-DSA-44/65/87 + `NewPQCVault` + AES-256-GCM), JavaScript/TypeScript (`@noble/post-quantum` `NoblePQCProvider`, `abir_guard.d.ts`, Node.js 20.19+/22 LTS), Docker, WASM edge targets. |
| **Space & NatSatCom (Experimental)** | Application-layer models inspired by CCSDS 355.0-B (`SDLS`), beam handover, Cauchy `GF(256)` (`0x11d`) FEC, stateful Merkle-OTS (not spec-validated). |
| **Energy & Smart Grid (Experimental)** | Application-layer models inspired by IEC 62351 / DNP3-SA substation guard, zero-sum `Z_{2^64}` DER blinding, `t`-of-`n` microgrid quorum (not spec-validated). |
| **Telecom, V2X & Tactical (Experimental)** | Application-layer `PqDoubleRatchet`, `TelecomSuciPq`, `TeslaBroadcastAuth`, and `CipherAgilityEngine` (non-core; requires formal review). |
| **Enterprise & Hardware** | AWS/GCP KMS envelope encryption, HashiCorp Vault Transit, Kubernetes sidecar/CronJob manifests, multi-tenant RBAC, OpenTelemetry facade, TPM 2.0, YubiKey FIDO2/PIV, Multi-HSM failover, SGX/TrustZone/Apple SE surfaces. |
| **Secret Sharing & Compliance** | Shamir `(t, n)` over `GF(251)`, VSS commitments, HMAC-bound shares, zero-constant polynomial proactive refresh, FIPS 140-3 mode, GDPR/CCPA/HIPAA erasure & exports, hash-chained audit logs. |

---

## System Architecture

```mermaid
graph TB
    subgraph "Application & Agent Plane"
        C1[MCP JSON-RPC & HTTP Gateway]
        C2[LangChain & CrewAI Tools]
        C3[Kubernetes Operator & Telemetry]
        C4[Go / JS / WASM Edge Clients]
    end

    subgraph "Core Cryptographic Engine"
        K1[Per-Message Hybrid X25519 / ML-KEM-1024]
        K2[AES-256-GCM & ChaCha20-Poly1305 AEAD]
        K3[ML-DSA-65 & Merkle-OTS Signatures]
        K4[Argon2id KDF & KeyCache]
        K5[Versioned Rotation, CRL & Canary Keys]
        K6[Shamir GF-251 & Polynomial VSS Refresh]
    end

    subgraph "Domain Security Suites"
        D1[Space & NatSatCom: SDLS, Beam Handover, GF-256 FEC]
        D2[Energy Grid: IEC 62351, DER Blinding, Microgrid Quorum]
        D3[Critical Links: PQ Double Ratchet, 5G SUCI, TESLA V2X]
        D4[Federated CRDT Mesh & BB84 QKD]
    end

    subgraph "Hardware, Cloud & Attestation"
        H1[TPM 2.0, YubiKey FIDO2/PIV, Multi-HSM Cluster]
        H2[AWS KMS, GCP KMS, HashiCorp Vault]
        H3[TEE Attestation, MPC & Compliance Audit]
    end

    C1 & C2 & C3 & C4 --> K1
    K1 --> K2 & K3 & K4 & K5 & K6
    K2 & K3 & K4 --> D1 & D2 & D3 & D4
    D1 & D2 & D3 & D4 --> H1 & H2 & H3
```

---

## Encryption & Envelope Flow

```
+------------------------------------------------------------------+
|                  Per-Message Ephemeral Exchange                  |
|   Default Vault: ML-KEM-1024 + X25519 HybridKem (fail-closed)    |
|   Classical Opt-In: Ephemeral X25519 (use_pq=False, warned)      |
+------------------------------------------------------------------+
                                 |
                                 v HKDF-SHA256 ("Abir-Guard-Hybrid-2026")
+------------------------------------------------------------------+
|                     AEAD Envelope Encryption                     |
|   AES-256-GCM or ChaCha20-Poly1305 (96-bit random nonce + AAD)   |
|   Versioned private keys retained across key rotations           |
+------------------------------------------------------------------+
                                 |
                                 v
+------------------------------------------------------------------+
|                 Persistence, Signing & Audit                     |
|   Argon2id (64 MB, 3 iter) · ML-DSA-65 / Merkle-OTS              |
|   SHA-256 hash-chain audit log · Length-prefixed HMAC-SHA256 CRL |
+------------------------------------------------------------------+
```

---

## Prerequisites & Installation

### System Requirements

| Stack | Minimum Version | Verified Targets |
|---|---|---|
| Python | 3.10+ | 3.10, 3.11, 3.12, 3.13, 3.14 |
| Rust | 1.85+ | `x86_64-unknown-linux-gnu`, `x86_64-apple-darwin`, `x86_64-pc-windows-msvc` |
| Go | 1.25+ | Linux, macOS, Windows |
| Node.js | 20.19+ / 22 LTS | Node.js 20.19+/22/24, Modern Browsers (WebCrypto) |

### Python SDK

```bash
# Core package (includes pqcrypto ML-KEM-1024 + X25519 hybrid backend)
pip install abir-guard

# Compatibility extra (same pqcrypto core dependency)
pip install "abir-guard[pqcrypto]"

# Full extras (LangChain, CrewAI, FIDO2, TPM2, dev tools)
pip install "abir-guard[all]"

# From source
git clone https://github.com/Abiress/abir-guard.git
cd abir-guard
pip install -e ".[dev]"
```

### Rust CLI + Library

```bash
cargo build --release
./target/release/abir-guard --help
```

### Go SDK

```bash
cd sdk/go
go test -v -race ./...
```

### JavaScript SDK

```bash
cd sdk/js
npm ci && npm test && npm audit
```

### Docker

```bash
docker build -t abir-guard:latest .
docker run -d -p 9090:9090 -e ABIR_GUARD_API_KEY="your-secret" abir-guard:latest
```

---

## Dependencies

### Python Required

| Package | Version | Purpose |
|---|---|---|
| `cryptography` | `>=50.0.0,<52` | AES-256-GCM, AES-256-GCM-SIV, ChaCha20-Poly1305, X25519, HKDF |
| `argon2-cffi` | `>=23.0,<26` | Memory-hard Argon2id KDF (OWASP parameters) |
| `pqcrypto` | `>=0.4.0,<1.0` | **Core required dependency:** NIST FIPS 203/204/205 (`ML-KEM`, `ML-DSA`, `SLH-DSA`) C/PQClean bindings (`Vault()`, `ResilientVault()`, `TelecomSuciPq()` fail closed without it; `ABIR_GUARD_REQUIRE_PQ=0` applies only to `create_ml_kem()`, not `Vault()`) |

### Python Optional Extras

| Extra | Packages | Purpose |
|---|---|---|
| `pqcrypto` | `pqcrypto>=0.4.0,<1.0` | Compatibility extra name (already in core `dependencies`) |
| `langchain` | `langchain-core>=0.1.0`, `pydantic>=2.0` | LangChain vault tool wrappers |
| `crewai` | `crewai>=0.30.0`, `pydantic>=2.0` | CrewAI tool wrappers |
| `hardware` | `fido2>=1.1.0`, `tpm2-pytss>=2.0.0` | YubiKey FIDO2 and TPM 2.0 TSS bindings |

### Rust Crates (`Cargo.toml`)

`aes-gcm`, `aes-gcm-siv`, `ml-kem`, `fips204`, `fips205`, `blake3`, `digest`, `ring`, `hkdf`, `hmac`, `sha2`, `sha3`, `argon2`, `zeroize`, `getrandom`, `serde`, `serde_json`, `clap`, `thiserror`, `base64`, `hex`, `dirs`, `lazy_static`.

---

## Quick Start

> For a full end-to-end walkthrough (Vault rotation, `ResilientVault` dev vs `production_mode=True`, authenticated MCP HTTP gateway, `.env` protection, and Abiratics modelling), see [docs/USER_GUIDE.md](docs/USER_GUIDE.md).

### Python Vault

```python
from abir_guard import Vault

vault = Vault()
ct = vault.store("my-agent", b"SECRET_API_KEY=sk-abc123xyz")
plaintext = vault.retrieve("my-agent", ct)

# With post-quantum ML-KEM-1024 + X25519 per-message envelopes
pq_vault = Vault(use_pq=True, require_pq=True)
pq_ct = pq_vault.store("pq-agent", b"QUANTUM_PROTECTED_SECRET")
pq_plain = pq_vault.retrieve("pq-agent", pq_ct)
```

### Rust CLI

```bash
./target/release/abir-guard -k "passphrase" init agent-1
./target/release/abir-guard -k "passphrase" encrypt agent-1 "my secret"
./target/release/abir-guard shamir-split "master-secret" -t 3 -n 5
```

---

## Python SDK

### Vault Operations & Encrypted Store

```python
from abir_guard import Vault
from abir_guard.crypto_store import EncryptedVault

vault = Vault()
pub, sec = vault.generate_keypair("finance_agent")
ct = vault.store("finance_agent", b"API_KEY=sk-abc123xyz")
plaintext = vault.retrieve("finance_agent", ct)
vault.remove_keypair("finance_agent")

store = EncryptedVault("strong-passphrase")
store.store_key("finance_agent", pub, sec)
store.save()
```

### ML-KEM-1024 Backend Control

```python
from abir_guard.ml_kem import MLKEM1024

kem = MLKEM1024(require_pq=True)
pub, sec = kem.generate_keypair()
ct, ss = kem.encapsulate(pub)
assert kem.decapsulate(ct, sec) == ss
```

Use `ABIR_GUARD_REQUIRE_PQ=false` or `MLKEM1024(require_pq=False)` when classical X25519 fallback is explicitly desired on hosts without `pqcrypto` or `liboqs`.

### Cryptographic Profiles, Signatures & Hashing

```python
from abir_guard import (
    PROFILES,
    PqcSigner,
    Vault,
    digest,
    domain_separated_digest,
    hkdf_derive,
    pbkdf2_derive,
    validate_negotiation,
)

# Enforce a non-downgradeable cryptographic profile (raises if pqcrypto absent)
validate_negotiation("ABIR-GUARD-HYBRID", "ABIR-GUARD-CNSA-2.0-INTEROP")
vault = Vault(profile="ABIR-GUARD-HYBRID")
cnsa_meta = PROFILES["ABIR-GUARD-CNSA-2.0-INTEROP"]  # cnsa_2_0_aligned=True, nsa_approved=False

# FIPS 204 ML-DSA-87 & FIPS 205 SLH-DSA post-quantum signatures (fail-closed)
signer = PqcSigner("ML-DSA-87")
pk, sk = signer.generate_keypair()
sig = signer.sign(b"firmware-manifest-v3.6.0", sk)
assert signer.verify(b"firmware-manifest-v3.6.0", sig, pk)

# Dedicated Hash & KDF Subsystem (CNSA 2.0 retains SHA-384 / SHA-512)
h384 = digest("SHA-384", b"transcript")
h_dom = domain_separated_digest("SHA3-512", b"Abir-Guard-Doc", b"payload")
ek = hkdf_derive(b"shared-secret-32-bytes-minimum!!", length=32, info=b"session", hash_algorithm="SHA-384")
pk_fips = pbkdf2_derive(b"passphrase", b"0123456789abcdef", iterations=600_000, hash_algorithm="SHA-384")
```

### Key Revocation, Rotation, NIST Policy Mode, Experimental Hardening & Attestation

- **Revocation (`abir_guard/revocation.py`)**: `RevocationList` maintains an HMAC-SHA256 signed CRL blocking compromised keys across `store()` and `retrieve()`.
- **Rotation (`abir_guard/rotation.py`)**: `KeyRotationManager` triggers time- and usage-based key rotation while preserving prior key versions for existing ciphertexts.
- **NIST-Algorithm Policy Mode (`abir_guard/fips_mode.py`)**: `FIPSEncryptor` and `Vault(fips_mode=True)` enforce FIPS symmetric AES-256-GCM / SHA-256+ parameter checks with per-message KEM encapsulation; call `Vault.enable_fips_mode()` / `MLKEM1024.enable_fips_mode(True)` to forbid classical X25519 KEM fallback across instances (uncertified software check; not CMVP FIPS 140-3 validated).
- **Experimental Timing Hardening (`abir_guard/differential_privacy.py`)**: `DifferentialEntropyCollector` mixes Laplace noise into software timing samples as an experimental research module (not a proven side-channel defense).
- **Process-Local Sanity Attestation (`abir_guard/attestation.py`)**: `IntegrityProof` and `AttestationVerifier` perform local hash-signature runtime sanity checks before decryption (refreshing expired challenges cleanly past 300s uptime; not remote TPM/enclave attestation).

---

## MCP Server & Agent Integrations

### MCP JSON-RPC & HTTP Gateway

- JSON-RPC methods: `abir_guard.McpServer` (`13` methods: `generate_key`, `encrypt`, `decrypt`, `list_keys`, `delete_key`, `add_canary`, `check_canary`, `audit_log`, `clear_cache`, `verify_integrity`, `fips_mode`, `info`, `rotate_key`; `fips_mode=False` is intentionally rejected to block runtime downgrade) and Rust `src/mcp_gateway.rs` (`7` stdio JSON-RPC methods: `generate_key`, `encrypt`, `decrypt`, `list_keys`, `delete_key`, `clear_cache`, `info`).
- HTTP & ASGI/WSGI gateways (`abir_guard/mcp_http.py`, `abir_guard/mcp_asgi.py`): **Mandatory auth by default** (`api_key`, `tenant_keys`, `OAuth21TokenValidator`, or `mTLS` `ssl_ca_cert` — requiring both mTLS cert and API/OAuth token when combined — with `allow_unauthenticated=True` required for anonymous dev), worker-thread non-blocking TLS handshakes (`McpHttpServer`), PEP 3333 WSGI & ASGI 3.0 callables (`uvicorn abir_guard.mcp_asgi:asgi_app_from_env --factory` / `gunicorn 'abir_guard.mcp_asgi:wsgi_app_from_env()'`), `10s` socket/read timeout, `64`-connection global cap + **`16`-connection per-IP cap** (`max_connections_per_ip`), per-IP (rightmost untrusted `X-Forwarded-For` when `trusted_proxy_ips` is configured) and **per-key** rate limits across POST and `/health` / `/v1/health` / `/ready` (`429` + `Retry-After`), multi-tenant REST routes (`GET`/`POST /v1/vault`, `/v1/vault/protect`, `/v1/vault/<key_id>` with BOLA `403`/`404` owner isolation and sanitized `400` JSON errors), `HEAD` support, OWASP security headers (`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Cache-Control: no-store`, `Content-Security-Policy`, and `Strict-Transport-Security` over TLS/HTTPS), closed `GET /audit`, Prometheus `GET /metrics`, and `redact_secrets()`.
- Agent MCP security suite (`abir_guard/mcp_security.py`, `abir_guard/secret_broker.py`):
  - `ToolManifestRegistry`: ML-DSA-87 (or HMAC) signed pinned manifests blocking silent overwrites (`allow_repin=False`) and detecting runtime schema/description **rug pulls**.
  - `screen_tool_description()` & `screen_tool_metadata()`: screens tool `name`, `description`, and nested `input_schema` strings with Unicode `NFKC` normalization, Cyrillic/Greek confusable folding, and `Cf`/control character detection.
  - `SecretBroker`: issues short-lived, scoped, audience-bound `CapabilityToken`s (HMAC-verified prior to claim/CRL checks, optional `single_use` `jti` anti-replay), keeping raw keys out of agent tokens and closing revocation immediately.
  - `ServerPolicyEnforcer` & `StdioSandboxRunner`: per-server credential namespaces, default-deny cross-server allow/deny matrix, path-safe executable allowlist (blocking unlisted directory paths), `shell=False`, and stripped env (`PATH`/`LD_*`/`DYLD_*`/`PYTHON*`/`NODE_OPTIONS` protected).
- Signed append-only SIEM audit log (`abir_guard/audit_siem.py`): `SignedAuditLog` (SHA-256 chain + persistent keypair ML-DSA-87/HMAC JSONL, chain-verified on open, with JSON / escaped CEF / OTLP export; use external WORM storage / SIEM forwarding to detect trailing-line host truncation) and `abir-guard verify-audit` CLI.
- Individual & small-team secrets CLI (`abir_guard/cli_files.py`, `.pre-commit-hooks.yaml`): `abir-guard init`, `protect-file`, `unprotect-file`, and `scan-secrets`.
- Codebase crypto-inventory & CBOM scanner (`abir_guard/crypto_scanner.py`): `abir-guard scan <path> --cbom cbom.json --html report.html`.
- Opt-in Air-Gapped Deployment Console GUI (`abir_guard/deploy_ui.py`): `abir-guard gui --host 127.0.0.1 --port 9090` (disabled by default unless `enable_ui=True` / `ABIR_GUARD_ENABLE_UI=1`, 128-bit per-response CSP nonces, `Host` allowlist & CSRF guards).
- Corporate Admin SSO (`abir_guard/admin_sso.py`): `AdminSsoGuard` (OIDC JWT / SAML assertion hook, tenant RBAC, and per-tenant rate limits).
- End-to-end gated workflows ([examples/secure_mcp_agent.py](examples/secure_mcp_agent.py), [examples/mcp_agent_end_to_end.py](examples/mcp_agent_end_to_end.py)): verifies HMAC prompt signatures, pins tool manifests against rug pulls, issues scoped `SecretBroker` capability tokens, serves `/health` via WSGI, and verifies `SignedAuditLog` chains.

### Agent Framework Tools

```python
from abir_guard import KeywordPromptScreen, McpServer
from abir_guard.crewai import get_crewai_tools
from abir_guard.langchain import get_langchain_tools

# Heuristic 7-regex keyword pre-filter + HMAC prompt signing (not a general injection firewall)
screen = KeywordPromptScreen()
server = McpServer(use_pq=True)  # Silences classical-default FutureWarning
lc_tools = get_langchain_tools()
crew_tools = get_crewai_tools()
```

---

## Rust CLI & Library

```rust
use abir_guard::{
    digest, hybrid_transcript_combine, ml_kem_decapsulate_param, ml_kem_encapsulate_param,
    ml_kem_keygen_param, validate_negotiation, HashAlgorithm, MlKemParameterSet,
    PqcSignatureAlg, ProfileId, Vault,
};

let vault = Vault::new();
let ct = vault.store(b"agent-1", b"secret data").unwrap();
let plain = vault.retrieve(b"agent-1", &ct).unwrap();
assert_eq!(plain, b"secret data");

// Multi-parameter FIPS 203 KEM + FIPS 204/205 Signatures + CNSA 2.0 aligned hashes & profiles
let _prof = validate_negotiation(ProfileId::Hybrid, ProfileId::Cnsa20Interop).unwrap();
let (ek, dk) = ml_kem_keygen_param(MlKemParameterSet::MlKem1024);
let (kem_ct, ss1) = ml_kem_encapsulate_param(MlKemParameterSet::MlKem1024, &ek).unwrap();
let ss2 = ml_kem_decapsulate_param(MlKemParameterSet::MlKem1024, &kem_ct, &dk).unwrap();
assert_eq!(ss1, ss2);

let kp = PqcSignatureAlg::MlDsa87.generate_keypair().unwrap();
let sig = PqcSignatureAlg::MlDsa87.sign(b"telemetry", &kp.secret_key).unwrap();
assert!(PqcSignatureAlg::MlDsa87.verify(b"telemetry", &sig, &kp.public_key).unwrap());
let sha384_hash = digest(HashAlgorithm::Sha384, b"telemetry", 48).unwrap();
```

CLI subcommands include `init`, `encrypt`, `decrypt`, `shamir-split`, `shamir-join`, `mldsa-init`, `mldsa-sign`, and `mcp-server --mode stdio`.

---

## Go SDK

```go
import abirguard "github.com/Abiress/abir-guard/sdk/go"

// Classical AEAD Vault
vault := abirguard.NewVault()
vault.GenerateKeypair("agent-1")
ct, _ := vault.Encrypt("agent-1", []byte("sensitive data"))
plain, _ := vault.Decrypt("agent-1", ct)

// Post-Quantum Hybrid Vault (per-message ML-KEM-1024 + X25519 + HKDF-SHA384 + AES-256-GCM)
pqVault := abirguard.NewPQCVault()
pqVault.GenerateKeypair("agent-pq")
pqCt, _ := pqVault.Encrypt("agent-pq", []byte("quantum-safe secret"))
pqPlain, _ := pqVault.Decrypt("agent-pq", pqCt)

// Pure-Go NIST FIPS 204 ML-DSA-87 Signatures (circl v1.6.5)
dsaKP, _ := abirguard.GenerateMLDSA87()
sig, _ := abirguard.SignMLDSA87(dsaKP.SecretKey, []byte("firmware-release"))
ok := abirguard.VerifyMLDSA87(dsaKP.PublicKey, []byte("firmware-release"), sig)
```

---

## JavaScript SDK

```javascript
const { AbirGuard, NoblePQCProvider, AbirGuardMCP } = require('./sdk/js/abir_guard');

// Strict mode with real NIST FIPS 203 ML-KEM-1024 & FIPS 204 ML-DSA-87 (@noble/post-quantum)
const vault = new AbirGuard({
  pqc: { provider: new NoblePQCProvider({ kem: 'ml_kem1024', dsa: 'ml_dsa87' }), requirePq: true },
});
await vault.generateKeyPair('agent-1');
const envelope = await vault.encrypt('agent-1', 'API_KEY=sk-...');
const plaintext = await vault.decrypt('agent-1', envelope);

const kemKeys = await vault.generateMlKemKeyPair();
const dsaKeys = await vault.generateMlDsaKeyPair();

const mcp = new AbirGuardMCP({ port: 9090, apiKey: 'your-secret-key' });
```

---

## Enterprise Cloud, HSM & Kubernetes

- **Cloud KMS Envelope (`abir_guard/cloud_kms.py`)**: `CloudKmsEnvelope` supporting AWS KMS, GCP KMS, and local mock adapters.
- **HashiCorp Vault Transit (`abir_guard/hashicorp_vault.py`)**: `VaultTransitClient` and `VaultTransitConfig` for transit encrypt/decrypt workflows.
- **Multi-HSM Cluster (`abir_guard/hsm_cluster.py`)**: `HsmCluster` and `ClusterProvider` for regional health-aware HSM routing and failover, alongside local/PKCS#11 keystore abstraction in `abir_guard/abir_hsm.py` (refuses silent file fallback on `backend="pkcs11"`).
- **Kubernetes & Telemetry (`abir_guard/kubernetes_operator.py`, `abir_guard/telemetry.py`)**: `KubernetesOperator` deployment/sidecar/rotation specs and `VaultTelemetry` metric capture.
- **Multi-Tenant RBAC (`abir_guard/rbac.py`)**: `RbacManager`, `Role`, `Permission`, and `Principal` workspace isolation.

---

## Compliance, Governance & Red-Team Validation

- **Model Weight Protection (`abir_guard/model_weight_encryption.py`)**: `ModelWeightEncryptor` streaming envelope encryption with AAD metadata binding.
- **Keyword Prompt Screen (`abir_guard/prompt_injection_shield.py`):** `KeywordPromptScreen` (deprecated alias `PromptInjectionShield`) provides a fast 7-regex keyword heuristic pre-filter plus HMAC-SHA256 prompt signing and AES-GCM quarantine; it is **not** a complete prompt-injection defense — rely on `Vault` isolation, least privilege, and signed prompts.
- **Regulatory Compliance (`abir_guard/compliance.py`)**: `ComplianceManager` supporting retention tagging, GDPR right-to-erasure, and structured audit exports.
- **Multi-Agent Quorum (`abir_guard/multi_agent_key_sharing.py`)**: `MultiAgentKeySharing` threshold key splitting and recovery across agent quorums.
- **Adversarial Red-Team Runner (`abir_guard/ai_red_team.py`)**: `AIRedTeamRunner` scenario harness and pass-rate scoring.

---

## Hardware Keystores & Rust Core Modules

- **Hardware Keystores & Transport:** `abir_guard/tpm2_seal.py` (`TPM2Sealer` fail-closed `production_factory`), `abir_guard/yubikey_integration.py` (`YubiKeyManager`), `abir_guard/pq_tls.py` (`PostQuantumTls`), `abir_guard/federated_vault.py` (`FederatedVaultNode`), `abir_guard/did_identity.py` (`DidIdentityManager`), `abir_guard/wasm_edge.py` (`WasmEdgeBuilder`).
- **Rust Core Crates ([src/lib.rs](src/lib.rs)):** `quantum_kernel` (ML-KEM-1024 + AES-256-GCM + experimental 200 ms watchdog), `ml_dsa`, `kdf` (Argon2id), `performance` (`DerivedKeyCache` + batch verify), `audit`, `revocation`, `rotation`, `differential_privacy`, `entropy_inject`, `zero_copy`, `persistent_vault`, `mcp_gateway`.

---

## Experimental Domain & Research Modules (Non-Core)

> **Scope & Audit Notice:** The modules in this section are experimental research and application-layer protocol models or software simulations. They are **not externally audited**, **not spec-validated** against CCSDS/IEC/3GPP test suites, and **frozen pending independent review of the core `Vault`, hybrid KEM, and MCP gateway**.

### Experimental Domain Modules: Space & NatSatCom

Experimental application-layer protocol implementations across Python ([abir_guard/space_satcom.py](abir_guard/space_satcom.py)) and Rust ([src/space_satcom.rs](src/space_satcom.rs)) — **inspired by CCSDS concepts, not validated against formal CCSDS test specifications** (custom schemes requiring independent cryptographic review):

- **Stateful NIST SP 800-208 LMS / HSS & XMSS Signing (`LmsSigner`/`HssSigner`/`XmssSigner` and Rust `LmsKeypair`/`HssKeypair`/`XmssKeypair`):** Standardized stateful hash-based signature schemes (RFC 8554 `LMOTS_SHA256_N32_W4/W8` + `LMS_SHA256_M32_H5/H10` + 2-level `HssSigner`, and RFC 8391 `XMSS-SHA2_10_256`) for long-life unpatchable spacecraft and ground firmware assets, replacing legacy custom `MerkleOtsSigner` (retained as deprecated alias). Supports atomic `state_file` (`fsync` + `rename`, HMAC-SHA256) and `MonotonicCounterHook` persistence before signing, **and still requires hardware NV counters if VM snapshot/backup restores can occur**.
- **SDLS-Style Link Protection (`SdlsSpaceFrameSeal` / `SdlsFrameSealer`):** Application-layer authenticated `TM`/`TC`/`AOS`/`USLP` frame sealing inspired by CCSDS 355.0-B with a sliding anti-replay window, SA `rekey()`, `SHA-384` HKDF support, and `HybridKem` bootstrap (`establish_hybrid_session_keys`).
- **NatSatCom Beam Handover (`NatSatComBeamHandover` / `BeamHandoverManager`):** Monotonic-epoch beam handover key derivation, HMAC-SHA256 tickets, and compromised beam/satellite revocation (`revoke_beam`, `revoke_satellite`).
- **Custom Cauchy `GF(256)` Erasure Coding (`Gf256ErasureCodec`):** Systematic erasure coding over `GF(2^8)` (`0x11d`) across `k + m` shards.

```python
from abir_guard.space_satcom import (
    LMS_SHA256_M32_H5,
    LMOTS_SHA256_N32_W8,
    Gf256ErasureCodec,
    HssSigner,
    LmsSigner,
    SdlsSpaceFrameSeal,
)

sealer = SdlsSpaceFrameSeal(b"orbital-session-secret-key-32byte", spi=101, kdf_hash="sha384")
frame = sealer.seal_frame(spacecraft_id=42, vcid=1, payload=b"ATTITUDE_HOLD", frame_type="TC")
cmd = sealer.unseal_frame(frame)

codec = Gf256ErasureCodec(data_shards=4, parity_shards=3)
shards = codec.encode(b"KA-BAND-KEY-BUNDLE")
recovered = codec.decode(shards[3:])  # Recovers with 1 data + 3 parity shards

lms = LmsSigner(LMS_SHA256_M32_H5, LMOTS_SHA256_N32_W8)
sig = lms.sign(b"OBC-FIRMWARE-v4.4")
assert LmsSigner.verify(b"OBC-FIRMWARE-v4.4", sig, lms.public_key_bytes)
hss = HssSigner()  # 2-level LMS H5/H5 (1,024 signatures)
assert HssSigner.verify(b"BOOT-v4.4", hss.sign(b"BOOT-v4.4"), hss.public_key_bytes)
```

### Experimental Domain Modules: Energy, Telecom & Tactical Protocols

Experimental application-layer protocol models across Python ([abir_guard/energy_grid.py](abir_guard/energy_grid.py), [abir_guard/critical_domains.py](abir_guard/critical_domains.py)) and Rust ([src/energy_grid.rs](src/energy_grid.rs), [src/critical_domains.rs](src/critical_domains.rs)) — **not externally validated against formal utility/telecom standards**:

- **Substation Guard (`Iec62351SubstationGuard`) & GOOSE/SV Guard (`GooseSvFrameGuard`):** Authenticated OT command sealing (`ChaCha20-Poly1305` / `AES-256-GCM`, `HKDF-SHA384`, `rotate_session_key()`, reflection-blocking `tx_direction`/`rx_direction`, hybrid ML-KEM session bootstrap) plus sub-millisecond IEC 61850 / IEC 62351-6 `GooseSvFrameGuard` enforcing strict `(st_num, sq_num)` ordering and rejecting spoofed `simulation=True` frames.
- **DER Private Aggregation (`DerPrivateAggregator`)**: Zero-sum pairwise additive blinding over $Z_{2^{64}}$ so utility feeders obtain exact aggregate smart-meter / solar-inverter totals with SHA-256 commitments without inspecting individual customer readings.
- **Microgrid Quorum Dispatch (`MicrogridQuorumGuard`)**: Threshold `t`-of-`n` operator approval verification supporting both symmetric HMAC-SHA256 and non-repudiable asymmetric **`ML-DSA-87`** operator public keys with monotonic epoch replay locks.

```python
from abir_guard.energy_grid import DerPrivateAggregator, Iec62351SubstationGuard

guard = Iec62351SubstationGuard(b"substation-32byte-session-secret", "SUB-400KV", max_age_ms=1000)
frame = guard.seal_command("PROTECTION_RELAY", b"TRIP_BUS_A")
payload = guard.verify_command(frame)

agg = DerPrivateAggregator("FEEDER-7", b"cluster-seed-32-bytes-minimum-len", ["M1", "M2", "M3"])
reports = [agg.blind_reading("M1", 1200, 1), agg.blind_reading("M2", 3400, 1), agg.blind_reading("M3", 800, 1)]
assert agg.aggregate(reports, epoch=1) == 5400
```

### Experimental Protocol Extensions (`Telco`, `TESLA`, `Ratchet`)

Custom application-layer protocol modules needing formal cryptanalytic review:

- **Continuous PQ Double Ratchet (`PqDoubleRatchet`)**: Symmetric HKDF chain stepping combined with asymmetric DH and `rekey_pq_epoch()` (`HKDF-SHA384`) post-compromise ratcheting with bounded skipped-key support for autonomous swarms and tactical messaging.
- **5G/6G/NTN SUCI-PQC & Core Network (`TelecomSuciPq` / `TelecomCoreNetworkGuard`)**: `TelecomSuciPq` defaults to **Hybrid `ML-KEM-1024 + X25519 + HKDF-SHA384`** (`require_pq=True`) with `hn_key_id` binding and Profile-B downgrade rejection, plus slice isolation (`eMBB`, `URLLC`, `mMTC`, `NTN`, `V2X`, `REDCAP`, `AI_RAN`). `TelecomCoreNetworkGuard` adds Serving-Network-bound `K_SEAF`/`K_AMF`/`K_gNB`/`K_NAS` key hierarchy derivation, USIM `SQN` replay gating, `ML-DSA-87` SBA service tokens, and N32-f SEPP inter-PLMN encrypted tunnels.
- **TESLA Broadcast Auth (`TeslaBroadcastAuth`)**: One-way SHA-256 delayed key-disclosure chains for low-overhead Avionics ADS-B, UAV telemetry, and V2X beacons.
- **Cipher Agility (`CipherAgilityEngine`)**: Unified AEAD abstraction switching seamlessly between `AES-256-GCM`, `AES-256-GCM-SIV`, and `ChaCha20-Poly1305` for constrained RTUs and embedded silicon.

```python
from abir_guard.critical_domains import (
    CipherAgilityEngine,
    TelecomCoreNetworkGuard,
    TelecomSuciPq,
    TeslaBroadcastAuth,
)

suci = TelecomSuciPq("mcc404.mnc10.3gppnetwork.org")  # Defaults to Hybrid ML-KEM-1024 + X25519
pk, sk = suci.generate_home_network_keypair()
concealed = suci.conceal_supi("404100011223344", pk)
assert suci.reveal_supi(concealed, sk) == "404100011223344"

core = TelecomCoreNetworkGuard("mcc404.mnc10.3gppnetwork.org")
tok = core.issue_sba_token(subject_nf="nudm", target_nf="nausf", scope="nudm-ueau")
assert core.verify_sba_token(tok, expected_target_nf="nausf", required_scope="nudm-ueau")

engine = CipherAgilityEngine("CHACHA20-POLY1305")
env = engine.seal(b"k" * 32, b"rtu-payload", aad=b"plc-zone-2")
assert engine.open(b"k" * 32, env, aad=b"plc-zone-2") == b"rtu-payload"
```

### Experimental Research & Simulation Abstractions (`QKD`, `Commitments`, `Enclave`)

- **Shamir Secret Sharing (`shamir`, `advanced_secret_sharing`):** Custom `GF(251)` Shamir splitting using fixed base-251 pair encoding (`2 * secret.len()` shares supporting any `0..=255` byte value), Feldman-style commitments, HMAC-bound shares, and zero-constant proactive refresh (experimental math; Python `MultiAgentKeySharing` uses a 521-bit prime directly).
- **Simulated Compliance Commitments (`abir_guard/zk_compliance.py`):** `CommitmentComplianceDemo` and `CommitmentComplianceVerifier` (`ZkComplianceProver` kept as deprecated alias until `v5.0`) provide SHA-256 hash-commitment demos (`is_simulated=True`), not zero-knowledge proofs.
- **Software Simulations & Facades (`qkd_network`, `qkd`, `blockchain`, `interop`, `confidential_computing`, `hardware_enclave`, `native_enclave`, `secure_enclave_llm`):** BB84 QKD simulators (`Bb84Network`), SGX/TrustZone/Apple SE attestation abstractions, JWK/DID serialization (`interop`), and smart-contract anchoring facades (`blockchain/smart_contract.rs`) are software abstractions requiring real hardware/vendor drivers for production trust.

---

## Docker Deployment

```bash
docker build -t abir-guard:latest .
docker run -d --name abir-guard -p 9090:9090 \
  -e ABIR_GUARD_API_KEY="replace-with-strong-token" \
  abir-guard:latest
```

---

## Security Properties & Quantum Readiness

| Control | Implementation | Notes |
|---|---|---|
| Per-message KEM | `abir_guard/__init__.py`, `abir_guard/ml_kem.py`, `src/quantum_kernel.rs` | Default Hybrid `ML-KEM-1024 + X25519` (fail-closed); classical X25519 opt-in only (`use_pq=False`) |
| PQC & Hash Signatures | `abir_guard/pqc_signatures.py`, `src/ml_dsa.rs`, `src/pqc_signatures.rs`, `abir_guard/space_satcom.py`, `src/space_satcom.rs` | `ML-DSA-44/65/87`, `SLH-DSA`, `LMS/HSS` (SP 800-208), `XMSS` (RFC 8391); deprecated `MerkleOtsSigner` |
| AEAD & Cipher Agility | `abir_guard/energy_grid.py`, `abir_guard/critical_domains.py`, `src/` | AES-256-GCM + ChaCha20-Poly1305 |
| Fail-Closed Integrity | `abir_guard/__init__.py`, `abir_guard/attestation.py`, `abir_guard/revocation.py` | Attestation rejection blocks decryption; CRL blocks store/retrieve |
| Experimental Latency Hardening | `abir_guard/ml_kem.py`, `src/quantum_kernel.rs`, `src/zero_copy.rs` | Experimental 200 ms watchdog on encaps/decaps (`ml_kem.py`) + Rust `zeroize`; not a proven side-channel defense |
| Simulated Subsystems | `src/confidential_computing/`, `src/qkd/`, `src/blockchain/smart_contract.rs` | Software simulations / abstractions; use hardware drivers in production |

### Hash Functions & Quantum Threat Clarification

- **Distinct Roles:** Cryptographic hash functions (`SHA-256`, `SHA-384`, `SHA-512`, `SHA3-256`, `SHA3-512`) provide collision/preimage resistance, commitments, and HMAC/HKDF building blocks; they are not replaced by public-key KEMs (`ML-KEM-1024`).
- **Grover's Algorithm Impact:** Quadratic speedup from Grover's search reduces generic preimage strength by half in bit-length (e.g., `SHA-256` provides ~128-bit generic preimage security and `SHA-384`/`SHA-512` retain >=192/256-bit security margins), while generic collision resistance (`BHT`) stays above practical classical thresholds for 384/512-bit digests.

---

## Assurance & Security Status

| Indicator | Current Verified State |
|---|---|
| **Latest Release / Validation Baseline** | `v4.3.3` shipped · `v4.4` Internal Security Validation hardening in `docs/v4.4/` (`v4.4.0` tag gated on external Type C sign-off) |
| **Live CI Status (`master`)** | [![CI/CD (master)](https://github.com/Abiress/abir-guard/actions/workflows/ci-cd.yml/badge.svg?branch=master)](https://github.com/Abiress/abir-guard/actions/workflows/ci-cd.yml) ([Workflow Runs](https://github.com/Abiress/abir-guard/actions/workflows/ci-cd.yml)) |
| **Verified CI Runs (`v4.3.1` / `1c20e66` / `253206e`)** | [Tag Run 49193795158](https://github.com/Abiress/abir-guard/actions/runs/49193795158) · [Release Assets](https://github.com/Abiress/abir-guard/releases/tag/v4.3.1) · [Verified CI Run 49230191705](https://github.com/Abiress/abir-guard/actions/runs/49230191705) · [CI Run 49898239238](https://github.com/Abiress/abir-guard/actions/runs/49898239238) (all 11 jobs) |
| **Supported Languages** | Python `3.10+`, Rust `1.85+`, Go `1.25+` (`crypto/mlkem` + `circl` ML-DSA-44/65/87 + `NewPQCVault`), JavaScript / TypeScript (`NoblePQCProvider`, `abir_guard.d.ts`, Node.js `20.19+`) |
| **Cryptographic Profiles** | `ABIR-GUARD-STANDARD`, `ABIR-GUARD-HYBRID`, `ABIR-GUARD-POST-QUANTUM`, `ABIR-GUARD-HIGH-ASSURANCE`, `ABIR-GUARD-CNSA-2.0-INTEROP` + `PluggableKemProvider` (`profiles.py`, `profiles.rs`) |
| **NIST Standardized PQC Active** | `ML-KEM-512/768/1024` (FIPS 203), `ML-DSA-44/65/87` (FIPS 204), `SLH-DSA` (FIPS 205), `SHA-2`, `SHA-3`, `SHAKE` (`hashing.py`, `hashing.rs`, `pqc_signatures.py`, `pqc_signatures.rs`, `sdk/go/pqc.go`, `sdk/go/mldsa.go`, `sdk/js/abir_guard.js`) |
| **Reproducible Self-Tests (`2026-12-16`)** | Run `./scripts/verify_reproducible_audit.sh` — Rust: `224 passed` (`220 lib + 2 bin + 2 doc`) · Python: `297 passed, 1 skipped` (`298` total locally normal & `--classical-fallback-tests`; CI runs `test_fips_blocks_x25519_fallback` & `test_vault_fails_closed_without_pq_library` with `pqcrypto` uninstalled) · Go: `24 unit (-race -count=1)` + `426,226 fuzz runs` in `go_race_fuzz.log` · JS: `NoblePQCProvider` (`ML-KEM`/`ML-DSA`/`SLH-DSA`) + binary `GF(251)` Shamir + 4-SDK KATs · NIST ACVP self-test (`240/240` ML-KEM verified in [ACVP_COVERAGE.md](docs/ACVP_COVERAGE.md) — *not a CAVP/CMVP cert*) · `cargo audit` / `pip-audit` / `npm audit`: `0` CVEs · `bandit -ll`: `0` Med/High |
| **Evidence & v4.4 Assurance Package** | [SECURITY_AUDIT_REPORT.md](SECURITY_AUDIT_REPORT.md) · [SECURITY_TEST_RESULTS.md](SECURITY_TEST_RESULTS.md) · [SECURITY_REMEDIATION_LOG.md](SECURITY_REMEDIATION_LOG.md) · [docs/API_PRELAUNCH_TEST_SUMMARY.md](docs/API_PRELAUNCH_TEST_SUMMARY.md) · [docs/v4.4/INTERNAL_SECURITY_ASSESSMENT_REPORT.md](docs/v4.4/INTERNAL_SECURITY_ASSESSMENT_REPORT.md) · [docs/v4.4/VULNERABILITY_REGISTER.md](docs/v4.4/VULNERABILITY_REGISTER.md) · [docs/v4.4/EVIDENCE_MANIFEST.json](docs/v4.4/EVIDENCE_MANIFEST.json) · [THIRD_PARTY_AUDIT_BRIEF.md](THIRD_PARTY_AUDIT_BRIEF.md) · [SECURITY_TEST_LOGS/](SECURITY_TEST_LOGS/) · [SECURITY_CAPABILITIES.md](SECURITY_CAPABILITIES.md) |
| **Independent External Audit** | **Not yet conducted** — no independent third-party penetration test or formal external cryptographic audit has taken place; [THIRD_PARTY_AUDIT_BRIEF.md](THIRD_PARTY_AUDIT_BRIEF.md) prepares the external assessor package |
| **Certification & Endorsement Status** | **Uncertified** — implementing FIPS-standardized algorithms (`ML-KEM`, `ML-DSA`, `SLH-DSA`, `AES-GCM`, `SHA-384/512`) does not constitute NIST CMVP validation or NSA CNSA 2.0 approval |
| **Organization & Stewardship** | [Artificial Quantum Dyson Intelligence Private Limited (AQDI)](https://aqdi.world), India · Created by Abir Maheshwari |

---

## Benchmarks

Detailed reproducible benchmarks across `X25519`, `ML-KEM-768/1024`, `Hybrid`, `ML-DSA-44/65/87`, `SLH-DSA-SHA2-128f`, `AES-256-GCM`, `AES-256-GCM-SIV`, `ChaCha20-Poly1305`, `SHA-384/512`, and `SHA3-384/512` are published in [BENCHMARKS.md](BENCHMARKS.md) and [BENCHMARK_RESULTS/benchmark_v360.json](BENCHMARK_RESULTS/benchmark_v360.json). Additional `v4.3.0` local loopback HTTP measurements (`872.2 rps`, `p95 = 11.83 ms`, [BENCHMARK_RESULTS/http_load_v430.json](BENCHMARK_RESULTS/http_load_v430.json)), local loopback TLS load test measurements (**home-made Python runner, same host as server, `k6` not used**; `POST /v1/vault/protect`, TLS 1.2+ + Hybrid ML-KEM-1024: `10 VUs` `914.0 rps` / `p95 = 14.81 ms`; `50 VUs` `765.5 rps` / `p95 = 77.36 ms`, `0.0%` errors in [SECURITY_TEST_LOGS/load_test_50vu.log](SECURITY_TEST_LOGS/load_test_50vu.log) — *production results will differ*; `k6` template at [benchmarks/load_test_k6.js](benchmarks/load_test_k6.js)), and `KeywordPromptScreen` evaluation (`50.0% TPR / 50.0% FPR`, [BENCHMARK_RESULTS/keyword_screen_eval.json](BENCHMARK_RESULTS/keyword_screen_eval.json)) are recorded in [docs/API_PRELAUNCH_TEST_SUMMARY.md](docs/API_PRELAUNCH_TEST_SUMMARY.md).

---

## Full-Stack Repository Layout

```
abir-guard/
├── abir_guard/                        # Python SDK & domain modules
│   ├── __init__.py                    # Vault, HybridEncryptor, Ciphertext, McpServer, AuditLogger
│   ├── profiles.py                    # Centralized profiles (STANDARD..CNSA-2.0-INTEROP) & anti-downgrade
│   ├── hashing.py                     # SHA-2, SHA-3, SHAKE, optional non-NIST BLAKE3, HKDF & PBKDF2
│   ├── pqc_signatures.py              # Fail-closed ML-DSA-44/65/87 (FIPS 204) & SLH-DSA (FIPS 205)
│   ├── ml_kem.py                      # ML-KEM-512/768/1024, HybridKem combiner & 200 ms watchdog
│   ├── crypto_store.py                # Encrypted local persistence (Argon2id + AES-256-GCM)
│   ├── revocation.py                  # HMAC-SHA256 CRL key revocation
│   ├── rotation.py                    # Automatic key rotation manager
│   ├── fips_mode.py                   # FIPS 140-3 strict encryption enforcement
│   ├── differential_privacy.py        # Laplace entropy noise collector
│   ├── attestation.py                 # Runtime integrity verification
│   ├── mcp_http.py                    # Mandatory-auth HTTP MCP gateway (mTLS, OAuth2.1, per-key limits, /metrics)
│   ├── mcp_asgi.py                    # Production PEP 3333 WSGI & ASGI 3.0 MCP gateway adapter (uvicorn / gunicorn)
│   ├── mcp_security.py                # ML-DSA tool manifest rug-pull guard, Unicode screen, cross-server policy & STDIO sandbox
│   ├── secret_broker.py               # Vault-backed short-lived scoped CapabilityToken secret broker
│   ├── audit_siem.py                  # Append-only ML-DSA/HMAC signed audit JSONL + CEF/OTLP SIEM exporters
│   ├── crypto_scanner.py              # Classical crypto inventory CLI + CycloneDX 1.6 CBOM & HTML reporter
│   ├── admin_sso.py                   # Corporate OIDC/SAML admin SSO guard + multi-tenant RBAC/rate limits
│   ├── cli_files.py                   # Individual CLI helpers (init, protect-file, unprotect-file, scan-secrets)
│   ├── langchain.py                   # LangChain vault tools
│   ├── crewai.py                      # CrewAI vault tools
│   ├── space_satcom.py                # CCSDS SDLS-PQC, beam handover, GF(256) FEC, Merkle-OTS
│   ├── energy_grid.py                 # IEC 62351 guard, DER blinding, microgrid quorum
│   ├── critical_domains.py            # PQ Double Ratchet, 5G SUCI-PQC, TESLA V2X, AEAD agility
│   ├── cloud_kms.py                   # AWS/GCP KMS envelope encryption
│   ├── hashicorp_vault.py             # HashiCorp Vault transit client
│   ├── kubernetes_operator.py         # Sidecar & key rotation CronJob helpers
│   ├── rbac.py                        # Multi-tenant RBAC policies
│   ├── telemetry.py                   # OpenTelemetry metrics facade
│   ├── performance_benchmark.py       # Async throughput benchmark harness
│   ├── model_weight_encryption.py     # Encrypted ML weight bundle sealing
│   ├── prompt_injection_shield.py     # Prompt screening, signing & quarantine
│   ├── compliance.py                  # GDPR/CCPA/HIPAA compliance manager
│   ├── multi_agent_key_sharing.py     # Threshold quorum key sharing
│   ├── secure_enclave_llm.py          # Enclave inference attestation gate
│   ├── zk_compliance.py               # Commitment-based policy compliance proofs
│   ├── ai_red_team.py                 # Adversarial attack test harness
│   ├── federated_vault.py             # Signed LWW-CRDT federated sync mesh
│   ├── qkd_network.py                 # BB84 QKD session simulator
│   ├── pq_tls.py                      # Hybrid ML-KEM-1024 + X25519 TLS 1.3 KDF
│   ├── wasm_edge.py                   # Browser, Deno & Cloudflare Workers targets
│   ├── tpm2_seal.py                   # TPM 2.0 seal/unseal adapters
│   ├── yubikey_integration.py         # YubiKey FIDO2/PIV adapters
│   ├── abir_hsm.py                    # Encrypted HSM keystore abstraction
│   ├── hardware_enclave.py            # Host TEE/enclave capability probe
│   ├── native_enclave.py              # Apple Secure Enclave & Intel SGX surfaces
│   ├── did_identity.py                # W3C DID document & VC primitives
│   └── hsm_cluster.py                 # Weighted multi-HSM failover routing
├── src/                               # Rust library & CLI binary
│   ├── lib.rs                         # Crate exports
│   ├── main.rs                        # CLI entry point
│   ├── quantum_kernel.rs              # ML-KEM-512/768/1024 + HKDF-SHA384 hybrid + AES-256-GCM vault
│   ├── ml_dsa.rs                      # NIST FIPS 204 ML-DSA-65 signatures
│   ├── pqc_signatures.rs              # FIPS 204 ML-DSA-44/65/87 & FIPS 205 SLH-DSA signers
│   ├── profiles.rs                    # Cryptographic profile policies & anti-downgrade negotiation
│   ├── hashing.rs                     # SHA-2/3/SHAKE/BLAKE3, HKDF-SHA256/384/512 & PBKDF2-HMAC
│   ├── kdf.rs                         # Argon2id derivation
│   ├── shamir.rs                      # GF(251) base-251 pair Shamir secret sharing
│   ├── advanced_secret_sharing.rs     # VSS commitments & polynomial proactive refresh
│   ├── space_satcom.rs                # SDLS framing, beam handover, GF(256) FEC, Merkle-OTS
│   ├── energy_grid.rs                 # IEC 62351 guard, DER aggregation, microgrid quorum
│   ├── critical_domains.rs            # Double ratchet, 5G SUCI, TESLA broadcast, AEAD agility
│   ├── revocation.rs                  # Length-prefixed HMAC-SHA256 CRL
│   ├── rotation.rs                    # Rotation metadata & triggers
│   ├── differential_privacy.rs        # Timing defense & Laplace entropy noise
│   ├── entropy_inject.rs              # CPU jitter + OS CSPRNG entropy mixer
│   ├── zero_copy.rs                   # Zeroized LRU cache vault
│   ├── persistent_vault.rs            # Argon2id + AES-GCM + ML-DSA file persistence
│   ├── mcp_gateway.rs                 # JSON-RPC 2.0 gateway
│   ├── audit/                         # Hash-chained audit log & compliance rules
│   ├── blockchain/                    # Key anchoring, DPKI, simulated contract adapter
│   ├── confidential_computing/        # SGX, TrustZone, MPC & unified attestation service
│   ├── interop/                       # PQC JWK & W3C DID serialization
│   ├── performance/                   # Argon2id key cache & batch ML-DSA verify
│   └── qkd/                           # Independent BB84 QKD channel simulator
├── sdk/
│   ├── go/                            # Go SDK (crypto/mlkem + circl ML-DSA-44/65/87 + NewPQCVault + AES-GCM)
│   └── js/                            # JavaScript / TypeScript SDK (abir_guard.d.ts + HKDF-SHA384 + MCP)
├── tests/                             # Multi-suite Python verification
├── examples/
│   ├── quick_start.py                 # Core Vault, rotation, revocation, Hybrid KEM, ML-DSA, MCP & HSM
│   ├── secure_mcp_agent.py            # End-to-end HMAC prompt + KeywordPromptScreen + MCP Vault gate
│   ├── secure_crewai_agent.py         # CrewAI workflow + KeywordPromptScreen + MCP integration
│   └── space_and_energy_domains.py    # SDLS, GF(256) FEC, IEC 62351, DER blinding, Double Ratchet & SUCI
├── .github/workflows/                 # CI/CD, Bandit SAST, CycloneDX SBOM & release automation
├── docs/research/                     # Technical research articles (12 topics)
├── SECURITY_TEST_LOGS/                # Sanitized internal security test & audit logs
├── BENCHMARK_RESULTS/                 # Reproducible JSON benchmark outputs
├── Cargo.toml                         # Rust manifest
├── pyproject.toml                     # Python PEP 621 manifest
└── Dockerfile                         # Multi-stage non-root container build
```

---

## Technical Research

Original technical documentation grounded in implemented modules and NIST/CNSA 2.0 specifications under `docs/research/`:
- [01 — Why AI Agents Need Cryptographic Memory Protection](docs/research/01_ai_agent_memory_protection.md) · [02 — PQC for AI Agent Infrastructure](docs/research/02_post_quantum_agent_infrastructure.md) · [03 — ML-KEM-1024](docs/research/03_ml_kem_1024_implementation.md) · [04 — ML-DSA-87](docs/research/04_ml_dsa_87_signatures.md)
- [05 — Hybrid X25519 + ML-KEM](docs/research/05_hybrid_x25519_ml_kem.md) · [06 — SHA-384/512 & Quantum Computing](docs/research/06_sha384_sha512_quantum.md) · [07 — Securing MCP Servers](docs/research/07_securing_mcp_servers.md) · [08 — PQC in Python & Rust](docs/research/08_pqc_python_and_rust.md)
- [09 — Key Rotation & Revocation](docs/research/09_key_rotation_and_revocation.md) · [10 — Satellite Communications PQC](docs/research/10_satellite_communications_pqc.md) · [11 — Smart Grid Protection](docs/research/11_smart_grid_protection.md) · [12 — Threat Modelling Autonomous AI Agents](docs/research/12_threat_modelling_ai_agents.md)

---

## Release Milestones

See [ROADMAP.md](ROADMAP.md) for shipped `v4.3.0`–`v4.3.1` deliverables (Hybrid `ML-KEM-1024 + X25519` default, ASGI/WSGI MCP gateway, JS SLH-DSA & Go/JS binary Shamir parity, supply-chain pinning/provenance/CBOM, compliance & individual CLI).

### Architecture, Compliance & Operational Guides
- [docs/USER_GUIDE.md](docs/USER_GUIDE.md) — **Step-by-step usage guide** covering `Vault` hybrid encryption/rotation, `ResilientVault` dev vs `production_mode=True`, authenticated `McpHttpServer` + `SecretBroker`, `.env` file protection, and Abiratics CLI workflows
- [docs/AGENTIC_SECURITY_MAPPING.md](docs/AGENTIC_SECURITY_MAPPING.md) — OWASP Agentic Top 10 (2026) & CSA MCP guidance mapping
- [docs/COMPLIANCE_MAPPING.md](docs/COMPLIANCE_MAPPING.md) & [docs/CERTIFICATION_PATH.md](docs/CERTIFICATION_PATH.md) — NIST FIPS 203/204/205, SP 800-208, CNSA 2.0, India DST PQC roadmap, CERT-In, DPDP Act & lab validation plan
- [docs/DEPLOYMENT_AIRGAPPED.md](docs/DEPLOYMENT_AIRGAPPED.md) — offline wheelhouse, zero-telemetry guarantee & reverse-proxy TLS deployment
- [docs/KEY_LIFECYCLE.md](docs/KEY_LIFECYCLE.md) & [docs/MIGRATION_V4_3.md](docs/MIGRATION_V4_3.md) — HSM/KMS/Argon2id lifecycle & `v4.2 -> v4.3` migration guide
- [docs/OPERATIONS_SLO.md](docs/OPERATIONS_SLO.md), [docs/SDK_PARITY.md](docs/SDK_PARITY.md), [docs/QUICKSTART_AGENT_SECRETS.md](docs/QUICKSTART_AGENT_SECRETS.md) & [docs/API_PRELAUNCH_TEST_SUMMARY.md](docs/API_PRELAUNCH_TEST_SUMMARY.md) — operations SLO, 4-SDK matrix, agent secrets & pre-launch OWASP/ACVP/loopback evidence summary
- [docs/CLAIMS_REGISTER.md](docs/CLAIMS_REGISTER.md), [docs/CERTIFICATION_ROADMAP.md](docs/CERTIFICATION_ROADMAP.md), [docs/TEST_STATUS.md](docs/TEST_STATUS.md), [docs/ACVP_COVERAGE.md](docs/ACVP_COVERAGE.md) & [docs/PITCH_CLAIMS.md](docs/PITCH_CLAIMS.md) — claims-to-evidence registry, external certification roadmap, auto-generated status/ACVP matrices, and messaging ladder
- [docs/RESILIENCE_MATRIX.md](docs/RESILIENCE_MATRIX.md), [docs/ABIRATICS.md](docs/ABIRATICS.md), [docs/COMBINER_ANALYSIS.md](docs/COMBINER_ANALYSIS.md) & [docs/IP_AND_PRIOR_ART.md](docs/IP_AND_PRIOR_ART.md) — `ResilientVault` attack matrix, Abiratics risk-modelling equations (NOT cryptography), incomplete combiner status, prior art & custodian independence guidance
- Reproducible ACVP & load scripts: [scripts/test_mlkem_acvp.py](scripts/test_mlkem_acvp.py), [scripts/acvp_vectors.lock](scripts/acvp_vectors.lock), [scripts/generate_status.py](scripts/generate_status.py), [scripts/generate_resilience_matrix.py](scripts/generate_resilience_matrix.py), [scripts/verify_reproducible_audit.sh](scripts/verify_reproducible_audit.sh), [benchmarks/load_test_k6.js](benchmarks/load_test_k6.js)

### Compromise-Resilient Vault (`ResilientVault`) & Abiratics Risk Modelling

- **`ResilientVault` ([abir_guard/resilient_vault.py](abir_guard/resilient_vault.py)):** Protects secrets with a public hybrid KEM key (`ML-KEM-1024 + X25519` default, configurable `768` profile) where `protect()` requires no quorum, while `reveal()` requires `t`-of-`n` releases from pluggable `Custodian` backends (`LocalVaultCustodian` — **development/testing mode only**; `production_mode=True` or `ABIR_GUARD_ENV=production` rejects in-process custodians and requires `RemoteServiceCustodian` or hardware-backed custody), ML-DSA write authentication on records (preventing public-key-only forgery), ML-DSA-signed salted `SHA3-256` share commitments (identifying corrupt custodians), staged two-phase `prepare`/`commit`/`rollback` proactive zero-constant polynomial `refresh_shares()` (with crash/restart recovery via `resume_pending_refresh()`), epoch `rotate()`/`re_protect()`/CRL-verified `destroy_epoch()`, strict-mode default-deny approval hooks, sliding-window reveal rate limits, and audit entries. **Known limits:** `reveal()` transiently reconstructs `K` and the epoch KEM secret key in host RAM (enclave/HSM threshold decryption remains open research), and Python memory clearing via `_best_effort_clear_bytearray()` is best-effort only (move sensitive assembly to native Rust `zeroize` or HSMs for hard memory guarantees). Verified scenarios are recorded in [docs/RESILIENCE_MATRIX.md](docs/RESILIENCE_MATRIX.md).
- **Custodian Independence Guidance:** Quorum breach risk is dominated by intraclass correlation $\rho$ between custodians rather than rotation frequency alone. Deploy custodians across **separate cloud accounts/regions, separate administrative personnel, separate identity/credential domains, and separate CI/CD pipelines** ([docs/ABIRATICS.md](docs/ABIRATICS.md)).
- **Abiratics Modelling Toolkit ([abir_guard/abiratics.py](abir_guard/abiratics.py)):** Operational modelling CLI (`abir-guard abiratics asl|rotate|exposure|estimate --format json|html|text`) implementing Abir Quorum Hazard (`aqh`), Abir Security Level (`asl`, defaulting safely to the `min` rule while [docs/COMBINER_ANALYSIS.md](docs/COMBINER_ANALYSIS.md) is incomplete, with role-separated `ROLE_SPECS` including optional `SIG_SPECS`), Abir Exposure (`aex`), `correlation_risk_multiplier`, and Beta-Binomial telemetry estimation (`estimate_hazard_and_correlation`). **Notice:** Abiratics is risk accounting, not cryptography, and adds no hardness assumption ([docs/IP_AND_PRIOR_ART.md](docs/IP_AND_PRIOR_ART.md)).

---

## Contributing & Governance

- [CONTRIBUTING.md](CONTRIBUTING.md) — coding standards and PR checklist
- [GOVERNANCE.md](GOVERNANCE.md) — open-source stewardship and engineering standards
- [THREAT_MODEL.md](THREAT_MODEL.md) — trust boundaries and threat mitigations
- [SECURITY.md](SECURITY.md) — vulnerability disclosure policy
- [SECURITY_ARCHITECTURE.md](SECURITY_ARCHITECTURE.md) — defense-in-depth architecture
- [SECURITY_CAPABILITIES.md](SECURITY_CAPABILITIES.md) — cross-language maturity classification
- [CRYPTOGRAPHIC_PROFILES.md](CRYPTOGRAPHIC_PROFILES.md) — normative algorithm suites and non-endorsement notice
- [INTEROPERABILITY.md](INTEROPERABILITY.md) — shared KAT & cross-SDK vector verification
- [SECURITY_AUDIT_REPORT.md](SECURITY_AUDIT_REPORT.md) · [SECURITY_TEST_RESULTS.md](SECURITY_TEST_RESULTS.md) · [SECURITY_REMEDIATION_LOG.md](SECURITY_REMEDIATION_LOG.md) · [docs/v4.4/](docs/v4.4/INTERNAL_SECURITY_ASSESSMENT_REPORT.md) — internal assessment & v4.4 validation evidence package (12 deliverables)
- [PUBLISHING.md](PUBLISHING.md) — PyPI and crates.io release process
- [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) — contributor expectations
- [CITATION.cff](CITATION.cff) — software citation metadata
- **Organization:** [Artificial Quantum Dyson Intelligence Private Limited (AQDI)](https://aqdi.world) (India)
- **Author & Maintainer:** Abir Maheshwari — Founder and Managing Director, AQDI (`india@aqdi.world`) · [Private Vulnerability Reporting](https://github.com/Abiress/abir-guard/security/advisories/new)

---

## License

MIT License. See [LICENSE](LICENSE).

Copyright (c) 2026 Abir Maheshwari · Artificial Quantum Dyson Intelligence Private Limited (AQDI)
