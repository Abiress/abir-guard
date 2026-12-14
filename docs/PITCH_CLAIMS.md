# Abir-Guard Approved Public Messaging & Claims Ladder (`docs/PITCH_CLAIMS.md`)

**Purpose:** Prevent overstated marketing, legal risk, or reviewer pushback across website copy (`aqdi.world`), READMEs, sales decks, and investor summaries. Every statement must match current verified evidence in [CLAIMS_REGISTER.md](CLAIMS_REGISTER.md).

---

## 1. Forbidden Phrases (Rule R3 — Do NOT Use Unless Verified Evidence Exists)

Never write these phrases about Abir Guard today:
- *"audited"* / *"third-party audited"*
- *"independently validated"*
- *"NIST validated"* / *"NIST certified"* / *"CAVP certified"*
- *"FIPS 140-3 compliant"* / *"FIPS 140-3 validated"* / *"NSA approved"*
- *"enterprise-grade"* / *"production-ready"* / *"military-grade"* / *"unbreakable"*

**Allowed factual phrasing today:**
- *"internally security-assessed (Type A automated + Type B internal adversarial)"*
- *"NIST ACVP ML-KEM vectors self-tested (not a CAVP or CMVP certificate)"*
- *"independent external assessment pending"*
- *"not certified"* / *"pre-audit open-source toolkit"*

---

## 2. Approved One-Liners (Usable Today)

1. **Developer / GitHub Tagline:**
   > "Abir Guard is a pre-audit, open-source post-quantum cryptographic toolkit (`ML-KEM`, `ML-DSA`, `SLH-DSA`, Hybrid `ML-KEM-1024 + X25519` + `AES-256-GCM`) for encrypting AI-agent memory, securing MCP tool gateways, and managing API credentials across Python, Rust, Go, and JavaScript."
2. **Enterprise / Architecture One-Liner:**
   > "Built by AQDI (India), Abir Guard pairs NIST FIPS 203/204/205 primitives with multi-tenant MCP authorization boundaries, ML-DSA-signed tool manifests, short-lived capability tokens, CycloneDX CBOM scanning, and reproducible multi-language CI checks — with external audit and formal lab validation tracked openly on our certification roadmap."
3. **Technical Benchmark / Pre-Launch Qualification:**
   > "On local loopback TLS tests, Abir Guard enforced cross-tenant BOLA checks (`403`), rejected `alg:none` and expired JWTs (`401`), triggered `429` rate limits past threshold, and handled 50 concurrent loopback workers (`p95 = 77.36 ms`, `0.0%` errors via our Python runner); remote multi-host staging tests and independent external penetration testing remain pending."
4. **Threshold Custody (`ResilientVault`):**
   > "Compromise of any single key, server or custodian reveals nothing; reading requires a quorum of independent custodians." *(Also disclose: reading via `reveal()` currently reconstructs the epoch secret in requesting-host RAM; keep custodians across independent fault domains so correlation $\rho \to 0$, and never market Abiratics risk equations as new cryptography or "quantum-proof math".)*

---

## 3. Verification & Claims Maturity Ladder

| Stage | Prerequisite Gate | What We Can Honestly Say |
|---|---|---|
| **Stage 0 — Today (Current)** | Internal Type A/B tests, local/CI ACVP self-tests, SBOM/CBOM, signed logs | *"Open-source pre-audit toolkit implementing NIST-standardized algorithms (`ML-KEM`, `ML-DSA`, `SLH-DSA`, `AES-256-GCM`); internally tested across 4 SDKs with reproducible CI logs; uncertified, independent external audit pending."* |
| **Stage 1 — After External Audit** | Completed third-party penetration + crypto code review by a CERT-In empanelled or applied-cryptography assessor + all Critical/High findings closed | *"Independently security-assessed by `<Assessor Name>` at commit `<SHA>` ([report link]); still uncertified for FIPS 140-3 / CAVP unless lab-tested."* |
| **Stage 2 — After NIST CAVP (ACVP)** | Accredited CST lab issues official NIST CAVP algorithm certificate(s) | *"Cryptographic algorithm implementation validated under NIST CAVP Certificate `#<ID>` (`<parameter sets>`); full module FIPS 140-3 CMVP validation pending."* |
| **Stage 3 — After FIPS 140-3 CMVP / SOC 2** | Accredited CMVP lab validation for defined boundary + SOC 2 Type II / ISO 27001 audit on hosted infrastructure | *"FIPS 140-3 validated module (`Certificate #<ID>`, `<scope/level>`) operating on `<SOC 2 Type II / ISO 27001>` audited cloud infrastructure."* |
