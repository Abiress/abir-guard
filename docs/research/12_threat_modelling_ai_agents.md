# Threat Modelling Autonomous AI Agents

**Organization:** Artificial Quantum Dyson Intelligence Private Limited ([AQDI](https://aqdi.world)), India · **Author:** Abir Maheshwari

Unlike passive web services, autonomous agents ingest untrusted external text into the same reasoning loop that invokes privileged tools (`MCP`, shells, APIs). Trust boundaries must therefore treat external prompts and LLM completions as untrusted.

As documented in [THREAT_MODEL.md](../../THREAT_MODEL.md), Abir Guard enforces layered controls: `PromptInjectionShield` input screening, `RbacManager` org/workspace tenant separation, fail-closed `AttestationVerifier` before decrypt, canary honeypot keys, and hash-chained audit logs verified cleanly by internal adversarial suites.
