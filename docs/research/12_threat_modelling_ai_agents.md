# Threat Modelling Autonomous AI Agents

**Organization:** Artificial Quantum Dyson Intelligence Private Limited ([AQDI](https://aqdi.world)), India · **Author:** Abir Maheshwari  
**Repository:** https://github.com/Abiress/abir-guard

---

## Adversarial Model & Honest Boundaries

Autonomous agents expand the traditional application threat surface across untrusted LLM responses, external documents processed by RAG pipelines, persistent scratchpads, multi-agent delegation channels, and hardware/simulated trust anchors.

The complete system threat model in [THREAT_MODEL.md](../../THREAT_MODEL.md) organizes controls across six operational layers:

1. **Untrusted LLM Context Boundary:** Plaintext credentials never enter model prompts; tool wrappers (`langchain.py`, `crewai.py`) return handles/ciphertexts, and `PromptInjectionShield` screens extraction inputs.
2. **Storage & Lifecycle Boundary:** Per-message ephemeral KEM envelopes (`__init__.py`), versioned key rotation, and HMAC-authenticated CRL revocation (`revocation.py`, `revocation.rs`).
3. **Simulation Fail-Closed Boundary:** Software models (`Bb84Network`, `ZkComplianceProver`, `SecureEnclaveLLM`) carry `is_simulated=True` metadata and fail closed under `production_factory(allow_simulated=False)` so simulated assurance is never mistaken for physical hardware or optical security.
4. **Verifiable Security Evidence:** Adversarial, Hypothesis property-based, concurrency, SAST (`bandit`), advisory audit (`cargo audit`, `pip-audit`), secret scan (`detect-secrets`), and Go race/fuzz logs are archived in [SECURITY_AUDIT_REPORT.md](../../SECURITY_AUDIT_REPORT.md) and [SECURITY_TEST_LOGS/](../../SECURITY_TEST_LOGS/).

Abir Guard explicitly documents out-of-scope threats (kernel rootkits, physical cold-boot/DMA readout) and notes that external third-party penetration testing and formal laboratory validation remain future milestones ([ROADMAP.md](../../ROADMAP.md)).
