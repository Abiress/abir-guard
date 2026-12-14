# Intellectual Property, Inventorship & Prior Art Record (`docs/IP_AND_PRIOR_ART.md`)

> [!NOTE]
> This document is an engineering attribution, prior-art ledger, and open-action checklist for Abir Guard and **Abiratics**. **Nothing here constitutes legal advice or a legal determination of patentability, freedom to operate, or trademark availability.**

---

## 1. Foundations & Prior Art Built Upon

Both `ResilientVault` and `Abiratics` explicitly compose established cryptographic and statistical foundations rather than claiming novel cryptographic hardness assumptions:

| Domain | Reference / Prior Work | How Used in Abir Guard |
|---|---|---|
| Threshold secret sharing | **A. Shamir (1979)**, *"How to Share a Secret"*, CACM 22(11) | Splits ephemeral 256-bit epoch master key $K$ ($t$-of-$n$) over $\mathrm{GF}(2^{521} - 1)$ in [multi_agent_key_sharing.py](../abir_guard/multi_agent_key_sharing.py). |
| Mobile adversary model | **R. Ostrovsky & M. Yung (1991)**, *"How to Withstand Mobile Virus Attacks"*, PODC | Motivates bounded-duration key epochs (`rotate()`, `destroy_epoch()`) so compromises across non-overlapping epochs do not accumulate toward threshold $t$. |
| Proactive secret sharing | **A. Herzberg, S. Jarecki, H. Krawczyk & M. Yung (1995)**, *"Proactive Secret Sharing"*, CRYPTO | Zero-constant random polynomial delta update in `ResilientVault.refresh_shares()` refreshing custodian shares within an epoch without changing $K$. |
| Correlated $k$-out-of-$n$ reliability | Standard reliability theory Beta-Binomial model (e.g., Skellam / Griffiths 1973; correlated system hazard) | Models correlated multi-custodian breach probability (`aqh`) across independent vs shared-risk deployments ($\rho$). |
| Post-quantum standards & categories | **NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA), SP 800-56C / CFP Categories 1, 3, 5** | Provides cryptographic primitives, write authentication, PQ share commitment signatures, and baseline security category inputs for `asl()`. |
| Post-quantum verifiable sharing | Hash-based salted `SHA3-256` commitments signed with `ML-DSA-87` | Avoids Shor-vulnerable discrete-log Feldman/Pedersen commitments while allowing culprit identification on share tampering. |

---

## 2. Dated Concept & Development Log

| Date (UTC) | Contributor | Scope Conceived / Directed / Authored | Notes |
|---|---|---|---|
| **2026-12-14** | **Abir Maheshwari** (Founder & MD, AQDI — Artificial Quantum Dyson Intelligence Pvt. Ltd., India) | Conceived and directed the unified compromise-resilient custodian architecture (`ResilientVault`), the "Abiratics" 3-equation engineering accounting framework (`AQH`, `ASL`, `AEX`), and the cross-language AQDI security verification programme. | Concept, architecture direction, naming, and threat requirements authored by human creator. |
| **2026-12-14** | **Developed with AI assistance** | Numerical derivations, Monte Carlo cross-checks, reference prototype debugging, hardening fixes (ML-DSA write authentication, PQ `SHA3-256` commitments, proactive refresh, safe `min` rule default, CLI integration), red-team suite (`test_resilient_vault.py`, `test_abiratics.py`), and documentation. | Recorded transparently for inventorship/copyright accuracy ("developed with AI assistance"). |

---

## 3. Pending IP & Legal Review Checklist (`TODO`)

Before any patent filing, trademark registration, or commercial branding of "Abiratics":

- [ ] **Formal Prior-Art Search:** Conduct a comprehensive search across academic databases (IACR ePrint, IEEE Xplore, ACM DL, Springer) and patent offices (USPTO, EPO, WIPO, IPO India) covering combinations of proactive PQ threshold custody + Beta-Binomial quorum/exposure accounting. *(Preliminary informational web search on `2026-12-14` confirmed `"Abiratics"` is distinct from existing commercial names like `"Abilytics"` and no exact Beta-Binomial + proactive PQ threshold disclosure matched directly, which is NOT legal clearance.)*
- [ ] **Trademark Search for `"Abiratics"`:** Commission a formal trademark clearance search in relevant Nice classes (Classes 9, 42) in India and target jurisdictions. *(Preliminary web search on `2026-12-14` found zero exact `"Abiratics"` results; formal registry clearance remains `TODO`.)*
- [ ] **Registered Patent Attorney Review:** Assess statutory eligibility under **Section 3(k) of the Indian Patents Act, 1970** ("mathematical method or business method or a computer programme per se"), US 35 U.S.C. § 101 / *Alice*, and EPC Art. 52 — vs defensive academic publication, trademark, and open-source copyright strategy.
- [ ] **Inventorship Compliance:** Ensure only human natural persons are named as inventors on any formal patent application, matching statutory rules in India, the US, and Europe, while retaining dated records distinguishing human conception from AI-assisted implementation.
