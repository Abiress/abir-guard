# Abiratics: Quantitative Risk, Security-Level & Exposure Modelling (`docs/ABIRATICS.md`)

> [!IMPORTANT]
> **Abiratics is NOT a cryptographic primitive and adds NO hardness assumption.**
> Never describe or market Abiratics as "new cryptography", "new math hardness", or "quantum-proof math". All confidentiality, integrity, and post-quantum security in Abir Guard comes strictly from NIST-standardized cryptographic algorithms (`ML-KEM`, `ML-DSA`, `SLH-DSA`, `AES-256-GCM`, `HKDF`) and threshold Shamir secret sharing over $\mathrm{GF}(2^{521} - 1)$.

Implementation module: [abir_guard/abiratics.py](../abir_guard/abiratics.py)  
Verification suite: [tests/test_abiratics.py](../tests/test_abiratics.py)

---

## 1. Purpose

Abiratics is an operational security-modelling and risk-accounting toolkit built for `ResilientVault` (`t`-of-`n` threshold custody + epoch rotation) and hybrid post-quantum configurations. It answers three engineering questions using explicit, testable equations:

1. **Abir Quorum Hazard (`AQH`):** What is the probability that at least $t$ of $n$ custodians are compromised within one key epoch of length $T$, accounting for correlated compromise?
2. **Abir Security Level (`ASL`):** What is the weakest-link NIST PQC security category ($0, 1, 3, 5$) remaining when $k$ custodians are compromised?
3. **Abir Exposure (`AEX`):** Given a compromised epoch, how many records are expected to be exposed as a function of epoch length $T$, write rate $w$, and detection delay $\delta$?

---

## 2. Equation Definitions & Units

### Equation 1 — Abir Quorum Hazard (`aqh`)

Each custodian experiences an identical constant hazard rate $h$ (compromises per custodian per year) over an epoch of duration $T$ (years), giving marginal single-custodian compromise probability:

$$p = 1 - e^{-hT}$$

To model common-cause / correlated failures (shared cloud accounts, shared IAM identity providers, monoculture OS, or shared DevOps teams) with intraclass correlation $\rho \in [0, 1)$, individual custodian compromises follow a Beta-Binomial mixture with shape parameters:

$$\alpha = \frac{p(1 - \rho)}{\rho}, \qquad \beta = \frac{(1 - p)(1 - \rho)}{\rho}$$

The epoch breach probability (at least $t$ of $n$ custodians compromised) is:

$$P_{\text{breach}}(n, t, h, T, \rho) = \sum_{j=t}^{n} \binom{n}{j} \frac{B(j + \alpha,\, n - j + \beta)}{B(\alpha, \beta)}$$

- As $\rho \to 0$, $P_{\text{breach}}$ recovers the independent Binomial tail $\sum_{j=t}^{n} \binom{n}{j} p^j (1 - p)^{n - j}$.
- Validated domain enforced in code: $n \ge t \ge 2$, $h \ge 0$, $T > 0$, $0 \le \rho < 1$.

### Equation 2 — Abir Security Level (`asl`)

Returns weakest-link security level in NIST PQC category units ($0, 1, 3, 5$):

$$\text{ASL}(k) = \begin{cases} 0 & \text{if } k \ge t \\ \min(\text{KEM}_h,\; \text{AEAD},\; \text{KDF},\; \text{WRAP}) & \text{otherwise} \end{cases}$$

where:

- **Safe default (`min` rule):** $\text{KEM}_h = \min(\text{PQ}, \text{classical})$ unless [COMBINER_ANALYSIS.md](COMBINER_ANALYSIS.md) explicitly records `Status: COMPLETE`. Against a cryptographically relevant quantum computer (CRQC), `X25519` is category `0`, so the safe default yields `0` until the hybrid combiner proof is formally completed.
- **Conditional mode (`at_least_one`):** When passed explicitly (`hybrid_rule="at_least_one"`), assumes the hybrid KEM transcript combiner preserves $\max(\text{PQ}, \text{classical})$. Both the signature and returned `AslResult` record this unverified assumption explicitly.
- **Role-separated allowlists (`ROLE_SPECS`):** `asl()` validates each role (`kem_pq`, `kem_classical`, `aead`, `kdf`, `wrap`, and optional `sig` via `SIG_SPECS`) strictly against its own allowed set and rejects cross-role or invalid `("NONE", "NONE")` configurations (`AG-D05`). Entries not formally standardized to a NIST category (e.g., `HKDF-SHA256`, `HKDF-SHA384`, `ChaCha20-Poly1305`) are explicitly tagged `"assumption"`.
- **Large-$n$ stability:** Independent Binomial tails ($|\rho| \le 10^{-9}$) are evaluated using `math.lgamma` log-combinations so large custodian counts ($n > 1030$) do not hit floating-point overflow.

### Equation 3 — Abir Exposure (`aex`) & Rotation Cost Objective

Suppose an attacker compromises the quorum threshold at a uniformly distributed instant $U \sim \text{Uniform}(0, T)$ inside an epoch of length $T$ (years), detection plus epoch closure takes $\delta \ge 0$ (years), records are written at constant rate $w$ (records/year), and the attacker collects ciphertext copies up to closure at $\min(T, U + \delta)$.

#### Derivation of `AEX`

$$\text{Fraction of epoch exposed} = \mathbb{E}\!\left[\frac{\min(T, U + \delta)}{T}\right]$$

- If $\delta \ge T$, then $U + \delta \ge T$ everywhere on $[0, T]$, so $\min(T, U + \delta) = T$ and $E = w T$.
- If $\delta < T$, split at $u = T - \delta$:
  - For $u \in [0, T - \delta]$, $\min(T, u + \delta) = u + \delta$, contributing $\frac{1}{T}\int_{0}^{T - \delta} (u + \delta)\,du = \frac{1}{T}\left[\frac{(T-\delta)^2}{2} + \delta(T - \delta)\right] = \frac{T^2 - \delta^2}{2T}$.
  - For $u \in (T - \delta, T]$, $\min(T, u + \delta) = T$, contributing $\frac{1}{T}\int_{T - \delta}^{T} T\,du = \delta$.

Summing both pieces and multiplying by $w$ gives:

$$E(w, T, \delta) = \begin{cases} w \left(\dfrac{T}{2} + \delta - \dfrac{\delta^2}{2T}\right) & \delta \le T \\ w T & \delta > T \end{cases}$$

#### Combined Rotation Optimization

With assumed per-record breach cost $v$ and rotation operational cost $c_{\text{rot}}$, `optimal_rotation()` minimizes expected total cost per unit time over $T$:

$$J(T) = \frac{P_{\text{breach}}(T) \cdot v \cdot E(T) + c_{\text{rot}}}{T}$$

`optimal_rotation()` accepts explicit search bounds (`min_days`, `max_days`), grid resolution (`step_days`), and refines continuously inside the enclosing grid bracket using derivative-free Golden-Section search (`tol_days`, default `1e-6`), returning `RotationResult` with both grid and continuous optima, `continuous_gap_cost`, `precision_days`, and `hit_lower_bound` / `hit_upper_bound` flags (`AG-D06`).

> [!WARNING]
> Example runs in engineering documentation use **illustrative assumed cost inputs** (e.g., \$50/record, \$500/rotation). Never quote assumed cost numbers as measured financial loss guarantees.

---

## 3. Custodian Independence Guidance ($\rho$ Dominates Risk)

Beta-binomial tail analysis demonstrates mathematically and numerically that **reducing correlation $\rho$ reduces quorum breach risk far more effectively than shortening rotation intervals alone**:

- Using illustrative inputs ($n=5, t=3, h=2/\text{yr}, T=30\text{d}$), verified numerical calculation ([tests/test_abiratics.py](../tests/test_abiratics.py)):
  - At $\rho = 0.0$ (independent custodians): $P_{\text{breach}} \approx 0.02739$.
  - At $\rho = 0.2$ (modest correlation): $P_{\text{breach}} \approx 0.08572$ (~3.13x higher per epoch).
  - At $\rho = 0.5$ (high correlation): $P_{\text{breach}} \approx 0.13188$ (~4.81x higher per epoch).

To drive real-world $\rho \to 0$, deployments **should isolate every custodian across independent fault domains**:
1. **Separate cloud accounts & geographic regions** (and separate physical hardware/HSM vendors where possible).
2. **Separate administrative personnel & on-call rotations** (no single root admin with access to $\ge 2$ custodians).
3. **Separate identity providers, SSO tenants, & credentials** (never reuse IAM roles or API tokens).
4. **No shared CI/CD runners, artifact feeds, or configuration management loops** (prevent one supply-chain or IaC push from compromising $\ge t$ custodians simultaneously).

---

## 4. Estimating $h$ and $\rho$ from Operational Telemetry

- **Per-custodian hazard rate ($h$):** Count validated single-custodian security incidents $m$ over total custodian-years $N_{\text{cust}} \cdot Y$; the empirical MLE is $\hat{h} = \frac{m}{N_{\text{cust}} \cdot Y}$ (with conservative Bayesian Jeffreys prior $(m + 0.5)/(N_{\text{cust}} Y)$ when $m = 0$).
- **Correlation ($\rho$):** From historical epochs or red-team chaos drills recording per-epoch compromise counts $K_1, \dots, K_M \in \{0,\dots,n\}$ over $n$ custodians, let $\hat{\mu}_1 = \frac{1}{M}\sum K_i / n$ and sample variance $s_K^2 = \frac{1}{M-1}\sum (K_i - n\hat{\mu}_1)^2$; Beta-Binomial method-of-moments gives:

$$\hat{\rho} = \max\!\left(0,\; \frac{\dfrac{s_K^2}{n \hat{\mu}_1 (1 - \hat{\mu}_1)} - 1}{n - 1}\right)$$

---

## 5. Limitations

1. **Constant hazard & memoryless arrival:** Does not capture escalating APT lateral movement chains directly except through aggregate $\rho$.
2. **Uniform compromise arrival time:** Real attacks may cluster around software updates or key ceremonies rather than uniform $U(0, T)$.
3. **No empirical telemetry bundled:** Callers must supply domain-appropriate $h, \rho, w, v, \delta, c_{\text{rot}}$ inputs.
4. **Optional telemetry estimator (`estimate_hazard_and_correlation`) & `correlation_risk_multiplier`:** Implemented directly in `abir_guard/abiratics.py` and exposed via `abir-guard abiratics estimate -n 5 --window-days 30 --incidents 0,1,0,2,0`, returning Jeffreys-smoothed `estimated_hazard_per_yr`, Beta-Binomial `estimated_rho`, and `correlation_risk_multiplier` compared against $\rho = 0$ independence.
5. **No cryptographic strength added:** `aqh`, `aex`, `asl`, and `optimal_rotation` evaluate architecture parameters; they do not harden keys or ciphertexts.
