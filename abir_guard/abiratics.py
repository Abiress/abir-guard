"""Abiratics: Quantitative Risk, Security-Level & Exposure Modelling for Abir Guard.

IMPORTANT NOTICE:
  These functions are RISK-MODELLING AND SECURITY-ACCOUNTING TOOLS ONLY.
  They are NOT cryptographic primitives and add NO mathematical hardness
  assumption. All real cryptographic security in Abir Guard comes strictly from
  NIST-standardized primitives (ML-KEM, ML-DSA, SLH-DSA, AES-256-GCM, HKDF)
  and Shamir secret sharing over GF(2^521 - 1).

Equations:
  1. Abir Quorum Hazard (AQH): Beta-binomial closed-form probability that at least
     t of n custodians are compromised in a single epoch of duration T (years),
     given per-custodian constant hazard rate h (compromises/custodian/year)
     and intraclass correlation rho in [0, 1).
  2. Abir Security Level (ASL): Weakest-link security level in NIST PQC
     categories (0, 1, 3, 5) when k custodians are compromised against threshold t,
     enforcing strict role-separated algorithm allowlists.
     Defaults safely to the MIN rule for hybrid KEM components unless
     docs/COMBINER_ANALYSIS.md explicitly records Status: COMPLETE.
  3. Abir Exposure (AEX): Expected records exposed per compromised epoch under
     write rate w (records/year), uniform compromise arrival time inside [0, T],
     and detection+closure latency delta (years). Combined with AQH into
     expected annual cost rate J(T) = (P_breach(T) * v * E(T) + c_rot) / T,
     supporting configurable grid resolution + continuous Golden-Section search.
"""

from __future__ import annotations

import argparse
import html as _html
import json
import math
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, Iterator, List, Optional, Sequence, Tuple

DEFAULT_COMBINER_ANALYSIS_PATH = (
    Path(__file__).resolve().parent.parent / "docs" / "COMBINER_ANALYSIS.md"
)


@dataclass(frozen=True)
class LevelSpec:
    """Documented NIST PQC security category input for one cryptographic primitive."""

    algorithm: str
    category: int
    role: str
    source: str
    is_assumption: bool
    notes: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "algorithm": self.algorithm,
            "category": self.category,
            "role": self.role,
            "source": self.source,
            "is_assumption": self.is_assumption,
            "notes": self.notes,
        }


# Role-separated cryptographic level tables (AG-D05).
KEM_PQ_SPECS: Dict[str, LevelSpec] = {
    "NONE": LevelSpec("NONE", 0, "kem_pq", "No post-quantum KEM component configured", False),
    "ML-KEM-512": LevelSpec(
        "ML-KEM-512", 1, "kem_pq", "NIST FIPS 203 (Security Category 1 >= AES-128 search)", False
    ),
    "ML-KEM-768": LevelSpec(
        "ML-KEM-768", 3, "kem_pq", "NIST FIPS 203 (Security Category 3 >= AES-192 search)", False
    ),
    "ML-KEM-1024": LevelSpec(
        "ML-KEM-1024", 5, "kem_pq", "NIST FIPS 203 (Security Category 5 >= AES-256 search)", False
    ),
}

KEM_CLASSICAL_SPECS: Dict[str, LevelSpec] = {
    "NONE": LevelSpec(
        "NONE", 0, "kem_classical", "No classical KEM component configured (pure PQ)", False
    ),
    "X25519": LevelSpec(
        "X25519",
        0,
        "kem_classical",
        "Shor (1994) / NIST SP 800-131A PQC transition: ECDLP broken by CRQC",
        False,
    ),
    "ECDH-P256": LevelSpec(
        "ECDH-P256",
        0,
        "kem_classical",
        "Shor (1994) / NIST SP 800-131A PQC transition: ECDLP broken by CRQC",
        False,
    ),
    "RSA-2048": LevelSpec(
        "RSA-2048",
        0,
        "kem_classical",
        "Shor (1994) / NIST SP 800-131A PQC transition: IFP broken by CRQC",
        False,
    ),
}

AEAD_SPECS: Dict[str, LevelSpec] = {
    "AES-128-GCM": LevelSpec(
        "AES-128-GCM",
        1,
        "aead",
        "NIST PQC CFP (benchmark for Category 1 against Grover/exhaustive search)",
        False,
    ),
    "AES-192-GCM": LevelSpec(
        "AES-192-GCM",
        3,
        "aead",
        "NIST PQC CFP (benchmark for Category 3 against Grover/exhaustive search)",
        False,
    ),
    "AES-256-GCM": LevelSpec(
        "AES-256-GCM",
        5,
        "aead",
        "NIST PQC CFP (benchmark for Category 5 against Grover/exhaustive search)",
        False,
    ),
    "AES-256-GCM-SIV": LevelSpec(
        "AES-256-GCM-SIV",
        5,
        "aead",
        "RFC 8452 (256-bit key symmetric AEAD; nonce-misuse resistant)",
        False,
    ),
    "ChaCha20-Poly1305": LevelSpec(
        "ChaCha20-Poly1305",
        5,
        "aead",
        (
            "assumption: 256-bit ChaCha20 key search margin treated as Category 5 "
            "per RFC 8439; non-NIST algorithm"
        ),
        True,
    ),
}

KDF_SPECS: Dict[str, LevelSpec] = {
    "HKDF-SHA256": LevelSpec(
        "HKDF-SHA256",
        5,
        "kdf",
        (
            "assumption: 256-bit PRF extract/expand margin treated as Category 5; "
            "verify for collision-sensitive uses"
        ),
        True,
    ),
    "HKDF-SHA384": LevelSpec(
        "HKDF-SHA384",
        5,
        "kdf",
        (
            "assumption: SHA-384 digest + 256-bit derived key PRF margin treated as "
            "Category 5; aligned with CNSA 2.0 hash guidance"
        ),
        True,
    ),
    "HKDF-SHA512": LevelSpec(
        "HKDF-SHA512",
        5,
        "kdf",
        (
            "assumption: SHA-512 digest + 256-bit derived key PRF margin treated as "
            "Category 5; aligned with CNSA 2.0 hash guidance"
        ),
        True,
    ),
}

WRAP_SPECS: Dict[str, LevelSpec] = {
    "AES-128-GCM": LevelSpec(
        "AES-128-GCM",
        1,
        "wrap",
        "NIST PQC CFP (benchmark for Category 1 against Grover/exhaustive search)",
        False,
    ),
    "AES-192-GCM": LevelSpec(
        "AES-192-GCM",
        3,
        "wrap",
        "NIST PQC CFP (benchmark for Category 3 against Grover/exhaustive search)",
        False,
    ),
    "AES-256-GCM": LevelSpec(
        "AES-256-GCM",
        5,
        "wrap",
        "NIST PQC CFP (benchmark for Category 5 against Grover/exhaustive search)",
        False,
    ),
    "AES-256-GCM-SIV": LevelSpec(
        "AES-256-GCM-SIV",
        5,
        "wrap",
        "RFC 8452 (256-bit key wrap AEAD)",
        False,
    ),
    "AES-256-KW": LevelSpec(
        "AES-256-KW",
        5,
        "wrap",
        "NIST SP 800-38F (256-bit deterministic AES Key Wrap)",
        False,
    ),
}

SIG_SPECS: Dict[str, LevelSpec] = {
    "ML-DSA-44": LevelSpec("ML-DSA-44", 2, "sig", "NIST FIPS 204 (Security Category 2)", False),
    "ML-DSA-65": LevelSpec("ML-DSA-65", 3, "sig", "NIST FIPS 204 (Security Category 3)", False),
    "ML-DSA-87": LevelSpec("ML-DSA-87", 5, "sig", "NIST FIPS 204 (Security Category 5)", False),
    "SLH-DSA-SHA2-128f": LevelSpec(
        "SLH-DSA-SHA2-128f", 1, "sig", "NIST FIPS 205 (Security Category 1)", False
    ),
    "SLH-DSA-SHA2-256f": LevelSpec(
        "SLH-DSA-SHA2-256f", 5, "sig", "NIST FIPS 205 (Security Category 5)", False
    ),
    "Ed25519": LevelSpec(
        "Ed25519",
        0,
        "sig",
        "Shor (1994) / NIST SP 800-131A PQC transition: EdDSA broken by CRQC",
        False,
    ),
    "ECDSA-P256": LevelSpec(
        "ECDSA-P256",
        0,
        "sig",
        "Shor (1994) / NIST SP 800-131A PQC transition: ECDSA broken by CRQC",
        False,
    ),
    "RSA-2048-PSS": LevelSpec(
        "RSA-2048-PSS",
        0,
        "sig",
        "Shor (1994) / NIST SP 800-131A PQC transition: RSA broken by CRQC",
        False,
    ),
}

ROLE_SPECS: Dict[str, Dict[str, LevelSpec]] = {
    "kem_pq": KEM_PQ_SPECS,
    "kem_classical": KEM_CLASSICAL_SPECS,
    "aead": AEAD_SPECS,
    "kdf": KDF_SPECS,
    "wrap": WRAP_SPECS,
    "sig": SIG_SPECS,
}

# Merged mapping retained for convenience lookups (role checks still strictly enforce ROLE_SPECS)
LEVEL_SPECS: Dict[str, LevelSpec] = {}
for _specs in ROLE_SPECS.values():
    for _k, _v in _specs.items():
        if _k != "NONE" and _k not in LEVEL_SPECS:
            LEVEL_SPECS[_k] = _v

LEVEL: Dict[str, int] = {k: v.category for k, v in LEVEL_SPECS.items()}


def _require_finite_float(name: str, val: float) -> float:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise TypeError(f"{name} must be a real number")
    f = float(val)
    if not math.isfinite(f):
        raise ValueError(f"{name} must be finite, got {val!r}")
    return f


def _require_int(name: str, val: int) -> int:
    if isinstance(val, bool) or not isinstance(val, int):
        raise TypeError(f"{name} must be an integer")
    return val


def is_combiner_analysis_complete(path: Optional[Path] = None) -> bool:
    """Return True only when docs/COMBINER_ANALYSIS.md explicitly marks Status: COMPLETE."""
    target = path or DEFAULT_COMBINER_ANALYSIS_PATH
    if not target.exists():
        return False
    for line in target.read_text(encoding="utf-8", errors="replace").splitlines()[:40]:
        cleaned = line.strip().strip("*_`").strip().lower()
        if cleaned.startswith("status:"):
            val = cleaned.split(":", 1)[1].strip().strip("*_`").strip()
            return val.split()[0] == "complete" if val else False
    return False


def _log_beta(a: float, b: float) -> float:
    return math.lgamma(a) + math.lgamma(b) - math.lgamma(a + b)


def aqh(n: int, t: int, h: float, T: float, rho: float) -> float:
    """Eq. 1 — Abir Quorum Hazard: P(at least t of n custodians compromised in one epoch).

    Parameters (units):
      n: Total custodians (integer >= t)
      t: Reconstruction threshold (integer >= 2)
      h: Per-custodian constant hazard rate (compromises / custodian / year, >= 0)
      T: Epoch duration (years, > 0; must match time unit of 1/h)
      rho: Intraclass compromise correlation across custodians in [0, 1)
    """
    n_i = _require_int("n", n)
    t_i = _require_int("t", t)
    if t_i < 2 or n_i < t_i:
        raise ValueError(f"Require integer n >= t >= 2; got n={n}, t={t}")
    h_f = _require_finite_float("h", h)
    T_f = _require_finite_float("T", T)
    rho_f = _require_finite_float("rho", rho)
    if h_f < 0.0:
        raise ValueError(f"h must be >= 0, got {h}")
    if T_f <= 0.0:
        raise ValueError(f"T must be > 0, got {T}")
    if not (0.0 <= rho_f < 1.0):
        raise ValueError(f"rho must satisfy 0 <= rho < 1, got {rho}")

    p = -math.expm1(-h_f * T_f)
    if p <= 0.0:
        return 0.0
    if p >= 1.0:
        return 1.0
    if rho_f <= 1e-9:
        log_p = math.log(p)
        log_q = math.log1p(-p)
        total = 0.0
        for j in range(t_i, n_i + 1):
            log_comb = math.lgamma(n_i + 1) - math.lgamma(j + 1) - math.lgamma(n_i - j + 1)
            total += math.exp(log_comb + j * log_p + (n_i - j) * log_q)
        return min(1.0, max(0.0, total))

    scale = (1.0 - rho_f) / rho_f
    a = p * scale
    b = (1.0 - p) * scale
    # Guard IEEE-754 underflow to 0.0 when p is subnormal and rho is very close to 1
    if a <= 0.0 or b <= 0.0:
        a = max(a, 1e-300)
        b = max(b, 1e-300)
    log_b_ab = _log_beta(a, b)
    total = 0.0
    for j in range(t_i, n_i + 1):
        log_comb = math.lgamma(n_i + 1) - math.lgamma(j + 1) - math.lgamma(n_i - j + 1)
        total += math.exp(log_comb + _log_beta(j + a, n_i - j + b) - log_b_ab)
    return min(1.0, max(0.0, total))


def aex(w: float, T: float, delta: float) -> float:
    """Eq. 3 — Abir Exposure: expected records exposed per compromised epoch.

    Parameters (units):
      w: Secret write rate (records / year, >= 0)
      T: Epoch duration (years, > 0)
      delta: Breach detection + epoch-closure delay (years, >= 0)
    """
    w_f = _require_finite_float("w", w)
    T_f = _require_finite_float("T", T)
    d_f = _require_finite_float("delta", delta)
    if w_f < 0.0:
        raise ValueError(f"w must be >= 0, got {w}")
    if T_f <= 0.0:
        raise ValueError(f"T must be > 0, got {T}")
    if d_f < 0.0:
        raise ValueError(f"delta must be >= 0, got {delta}")

    if d_f >= T_f:
        return w_f * T_f
    return w_f * (T_f / 2.0 + d_f - (d_f * d_f) / (2.0 * T_f))


def rotation_cost_rate(
    n: int,
    t: int,
    h: float,
    T: float,
    rho: float,
    w: float,
    v: float,
    delta: float,
    c_rot: float,
) -> float:
    """Evaluate expected annual security+operational cost rate J(T) in currency/year."""
    v_f = _require_finite_float("v", v)
    c_f = _require_finite_float("c_rot", c_rot)
    if v_f < 0.0 or c_f < 0.0:
        raise ValueError("v and c_rot must be >= 0")
    p_breach = aqh(n, t, h, T, rho)
    exposed = aex(w, T, delta)
    return (p_breach * v_f * exposed + c_f) / float(T)


def _golden_section_min(
    fn: Callable[[float], float],
    low: float,
    high: float,
    tol: float,
    max_iter: int = 120,
) -> Tuple[float, float]:
    """Derivative-free continuous 1D minimization on [low, high]."""
    if high <= low:
        val = fn(low)
        return low, val
    phi = (math.sqrt(5.0) - 1.0) / 2.0
    c = high - phi * (high - low)
    d = low + phi * (high - low)
    fc = fn(c)
    fd = fn(d)
    for _ in range(max_iter):
        if abs(high - low) <= tol:
            break
        if fc < fd:
            high = d
            d = c
            fd = fc
            c = high - phi * (high - low)
            fc = fn(c)
        else:
            low = c
            c = d
            fc = fd
            d = low + phi * (high - low)
            fd = fn(d)
    x_best = 0.5 * (low + high)
    return x_best, fn(x_best)


@dataclass(frozen=True)
class RotationResult:
    """Result from optimal_rotation(), supporting both tuple unpacking and precision inspection."""

    optimal_T: float
    min_cost_rate: float
    optimal_days: float
    grid_best_T: float
    grid_best_days: float
    grid_best_cost_rate: float
    resolution_days: float
    min_days: float
    max_days: float
    continuous_refined: bool
    continuous_gap_cost: float
    precision_days: float
    hit_lower_bound: bool
    hit_upper_bound: bool

    def __iter__(self) -> Iterator[float]:
        yield self.optimal_T
        yield self.min_cost_rate

    def __getitem__(self, index: int) -> float:
        return (self.optimal_T, self.min_cost_rate)[index]

    def __len__(self) -> int:
        return 2

    def to_dict(self) -> Dict[str, Any]:
        return {
            "optimal_T_years": self.optimal_T,
            "optimal_days": self.optimal_days,
            "min_cost_rate_per_yr": self.min_cost_rate,
            "grid_best_T_years": self.grid_best_T,
            "grid_best_days": self.grid_best_days,
            "grid_best_cost_rate_per_yr": self.grid_best_cost_rate,
            "resolution_days": self.resolution_days,
            "min_days": self.min_days,
            "max_days": self.max_days,
            "continuous_refined": self.continuous_refined,
            "continuous_gap_cost": self.continuous_gap_cost,
            "precision_days": self.precision_days,
            "hit_lower_bound": self.hit_lower_bound,
            "hit_upper_bound": self.hit_upper_bound,
        }


def optimal_rotation(
    n: int,
    t: int,
    h: float,
    rho: float,
    w: float,
    v: float,
    delta: float,
    c_rot: float,
    grid: Optional[Iterable[float]] = None,
    *,
    step_days: float = 1.0,
    min_days: float = 1.0,
    max_days: float = 365.0,
    refine_continuous: bool = True,
    tol_days: float = 1e-6,
) -> RotationResult:
    """Minimize J(T) = (P_breach(T) * v * E(T) + c_rot) / T over T (years).

    Scans the configured search grid (default 1..365 days at `step_days` resolution)
    and optionally refines continuously via Golden-Section search within the enclosing
    grid bracket `[max(min_T, grid_best - step), min(max_T, grid_best + step)]`,
    reporting resolution, continuous improvement gap, and domain boundary hits.
    Supports unpacking as `(T_opt, J_min) = optimal_rotation(...)`.
    """
    v_f = _require_finite_float("v", v)
    c_f = _require_finite_float("c_rot", c_rot)
    if v_f < 0.0 or c_f < 0.0:
        raise ValueError("v and c_rot must be >= 0")

    step_f = _require_finite_float("step_days", step_days)
    min_d_f = _require_finite_float("min_days", min_days)
    max_d_f = _require_finite_float("max_days", max_days)
    tol_d_f = _require_finite_float("tol_days", tol_days)
    if step_f <= 0.0 or min_d_f <= 0.0 or max_d_f < min_d_f or tol_d_f <= 0.0:
        raise ValueError("Require step_days > 0, 0 < min_days <= max_days, tol_days > 0")

    if grid is not None:
        candidates = sorted({_require_finite_float("grid T", g) for g in grid})
        if not candidates:
            raise ValueError("grid must not be empty")
        est_res_days = (
            min(b - a for a, b in zip(candidates, candidates[1:])) * 365.0
            if len(candidates) > 1
            else 0.0
        )
        bound_low = candidates[0]
        bound_high = candidates[-1]
    else:
        n_steps_float = (max_d_f - min_d_f) / step_f
        if n_steps_float > 500_000:
            raise ValueError(
                f"Grid would contain {int(n_steps_float)} points (max 500000); increase step_days"
            )
        n_steps = int(math.floor(n_steps_float + 1e-12))
        candidates = [(min_d_f + i * step_f) / 365.0 for i in range(n_steps + 1)]
        bound_low = min_d_f / 365.0
        bound_high = max_d_f / 365.0
        if bound_high - candidates[-1] > 1e-12 / 365.0:
            candidates.append(bound_high)
        est_res_days = min(step_f, max_d_f - min_d_f) if max_d_f > min_d_f else 0.0

    best_idx = 0
    best_t = candidates[0]
    best_j = rotation_cost_rate(n, t, h, best_t, rho, w, v_f, delta, c_f)
    for idx, T_val in enumerate(candidates[1:], start=1):
        j_val = rotation_cost_rate(n, t, h, T_val, rho, w, v_f, delta, c_f)
        if j_val < best_j:
            best_idx = idx
            best_t = T_val
            best_j = j_val

    grid_best_t, grid_best_j = best_t, best_j
    opt_t, opt_j = grid_best_t, grid_best_j
    did_refine = bool(refine_continuous and bound_high > bound_low)

    if did_refine:
        bracket_lo = candidates[max(0, best_idx - 1)] if len(candidates) > 1 else bound_low
        bracket_hi = (
            candidates[min(len(candidates) - 1, best_idx + 1)]
            if len(candidates) > 1
            else bound_high
        )
        cont_t, cont_j = _golden_section_min(
            lambda t_yr: rotation_cost_rate(n, t, h, t_yr, rho, w, v_f, delta, c_f),
            bracket_lo,
            bracket_hi,
            tol=tol_d_f / 365.0,
        )
        extra_pts: List[float] = [bound_low, bound_high]
        if bound_low < delta < bound_high:
            extra_pts.append(delta)
        for edge_t in extra_pts:
            ej = rotation_cost_rate(n, t, h, edge_t, rho, w, v_f, delta, c_f)
            if ej < cont_j:
                cont_t, cont_j = edge_t, ej
        if cont_j < opt_j:
            opt_t, opt_j = cont_t, cont_j

    opt_days = opt_t * 365.0
    precision_days = tol_d_f if did_refine else (0.5 * est_res_days)
    tol_edge = max(tol_d_f * 2.0, 1e-6)
    return RotationResult(
        optimal_T=opt_t,
        min_cost_rate=opt_j,
        optimal_days=opt_days,
        grid_best_T=grid_best_t,
        grid_best_days=grid_best_t * 365.0,
        grid_best_cost_rate=grid_best_j,
        resolution_days=est_res_days,
        min_days=bound_low * 365.0,
        max_days=bound_high * 365.0,
        continuous_refined=did_refine,
        continuous_gap_cost=max(0.0, grid_best_j - opt_j),
        precision_days=precision_days,
        hit_lower_bound=abs(opt_t - bound_low) * 365.0 <= tol_edge,
        hit_upper_bound=abs(opt_t - bound_high) * 365.0 <= tol_edge,
    )


@dataclass(frozen=True)
class AslResult:
    """Explicit result returned by asl(), preserving weakest-link score and assumptions."""

    level: int
    hybrid_rule: str
    combiner_analysis_complete: bool
    assumption: str
    bottleneck: str
    components: Dict[str, int]
    component_sources: Dict[str, str]
    k: int
    t: int

    def __int__(self) -> int:
        return self.level

    def to_dict(self) -> Dict[str, Any]:
        return {
            "level": self.level,
            "hybrid_rule": self.hybrid_rule,
            "combiner_analysis_complete": self.combiner_analysis_complete,
            "assumption": self.assumption,
            "bottleneck": self.bottleneck,
            "k": self.k,
            "t": self.t,
            "components": dict(self.components),
            "component_sources": dict(self.component_sources),
        }


def asl(
    kem_pq: str,
    kem_classical: str,
    aead: str,
    kdf: str,
    wrap: str,
    k: int,
    t: int,
    hybrid_rule: Optional[str] = None,
    combiner_analysis_path: Optional[Path] = None,
    sig: Optional[str] = None,
) -> AslResult:
    """Eq. 2 — Abir Security Level when k custodians are compromised vs threshold t.

    Role validation (AG-D05):
      Enforces distinct allowed sets per role (`kem_pq`, `kem_classical`, `aead`, `kdf`, `wrap`,
      and optional `sig`) and rejects invalid cross-role or semantically invalid combinations.

    SAFE DEFAULT:
      Unless docs/COMBINER_ANALYSIS.md explicitly marks Status: COMPLETE, `hybrid_rule`
      defaults to "min" (taking min(PQ, classical) whenever both KEM components are present)
      instead of "at_least_one".
    """
    k_i = _require_int("k", k)
    t_i = _require_int("t", t)
    if k_i < 0:
        raise ValueError(f"k must be >= 0, got {k}")
    if t_i < 2:
        raise ValueError(f"t must be >= 2, got {t}")

    role_inputs = [
        ("kem_pq", kem_pq),
        ("kem_classical", kem_classical),
        ("aead", aead),
        ("kdf", kdf),
        ("wrap", wrap),
    ]
    if sig is not None:
        role_inputs.append(("sig", sig))
    resolved_specs: Dict[str, LevelSpec] = {}
    for role, alg in role_inputs:
        allowed = ROLE_SPECS[role]
        if alg not in allowed:
            raise ValueError(
                f"Invalid algorithm {alg!r} for role {role!r}; allowed: {sorted(allowed.keys())}"
            )
        resolved_specs[role] = allowed[alg]

    if kem_pq == "NONE" and kem_classical == "NONE":
        raise ValueError("Semantically invalid KEM: kem_pq and kem_classical cannot both be 'NONE'")

    analysis_done = is_combiner_analysis_complete(combiner_analysis_path)
    resolved_rule = (
        hybrid_rule if hybrid_rule is not None else ("at_least_one" if analysis_done else "min")
    )
    if resolved_rule not in {"min", "at_least_one"}:
        raise ValueError(f"hybrid_rule must be 'min' or 'at_least_one', got {resolved_rule!r}")

    q_pq = resolved_specs["kem_pq"].category
    q_cl = resolved_specs["kem_classical"].category
    if kem_classical == "NONE":
        kem_h = q_pq
        assumption_note = f"Pure post-quantum KEM ({kem_pq}); no hybrid classical combiner used."
    elif kem_pq == "NONE":
        kem_h = q_cl
        assumption_note = f"Classical-only KEM ({kem_classical}); broken at CRQC => 0."
    elif resolved_rule == "min":
        kem_h = min(q_pq, q_cl)
        assumption_note = (
            "SAFE FALLBACK ('min' rule): hybrid KEM level uses min(PQ, classical) because "
            "docs/COMBINER_ANALYSIS.md is not marked COMPLETE; classical ECDH breaks at CRQC => 0."
            if not analysis_done
            else "Caller explicitly selected conservative 'min' rule for hybrid KEM."
        )
    else:
        kem_h = max(q_pq, q_cl)
        assumption_note = (
            "PROVEN COMBINER: docs/COMBINER_ANALYSIS.md is marked COMPLETE."
            if analysis_done
            else "CONDITIONAL ASSUMPTION ('at_least_one'): assumes hybrid KEM transcript combiner "
            "preserves max(PQ, classical) security; docs/COMBINER_ANALYSIS.md is NOT yet COMPLETE."
        )

    comp_levels = {
        "kem_hybrid": kem_h,
        "aead": resolved_specs["aead"].category,
        "kdf": resolved_specs["kdf"].category,
        "wrap": resolved_specs["wrap"].category,
    }
    comp_sources = {
        "kem_pq": f"{kem_pq}: {resolved_specs['kem_pq'].source}",
        "kem_classical": f"{kem_classical}: {resolved_specs['kem_classical'].source}",
        "aead": f"{aead}: {resolved_specs['aead'].source}",
        "kdf": f"{kdf}: {resolved_specs['kdf'].source}",
        "wrap": f"{wrap}: {resolved_specs['wrap'].source}",
    }
    if sig is not None:
        comp_levels["sig"] = resolved_specs["sig"].category
        comp_sources["sig"] = f"{sig}: {resolved_specs['sig'].source}"

    if k_i >= t_i:
        return AslResult(
            level=0,
            hybrid_rule=resolved_rule,
            combiner_analysis_complete=analysis_done,
            assumption=assumption_note,
            bottleneck=f"quorum_compromised (k={k_i} >= t={t_i})",
            components=comp_levels,
            component_sources=comp_sources,
            k=k_i,
            t=t_i,
        )

    min_val = min(comp_levels.values())
    bottlenecks = [name for name, val in comp_levels.items() if val == min_val]
    return AslResult(
        level=min_val,
        hybrid_rule=resolved_rule,
        combiner_analysis_complete=analysis_done,
        assumption=assumption_note,
        bottleneck=", ".join(bottlenecks),
        components=comp_levels,
        component_sources=comp_sources,
        k=k_i,
        t=t_i,
    )


def render_abiratics_html(title: str, summary: Dict[str, Any]) -> str:
    """Render an HTML summary report for an Abiratics subcommand calculation."""
    rows: List[str] = []
    for k, v in summary.items():
        rows.append(
            f"<tr><th>{_html.escape(str(k))}</th><td><pre>{_html.escape(repr(v))}</pre></td></tr>"
        )
    body_rows = "\n".join(rows)
    return (
        "<!DOCTYPE html>\n"
        "<html lang='en'>\n<head>\n<meta charset='utf-8'>\n"
        f"<title>{_html.escape(title)}</title>\n"
        "<style>"
        "body{font-family:system-ui,sans-serif;max-width:900px;margin:2rem auto;padding:0 1rem;}"
        "table{border-collapse:collapse;width:100%;}"
        "th,td{border:1px solid #cbd5e1;padding:0.5rem;text-align:left;vertical-align:top;}"
        "th{background:#f1f5f9;width:240px;}pre{margin:0;white-space:pre-wrap;}"
        ".note{background:#fef9c3;border-left:4px solid #ca8a04;"
        "padding:0.75rem;margin-bottom:1rem;}"
        "</style>\n</head>\n<body>\n"
        f"<h1>{_html.escape(title)}</h1>\n"
        "<div class='note'><strong>Disclaimer:</strong> Abiratics is a risk and accounting "
        "modelling toolkit, not a cryptographic primitive. It adds no hardness assumption.</div>\n"
        f"<table>\n{body_rows}\n</table>\n</body>\n</html>\n"
    )


def estimate_hazard_and_correlation(
    incident_counts: Sequence[int],
    window_years: float,
    n: int,
) -> Dict[str, Any]:
    """
    Estimate per-custodian hazard rate ``h`` (compromises/year) and intra-epoch
    correlation ``rho`` from observed per-epoch compromised custodian counts.

    Uses Beta-Binomial method-of-moments across epochs ``incident_counts``, where
    each entry is the count ``c_i`` of compromised custodians (0 <= c_i <= n)
    observed during an epoch of length ``window_years``. When zero incidents are
    observed across all windows, ``h`` uses Jeffreys smoothing (0.5 / (K*n + 1))
    so downstream planning does not collapse to h = 0, while also reporting
    ``empirical_p = 0.0``.
    """
    n_i = _require_int("n", n)
    if n_i < 2:
        raise ValueError(f"n must be >= 2, got {n}")
    w_yr = _require_finite_float("window_years", window_years)
    if w_yr <= 0.0:
        raise ValueError(f"window_years must be > 0, got {window_years}")
    if not incident_counts:
        raise ValueError("incident_counts must contain at least one epoch count")
    counts: List[int] = []
    for idx, c in enumerate(incident_counts):
        c_i = _require_int(f"incident_counts[{idx}]", c)
        if c_i < 0 or c_i > n_i:
            raise ValueError(f"incident_counts[{idx}] must be in [0, {n_i}], got {c_i}")
        counts.append(c_i)

    k_epochs = len(counts)
    total_trials = k_epochs * n_i
    total_compromised = sum(counts)
    p_empirical = total_compromised / float(total_trials)

    if total_compromised == 0:
        p_smoothed = 0.5 / float(total_trials + 1)
        note = (
            "Zero incidents observed: hazard_per_yr uses Jeffreys upper-bound smoothing "
            "0.5/(K*n + 1); empirical_p is 0.0."
        )
    elif total_compromised == total_trials:
        p_smoothed = (total_trials - 0.5) / float(total_trials + 1)
        note = "All custodians compromised in every epoch: Jeffreys smoothing applied."
    else:
        p_smoothed = p_empirical
        note = "Method-of-moments Beta-Binomial estimate."

    h_est = -math.log1p(-p_smoothed) / w_yr

    if k_epochs >= 2 and 0 < total_compromised < total_trials:
        mean_c = total_compromised / float(k_epochs)
        sample_var = sum((c - mean_c) ** 2 for c in counts) / float(k_epochs - 1)
        denom = float(n_i) * p_empirical * (1.0 - p_empirical)
        if denom > 0.0:
            raw_rho = (sample_var / denom - 1.0) / float(n_i - 1)
            rho_est = max(0.0, min(0.999, raw_rho))
        else:
            rho_est = 0.0
    else:
        rho_est = 0.0
        if k_epochs < 2:
            note += " (Single epoch provided; rho defaults to 0.0 without cross-epoch variance.)"

    return {
        "epochs": k_epochs,
        "custodians_n": n_i,
        "window_years": w_yr,
        "total_compromised": total_compromised,
        "empirical_p": p_empirical,
        "effective_p": p_smoothed,
        "estimated_hazard_per_yr": h_est,
        "estimated_rho": rho_est,
        "note": note,
    }


def correlation_risk_multiplier(
    n: int,
    t: int,
    h: float,
    T: float,
    rho: float,
) -> Dict[str, float]:
    """
    Compare correlated AQH breach probability against the independent baseline (rho = 0).

    Returns ``independent_breach_prob``, ``correlated_breach_prob``,
    ``risk_multiplier`` (correlated / independent), and ``excess_probability``.
    """
    p_indep = aqh(n, t, h, T, 0.0)
    p_corr = aqh(n, t, h, T, rho)
    if p_indep > 0.0:
        mult = p_corr / p_indep
    elif p_corr > 0.0:
        mult = math.inf
    else:
        mult = 1.0
    return {
        "independent_breach_prob": p_indep,
        "correlated_breach_prob": p_corr,
        "risk_multiplier": mult,
        "excess_probability": p_corr - p_indep,
    }


def cli_main(argv: Optional[Sequence[str]] = None) -> int:
    """CLI handler for `abir-guard abiratics asl|rotate|exposure|estimate`."""
    parser = argparse.ArgumentParser(
        prog="abir-guard abiratics",
        description="Abiratics quantitative security, hazard, and exposure modelling CLI.",
    )
    sub = parser.add_subparsers(dest="subcommand", required=True)

    p_asl = sub.add_parser("asl", help="Evaluate weakest-link Abir Security Level (Eq. 2)")
    p_asl.add_argument("--kem-pq", default="ML-KEM-1024", choices=sorted(KEM_PQ_SPECS))
    p_asl.add_argument("--kem-classical", default="X25519", choices=sorted(KEM_CLASSICAL_SPECS))
    p_asl.add_argument("--aead", default="AES-256-GCM", choices=sorted(AEAD_SPECS))
    p_asl.add_argument("--kdf", default="HKDF-SHA384", choices=sorted(KDF_SPECS))
    p_asl.add_argument("--wrap", default="AES-256-GCM", choices=sorted(WRAP_SPECS))
    p_asl.add_argument("--sig", default=None, choices=sorted(SIG_SPECS))
    p_asl.add_argument("-k", type=int, default=0, help="Compromised custodians count")
    p_asl.add_argument("-t", type=int, default=3, help="Reconstruction threshold")
    p_asl.add_argument("--hybrid-rule", choices=["min", "at_least_one"], default=None)
    p_asl.add_argument("--format", choices=["json", "html", "text"], default="json")
    p_asl.add_argument("--out", help="Optional output file path")

    p_rot = sub.add_parser("rotate", help="Compute optimal rotation interval (Eq. 1 + Eq. 3)")
    p_rot.add_argument("-n", type=int, default=5, help="Total custodians")
    p_rot.add_argument("-t", type=int, default=3, help="Reconstruction threshold")
    p_rot.add_argument("--hazard", type=float, default=2.0, help="Compromises/custodian/yr")
    p_rot.add_argument("--rho", type=float, default=0.0, help="Custodian correlation in [0, 1)")
    p_rot.add_argument("-w", type=float, default=3650000.0, help="Write rate (records/yr)")
    p_rot.add_argument("-v", type=float, default=50.0, help="Assumed cost per exposed record")
    p_rot.add_argument("--delta-days", type=float, default=3.0, help="Detection delay (days)")
    p_rot.add_argument("--c-rot", type=float, default=500.0, help="Assumed cost per rotation")
    p_rot.add_argument("--step-days", type=float, default=1.0, help="Grid resolution in days")
    p_rot.add_argument("--min-days", type=float, default=1.0, help="Search lower bound in days")
    p_rot.add_argument("--max-days", type=float, default=365.0, help="Search upper bound in days")
    p_rot.add_argument(
        "--no-continuous",
        action="store_true",
        help="Disable Golden-Section continuous refinement inside grid bracket",
    )
    p_rot.add_argument("--format", choices=["json", "html", "text"], default="json")
    p_rot.add_argument("--out", help="Optional output file path")

    p_exp = sub.add_parser("exposure", help="Compute AQH breach probability and AEX exposure")
    p_exp.add_argument("-n", type=int, default=5, help="Total custodians")
    p_exp.add_argument("-t", type=int, default=3, help="Reconstruction threshold")
    p_exp.add_argument("--hazard", type=float, default=2.0, help="Compromises/custodian/yr")
    p_exp.add_argument("--epoch-days", type=float, default=30.0, help="Epoch length (days)")
    p_exp.add_argument("--rho", type=float, default=0.0, help="Custodian correlation in [0, 1)")
    p_exp.add_argument("-w", type=float, default=3650000.0, help="Write rate (records/yr)")
    p_exp.add_argument("--delta-days", type=float, default=3.0, help="Detection delay (days)")
    p_exp.add_argument("--format", choices=["json", "html", "text"], default="json")
    p_exp.add_argument("--out", help="Optional output file path")

    p_est = sub.add_parser(
        "estimate",
        help="Estimate hazard rate h and correlation rho from historical epoch incident counts",
    )
    p_est.add_argument("-n", type=int, required=True, help="Total custodians per epoch")
    p_est.add_argument(
        "--window-days", type=float, default=30.0, help="Length of each observation window (days)"
    )
    p_est.add_argument(
        "--incidents",
        required=True,
        help="Comma-separated compromised custodian counts per epoch (e.g. '0,1,0,2,0')",
    )
    p_est.add_argument("--format", choices=["json", "html", "text"], default="json")
    p_est.add_argument("--out", help="Optional output file path")

    args = parser.parse_args(list(argv) if argv is not None else None)
    try:
        if args.subcommand == "asl":
            res = asl(
                args.kem_pq,
                args.kem_classical,
                args.aead,
                args.kdf,
                args.wrap,
                args.k,
                args.t,
                hybrid_rule=args.hybrid_rule,
                sig=args.sig,
            )
            title = "Abiratics Eq. 2 — Abir Security Level (ASL)"
            payload: Dict[str, Any] = res.to_dict()
        elif args.subcommand == "rotate":
            delta_yr = args.delta_days / 365.0
            rot = optimal_rotation(
                args.n,
                args.t,
                args.hazard,
                args.rho,
                args.w,
                args.v,
                delta_yr,
                args.c_rot,
                step_days=args.step_days,
                min_days=args.min_days,
                max_days=args.max_days,
                refine_continuous=not args.no_continuous,
            )
            mult = correlation_risk_multiplier(args.n, args.t, args.hazard, rot.optimal_T, args.rho)
            title = "Abiratics Eq. 1 + Eq. 3 — Optimal Epoch Rotation"
            payload = {
                "disclaimer": (
                    "Modelling result using caller-supplied inputs; NOT cryptographic proof."
                ),
                "n": args.n,
                "t": args.t,
                "hazard_per_yr": args.hazard,
                "rho": args.rho,
                "write_rate_per_yr": args.w,
                "cost_per_record": args.v,
                "delta_days": args.delta_days,
                "cost_per_rotation": args.c_rot,
                **rot.to_dict(),
                "breach_prob_per_epoch": mult["correlated_breach_prob"],
                "independent_breach_prob": mult["independent_breach_prob"],
                "correlation_risk_multiplier": mult["risk_multiplier"],
                "expected_records_exposed": aex(args.w, rot.optimal_T, delta_yr),
            }
        elif args.subcommand == "exposure":
            t_yr = args.epoch_days / 365.0
            delta_yr = args.delta_days / 365.0
            mult = correlation_risk_multiplier(args.n, args.t, args.hazard, t_yr, args.rho)
            title = "Abiratics Eq. 1 & Eq. 3 — Quorum Hazard & Exposure"
            payload = {
                "disclaimer": (
                    "Modelling metrics using caller-supplied inputs; NOT cryptographic proof."
                ),
                "n": args.n,
                "t": args.t,
                "hazard_per_yr": args.hazard,
                "epoch_days": args.epoch_days,
                "rho": args.rho,
                "write_rate_per_yr": args.w,
                "delta_days": args.delta_days,
                "breach_prob_per_epoch": mult["correlated_breach_prob"],
                "independent_breach_prob": mult["independent_breach_prob"],
                "correlation_risk_multiplier": mult["risk_multiplier"],
                "expected_records_exposed": aex(args.w, t_yr, delta_yr),
            }
        else:
            counts = [int(x.strip()) for x in args.incidents.split(",") if x.strip() != ""]
            est = estimate_hazard_and_correlation(counts, args.window_days / 365.0, args.n)
            title = "Abiratics Telemetry Estimator — Hazard & Correlation"
            payload = {
                "disclaimer": (
                    "Historical telemetry estimate with sample uncertainty; "
                    "NOT cryptographic proof."
                ),
                **est,
            }
    except (ValueError, TypeError) as exc:
        import sys

        print(f"abiratics error: {exc}", file=sys.stderr)
        return 2

    if args.format == "json":
        sanitized_payload = {
            k: ("inf" if isinstance(v, float) and math.isinf(v) else v) for k, v in payload.items()
        }
        rendered = json.dumps(sanitized_payload, indent=2, allow_nan=False)
    elif args.format == "html":
        rendered = render_abiratics_html(title, payload)
    else:
        rendered = f"{title}\n" + "\n".join(f"  {k}: {v}" for k, v in payload.items())

    if args.out:
        Path(args.out).write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)
    return 0


__all__ = [
    "AEAD_SPECS",
    "KDF_SPECS",
    "KEM_CLASSICAL_SPECS",
    "KEM_PQ_SPECS",
    "LEVEL",
    "LEVEL_SPECS",
    "ROLE_SPECS",
    "SIG_SPECS",
    "WRAP_SPECS",
    "AslResult",
    "LevelSpec",
    "RotationResult",
    "aex",
    "aqh",
    "asl",
    "cli_main",
    "correlation_risk_multiplier",
    "estimate_hazard_and_correlation",
    "is_combiner_analysis_complete",
    "optimal_rotation",
    "render_abiratics_html",
    "rotation_cost_rate",
]
