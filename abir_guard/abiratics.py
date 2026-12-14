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
     categories (0, 1, 3, 5) when k custodians are compromised against threshold t.
     Defaults safely to the MIN rule for hybrid KEM components unless
     docs/COMBINER_ANALYSIS.md explicitly records Status: COMPLETE.
  3. Abir Exposure (AEX): Expected records exposed per compromised epoch under
     write rate w (records/year), uniform compromise arrival time inside [0, T],
     and detection+closure latency delta (years). Combined with AQH into
     expected annual cost rate J(T) = (P_breach(T) * v * E(T) + c_rot) / T.

Prior art built upon (see docs/IP_AND_PRIOR_ART.md):
  - Shamir (1979); Ostrovsky & Yung (1991) mobile adversary; Herzberg et al. (1995)
    proactive secret sharing; beta-binomial correlated reliability models; NIST
    Post-Quantum Cryptography security categories (1, 3, 5).
"""

from __future__ import annotations

import argparse
import html as _html
import json
import math
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

DEFAULT_COMBINER_ANALYSIS_PATH = (
    Path(__file__).resolve().parent.parent / "docs" / "COMBINER_ANALYSIS.md"
)


@dataclass(frozen=True)
class LevelSpec:
    """Documented NIST PQC security category input for one cryptographic primitive."""

    algorithm: str
    category: int
    source: str
    is_assumption: bool
    notes: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "algorithm": self.algorithm,
            "category": self.category,
            "source": self.source,
            "is_assumption": self.is_assumption,
            "notes": self.notes,
        }


# Documented security category inputs (NIST PQC evaluation categories 0, 1, 3, 5).
# Entries without formal NIST category mapping are explicitly marked "assumption".
LEVEL_SPECS: Dict[str, LevelSpec] = {
    "ML-KEM-512": LevelSpec(
        "ML-KEM-512", 1, "NIST FIPS 203 (Security Category 1 >= AES-128 search)", False
    ),
    "ML-KEM-768": LevelSpec(
        "ML-KEM-768", 3, "NIST FIPS 203 (Security Category 3 >= AES-192 search)", False
    ),
    "ML-KEM-1024": LevelSpec(
        "ML-KEM-1024", 5, "NIST FIPS 203 (Security Category 5 >= AES-256 search)", False
    ),
    "X25519": LevelSpec(
        "X25519",
        0,
        "Shor (1994) / NIST SP 800-131A PQC transition: ECDLP broken by CRQC",
        False,
    ),
    "RSA-2048": LevelSpec(
        "RSA-2048",
        0,
        "Shor (1994) / NIST SP 800-131A PQC transition: IFP broken by CRQC",
        False,
    ),
    "AES-128-GCM": LevelSpec(
        "AES-128-GCM",
        1,
        "NIST PQC CFP (benchmark for Category 1 against Grover/exhaustive search)",
        False,
    ),
    "AES-192-GCM": LevelSpec(
        "AES-192-GCM",
        3,
        "NIST PQC CFP (benchmark for Category 3 against Grover/exhaustive search)",
        False,
    ),
    "AES-256-GCM": LevelSpec(
        "AES-256-GCM",
        5,
        "NIST PQC CFP (benchmark for Category 5 against Grover/exhaustive search)",
        False,
    ),
    "HKDF-SHA256": LevelSpec(
        "HKDF-SHA256",
        5,
        (
            "assumption: 256-bit PRF extract/expand margin treated as Category 5; "
            "verify for collision-sensitive uses"
        ),
        True,
    ),
    "HKDF-SHA384": LevelSpec(
        "HKDF-SHA384",
        5,
        (
            "assumption: SHA-384 digest + 256-bit derived key PRF margin treated as "
            "Category 5; aligned with CNSA 2.0 hash guidance"
        ),
        True,
    ),
}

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
        normalized = line.strip().lower()
        if (
            normalized.startswith("status:")
            and "complete" in normalized
            and "incomplete" not in normalized
        ):
            return True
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

    Returns:
      Probability in [0.0, 1.0]. For rho -> 0, equals the independent Binomial tail.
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
        total = sum(
            math.comb(n_i, j) * (p**j) * ((1.0 - p) ** (n_i - j)) for j in range(t_i, n_i + 1)
        )
        return min(1.0, max(0.0, total))

    scale = (1.0 - rho_f) / rho_f
    a = p * scale
    b = (1.0 - p) * scale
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

    Returns:
      Expected count of records written in the epoch before closure given a
      uniform breach arrival U ~ Uniform(0, T): E = w * E[min(T, U + delta)].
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
) -> Tuple[float, float]:
    """Minimize J(T) = (P_breach(T) * v * E(T) + c_rot) / T over T (years).

    Defaults to searching 1..365 days in years. Returns (optimal_T_years, min_cost_per_year).
    """
    v_f = _require_finite_float("v", v)
    c_f = _require_finite_float("c_rot", c_rot)
    if v_f < 0.0 or c_f < 0.0:
        raise ValueError("v and c_rot must be >= 0")
    candidates = list(grid) if grid is not None else [d / 365.0 for d in range(1, 366)]
    if not candidates:
        raise ValueError("grid must not be empty")

    best_t: Optional[float] = None
    best_j: Optional[float] = None
    for T_raw in candidates:
        T_val = _require_finite_float("grid T", T_raw)
        j_val = rotation_cost_rate(n, t, h, T_val, rho, w, v_f, delta, c_f)
        if best_j is None or j_val < best_j:
            best_t = T_val
            best_j = j_val
    assert best_t is not None and best_j is not None
    return best_t, best_j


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
) -> AslResult:
    """Eq. 2 — Abir Security Level when k custodians are compromised vs threshold t.

    SAFE DEFAULT:
      Unless docs/COMBINER_ANALYSIS.md explicitly marks Status: COMPLETE, `hybrid_rule`
      defaults to "min" (taking min(PQ, classical)) instead of "at_least_one".
      Callers may pass hybrid_rule="at_least_one" explicitly for conditional analysis,
      and the returned AslResult records both the rule and the unverified assumption.
    """
    k_i = _require_int("k", k)
    t_i = _require_int("t", t)
    if k_i < 0:
        raise ValueError(f"k must be >= 0, got {k}")
    if t_i < 2:
        raise ValueError(f"t must be >= 2, got {t}")

    for label, alg in (
        ("kem_pq", kem_pq),
        ("kem_classical", kem_classical),
        ("aead", aead),
        ("kdf", kdf),
        ("wrap", wrap),
    ):
        if alg not in LEVEL_SPECS:
            raise ValueError(f"Unknown algorithm for {label}: {alg!r}")

    analysis_done = is_combiner_analysis_complete(combiner_analysis_path)
    resolved_rule = (
        hybrid_rule if hybrid_rule is not None else ("at_least_one" if analysis_done else "min")
    )
    if resolved_rule not in {"min", "at_least_one"}:
        raise ValueError(f"hybrid_rule must be 'min' or 'at_least_one', got {resolved_rule!r}")

    if resolved_rule == "min":
        assumption_note = (
            "SAFE FALLBACK ('min' rule): hybrid KEM level uses min(PQ, classical) because "
            "docs/COMBINER_ANALYSIS.md is not marked COMPLETE; classical ECDH breaks at CRQC => 0."
            if not analysis_done
            else "Caller explicitly selected conservative 'min' rule for hybrid KEM."
        )
    else:
        assumption_note = (
            "PROVEN COMBINER: docs/COMBINER_ANALYSIS.md is marked COMPLETE."
            if analysis_done
            else "CONDITIONAL ASSUMPTION ('at_least_one'): assumes hybrid KEM transcript combiner "
            "preserves max(PQ, classical) security; docs/COMBINER_ANALYSIS.md is NOT yet COMPLETE."
        )

    q_pq = LEVEL_SPECS[kem_pq].category
    q_cl = LEVEL_SPECS[kem_classical].category
    kem_h = max(q_pq, q_cl) if resolved_rule == "at_least_one" else min(q_pq, q_cl)

    comp_levels = {
        "kem_hybrid": kem_h,
        "aead": LEVEL_SPECS[aead].category,
        "kdf": LEVEL_SPECS[kdf].category,
        "wrap": LEVEL_SPECS[wrap].category,
    }
    comp_sources = {
        "kem_pq": f"{kem_pq}: {LEVEL_SPECS[kem_pq].source}",
        "kem_classical": f"{kem_classical}: {LEVEL_SPECS[kem_classical].source}",
        "aead": f"{aead}: {LEVEL_SPECS[aead].source}",
        "kdf": f"{kdf}: {LEVEL_SPECS[kdf].source}",
        "wrap": f"{wrap}: {LEVEL_SPECS[wrap].source}",
    }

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


def cli_main(argv: Optional[Sequence[str]] = None) -> int:
    """CLI handler for `abir-guard abiratics asl|rotate|exposure`."""
    parser = argparse.ArgumentParser(
        prog="abir-guard abiratics",
        description="Abiratics quantitative security, hazard, and exposure modelling CLI.",
    )
    sub = parser.add_subparsers(dest="subcommand", required=True)

    p_asl = sub.add_parser("asl", help="Evaluate weakest-link Abir Security Level (Eq. 2)")
    p_asl.add_argument("--kem-pq", default="ML-KEM-1024", choices=sorted(LEVEL_SPECS))
    p_asl.add_argument("--kem-classical", default="X25519", choices=sorted(LEVEL_SPECS))
    p_asl.add_argument("--aead", default="AES-256-GCM", choices=sorted(LEVEL_SPECS))
    p_asl.add_argument("--kdf", default="HKDF-SHA384", choices=sorted(LEVEL_SPECS))
    p_asl.add_argument("--wrap", default="AES-256-GCM", choices=sorted(LEVEL_SPECS))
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

    args = parser.parse_args(list(argv) if argv is not None else None)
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
        )
        title = "Abiratics Eq. 2 — Abir Security Level (ASL)"
        payload: Dict[str, Any] = res.to_dict()
    elif args.subcommand == "rotate":
        delta_yr = args.delta_days / 365.0
        t_opt, j_min = optimal_rotation(
            args.n, args.t, args.hazard, args.rho, args.w, args.v, delta_yr, args.c_rot
        )
        title = "Abiratics Eq. 1 + Eq. 3 — Optimal Epoch Rotation"
        payload = {
            "disclaimer": "Modelling result using caller-supplied inputs; NOT cryptographic proof.",
            "n": args.n,
            "t": args.t,
            "hazard_per_yr": args.hazard,
            "rho": args.rho,
            "write_rate_per_yr": args.w,
            "cost_per_record": args.v,
            "delta_days": args.delta_days,
            "cost_per_rotation": args.c_rot,
            "optimal_epoch_days": round(t_opt * 365.0, 2),
            "optimal_epoch_years": t_opt,
            "expected_cost_per_yr": j_min,
            "breach_prob_per_epoch": aqh(args.n, args.t, args.hazard, t_opt, args.rho),
            "expected_records_exposed": aex(args.w, t_opt, delta_yr),
        }
    else:
        t_yr = args.epoch_days / 365.0
        delta_yr = args.delta_days / 365.0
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
            "breach_prob_per_epoch": aqh(args.n, args.t, args.hazard, t_yr, args.rho),
            "expected_records_exposed": aex(args.w, t_yr, delta_yr),
        }

    if args.format == "json":
        rendered = json.dumps(payload, indent=2)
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
    "LEVEL",
    "LEVEL_SPECS",
    "AslResult",
    "LevelSpec",
    "aex",
    "aqh",
    "asl",
    "cli_main",
    "is_combiner_analysis_complete",
    "optimal_rotation",
    "render_abiratics_html",
    "rotation_cost_rate",
]
