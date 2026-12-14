"""Mathematical verification and edge-case tests for abir_guard.abiratics (Part H3)."""

from __future__ import annotations

import json
import math
import random
from pathlib import Path

import pytest

from abir_guard.abiratics import (
    LEVEL,
    LEVEL_SPECS,
    aex,
    aqh,
    asl,
    cli_main,
    correlation_risk_multiplier,
    estimate_hazard_and_correlation,
    is_combiner_analysis_complete,
    optimal_rotation,
    rotation_cost_rate,
)


def test_aqh_closed_form_matches_monte_carlo_seeded() -> None:
    rng = random.Random(7)
    trials = 120_000
    cases = [
        (5, 3, 2.0, 30 / 365.0, 0.0),
        (5, 3, 2.0, 30 / 365.0, 0.2),
        (5, 3, 2.0, 30 / 365.0, 0.5),
        (7, 4, 1.0, 90 / 365.0, 0.3),
    ]
    for n, t, h, T, rho in cases:
        closed = aqh(n, t, h, T, rho)
        p = -math.expm1(-h * T)
        hits = 0
        if rho <= 1e-9:
            for _ in range(trials):
                hits += sum(rng.random() < p for _ in range(n)) >= t
        else:
            a, b = p * (1.0 - rho) / rho, (1.0 - p) * (1.0 - rho) / rho
            for _ in range(trials):
                pe = rng.betavariate(a, b)
                hits += sum(rng.random() < pe for _ in range(n)) >= t
        mc = hits / trials
        # Binomial SE sqrt(p*(1-p)/N) <= 0.00145; 5*SE tolerance guarantees zero flakiness
        assert abs(closed - mc) < 0.005, f"mismatch for {(n, t, h, T, rho)}: {closed} vs {mc}"


def test_aex_closed_form_matches_monte_carlo_and_limits() -> None:
    rng = random.Random(19)
    trials = 100_000
    for w, T, delta in [
        (1000.0, 1.0, 0.1),
        (1000.0, 1.0, 0.5),
        (1000.0, 1.0, 1.0),
        (1000.0, 0.2, 0.5),
    ]:
        closed = aex(w, T, delta)
        mc = sum(w * min(T, rng.uniform(0.0, T) + delta) for _ in range(trials)) / trials
        assert abs(closed - mc) < 3.0

    # Exact boundary for delta >= T -> w * T
    assert aex(500.0, 0.25, 0.25) == pytest.approx(125.0)
    assert aex(500.0, 0.25, 2.0) == pytest.approx(125.0)


def test_aqh_binomial_limit_and_monotonicity() -> None:
    # rho -> 0 matches exact binomial tail
    p = -math.expm1(-2.0 * (30 / 365.0))
    binom = sum(math.comb(5, j) * (p**j) * ((1 - p) ** (5 - j)) for j in range(3, 6))
    assert aqh(5, 3, 2.0, 30 / 365.0, 0.0) == pytest.approx(binom, rel=1e-12)
    assert aqh(5, 3, 2.0, 30 / 365.0, 1e-12) == pytest.approx(binom, rel=1e-12)
    assert aqh(5, 3, 0.0, 30 / 365.0, 0.3) == 0.0

    # Monotonically increasing in T
    ts = [7 / 365.0, 30 / 365.0, 90 / 365.0, 180 / 365.0]
    probs_t = [aqh(5, 3, 1.5, T, 0.2) for T in ts]
    assert all(probs_t[i] < probs_t[i + 1] for i in range(len(probs_t) - 1))

    # Monotonically increasing in rho when p < (t-0.5)/n (tail amplification under correlation)
    rhos = [0.0, 0.1, 0.2, 0.5, 0.8]
    probs_rho = [aqh(5, 3, 2.0, 30 / 365.0, r) for r in rhos]
    assert all(probs_rho[i] < probs_rho[i + 1] for i in range(len(probs_rho) - 1))


def test_abiratics_input_validation() -> None:
    with pytest.raises(ValueError):
        aqh(5, 1, 1.0, 0.1, 0.0)  # t < 2
    with pytest.raises(ValueError):
        aqh(2, 3, 1.0, 0.1, 0.0)  # n < t
    with pytest.raises(ValueError):
        aqh(5, 3, 1.0, 0.1, 1.0)  # rho >= 1
    with pytest.raises(ValueError):
        aqh(5, 3, 1.0, 0.1, -0.01)
    with pytest.raises(ValueError):
        aqh(5, 3, 1.0, 0.0, 0.0)  # T <= 0
    with pytest.raises(ValueError):
        aex(100.0, 1.0, -0.1)
    with pytest.raises(ValueError):
        optimal_rotation(5, 3, 1.0, 0.0, 100.0, 10.0, 0.01, 100.0, grid=[])


def test_asl_safe_min_default_conditional_cases_and_level_sources(tmp_path: Path) -> None:
    # Because docs/COMBINER_ANALYSIS.md is INCOMPLETE, safe min rule is default!
    assert not is_combiner_analysis_complete()
    safe_default = asl("ML-KEM-1024", "X25519", "AES-256-GCM", "HKDF-SHA384", "AES-256-GCM", 0, 3)
    assert safe_default.level == 0
    assert safe_default.hybrid_rule == "min"
    assert safe_default.combiner_analysis_complete is False
    assert "min(PQ, classical)" in safe_default.assumption

    # Explicit "at_least_one" mode evaluates full ASL table
    table_1024 = [
        int(
            asl(
                "ML-KEM-1024",
                "X25519",
                "AES-256-GCM",
                "HKDF-SHA384",
                "AES-256-GCM",
                k,
                3,
                "at_least_one",
            )
        )
        for k in (0, 1, 2, 3)
    ]
    assert table_1024 == [5, 5, 5, 0]

    table_768 = [
        int(
            asl(
                "ML-KEM-768",
                "X25519",
                "AES-256-GCM",
                "HKDF-SHA384",
                "AES-256-GCM",
                k,
                3,
                "at_least_one",
            )
        )
        for k in (0, 1, 2, 3)
    ]
    assert table_768 == [3, 3, 3, 0]

    table_128 = [
        int(
            asl(
                "ML-KEM-1024",
                "X25519",
                "AES-128-GCM",
                "HKDF-SHA384",
                "AES-128-GCM",
                k,
                3,
                "at_least_one",
            )
        )
        for k in (0, 1, 2, 3)
    ]
    assert table_128 == [1, 1, 1, 0]

    classical_only = [
        int(
            asl(
                "NONE",
                "X25519",
                "AES-256-GCM",
                "HKDF-SHA384",
                "AES-256-GCM",
                k,
                3,
                "at_least_one",
            )
        )
        for k in (0, 1, 2, 3)
    ]
    assert classical_only == [0, 0, 0, 0]

    pure_pq = asl("ML-KEM-1024", "NONE", "AES-256-GCM", "HKDF-SHA384", "AES-256-GCM", 0, 3)
    assert pure_pq.level == 5

    # AG-D05: reject cross-role and semantically invalid combinations
    for bad_args in (
        ("AES-256-GCM", "X25519", "AES-256-GCM", "HKDF-SHA384", "AES-256-GCM"),
        ("X25519", "X25519", "AES-256-GCM", "HKDF-SHA384", "AES-256-GCM"),
        ("ML-KEM-1024", "X25519", "ML-KEM-1024", "HKDF-SHA384", "AES-256-GCM"),
        ("ML-KEM-1024", "X25519", "AES-256-GCM", "AES-256-GCM", "AES-256-GCM"),
        ("ML-KEM-1024", "X25519", "AES-256-GCM", "HKDF-SHA384", "HKDF-SHA384"),
        ("NONE", "NONE", "AES-256-GCM", "HKDF-SHA384", "AES-256-GCM"),
    ):
        with pytest.raises(ValueError):
            asl(*bad_args, 0, 3)

    # When COMBINER_ANALYSIS.md is marked COMPLETE, default switches cleanly
    complete_doc = tmp_path / "COMBINER_ANALYSIS.md"
    complete_doc.write_text("# Analysis\nStatus: COMPLETE\n", encoding="utf-8")
    proven = asl(
        "ML-KEM-1024",
        "X25519",
        "AES-256-GCM",
        "HKDF-SHA384",
        "AES-256-GCM",
        0,
        3,
        combiner_analysis_path=complete_doc,
    )
    assert proven.level == 5
    assert proven.hybrid_rule == "at_least_one"

    # Unjustified entries are explicitly flagged "assumption"
    assert LEVEL["HKDF-SHA384"] == 5
    assert LEVEL_SPECS["HKDF-SHA384"].is_assumption is True
    assert "assumption" in LEVEL_SPECS["HKDF-SHA384"].source.lower()
    assert LEVEL_SPECS["ML-KEM-1024"].is_assumption is False


def test_abiratics_cli_json_and_html_outputs(tmp_path: Path, capsys) -> None:
    assert cli_main(["asl", "--format", "json"]) == 0
    out_asl = json.loads(capsys.readouterr().out)
    assert out_asl["level"] == 0
    assert out_asl["hybrid_rule"] == "min"

    rot_html = tmp_path / "rotate.html"
    assert cli_main(["rotate", "--rho", "0.2", "--format", "html", "--out", str(rot_html)]) == 0
    html_text = rot_html.read_text(encoding="utf-8")
    assert "Optimal Epoch Rotation" in html_text
    assert "modelling toolkit" in html_text

    assert cli_main(["exposure", "--epoch-days", "30", "--rho", "0.2", "--format", "json"]) == 0
    out_exp = json.loads(capsys.readouterr().out)
    assert 0.08 < out_exp["breach_prob_per_epoch"] < 0.09

    # AG-D06: optimal_rotation resolution, continuous refinement vs dense grid, and bounds
    res_1d = optimal_rotation(
        5, 3, 2.0, 0.0, 3_650_000.0, 50.0, 3 / 365.0, 500.0, step_days=1.0, min_days=1.0
    )
    t_unpack, j_unpack = res_1d
    assert t_unpack == res_1d.optimal_T and j_unpack == res_1d.min_cost_rate
    assert res_1d.continuous_refined is True
    assert res_1d.min_cost_rate <= res_1d.grid_best_cost_rate
    assert res_1d.precision_days <= 1e-5
    assert res_1d.hit_lower_bound is False

    dense = [d / 365.0 for d in [1.0 + 0.005 * i for i in range(2000)]]
    dense_min_j = min(
        rotation_cost_rate(5, 3, 2.0, g, 0.0, 3_650_000.0, 50.0, 3 / 365.0, 500.0) for g in dense
    )
    assert res_1d.min_cost_rate <= dense_min_j + 1e-6

    clipped = optimal_rotation(
        5, 3, 2.0, 0.2, 3_650_000.0, 50.0, 3 / 365.0, 500.0, min_days=1.0, step_days=1.0
    )
    assert clipped.hit_lower_bound is True
    subday = optimal_rotation(
        5, 3, 2.0, 0.2, 3_650_000.0, 50.0, 3 / 365.0, 500.0, min_days=0.05, step_days=0.05
    )
    assert subday.optimal_days < 1.0
    assert subday.min_cost_rate < clipped.min_cost_rate

    assert (
        cli_main(["rotate", "--step-days", "0.25", "--min-days", "0.25", "--format", "json"]) == 0
    )
    out_rot = json.loads(capsys.readouterr().out)
    assert out_rot["resolution_days"] == pytest.approx(0.25)
    assert "continuous_gap_cost" in out_rot


def test_abir_guard_main_dispatches_abiratics(monkeypatch: pytest.MonkeyPatch, capsys) -> None:
    import sys

    import abir_guard

    monkeypatch.setattr(sys, "argv", ["abir-guard", "abiratics", "asl", "--format", "json"])
    with pytest.raises(SystemExit) as exc_info:
        abir_guard.main()
    assert exc_info.value.code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["level"] == 0
    assert payload["hybrid_rule"] == "min"


def test_aqh_large_n_no_overflow_and_sig_role_and_estimator(capsys) -> None:
    # Large n (1500 > math.comb float overflow cutoff ~1030) must not OverflowError
    prob = aqh(1500, 750, 2.0, 30 / 365.0, 0.0)
    assert 0.0 <= prob <= 1.0

    # Optional sig role validation + bottleneck check
    res_ed = asl(
        "ML-KEM-1024", "NONE", "AES-256-GCM", "HKDF-SHA384", "AES-256-GCM", 0, 3, sig="Ed25519"
    )
    assert res_ed.level == 0
    assert "sig" in res_ed.components and "sig" in res_ed.bottleneck

    res_pqc = asl(
        "ML-KEM-1024", "NONE", "AES-256-GCM", "HKDF-SHA384", "AES-256-GCM", 0, 3, sig="ML-DSA-87"
    )
    assert res_pqc.level == 5
    with pytest.raises(ValueError, match="sig"):
        asl(
            "ML-KEM-1024",
            "NONE",
            "AES-256-GCM",
            "HKDF-SHA384",
            "AES-256-GCM",
            0,
            3,
            sig="AES-256-GCM",
        )

    # Estimator: zero incidents uses Jeffreys smoothing while preserving empirical_p=0.0
    zero_est = estimate_hazard_and_correlation([0, 0, 0, 0], 30 / 365.0, 5)
    assert zero_est["empirical_p"] == 0.0
    assert zero_est["estimated_hazard_per_yr"] > 0.0
    assert zero_est["estimated_rho"] == 0.0

    # Estimator: clustered correlated breaches yield positive rho
    corr_est = estimate_hazard_and_correlation([0, 0, 4, 0, 5, 0, 0, 3], 30 / 365.0, 5)
    assert corr_est["estimated_rho"] > 0.2
    assert corr_est["estimated_hazard_per_yr"] > 0.5

    mult = correlation_risk_multiplier(5, 3, 2.0, 30 / 365.0, 0.2)
    assert mult["risk_multiplier"] > 2.5

    assert (
        cli_main(
            [
                "estimate",
                "-n",
                "5",
                "--window-days",
                "30",
                "--incidents",
                "0,4,0,5",
                "--format",
                "json",
            ]
        )
        == 0
    )
    est_cli = json.loads(capsys.readouterr().out)
    assert est_cli["estimated_rho"] > 0.2
    assert cli_main(["asl", "--kem-classical", "NONE", "--sig", "ML-DSA-87"]) == 0
    asl_cli = json.loads(capsys.readouterr().out)
    assert asl_cli["components"]["sig"] == 5
