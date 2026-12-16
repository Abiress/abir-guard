"""Pytest configuration for PQ strict-mode default vs explicit classical-fallback test runs."""

from __future__ import annotations

import functools
import importlib.util
from typing import Any

import pytest

_FAIL_CLOSED_TEST_NAMES = frozenset(
    {
        "test_fips_blocks_x25519_fallback",
        "test_vault_fails_closed_without_pq_library",
        "test_resilient_vault_fails_closed_without_pq_library",
    }
)


def pytest_addoption(parser: pytest.Parser) -> None:
    parser.addoption(
        "--classical-fallback-tests",
        action="store_true",
        default=False,
        help=(
            "Opt non-fail-closed Vault/McpServer fixtures into classical X25519 fallback and skip "
            "ML-DSA/strict-PQ tests when pqcrypto is intentionally omitted."
        ),
    )


def pytest_configure(config: pytest.Config) -> None:
    config.addinivalue_line(
        "markers",
        "requires_pqc: marks tests requiring pqcrypto (ML-KEM / ML-DSA / SLH-DSA).",
    )


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    if not config.getoption("--classical-fallback-tests"):
        return
    if importlib.util.find_spec("pqcrypto") is not None:
        return
    skip_marker = pytest.mark.skip(
        reason="--classical-fallback-tests: skipped test requiring pqcrypto core dependency"
    )
    for item in items:
        if item.name in _FAIL_CLOSED_TEST_NAMES:
            continue
        is_resilient = item.path.name == "test_resilient_vault.py"
        if is_resilient or item.get_closest_marker("requires_pqc"):
            item.add_marker(skip_marker)


@pytest.fixture(autouse=True)
def _classical_fallback_opt_in(
    request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Only active when pytest is explicitly invoked with --classical-fallback-tests."""
    if not request.config.getoption("--classical-fallback-tests"):
        return
    if importlib.util.find_spec("pqcrypto") is not None:
        return
    if request.node.name in _FAIL_CLOSED_TEST_NAMES:
        return
    if request.node.get_closest_marker("requires_pqc"):
        pytest.skip("--classical-fallback-tests: skipped test requiring pqcrypto")

    import abir_guard

    orig_vault_init = abir_guard.Vault.__init__
    orig_mcp_init = abir_guard.McpServer.__init__

    @functools.wraps(orig_vault_init)
    def _patched_vault_init(self: Any, *args: Any, **kwargs: Any) -> None:
        if (
            kwargs.get("fips_mode")
            and "use_pq" not in kwargs
            and "allow_classical_fallback" not in kwargs
        ):
            pytest.skip(
                "--classical-fallback-tests: Vault(fips_mode=True) forbids classical X25519 "
                "fallback without pqcrypto"
            )
        if (
            "allow_classical_fallback" not in kwargs
            and "require_pq" not in kwargs
            and kwargs.get("profile") is None
        ):
            kwargs["allow_classical_fallback"] = True
        orig_vault_init(self, *args, **kwargs)

    @functools.wraps(orig_mcp_init)
    def _patched_mcp_init(self: Any, *args: Any, **kwargs: Any) -> None:
        if "allow_classical_fallback" not in kwargs:
            kwargs["allow_classical_fallback"] = True
        orig_mcp_init(self, *args, **kwargs)

    monkeypatch.setattr(abir_guard.Vault, "__init__", _patched_vault_init)
    monkeypatch.setattr(abir_guard.McpServer, "__init__", _patched_mcp_init)
