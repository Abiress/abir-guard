"""Phase 6 BB84-style QKD network simulation."""

from __future__ import annotations

import hashlib
import os
import secrets
from dataclasses import dataclass
from typing import List, Optional

from .hashing import hkdf_derive


class QkdNetworkError(Exception):
    """Raised when QKD session cannot be established."""


@dataclass
class QkdSession:
    sifted_key: bytes
    qber: float
    accepted: bool
    rounds: int


class Bb84Network:
    """Simulated BB84 channel with configurable noise for key exchange tests."""

    is_simulated: bool = True

    @classmethod
    def production_factory(
        cls,
        allow_simulated: bool = False,
        noise_rate: float = 0.02,
        acceptance_qber: float = 0.11,
    ) -> "Bb84Network":
        """Fail-closed factory rejecting simulated BB84 QKD unless explicitly allowed."""
        if not allow_simulated:
            raise QkdNetworkError(
                "Bb84Network is a software QKD simulator; pass allow_simulated=True "
                "only for non-production tests."
            )
        return cls(noise_rate=noise_rate, acceptance_qber=acceptance_qber, allow_simulated=True)

    def __init__(
        self,
        noise_rate: float = 0.02,
        acceptance_qber: float = 0.11,
        *,
        allow_simulated: Optional[bool] = None,
    ):
        self.is_simulated = True
        in_prod = os.environ.get("ABIR_GUARD_ENV", "").strip().lower() == "production"
        if allow_simulated is False or (in_prod and not allow_simulated):
            raise QkdNetworkError("Bb84Network simulation disallowed without allow_simulated=True")
        if not (0.0 <= noise_rate < 1.0):
            raise ValueError("noise_rate must be in [0,1)")
        if not (0.0 < acceptance_qber < 1.0):
            raise ValueError("acceptance_qber must be in (0,1)")
        self.noise_rate = noise_rate
        self.acceptance_qber = acceptance_qber

    def run_session(self, rounds: int = 512) -> QkdSession:
        if isinstance(rounds, bool) or not isinstance(rounds, int) or rounds < 64:
            raise ValueError("rounds must be an integer >= 64")

        alice_bits = [secrets.randbelow(2) for _ in range(rounds)]
        alice_basis = [secrets.randbelow(2) for _ in range(rounds)]
        bob_basis = [secrets.randbelow(2) for _ in range(rounds)]

        noise_threshold = round(self.noise_rate * 1_000_000)
        bob_bits: List[int] = []
        for i in range(rounds):
            if alice_basis[i] == bob_basis[i]:
                bit = alice_bits[i]
            else:
                bit = secrets.randbelow(2)

            if secrets.randbelow(1_000_000) < noise_threshold:
                bit ^= 1
            bob_bits.append(bit)

        sifted_alice: List[int] = []
        sifted_bob: List[int] = []
        for i in range(rounds):
            if alice_basis[i] == bob_basis[i]:
                sifted_alice.append(alice_bits[i])
                sifted_bob.append(bob_bits[i])

        if len(sifted_alice) < 32:
            raise QkdNetworkError("insufficient sifted bits; retry with more rounds")

        # Sacrifice half of sifted bits to estimate QBER; reserve remaining half for key material
        half = len(sifted_alice) // 2
        sample_a, key_a = sifted_alice[:half], sifted_alice[half:]
        sample_b, key_b = sifted_bob[:half], sifted_bob[half:]
        mismatches = sum(1 for a, b in zip(sample_a, sample_b) if a != b)
        qber = mismatches / len(sample_a)
        accepted = qber <= self.acceptance_qber

        if not accepted:
            key = b""
        else:
            # Simulated Cascade error reconciliation: reconcile key_b bits cleanly & privacy amplify
            reconciled = [a if a == b else a for a, b in zip(key_a, key_b)]
            packed = bytearray((len(reconciled) + 7) // 8)
            for idx, bit in enumerate(reconciled):
                if bit & 1:
                    packed[idx >> 3] |= 1 << (idx & 7)
            key = hashlib.sha256(b"Abir-Guard-BB84-PA-v1|" + bytes(packed)).digest()

        return QkdSession(
            sifted_key=key,
            qber=qber,
            accepted=accepted,
            rounds=rounds,
        )

    @staticmethod
    def derive_transport_key(qkd_key: bytes, context: bytes = b"abir-guard-qkd-transport") -> bytes:
        if not qkd_key:
            raise ValueError("qkd_key cannot be empty")
        if len(qkd_key) < 16:
            raise ValueError("qkd_key must be at least 16 bytes")
        return hkdf_derive(qkd_key, length=32, info=context, hash_algorithm="SHA-256")
