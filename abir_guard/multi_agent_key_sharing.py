"""Threshold key sharing for multi-agent swarms."""

from __future__ import annotations

import secrets
from dataclasses import dataclass
from typing import Dict, Iterable, List

# A prime larger than 2^256 to support 256-bit secret reconstruction.
PRIME = 2**521 - 1


@dataclass
class AgentShare:
    agent_id: str
    x: int
    y: int


@dataclass
class QuorumPolicy:
    threshold: int
    total_agents: int


class MultiAgentKeySharing:
    """Split and recover a symmetric key with quorum authorization."""

    def __init__(self, policy: QuorumPolicy):
        if policy.threshold < 2:
            raise ValueError("threshold must be >= 2")
        if policy.threshold > policy.total_agents:
            raise ValueError("threshold cannot exceed total_agents")
        self.policy = policy

    @staticmethod
    def _to_int(secret: bytes) -> int:
        return int.from_bytes(secret, "big")

    @staticmethod
    def _to_bytes(value: int, length: int) -> bytes:
        return value.to_bytes(length, "big")

    def split(self, secret: bytes, agent_ids: Iterable[str]) -> List[AgentShare]:
        if not secret:
            raise ValueError("secret cannot be empty")
        ids = list(agent_ids)
        if len(ids) != self.policy.total_agents:
            raise ValueError("agent count mismatch")
        if len(set(ids)) != len(ids):
            raise ValueError("duplicate agent_ids not permitted")

        secret_int = self._to_int(secret)
        if secret_int >= PRIME:
            raise ValueError("secret exceeds GF(2^521 - 1) field limit (max 65 bytes)")
        coeffs = [secret_int] + [secrets.randbelow(PRIME) for _ in range(self.policy.threshold - 1)]

        shares: List[AgentShare] = []
        for idx, agent_id in enumerate(ids, start=1):
            y = 0
            for power, coeff in enumerate(coeffs):
                y = (y + coeff * pow(idx, power, PRIME)) % PRIME
            shares.append(AgentShare(agent_id=agent_id, x=idx, y=y))
        return shares

    def recover(self, shares: Iterable[AgentShare], output_len: int = 32) -> bytes:
        if isinstance(output_len, bool) or not isinstance(output_len, int) or output_len < 1:
            raise ValueError("output_len must be a positive integer")
        subset = list(shares)
        if len(subset) < self.policy.threshold:
            raise ValueError("insufficient quorum")

        xs_all = [s.x for s in subset]
        if any(
            isinstance(x, bool) or not isinstance(x, int) or not (0 < x < PRIME) for x in xs_all
        ):
            raise ValueError("share x-coordinates must be integers in 1..(PRIME-1)")
        if any(
            isinstance(s.y, bool) or not isinstance(s.y, int) or not (0 <= s.y < PRIME)
            for s in subset
        ):
            raise ValueError("share y-coordinates must be integers in 0..(PRIME-1)")
        if len(set(xs_all)) != len(xs_all):
            raise ValueError("duplicate share x-coordinates cannot reconstruct secret")

        def _interp_at(group: List[AgentShare], x_eval: int = 0) -> int:
            val = 0
            for i, share_i in enumerate(group):
                num = 1
                den = 1
                for j, share_j in enumerate(group):
                    if i == j:
                        continue
                    num = (num * (x_eval - share_j.x)) % PRIME
                    den = (den * (share_i.x - share_j.x)) % PRIME
                lagrange = (num * pow(den, PRIME - 2, PRIME)) % PRIME
                val = (val + (share_i.y * lagrange)) % PRIME
            return val

        base_group = subset[: self.policy.threshold]
        secret = _interp_at(base_group, 0)
        if len(subset) > self.policy.threshold:
            # Verify every extra share lies on the exact same degree < threshold polynomial
            for extra in subset[self.policy.threshold :]:
                if _interp_at(base_group, extra.x) != extra.y:
                    raise ValueError(
                        "Inconsistent shares submitted (tampered or mismatched quorum)"
                    )
        return self._to_bytes(secret, output_len)

    def quorum_authorized(self, active_agent_ids: Iterable[str]) -> bool:
        return len(set(active_agent_ids)) >= self.policy.threshold

    def encrypt_for_swarm(self, key_material: bytes, agent_ids: Iterable[str]) -> Dict[str, object]:
        shares = self.split(key_material, agent_ids)
        return {
            "policy": {
                "threshold": self.policy.threshold,
                "total_agents": self.policy.total_agents,
            },
            "shares": [s.__dict__ for s in shares],
        }
