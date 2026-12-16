"""Phase 6 DID and verifiable credential primitives (W3C-style)."""

from __future__ import annotations

import hashlib
import hmac
import json
import time
from dataclasses import asdict, dataclass, field
from typing import Dict, List, Optional


class DidError(Exception):
    """Raised for DID/VC validation errors."""


@dataclass
class VerificationMethod:
    id: str
    type: str
    controller: str
    publicKeyJwk: Dict[str, str]


@dataclass
class DidDocument:
    id: str
    verificationMethod: List[VerificationMethod] = field(default_factory=list)
    authentication: List[str] = field(default_factory=list)

    def to_json(self) -> str:
        return json.dumps(
            {
                "@context": ["https://www.w3.org/ns/did/v1"],
                "id": self.id,
                "verificationMethod": [asdict(v) for v in self.verificationMethod],
                "authentication": self.authentication,
            },
            sort_keys=True,
        )


@dataclass
class VerifiableCredential:
    issuer: str
    subject: str
    claims: Dict[str, str]
    issued_at: int
    proof: str


def _is_valid_did(did: str) -> bool:
    parts = did.split(":", 2)
    return (
        len(parts) == 3 and parts[0] == "did" and bool(parts[1].strip()) and bool(parts[2].strip())
    )


class DidIdentityManager:
    """Manage DID documents and HMAC-signed verifiable credentials."""

    def __init__(self) -> None:
        self._docs: Dict[str, DidDocument] = {}

    def create_document(
        self, did: str, method: VerificationMethod, *, overwrite: bool = False
    ) -> DidDocument:
        if not _is_valid_did(did):
            raise DidError("invalid DID (expected did:<method>:<method-specific-id>)")
        if not method.id or not method.type or not method.controller:
            raise DidError("VerificationMethod requires non-empty id, type, and controller")
        if not overwrite and did in self._docs:
            raise DidError(f"DID already exists: {did}")
        doc = DidDocument(id=did, verificationMethod=[method], authentication=[method.id])
        self._docs[did] = doc
        return doc

    def get_document(self, did: str) -> DidDocument:
        if did not in self._docs:
            raise DidError("DID not found")
        return self._docs[did]

    def issue_credential(
        self, issuer: str, subject: str, claims: Dict[str, str], issuer_secret: bytes
    ) -> VerifiableCredential:
        if len(issuer_secret) < 16:
            raise DidError("issuer_secret must be at least 16 bytes")
        if not _is_valid_did(issuer) or not _is_valid_did(subject):
            raise DidError("invalid issuer or subject DID (expected did:<method>:<id>)")
        issued_at = int(time.time())
        body = json.dumps(
            {"issuer": issuer, "subject": subject, "claims": claims, "issued_at": issued_at},
            sort_keys=True,
        ).encode("utf-8")
        proof = hmac.new(issuer_secret, body, hashlib.sha256).hexdigest()
        return VerifiableCredential(
            issuer=issuer,
            subject=subject,
            claims=claims,
            issued_at=issued_at,
            proof=proof,
        )

    def verify_credential(
        self,
        vc: VerifiableCredential,
        issuer_secret: bytes,
        *,
        max_age_seconds: Optional[int] = None,
        now: Optional[int] = None,
    ) -> bool:
        if len(issuer_secret) < 16:
            return False
        if not _is_valid_did(vc.issuer) or not _is_valid_did(vc.subject):
            return False
        if isinstance(vc.issued_at, bool) or not isinstance(vc.issued_at, int) or vc.issued_at <= 0:
            return False
        if max_age_seconds is not None:
            cur = int(time.time()) if now is None else now
            if cur - vc.issued_at > max_age_seconds or vc.issued_at > cur + 60:
                return False
        body = json.dumps(
            {
                "issuer": vc.issuer,
                "subject": vc.subject,
                "claims": vc.claims,
                "issued_at": vc.issued_at,
            },
            sort_keys=True,
        ).encode("utf-8")
        expected = hmac.new(issuer_secret, body, hashlib.sha256).hexdigest()
        try:
            return hmac.compare_digest(expected.encode("utf-8"), vc.proof.encode("utf-8"))
        except Exception:
            return False
