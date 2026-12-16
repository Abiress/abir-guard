"""
Abir-Guard: PQC Agent Memory Vault
Python Implementation (Hybrid Encryption MVP)

Zero-Copy Memory Policy
=======================
Core Philosophy: Never store the raw key and the plaintext data in the same memory page.

- Key Generation: Keys generated in isolated heap allocation via secrets.token_bytes()
- Encryption: Plaintext → ciphertext; key derived via HKDF and passed by reference
- Decryption: Ciphertext → plaintext in isolated buffer; key zeroized by cryptography lib
- Key Rotation: Old keys removed from dict before new keys generated
- Cache: Encrypted data only; never plaintext in cache
- Disk Persistence: AES-256-GCM encrypted with Argon2id key derivation
- Canary Keys: Honeypot keys for breach detection
- Audit Log: Tamper-evident hash-chain log of all operations

The cryptography library handles internal memory zeroization of derived AES keys.
We minimize key lifetime by deriving keys on-demand rather than storing them.
"""

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import threading
import time
import warnings
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional, Tuple, cast

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

VERSION = "4.3.3"
DOMAIN = b"Abir-Guard-Hybrid-2026"

# Input validation constants
MAX_KEY_ID_LENGTH = 64
KEY_ID_PATTERN = re.compile(r"^[a-zA-Z0-9_-]+$")
MAX_DATA_SIZE = 1024 * 1024  # 1MB


def validate_key_id(key_id: str) -> str:
    """Validate and sanitize key_id. Returns cleaned key_id or raises ValueError."""
    if not key_id:
        raise ValueError("key_id cannot be empty")
    if len(key_id) > MAX_KEY_ID_LENGTH:
        raise ValueError(f"key_id too long (max {MAX_KEY_ID_LENGTH} chars)")
    if not KEY_ID_PATTERN.match(key_id):
        raise ValueError("key_id must be alphanumeric, hyphens, or underscores only")
    if key_id.startswith("__"):
        raise ValueError("key_id cannot start with __ (reserved for system)")
    # Reject null bytes and path traversal
    if "\x00" in key_id or ".." in key_id or "/" in key_id or "\\" in key_id:
        raise ValueError("key_id contains invalid characters")
    return key_id


def validate_data_size(data: bytes) -> None:
    """Reject data exceeding size limit."""
    if len(data) > MAX_DATA_SIZE:
        raise ValueError(f"Data too large (max {MAX_DATA_SIZE} bytes)")


@dataclass
class KeyPair:
    """Hybrid KeyPair: Store shared secret for envelope encryption"""

    public_key: str
    secret_key: str
    _shared: bytes = field(repr=False)


@dataclass
class Ciphertext:
    """Hybrid Encrypted Message"""

    nonce: str
    ciphertext: str
    auth_tag: str = ""  # For JS SDK compatibility
    key_id: str = ""
    key_version: Optional[int] = None
    kem_ciphertext: Optional[str] = None
    # v1: legacy (aad=None); v2: AAD binds key_id/key_version/kem_ciphertext
    envelope_version: int = 1


def _build_envelope_aad(
    envelope_version: int,
    key_id: str,
    key_version: Optional[int],
    kem_ciphertext: Optional[str],
) -> Optional[bytes]:
    """Build deterministic AES-GCM AAD for v2+ envelopes; return None for legacy v1."""
    if envelope_version < 2:
        return None
    payload = {
        "kem_ciphertext": kem_ciphertext or "",
        "key_id": key_id,
        "key_version": key_version,
        "v": envelope_version,
    }
    return b"Abir-Guard-Envelope-AAD|" + json.dumps(
        payload, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")


class AuditLogger:
    """Tamper-evident audit log with thread-safe hash chaining."""

    def __init__(self) -> None:
        self._entries: List[dict] = []
        self._lock = threading.RLock()

    def log(self, action: str, key_id: str = "", success: bool = True, details: str = "") -> None:
        with self._lock:
            entry = {
                "ts": time.time(),
                "action": action,
                "key_id": key_id,
                "ok": success,
                "details": details,
            }
            # Hash chain: include hash of previous entry
            if self._entries:
                prev_hash = hashlib.sha256(
                    json.dumps(self._entries[-1], sort_keys=True).encode()
                ).hexdigest()
                entry["prev_hash"] = prev_hash
            entry["hash"] = hashlib.sha256(json.dumps(entry, sort_keys=True).encode()).hexdigest()
            self._entries.append(entry)

    def verify_integrity(self) -> bool:
        """Verify hash chain integrity. Returns False if tampering detected."""
        with self._lock:
            for i, entry in enumerate(self._entries):
                # First entry must have no prev_hash (genesis entry).
                # If it does, the beginning of the chain was truncated.
                if i == 0 and "prev_hash" in entry:
                    return False
                # Recompute hash
                check = entry.copy()
                check.pop("hash", None)
                expected = hashlib.sha256(json.dumps(check, sort_keys=True).encode()).hexdigest()
                if entry.get("hash") != expected:
                    return False
                # Verify chain link
                if i > 0:
                    prev = self._entries[i - 1]
                    prev_hash = hashlib.sha256(
                        json.dumps(prev, sort_keys=True).encode()
                    ).hexdigest()
                    if entry.get("prev_hash") != prev_hash:
                        return False
            return True

    def get_entries(self, limit: int = 100) -> List[dict]:
        if isinstance(limit, bool) or not isinstance(limit, int) or limit < 0:
            raise ValueError("limit must be a non-negative integer")
        if limit == 0:
            return []
        with self._lock:
            return list(self._entries[-limit:])


# Export classes for LangChain/CrewAI
__all__ = [
    "Vault",
    "KeyPair",
    "Ciphertext",
    "HybridEncryptor",
    "McpServer",
    "VERSION",
    "McpHttpServer",
    "AuditLogger",
    "validate_key_id",
    "YubiKeyManager",
    "TPM2Sealer",
    "HardwareEnclave",
    "FIPSEncryptor",
    "KeyRotationManager",
    "IntegrityProof",
    "AttestationVerifier",
    "CloudKmsEnvelope",
    "AwsKmsBackend",
    "GcpKmsBackend",
    "LocalMockKmsBackend",
    "EnvelopeCiphertext",
    "VaultTransitClient",
    "VaultTransitConfig",
    "KubernetesOperator",
    "SidecarConfig",
    "RotationPolicy",
    "RbacManager",
    "RbacError",
    "Permission",
    "Role",
    "Principal",
    "VaultTelemetry",
    "OperationMetric",
    "Phase4Benchmark",
    "BenchmarkResult",
    "ModelWeightEncryptor",
    "EncryptedModelBundle",
    "KeywordPromptScreen",
    "PromptInjectionShield",
    "PromptShieldDecision",
    "EncryptedPrompt",
    "ComplianceManager",
    "ComplianceRecord",
    "MultiAgentKeySharing",
    "AgentShare",
    "QuorumPolicy",
    "SecureEnclaveLLM",
    "AttestationEvidence",
    "CommitmentComplianceDemo",
    "CommitmentComplianceVerifier",
    "ZkComplianceProver",
    "ZkComplianceVerifier",
    "ComplianceProof",
    "AIRedTeamRunner",
    "RedTeamScenario",
    "RedTeamResult",
    "FederatedVaultNode",
    "CrdtRecord",
    "Bb84Network",
    "QkdSession",
    "PostQuantumTls",
    "HybridTlsSecrets",
    "WasmEdgeBuilder",
    "WasmTarget",
    "AppleSecureEnclaveNative",
    "IntelSgxNative",
    "EnclaveReport",
    "DidIdentityManager",
    "DidDocument",
    "VerificationMethod",
    "VerifiableCredential",
    "HsmCluster",
    "HsmClusterError",
    "ClusterProvider",
    "SdlsSpaceFrameSeal",
    "SdlsFrame",
    "NatSatComBeamHandover",
    "BeamHandoverTicket",
    "Gf256ErasureCodec",
    "ErasureShard",
    "MerkleOtsSigner",
    "MerkleOtsSignature",
    "LmsSigner",
    "LmsSignature",
    "HssSigner",
    "HssSignature",
    "XmssSigner",
    "XmssSignature",
    "LMOTS_SHA256_N32_W4",
    "LMOTS_SHA256_N32_W8",
    "LMS_SHA256_M32_H5",
    "LMS_SHA256_M32_H10",
    "XMSS_SHA2_10_256",
    "XMSS_SHA2_5_256",
    "Iec62351SubstationGuard",
    "SubstationFrame",
    "GooseSvFrameGuard",
    "GooseSvFrame",
    "DerPrivateAggregator",
    "BlindedMeterReport",
    "MicrogridQuorumGuard",
    "DispatchApproval",
    "PqDoubleRatchet",
    "RatchetMessage",
    "TelecomSuciPq",
    "ConcealedSuci",
    "TelecomCoreNetworkGuard",
    "CoreKeyHierarchy",
    "SbaServiceToken",
    "N32RoamingEnvelope",
    "TeslaBroadcastAuth",
    "TeslaPacket",
    "CipherAgilityEngine",
    "AgileCiphertext",
    "CryptoProfile",
    "ProfileDowngradeError",
    "PROFILES",
    "get_profile",
    "validate_negotiation",
    "PqcSigner",
    "PqcSignatureError",
    "SignatureSpec",
    "MLKEM512",
    "MLKEM768",
    "MLKEM1024",
    "HASH_SPECS",
    "HashSpec",
    "digest",
    "domain_separated_digest",
    "hmac_auth",
    "hkdf_derive",
    "pbkdf2_derive",
    "ToolManifestRegistry",
    "SignedToolManifest",
    "RugPullDetectedError",
    "PolicyDeniedError",
    "StdioSafetyError",
    "screen_tool_description",
    "ToolScreenFinding",
    "ServerPolicyEnforcer",
    "StdioSandboxRunner",
    "SecretBroker",
    "CapabilityToken",
    "CapabilityTokenError",
    "SignedAuditLog",
    "verify_signed_audit_file",
    "AdminSsoGuard",
    "AdminContext",
    "AdminAccessDenied",
    "CryptoFinding",
    "generate_cbom",
    "render_html_report",
    "scan_path",
    "init_local_vault",
    "protect_file",
    "unprotect_file",
    "scan_paths_for_secrets",
    "PluggableKemProvider",
    "register_pqc_provider",
    "get_pqc_provider",
    "list_pqc_providers",
    "ResilientVault",
    "Custodian",
    "CustodianRelease",
    "LocalVaultCustodian",
    "RemoteServiceCustodian",
    "RevealRequest",
    "ResilientVaultError",
    "ApprovalDeniedError",
    "RevealRateLimitError",
    "RecordAuthenticationError",
    "EpochError",
    "EpochDestructionError",
    "ProductionIsolationError",
    "ShareRefreshError",
    "ShareVerificationError",
    "aqh",
    "aex",
    "asl",
    "AslResult",
    "RotationResult",
    "ROLE_SPECS",
    "SIG_SPECS",
    "correlation_risk_multiplier",
    "estimate_hazard_and_correlation",
    "optimal_rotation",
    "rotation_cost_rate",
    "LEVEL",
    "LEVEL_SPECS",
]


class HybridEncryptor:
    """
    Hybrid Encryption: Asymmetric X25519 / ML-KEM keypair + AES-256-GCM envelope.
    Public keys never expose secret key material.
    """

    def __init__(
        self, use_pq: bool = False, require_pq: bool = False, kdf_hash: str = "sha256"
    ) -> None:
        self.key_size = 32
        self.use_pq = use_pq
        self.require_pq = require_pq
        self.kdf_hash = kdf_hash.lower()
        self._kem = None
        if use_pq or require_pq:
            from .ml_kem import HybridKem

            self._kem = HybridKem(require_pq=require_pq)

    @property
    def is_quantum_safe(self) -> bool:
        return self._kem is not None and self._kem.is_quantum_safe

    def _hkdf_algorithm(self) -> hashes.HashAlgorithm:
        if self.kdf_hash in ("sha384", "hkdf-sha384"):
            return hashes.SHA384()
        if self.kdf_hash in ("sha512", "hkdf-sha512"):
            return hashes.SHA512()
        return hashes.SHA256()

    def encapsulate_aes_key(
        self, public_key: KeyPair, *, ephemeral_kem: bool = False, envelope_version: int = 2
    ) -> Tuple[bytes, Optional[str]]:
        """Establish a 32-byte AES-256-GCM key via per-message KEM or stored secret."""
        kem_ct_b64: Optional[str] = None
        shared_secret = public_key._shared

        if ephemeral_kem:
            pk_bytes = base64.b64decode(public_key.public_key)
            if self._kem is not None:
                kem_ct, shared_secret = self._kem.encapsulate(pk_bytes)
                kem_ct_b64 = base64.b64encode(kem_ct).decode()
            elif len(pk_bytes) == 32:
                recipient_pk = x25519.X25519PublicKey.from_public_bytes(pk_bytes)
                eph_sk = x25519.X25519PrivateKey.generate()
                eph_pk_bytes = eph_sk.public_key().public_bytes_raw()
                raw_shared = eph_sk.exchange(recipient_pk)
                kem_info = (
                    b"Abir-Guard-X25519-KEM-v2|" + pk_bytes + eph_pk_bytes
                    if envelope_version >= 2
                    else b"kem-shared-secret"
                )
                shared_secret = HKDF(
                    algorithm=self._hkdf_algorithm(),
                    length=32,
                    salt=b"Abir-Guard-PQC-2026",
                    info=kem_info,
                    backend=default_backend(),
                ).derive(raw_shared)
                kem_ct_b64 = base64.b64encode(eph_pk_bytes).decode()
            else:
                raise ValueError(
                    f"ephemeral_kem requested without PQ KEM ({len(pk_bytes)}-byte key)"
                )

        aes_key = HKDF(
            algorithm=self._hkdf_algorithm(),
            length=32,
            salt=DOMAIN,
            info=b"aes-key",
            backend=default_backend(),
        ).derive(shared_secret)
        return aes_key, kem_ct_b64

    def decapsulate_aes_key(self, ciphertext: Ciphertext, secret_key: bytes) -> bytes:
        """Recover the 32-byte AES-256-GCM key from a ciphertext envelope."""
        shared_secret = secret_key
        if ciphertext.kem_ciphertext:
            kem_ct = base64.b64decode(ciphertext.kem_ciphertext)
            if self._kem is not None:
                shared_secret = self._kem.decapsulate(kem_ct, secret_key)
            else:
                sk = x25519.X25519PrivateKey.from_private_bytes(secret_key)
                eph_pk = x25519.X25519PublicKey.from_public_bytes(kem_ct)
                recipient_pk_bytes = sk.public_key().public_bytes_raw()
                raw_shared = sk.exchange(eph_pk)
                kem_info = (
                    b"Abir-Guard-X25519-KEM-v2|" + recipient_pk_bytes + kem_ct
                    if ciphertext.envelope_version >= 2
                    else b"kem-shared-secret"
                )
                shared_secret = HKDF(
                    algorithm=self._hkdf_algorithm(),
                    length=32,
                    salt=b"Abir-Guard-PQC-2026",
                    info=kem_info,
                    backend=default_backend(),
                ).derive(raw_shared)

        return cast(
            bytes,
            HKDF(
                algorithm=self._hkdf_algorithm(),
                length=32,
                salt=DOMAIN,
                info=b"aes-key",
                backend=default_backend(),
            ).derive(shared_secret),
        )

    def generate_keypair(self) -> Tuple[KeyPair, bytes]:
        """Generate an asymmetric keypair and isolated 32-byte envelope secret."""
        if self._kem is not None:
            pk_bytes, sk_bytes = self._kem.keygen()
            ct_bytes, shared_secret = self._kem.encapsulate(pk_bytes)
            ss_check = self._kem.decapsulate(ct_bytes, sk_bytes)
            if not hmac.compare_digest(ss_check, shared_secret):
                raise RuntimeError("Hybrid KEM keypair consistency check failed")
            public_key = base64.b64encode(pk_bytes).decode()
            secret_key = base64.b64encode(sk_bytes).decode()
        else:
            x_sk = x25519.X25519PrivateKey.generate()
            x_pk = x_sk.public_key()
            shared_secret = secrets.token_bytes(32)
            public_key = base64.b64encode(x_pk.public_bytes_raw()).decode()
            secret_key = base64.b64encode(x_sk.private_bytes_raw()).decode()

        kp = KeyPair(public_key=public_key, secret_key=secret_key, _shared=shared_secret)

        return kp, shared_secret

    def encrypt(
        self,
        plaintext: bytes,
        public_key: KeyPair,
        ephemeral_kem: bool = False,
        key_id: str = "",
        key_version: Optional[int] = None,
        envelope_version: int = 2,
    ) -> Ciphertext:
        """Encrypt with per-message ephemeral KEM or keypair secret and v2 metadata AAD."""
        aes_key, kem_ct_b64 = self.encapsulate_aes_key(
            public_key, ephemeral_kem=ephemeral_kem, envelope_version=envelope_version
        )

        nonce = secrets.token_bytes(12)
        aad = _build_envelope_aad(envelope_version, key_id, key_version, kem_ct_b64)
        cipher = AESGCM(aes_key)
        ciphertext_and_tag = cipher.encrypt(nonce, plaintext, aad)

        # AES-GCM appends 16-byte auth tag to ciphertext
        auth_tag = ciphertext_and_tag[-16:]
        ciphertext_only = ciphertext_and_tag[:-16]

        return Ciphertext(
            nonce=base64.b64encode(nonce).decode(),
            ciphertext=base64.b64encode(ciphertext_only).decode(),
            auth_tag=base64.b64encode(auth_tag).decode(),
            key_id=key_id,
            key_version=key_version,
            kem_ciphertext=kem_ct_b64,
            envelope_version=envelope_version,
        )

    def decrypt(self, ciphertext: Ciphertext, secret_key: bytes) -> bytes:
        """Decrypt using decapsulated KEM secret (if present) or stored key."""
        aes_key = self.decapsulate_aes_key(ciphertext, secret_key)

        nonce = base64.b64decode(ciphertext.nonce)
        ct = base64.b64decode(ciphertext.ciphertext)

        # Reconstruct ciphertext + auth_tag for AESGCM
        if ciphertext.auth_tag:
            tag_bytes = base64.b64decode(ciphertext.auth_tag)
            if len(tag_bytes) != 16:
                raise ValueError(f"Invalid GCM auth_tag length: {len(tag_bytes)} (expected 16)")
            ct = ct + tag_bytes

        aad = _build_envelope_aad(
            ciphertext.envelope_version,
            ciphertext.key_id,
            ciphertext.key_version,
            ciphertext.kem_ciphertext,
        )
        cipher = AESGCM(aes_key)
        plaintext = cipher.decrypt(nonce, ct, aad)

        return cast(bytes, plaintext)


class EntropyCollector:
    """Noise Collector-style entropy injection"""

    def __init__(self) -> None:
        self.buffer: List[int] = []
        self.sample_count = 0

    def collect(self) -> bytes:
        """Collect entropy from multiple sources"""
        entropy = []

        for _ in range(10):
            t0 = time.perf_counter()
            _ = sum(range(100))
            t1 = time.perf_counter()
            entropy.append(int((t1 - t0) * 1e9))

        entropy.append(os.getpid())
        entropy.append(os.getppid())
        entropy.append(int(time.time() * 1e6))

        self.buffer.extend(entropy)
        self.sample_count += len(entropy)

        h = hashlib.sha256(str(entropy).encode()).digest()
        return h


_CLASSICAL_DEFAULT_WARNED = False


class Vault:
    """Zero-Copy Memory Vault with audit logging, revocation, attestation, and key rotation."""

    def __init__(
        self,
        fips_mode: bool = False,
        use_pq: bool = True,
        require_pq: Optional[bool] = None,
        allow_classical_fallback: bool = False,
        profile: Optional[str] = None,
        allow_software_keys: bool = False,
    ) -> None:
        """Initialize an agent memory vault (Hybrid ML-KEM-1024 + X25519 default).

        Fails closed when ``use_pq=True`` and no PQ backend is available unless
        ``allow_classical_fallback=True`` (or ``require_pq=False``) is explicitly passed.
        Explicit classical opt-in emits a loud non-quantum-safe warning. See
        [docs/MIGRATION_V4_3.md](docs/MIGRATION_V4_3.md).
        """
        global _CLASSICAL_DEFAULT_WARNED
        self.profile = None
        if require_pq is None:
            resolved_require_pq = bool(use_pq and not allow_classical_fallback)
        else:
            resolved_require_pq = require_pq
        resolved_kdf_hash = "sha256"
        if profile is not None:
            from .profiles import ProfileDowngradeError, get_profile

            prof = get_profile(profile)
            self.profile = prof
            use_pq = prof.require_pq
            if prof.require_pq:
                if require_pq is False:
                    raise ProfileDowngradeError(
                        f"Profile {prof.profile_id} forbids classical fallback (require_pq=False)"
                    )
                resolved_require_pq = True
            if prof.require_hardware_backing and not allow_software_keys:
                raise ProfileDowngradeError(
                    f"Profile {prof.profile_id} requires hardware-backed keys "
                    "(pass allow_software_keys=True only for software evaluation)"
                )
            if "384" in prof.kdf_algorithm.upper():
                resolved_kdf_hash = "sha384"
            elif "512" in prof.kdf_algorithm.upper():
                resolved_kdf_hash = "sha512"

        if fips_mode:
            from .fips_mode import FIPSModeError

            if not use_pq or allow_classical_fallback or require_pq is False:
                raise FIPSModeError(
                    "FIPS mode forbids classical X25519 fallback (requires PQ ML-KEM-1024)"
                )
            resolved_require_pq = True

        if profile is None and not use_pq and not fips_mode and not _CLASSICAL_DEFAULT_WARNED:
            _CLASSICAL_DEFAULT_WARNED = True
            warnings.warn(
                "Vault(use_pq=False) is classical-only X25519 and is NOT quantum-resistant. "
                "Omit use_pq=False (or pass profile='ABIR-GUARD-HYBRID') for "
                "Hybrid ML-KEM-1024 + X25519.",
                UserWarning,
                stacklevel=2,
            )

        self._lock = threading.RLock()
        self.encryptor = HybridEncryptor(
            use_pq=use_pq, require_pq=resolved_require_pq, kdf_hash=resolved_kdf_hash
        )
        self.keypairs: Dict[str, KeyPair] = {}
        self.secret_keys: Dict[str, bytes] = {}
        self._key_versions: Dict[str, Dict[int, bytes]] = {}
        self._kem_secret_versions: Dict[str, Dict[int, bytes]] = {}
        self._active_version: Dict[str, int] = {}
        self.cache: Dict[str, bytes] = {}
        self.entropy = EntropyCollector()
        self.audit = AuditLogger()
        self._canary_ids: set = set()
        self._canary_breached: bool = False

        # Initialize optional security modules
        self.fips_mode = fips_mode
        self._fips_encryptor = None
        self._rotation_mgr = None
        self._attestation_verifier = None

        if fips_mode:
            from .fips_mode import FIPSEncryptor, FIPSModeError

            if not self.encryptor.is_quantum_safe:
                raise FIPSModeError(
                    "FIPS mode requires quantum-safe ML-KEM backend (install pqcrypto)"
                )
            self._fips_encryptor = FIPSEncryptor()

        # Initialize key rotation manager
        from .rotation import KeyRotationManager

        self._rotation_mgr = KeyRotationManager()

        # Initialize revocation list (CRL)
        from .revocation import RevocationList

        self._crl = RevocationList()

        # Initialize attestation verifier and compute baseline proof with per-vault HMAC key
        from .attestation import AttestationVerifier, IntegrityProof

        attestation_hmac_key = secrets.token_bytes(32)
        self._attestation_verifier = AttestationVerifier(hmac_key=attestation_hmac_key)
        self._integrity_proof = IntegrityProof(hmac_key=attestation_hmac_key)
        challenge = self._attestation_verifier.generate_challenge()
        self._integrity_proof.compute(challenge)

    def generate_keypair(self, key_id: str) -> Tuple[str, str]:
        """Generate versioned keypair for agent."""
        with self._lock:
            key_id = validate_key_id(key_id)
            kp, sk = self.encryptor.generate_keypair()
            next_version = self._active_version.get(key_id, 0) + 1
            self._key_versions.setdefault(key_id, {})[next_version] = sk
            self._kem_secret_versions.setdefault(key_id, {})[next_version] = base64.b64decode(
                kp.secret_key
            )
            self._active_version[key_id] = next_version
            self.keypairs[key_id] = kp
            self.secret_keys[key_id] = sk
            self.audit.log("keygen", key_id, True, f"version={next_version}")

            # Register key for rotation tracking
            if self._rotation_mgr:
                self._rotation_mgr.register_key(key_id)

            return kp.public_key, kp.secret_key

    def _rotate_key(self, key_id: str) -> None:
        """Rotate active key to a new version while retaining prior versions for decrypt."""
        with self._lock:
            if key_id in self._canary_ids:
                return  # Don't rotate canary keys
            self.generate_keypair(key_id)
            self.audit.log(
                "key_rotation", key_id, True, f"version={self._active_version.get(key_id)}"
            )

    def enable_fips_mode(self) -> None:
        """Enable FIPS 140-3 compliance mode"""
        from .fips_mode import FIPSEncryptor

        self.fips_mode = True
        self._fips_encryptor = FIPSEncryptor()
        # Block X25519 fallback in ML-KEM — only ML-KEM-1024 allowed
        from .ml_kem import MLKEM1024

        MLKEM1024.enable_fips_mode(True)
        self.audit.log("fips_enabled", "", True)

    def disable_fips_mode(self) -> None:
        """Disable FIPS 140-3 compliance mode"""
        self.fips_mode = False
        self._fips_encryptor = None
        from .ml_kem import MLKEM1024

        MLKEM1024.enable_fips_mode(False)
        self.audit.log("fips_disabled", "", True)

    def verify_runtime_integrity(self, challenge: Optional[str] = None) -> bool:
        """Verify runtime integrity using attestation"""
        with self._lock:
            if not self._attestation_verifier:
                return True  # No attestation configured
            if challenge is None:
                challenge = self._attestation_verifier.generate_challenge()
            self._integrity_proof.compute(challenge)
            ok = self._attestation_verifier.verify_proof(self._integrity_proof.to_dict())
            if ok and hasattr(self._attestation_verifier, "generate_challenge"):
                self._integrity_proof.compute(self._attestation_verifier.generate_challenge())
            return ok

    def revoke_key(
        self, key_id: str, reason: str = "compromised", revoked_by: str = "vault"
    ) -> None:
        """Revoke a key in the vault CRL and remove its key material."""
        from .revocation import RevocationReason

        with self._lock:
            key_id = validate_key_id(key_id)
            reason_enum = RevocationReason(reason)
            self._crl.revoke(key_id, reason_enum, revoked_by=revoked_by)
            self.remove_keypair(key_id)
            self.audit.log("revoke", key_id, True, reason)

    def add_canary(self) -> str:
        """
        Plant a canary/honeypot key.
        If this key is ever used for decryption, it signals a breach.
        """
        with self._lock:
            canary_id = f"__canary_{secrets.token_hex(8)}"
            kp, sk = self.encryptor.generate_keypair()
            self._key_versions.setdefault(canary_id, {})[1] = sk
            self._kem_secret_versions.setdefault(canary_id, {})[1] = base64.b64decode(kp.secret_key)
            self._active_version[canary_id] = 1
            self.keypairs[canary_id] = kp
            self.secret_keys[canary_id] = sk
            self._canary_ids.add(canary_id)
            self.audit.log("canary_plant", canary_id, True)
            return canary_id

    def check_canary(self) -> bool:
        """
        Check if any canary key has been accessed or removed.
        Returns True if breach detected.
        """
        with self._lock:
            if self._canary_breached:
                return True
            for canary_id in list(self._canary_ids):
                if canary_id not in self.keypairs:
                    self.audit.log(
                        "canary_breach", canary_id, False, "Canary key removed — possible breach"
                    )
                    self._canary_breached = True
                    return True
            return False

    def store(self, key_id: str, plaintext: bytes) -> Ciphertext:
        """Encrypt and store data"""
        with self._lock:
            is_canary = key_id in self._canary_ids
            if not is_canary:
                key_id = validate_key_id(key_id)
            validate_data_size(plaintext)

            if self._crl.is_revoked(key_id):
                self.audit.log("encrypt", key_id, False, "Key is revoked")
                raise ValueError(f"Key '{key_id}' has been revoked")

            if is_canary:
                self._canary_breached = True
                self.audit.log(
                    "canary_access", key_id, False, "Attempted to store data in canary key"
                )

            if key_id not in self.keypairs:
                self.generate_keypair(key_id)

            # Rotate if usage/age/expiration demands it before encrypt
            if self._rotation_mgr:
                meta = self._rotation_mgr.get_metadata(key_id)
                if self._rotation_mgr.needs_rotation(key_id) or (
                    meta is not None and meta.is_expired
                ):
                    self._rotate_key(key_id)

            active_version = self._active_version.get(key_id, 1)

            # Use FIPS mode if enabled while keeping per-message ephemeral KEM encapsulation
            if self.fips_mode and self._fips_encryptor:
                aes_key, kem_ct_b64 = self.encryptor.encapsulate_aes_key(
                    self.keypairs[key_id], ephemeral_kem=True, envelope_version=2
                )
                aad = _build_envelope_aad(2, key_id, active_version, kem_ct_b64)
                fips_result = self._fips_encryptor.encrypt(plaintext, aes_key, aad=aad)
                ct = Ciphertext(
                    nonce=base64.b64encode(fips_result["nonce"]).decode(),
                    ciphertext=base64.b64encode(fips_result["ciphertext"]).decode(),
                    auth_tag=base64.b64encode(fips_result["auth_tag"]).decode(),
                    key_id=key_id,
                    key_version=active_version,
                    kem_ciphertext=kem_ct_b64,
                    envelope_version=2,
                )
            else:
                ct = self.encryptor.encrypt(
                    plaintext,
                    self.keypairs[key_id],
                    ephemeral_kem=True,
                    key_id=key_id,
                    key_version=active_version,
                    envelope_version=2,
                )

            self.audit.log("encrypt", key_id, True)

            # Track key usage for rotation
            if self._rotation_mgr:
                self._rotation_mgr.record_usage(key_id, "encrypt")

            return ct

    def retrieve(self, key_id: str, ciphertext: Ciphertext) -> bytes:
        """Decrypt and retrieve data"""
        with self._lock:
            is_canary = key_id in self._canary_ids
            if not is_canary:
                key_id = validate_key_id(key_id)

            if self._crl.is_revoked(key_id):
                self.audit.log("decrypt", key_id, False, "Key is revoked")
                raise ValueError(f"Key '{key_id}' has been revoked")

            if ciphertext.envelope_version >= 2 and ciphertext.key_id != key_id:
                self.audit.log("decrypt", key_id, False, "Ciphertext v2 key_id mismatch or missing")
                raise ValueError(
                    f"Ciphertext key_id mismatch: expected {key_id}, got {ciphertext.key_id!r}"
                )
            if ciphertext.key_id and ciphertext.key_id != key_id:
                self.audit.log("decrypt", key_id, False, "Ciphertext key_id mismatch")
                raise ValueError(
                    f"Ciphertext key_id mismatch: expected {key_id}, got {ciphertext.key_id}"
                )
            if self.encryptor.require_pq and not ciphertext.kem_ciphertext:
                self.audit.log(
                    "decrypt", key_id, False, "Missing kem_ciphertext on PQ-required vault"
                )
                raise ValueError(
                    "Downgrade rejected: PQ-required vault cannot decrypt non-KEM ciphertext"
                )

            if key_id not in self.secret_keys:
                self.audit.log("decrypt", key_id, False, "Key not found")
                raise ValueError(f"No keypair for {key_id}")

            versions = self._key_versions.get(key_id, {})
            kem_versions = self._kem_secret_versions.get(key_id, {})
            if ciphertext.key_version is not None:
                if ciphertext.key_version not in versions:
                    self.audit.log(
                        "decrypt", key_id, False, f"Key version {ciphertext.key_version} not found"
                    )
                    raise ValueError(f"No key version {ciphertext.key_version} for {key_id}")
                key_bytes = versions[ciphertext.key_version]
                kem_sk_bytes = kem_versions.get(ciphertext.key_version)
            elif ciphertext.envelope_version == 1 and 1 in versions:
                key_bytes = versions[1]
                kem_sk_bytes = kem_versions.get(1)
            elif ciphertext.envelope_version >= 2:
                self.audit.log("decrypt", key_id, False, "Ciphertext v2 missing key_version")
                raise ValueError("Ciphertext v2 requires explicit key_version")
            else:
                key_bytes = self.secret_keys[key_id]
                kem_sk_bytes = kem_versions.get(self._active_version.get(key_id, 1))

            if key_id in self._canary_ids:
                self._canary_breached = True
                self.audit.log(
                    "canary_breach", key_id, False, "Canary key accessed — breach detected!"
                )

            # Refresh aging (valid) attestation challenge so >300s uptime never self-DoSes,
            # while verifying single-use challenge strictly before re-arming for the next call.
            if self._attestation_verifier:
                if (
                    self._integrity_proof.verify()
                    and abs(time.time() - self._integrity_proof.timestamp) > 240
                    and hasattr(self._attestation_verifier, "generate_challenge")
                ):
                    fresh_challenge = self._attestation_verifier.generate_challenge()
                    self._integrity_proof.compute(fresh_challenge)
                proof_dict = self._integrity_proof.to_dict()
                if not self._attestation_verifier.verify_proof(proof_dict):
                    self.audit.log(
                        "attestation_failed", key_id, False, "Runtime integrity check failed"
                    )
                    raise ValueError("Runtime integrity check failed — possible tampering detected")
                if hasattr(self._attestation_verifier, "generate_challenge"):
                    next_challenge = self._attestation_verifier.generate_challenge()
                    self._integrity_proof.compute(next_challenge)

            # Use FIPS mode if enabled
            if self.fips_mode and self._fips_encryptor:
                ct_bytes = base64.b64decode(ciphertext.ciphertext)
                tag_bytes = base64.b64decode(ciphertext.auth_tag) if ciphertext.auth_tag else b""
                nonce_bytes = base64.b64decode(ciphertext.nonce)
                aad = _build_envelope_aad(
                    ciphertext.envelope_version,
                    ciphertext.key_id,
                    ciphertext.key_version,
                    ciphertext.kem_ciphertext,
                )
                if ciphertext.kem_ciphertext:
                    decrypt_secret = kem_sk_bytes if kem_sk_bytes else key_bytes
                    fips_key = self.encryptor.decapsulate_aes_key(ciphertext, decrypt_secret)
                else:
                    fips_key = key_bytes
                plaintext = self._fips_encryptor.decrypt(
                    ct_bytes, tag_bytes, nonce_bytes, fips_key, aad=aad
                )
            else:
                decrypt_secret = (
                    kem_sk_bytes if (ciphertext.kem_ciphertext and kem_sk_bytes) else key_bytes
                )
                plaintext = self.encryptor.decrypt(ciphertext, decrypt_secret)

            self.audit.log("decrypt", key_id, True)

            # Track key usage for rotation
            if self._rotation_mgr:
                self._rotation_mgr.record_usage(key_id, "decrypt")

            return plaintext

    def list_keypairs(self) -> list:
        """List all keypair IDs (excludes canary keys)"""
        return [k for k in self.keypairs if not k.startswith("__")]

    def remove_keypair(self, key_id: str) -> None:
        """Delete keypair and all retained key versions."""
        with self._lock:
            key_id = validate_key_id(key_id)
            if key_id in self.keypairs:
                del self.keypairs[key_id]
            if key_id in self.secret_keys:
                del self.secret_keys[key_id]
            self._key_versions.pop(key_id, None)
            self._kem_secret_versions.pop(key_id, None)
            self._active_version.pop(key_id, None)
            if key_id in self.cache:
                del self.cache[key_id]
            if self._rotation_mgr is not None:
                self._rotation_mgr.remove_key(key_id)
            self.audit.log("delete_key", key_id, True)

    def clear_cache(self) -> None:
        """Clear memory cache"""
        self.cache.clear()
        self.audit.log("clear_cache", "", True)

    def verify_audit_integrity(self) -> bool:
        """Verify audit log hasn't been tampered with"""
        return self.audit.verify_integrity()

    def migrate_ciphertext(
        self,
        target_vault: "Vault",
        key_id: str,
        ciphertext: Ciphertext,
        *,
        allow_downgrade: bool = False,
    ) -> Ciphertext:
        """Re-encrypt stored ciphertext from this vault into target_vault without downtime."""
        if not allow_downgrade:
            if self.profile is not None and target_vault.profile is not None:
                from .profiles import validate_negotiation

                validate_negotiation(self.profile.profile_id, target_vault.profile.profile_id)
            elif self.profile is not None and target_vault.profile is None:
                from .profiles import ProfileDowngradeError

                raise ProfileDowngradeError(
                    f"Refusing migration from profiled vault '{self.profile.profile_id}' "
                    "to unprofiled vault"
                )
            elif self.encryptor.use_pq and not target_vault.encryptor.use_pq:
                from .profiles import ProfileDowngradeError

                raise ProfileDowngradeError(
                    "Refusing ciphertext migration from PQ vault to classical-only vault"
                )
        plaintext = self.retrieve(key_id, ciphertext)
        try:
            migrated = target_vault.store(key_id, plaintext)
            self.audit.log(
                "migrate_ciphertext",
                key_id,
                True,
                f"v{ciphertext.envelope_version}->v{migrated.envelope_version}",
            )
            return migrated
        finally:
            del plaintext


class McpServer:
    """MCP Protocol Server with optional multi-tenant BOLA isolation."""

    def __init__(
        self,
        fips_mode: bool = False,
        use_pq: bool = True,
        require_pq: Optional[bool] = None,
        allow_classical_fallback: bool = False,
        profile: Optional[str] = None,
    ):
        self.vault = Vault(
            fips_mode=fips_mode,
            use_pq=use_pq,
            require_pq=require_pq,
            allow_classical_fallback=allow_classical_fallback,
            profile=profile,
        )
        self._owners_lock = threading.RLock()
        self._key_owners: Dict[str, str] = {}

    def _authorize_key_owner(
        self,
        key_id: str,
        tenant_id: Optional[str],
        *,
        create: bool = False,
        commit: bool = True,
    ) -> None:
        if tenant_id is None:
            return
        with self._owners_lock:
            owner = self._key_owners.get(key_id)
            if owner is not None:
                if owner != tenant_id:
                    raise PermissionError(
                        f"Access denied: key_id '{key_id}' belongs to another tenant"
                    )
                return
            if create:
                if key_id in self.vault.list_keypairs():
                    raise PermissionError(
                        f"Access denied: key_id '{key_id}' belongs to another tenant"
                    )
                if commit:
                    self._key_owners[key_id] = tenant_id
                return
            if key_id in self.vault.list_keypairs():
                raise PermissionError(f"Access denied: key_id '{key_id}' belongs to another tenant")
            raise KeyError(f"Key '{key_id}' not found")

    def _commit_key_owner(self, key_id: str, tenant_id: Optional[str]) -> None:
        if tenant_id is None:
            return
        with self._owners_lock:
            self._key_owners.setdefault(key_id, tenant_id)

    def rest_vault_list(self, tenant_id: Optional[str] = None) -> Dict[str, Any]:
        """Return active key IDs scoped to caller tenant_id (when multi-tenant auth active)."""
        all_keys = self.vault.list_keypairs()
        if tenant_id is None:
            return {"keys": all_keys}
        with self._owners_lock:
            scoped = [k for k in all_keys if self._key_owners.get(k) == tenant_id]
        return {"keys": scoped, "tenant_id": tenant_id}

    def rest_vault_store(
        self, key_id: str, data: bytes, tenant_id: Optional[str] = None
    ) -> Dict[str, Any]:
        """Store data under key_id with tenant ownership enforcement."""
        clean_id = validate_key_id(key_id)
        validate_data_size(data)
        self._authorize_key_owner(clean_id, tenant_id, create=True, commit=False)
        ct = self.vault.store(clean_id, data)
        self._commit_key_owner(clean_id, tenant_id)
        return {"key_id": clean_id, "ciphertext": asdict(ct)}

    def rest_vault_delete(self, key_id: str, tenant_id: Optional[str] = None) -> Dict[str, Any]:
        """Delete key_id with tenant ownership enforcement."""
        clean_id = validate_key_id(key_id)
        if tenant_id is not None:
            self._authorize_key_owner(clean_id, tenant_id, create=False)
        elif clean_id not in self.vault.list_keypairs():
            raise KeyError(f"Key '{clean_id}' not found")
        self.vault.remove_keypair(clean_id)
        with self._owners_lock:
            self._key_owners.pop(clean_id, None)
        return {"deleted": True, "key_id": clean_id}

    def rest_vault_get(self, key_id: str, tenant_id: Optional[str] = None) -> Dict[str, Any]:
        """Return tenant-authorized key metadata (never raw key material)."""
        clean_id = validate_key_id(key_id)
        if tenant_id is not None:
            self._authorize_key_owner(clean_id, tenant_id, create=False)
        elif clean_id not in self.vault.list_keypairs():
            raise KeyError(f"Key '{clean_id}' not found")
        with self._owners_lock:
            owner = self._key_owners.get(clean_id, "default")
        with self.vault._lock:
            versions = len(self.vault._key_versions.get(clean_id, {}))
        return {
            "key_id": clean_id,
            "owner": owner,
            "status": "active",
            "key_versions": versions,
        }

    def handle(self, request: dict, tenant_id: Optional[str] = None) -> dict:
        """Handle MCP request"""
        method = request.get("method", "")
        params = request.get("params", {})

        try:
            result = self._dispatch(method, params, tenant_id=tenant_id)
            self.vault.audit.log("mcp", method, True)
            return {"jsonrpc": "2.0", "id": request.get("id"), "result": result}
        except PermissionError:
            self.vault.audit.log("mcp", method, False, "permission denied")
            return {
                "jsonrpc": "2.0",
                "id": request.get("id"),
                "error": {"code": -32603, "message": "Access denied"},
            }
        except InvalidTag:
            self.vault.audit.log("mcp", method, False, "authentication failed")
            return {
                "jsonrpc": "2.0",
                "id": request.get("id"),
                "error": {"code": -32602, "message": "Decryption authentication failed"},
            }
        except (ValueError, KeyError, TypeError):
            self.vault.audit.log("mcp", method, False, "invalid request")
            return {
                "jsonrpc": "2.0",
                "id": request.get("id"),
                "error": {"code": -32602, "message": "Invalid request parameters or key not found"},
            }
        except Exception as e:
            from .mcp_http import redact_secrets

            self.vault.audit.log("mcp", method, False, redact_secrets(str(e))[:200])
            return {
                "jsonrpc": "2.0",
                "id": request.get("id"),
                "error": {"code": -32603, "message": "Internal server error"},
            }

    def _dispatch(self, method: str, params: dict, *, tenant_id: Optional[str] = None) -> Any:
        """Dispatch to handler"""
        if not isinstance(params, dict):
            raise ValueError("JSON-RPC params must be a JSON object")
        if method == "generate_key":
            key_id = validate_key_id(params["key_id"])
            self._authorize_key_owner(key_id, tenant_id, create=True, commit=False)
            self.vault.generate_keypair(key_id)
            self._commit_key_owner(key_id, tenant_id)
            return {"key_id": key_id, "generated": True}

        elif method == "encrypt":
            key_id = validate_key_id(params["key_id"])
            raw_data = params.get("data")
            if not isinstance(raw_data, str):
                raise ValueError("encrypt params['data'] must be a string")
            data = raw_data.encode("utf-8")
            validate_data_size(data)
            self._authorize_key_owner(key_id, tenant_id, create=True, commit=False)
            ct = self.vault.store(key_id, data)
            self._commit_key_owner(key_id, tenant_id)
            return asdict(ct)

        elif method == "decrypt":
            key_id = validate_key_id(params["key_id"])
            self._authorize_key_owner(key_id, tenant_id, create=False)
            raw_ct = params.get("ciphertext")
            if not isinstance(raw_ct, dict):
                raise ValueError("decrypt params['ciphertext'] must be an object")
            allowed_ct = {
                "nonce",
                "ciphertext",
                "auth_tag",
                "ephemeral_kem",
                "kem_ciphertext",
                "key_id",
                "key_version",
                "envelope_version",
            }
            if not set(raw_ct.keys()).issubset(allowed_ct):
                raise ValueError("Unknown Ciphertext fields")
            ct = Ciphertext(**raw_ct)
            data = self.vault.retrieve(key_id, ct)
            return {"plaintext": data.decode("utf-8")}

        elif method == "list_keys":
            if tenant_id is None:
                return {"keys": self.vault.list_keypairs()}
            with self._owners_lock:
                scoped = [
                    k for k in self.vault.list_keypairs() if self._key_owners.get(k) == tenant_id
                ]
            return {"keys": scoped}

        elif method == "delete_key":
            key_id = validate_key_id(params["key_id"])
            self._authorize_key_owner(key_id, tenant_id, create=False)
            self.vault.remove_keypair(key_id)
            with self._owners_lock:
                self._key_owners.pop(key_id, None)
            return {"deleted": True, "key_id": key_id}

        elif method == "clear_cache":
            if tenant_id is not None:
                raise PermissionError("Global cache clear disallowed in multi-tenant context")
            self.vault.clear_cache()
            return {"cleared": True}

        elif method == "add_canary":
            if tenant_id is not None:
                raise PermissionError("Global canary management disallowed in multi-tenant context")
            canary_id = self.vault.add_canary()
            return {"canary_id": canary_id}

        elif method == "check_canary":
            if tenant_id is not None:
                raise PermissionError("Global canary status disallowed in multi-tenant context")
            breached = self.vault.check_canary()
            return {"breach_detected": breached}

        elif method == "audit_log":
            if tenant_id is not None:
                raise PermissionError("Global audit log disallowed in multi-tenant context")
            limit = params.get("limit", 100)
            if isinstance(limit, bool) or not isinstance(limit, int) or limit < 0:
                raise ValueError("limit must be a non-negative integer")
            return {"entries": self.vault.audit.get_entries(limit)}

        elif method == "info":
            kem = getattr(self.vault.encryptor, "_kem", None)
            is_pq_active = bool(self.vault.encryptor.is_quantum_safe)
            return {
                "name": "Abir-Guard",
                "version": VERSION,
                "mcp_version": "1.0",
                "fips_mode": self.vault.fips_mode,
                "pq_active": is_pq_active,
                "require_pq": bool(getattr(self.vault.encryptor, "require_pq", True)),
                "kem": "ML-KEM-1024+X25519" if kem is not None and is_pq_active else "X25519",
                "profile": self.vault.profile.profile_id
                if self.vault.profile
                else "default-hybrid",
            }

        elif method == "rotate_key":
            key_id = validate_key_id(params["key_id"])
            self._authorize_key_owner(key_id, tenant_id, create=False)
            self.vault._rotate_key(key_id)
            return {"key_id": key_id, "rotated": True}

        elif method == "verify_integrity":
            result = self.vault.verify_runtime_integrity()
            return {"integrity_ok": result}

        elif method == "fips_mode":
            raise PermissionError(
                "fips_mode cannot be mutated dynamically via untrusted MCP JSON-RPC"
            )

        elif method == "screen_prompt":
            from .prompt_injection_shield import KeywordPromptScreen

            prompt = params.get("prompt")
            if not isinstance(prompt, str) or len(prompt) > 8192:
                raise ValueError("prompt must be a string <= 8192 characters")
            return asdict(KeywordPromptScreen().analyze(prompt))

        elif method == "screen_tool":
            from .mcp_security import screen_tool_metadata

            name = params.get("name", "")
            desc = params.get("description", "")
            schema = params.get("input_schema", {})
            if (
                not isinstance(name, str)
                or not isinstance(desc, str)
                or not isinstance(schema, dict)
            ):
                raise ValueError(
                    "screen_tool expects string name/description and dict input_schema"
                )
            finding = screen_tool_metadata(name, desc, schema)
            return asdict(finding)

        elif method == "scan_snippet":
            from .crypto_scanner import generate_cbom, scan_text

            code = params.get("code")
            filename = params.get("filename", "snippet.py")
            if not isinstance(code, str) or len(code) > 32768 or not isinstance(filename, str):
                raise ValueError("scan_snippet expects code <= 32768 chars and filename string")
            safe_name = os.path.basename(filename) or "snippet.py"
            hits = scan_text(code, filename=safe_name)
            return {
                "findings": [asdict(h) for h in hits],
                "cbom": generate_cbom(hits, target_name=safe_name),
            }

        elif method == "abiratics_model":
            from .abiratics import aex, aqh, asl, optimal_rotation

            action = params.get("action")
            if action == "aqh":
                return {
                    "action": "aqh",
                    "breach_probability": aqh(
                        params["n"], params["t"], params["h"], params["T_years"], params["rho"]
                    ),
                }
            if action == "aex":
                return {
                    "action": "aex",
                    "expected_records": aex(params["w"], params["T_years"], params["delta_years"]),
                }
            if action == "asl":
                res = asl(
                    params["k"],
                    params["t"],
                    params["kem_pq"],
                    params["kem_classical"],
                    params["aead"],
                    params["kdf"],
                    params["wrap"],
                )
                return asdict(res)
            if action == "rotate":
                res_rot = optimal_rotation(
                    params["n"],
                    params["t"],
                    params["h"],
                    params["rho"],
                    params["w"],
                    params["v"],
                    params["delta_years"],
                    params["c_rot"],
                )
                return asdict(res_rot)
            raise ValueError("abiratics_model action must be one of: aqh, aex, asl, rotate")

        else:
            raise ValueError(f"Unknown method: {method}")


def main() -> None:
    """CLI entry point"""
    import argparse
    import getpass
    import sys
    from pathlib import Path

    if len(sys.argv) < 2:
        print("Usage: abir-guard [command]")
        print(
            "Commands: demo, info, gui, verify-audit, scan, init, "
            "protect-file, unprotect-file, scan-secrets, abiratics"
        )
        return

    command = sys.argv[1]

    if command == "demo":
        demo()
    elif command == "info":
        vault = Vault()
        kem = getattr(vault.encryptor, "_kem", None)
        is_pq_active = bool(kem is not None and getattr(kem, "is_quantum_safe", False))
        kem_desc = "ML-KEM-1024 + X25519" if is_pq_active else "X25519 + HKDF-SHA256"
        print(f"Abir-Guard v{VERSION}")
        print("Agent Memory Vault")
        print(f"{kem_desc} + AES-256-GCM")
    elif command == "verify-audit":
        from .audit_siem import verify_signed_audit_file

        parser = argparse.ArgumentParser(prog="abir-guard verify-audit")
        parser.add_argument("log_path", help="Path to append-only signed audit JSONL log")
        parser.add_argument("--public-key", help="Raw ML-DSA-87 public key file")
        parser.add_argument("--hmac-key-hex", help="Hex-encoded HMAC verification key")
        args = parser.parse_args(sys.argv[2:])
        pk_bytes = Path(args.public_key).read_bytes() if args.public_key else None
        hmac_bytes = bytes.fromhex(args.hmac_key_hex) if args.hmac_key_hex else None
        ok, count, msg = verify_signed_audit_file(
            args.log_path, public_key=pk_bytes, hmac_key=hmac_bytes
        )
        print(f"{'PASS' if ok else 'FAIL'} ({count} entries): {msg}")
        if not ok:
            sys.exit(1)
    elif command == "scan":
        from .crypto_scanner import generate_cbom, render_html_report, scan_path

        parser = argparse.ArgumentParser(prog="abir-guard scan")
        parser.add_argument("target", help="Codebase or config path to scan")
        parser.add_argument("--cbom", help="Write CycloneDX 1.6 CBOM JSON to path")
        parser.add_argument("--html", help="Write standalone print-to-PDF HTML report to path")
        args = parser.parse_args(sys.argv[2:])
        findings = scan_path(args.target)
        cbom = generate_cbom(findings, target_name=Path(args.target).name)
        if args.cbom:
            Path(args.cbom).write_text(json.dumps(cbom, indent=2) + "\n", encoding="utf-8")
        if args.html:
            Path(args.html).write_text(
                render_html_report(findings, target_name=args.target), encoding="utf-8"
            )
        print(f"Scanned {args.target}: {len(findings)} classical/weak algorithm findings.")
    elif command == "init":
        from .cli_files import init_local_vault

        parser = argparse.ArgumentParser(prog="abir-guard init")
        parser.add_argument("--dir", default=".abir-guard", help="Local vault directory")
        parser.add_argument("--passphrase", help="Passphrase (prompts if omitted)")
        args = parser.parse_args(sys.argv[2:])
        pw = args.passphrase or getpass.getpass("Passphrase: ")
        info = init_local_vault(args.dir, pw)
        print(f"Initialized local vault: {info['vault_file']}")
        print(f"Recovery key: {info['recovery_key']}")
        print(info["warning"])
    elif command == "protect-file":
        from .cli_files import protect_file

        parser = argparse.ArgumentParser(prog="abir-guard protect-file")
        parser.add_argument("input_path")
        parser.add_argument("output_path")
        parser.add_argument("--passphrase")
        args = parser.parse_args(sys.argv[2:])
        pw = args.passphrase or getpass.getpass("Passphrase: ")
        res = protect_file(args.input_path, args.output_path, pw)
        print(f"Protected {args.input_path} -> {res['output']} ({res['mode']})")
    elif command == "unprotect-file":
        from .cli_files import unprotect_file

        parser = argparse.ArgumentParser(prog="abir-guard unprotect-file")
        parser.add_argument("input_path")
        parser.add_argument("output_path")
        parser.add_argument("--passphrase")
        args = parser.parse_args(sys.argv[2:])
        pw = args.passphrase or getpass.getpass("Passphrase: ")
        out = unprotect_file(args.input_path, args.output_path, pw)
        print(f"Restored -> {out}")
    elif command == "scan-secrets":
        from .cli_files import scan_paths_for_secrets

        leaks = scan_paths_for_secrets(sys.argv[2:] or ["."])
        if leaks:
            for item in leaks:
                print(f"LEAKED SECRET ({item['kind']}): {item['file']}:{item['line']}")
            sys.exit(1)
        print("No plaintext secret leaks detected.")
    elif command == "abiratics":
        from .abiratics import cli_main as abiratics_cli_main

        sys.exit(abiratics_cli_main(sys.argv[2:]))
    elif command in {"gui", "ui"}:
        from .mcp_http import McpHttpServer

        parser = argparse.ArgumentParser(prog=f"abir-guard {command}")
        parser.add_argument("--host", default="127.0.0.1", help="Bind address (default 127.0.0.1)")
        parser.add_argument("--port", type=int, default=9090, help="Listen port (default 9090)")
        parser.add_argument(
            "--api-key", help="Bearer API key (ephemeral token generated if omitted)"
        )
        parser.add_argument(
            "--allow-unauthenticated",
            action="store_true",
            help="Allow localhost access without API key (dev only)",
        )
        parser.add_argument("--public", action="store_true", help="Bind 0.0.0.0 (requires auth)")
        parser.add_argument("--ssl-cert", help="Path to TLS certificate PEM")
        parser.add_argument("--ssl-key", help="Path to TLS private key PEM")
        parser.add_argument("--ssl-ca-cert", help="Path to client mTLS CA PEM")
        args = parser.parse_args(sys.argv[2:])
        if bool(args.ssl_cert) != bool(args.ssl_key):
            parser.error("--ssl-cert and --ssl-key must both be provided together")
        if args.ssl_ca_cert and not (args.ssl_cert and args.ssl_key):
            parser.error("--ssl-ca-cert requires both --ssl-cert and --ssl-key")
        api_key = args.api_key or os.environ.get("ABIR_GUARD_API_KEY")
        if (
            not api_key
            and not args.allow_unauthenticated
            and not (args.ssl_cert and args.ssl_key and args.ssl_ca_cert)
        ):
            api_key = secrets.token_urlsafe(32)
            print(f"Generated ephemeral operator Bearer token: {api_key}", flush=True)
        srv = McpHttpServer(
            port=args.port,
            host=args.host,
            public=args.public,
            api_key=api_key,
            allow_unauthenticated=args.allow_unauthenticated,
            ssl_cert=args.ssl_cert,
            ssl_key=args.ssl_key,
            ssl_ca_cert=args.ssl_ca_cert,
            enable_ui=True,
        )
        srv.start(blocking=True)
    else:
        print(f"Unknown command: {command}")


def demo() -> None:
    """Demo usage"""
    print("=" * 50)
    print("Abir-Guard: PQC Agent Memory Vault")
    print("=" * 50)

    vault = Vault()

    # Generate keypair
    pub, sec = vault.generate_keypair("agent-1")
    print("\n[+] Generated keypair: agent-1")

    # Encrypt
    secret_data = b"Financial API keys: sk-abc123xyz..."
    ct = vault.store("agent-1", secret_data)
    print(f"[+] Encrypted: {len(ct.ciphertext)} bytes")

    # Decrypt
    plaintext = vault.retrieve("agent-1", ct)
    print(f"[+] Decrypted: {plaintext.decode()}")

    # Verify round trip
    if plaintext != secret_data:
        raise RuntimeError("Vault round-trip self-check failed")
    print("[+] Round-trip verified!")

    # Canary test
    print("\n[+] Canary Key Test")
    canary_id = vault.add_canary()
    print(f"    Planted canary: {canary_id[:20]}...")
    print(f"    Breach detected: {vault.check_canary()}")

    # Audit log
    print("\n[+] Audit Log")
    entries = vault.audit.get_entries()
    print(f"    Total entries: {len(entries)}")
    print(f"    Integrity: {vault.verify_audit_integrity()}")

    # MCP server
    print("\n[+] MCP Server Test")
    server = McpServer()

    req = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "encrypt",
        "params": {"key_id": "test-agent", "data": "Sensitive memory"},
    }
    resp = server.handle(req)
    print(f"    MCP Response: {json.dumps(resp, indent=2)}")

    # List keys
    req = {"jsonrpc": "2.0", "id": 2, "method": "list_keys", "params": {}}
    resp = server.handle(req)
    print(f"    Keys: {resp['result']['keys']}")

    print("\n" + "=" * 50)
    print("Demo Complete!")
    print("=" * 50)


if __name__ == "__main__":
    main()


# Lazy import to avoid circular dependencies
def __getattr__(name: str) -> Any:
    if name == "McpHttpServer":
        from .mcp_http import McpHttpServer

        return McpHttpServer
    elif name == "YubiKeyManager":
        from .yubikey_integration import YubiKeyManager

        return YubiKeyManager
    elif name == "TPM2Sealer":
        from .tpm2_seal import TPM2Sealer

        return TPM2Sealer
    elif name == "HardwareEnclave":
        from .hardware_enclave import HardwareEnclave

        return HardwareEnclave
    elif name in {
        "CloudKmsEnvelope",
        "AwsKmsBackend",
        "GcpKmsBackend",
        "LocalMockKmsBackend",
        "EnvelopeCiphertext",
    }:
        from .cloud_kms import (
            AwsKmsBackend,
            CloudKmsEnvelope,
            EnvelopeCiphertext,
            GcpKmsBackend,
            LocalMockKmsBackend,
        )

        return {
            "CloudKmsEnvelope": CloudKmsEnvelope,
            "AwsKmsBackend": AwsKmsBackend,
            "GcpKmsBackend": GcpKmsBackend,
            "LocalMockKmsBackend": LocalMockKmsBackend,
            "EnvelopeCiphertext": EnvelopeCiphertext,
        }[name]
    elif name in {"VaultTransitClient", "VaultTransitConfig"}:
        from .hashicorp_vault import VaultTransitClient, VaultTransitConfig

        return {
            "VaultTransitClient": VaultTransitClient,
            "VaultTransitConfig": VaultTransitConfig,
        }[name]
    elif name in {"KubernetesOperator", "SidecarConfig", "RotationPolicy"}:
        from .kubernetes_operator import KubernetesOperator, RotationPolicy, SidecarConfig

        return {
            "KubernetesOperator": KubernetesOperator,
            "SidecarConfig": SidecarConfig,
            "RotationPolicy": RotationPolicy,
        }[name]
    elif name in {"RbacManager", "RbacError", "Permission", "Role", "Principal"}:
        from .rbac import Permission, Principal, RbacError, RbacManager, Role

        return {
            "RbacManager": RbacManager,
            "RbacError": RbacError,
            "Permission": Permission,
            "Role": Role,
            "Principal": Principal,
        }[name]
    elif name in {"VaultTelemetry", "OperationMetric"}:
        from .telemetry import OperationMetric, VaultTelemetry

        return {
            "VaultTelemetry": VaultTelemetry,
            "OperationMetric": OperationMetric,
        }[name]
    elif name in {"Phase4Benchmark", "BenchmarkResult"}:
        from .performance_benchmark import BenchmarkResult, Phase4Benchmark

        return {
            "Phase4Benchmark": Phase4Benchmark,
            "BenchmarkResult": BenchmarkResult,
        }[name]
    elif name in {"ModelWeightEncryptor", "EncryptedModelBundle"}:
        from .model_weight_encryption import EncryptedModelBundle, ModelWeightEncryptor

        return {
            "ModelWeightEncryptor": ModelWeightEncryptor,
            "EncryptedModelBundle": EncryptedModelBundle,
        }[name]
    elif name in {
        "KeywordPromptScreen",
        "PromptInjectionShield",
        "PromptShieldDecision",
        "EncryptedPrompt",
    }:
        from .prompt_injection_shield import (
            EncryptedPrompt,
            KeywordPromptScreen,
            PromptInjectionShield,
            PromptShieldDecision,
        )

        return {
            "KeywordPromptScreen": KeywordPromptScreen,
            "PromptInjectionShield": PromptInjectionShield,
            "PromptShieldDecision": PromptShieldDecision,
            "EncryptedPrompt": EncryptedPrompt,
        }[name]
    elif name in {"ComplianceManager", "ComplianceRecord"}:
        from .compliance import ComplianceManager, ComplianceRecord

        return {
            "ComplianceManager": ComplianceManager,
            "ComplianceRecord": ComplianceRecord,
        }[name]
    elif name in {"MultiAgentKeySharing", "AgentShare", "QuorumPolicy"}:
        from .multi_agent_key_sharing import AgentShare, MultiAgentKeySharing, QuorumPolicy

        return {
            "MultiAgentKeySharing": MultiAgentKeySharing,
            "AgentShare": AgentShare,
            "QuorumPolicy": QuorumPolicy,
        }[name]
    elif name in {"SecureEnclaveLLM", "AttestationEvidence"}:
        from .secure_enclave_llm import AttestationEvidence, SecureEnclaveLLM

        return {
            "SecureEnclaveLLM": SecureEnclaveLLM,
            "AttestationEvidence": AttestationEvidence,
        }[name]
    elif name in {
        "CommitmentComplianceDemo",
        "CommitmentComplianceVerifier",
        "ZkComplianceProver",
        "ZkComplianceVerifier",
        "ComplianceProof",
    }:
        from .zk_compliance import (
            CommitmentComplianceDemo,
            CommitmentComplianceVerifier,
            ComplianceProof,
            ZkComplianceProver,
            ZkComplianceVerifier,
        )

        return {
            "CommitmentComplianceDemo": CommitmentComplianceDemo,
            "CommitmentComplianceVerifier": CommitmentComplianceVerifier,
            "ZkComplianceProver": ZkComplianceProver,
            "ZkComplianceVerifier": ZkComplianceVerifier,
            "ComplianceProof": ComplianceProof,
        }[name]
    elif name in {"AIRedTeamRunner", "RedTeamScenario", "RedTeamResult"}:
        from .ai_red_team import AIRedTeamRunner, RedTeamResult, RedTeamScenario

        return {
            "AIRedTeamRunner": AIRedTeamRunner,
            "RedTeamScenario": RedTeamScenario,
            "RedTeamResult": RedTeamResult,
        }[name]
    elif name in {"FederatedVaultNode", "CrdtRecord"}:
        from .federated_vault import CrdtRecord, FederatedVaultNode

        return {
            "FederatedVaultNode": FederatedVaultNode,
            "CrdtRecord": CrdtRecord,
        }[name]
    elif name in {"Bb84Network", "QkdSession"}:
        from .qkd_network import Bb84Network, QkdSession

        return {
            "Bb84Network": Bb84Network,
            "QkdSession": QkdSession,
        }[name]
    elif name in {"PostQuantumTls", "HybridTlsSecrets"}:
        from .pq_tls import HybridTlsSecrets, PostQuantumTls

        return {
            "PostQuantumTls": PostQuantumTls,
            "HybridTlsSecrets": HybridTlsSecrets,
        }[name]
    elif name in {"WasmEdgeBuilder", "WasmTarget"}:
        from .wasm_edge import WasmEdgeBuilder, WasmTarget

        return {
            "WasmEdgeBuilder": WasmEdgeBuilder,
            "WasmTarget": WasmTarget,
        }[name]
    elif name in {"AppleSecureEnclaveNative", "IntelSgxNative", "EnclaveReport"}:
        from .native_enclave import AppleSecureEnclaveNative, EnclaveReport, IntelSgxNative

        return {
            "AppleSecureEnclaveNative": AppleSecureEnclaveNative,
            "IntelSgxNative": IntelSgxNative,
            "EnclaveReport": EnclaveReport,
        }[name]
    elif name in {
        "DidIdentityManager",
        "DidDocument",
        "VerificationMethod",
        "VerifiableCredential",
    }:
        from .did_identity import (
            DidDocument,
            DidIdentityManager,
            VerifiableCredential,
            VerificationMethod,
        )

        return {
            "DidIdentityManager": DidIdentityManager,
            "DidDocument": DidDocument,
            "VerificationMethod": VerificationMethod,
            "VerifiableCredential": VerifiableCredential,
        }[name]
    elif name in {"HsmCluster", "HsmClusterError", "ClusterProvider"}:
        from .hsm_cluster import ClusterProvider, HsmCluster, HsmClusterError

        return {
            "HsmCluster": HsmCluster,
            "HsmClusterError": HsmClusterError,
            "ClusterProvider": ClusterProvider,
        }[name]
    elif name in {
        "SdlsSpaceFrameSeal",
        "SdlsFrame",
        "NatSatComBeamHandover",
        "BeamHandoverTicket",
        "Gf256ErasureCodec",
        "ErasureShard",
        "MerkleOtsSigner",
        "MerkleOtsSignature",
        "LmsSigner",
        "LmsSignature",
        "HssSigner",
        "HssSignature",
        "XmssSigner",
        "XmssSignature",
        "LMOTS_SHA256_N32_W4",
        "LMOTS_SHA256_N32_W8",
        "LMS_SHA256_M32_H5",
        "LMS_SHA256_M32_H10",
        "XMSS_SHA2_10_256",
        "XMSS_SHA2_5_256",
    }:
        from .space_satcom import (
            LMOTS_SHA256_N32_W4,
            LMOTS_SHA256_N32_W8,
            LMS_SHA256_M32_H5,
            LMS_SHA256_M32_H10,
            XMSS_SHA2_5_256,
            XMSS_SHA2_10_256,
            BeamHandoverTicket,
            ErasureShard,
            Gf256ErasureCodec,
            HssSignature,
            HssSigner,
            LmsSignature,
            LmsSigner,
            MerkleOtsSignature,
            MerkleOtsSigner,
            NatSatComBeamHandover,
            SdlsFrame,
            SdlsSpaceFrameSeal,
            XmssSignature,
            XmssSigner,
        )

        return {
            "SdlsSpaceFrameSeal": SdlsSpaceFrameSeal,
            "SdlsFrame": SdlsFrame,
            "NatSatComBeamHandover": NatSatComBeamHandover,
            "BeamHandoverTicket": BeamHandoverTicket,
            "Gf256ErasureCodec": Gf256ErasureCodec,
            "ErasureShard": ErasureShard,
            "MerkleOtsSigner": MerkleOtsSigner,
            "MerkleOtsSignature": MerkleOtsSignature,
            "LmsSigner": LmsSigner,
            "LmsSignature": LmsSignature,
            "HssSigner": HssSigner,
            "HssSignature": HssSignature,
            "XmssSigner": XmssSigner,
            "XmssSignature": XmssSignature,
            "LMOTS_SHA256_N32_W4": LMOTS_SHA256_N32_W4,
            "LMOTS_SHA256_N32_W8": LMOTS_SHA256_N32_W8,
            "LMS_SHA256_M32_H5": LMS_SHA256_M32_H5,
            "LMS_SHA256_M32_H10": LMS_SHA256_M32_H10,
            "XMSS_SHA2_10_256": XMSS_SHA2_10_256,
            "XMSS_SHA2_5_256": XMSS_SHA2_5_256,
        }[name]
    elif name in {
        "Iec62351SubstationGuard",
        "SubstationFrame",
        "GooseSvFrameGuard",
        "GooseSvFrame",
        "DerPrivateAggregator",
        "BlindedMeterReport",
        "MicrogridQuorumGuard",
        "DispatchApproval",
    }:
        from .energy_grid import (
            BlindedMeterReport,
            DerPrivateAggregator,
            DispatchApproval,
            GooseSvFrame,
            GooseSvFrameGuard,
            Iec62351SubstationGuard,
            MicrogridQuorumGuard,
            SubstationFrame,
        )

        return {
            "Iec62351SubstationGuard": Iec62351SubstationGuard,
            "SubstationFrame": SubstationFrame,
            "GooseSvFrameGuard": GooseSvFrameGuard,
            "GooseSvFrame": GooseSvFrame,
            "DerPrivateAggregator": DerPrivateAggregator,
            "BlindedMeterReport": BlindedMeterReport,
            "MicrogridQuorumGuard": MicrogridQuorumGuard,
            "DispatchApproval": DispatchApproval,
        }[name]
    elif name in {
        "PqDoubleRatchet",
        "RatchetMessage",
        "TelecomSuciPq",
        "ConcealedSuci",
        "TelecomCoreNetworkGuard",
        "CoreKeyHierarchy",
        "SbaServiceToken",
        "N32RoamingEnvelope",
        "TeslaBroadcastAuth",
        "TeslaPacket",
        "CipherAgilityEngine",
        "AgileCiphertext",
    }:
        from .critical_domains import (
            AgileCiphertext,
            CipherAgilityEngine,
            ConcealedSuci,
            CoreKeyHierarchy,
            N32RoamingEnvelope,
            PqDoubleRatchet,
            RatchetMessage,
            SbaServiceToken,
            TelecomCoreNetworkGuard,
            TelecomSuciPq,
            TeslaBroadcastAuth,
            TeslaPacket,
        )

        return {
            "PqDoubleRatchet": PqDoubleRatchet,
            "RatchetMessage": RatchetMessage,
            "TelecomSuciPq": TelecomSuciPq,
            "ConcealedSuci": ConcealedSuci,
            "TelecomCoreNetworkGuard": TelecomCoreNetworkGuard,
            "CoreKeyHierarchy": CoreKeyHierarchy,
            "SbaServiceToken": SbaServiceToken,
            "N32RoamingEnvelope": N32RoamingEnvelope,
            "TeslaBroadcastAuth": TeslaBroadcastAuth,
            "TeslaPacket": TeslaPacket,
            "CipherAgilityEngine": CipherAgilityEngine,
            "AgileCiphertext": AgileCiphertext,
        }[name]
    elif name in {
        "CryptoProfile",
        "ProfileDowngradeError",
        "PROFILES",
        "get_profile",
        "validate_negotiation",
    }:
        from .profiles import (
            PROFILES,
            CryptoProfile,
            ProfileDowngradeError,
            get_profile,
            validate_negotiation,
        )

        return {
            "CryptoProfile": CryptoProfile,
            "ProfileDowngradeError": ProfileDowngradeError,
            "PROFILES": PROFILES,
            "get_profile": get_profile,
            "validate_negotiation": validate_negotiation,
        }[name]
    elif name in {"PqcSigner", "PqcSignatureError", "SignatureSpec"}:
        from .pqc_signatures import PqcSignatureError, PqcSigner, SignatureSpec

        return {
            "PqcSigner": PqcSigner,
            "PqcSignatureError": PqcSignatureError,
            "SignatureSpec": SignatureSpec,
        }[name]
    elif name in {"MLKEM512", "MLKEM768", "MLKEM1024"}:
        from .ml_kem import MLKEM512, MLKEM768, MLKEM1024

        return {"MLKEM512": MLKEM512, "MLKEM768": MLKEM768, "MLKEM1024": MLKEM1024}[name]
    elif name in {
        "HASH_SPECS",
        "HashSpec",
        "digest",
        "domain_separated_digest",
        "hmac_auth",
        "hkdf_derive",
        "pbkdf2_derive",
    }:
        from .hashing import (
            HASH_SPECS,
            HashSpec,
            digest,
            domain_separated_digest,
            hkdf_derive,
            hmac_auth,
            pbkdf2_derive,
        )

        return {
            "HASH_SPECS": HASH_SPECS,
            "HashSpec": HashSpec,
            "digest": digest,
            "domain_separated_digest": domain_separated_digest,
            "hmac_auth": hmac_auth,
            "hkdf_derive": hkdf_derive,
            "pbkdf2_derive": pbkdf2_derive,
        }[name]
    elif name in {
        "ToolManifestRegistry",
        "SignedToolManifest",
        "RugPullDetectedError",
        "PolicyDeniedError",
        "StdioSafetyError",
        "screen_tool_description",
        "ToolScreenFinding",
        "ServerPolicyEnforcer",
        "StdioSandboxRunner",
    }:
        from .mcp_security import (
            PolicyDeniedError,
            RugPullDetectedError,
            ServerPolicyEnforcer,
            SignedToolManifest,
            StdioSafetyError,
            StdioSandboxRunner,
            ToolManifestRegistry,
            ToolScreenFinding,
            screen_tool_description,
        )

        return {
            "ToolManifestRegistry": ToolManifestRegistry,
            "SignedToolManifest": SignedToolManifest,
            "RugPullDetectedError": RugPullDetectedError,
            "PolicyDeniedError": PolicyDeniedError,
            "StdioSafetyError": StdioSafetyError,
            "screen_tool_description": screen_tool_description,
            "ToolScreenFinding": ToolScreenFinding,
            "ServerPolicyEnforcer": ServerPolicyEnforcer,
            "StdioSandboxRunner": StdioSandboxRunner,
        }[name]
    elif name in {"SecretBroker", "CapabilityToken", "CapabilityTokenError"}:
        from .secret_broker import CapabilityToken, CapabilityTokenError, SecretBroker

        return {
            "SecretBroker": SecretBroker,
            "CapabilityToken": CapabilityToken,
            "CapabilityTokenError": CapabilityTokenError,
        }[name]
    elif name in {
        "PluggableKemProvider",
        "register_pqc_provider",
        "get_pqc_provider",
        "list_pqc_providers",
    }:
        from .profiles import (
            PluggableKemProvider,
            get_pqc_provider,
            list_pqc_providers,
            register_pqc_provider,
        )

        return {
            "PluggableKemProvider": PluggableKemProvider,
            "register_pqc_provider": register_pqc_provider,
            "get_pqc_provider": get_pqc_provider,
            "list_pqc_providers": list_pqc_providers,
        }[name]
    elif name in {"AdminSsoGuard", "AdminContext", "AdminAccessDenied"}:
        from .admin_sso import AdminAccessDenied, AdminContext, AdminSsoGuard

        return {
            "AdminSsoGuard": AdminSsoGuard,
            "AdminContext": AdminContext,
            "AdminAccessDenied": AdminAccessDenied,
        }[name]
    elif name in {"CryptoFinding", "generate_cbom", "render_html_report", "scan_path"}:
        from .crypto_scanner import CryptoFinding, generate_cbom, render_html_report, scan_path

        return {
            "CryptoFinding": CryptoFinding,
            "generate_cbom": generate_cbom,
            "render_html_report": render_html_report,
            "scan_path": scan_path,
        }[name]
    elif name in {"init_local_vault", "protect_file", "unprotect_file", "scan_paths_for_secrets"}:
        from .cli_files import (
            init_local_vault,
            protect_file,
            scan_paths_for_secrets,
            unprotect_file,
        )

        return {
            "init_local_vault": init_local_vault,
            "protect_file": protect_file,
            "unprotect_file": unprotect_file,
            "scan_paths_for_secrets": scan_paths_for_secrets,
        }[name]
    elif name in {"SignedAuditLog", "verify_signed_audit_file"}:
        from .audit_siem import SignedAuditLog, verify_signed_audit_file

        return {
            "SignedAuditLog": SignedAuditLog,
            "verify_signed_audit_file": verify_signed_audit_file,
        }[name]
    elif name in {"create_asgi_app", "create_wsgi_app", "asgi_app_from_env", "wsgi_app_from_env"}:
        from .mcp_asgi import (
            asgi_app_from_env,
            create_asgi_app,
            create_wsgi_app,
            wsgi_app_from_env,
        )

        return {
            "create_asgi_app": create_asgi_app,
            "create_wsgi_app": create_wsgi_app,
            "asgi_app_from_env": asgi_app_from_env,
            "wsgi_app_from_env": wsgi_app_from_env,
        }[name]
    elif name in {
        "ResilientVault",
        "Custodian",
        "CustodianRelease",
        "LocalVaultCustodian",
        "RemoteServiceCustodian",
        "RevealRequest",
        "ResilientVaultError",
        "ApprovalDeniedError",
        "RevealRateLimitError",
        "RecordAuthenticationError",
        "EpochError",
        "EpochDestructionError",
        "ProductionIsolationError",
        "ShareRefreshError",
        "ShareVerificationError",
    }:
        from .resilient_vault import (
            ApprovalDeniedError,
            Custodian,
            CustodianRelease,
            EpochDestructionError,
            EpochError,
            LocalVaultCustodian,
            ProductionIsolationError,
            RecordAuthenticationError,
            RemoteServiceCustodian,
            ResilientVault,
            ResilientVaultError,
            RevealRateLimitError,
            RevealRequest,
            ShareRefreshError,
            ShareVerificationError,
        )

        return {
            "ResilientVault": ResilientVault,
            "Custodian": Custodian,
            "CustodianRelease": CustodianRelease,
            "LocalVaultCustodian": LocalVaultCustodian,
            "RemoteServiceCustodian": RemoteServiceCustodian,
            "RevealRequest": RevealRequest,
            "ResilientVaultError": ResilientVaultError,
            "ApprovalDeniedError": ApprovalDeniedError,
            "RevealRateLimitError": RevealRateLimitError,
            "RecordAuthenticationError": RecordAuthenticationError,
            "EpochError": EpochError,
            "EpochDestructionError": EpochDestructionError,
            "ProductionIsolationError": ProductionIsolationError,
            "ShareRefreshError": ShareRefreshError,
            "ShareVerificationError": ShareVerificationError,
        }[name]
    elif name in {
        "aqh",
        "aex",
        "asl",
        "AslResult",
        "RotationResult",
        "ROLE_SPECS",
        "SIG_SPECS",
        "correlation_risk_multiplier",
        "estimate_hazard_and_correlation",
        "optimal_rotation",
        "rotation_cost_rate",
        "LEVEL",
        "LEVEL_SPECS",
    }:
        from .abiratics import (
            LEVEL,
            LEVEL_SPECS,
            ROLE_SPECS,
            SIG_SPECS,
            AslResult,
            RotationResult,
            aex,
            aqh,
            asl,
            correlation_risk_multiplier,
            estimate_hazard_and_correlation,
            optimal_rotation,
            rotation_cost_rate,
        )

        return {
            "aqh": aqh,
            "aex": aex,
            "asl": asl,
            "AslResult": AslResult,
            "RotationResult": RotationResult,
            "ROLE_SPECS": ROLE_SPECS,
            "SIG_SPECS": SIG_SPECS,
            "correlation_risk_multiplier": correlation_risk_multiplier,
            "estimate_hazard_and_correlation": estimate_hazard_and_correlation,
            "optimal_rotation": optimal_rotation,
            "rotation_cost_rate": rotation_cost_rate,
            "LEVEL": LEVEL,
            "LEVEL_SPECS": LEVEL_SPECS,
        }[name]
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
