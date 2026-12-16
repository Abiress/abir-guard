"""Individual & Small-Team CLI Helpers:

- `init`: Argon2id passphrase-protected local vault initialization + printed recovery key
- `protect-file` / `unprotect-file`: PQ-hybrid/AES-256-GCM authenticated file & `.env` protection
- `scan-secrets`: Pre-commit scanner blocking leaked private keys & API tokens before git commit
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import secrets
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple, cast

from argon2.low_level import Type, hash_secret_raw
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

FILE_ENVELOPE_MAGIC = "ABIR-FILE-V1"
LOCAL_VAULT_FILE = "vault_config.json"
MAX_FILE_BYTES = 50 * 1024 * 1024  # 50 MiB defensive limit


def _assert_no_symlinks_on_existing(path: Path) -> None:
    if path.is_symlink():
        raise ValueError(f"Refusing to operate on symbolic link path: {path}")
    for parent in path.parents:
        if parent.is_symlink():
            raise ValueError(f"Refusing to traverse symbolic link parent: {parent}")


def _write_secure_0600(path: Path, data: bytes) -> None:
    _assert_no_symlinks_on_existing(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_name(f".{path.name}.{secrets.token_hex(6)}.tmp")
    fd = os.open(
        tmp_path,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
        0o600,
    )
    try:
        view = memoryview(data)
        written = 0
        while written < len(data):
            written += os.write(fd, view[written:])
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp_path, path)


SECRET_LEAK_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("Private Key Block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
    ("AWS Access Key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("GitHub Token", re.compile(r"\b(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{20,}\b")),
    ("OpenAI / Stripe Key", re.compile(r"\b(?:sk-[A-Za-z0-9_-]{20,}|sk_live_[A-Za-z0-9]{16,})\b")),
    ("Slack Token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("PyPI API Token", re.compile(r"\bpypi-[A-Za-z0-9_-]{20,}\b")),
)


def _derive_key_argon2id(
    secret: bytes,
    salt: bytes,
    *,
    time_cost: int = 3,
    memory_cost: int = 65536,
    parallelism: int = 2,
) -> bytes:
    return cast(
        bytes,
        hash_secret_raw(
            secret=secret,
            salt=salt,
            time_cost=time_cost,
            memory_cost=memory_cost,
            parallelism=parallelism,
            hash_len=32,
            type=Type.ID,
        ),
    )


def init_local_vault(
    vault_dir: str | Path, passphrase: str, *, overwrite: bool = False
) -> Dict[str, str]:
    """Initialize a passphrase + recovery-key protected local Abir Guard vault."""
    if len(passphrase) < 8:
        raise ValueError("Passphrase must be at least 8 characters")
    root = Path(vault_dir)
    cfg_path = root / LOCAL_VAULT_FILE
    _assert_no_symlinks_on_existing(cfg_path)
    if cfg_path.exists() and not overwrite:
        raise FileExistsError(
            f"Vault already initialized at {cfg_path} (pass overwrite=True to replace)"
        )
    root.mkdir(parents=True, exist_ok=True)
    master_key = secrets.token_bytes(32)
    recovery_bytes = secrets.token_bytes(20)
    recovery_key = base64.b32encode(recovery_bytes).decode("ascii").rstrip("=")

    salt_pw = secrets.token_bytes(16)
    salt_rec = secrets.token_bytes(16)
    pw_kek = _derive_key_argon2id(passphrase.encode("utf-8"), salt_pw)
    rec_kek = _derive_key_argon2id(recovery_key.encode("utf-8"), salt_rec)

    nonce_pw = secrets.token_bytes(12)
    nonce_rec = secrets.token_bytes(12)
    aad = b"Abir-Guard-Local-Vault-v1"
    wrapped_pw = AESGCM(pw_kek).encrypt(nonce_pw, master_key, aad)
    wrapped_rec = AESGCM(rec_kek).encrypt(nonce_rec, master_key, aad)

    cfg = {
        "format": "abir-guard-local-vault-v1",
        "kdf": "Argon2id (t=3, m=64MiB, p=2)",
        "pq_hybrid_supported": True,
        "salt_pw_b64": base64.b64encode(salt_pw).decode("ascii"),
        "nonce_pw_b64": base64.b64encode(nonce_pw).decode("ascii"),
        "wrapped_pw_b64": base64.b64encode(wrapped_pw).decode("ascii"),
        "salt_rec_b64": base64.b64encode(salt_rec).decode("ascii"),
        "nonce_rec_b64": base64.b64encode(nonce_rec).decode("ascii"),
        "wrapped_rec_b64": base64.b64encode(wrapped_rec).decode("ascii"),
    }
    _write_secure_0600(cfg_path, (json.dumps(cfg, indent=2) + "\n").encode("utf-8"))
    return {
        "vault_file": str(cfg_path),
        "recovery_key": recovery_key,
        "warning": (
            "IMPORTANT: Store your passphrase and printed recovery key offline. "
            "Data encrypted with Abir Guard is unrecoverable without them."
        ),
    }


def recover_local_vault(
    vault_dir: str | Path, recovery_key: str, *, new_passphrase: Optional[str] = None
) -> Dict[str, str]:
    """Unlock an initialized local vault via its recovery key and optionally reset passphrase."""
    root = Path(vault_dir)
    cfg_path = root / LOCAL_VAULT_FILE
    _assert_no_symlinks_on_existing(cfg_path)
    cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
    if cfg.get("format") != "abir-guard-local-vault-v1":
        raise ValueError("Unsupported local vault config format")
    salt_rec = base64.b64decode(cfg["salt_rec_b64"])
    nonce_rec = base64.b64decode(cfg["nonce_rec_b64"])
    wrapped_rec = base64.b64decode(cfg["wrapped_rec_b64"])
    aad = b"Abir-Guard-Local-Vault-v1"
    rec_kek = _derive_key_argon2id(recovery_key.strip().upper().encode("utf-8"), salt_rec)
    master_key = AESGCM(rec_kek).decrypt(nonce_rec, wrapped_rec, aad)
    result: Dict[str, str] = {
        "vault_file": str(cfg_path),
        "master_key_sha256": hashlib.sha256(master_key).hexdigest(),
        "passphrase_updated": "false",
    }
    if new_passphrase is not None:
        if len(new_passphrase) < 8:
            raise ValueError("New passphrase must be at least 8 characters")
        new_salt_pw = secrets.token_bytes(16)
        new_nonce_pw = secrets.token_bytes(12)
        new_pw_kek = _derive_key_argon2id(new_passphrase.encode("utf-8"), new_salt_pw)
        cfg["salt_pw_b64"] = base64.b64encode(new_salt_pw).decode("ascii")
        cfg["nonce_pw_b64"] = base64.b64encode(new_nonce_pw).decode("ascii")
        cfg["wrapped_pw_b64"] = base64.b64encode(
            AESGCM(new_pw_kek).encrypt(new_nonce_pw, master_key, aad)
        ).decode("ascii")
        _write_secure_0600(cfg_path, (json.dumps(cfg, indent=2) + "\n").encode("utf-8"))
        result["passphrase_updated"] = "true"
    return result


def protect_file(
    input_path: str | Path,
    output_path: str | Path,
    passphrase: str,
    *,
    use_pq: bool = True,
    require_pq: bool = False,
) -> Dict[str, str]:
    """Encrypt any file (.env, MCP JSON, credentials) with Argon2id + optional ML-KEM + AES-GCM."""
    src = Path(input_path)
    dst = Path(output_path)
    _assert_no_symlinks_on_existing(src)
    _assert_no_symlinks_on_existing(dst)
    size = src.stat().st_size
    if size > MAX_FILE_BYTES:
        raise ValueError(f"Input file exceeds {MAX_FILE_BYTES} byte limit")
    plaintext = src.read_bytes()

    salt = secrets.token_bytes(16)
    argon_params = {"t": 3, "m": 65536, "p": 2}
    pw_key = _derive_key_argon2id(
        passphrase.encode("utf-8"),
        salt,
        time_cost=argon_params["t"],
        memory_cost=argon_params["m"],
        parallelism=argon_params["p"],
    )
    nonce = secrets.token_bytes(12)

    kem_mode = "argon2id+aes-256-gcm"
    kem_meta: Dict[str, str] = {}
    cek = pw_key

    if use_pq:
        try:
            from .ml_kem import HybridKem

            kem = HybridKem(require_pq=require_pq)
            if kem.is_quantum_safe:
                pk, sk = kem.keygen()
                kem_ct, shared = kem.encapsulate(pk)
                wrap_nonce = secrets.token_bytes(12)
                wrapped_sk = AESGCM(pw_key).encrypt(wrap_nonce, sk, b"abir-file-sk")
                cek = shared
                kem_mode = "ml-kem-1024+x25519+argon2id+aes-256-gcm"
                kem_meta = {
                    "kem_ct_b64": base64.b64encode(kem_ct).decode("ascii"),
                    "wrap_nonce_b64": base64.b64encode(wrap_nonce).decode("ascii"),
                    "wrapped_sk_b64": base64.b64encode(wrapped_sk).decode("ascii"),
                }
            elif require_pq:
                raise RuntimeError("require_pq=True but no ML-KEM backend is available")
        except Exception:
            if require_pq:
                raise

    header: Dict[str, Any] = {
        "magic": FILE_ENVELOPE_MAGIC,
        "filename": src.name,
        "mode": kem_mode,
        "kdf_params": argon_params,
        "salt_b64": base64.b64encode(salt).decode("ascii"),
        "nonce_b64": base64.b64encode(nonce).decode("ascii"),
        **kem_meta,
    }
    aad = json.dumps(header, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ct = AESGCM(cek).encrypt(nonce, plaintext, aad)
    envelope = {**header, "ciphertext_b64": base64.b64encode(ct).decode("ascii")}
    _write_secure_0600(dst, (json.dumps(envelope, indent=2) + "\n").encode("utf-8"))
    return {
        "output": str(dst),
        "mode": kem_mode,
        "sha256_plain": hashlib.sha256(plaintext).hexdigest(),
    }


def unprotect_file(input_path: str | Path, output_path: str | Path, passphrase: str) -> Path:
    """Decrypt a file protected by `protect_file()` after verifying AAD and AES-GCM tag."""
    src = Path(input_path)
    dst = Path(output_path)
    _assert_no_symlinks_on_existing(src)
    _assert_no_symlinks_on_existing(dst)
    if src.stat().st_size > MAX_FILE_BYTES * 2:
        raise ValueError("Encrypted envelope exceeds safe size limit")
    envelope = json.loads(src.read_text(encoding="utf-8"))
    if envelope.get("magic") != FILE_ENVELOPE_MAGIC:
        raise ValueError("Unrecognized protected file format")

    ct_b64 = envelope.pop("ciphertext_b64")
    aad = json.dumps(envelope, sort_keys=True, separators=(",", ":")).encode("utf-8")
    salt = base64.b64decode(envelope["salt_b64"])
    nonce = base64.b64decode(envelope["nonce_b64"])
    kp = envelope.get("kdf_params") or {"t": 3, "m": 65536, "p": 2}
    pw_key = _derive_key_argon2id(
        passphrase.encode("utf-8"),
        salt,
        time_cost=int(kp["t"]),
        memory_cost=int(kp["m"]),
        parallelism=int(kp["p"]),
    )

    cek = pw_key
    if "kem_ct_b64" in envelope:
        from .ml_kem import HybridKem

        mode_str = str(envelope.get("mode", ""))
        kem = HybridKem(require_pq=("ml-kem" in mode_str))
        wrap_nonce = base64.b64decode(envelope["wrap_nonce_b64"])
        wrapped_sk = base64.b64decode(envelope["wrapped_sk_b64"])
        sk = AESGCM(pw_key).decrypt(wrap_nonce, wrapped_sk, b"abir-file-sk")
        kem_ct = base64.b64decode(envelope["kem_ct_b64"])
        cek = kem.decapsulate(kem_ct, sk)

    plaintext = AESGCM(cek).decrypt(nonce, base64.b64decode(ct_b64), aad)
    _write_secure_0600(dst, plaintext)
    return dst


def scan_paths_for_secrets(paths: Sequence[str | Path]) -> List[Dict[str, str]]:
    """Scan staged files or directories for plaintext secrets / private keys."""
    findings: List[Dict[str, str]] = []
    for raw in paths:
        p = Path(raw)
        targets = [p] if p.is_file() else [x for x in sorted(p.rglob("*")) if x.is_file()]
        for file_path in targets:
            if ".git" in file_path.parts or file_path.suffix == ".abir":
                continue
            try:
                content = file_path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            for idx, line in enumerate(content.splitlines(), start=1):
                for kind, pat in SECRET_LEAK_PATTERNS:
                    if pat.search(line):
                        findings.append({"file": str(file_path), "line": str(idx), "kind": kind})
    return findings
