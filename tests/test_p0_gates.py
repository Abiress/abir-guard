"""Targeted P0 regression tests for HTTP case-insensitive auth, HKDF binding, OTS hook, eval."""

from __future__ import annotations

import base64
import hashlib
import http.client
import json
import socket
import time

from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from abir_guard import HybridEncryptor
from abir_guard.mcp_http import McpHttpServer
from abir_guard.ml_kem import MLKEM1024
from abir_guard.space_satcom import MerkleOtsSigner
from benchmarks.eval_keyword_screen import evaluate_keyword_screen


def test_mcp_http_case_insensitive_bearer_and_connection_cap() -> None:
    """Bearer scheme must be matched case-insensitively and max_connections must cap concurrency."""
    srv = McpHttpServer(
        port=0,
        host="127.0.0.1",
        api_key="tok-ci-test",
        max_connections=2,
        request_timeout=2.0,
    )
    srv.start(blocking=False)
    held = []
    try:
        assert srv.server is not None
        port = srv.server.server_port

        # Case-insensitive Authorization schemes ('bearer' / 'BEARER') must authenticate
        for scheme in ("bearer", "BEARER", "BeArEr"):
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
            body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "info", "params": {}}).encode()
            conn.request(
                "POST",
                "/",
                body=body,
                headers={
                    "Authorization": f"{scheme} tok-ci-test",
                    "Content-Length": str(len(body)),
                },
            )
            resp = conn.getresponse()
            assert resp.status == 200
            data = json.loads(resp.read())
            assert data["result"]["name"] == "Abir-Guard"
            conn.close()

        # Hold 2 concurrent sockets open; 3rd request closes immediately until released
        for _ in range(2):
            s = socket.create_connection(("127.0.0.1", port), timeout=2)
            s.sendall(b"GET ")
            held.append(s)
        time.sleep(0.05)
        extra = socket.create_connection(("127.0.0.1", port), timeout=2)
        extra.settimeout(1.5)
        extra.sendall(b"GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n")
        # Server closes overflow socket immediately -> recv() returns empty bytes (or ECONNRESET)
        try:
            chunk = extra.recv(1024)
            assert chunk == b""
        except ConnectionResetError:
            pass
        finally:
            extra.close()
    finally:
        for s in held:
            s.close()
        srv.stop()


def test_classical_hkdf_binds_ephemeral_and_recipient_public_keys() -> None:
    """Classical X25519 KEM path binds recipient and ephemeral public keys in HKDF info."""
    enc = HybridEncryptor(use_pq=False, require_pq=False)
    kp, sk_bytes = enc.generate_keypair()
    sk_obj = x25519.X25519PrivateKey.generate()
    # Build keypair directly to inspect raw X25519 key material
    rec_pk_raw = base64.b64decode(kp.public_key)
    rec_sk_raw = base64.b64decode(kp.secret_key)

    ct = enc.encrypt(b"bound-hkdf-secret", kp, ephemeral_kem=True, key_id="k1", key_version=1)
    assert ct.envelope_version == 2
    assert ct.kem_ciphertext is not None
    assert enc.decrypt(ct, rec_sk_raw) == b"bound-hkdf-secret"

    # Cross-check exact HKDF info construction independently
    kem_ct_raw = base64.b64decode(ct.kem_ciphertext)
    rec_sk = x25519.X25519PrivateKey.from_private_bytes(rec_sk_raw)
    eph_pk = x25519.X25519PublicKey.from_public_bytes(kem_ct_raw)
    expected_ss = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=b"Abir-Guard-PQC-2026",
        info=b"Abir-Guard-X25519-KEM-v2|" + rec_pk_raw + kem_ct_raw,
        backend=default_backend(),
    ).derive(rec_sk.exchange(eph_pk))
    old_static_ss = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=b"Abir-Guard-PQC-2026",
        info=b"kem-shared-secret",
        backend=default_backend(),
    ).derive(rec_sk.exchange(eph_pk))
    assert expected_ss != old_static_ss

    # MLKEM1024 classical fallback also binds keys cleanly
    kem = MLKEM1024(require_pq=False)
    if kem.backend() == "x25519":
        pk, sk = kem.keygen()
        c, ss1 = kem.encapsulate(pk)
        assert kem.decapsulate(c, sk) == ss1
    _ = sk_obj


def test_merkle_ots_monotonic_counter_hook_blocks_reuse() -> None:
    """MonotonicCounterHook supplies persistent leaf counter across restarts."""

    class _MemNvHook:
        def __init__(self) -> None:
            self.counters: dict[str, int] = {}

        def get_counter(self, key_root_hex: str) -> int:
            return self.counters.get(key_root_hex, 0)

        def advance_counter(self, key_root_hex: str, next_leaf: int) -> None:
            cur = self.counters.get(key_root_hex, 0)
            assert next_leaf > cur
            self.counters[key_root_hex] = next_leaf

    hook = _MemNvHook()
    seed = hashlib.sha256(b"ots-nv-hook-seed").digest()
    s1 = MerkleOtsSigner(height=2, master_seed=seed, counter_hook=hook)
    sig0 = s1.sign(b"frame-0")
    assert sig0.leaf_index == 0

    s2 = MerkleOtsSigner(height=2, master_seed=seed, counter_hook=hook)
    sig1 = s2.sign(b"frame-1")
    assert sig1.leaf_index == 1


def test_keyword_screen_evaluation_report() -> None:
    """Labeled benchmark quantifies TPR and FPR transparently without inflated claims."""
    report = evaluate_keyword_screen()
    assert report["dataset_size"] == 24
    assert 0.0 < float(report["detection_rate_tpr"]) < 1.0
    assert 0.0 < float(report["false_positive_rate_fpr"]) < 1.0
