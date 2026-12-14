#!/usr/bin/env python3
"""
NIST ACVP FIPS 203 Known-Answer Test (KAT) & Hybrid Tamper Runner for Abir-Guard.

Runs:
1. Official NIST ACVP `decapsulation` and `encapsulationKeyCheck` KATs across
   ML-KEM-512, ML-KEM-768, and ML-KEM-1024 directly through `abir_guard.ml_kem`.
2. Official NIST ACVP `keyGen` (d || z), `encapsulation` (m), and `decapsulation` KATs
   across all three parameter sets via `@noble/post-quantum` in `sdk/js`.
3. Hybrid `ML-KEM-1024 -> AES-256-GCM` key derivation, encryption, decryption,
   and 1-bit ciphertext / tag tampering rejection tests.

Note: Python `pqcrypto` wraps PQClean without deterministic seed injection (`keygen(d||z)`
or `encapsulate(ek, m)`), so Python validates ACVP `decapsulation` + `encapsulationKeyCheck`
vectors while `sdk/js` (`@noble/post-quantum`) validates full `keyGen` + `encap` + `decap`.
"""

from __future__ import annotations

import json
import os
import secrets
import subprocess
import sys
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from abir_guard.ml_kem import (  # noqa: E402
    MLKEM512,
    MLKEM768,
    MLKEM1024,
    SecurityException,
    _validate_mlkem_ek,
)


def run_python_acvp(encap_decap_path: Path) -> tuple[int, int, int, int]:
    """Run ACVP decapsulation and encapsulationKeyCheck vectors through abir_guard.ml_kem."""
    data = json.loads(encap_decap_path.read_text(encoding="utf-8"))
    cls_map = {
        "ML-KEM-512": (512, MLKEM512),
        "ML-KEM-768": (768, MLKEM768),
        "ML-KEM-1024": (1024, MLKEM1024),
    }
    decap_pass = decap_fail = ek_pass = ek_fail = 0

    for group in data.get("testGroups", []):
        ps = group["parameterSet"]
        fn = group.get("function")
        level, cls = cls_map[ps]
        if fn == "decapsulation":
            kem = cls(require_pq=True)
            for test in group["tests"]:
                dk = bytes.fromhex(test["dk"])
                c = bytes.fromhex(test["c"])
                expected_k = test["k"].lower()
                try:
                    k = kem.decapsulate(c, dk).hex().lower()
                    if k == expected_k:
                        decap_pass += 1
                    else:
                        decap_fail += 1
                        print(f"FAIL python decap tcId={test['tcId']} param={ps}")
                except SecurityException:
                    if not test["testPassed"]:
                        decap_pass += 1
                    else:
                        decap_fail += 1
                        print(f"FAIL python decap exception tcId={test['tcId']} param={ps}")
        elif fn == "encapsulationKeyCheck":
            for test in group["tests"]:
                ek = bytes.fromhex(test["ek"])
                try:
                    _validate_mlkem_ek(ek, level)
                    ok = True
                except SecurityException:
                    ok = False
                if ok == bool(test["testPassed"]):
                    ek_pass += 1
                else:
                    ek_fail += 1
                    print(f"FAIL python ekCheck tcId={test['tcId']} param={ps}")

    return decap_pass, decap_fail, ek_pass, ek_fail


def run_js_acvp(keygen_path: Path, encap_decap_path: Path) -> dict[str, int]:
    """Run full ACVP keyGen, encapsulation, and decapsulation vectors via sdk/js."""
    script = (
        "import fs from 'fs';"
        "import { ml_kem512, ml_kem768, ml_kem1024 } from '@noble/post-quantum/ml-kem.js';"
        "const kg = JSON.parse(fs.readFileSync(process.env.KG_PATH, 'utf8'));"
        "const ed = JSON.parse(fs.readFileSync(process.env.ED_PATH, 'utf8'));"
        "const map = { 'ML-KEM-512': ml_kem512, 'ML-KEM-768': ml_kem768, "
        "'ML-KEM-1024': ml_kem1024 };"
        "const hex = (u8) => Buffer.from(u8).toString('hex').toLowerCase();"
        "const unhex = (s) => Uint8Array.from(Buffer.from(s, 'hex'));"
        "let kp = 0, kf = 0, ep = 0, ef = 0, dp = 0, df = 0;"
        "for (const g of kg.testGroups) {"
        "  const alg = map[g.parameterSet];"
        "  for (const t of g.tests) {"
        "    const { publicKey, secretKey } = alg.keygen(unhex(t.d + t.z));"
        "    if (hex(publicKey) === t.ek.toLowerCase() && "
        "hex(secretKey) === t.dk.toLowerCase()) kp++; else kf++;"
        "  }"
        "}"
        "for (const g of ed.testGroups) {"
        "  const alg = map[g.parameterSet];"
        "  if (g.function === 'encapsulation') {"
        "    for (const t of g.tests) {"
        "      const { cipherText, sharedSecret } = alg.encapsulate(unhex(t.ek), unhex(t.m));"
        "      if (hex(cipherText) === t.c.toLowerCase() && "
        "hex(sharedSecret) === t.k.toLowerCase()) ep++; else ef++;"
        "    }"
        "  } else if (g.function === 'decapsulation') {"
        "    for (const t of g.tests) {"
        "      const ss = alg.decapsulate(unhex(t.c), unhex(t.dk));"
        "      if (hex(ss) === t.k.toLowerCase()) dp++; else df++;"
        "    }"
        "  }"
        "}"
        "console.log(JSON.stringify({ kp, kf, ep, ef, dp, df }));"
    )
    env = dict(os.environ)
    env["KG_PATH"] = str(keygen_path)
    env["ED_PATH"] = str(encap_decap_path)
    res = subprocess.run(
        ["node", "-e", script],
        cwd=ROOT / "sdk" / "js",
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    return dict(json.loads(res.stdout.strip()))


def run_hybrid_and_tamper_tests() -> None:
    """Verify ML-KEM-1024 -> HKDF-SHA384 -> AES-256-GCM and 1-bit tamper rejection."""
    kem = MLKEM1024(require_pq=True)
    pk, sk = kem.keygen()
    kem_ct, ss_enc = kem.encapsulate(pk)
    ss_dec = kem.decapsulate(kem_ct, sk)
    assert ss_enc == ss_dec

    def derive_aes_key(ss: bytes, aad_ctx: bytes) -> bytes:
        return HKDF(
            algorithm=hashes.SHA384(),
            length=32,
            salt=None,
            info=b"Abir-Guard-MLKEM1024-AESGCM|" + aad_ctx,
        ).derive(ss)

    aad = b"prelaunch-kat-v1"
    nonce = secrets.token_bytes(12)
    plaintext = b"classified-agent-credential-material"
    aes_key_enc = derive_aes_key(ss_enc, aad)
    sealed = AESGCM(aes_key_enc).encrypt(nonce, plaintext, aad)

    aes_key_dec = derive_aes_key(ss_dec, aad)
    assert AESGCM(aes_key_dec).decrypt(nonce, sealed, aad) == plaintext

    # 1-bit flip in ML-KEM ciphertext triggers implicit rejection -> different shared secret
    tampered_kem_ct = bytearray(kem_ct)
    tampered_kem_ct[0] ^= 0x01
    ss_bad = kem.decapsulate(bytes(tampered_kem_ct), sk)
    assert ss_bad != ss_enc, "Implicit rejection did not produce distinct secret"
    aes_key_bad = derive_aes_key(ss_bad, aad)
    try:
        AESGCM(aes_key_bad).decrypt(nonce, sealed, aad)
        raise AssertionError("AES-GCM accepted ciphertext derived from 1-bit tampered KEM CT")
    except InvalidTag:
        pass

    # 1-bit flip in AES-GCM tag must fail authentication
    tampered_sealed = bytearray(sealed)
    tampered_sealed[-1] ^= 0x01
    try:
        AESGCM(aes_key_dec).decrypt(nonce, bytes(tampered_sealed), aad)
        raise AssertionError("AES-GCM accepted 1-bit tampered tag")
    except InvalidTag:
        pass


if __name__ == "__main__":
    if len(sys.argv) < 3:
        print("Usage: python scripts/test_mlkem_acvp.py <keygen.json> <encapdecap.json>")
        sys.exit(1)

    kg_file = Path(sys.argv[1]).resolve()
    ed_file = Path(sys.argv[2]).resolve()

    dp, df, ep_chk, ef_chk = run_python_acvp(ed_file)
    js_counts = run_js_acvp(kg_file, ed_file)
    run_hybrid_and_tamper_tests()

    print(f"Python abir_guard Decap KATs: {dp} passed, {df} failed")
    print(f"Python abir_guard EKCheck KATs: {ep_chk} passed, {ef_chk} failed")
    print(f"JS @noble/post-quantum KeyGen KATs: {js_counts['kp']} passed, {js_counts['kf']} failed")
    print(f"JS @noble/post-quantum Encap KATs: {js_counts['ep']} passed, {js_counts['ef']} failed")
    print(f"JS @noble/post-quantum Decap KATs: {js_counts['dp']} passed, {js_counts['df']} failed")
    print("Hybrid ML-KEM-1024 -> HKDF-SHA384 -> AES-256-GCM + 1-bit tamper rejection: PASSED")

    total_fail = df + ef_chk + js_counts["kf"] + js_counts["ef"] + js_counts["df"]
    if total_fail > 0:
        sys.exit(1)
    print("ALL ACVP KATs & HYBRID TAMPER CHECKS PASSED.")
