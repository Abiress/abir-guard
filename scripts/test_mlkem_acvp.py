#!/usr/bin/env python3
"""
NIST ACVP FIPS 203/204/205 Known-Answer Test (KAT) & Hybrid Tamper Runner.

Verifies SHA-256 checksums of all NIST ACVP vector files against `scripts/acvp_vectors.lock`
and fails closed on any hash mismatch.

Executes:
1. Official NIST ACVP ML-KEM (240 vectors):
   - Python `abir_guard.ml_kem` (`pqcrypto`/PQClean wrapper + FIPS 203 validation):
     decapsulation (30), encapsulationKeyCheck Sec 7.2 (30), decapsulationKeyCheck Sec 7.3 (30).
   - JS `@noble/post-quantum` (`sdk/js`): keyGen (75), encapsulation (75), decapsulation (30).
2. Official NIST ACVP ML-DSA (FIPS 204) & SLH-DSA (FIPS 205) when `--dsa-dir` is provided:
   - JS `@noble/post-quantum`: ML-DSA keyGen (75), deterministic pure-external sigGen (45),
     pure-external sigVer (45); SLH-DSA keyGen (120), pure-external sigVer (168).
   - Python `abir_guard.pqc_signatures.PqcSigner`: pure empty-context external sigVer subset.
3. Hybrid `ML-KEM-1024 -> HKDF-SHA384 -> AES-256-GCM` + 1-bit ciphertext / tag tamper checks.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import secrets
import subprocess
import sys
import urllib.request
from pathlib import Path
from typing import Any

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
    _validate_mlkem_dk,
    _validate_mlkem_ek,
)
from abir_guard.pqc_signatures import PqcSignatureError, PqcSigner  # noqa: E402

LOCK_PATH = ROOT / "scripts" / "acvp_vectors.lock"


def verify_acvp_sha256(file_path: Path, expected_name: str, lock: dict[str, Any]) -> None:
    """Verify vector file SHA-256 against pinned `scripts/acvp_vectors.lock`."""
    files_meta = lock.get("files", {})
    if expected_name not in files_meta:
        raise RuntimeError(f"Unpinned ACVP vector filename: {expected_name}")
    expected_sha = str(files_meta[expected_name]["sha256"]).lower()
    actual_sha = hashlib.sha256(file_path.read_bytes()).hexdigest().lower()
    if actual_sha != expected_sha:
        raise RuntimeError(
            f"ACVP SHA-256 mismatch for {expected_name}: expected {expected_sha}, got {actual_sha}"
        )


def ensure_acvp_file(name: str, directory: Path, lock: dict[str, Any], download: bool) -> Path:
    """Resolve and SHA-256 verify an ACVP vector file, optionally downloading from pinned URL."""
    target = directory / name
    if not target.exists():
        if not download:
            raise FileNotFoundError(f"Missing ACVP vector file: {target}")
        directory.mkdir(parents=True, exist_ok=True)
        url = str(lock["files"][name]["url"])
        if not url.startswith("https://"):
            raise RuntimeError(f"Refusing non-HTTPS ACVP URL: {url}")
        with urllib.request.urlopen(url, timeout=30) as resp:  # nosec B310
            target.write_bytes(resp.read())
    verify_acvp_sha256(target, name, lock)
    return target


def run_python_mlkem_acvp(encap_decap_path: Path) -> dict[str, tuple[int, int]]:
    """Run ACVP decapsulation, encapsulationKeyCheck, and decapsulationKeyCheck in Python."""
    data = json.loads(encap_decap_path.read_text(encoding="utf-8"))
    cls_map = {
        "ML-KEM-512": (512, MLKEM512),
        "ML-KEM-768": (768, MLKEM768),
        "ML-KEM-1024": (1024, MLKEM1024),
    }
    decap_pass = decap_fail = ek_pass = ek_fail = dk_pass = dk_fail = 0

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
                # FIPS 203 implicit rejection returns a valid-format deterministic k == expected_k
                # for modified ciphertexts without raising.
                try:
                    k = kem.decapsulate(c, dk).hex().lower()
                    if k == expected_k:
                        decap_pass += 1
                    else:
                        decap_fail += 1
                except SecurityException:
                    decap_fail += 1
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
        elif fn == "decapsulationKeyCheck":
            for test in group["tests"]:
                dk = bytes.fromhex(test["dk"])
                try:
                    _validate_mlkem_dk(dk, level)
                    ok = True
                except SecurityException:
                    ok = False
                if ok == bool(test["testPassed"]):
                    dk_pass += 1
                else:
                    dk_fail += 1

    return {
        "python_mlkem_decapsulation": (decap_pass, decap_fail),
        "python_mlkem_encapsulationKeyCheck": (ek_pass, ek_fail),
        "python_mlkem_decapsulationKeyCheck": (dk_pass, dk_fail),
    }


def run_js_mlkem_acvp(keygen_path: Path, encap_decap_path: Path) -> dict[str, tuple[int, int]]:
    """Run ACVP ML-KEM keyGen, encapsulation, and decapsulation vectors via sdk/js."""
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
    out = json.loads(res.stdout.strip())
    return {
        "js_mlkem_keyGen": (int(out["kp"]), int(out["kf"])),
        "js_mlkem_encapsulation": (int(out["ep"]), int(out["ef"])),
        "js_mlkem_decapsulation": (int(out["dp"]), int(out["df"])),
    }


def run_dsa_acvp(dsa_dir: Path, lock: dict[str, Any], download: bool) -> dict[str, Any]:
    """Run ML-DSA & SLH-DSA ACVP vectors across JS @noble/post-quantum and Python PqcSigner."""
    mldsa_kg = ensure_acvp_file("ML-DSA-keyGen-FIPS204.json", dsa_dir, lock, download)
    mldsa_sg = ensure_acvp_file("ML-DSA-sigGen-FIPS204.json", dsa_dir, lock, download)
    mldsa_sv = ensure_acvp_file("ML-DSA-sigVer-FIPS204.json", dsa_dir, lock, download)
    slh_kg = ensure_acvp_file("SLH-DSA-keyGen-FIPS205.json", dsa_dir, lock, download)
    slh_sv = ensure_acvp_file("SLH-DSA-sigVer-FIPS205.json", dsa_dir, lock, download)

    js_script = (
        "import fs from 'fs';"
        "import { ml_dsa44, ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';"
        "import * as slh from '@noble/post-quantum/slh-dsa.js';"
        "const dmap = { 'ML-DSA-44': ml_dsa44, 'ML-DSA-65': ml_dsa65, 'ML-DSA-87': ml_dsa87 };"
        "const unhex = (s) => Uint8Array.from(Buffer.from(s, 'hex'));"
        "const hex = (u) => Buffer.from(u).toString('hex').toLowerCase();"
        "const kg = JSON.parse(fs.readFileSync(process.env.MLDSA_KG, 'utf8'));"
        "let dkp=0, dkf=0;"
        "for (const g of kg.testGroups) {"
        "  const alg = dmap[g.parameterSet];"
        "  for (const t of g.tests) {"
        "    const { publicKey, secretKey } = alg.keygen(unhex(t.seed));"
        "    if (hex(publicKey) === t.pk.toLowerCase() && "
        "hex(secretKey) === t.sk.toLowerCase()) dkp++; else dkf++;"
        "  }"
        "}"
        "const sg = JSON.parse(fs.readFileSync(process.env.MLDSA_SG, 'utf8'));"
        "let sgp=0, sgf=0, sgs=0;"
        "for (const g of sg.testGroups) {"
        "  const alg = dmap[g.parameterSet];"
        "  if (g.signatureInterface !== 'external' || g.preHash !== 'pure' || "
        "g.externalMu || !g.deterministic) { sgs += g.tests.length; continue; }"
        "  for (const t of g.tests) {"
        "    const ctx = t.context ? unhex(t.context) : undefined;"
        "    const sig = alg.sign(unhex(t.message), unhex(t.sk), "
        "{ context: ctx, extraEntropy: false });"
        "    if (hex(sig) === t.signature.toLowerCase()) sgp++; else sgf++;"
        "  }"
        "}"
        "const sv = JSON.parse(fs.readFileSync(process.env.MLDSA_SV, 'utf8'));"
        "let svp=0, svf=0, svs=0;"
        "for (const g of sv.testGroups) {"
        "  const alg = dmap[g.parameterSet];"
        "  if (g.signatureInterface !== 'external' || g.preHash !== 'pure' || g.externalMu) "
        "{ svs += g.tests.length; continue; }"
        "  for (const t of g.tests) {"
        "    const ctx = t.context ? unhex(t.context) : undefined;"
        "    let ok = false;"
        "    try { ok = alg.verify(unhex(t.signature), unhex(t.message), "
        "unhex(t.pk), { context: ctx }); } catch { ok = false; }"
        "    if (ok === Boolean(t.testPassed)) svp++; else svf++;"
        "  }"
        "}"
        "const skg = JSON.parse(fs.readFileSync(process.env.SLH_KG, 'utf8'));"
        "let skp=0, skf=0;"
        "for (const g of skg.testGroups) {"
        "  const alg = slh[g.parameterSet.toLowerCase().replace(/-/g, '_')];"
        "  for (const t of g.tests) {"
        "    const { publicKey, secretKey } = alg.keygen(unhex(t.skSeed + t.skPrf + t.pkSeed));"
        "    if (hex(publicKey) === t.pk.toLowerCase() && "
        "hex(secretKey) === t.sk.toLowerCase()) skp++; else skf++;"
        "  }"
        "}"
        "const ssv = JSON.parse(fs.readFileSync(process.env.SLH_SV, 'utf8'));"
        "let slvp=0, slvf=0, slvs=0;"
        "for (const g of ssv.testGroups) {"
        "  const alg = slh[g.parameterSet.toLowerCase().replace(/-/g, '_')];"
        "  if (!alg || g.signatureInterface !== 'external' || g.preHash !== 'pure') "
        "{ slvs += g.tests.length; continue; }"
        "  for (const t of g.tests) {"
        "    const ctx = t.context ? unhex(t.context) : undefined;"
        "    let ok = false;"
        "    try { ok = alg.verify(unhex(t.signature), unhex(t.message), "
        "unhex(t.pk), { context: ctx }); } catch { ok = false; }"
        "    if (ok === Boolean(t.testPassed)) slvp++; else slvf++;"
        "  }"
        "}"
        "console.log(JSON.stringify({ dkp, dkf, sgp, sgf, sgs, svp, svf, svs, "
        "skp, skf, slvp, slvf, slvs }));"
    )
    env = dict(os.environ)
    env["MLDSA_KG"] = str(mldsa_kg)
    env["MLDSA_SG"] = str(mldsa_sg)
    env["MLDSA_SV"] = str(mldsa_sv)
    env["SLH_KG"] = str(slh_kg)
    env["SLH_SV"] = str(slh_sv)
    res = subprocess.run(
        ["node", "-e", js_script],
        cwd=ROOT / "sdk" / "js",
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    js_out = json.loads(res.stdout.strip())

    # Python PqcSigner: verify pure, empty-context, external ML-DSA & SLH-DSA sigVer subsets
    py_mldsa_p = py_mldsa_f = py_mldsa_s = 0
    for g in json.loads(mldsa_sv.read_text(encoding="utf-8"))["testGroups"]:
        if g["signatureInterface"] != "external" or g["preHash"] != "pure" or g.get("externalMu"):
            py_mldsa_s += len(g["tests"])
            continue
        signer = PqcSigner(g["parameterSet"])
        for t in g["tests"]:
            if t.get("context"):
                py_mldsa_s += 1
                continue
            ok = signer.verify(
                bytes.fromhex(t["message"]), bytes.fromhex(t["signature"]), bytes.fromhex(t["pk"])
            )
            if ok == bool(t["testPassed"]):
                py_mldsa_p += 1
            else:
                py_mldsa_f += 1

    py_slh_p = py_slh_f = py_slh_s = 0
    for g in json.loads(slh_sv.read_text(encoding="utf-8"))["testGroups"]:
        if g["signatureInterface"] != "external" or g["preHash"] != "pure":
            py_slh_s += len(g["tests"])
            continue
        try:
            signer = PqcSigner(g["parameterSet"])
        except (ValueError, PqcSignatureError):
            py_slh_s += len(g["tests"])
            continue
        if not signer.is_final_fips205:
            # pqcrypto 0.4.x binds pre-final SPHINCS+ R3.1, not final FIPS 205 wire format
            py_slh_s += len(g["tests"])
            continue
        for t in g["tests"]:
            if t.get("context"):
                py_slh_s += 1
                continue
            ok = signer.verify(
                bytes.fromhex(t["message"]), bytes.fromhex(t["signature"]), bytes.fromhex(t["pk"])
            )
            if ok == bool(t["testPassed"]):
                py_slh_p += 1
            else:
                py_slh_f += 1

    return {
        "js_mldsa_keyGen": [int(js_out["dkp"]), int(js_out["dkf"]), 0],
        "js_mldsa_sigGen": [int(js_out["sgp"]), int(js_out["sgf"]), int(js_out["sgs"])],
        "js_mldsa_sigVer": [int(js_out["svp"]), int(js_out["svf"]), int(js_out["svs"])],
        "python_mldsa_sigVer": [py_mldsa_p, py_mldsa_f, py_mldsa_s],
        "js_slhdsa_keyGen": [int(js_out["skp"]), int(js_out["skf"]), 0],
        "js_slhdsa_sigVer": [int(js_out["slvp"]), int(js_out["slvf"]), int(js_out["slvs"])],
        "python_slhdsa_sigVer": [py_slh_p, py_slh_f, py_slh_s],
    }


def run_hybrid_and_tamper_tests() -> None:
    """Verify ML-KEM-1024, real HybridKem + Vault, and 1-bit tamper rejection."""
    from abir_guard import Vault
    from abir_guard.ml_kem import HybridKem

    kem = MLKEM1024(require_pq=True)
    pk, sk = kem.keygen()
    kem_ct, ss_enc = kem.encapsulate(pk)
    ss_dec = kem.decapsulate(kem_ct, sk)
    assert ss_enc == ss_dec

    # Exercise production HybridKem transcript combiner + 1-bit tamper rejection
    hkem = HybridKem(require_pq=True)
    hpk, hsk = hkem.keygen()
    hct, hss_enc = hkem.encapsulate(hpk)
    assert hkem.decapsulate(hct, hsk) == hss_enc
    bad_hct = bytearray(hct)
    bad_hct[0] ^= 0x01
    assert hkem.decapsulate(bytes(bad_hct), hsk) != hss_enc

    # Exercise production Vault (v2 AAD + ML-KEM-1024 + X25519 + AES-256-GCM)
    v = Vault(use_pq=True, require_pq=True)
    v_ct = v.store("acvp-hybrid-agent", b"classified-agent-credential-material")
    assert v.retrieve("acvp-hybrid-agent", v_ct) == b"classified-agent-credential-material"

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

    tampered_sealed = bytearray(sealed)
    tampered_sealed[-1] ^= 0x01
    try:
        AESGCM(aes_key_dec).decrypt(nonce, bytes(tampered_sealed), aad)
        raise AssertionError("AES-GCM accepted 1-bit tampered tag")
    except InvalidTag:
        pass


def main() -> None:
    parser = argparse.ArgumentParser(description="NIST ACVP FIPS 203/204/205 KAT Runner")
    parser.add_argument(
        "keygen_json",
        nargs="?",
        default=str(ROOT / "tests" / "vectors" / "acvp" / "ML-KEM-keyGen-FIPS203.json"),
    )
    parser.add_argument(
        "encap_json",
        nargs="?",
        default=str(ROOT / "tests" / "vectors" / "acvp" / "ML-KEM-encapDecap-FIPS203.json"),
    )
    parser.add_argument(
        "--dsa-dir", type=str, default=None, help="Dir containing ML-DSA/SLH-DSA JSONs"
    )
    parser.add_argument(
        "--download-dsa", action="store_true", help="Download missing DSA JSONs via lockfile"
    )
    parser.add_argument(
        "--json-out", type=str, default=None, help="Optional JSON metrics output path"
    )
    args = parser.parse_args()

    lock = json.loads(LOCK_PATH.read_text(encoding="utf-8"))
    kg_file = Path(args.keygen_json).resolve()
    ed_file = Path(args.encap_json).resolve()
    verify_acvp_sha256(kg_file, "ML-KEM-keyGen-FIPS203.json", lock)
    verify_acvp_sha256(ed_file, "ML-KEM-encapDecap-FIPS203.json", lock)

    py_kem = run_python_mlkem_acvp(ed_file)
    js_kem = run_js_mlkem_acvp(kg_file, ed_file)
    run_hybrid_and_tamper_tests()

    summary: dict[str, Any] = {
        "mlkem_lock_verified": True,
        "mlkem": {
            **{k: [v[0], v[1], 0] for k, v in py_kem.items()},
            **{k: [v[0], v[1], 0] for k, v in js_kem.items()},
        },
        "hybrid_tamper_passed": True,
        "dsa": {},
    }

    total_fail = sum(v[1] for v in py_kem.values()) + sum(v[1] for v in js_kem.values())
    for k, (p, f) in {**py_kem, **js_kem}.items():
        print(f"{k}: {p} passed, {f} failed")

    if args.dsa_dir or args.download_dsa:
        dsa_dir = Path(args.dsa_dir or (ROOT / "tests" / "vectors" / "acvp")).resolve()
        dsa_res = run_dsa_acvp(dsa_dir, lock, args.download_dsa)
        summary["dsa"] = dsa_res
        for k, (p, f, s) in dsa_res.items():
            total_fail += f
            print(f"{k}: {p} passed, {f} failed, {s} unsupported/skipped")

    print("Hybrid ML-KEM-1024 -> HKDF-SHA384 -> AES-256-GCM + 1-bit tamper rejection: PASSED")
    if args.json_out:
        Path(args.json_out).write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")

    if total_fail > 0:
        sys.exit(1)
    print("ALL LOCKED ACVP KATs & HYBRID TAMPER CHECKS PASSED.")


if __name__ == "__main__":
    main()
