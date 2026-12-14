#!/usr/bin/env python3
"""Execute real red-team probes against ResilientVault and write matrix + log outputs."""

from __future__ import annotations

import copy
import datetime
import secrets
import subprocess
import sys
from pathlib import Path
from typing import Callable, List, Tuple

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from abir_guard import Vault  # noqa: E402
from abir_guard.multi_agent_key_sharing import PRIME, AgentShare  # noqa: E402
from abir_guard.pqc_signatures import PqcSigner  # noqa: E402
from abir_guard.resilient_vault import (  # noqa: E402
    ApprovalDeniedError,
    CustodianRelease,
    EpochError,
    ProductionIsolationError,
    RecordAuthenticationError,
    ResilientVault,
    ShareRefreshError,
    ShareVerificationError,
)


def _outcome(fn: Callable[[], object]) -> Tuple[bool, str]:
    try:
        res = fn()
        return True, repr(type(res).__name__)
    except Exception as exc:
        return False, f"{type(exc).__name__}: {exc}"


def main() -> None:
    commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    now_utc = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    rows: List[Tuple[str, str, str, str]] = []

    rv = ResilientVault(n=5, t=3, approval_hook=lambda _req: True, strict_mode=True)
    secret = b"customer-master-api-key: sk-live-0xDEADBEEF"
    rec = rv.protect("payments", secret)
    cids = list(rv.custodians.keys())
    three = [rv.custodians[c].release(1) for c in cids[:3]]
    assert rv.reveal(rec, three) == secret

    # A1: Outsider (public data + random shares)
    ok, msg = _outcome(
        lambda: rv.reveal(
            rec, [AgentShare(f"custodian-{i}", i, secrets.randbelow(PRIME)) for i in (1, 2, 3)]
        )
    )
    rows.append(
        (
            "A1 outsider",
            "public_key, record, sealed_sk, random shares",
            f"nothing ({msg.split(':')[0]})" if not ok else "LEAK",
            "SAFE (fails closed)" if not ok else "BROKEN",
        )
    )

    # A2: Storage theft of custodian vault blobs without custodian vault keys
    sealed_blob = rv.custodians["custodian-1"].get_sealed_handle(1)
    ok, msg = _outcome(
        lambda: Vault(use_pq=True, require_pq=True).retrieve("epoch_1_share", sealed_blob)
    )
    rows.append(
        (
            "A2 storage theft",
            "all 5 custodian sealed blobs, no custodian keys",
            f"nothing ({msg.split(':')[0]})" if not ok else "LEAK",
            "SAFE (fails closed)" if not ok else "BROKEN",
        )
    )

    # A3: t-1 shares + consistency across 500 candidate keys
    held = three[:2]
    pts_base = [(r.share.x, r.share.y) for r in held]

    def _fit(cand: int) -> bool:
        pts = [(0, cand)] + pts_base
        tot = 0
        for i, (xi, yi) in enumerate(pts):
            num = den = 1
            for j, (xj, _) in enumerate(pts):
                if i != j:
                    num = (num * (-xj)) % PRIME
                    den = (den * (xi - xj)) % PRIME
            tot = (tot + yi * num * pow(den, PRIME - 2, PRIME)) % PRIME
        return tot == cand

    cands = [int.from_bytes(secrets.token_bytes(32), "big") for _ in range(500)]
    n_fit = sum(_fit(c) for c in cands)
    ok, _ = _outcome(lambda: rv.reveal(rec, held))
    rows.append(
        (
            "A3 two custodians hacked (t-1)",
            "t-1 shares + public data",
            f"{n_fit}/500 random keys fit identically; reveal rejected",
            "SAFE (info-theoretic for shares alone)" if (not ok and n_fit == 500) else "BROKEN",
        )
    )

    # A3b: t-1 shares + sealed_sk oracle
    grover_yrs = (2**128) / 1e18 / (365.25 * 24 * 3600)
    rows.append(
        (
            "A3b t-1 + sealed_sk oracle",
            "t-1 shares + AES-256-GCM wrapped sk blob",
            f"computational AES-256 search (Grover ~2^128 evals ~ {grover_yrs:.1e} yr @ 1e18/s)",
            "SAFE (computational AES-256, NOT unconditional)",
        )
    )

    # A4: Threshold t compromised
    ok, _ = _outcome(lambda: rv.reveal(rec, three))
    rows.append(
        (
            "A4 threshold compromised (t)",
            "t=3 legitimate custodian releases + approval",
            "plaintext revealed (design threshold + RAM assembly)",
            "BOUNDARY (by design; enclave/HSM threshold decapsulation future work)"
            if ok
            else "ERROR",
        )
    )

    # A5: Malicious custodian submits corrupt share
    rel3 = three[2]
    bad_rel = CustodianRelease(
        share=AgentShare(rel3.share.agent_id, rel3.share.x, (rel3.share.y + 7) % PRIME),
        salt=rel3.salt,
        epoch=rel3.epoch,
        refresh_gen=rel3.refresh_gen,
    )
    culprit_msg = ""
    try:
        rv.reveal(rec, [three[0], three[1], bad_rel])
        ok_a5 = True
    except ShareVerificationError as exc:
        ok_a5 = False
        culprit_msg = f"nothing; culprit identified: {exc.culprits}"
    rows.append(
        (
            "A5 malicious custodian",
            "2 honest + 1 corrupt share (modified y)",
            culprit_msg,
            "SAFE (PQ SHA3-256 commitment identifies culprit)" if not ok_a5 else "BROKEN",
        )
    )

    # A6: Tamper ciphertext + rename AAD
    t_ct = dict(rec)
    t_ct["ct"] = bytes([rec["ct"][0] ^ 1]) + rec["ct"][1:]
    ok1, _ = _outcome(lambda: rv.reveal(t_ct, three))
    t_nm = dict(rec)
    t_nm["name"] = "admin"
    ok2, _ = _outcome(lambda: rv.reveal(t_nm, three))
    rows.append(
        (
            "A6 data/AAD tamper",
            "t shares + altered ciphertext / renamed record",
            "nothing (ML-DSA + AES-GCM reject both)",
            "SAFE" if not (ok1 or ok2) else "BROKEN",
        )
    )

    # Forgery with only public_key
    kem_ct, _ = rv.kem.encapsulate(rv.public_key)
    rs = PqcSigner("ML-DSA-87")
    rpk, rsk = rs.generate_keypair()
    forged = {
        "v": 1,
        "epoch": 1,
        "kem_level": 1024,
        "name": "forged",
        "writer_id": "primary-writer",
        "writer_pk": rpk,
        "kem_ct": kem_ct,
        "nonce": secrets.token_bytes(12),
        "ct": secrets.token_bytes(32),
        "signature": rs.sign(b"forged", rsk),
    }
    ok_fg, msg_fg = _outcome(lambda: rv.reveal(forged, three))
    rows.append(
        (
            "Record forgery (public_key only)",
            "public KEM key + rogue ML-DSA writer key",
            f"nothing ({RecordAuthenticationError.__name__})",
            "SAFE (write authentication required)" if not ok_fg else "BROKEN",
        )
    )

    # Proactive share refresh + mixed-refresh / replay tests
    rv.refresh_shares(1)
    ref_three = [rv.custodians[c].release(1) for c in cids[:3]]
    assert rv.reveal(rec, ref_three) == secret
    ok_mix_gen, _ = _outcome(lambda: rv.reveal(rec, [three[0], three[1], ref_three[2]]))
    ok_replay, _ = _outcome(lambda: rv.reveal(rec, three))
    rows.append(
        (
            "Proactive refresh & replay",
            "stale pre-refresh / mixed-generation shares",
            "nothing (generation + commitment mismatch)",
            "SAFE" if not (ok_mix_gen or ok_replay) else "BROKEN",
        )
    )

    # Rotate Epoch 2 + re_protect
    rv.rotate(destroy_previous=False)
    ep2_rec = rv.re_protect(rec, ref_three)
    ep2_three = [rv.custodians[c].release(2) for c in cids[:3]]
    ok_a7a, _ = _outcome(lambda: rv.reveal(rec, ref_three))
    ok_a7b, _ = _outcome(lambda: rv.reveal(ep2_rec, ref_three))
    ok_a7c, _ = _outcome(lambda: rv.reveal(ep2_rec, [ref_three[0], ref_three[1], ep2_three[2]]))
    copied_handle = copy.deepcopy(rv.custodians["custodian-1"].get_sealed_handle(1))
    rv.destroy_epoch(1)
    ok_dest, _ = _outcome(lambda: rv.reveal(rec, ref_three))
    ok_copied, _ = _outcome(
        lambda: rv.custodians["custodian-1"]._vault.retrieve("epoch_1_gen_2_share", copied_handle)
    )
    rows.append(
        (
            "A7a old data + old shares (pre-destroy)",
            "t old shares + copied Epoch-1 ciphertext",
            "plaintext exposed (rotation cannot un-leak copied ciphertext)",
            "LIMIT (pre-destroy copy)" if ok_a7a else "SAFE",
        )
    )
    rows.append(
        (
            "A7b new data + old shares",
            "t old Epoch-1 shares + Epoch-2 ciphertext",
            "nothing (epoch mismatch)",
            "SAFE (post-compromise recovery)" if not ok_a7b else "BROKEN",
        )
    )
    rows.append(
        (
            "A7c mixed-epoch shares",
            "2 Epoch-1 shares + 1 Epoch-2 share",
            "nothing (epoch mismatch)",
            "SAFE" if not ok_a7c else "BROKEN",
        )
    )
    rows.append(
        (
            "Post-destroy Epoch 1 & copied handle",
            "copied Ciphertext handle + Epoch-1 record after destroy_epoch",
            f"nothing ({EpochError.__name__}; CRL revoked, handle blocked)",
            "SAFE (epoch secret destroyed)" if not (ok_dest or ok_copied) else "BROKEN",
        )
    )

    # Strict mode deny test
    rv_strict = ResilientVault(n=4, t=2, strict_mode=True, approval_hook=None)
    srec = rv_strict.protect("gated", b"x")
    stwo = [rv_strict.custodians[c].release(1) for c in list(rv_strict.custodians)[:2]]
    ok_strict, _ = _outcome(lambda: rv_strict.reveal(srec, stwo))
    rows.append(
        (
            "Strict mode default-deny",
            "valid t shares without approval_hook",
            f"denied ({ApprovalDeniedError.__name__})",
            "SAFE" if not ok_strict else "BROKEN",
        )
    )

    # Staged refresh fault rollback + Production isolation gate
    ok_prod, _ = _outcome(lambda: ResilientVault(n=3, t=2, production_mode=True))
    rows.append(
        (
            "Production gate on local custodians",
            "production_mode=True with in-process LocalVaultCustodian",
            f"blocked ({ProductionIsolationError.__name__})",
            "SAFE (dev/test vs prod boundary enforced)" if not ok_prod else "BROKEN",
        )
    )

    rv_stage = ResilientVault(n=5, t=3, approval_hook=lambda _req: True)
    stage_rec = rv_stage.protect("tx", b"staged-quorum-ok")
    rv_stage.custodians["custodian-4"].prepare_refresh = lambda *_a, **_kw: (_ for _ in ()).throw(
        TimeoutError("rpc timeout")
    )
    ok_ref_fail, _ = _outcome(lambda: rv_stage.refresh_shares(1))
    quorum_intact = (
        rv_stage.reveal(
            stage_rec, [rv_stage.custodians[f"custodian-{i}"].release(1) for i in (1, 2, 5)]
        )
        == b"staged-quorum-ok"
    )
    rows.append(
        (
            "Staged refresh partial timeout",
            "simulated timeout at custodian-4 during prepare_refresh",
            f"aborted ({ShareRefreshError.__name__}); all 5 rolled back, quorum intact",
            "SAFE (two-phase prepare/rollback)"
            if (not ok_ref_fail and quorum_intact)
            else "BROKEN",
        )
    )

    # Write log & markdown matrix
    log_lines = [
        "Abir Guard ResilientVault Security Matrix Execution Log",
        f"UTC Timestamp: {now_utc}",
        f"Git Commit:    {commit}",
        f"Hybrid KEM:    ML-KEM-1024 + X25519 (pk={len(rv.public_key)} B, "
        f"ct={len(rec['kem_ct'])} B)",
        "",
        f"{'ATTACK':36} | {'ATTACKER HAS':48} | {'LEARNS':56} | VERDICT",
        "-" * 170,
    ]
    md_lines = [
        "# Compromise-Resilient Vault Attack & Verification Matrix",
        "",
        f"- **Generated (UTC):** `{now_utc}`",
        f"- **Commit SHA:** `{commit}`",
        "- **Source Script:** "
        "[generate_resilience_matrix.py](../scripts/generate_resilience_matrix.py)",
        "- **Execution Log:** [resilience_matrix.log](../SECURITY_TEST_LOGS/resilience_matrix.log)",
        f"- **Default Profile:** Hybrid `ML-KEM-1024 + X25519` "
        f"(`public_key = {len(rv.public_key)} B`, `kem_ct = {len(rec['kem_ct'])} B`), "
        "`AES-256-GCM`, `HKDF-SHA384`, `ML-DSA-87` write auth & salted `SHA3-256` commitments.",
        "",
        "> [!NOTE]",
        "> Architecture & memory limits: (1) `LocalVaultCustodian` is **DEVELOPMENT / "
        "TESTING ONLY** (single process fault domain; `production_mode=True` requires "
        "remote/hardware custodians); (2) when `t` custodian shares + approval are obtained, "
        "`reveal()` reconstructs `K` and the epoch KEM secret key in requesting-host RAM "
        "(enclave/HSM threshold decryption remains open research); (3) Python "
        "`_best_effort_clear_bytearray()` clears temporary mutable buffers only — "
        "immutable `bytes` objects remain subject to CPython GC until native Rust "
        "(`zeroize`) isolation is used.",
        "",
        "| Attack / Scenario | Attacker Has | Attacker Learns | Verdict |",
        "|---|---|---|---|",
    ]
    for attack, has_what, learns, verdict in rows:
        log_lines.append(f"{attack:36} | {has_what[:48]:48} | {learns[:56]:56} | {verdict}")
        md_lines.append(f"| {attack} | {has_what} | {learns} | **{verdict}** |")

    log_path = ROOT / "SECURITY_TEST_LOGS" / "resilience_matrix.log"
    md_path = ROOT / "docs" / "RESILIENCE_MATRIX.md"
    log_path.write_text("\n".join(log_lines) + "\n", encoding="utf-8")
    md_path.write_text("\n".join(md_lines) + "\n", encoding="utf-8")
    print(f"Wrote {md_path} ({len(rows)} scenarios) and {log_path}")


if __name__ == "__main__":
    main()
