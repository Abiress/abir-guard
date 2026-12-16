"""Red-team and adversarial tests for abir_guard.resilient_vault (Part H2)."""

from __future__ import annotations

import secrets
from typing import Any, Dict

import pytest

from abir_guard import Vault
from abir_guard.multi_agent_key_sharing import (
    PRIME,
    AgentShare,
    MultiAgentKeySharing,
    QuorumPolicy,
)
from abir_guard.pqc_signatures import PqcSigner
from abir_guard.resilient_vault import (
    ApprovalDeniedError,
    CustodianRelease,
    EpochDestructionError,
    EpochError,
    ProductionIsolationError,
    RecordAuthenticationError,
    RemoteServiceCustodian,
    ResilientVault,
    RevealRateLimitError,
    RevealRequest,
    ShareRefreshError,
    ShareVerificationError,
    _compute_share_commitment,
)

ALLOW_ALL = lambda _req: True  # noqa: E731


def _collect_releases(rv: ResilientVault, count: int, epoch: int | None = None):
    ep = rv.current_epoch if epoch is None else epoch
    cids = list(rv.custodians.keys())[:count]
    return [rv.custodians[cid].release(ep) for cid in cids]


def test_no_ground_truth_master_key_stored_in_vault() -> None:
    rv = ResilientVault(n=5, t=3, approval_hook=ALLOW_ALL)
    assert not hasattr(rv, "_K_for_demo_truth")
    assert all("_K" not in k for k in rv.__dict__)
    assert len(rv.public_key) == 1568 + 32  # ML-KEM-1024 + X25519


def test_configurable_mlkem_768_profile_and_empty_secret_handling() -> None:
    rv = ResilientVault(n=4, t=2, kem_level=768, approval_hook=ALLOW_ALL)
    assert len(rv.public_key) == 1184 + 32  # ML-KEM-768 + X25519

    # Empty plaintext round-trips via AES-GCM tag authentication; empty Shamir split rejected.
    rec_empty = rv.protect("empty-payload", b"")
    assert rv.reveal(rec_empty, _collect_releases(rv, 2)) == b""
    with pytest.raises(ValueError, match="secret cannot be empty"):
        MultiAgentKeySharing(QuorumPolicy(2, 4)).split(b"", ["a", "b", "c", "d"])


def test_a1_a2_outsider_and_storage_theft_fail_closed() -> None:
    rv = ResilientVault(n=5, t=3, approval_hook=ALLOW_ALL)
    secret = b"customer-master-api-key: sk-live-0xDEADBEEF"
    rec = rv.protect("payments", secret)

    # A1: outsider with public_key, ciphertext, sealed_sk, random/forged AgentShares
    fake_shares = [AgentShare(f"custodian-{i}", i, secrets.randbelow(PRIME)) for i in (1, 2, 3)]
    with pytest.raises(ShareVerificationError):
        rv.reveal(rec, fake_shares)

    # A2: storage theft of sealed share blobs without custodian vault keys
    sealed_blob = rv.custodians["custodian-1"].get_sealed_handle(rv.current_epoch)
    attacker_vault = Vault(use_pq=True, require_pq=True)
    with pytest.raises(Exception):
        attacker_vault.retrieve("epoch_1_share", sealed_blob)


def test_a3_t_minus_1_shares_leak_no_key_and_reject_reveal() -> None:
    rv = ResilientVault(n=5, t=3, approval_hook=ALLOW_ALL)
    rec = rv.protect("payments", b"top-secret")
    held = _collect_releases(rv, 2)

    # A3: verify t-1 releases cannot reveal the record
    with pytest.raises(ShareVerificationError, match="Insufficient quorum"):
        rv.reveal(rec, held)

    # Information-theoretic consistency: 250 random candidate 256-bit keys all fit
    # a unique degree-(t-1) polynomial through (0, candidate_K) + held 2 shares.
    pts_base = [(r.share.x, r.share.y) for r in held]

    def consistent_with_held(candidate_k: int) -> bool:
        pts = [(0, candidate_k)] + pts_base

        def eval_poly(xq: int) -> int:
            tot = 0
            for i, (xi, yi) in enumerate(pts):
                num = den = 1
                for j, (xj, _) in enumerate(pts):
                    if i != j:
                        num = (num * (xq - xj)) % PRIME
                        den = (den * (xi - xj)) % PRIME
                tot = (tot + yi * num * pow(den, PRIME - 2, PRIME)) % PRIME
            return tot

        return all(eval_poly(x) == y for x, y in pts_base) and eval_poly(0) == candidate_k

    candidates = [int.from_bytes(secrets.token_bytes(32), "big") for _ in range(250)]
    assert sum(consistent_with_held(c) for c in candidates) == 250

    # A3b: sealed_sk AEAD blob acts as computationally bounded oracle (256-bit key space)
    nonce, blob, aad = rv.get_sealed_sk_handle()
    assert len(nonce) == 12 and len(blob) > 16 and b"epoch=" in aad


def test_a4_threshold_compromised_reveals_and_a5_identifies_corrupt_custodian() -> None:
    rv = ResilientVault(n=5, t=3, approval_hook=ALLOW_ALL)
    secret = b"quorum-bound-secret-data"
    rec = rv.protect("payments", secret)

    # A4: legitimate t=3 releases reveal plaintext
    good_three = _collect_releases(rv, 3)
    assert rv.reveal(rec, good_three) == secret

    # A5: custodian-3 tampers with y (or submits fake share) -> culprit explicitly named
    rel_c1, rel_c2, rel_c3 = good_three
    corrupt_release = CustodianRelease(
        share=AgentShare(rel_c3.share.agent_id, rel_c3.share.x, (rel_c3.share.y + 1) % PRIME),
        salt=rel_c3.salt,
        epoch=rel_c3.epoch,
        refresh_gen=rel_c3.refresh_gen,
        custodian_signature=rel_c3.custodian_signature,
        custodian_verify_pk=rel_c3.custodian_verify_pk,
    )
    with pytest.raises(ShareVerificationError) as exc_info:
        rv.reveal(rec, [rel_c1, rel_c2, corrupt_release])
    assert exc_info.value.culprits == ["custodian-3"]

    # Also test commitment calculation verifies honest share vs modified salt
    c_good = _compute_share_commitment(rel_c3.epoch, rel_c3.refresh_gen, rel_c3.share, rel_c3.salt)
    c_bad_salt = _compute_share_commitment(
        rel_c3.epoch, rel_c3.refresh_gen, rel_c3.share, secrets.token_bytes(32)
    )
    assert c_good != c_bad_salt


def test_a6_ciphertext_aad_tamper_and_public_key_record_forgery_rejected() -> None:
    rv = ResilientVault(n=5, t=3, approval_hook=ALLOW_ALL)
    rec = rv.protect("payments", b"authentic-record")
    three = _collect_releases(rv, 3)

    # A6a: Ciphertext bit flip
    tampered_ct = dict(rec)
    tampered_ct["ct"] = bytes([rec["ct"][0] ^ 1]) + rec["ct"][1:]
    with pytest.raises(RecordAuthenticationError):
        rv.reveal(tampered_ct, three)

    # A6b: Record name (AAD) rename
    renamed = dict(rec)
    renamed["name"] = "admin"
    with pytest.raises(RecordAuthenticationError):
        rv.reveal(renamed, three)

    # A6c: Record version mutation / missing / unknown rejected cleanly
    for bad_v in (2, 0, "1", True, None):
        mutated_v = dict(rec)
        if bad_v is None:
            mutated_v.pop("v", None)
        else:
            mutated_v["v"] = bad_v
        with pytest.raises(RecordAuthenticationError):
            rv.reveal(mutated_v, three)

    # Forgery with only public_key: encrypts under rv.public_key + rogue ML-DSA writer key
    kem_ct, _ss = rv.kem.encapsulate(rv.public_key)
    rogue_signer = PqcSigner("ML-DSA-87")
    rogue_pk, rogue_sk = rogue_signer.generate_keypair()
    forged = {
        "v": 1,
        "epoch": rv.current_epoch,
        "kem_level": rv.kem_level,
        "name": "forged",
        "writer_id": "primary-writer",
        "writer_pk": rogue_pk,
        "kem_ct": kem_ct,
        "nonce": secrets.token_bytes(12),
        "ct": secrets.token_bytes(32),
        "signature": rogue_signer.sign(b"forged", rogue_sk),
    }
    with pytest.raises(RecordAuthenticationError):
        rv.reveal(forged, three)


def test_a7_rotation_reprotect_and_proactive_share_refresh() -> None:
    rv = ResilientVault(n=5, t=3, approval_hook=ALLOW_ALL)
    secret = b"rotate-and-refresh-secret"
    old_rec = rv.protect("payments", secret)
    old_three = _collect_releases(rv, 3, epoch=1)

    # Proactive share refresh within Epoch 1: same secret K, old+new cannot mix, old replayed fails
    new_gen = rv.refresh_shares(epoch=1)
    assert new_gen == 2
    refreshed_three = _collect_releases(rv, 3, epoch=1)
    assert rv.reveal(old_rec, refreshed_three) == secret

    # Mix 2 pre-refresh + 1 post-refresh share -> rejected
    with pytest.raises(ShareVerificationError, match="Refresh generation mismatch"):
        rv.reveal(old_rec, [old_three[0], old_three[1], refreshed_three[2]])

    # Replay all 3 pre-refresh shares -> rejected
    with pytest.raises(ShareVerificationError, match="Refresh generation mismatch"):
        rv.reveal(old_rec, old_three)

    # Rotate to Epoch 2 without destroying Epoch 1 yet; re-protect under Epoch 2
    ep2 = rv.rotate(destroy_previous=False)
    assert ep2 == 2
    new_rec = rv.re_protect(old_rec, refreshed_three)
    assert new_rec["epoch"] == 2
    ep2_three = _collect_releases(rv, 3, epoch=2)
    assert rv.reveal(new_rec, ep2_three) == secret

    # A7b: old Epoch 1 shares fail against new Epoch 2 record
    with pytest.raises(ShareVerificationError, match="Epoch mismatch"):
        rv.reveal(new_rec, refreshed_three)

    # A7c: mixed-epoch shares (2 Epoch 1 + 1 Epoch 2) fail
    with pytest.raises(ShareVerificationError, match="Epoch mismatch"):
        rv.reveal(new_rec, [refreshed_three[0], refreshed_three[1], ep2_three[2]])

    # A7a: before destroy_epoch, old stolen Epoch 1 shares + old ciphertext still decrypt
    assert rv.reveal(old_rec, refreshed_three) == secret

    # Destroy Epoch 1 material -> future retrieval via vault/custodians blocked
    rv.destroy_epoch(1)
    with pytest.raises(EpochError, match="destroyed"):
        rv.reveal(old_rec, refreshed_three)
    with pytest.raises(EpochError):
        rv.custodians["custodian-1"].release(1)


def test_replay_duplicate_x_wrong_threshold_approval_and_rate_limit() -> None:
    with pytest.raises(ValueError, match="n >= t >= 2"):
        ResilientVault(n=3, t=1)
    with pytest.raises(ValueError, match="n >= t >= 2"):
        ResilientVault(n=2, t=3)

    # Strict mode denies when no approval_hook is configured
    strict_rv = ResilientVault(n=4, t=2, strict_mode=True, approval_hook=None)
    rec = strict_rv.protect("item", b"val")
    two = _collect_releases(strict_rv, 2)
    with pytest.raises(ApprovalDeniedError, match="strict_mode"):
        strict_rv.reveal(rec, two)

    # Approval hook rejection vs acceptance + rate limit enforcement
    decisions: list[RevealRequest] = []

    def gated_hook(req: RevealRequest) -> bool:
        decisions.append(req)
        return req.approval_context.get("ticket") == "CHG-42"

    limited_rv = ResilientVault(
        n=4, t=2, approval_hook=gated_hook, strict_mode=True, max_reveals_per_minute=2
    )
    lrec = limited_rv.protect("item", b"secret-bytes")
    ltwo = _collect_releases(limited_rv, 2)

    # Duplicate share replay (custodian-1 submitted twice + custodian-2) -> rejected
    check_rv = ResilientVault(n=4, t=2, approval_hook=gated_hook, strict_mode=True)
    crec = check_rv.protect("item", b"secret-bytes")
    ctwo = _collect_releases(check_rv, 2)
    with pytest.raises(ShareVerificationError, match="Duplicate custodian submission"):
        check_rv.reveal(crec, [ctwo[0], ctwo[0], ctwo[1]], approval_context={"ticket": "CHG-42"})

    # Duplicate x-coordinates across distinct agent IDs -> rejected
    dup_x = CustodianRelease(
        share=AgentShare("custodian-3", x=1, y=ctwo[1].share.y),
        salt=ctwo[1].salt,
        epoch=ctwo[1].epoch,
        refresh_gen=ctwo[1].refresh_gen,
    )
    with pytest.raises(ShareVerificationError, match="duplicate x-coordinate"):
        check_rv.reveal(crec, [ctwo[0], dup_x], approval_context={"ticket": "CHG-42"})

    # Rate limit allows first 2 attempts, blocks 3rd (check rate limit BEFORE heavy crypto)
    assert limited_rv.reveal(lrec, ltwo, approval_context={"ticket": "CHG-42"}) == b"secret-bytes"
    with pytest.raises(ApprovalDeniedError):
        limited_rv.reveal(lrec, ltwo, approval_context={"ticket": "BAD"})
    with pytest.raises(RevealRateLimitError, match="rate limit exceeded"):
        limited_rv.reveal(lrec, ltwo, approval_context={"ticket": "CHG-42"})
    assert limited_rv.audit.verify_integrity()


def test_remote_service_custodian_adapter() -> None:
    remote_store: Dict[tuple[str, int], str] = {}

    def t_seal(cid: str, epoch: int, payload_b64: str) -> Dict[str, Any]:
        remote_store[(cid, epoch)] = payload_b64
        return {"cid": cid, "epoch": epoch}

    def t_release(cid: str, epoch: int) -> Dict[str, Any]:
        return {"payload_b64": remote_store[(cid, epoch)]}

    def t_destroy(cid: str, epoch: int) -> None:
        remote_store.pop((cid, epoch), None)

    rv = ResilientVault(
        n=3,
        t=2,
        custodian_factory=lambda cid: RemoteServiceCustodian(cid, t_seal, t_release, t_destroy),
        approval_hook=ALLOW_ALL,
    )
    rec = rv.protect("remote-cfg", b"service-secret")
    assert rv.reveal(rec, _collect_releases(rv, 2)) == b"service-secret"
    rv.refresh_shares(1)
    assert rv.reveal(rec, _collect_releases(rv, 2)) == b"service-secret"
    rv.destroy_epoch(1)
    assert not remote_store


def test_resilient_vault_fails_closed_without_pq_library(monkeypatch: pytest.MonkeyPatch) -> None:
    import abir_guard.ml_kem as ml_kem_mod
    from abir_guard.ml_kem import SecurityException

    monkeypatch.setattr(ml_kem_mod, "_load_pqcrypto_kem", lambda *_a, **_kw: None)
    orig_import = __import__

    def _no_oqs(name: str, *args: Any, **kwargs: Any) -> Any:
        if name == "liboqs" or name.startswith("pqcrypto"):
            raise ImportError(f"blocked for fail-closed test: {name}")
        return orig_import(name, *args, **kwargs)

    monkeypatch.setattr("builtins.__import__", _no_oqs)
    with pytest.raises(SecurityException):
        ResilientVault(n=3, t=2, approval_hook=ALLOW_ALL)


def test_production_isolation_gate_blocks_in_process_local_custodians(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rv_dev = ResilientVault(n=3, t=2, production_mode=False, approval_hook=ALLOW_ALL)
    assert rv_dev.custody_classification == "DEVELOPMENT_IN_PROCESS"

    with pytest.raises(ProductionIsolationError, match="in-process"):
        ResilientVault(n=3, t=2, production_mode=True, approval_hook=ALLOW_ALL)

    monkeypatch.setenv("ABIR_GUARD_ENV", "production")
    with pytest.raises(ProductionIsolationError, match="in-process"):
        ResilientVault(n=3, t=2, approval_hook=ALLOW_ALL)

    # RemoteServiceCustodian passes production_mode=True cleanly
    store: Dict[tuple[str, int], str] = {}
    rv_prod = ResilientVault(
        n=3,
        t=2,
        production_mode=True,
        custodian_factory=lambda cid: RemoteServiceCustodian(
            cid,
            lambda c, ep, p: store.__setitem__((c, ep), p) or {"c": c, "ep": ep},
            lambda c, ep: {"payload_b64": store[(c, ep)]},
            lambda c, ep: store.pop((c, ep), None),
        ),
        approval_hook=ALLOW_ALL,
    )
    assert rv_prod.custody_classification == "REMOTE_ISOLATED"


def test_staged_refresh_failure_injection_at_every_custodian_position_and_retry() -> None:
    for fail_pos in range(5):
        rv = ResilientVault(n=5, t=3, approval_hook=ALLOW_ALL)
        rec = rv.protect("staged", b"quorum-must-survive")
        target_cid = f"custodian-{fail_pos + 1}"
        orig_prepare = rv.custodians[target_cid].prepare_refresh

        def _failing_prepare(*args: Any, _orig=orig_prepare, **kwargs: Any) -> str:
            raise TimeoutError("simulated custodian RPC timeout")

        rv.custodians[target_cid].prepare_refresh = _failing_prepare  # type: ignore[method-assign]
        with pytest.raises(ShareRefreshError) as exc_info:
            rv.refresh_shares(1)
        assert exc_info.value.stage == "prepare"
        assert target_cid in exc_info.value.failed_custodians
        assert rv.refresh_generation == 1

        # All 5 custodians rolled back cleanly; any 3 still reveal secret!
        assert rv.reveal(rec, _collect_releases(rv, 3, epoch=1)) == b"quorum-must-survive"
        assert rv.reveal(rec, [rv.custodians[c].release(1) for c in list(rv.custodians)[2:]]) == (
            b"quorum-must-survive"
        )

        # Retry after transient fault clears succeeds cleanly to gen 2
        rv.custodians[target_cid].prepare_refresh = orig_prepare  # type: ignore[method-assign]
        assert rv.refresh_shares(1) == 2
        assert rv.reveal(rec, _collect_releases(rv, 3, epoch=1)) == b"quorum-must-survive"


def test_partial_commit_failure_and_process_restart_recovery(tmp_path) -> None:
    remote_store: Dict[tuple[str, int], str] = {}
    commit_fail = {"custodian-4": True}

    def mk_cust(cid: str) -> RemoteServiceCustodian:
        def t_prepare(c: str, ep: int, gen: int, payload: str) -> None:
            remote_store[(c, ep * 1_000_000 + gen)] = payload

        def t_commit(c: str, ep: int, gen: int) -> None:
            if commit_fail.get(c):
                raise RuntimeError("partial commit crash / network partition")
            staged = remote_store.pop((c, ep * 1_000_000 + gen), None)
            if staged is not None:
                remote_store[(c, ep)] = staged

        def t_rollback(c: str, ep: int, gen: int) -> None:
            remote_store.pop((c, ep * 1_000_000 + gen), None)

        return RemoteServiceCustodian(
            cid,
            lambda c, ep, p: remote_store.__setitem__((c, ep), p) or {"c": c, "ep": ep},
            lambda c, ep: {"payload_b64": remote_store[(c, ep)]},
            lambda c, ep: remote_store.pop((c, ep), None),
            transport_prepare=t_prepare,
            transport_commit=t_commit,
            transport_rollback=t_rollback,
        )

    state_file = tmp_path / "coord_state.json"
    rv = ResilientVault(
        n=5,
        t=3,
        production_mode=True,
        custodian_factory=mk_cust,
        approval_hook=ALLOW_ALL,
        state_path=state_file,
    )
    rec = rv.protect("restart-key", b"persist-across-restart")

    # Fault triggers mid-commit: custodians 1..3 already committed gen 2, 4 failed, 5 uncommitted
    with pytest.raises(ShareRefreshError) as exc_info:
        rv.refresh_shares(1)
    assert exc_info.value.stage == "commit"
    assert exc_info.value.recoverable is True

    # Simulate full process restart from persisted coordinator state + clear transient fault
    commit_fail["custodian-4"] = False
    restarted = ResilientVault.from_coordinator_state(
        state_file, custodian_factory=mk_cust, approval_hook=ALLOW_ALL, production_mode=True
    )
    assert restarted.refresh_generation == 1  # Not flipped until all commits confirmed
    assert restarted.resume_pending_refresh() == 2
    assert restarted.refresh_generation == 2

    # All 5 custodians now cleanly serve gen 2
    last_three = [restarted.custodians[f"custodian-{i}"].release(1) for i in (3, 4, 5)]
    assert restarted.reveal(rec, last_three) == b"persist-across-restart"


def test_destruction_blocks_copied_handles_and_propagates_revocation_errors() -> None:
    import copy

    rv = ResilientVault(n=5, t=3, approval_hook=ALLOW_ALL)
    rec = rv.protect("destroy-test", b"sensitive-epoch-payload")

    # Attacker copies encrypted custodian handle BEFORE destroy_epoch(1)
    cust1 = rv.custodians["custodian-1"]
    copied_handle = copy.deepcopy(cust1.get_sealed_handle(1))
    copied_sealed_sk = rv.get_sealed_sk_handle(1)
    assert len(copied_sealed_sk[1]) > 16

    # Destroy cleanly -> CRL revoked + slot deleted + copied handle un-decryptable
    rv.destroy_epoch(1)
    assert cust1._vault._crl.is_revoked("epoch_1_gen_1_share")
    with pytest.raises(ValueError, match="revoked"):
        cust1._vault.retrieve("epoch_1_gen_1_share", copied_handle)
    with pytest.raises(EpochError):
        rv.reveal(rec, [])

    # Simulated revocation failure must NEVER report destruction success
    rv2 = ResilientVault(n=4, t=2, approval_hook=ALLOW_ALL)

    def _broken_revoke(*_a: Any, **_kw: Any) -> None:
        raise OSError("HSM zeroize/revoke I/O error")

    rv2.custodians["custodian-2"]._vault.revoke_key = _broken_revoke  # type: ignore[method-assign]
    with pytest.raises(EpochDestructionError) as exc_info:
        rv2.destroy_epoch(1)
    assert "custodian-2" in exc_info.value.failed_custodians
    assert rv2.audit.get_entries()[-1]["ok"] is False


def test_rollback_custodians_logs_failure_instead_of_silent_pass() -> None:
    rv = ResilientVault(n=4, t=2, approval_hook=ALLOW_ALL)
    rv.protect("rb-test", b"secret")

    def _broken_rollback(_epoch: int, _gen: int) -> None:
        raise RuntimeError("custodian rollback timeout")

    rv.custodians["custodian-1"].rollback_refresh = _broken_rollback  # type: ignore[method-assign]
    failures = rv._rollback_all_custodians(1, 2, list(rv.custodians.keys()))
    assert "custodian-1" in failures
    assert "custodian rollback timeout" in failures["custodian-1"]
    audit_actions = [e["action"] for e in rv.audit.get_entries()]
    assert "refresh_rollback_failed" in audit_actions
