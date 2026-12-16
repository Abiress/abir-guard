"""Tests for v3.5.0 per-message KEM envelopes and Space, NatSatCom, Energy & Critical Domains."""

from __future__ import annotations

import secrets
import time

import pytest

from abir_guard import (
    LMOTS_SHA256_N32_W8,
    LMS_SHA256_M32_H5,
    XMSS_SHA2_5_256,
    XMSS_SHA2_10_256,
    CipherAgilityEngine,
    DerPrivateAggregator,
    Gf256ErasureCodec,
    GooseSvFrame,
    GooseSvFrameGuard,
    HssSigner,
    Iec62351SubstationGuard,
    LmsSignature,
    LmsSigner,
    MerkleOtsSigner,
    MicrogridQuorumGuard,
    NatSatComBeamHandover,
    PqcSigner,
    PqDoubleRatchet,
    SdlsSpaceFrameSeal,
    TelecomCoreNetworkGuard,
    TelecomSuciPq,
    TeslaBroadcastAuth,
    Vault,
    XmssSignature,
    XmssSigner,
)


def test_vault_v35_per_message_ephemeral_kem_and_rotation() -> None:
    for use_pq in (False, True):
        vault = Vault(use_pq=use_pq, require_pq=False)
        vault.generate_keypair("sat-bus")
        ct1 = vault.store("sat-bus", b"telemetry-packet-1")
        ct2 = vault.store("sat-bus", b"telemetry-packet-2")
        assert ct1.kem_ciphertext is not None
        assert ct2.kem_ciphertext is not None
        assert ct1.kem_ciphertext != ct2.kem_ciphertext

        vault._rotate_key("sat-bus")
        ct3 = vault.store("sat-bus", b"telemetry-packet-3")

        assert vault.retrieve("sat-bus", ct1) == b"telemetry-packet-1"
        assert vault.retrieve("sat-bus", ct2) == b"telemetry-packet-2"
        assert vault.retrieve("sat-bus", ct3) == b"telemetry-packet-3"


def test_sdls_space_frame_seal_replay_window_and_aad() -> None:
    secret = secrets.token_bytes(32)
    tx = SdlsSpaceFrameSeal(secret, spi=404, replay_window_size=64)
    rx = SdlsSpaceFrameSeal(secret, spi=404, replay_window_size=64)

    f10 = tx.seal_frame(
        spacecraft_id=101, vcid=3, payload=b"ATTITUDE_NOMINAL", frame_type="TM", sequence=10
    )
    f12 = tx.seal_frame(
        spacecraft_id=101, vcid=3, payload=b"ORBIT_BURN_2", frame_type="TC", sequence=12
    )
    f11 = tx.seal_frame(
        spacecraft_id=101, vcid=3, payload=b"ORBIT_BURN_1", frame_type="TC", sequence=11
    )

    assert rx.unseal_frame(f10) == b"ATTITUDE_NOMINAL"
    assert rx.unseal_frame(f12) == b"ORBIT_BURN_2"
    # Out-of-order frame within sliding window is accepted once
    assert rx.unseal_frame(f11) == b"ORBIT_BURN_1"
    # Replayed frame is rejected
    with pytest.raises(ValueError, match="replay"):
        rx.unseal_frame(f11)

    # Tampered VCID fails AEAD AAD check
    f_bad = tx.seal_frame(spacecraft_id=101, vcid=3, payload=b"CMD", frame_type="TC", sequence=13)
    f_bad.vcid = 9
    with pytest.raises(Exception):
        rx.unseal_frame(f_bad)


def test_natsatcom_beam_handover_ratchet_and_mac() -> None:
    mgr = NatSatComBeamHandover(secrets.token_bytes(32), secrets.token_bytes(32))
    t1, k1 = mgr.issue_handover("ISRO-GSAT-N2", "SPOT-DEL-01", "SPOT-BOM-04", epoch=1)
    t2, k2 = mgr.issue_handover("ISRO-GSAT-N2", "SPOT-BOM-04", "SPOT-BLR-02", epoch=2)
    assert k1 != k2
    assert mgr.derive_beam_key(t1) == k1
    assert mgr.derive_beam_key(t2) == k2

    with pytest.raises(ValueError, match="Non-monotonic"):
        mgr.issue_handover("ISRO-GSAT-N2", "SPOT-BLR-02", "SPOT-DEL-01", epoch=2)

    t1.target_beam = "SPOOF-BEAM"
    with pytest.raises(ValueError, match="Invalid beam handover"):
        mgr.derive_beam_key(t1)


def test_gf256_erasure_codec_recovers_from_burst_drops() -> None:
    codec = Gf256ErasureCodec(data_shards=5, parity_shards=4)
    payload = b"Deep-space Ka-band master session bundle 2026-ABIR-GUARD!"
    shards = codec.encode(payload)
    assert len(shards) == 9

    # Drop 4 data shards — recover solely from 1 data shard + 4 parity shards
    surviving = [shards[2], shards[5], shards[6], shards[7], shards[8]]
    assert codec.decode(surviving) == payload

    with pytest.raises(ValueError, match="at least 5"):
        codec.decode(surviving[:4])


def test_merkle_ots_firmware_signatures() -> None:
    signer = MerkleOtsSigner(height=2)
    for i in range(4):
        fw = f"OBC-FIRMWARE-BUILD-{i}".encode()
        sig = signer.sign(fw)
        assert MerkleOtsSigner.verify(fw, sig, signer.root) is True
        assert MerkleOtsSigner.verify(fw + b"-tampered", sig, signer.root) is False

    with pytest.raises(RuntimeError, match="exhausted"):
        signer.sign(b"overflow")


def test_iec62351_substation_guard_freshness_and_replay() -> None:
    key = secrets.token_bytes(32)
    tx = Iec62351SubstationGuard(key, substation_id="HVDC-NORTH-765KV", max_age_ms=1000)
    rx = Iec62351SubstationGuard(key, substation_id="HVDC-NORTH-765KV", max_age_ms=1000)

    now = int(time.time() * 1000)
    frame = tx.seal_command("PROTECTION_RELAY", b"ISOLATE_BUS_A", timestamp_ms=now)
    assert rx.verify_command(frame, now_ms=now + 150) == b"ISOLATE_BUS_A"

    with pytest.raises(ValueError, match="replay"):
        rx.verify_command(frame, now_ms=now + 160)

    stale = tx.seal_command("SCADA_MASTER", b"TAP_UP", timestamp_ms=now - 5000)
    with pytest.raises(ValueError, match="expired"):
        rx.verify_command(stale, now_ms=now)


def test_der_private_aggregator_exact_total_and_privacy() -> None:
    meters = ["SOLAR-INV-1", "BATTERY-2", "EV-CHARGER-3", "SMART-METER-4"]
    agg = DerPrivateAggregator("FEEDER-WEST-8", secrets.token_bytes(32), meters)
    readings = {"SOLAR-INV-1": 5200, "BATTERY-2": 3100, "EV-CHARGER-3": 7400, "SMART-METER-4": 900}

    reports = [agg.blind_reading(m, v, epoch=42) for m, v in readings.items()]
    for r in reports:
        assert r.blinded_value != readings[r.meter_id]

    assert agg.aggregate(reports, epoch=42) == sum(readings.values())

    reports[1].blinded_value += 10
    with pytest.raises(ValueError, match="Tampered"):
        agg.aggregate(reports, epoch=42)


def test_microgrid_quorum_black_start_dispatch() -> None:
    ops = {
        "dispatch-east": secrets.token_bytes(32),
        "dispatch-west": secrets.token_bytes(32),
        "dispatch-central": secrets.token_bytes(32),
    }
    guard = MicrogridQuorumGuard(threshold=2, operator_keys=ops)

    a1 = guard.sign_approval("dispatch-east", "MG-SUB-1", "BLACK_START", 50_000, epoch=9)
    a2 = guard.sign_approval("dispatch-west", "MG-SUB-1", "BLACK_START", 50_000, epoch=9)

    assert guard.authorize_dispatch("MG-SUB-1", "BLACK_START", 50_000, 9, [a1]) is False
    assert guard.authorize_dispatch("MG-SUB-1", "BLACK_START", 50_000, 9, [a1, a1]) is False
    assert guard.authorize_dispatch("MG-SUB-1", "BLACK_START", 50_000, 9, [a1, a2]) is True

    with pytest.raises(ValueError, match="already executed"):
        guard.authorize_dispatch("MG-SUB-1", "BLACK_START", 50_000, 9, [a1, a2])


def test_pq_double_ratchet_forward_and_out_of_order() -> None:
    root = secrets.token_bytes(32)
    responder = PqDoubleRatchet(root, is_initiator=False)
    initiator = PqDoubleRatchet(root, is_initiator=True, peer_dh_pub=responder.public_key)

    m1 = initiator.encrypt(b"msg-1", b"swm")
    m2 = initiator.encrypt(b"msg-2", b"swm")
    # Deliver m2 before m1 to test out-of-order skipped key retention
    assert responder.decrypt(m2, b"swm") == b"msg-2"
    assert responder.decrypt(m1, b"swm") == b"msg-1"

    # Responder steps DH ratchet back toward initiator
    reply = responder.encrypt(b"ack-from-responder", b"swm")
    assert initiator.decrypt(reply, b"swm") == b"ack-from-responder"


def test_telecom_suci_pq_tesla_and_cipher_agility() -> None:
    suci_mgr = TelecomSuciPq("mcc404.mnc10.3gppnetwork.org", require_pq=False)
    pk, sk = suci_mgr.generate_home_network_keypair()
    token = suci_mgr.conceal_supi("404109876543210", pk)
    assert "404109876543210" not in token.ciphertext
    assert suci_mgr.reveal_supi(token, sk) == "404109876543210"
    assert suci_mgr.derive_slice_key(sk, "NTN", "01-GEO") != suci_mgr.derive_slice_key(
        sk, "URLLC", "01-GEO"
    )

    from abir_guard import TeslaPacket

    tesla = TeslaBroadcastAuth(chain_length=16, disclosure_delay=1, seed=secrets.token_bytes(32))
    p3 = tesla.sign_slot(3, b"UAV-WAYPOINT-28.61N-77.20E")
    p4 = tesla.sign_slot(4, b"UAV-WAYPOINT-NEXT")
    assert p4.disclosed_key is not None
    assert TeslaBroadcastAuth.verify_disclosed_packet(p3, p4.disclosed_key, tesla.anchor) is True
    p3_forged = TeslaPacket(slot=p3.slot, payload=b"SPOOFED", mac=p3.mac)
    assert (
        TeslaBroadcastAuth.verify_disclosed_packet(p3_forged, p4.disclosed_key, tesla.anchor)
        is False
    )

    key = secrets.token_bytes(32)
    for alg in ("AES-256-GCM", "CHACHA20-POLY1305"):
        eng = CipherAgilityEngine(alg)
        env = eng.seal(key, b"constrain-rtu-payload", aad=b"plc-4")
        assert eng.open(key, env, aad=b"plc-4") == b"constrain-rtu-payload"


def test_space_lms_hss_xmss_swap_and_sdls_rekey_revocation(tmp_path) -> None:
    seed = secrets.token_bytes(32)

    # 1. LMS swap: refuses deterministic master_seed without persistence
    with pytest.raises(ValueError, match="persistent state_file"):
        LmsSigner(master_seed=seed)

    # 2. LMS SP 800-208 W8 with atomic state persistence + wire verify + tamper block
    lms_state = tmp_path / "lms_state.json"
    lms = LmsSigner(
        LMS_SHA256_M32_H5,
        LMOTS_SHA256_N32_W8,
        master_seed=seed,
        state_file=lms_state,
    )
    sig0 = lms.sign(b"GEO-SAT-FW-v4.4")
    raw_sig = sig0.to_bytes()
    assert LmsSigner.verify(b"GEO-SAT-FW-v4.4", raw_sig, lms.public_key_bytes) is True
    assert LmsSigner.verify(b"GEO-SAT-FW-TAMPER", raw_sig, lms.public_key_bytes) is False
    parsed = LmsSignature.from_bytes(raw_sig)
    assert parsed.q == 0

    lms_reload = LmsSigner(
        LMS_SHA256_M32_H5,
        LMOTS_SHA256_N32_W8,
        master_seed=seed,
        state_file=lms_state,
    )
    assert lms_reload.sign(b"next-cmd").q == 1

    # 3. HSS 2-level hierarchy rollover across parent leaves (34 sigs on H5/H5)
    hss_state = tmp_path / "hss_state.json"
    hss = HssSigner(master_seed=seed, state_file=hss_state)
    for i in range(34):
        hsig = hss.sign(f"PATCH-{i}".encode())
        assert HssSigner.verify(f"PATCH-{i}".encode(), hsig.to_bytes(), hss.public_key_bytes)
        assert not HssSigner.verify(b"FORGED", hsig.to_bytes(), hss.public_key_bytes)
    assert hss._active_child_idx == 1
    hss_reload = HssSigner(master_seed=seed, state_file=hss_state)
    assert hss_reload.remaining == 1024 - 34

    # 4. XMSS RFC 8391 (official OID 0x00000001 + lightweight profile)
    xmss_state = tmp_path / "xmss_state.json"
    xmss = XmssSigner(XMSS_SHA2_10_256, master_seed=seed, state_file=xmss_state)
    xsig = xmss.sign(b"LONG-LIFE-KEY-ROOT")
    xbytes = xsig.to_bytes()
    assert XmssSignature.from_bytes(xbytes, XMSS_SHA2_10_256).leaf_index == 0
    assert XmssSigner.verify(b"LONG-LIFE-KEY-ROOT", xbytes, xmss.public_key_bytes) is True
    assert XmssSigner.verify(b"WRONG", xbytes, xmss.public_key_bytes) is False
    xmss_fast = XmssSigner(XMSS_SHA2_5_256, master_seed=seed, state_file=tmp_path / "xf.json")
    assert XmssSigner.verify(b"beacon", xmss_fast.sign(b"beacon"), xmss_fast.public_key_bytes)

    # 5. SDLS SHA-384 rekey + NatSatCom beam/satellite revocation
    sdls = SdlsSpaceFrameSeal(secrets.token_bytes(32), spi=1, kdf_hash="sha384")
    f_old = sdls.seal_frame(1, 0, b"PRE-REKEY")
    assert sdls.rekey(secrets.token_bytes(32)) == 2
    with pytest.raises(ValueError, match="SPI mismatch"):
        sdls.unseal_frame(f_old)

    bh = NatSatComBeamHandover(secrets.token_bytes(32), secrets.token_bytes(32), kdf_hash="sha384")
    t_ok, _ = bh.issue_handover("SAT-9", "B1", "B2", epoch=1)
    bh.revoke_beam("B2")
    with pytest.raises(ValueError, match="revoked"):
        bh.derive_beam_key(t_ok)
    bh.revoke_satellite("SAT-10")
    with pytest.raises(ValueError, match="revoked"):
        bh.issue_handover("SAT-10", "B3", "B4", epoch=1)


def test_energy_goose_sv_pqc_quorum_and_substation_rekey_reflection() -> None:
    # 1. IEC 62351-6 GOOSE/SV strict (st_num, sq_num) ordering + simulation block
    now = int(time.time() * 1000)
    goose_tx = GooseSvFrameGuard(b"g" * 32, "SUB01/LLN0$GO$gcb01", app_id=0x0001, max_age_ms=1000)
    goose_rx = GooseSvFrameGuard(b"g" * 32, "SUB01/LLN0$GO$gcb01", app_id=0x0001, max_age_ms=1000)
    with pytest.raises(ValueError, match="simulation"):
        goose_tx.authenticate_frame(1, 0, b"TEST", timestamp_ms=now, simulation=True)

    g1 = goose_tx.authenticate_frame(1, 0, b"STATUS_OK", timestamp_ms=now)
    g2 = goose_tx.authenticate_frame(1, 1, b"HEARTBEAT", timestamp_ms=now + 10)
    g3 = goose_tx.authenticate_frame(2, 0, b"TRIP_FAULT", timestamp_ms=now + 20)
    assert goose_rx.verify_frame(g1, now_ms=now + 5) == b"STATUS_OK"
    assert goose_rx.verify_frame(g2, now_ms=now + 15) == b"HEARTBEAT"
    assert goose_rx.verify_frame(g3, now_ms=now + 25) == b"TRIP_FAULT"
    with pytest.raises(ValueError, match="replay"):
        goose_rx.verify_frame(g2, now_ms=now + 30)

    # 1b. GOOSE session key rotation + tuple reset + non-bool simulation rejection
    new_goose_secret = secrets.token_bytes(32)
    assert goose_tx.rotate_session_key(new_goose_secret) == 2
    assert goose_rx.rotate_session_key(new_goose_secret) == 2
    with pytest.raises(ValueError, match="key_epoch mismatch"):
        goose_rx.verify_frame(g3, now_ms=now + 35)
    g_ep2 = goose_tx.authenticate_frame(1, 0, b"REKEY_OK", timestamp_ms=now + 40)
    assert goose_rx.verify_frame(g_ep2, now_ms=now + 45) == b"REKEY_OK"
    bad_sim_frame = GooseSvFrame(
        gocb_ref="SUB01/LLN0$GO$gcb01",
        app_id=0x0001,
        st_num=2,
        sq_num=0,
        timestamp_ms=now + 50,
        simulation="false",  # type: ignore[arg-type]
        key_epoch=2,
        payload_b64=g_ep2.payload_b64,
        mac_hex=g_ep2.mac_hex,
    )
    with pytest.raises(ValueError, match="simulation flag type"):
        goose_rx.verify_frame(bad_sim_frame, now_ms=now + 55)

    # 2. Directional reflection guard + AES-256-GCM + SHA-384 + key_epoch rotation
    sec = secrets.token_bytes(32)
    master = Iec62351SubstationGuard(
        sec,
        "SUB-HVDC",
        max_age_ms=1000,
        cipher="AES-256-GCM",
        kdf_hash="sha384",
        tx_direction="MASTER_TO_RELAY",
        rx_direction="RELAY_TO_MASTER",
    )
    relay = Iec62351SubstationGuard(
        sec,
        "SUB-HVDC",
        max_age_ms=1000,
        cipher="AES-256-GCM",
        kdf_hash="sha384",
        tx_direction="RELAY_TO_MASTER",
        rx_direction="MASTER_TO_RELAY",
    )
    cmd = master.seal_command("SCADA_MASTER", b"CLOSE_LINE_2", timestamp_ms=now)
    with pytest.raises(ValueError, match="Reflection"):
        master.verify_command(cmd, now_ms=now + 10)
    assert relay.verify_command(cmd, now_ms=now + 10) == b"CLOSE_LINE_2"
    assert master.rotate_session_key(secrets.token_bytes(32)) == 2
    cmd_ep2 = master.seal_command("SCADA_MASTER", b"NEW_KEY", timestamp_ms=now + 20)
    with pytest.raises(ValueError, match="key_epoch"):
        relay.verify_command(cmd_ep2, now_ms=now + 25)

    # 3. Asymmetric operator quorum consensus (ML-DSA-87 when pqcrypto is installed)
    pytest.importorskip("pqcrypto")
    signer = PqcSigner("ML-DSA-87")
    pk1, sk1 = signer.generate_keypair()
    pk2, sk2 = signer.generate_keypair()
    pk3, _sk3 = signer.generate_keypair()
    q_pq = MicrogridQuorumGuard(
        threshold=2,
        operator_public_keys={"grid-north": pk1, "grid-south": pk2, "grid-west": pk3},
    )
    ap1 = q_pq.sign_approval(
        "grid-north", "HVDC-B", "ISLAND", 50_000, epoch=10, operator_secret_key=sk1
    )
    ap2 = q_pq.sign_approval(
        "grid-south", "HVDC-B", "ISLAND", 50_000, epoch=10, operator_secret_key=sk2
    )
    assert q_pq.authorize_dispatch("HVDC-B", "ISLAND", 50_000, 10, [ap1]) is False
    assert q_pq.authorize_dispatch("HVDC-B", "ISLAND", 50_000, 10, [ap1, ap2]) is True
    with pytest.raises(ValueError, match="stale"):
        q_pq.authorize_dispatch("HVDC-B", "ISLAND", 50_000, 9, [ap1, ap2])


def test_telecom_core_key_hierarchy_sqn_n32_and_ratchet() -> None:
    # Core Network Key Hierarchy SN binding, SQN freshness, N32-f, and PQ double-ratchet step
    k_ausf = secrets.token_bytes(32)
    h1 = TelecomCoreNetworkGuard.derive_core_keys(
        k_ausf, "5G:mnc010.mcc404.3gppnetwork.org", "sub-hash-1"
    )
    h2 = TelecomCoreNetworkGuard.derive_core_keys(
        k_ausf, "5G:mnc099.mcc310.3gppnetwork.org", "sub-hash-1"
    )
    assert h1.k_seaf != h2.k_seaf and h1.k_amf != h2.k_amf and h1.k_gnb != h2.k_gnb

    home_core = TelecomCoreNetworkGuard("mcc404.mnc10.3gppnetwork.org")
    home_core.verify_and_advance_sqn("imsi-1", 42)
    with pytest.raises(ValueError, match="replay"):
        home_core.verify_and_advance_sqn("imsi-1", 42)

    visited_core = TelecomCoreNetworkGuard("mcc310.mnc410.3gppnetwork.org")
    roam_sec = secrets.token_bytes(32)
    env = visited_core.seal_n32_payload(roam_sec, "mcc404.mnc10.3gppnetwork.org", b"SEPP-AUTH")
    assert home_core.open_n32_payload(roam_sec, env) == b"SEPP-AUTH"
    with pytest.raises(ValueError, match="replay"):
        home_core.open_n32_payload(roam_sec, env)

    root = secrets.token_bytes(32)
    bob = PqDoubleRatchet(root, is_initiator=False)
    alice = PqDoubleRatchet(root, is_initiator=True, peer_dh_pub=bob.public_key)
    msg1 = alice.encrypt(b"pre-pq")
    assert bob.decrypt(msg1) == b"pre-pq"
    pq_ss = secrets.token_bytes(32)
    alice.rekey_pq_epoch(pq_ss)
    bob.rekey_pq_epoch(pq_ss)
    msg2 = alice.encrypt(b"post-pq")
    assert bob.decrypt(msg2) == b"post-pq"


def test_telecom_pq_suci_downgrade_block_and_sba_mldsa87() -> None:
    pytest.importorskip("pqcrypto")
    pq_home = TelecomSuciPq("mcc404.mnc10.3gppnetwork.org", hn_key_id=7)
    assert pq_home.require_pq is True
    pk, sk = pq_home.generate_home_network_keypair()
    suci = pq_home.conceal_supi("404109988776655", pk)
    assert suci.scheme_id == "SUCI-MLKEM1024-X25519"
    assert suci.hn_key_id == 7
    assert pq_home.reveal_supi(suci, sk) == "404109988776655"

    # Blocks Profile B classical downgrade attack on PQ home network
    classical_ue = TelecomSuciPq("mcc404.mnc10.3gppnetwork.org", require_pq=False)
    c_pk, _c_sk = classical_ue.generate_home_network_keypair()
    downgrade_tok = classical_ue.conceal_supi("404109988776655", c_pk)
    with pytest.raises(ValueError, match="downgrade"):
        pq_home.reveal_supi(downgrade_tok, sk)

    home_core = TelecomCoreNetworkGuard("mcc404.mnc10.3gppnetwork.org")
    tok = home_core.issue_sba_token(
        subject_nf="nudm", target_nf="nausf", scope="nudm-ueau", ttl_seconds=60
    )
    assert (
        home_core.verify_sba_token(tok, expected_target_nf="nausf", required_scope="nudm-ueau")
        is True
    )
    assert (
        home_core.verify_sba_token(tok, expected_target_nf="namf", required_scope="nudm-ueau")
        is False
    )
    assert home_core.verify_sba_token(tok, expected_target_nf="nausf", required_scope="") is False
    assert (
        home_core.verify_sba_token(tok, expected_target_nf="nausf", required_scope="   ") is False
    )
