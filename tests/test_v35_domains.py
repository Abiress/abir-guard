"""Tests for v3.5.0 per-message KEM envelopes and Space, NatSatCom, Energy & Critical Domains."""

from __future__ import annotations

import secrets
import time

import pytest

from abir_guard import (
    CipherAgilityEngine,
    DerPrivateAggregator,
    Gf256ErasureCodec,
    Iec62351SubstationGuard,
    MerkleOtsSigner,
    MicrogridQuorumGuard,
    NatSatComBeamHandover,
    PqDoubleRatchet,
    SdlsSpaceFrameSeal,
    TelecomSuciPq,
    TeslaBroadcastAuth,
    Vault,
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
