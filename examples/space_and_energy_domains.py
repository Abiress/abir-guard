#!/usr/bin/env python3
"""Abir-Guard: Space (NatSatCom/CCSDS), Energy (IEC 62351/DER) & Critical Domains Example."""

from __future__ import annotations

import os
import secrets
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))


def main() -> None:
    from abir_guard.critical_domains import (
        CipherAgilityEngine,
        PqDoubleRatchet,
        TelecomSuciPq,
        TeslaBroadcastAuth,
    )
    from abir_guard.energy_grid import (
        DerPrivateAggregator,
        Iec62351SubstationGuard,
        MicrogridQuorumGuard,
    )
    from abir_guard.hashing import digest, hkdf_derive
    from abir_guard.space_satcom import (
        Gf256ErasureCodec,
        NatSatComBeamHandover,
        SdlsSpaceFrameSeal,
    )

    # Space SDLS anti-replay framing + GF(256) erasure coding + Spot-Beam Handover
    link_key = secrets.token_bytes(32)
    tx = SdlsSpaceFrameSeal(link_key, spi=101, replay_window_size=64)
    rx = SdlsSpaceFrameSeal(link_key, spi=101, replay_window_size=64)
    frame = tx.seal_frame(
        spacecraft_id=7, vcid=1, payload=b"ATTITUDE_SAFE", frame_type="TC", sequence=1
    )
    assert rx.unseal_frame(frame) == b"ATTITUDE_SAFE"

    codec = Gf256ErasureCodec(data_shards=4, parity_shards=2)
    shards = codec.encode(b"CCSDS-DTN-KEY-MATERIAL-2026")
    assert codec.decode(shards[2:]) == b"CCSDS-DTN-KEY-MATERIAL-2026"

    handover = NatSatComBeamHandover(secrets.token_bytes(32), secrets.token_bytes(32))
    ticket, beam_key = handover.issue_handover("LEO-01", "BEAM-DEL", "BEAM-BOM", epoch=1)
    assert handover.derive_beam_key(ticket) == beam_key

    # Energy IEC 62351 + DER private aggregation + Microgrid Quorum
    now_ms = int(time.time() * 1000)
    sub_tx = Iec62351SubstationGuard(link_key, substation_id="SUB-NORTH-01", max_age_ms=30_000)
    sub_rx = Iec62351SubstationGuard(link_key, substation_id="SUB-NORTH-01", max_age_ms=30_000)
    cmd = sub_tx.seal_command("PROTECTION_RELAY", b"TRIP_BREAKER_4", timestamp_ms=now_ms)
    assert sub_rx.verify_command(cmd, now_ms=now_ms + 50) == b"TRIP_BREAKER_4"

    meters = ["meter-1", "meter-2", "meter-3"]
    agg = DerPrivateAggregator("FEEDER-01", secrets.token_bytes(32), meters)
    readings = {"meter-1": 1200, "meter-2": 850, "meter-3": 1450}
    reports = [agg.blind_reading(m, v, epoch=1) for m, v in readings.items()]
    assert agg.aggregate(reports, epoch=1) == sum(readings.values())

    op_keys = {f"op-{i}": secrets.token_bytes(32) for i in (1, 2, 3)}
    quorum = MicrogridQuorumGuard(threshold=2, operator_keys=op_keys)
    a1 = quorum.sign_approval("op-1", "MG-WEST", "BLACK_START", 25_000, epoch=1)
    a2 = quorum.sign_approval("op-2", "MG-WEST", "BLACK_START", 25_000, epoch=1)
    assert quorum.authorize_dispatch("MG-WEST", "BLACK_START", 25_000, 1, [a1, a2]) is True

    # Double Ratchet + 5G/NTN SUCI + TESLA + AEAD Agility (AES-256-GCM-SIV)
    root = hkdf_derive(
        secrets.token_bytes(32), length=32, info=b"domain-root", hash_algorithm="SHA-384"
    )
    bob = PqDoubleRatchet(root, is_initiator=False)
    alice = PqDoubleRatchet(root, is_initiator=True, peer_dh_pub=bob.public_key)
    msg = alice.encrypt(b"urllc-slice-control", associated_data=b"URLLC")
    assert bob.decrypt(msg, associated_data=b"URLLC") == b"urllc-slice-control"

    suci = TelecomSuciPq("mcc404.mnc01.3gppnetwork.org", require_pq=False)
    hn_pk, hn_sk = suci.generate_home_network_keypair()
    suci_pkt = suci.conceal_supi("404011234567890", hn_pk)
    assert suci.reveal_supi(suci_pkt, hn_sk) == "404011234567890"
    assert suci.derive_slice_key(hn_sk, "NTN", "01-GEO") != suci.derive_slice_key(
        hn_sk, "URLLC", "01-GEO"
    )

    tesla = TeslaBroadcastAuth(chain_length=8, disclosure_delay=1, seed=secrets.token_bytes(32))
    p1 = tesla.sign_slot(1, b"ADS-B-WAYPOINT-1")
    p2 = tesla.sign_slot(2, b"ADS-B-WAYPOINT-2")
    assert p2.disclosed_key is not None
    assert TeslaBroadcastAuth.verify_disclosed_packet(p1, p2.disclosed_key, tesla.anchor) is True

    siv = CipherAgilityEngine("AES-256-GCM-SIV")
    header_digest = digest("SHA-384", b"hdr")
    siv_env = siv.seal(link_key, b"nonce-misuse-resistant-state", aad=header_digest)
    assert siv.open(link_key, siv_env, aad=header_digest) == b"nonce-misuse-resistant-state"

    print("Space, Energy, Double-Ratchet, TESLA & Telecom SUCI domain examples passed.")


if __name__ == "__main__":
    main()
