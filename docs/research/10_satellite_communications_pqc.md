# Post-Quantum Security for Satellite Communications

**Organization:** Artificial Quantum Dyson Intelligence Private Limited ([AQDI](https://aqdi.world)), India · **Author:** Abir Maheshwari  
**Repository:** https://github.com/Abiress/abir-guard

---

## Orbital Link Constraints

Satellite and National Satellite Communications (`NatSatCom`) links across LEO, MEO, GEO, and deep-space missions experience high RTT latency, packet reordering across atmospheric fades, and multi-decade hardware lifespans that outlive classical public-key assumptions.

## Protocols Implemented (`space_satcom.py` & `src/space_satcom.rs`)

1. **`SdlsSpaceFrameSeal` / `SdlsFrameSealer` (CCSDS 355.0-B Style SDLS):** Binds spacecraft ID, virtual channel ID (`VCID`), SPI, frame type (`TM`/`TC`), and monotonic sequence counter into AEAD Associated Authenticated Data (`AAD`) alongside a 64-bit sliding anti-replay window that tolerates bounded packet reordering without admitting duplicates.
2. **`NatSatComBeamHandover` / `BeamHandoverManager`:** Derives forward-secure spot-beam session keys coupled with monotonic handover epochs and HMAC-SHA256 authenticated handover tickets across constellation beam handoffs.
3. **`Gf256ErasureCodec`:** Systematic Cauchy MDS erasure coding over `GF(256)` (`0x11d` CCSDS polynomial) recovers session key bundles despite burst RF fade losses (`k` surviving shards from any `data + parity` set).
4. **Stateful Merkle-OTS Firmware Signatures (`MerkleOtsSigner` / `MerkleOtsKeypair`):** Winternitz-SHA256 one-time signatures bound to an authenticated Merkle tree with `0o600` atomic `state_file` persistence and HMAC-SHA256 leaf-counter tamper detection across reboots.

See [examples/space_and_energy_domains.py](../../examples/space_and_energy_domains.py) for a verified run.
