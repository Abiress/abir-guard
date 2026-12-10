# Post-Quantum Security for Satellite Communications

**Organization:** Artificial Quantum Dyson Intelligence Private Limited ([AQDI](https://aqdi.world)), India · **Author:** Abir Maheshwari

Satellite links combine long propagation delays (GEO/deep-space), burst RF fading, spot-beam handoffs, and multi-decade hardware lifetimes. Classical asymmetric uplinks remain exposed to long-term traffic recording.

Abir Guard's `space_satcom` modules (`space_satcom.py`, `space_satcom.rs`) combine CCSDS 355.0-B SDLS framing with a bounded 64-bit sliding anti-replay window, forward-secure NatSatCom beam-handover ratchets, Cauchy `GF(256)` (`0x11d`) MDS erasure coding for key shard recovery, and stateful Merkle-OTS hash-based firmware signatures.
