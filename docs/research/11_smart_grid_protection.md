# Cryptographic Protection for Smart Grid Infrastructure

**Organization:** Artificial Quantum Dyson Intelligence Private Limited ([AQDI](https://aqdi.world)), India · **Author:** Abir Maheshwari  
**Repository:** https://github.com/Abiress/abir-guard

---

## Operational Technology (OT) & Smart-Grid Requirements

Substation automation and distributed energy resource (`DER`) feeders impose strict command freshness, replay rejection, high-consequence switching authorization, and privacy over behind-the-meter telemetry.

## Protocols Implemented (`energy_grid.py` & `src/energy_grid.rs`)

1. **`Iec62351SubstationGuard` (IEC 62351 / DNP3-SA Style Command Guard):** Protects switching and relay commands using authenticated encryption bound to substation ID, operator role, monotonic sequence counter, and strict millisecond age windows (`max_age_ms`), rejecting replayed or stale telecontrol frames.
2. **`DerPrivateAggregator`:** Applies zero-sum pairwise additive blinding over $Z_{2^{64}}$ so a feeder aggregator computes the exact sum of solar/battery/EV meter outputs without observing any individual customer's raw reading, paired with tamper detection on blinded reports.
3. **`MicrogridQuorumGuard`:** Enforces $t$-of-$n$ operator approval tokens for black-start and islanded microgrid switching, rejecting duplicate approver signatures and single-replay re-executions.

**Limitation:** These modules enforce application/protocol cryptography and must still be paired with authenticated link-layer framing (`TLS`/RTU serial security) and synchronized timekeeping on substation hardware.
