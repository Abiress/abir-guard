# Cryptographic Key Rotation and Revocation

**Organization:** Artificial Quantum Dyson Intelligence Private Limited ([AQDI](https://aqdi.world)), India · **Author:** Abir Maheshwari

Rotating a key blindly by deleting prior secrets breaks decryption of historical ciphertexts, while omitting CRL authentication allows silent revocation bypasses.

Abir Guard (`__init__.py`, `rotation.py`, `revocation.py`, `revocation.rs`) versions private keys per `(key_id, key_version)` stored inside `Ciphertext` metadata across automatic rotations, while binding `RevocationList` entries with length-prefixed `HMAC-SHA256` verification that fails closed on empty or forged signatures.
