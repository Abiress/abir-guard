const assert = require('assert');
const crypto = require('crypto');
const {
  AbirGuard,
  NoblePQCProvider,
  deriveTranscriptKey,
  shamirSplit,
  shamirReconstruct,
  encodeShares,
  decodeShares,
} = require('./abir_guard');

(async () => {
  // Strict mode throws when no provider is supplied
  assert.throws(() => new AbirGuard(), /provider required/i);

  const sdk = new AbirGuard({ pqc: { requirePq: false } });

  const key = await sdk.generateKeyPair('agent-js');
  assert.ok(key.publicKey);
  assert.notStrictEqual(key.publicKey, key.secret);

  // Invalid keyId must be rejected
  await assert.rejects(() => sdk.generateKeyPair('../bad'), /Invalid keyId/);

  const encrypted = await sdk.encrypt('agent-js', 'phase5-data');
  const plain = await sdk.decrypt('agent-js', encrypted);
  assert.strictEqual(plain, 'phase5-data');

  // Truncated authTag must fail
  await assert.rejects(
    () => sdk.decrypt('agent-js', { ...encrypted, authTag: Buffer.from('1234').toString('base64') }),
    /Invalid authTag length/
  );

  const kem = await sdk.generateMlKemKeyPair();
  assert.notStrictEqual(kem.publicKey, kem.secretKey);
  const enc = await sdk.kemEncapsulate(kem.publicKey);
  const dec = await sdk.kemDecapsulate(enc.ciphertext, kem.secretKey);
  assert.strictEqual(dec.sharedSecret, enc.sharedSecret);

  const dsa = await sdk.generateMlDsaKeyPair();
  assert.notStrictEqual(dsa.publicKey, dsa.secretKey);
  const signature = await sdk.mlDsaSign('message', dsa.secretKey);
  const valid = await sdk.mlDsaVerify('message', signature.signature, dsa.publicKey);
  assert.strictEqual(valid, true);
  const invalid = await sdk.mlDsaVerify('tampered', signature.signature, dsa.publicKey);
  assert.strictEqual(invalid, false);

  // Cross-language interop vector verification (shared HKDF-SHA256 + AES-256-GCM format)
  const fs = require('fs');
  const path = require('path');
  const vectors = JSON.parse(
    fs.readFileSync(path.join(__dirname, '..', '..', 'tests', 'vectors', 'crypto_vectors.json'), 'utf8')
  );
  const envVec = vectors.cross_sdk_envelope;
  const shared = Buffer.from(envVec.shared_secret_hex, 'hex');
  sdk.keys.set('interop-js', {
    publicKey: Buffer.alloc(32),
    secret: shared,
    privateKey: Buffer.alloc(32),
  });
  const decryptedInterop = await sdk.decrypt('interop-js', {
    nonce: envVec.nonce_b64,
    ciphertext: envVec.ciphertext_b64,
    authTag: envVec.auth_tag_b64,
  });
  assert.strictEqual(decryptedInterop, envVec.plaintext_ascii);

  // NIST hash & PBKDF2 KATs
  const h = vectors.hashes_nist_abc;
  const msg = Buffer.from(h.input_ascii, 'ascii');
  assert.strictEqual(crypto.createHash('sha256').update(msg).digest('hex'), h.sha256_hex);
  assert.strictEqual(crypto.createHash('sha384').update(msg).digest('hex'), h.sha384_hex);
  assert.strictEqual(crypto.createHash('sha512').update(msg).digest('hex'), h.sha512_hex);
  assert.strictEqual(crypto.createHash('sha3-256').update(msg).digest('hex'), h.sha3_256_hex);
  const pbk = vectors.pbkdf2_hmac_sha256;
  const pbkOut = crypto.pbkdf2Sync(
    pbk.password_ascii,
    pbk.salt_ascii,
    pbk.iterations,
    32,
    'sha256'
  );
  assert.strictEqual(pbkOut.toString('hex'), pbk.derived_hex);

  // 4-SDK Hybrid Transcript HKDF-SHA384 vector
  const ht = vectors.hybrid_transcript_kdf;
  const derived = deriveTranscriptKey(
    Buffer.from(ht.ml_ss_hex, 'hex'),
    Buffer.from(ht.x_ss_hex, 'hex'),
    Buffer.from(ht.ml_pk_ascii, 'ascii'),
    Buffer.from(ht.x_pk_ascii, 'ascii'),
    Buffer.from(ht.ml_ct_ascii, 'ascii'),
    Buffer.from(ht.x_ct_ascii, 'ascii'),
    Buffer.from(ht.context_ascii, 'ascii')
  );
  assert.strictEqual(derived.toString('hex'), ht.derived_hex);
  assert.throws(() => deriveTranscriptKey(Buffer.alloc(4), Buffer.alloc(32)), /too short/);

  // Real NIST FIPS 203 ML-KEM-1024 & FIPS 204 ML-DSA-87 via @noble/post-quantum (strict mode)
  const pqSdk = new AbirGuard({
    pqc: { provider: new NoblePQCProvider({ kem: 'ml_kem1024', dsa: 'ml_dsa87' }), requirePq: true },
  });
  const realKem = await pqSdk.generateMlKemKeyPair();
  assert.strictEqual(realKem.simulated, false);
  assert.strictEqual(Buffer.from(realKem.publicKey, 'base64').length, 1568);
  const realEnc = await pqSdk.kemEncapsulate(realKem.publicKey);
  const realDec = await pqSdk.kemDecapsulate(realEnc.ciphertext, realKem.secretKey);
  assert.strictEqual(realEnc.sharedSecret, realDec.sharedSecret);

  // Verify shared cross-SDK NIST FIPS 204 ML-DSA-87 signature generated in Python (verified in Rust/Go/JS)
  const dsaVec = vectors.mldsa87_fips204;
  assert.strictEqual(
    await pqSdk.mlDsaVerify(dsaVec.message_ascii, dsaVec.sig_b64, dsaVec.pk_b64),
    true
  );
  assert.strictEqual(
    await pqSdk.mlDsaVerify('tampered-js', dsaVec.sig_b64, dsaVec.pk_b64),
    false
  );

  // NIST FIPS 205 SLH-DSA sign/verify via @noble/post-quantum
  const slhProvider = new NoblePQCProvider({ slhDsa: 'slh_dsa_sha2_128f' });
  const slhKeys = await slhProvider.generateSlhDsaKeyPair();
  assert.strictEqual(slhKeys.simulated, false);
  const slhSig = await slhProvider.slhDsaSign('slh-dsa-fips205-msg', slhKeys.secretKey);
  assert.strictEqual(
    await slhProvider.slhDsaVerify('slh-dsa-fips205-msg', slhSig.signature, slhKeys.publicKey),
    true
  );
  assert.strictEqual(
    await slhProvider.slhDsaVerify('tampered', slhSig.signature, slhKeys.publicKey),
    false
  );

  // GF(251) base-251 Shamir Secret Sharing over arbitrary 0..255 binary 32-byte keys
  for (let round = 0; round < 50; round += 1) {
    const keyBytes = crypto.randomBytes(32);
    const shares = shamirSplit(keyBytes, 3, 5);
    const encoded = encodeShares([shares[0], shares[2], shares[4]]);
    const recovered = shamirReconstruct(decodeShares(encoded));
    assert.strictEqual(recovered.equals(keyBytes), true);
  }
  assert.throws(() => shamirSplit(crypto.randomBytes(16), 1, 3), /Threshold/);
  assert.throws(() => shamirReconstruct([{ index: 1, data: Buffer.from([1, 2]) }, { index: 1, data: Buffer.from([1, 2]) }]), /Duplicate/);
  assert.throws(() => shamirReconstruct([{ index: 1, data: Buffer.from([1, 2]) }]), /two shares/i);
  assert.throws(() => shamirReconstruct([{ index: 1, data: Buffer.from([251, 0]) }, { index: 2, data: Buffer.from([1, 0]) }]), /GF\(251\)/);
  assert.throws(() => decodeShares(['0x1:AAAA']), /Invalid share index/);
  assert.throws(() => new (require('./abir_guard').AbirGuardMCP)({ host: 'api.example.com', port: 9090, https: false }), /HTTPS is required/);
  assert.throws(
    () => new (require('./abir_guard').PQCAdapter)({ requirePq: true, provider: { generateMlKemKeyPair: () => {} } }),
    /missing:/i
  );
  assert.throws(() => new NoblePQCProvider({ kem: 'toString' }), /Unsupported Noble PQC/);

  console.log('js_phase5_ok');
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
