const assert = require('assert');
const { AbirGuard } = require('./abir_guard');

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

  console.log('js_phase5_ok');
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
