/**
 * Abir-Guard: Quantum-Resilient Agentic Vault
 * JavaScript/TypeScript SDK
 *
 * Features:
 * - AES-256-GCM vault encryption (Node crypto or WebCrypto)
 * - ML-KEM-1024 adapter interface (provider-based with simulated fallback)
 * - ML-DSA-65 adapter interface (provider-based with simulated fallback)
 * - Browser extension messaging bridge
 */

const crypto = require('crypto');

const VERSION = '4.3.1';
const ALGORITHM = 'aes-256-gcm';
const KEY_LENGTH = 32;
const NONCE_LENGTH = 12;
const AUTH_TAG_LENGTH = 16;
const DOMAIN = Buffer.from('Abir-Guard-Hybrid-2026');
const KEY_ID_REGEX = /^[a-zA-Z0-9_-]{1,64}$/;

function validateKeyId(keyId) {
  if (typeof keyId !== 'string' || !KEY_ID_REGEX.test(keyId) || keyId.startsWith('__')) {
    throw new Error(`Invalid keyId: ${keyId}`);
  }
  return keyId;
}

function getSubtleCrypto() {
  if (globalThis.crypto && globalThis.crypto.subtle) {
    return globalThis.crypto.subtle;
  }
  if (crypto.webcrypto && crypto.webcrypto.subtle) {
    return crypto.webcrypto.subtle;
  }
  return null;
}

function toB64(bytes) {
  return Buffer.from(bytes).toString('base64');
}

function fromB64(value) {
  return Buffer.from(value, 'base64');
}

function timingSafeEquals(a, b) {
  const ba = Buffer.from(a);
  const bb = Buffer.from(b);
  if (ba.length !== bb.length) {
    return false;
  }
  return crypto.timingSafeEqual(ba, bb);
}

class PQCAdapter {
  constructor(options = {}) {
    this.provider = options.provider || null;
    this.mode = options.mode || 'auto';
    this.requirePq = options.requirePq !== undefined ? options.requirePq : true;
    if (this.requirePq && !this.provider) {
      throw new Error(
        'ML-KEM/ML-DSA provider required in strict mode. ' +
        'Set requirePq: false to allow simulated (non-quantum-safe) fallback, ' +
        'or inject a real provider via options.provider.'
      );
    }
  }

  async generateMlKemKeyPair() {
    if (this.provider && this.provider.generateMlKemKeyPair) {
      return this.provider.generateMlKemKeyPair();
    }

    // Simulated asymmetric X25519 fallback (NOT post-quantum; publicKey !== secretKey).
    const { publicKey, privateKey } = crypto.generateKeyPairSync('x25519');
    return {
      algorithm: 'ML-KEM-1024(simulated-x25519)',
      publicKey: publicKey.export({ type: 'spki', format: 'der' }).toString('base64'),
      secretKey: privateKey.export({ type: 'pkcs8', format: 'der' }).toString('base64'),
      simulated: true,
    };
  }

  async encapsulate(publicKeyB64) {
    if (this.provider && this.provider.encapsulate) {
      return this.provider.encapsulate(publicKeyB64);
    }

    const recipientPub = crypto.createPublicKey({
      key: fromB64(publicKeyB64),
      format: 'der',
      type: 'spki',
    });
    const { publicKey: ephPub, privateKey: ephPriv } = crypto.generateKeyPairSync('x25519');
    const shared = crypto.diffieHellman({ privateKey: ephPriv, publicKey: recipientPub });
    const sharedSecret = Buffer.from(
      crypto.hkdfSync('sha256', shared, DOMAIN, Buffer.from('simulated-kem'), 32)
    );
    return {
      algorithm: 'ML-KEM-1024(simulated-x25519)',
      ciphertext: ephPub.export({ type: 'spki', format: 'der' }).toString('base64'),
      sharedSecret: toB64(sharedSecret),
      simulated: true,
    };
  }

  async decapsulate(ciphertextB64, secretKeyB64) {
    if (this.provider && this.provider.decapsulate) {
      return this.provider.decapsulate(ciphertextB64, secretKeyB64);
    }

    const ephPub = crypto.createPublicKey({
      key: fromB64(ciphertextB64),
      format: 'der',
      type: 'spki',
    });
    const recipientPriv = crypto.createPrivateKey({
      key: fromB64(secretKeyB64),
      format: 'der',
      type: 'pkcs8',
    });
    const shared = crypto.diffieHellman({ privateKey: recipientPriv, publicKey: ephPub });
    const sharedSecret = Buffer.from(
      crypto.hkdfSync('sha256', shared, DOMAIN, Buffer.from('simulated-kem'), 32)
    );
    return {
      algorithm: 'ML-KEM-1024(simulated-x25519)',
      sharedSecret: toB64(sharedSecret),
      simulated: true,
    };
  }

  async generateMlDsaKeyPair() {
    if (this.provider && this.provider.generateMlDsaKeyPair) {
      return this.provider.generateMlDsaKeyPair();
    }

    // Simulated asymmetric Ed25519 fallback (NOT post-quantum; publicKey !== secretKey).
    const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
    return {
      algorithm: 'ML-DSA-65(simulated-ed25519)',
      publicKey: publicKey.export({ type: 'spki', format: 'der' }).toString('base64'),
      secretKey: privateKey.export({ type: 'pkcs8', format: 'der' }).toString('base64'),
      simulated: true,
    };
  }

  async sign(data, secretKeyB64) {
    if (this.provider && this.provider.sign) {
      return this.provider.sign(data, secretKeyB64);
    }

    const privateKey = crypto.createPrivateKey({
      key: fromB64(secretKeyB64),
      format: 'der',
      type: 'pkcs8',
    });
    const signature = crypto.sign(null, Buffer.from(data), privateKey);
    return {
      algorithm: 'ML-DSA-65(simulated-ed25519)',
      signature: toB64(signature),
      simulated: true,
    };
  }

  async verify(data, signatureB64, publicKeyB64) {
    if (this.provider && this.provider.verify) {
      return this.provider.verify(data, signatureB64, publicKeyB64);
    }

    try {
      const publicKey = crypto.createPublicKey({
        key: fromB64(publicKeyB64),
        format: 'der',
        type: 'spki',
      });
      return crypto.verify(null, Buffer.from(data), publicKey, fromB64(signatureB64));
    } catch (_) {
      return false;
    }
  }
}

/**
 * Real NIST FIPS 203 (ML-KEM-768/1024) & FIPS 204 (ML-DSA-44/65/87) provider
 * backed by @noble/post-quantum.
 */
class NoblePQCProvider {
  constructor(options = {}) {
    const kemLevel = options.kem || 'ml_kem1024';
    const dsaLevel = options.dsa || 'ml_dsa87';
    const slhDsaLevel = options.slhDsa || 'slh_dsa_sha2_128f';
    let kemMod;
    let dsaMod;
    let slhMod;
    try {
      kemMod = require('@noble/post-quantum/ml-kem.js');
      dsaMod = require('@noble/post-quantum/ml-dsa.js');
      slhMod = require('@noble/post-quantum/slh-dsa.js');
    } catch (err) {
      throw new Error(
        `@noble/post-quantum is required for NoblePQCProvider (run npm install in sdk/js): ${err.message}`
      );
    }
    if (!kemMod[kemLevel] || !dsaMod[dsaLevel]) {
      throw new Error(`Unsupported Noble PQC parameters: kem=${kemLevel}, dsa=${dsaLevel}`);
    }
    if (!slhMod[slhDsaLevel]) {
      throw new Error(`Unsupported Noble SLH-DSA parameter: slhDsa=${slhDsaLevel}`);
    }
    this.kemAlg = kemLevel.toUpperCase().replace('_', '-');
    this.dsaAlg = dsaLevel.toUpperCase().replace('_', '-');
    this.slhDsaAlg = slhDsaLevel.toUpperCase().replace(/_/g, '-');
    this._kem = kemMod[kemLevel];
    this._dsa = dsaMod[dsaLevel];
    this._slh = slhMod[slhDsaLevel];
  }

  async generateMlKemKeyPair() {
    const { publicKey, secretKey } = this._kem.keygen();
    return {
      algorithm: this.kemAlg,
      publicKey: toB64(publicKey),
      secretKey: toB64(secretKey),
      simulated: false,
    };
  }

  async encapsulate(publicKeyB64) {
    const { cipherText, sharedSecret } = this._kem.encapsulate(
      new Uint8Array(fromB64(publicKeyB64))
    );
    return {
      algorithm: this.kemAlg,
      ciphertext: toB64(cipherText),
      sharedSecret: toB64(sharedSecret),
      simulated: false,
    };
  }

  async decapsulate(ciphertextB64, secretKeyB64) {
    const sharedSecret = this._kem.decapsulate(
      new Uint8Array(fromB64(ciphertextB64)),
      new Uint8Array(fromB64(secretKeyB64))
    );
    return {
      algorithm: this.kemAlg,
      sharedSecret: toB64(sharedSecret),
      simulated: false,
    };
  }

  async generateMlDsaKeyPair() {
    const { publicKey, secretKey } = this._dsa.keygen();
    return {
      algorithm: this.dsaAlg,
      publicKey: toB64(publicKey),
      secretKey: toB64(secretKey),
      simulated: false,
    };
  }

  async sign(data, secretKeyB64) {
    const msg = Buffer.isBuffer(data) ? new Uint8Array(data) : new Uint8Array(Buffer.from(data));
    const signature = this._dsa.sign(msg, new Uint8Array(fromB64(secretKeyB64)));
    return {
      algorithm: this.dsaAlg,
      signature: toB64(signature),
      simulated: false,
    };
  }

  async verify(data, signatureB64, publicKeyB64) {
    try {
      const msg = Buffer.isBuffer(data) ? new Uint8Array(data) : new Uint8Array(Buffer.from(data));
      const sig = new Uint8Array(fromB64(signatureB64));
      const pk = new Uint8Array(fromB64(publicKeyB64));
      return Boolean(this._dsa.verify(sig, msg, pk));
    } catch (_) {
      return false;
    }
  }

  async generateSlhDsaKeyPair() {
    const { publicKey, secretKey } = this._slh.keygen();
    return {
      algorithm: this.slhDsaAlg,
      publicKey: toB64(publicKey),
      secretKey: toB64(secretKey),
      simulated: false,
    };
  }

  async slhDsaSign(data, secretKeyB64) {
    const msg = Buffer.isBuffer(data) ? new Uint8Array(data) : new Uint8Array(Buffer.from(data));
    const signature = this._slh.sign(msg, new Uint8Array(fromB64(secretKeyB64)));
    return {
      algorithm: this.slhDsaAlg,
      signature: toB64(signature),
      simulated: false,
    };
  }

  async slhDsaVerify(data, signatureB64, publicKeyB64) {
    try {
      const msg = Buffer.isBuffer(data) ? new Uint8Array(data) : new Uint8Array(Buffer.from(data));
      const sig = new Uint8Array(fromB64(signatureB64));
      const pk = new Uint8Array(fromB64(publicKeyB64));
      return Boolean(this._slh.verify(sig, msg, pk));
    } catch (_) {
      return false;
    }
  }
}

/**
 * Abir-Guard Vault
 */
class AbirGuard {
  constructor(options = {}) {
    this.keys = new Map();
    this.cache = new Map();
    this.pqc = new PQCAdapter({ requirePq: true, ...options.pqc });
  }

  /**
   * Generate a new keypair for an agent
   */
  async generateKeyPair(keyId) {
    validateKeyId(keyId);
    const { publicKey: xPub, privateKey: xPriv } = crypto.generateKeyPairSync('x25519');
    const secret = crypto.randomBytes(KEY_LENGTH);
    const publicKey = xPub.export({ type: 'spki', format: 'der' });

    this.keys.set(keyId, {
      publicKey,
      secret,
      privateKey: xPriv.export({ type: 'pkcs8', format: 'der' }),
    });

    return {
      keyId,
      publicKey: publicKey.toString('base64'),
      secret: secret.toString('base64'),
    };
  }

  async _deriveAesKey(secret) {
    const subtle = getSubtleCrypto();
    if (subtle && typeof crypto.hkdfSync !== 'function') {
      const ikm = await subtle.importKey('raw', secret, 'HKDF', false, ['deriveBits']);
      const bits = await subtle.deriveBits(
        { name: 'HKDF', hash: 'SHA-256', salt: DOMAIN, info: Buffer.from('aes-key') },
        ikm,
        256
      );
      return Buffer.from(bits);
    }
    return Buffer.from(crypto.hkdfSync('sha256', secret, DOMAIN, Buffer.from('aes-key'), 32));
  }

  /**
   * Encrypt data
   */
  async encrypt(keyId, data) {
    validateKeyId(keyId);
    let keyData = this.keys.get(keyId);
    if (!keyData) {
      await this.generateKeyPair(keyId);
      keyData = this.keys.get(keyId);
    }

    const nonce = crypto.randomBytes(NONCE_LENGTH);
    const aesKey = await this._deriveAesKey(keyData.secret);
    const subtle = getSubtleCrypto();

    let ciphertext;
    let authTag;

    if (subtle) {
      const key = await subtle.importKey(
        'raw',
        aesKey,
        { name: 'AES-GCM', length: 256 },
        false,
        ['encrypt']
      );
      const encrypted = Buffer.from(
        await subtle.encrypt({ name: 'AES-GCM', iv: nonce }, key, Buffer.from(data))
      );
      // WebCrypto returns ciphertext||tag where tag length is 16 bytes for AES-GCM.
      authTag = encrypted.slice(encrypted.length - 16);
      ciphertext = encrypted.slice(0, encrypted.length - 16);
    } else {
      const cipher = crypto.createCipheriv(ALGORITHM, aesKey, nonce);
      ciphertext = Buffer.concat([cipher.update(Buffer.from(data)), cipher.final()]);
      authTag = cipher.getAuthTag();
    }

    const result = {
      keyId,
      nonce: nonce.toString('base64'),
      ciphertext: ciphertext.toString('base64'),
      authTag: authTag.toString('base64')
    };

    this.cache.set(keyId, result);
    return result;
  }

  /**
   * Decrypt data
   */
  async decrypt(keyId, encrypted) {
    validateKeyId(keyId);
    const keyData = this.keys.get(keyId);
    if (!keyData) {
      throw new Error(`No key found for ${keyId}`);
    }

    const nonce = Buffer.from(encrypted.nonce, 'base64');
    const ciphertext = Buffer.from(encrypted.ciphertext, 'base64');
    const authTag = Buffer.from(encrypted.authTag, 'base64');
    if (nonce.length !== NONCE_LENGTH) {
      throw new Error(`Invalid nonce length: expected ${NONCE_LENGTH}, got ${nonce.length}`);
    }
    if (authTag.length !== AUTH_TAG_LENGTH) {
      throw new Error(`Invalid authTag length: expected ${AUTH_TAG_LENGTH}, got ${authTag.length}`);
    }
    const aesKey = await this._deriveAesKey(keyData.secret);
    const subtle = getSubtleCrypto();

    if (subtle) {
      const key = await subtle.importKey(
        'raw',
        aesKey,
        { name: 'AES-GCM', length: 256 },
        false,
        ['decrypt']
      );
      const merged = Buffer.concat([ciphertext, authTag]);
      const plaintext = Buffer.from(
        await subtle.decrypt({ name: 'AES-GCM', iv: nonce }, key, merged)
      );
      return plaintext.toString('utf8');
    }

    const decipher = crypto.createDecipheriv(ALGORITHM, aesKey, nonce, {
      authTagLength: AUTH_TAG_LENGTH,
    });
    decipher.setAuthTag(authTag);
    const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    return plaintext.toString('utf8');
  }

  /**
   * Rotate key (kill switch)
   */
  async rotateKey(keyId) {
    this.keys.delete(keyId);
    this.cache.delete(keyId);
    return this.generateKeyPair(keyId);
  }

  /**
   * List all keys
   */
  listKeys() {
    return Array.from(this.keys.keys());
  }

  /**
   * Delete key
   */
  async deleteKey(keyId) {
    this.keys.delete(keyId);
    this.cache.delete(keyId);
  }

  async generateMlKemKeyPair() {
    return this.pqc.generateMlKemKeyPair();
  }

  async kemEncapsulate(publicKeyB64) {
    return this.pqc.encapsulate(publicKeyB64);
  }

  async kemDecapsulate(ciphertextB64, secretKeyB64) {
    return this.pqc.decapsulate(ciphertextB64, secretKeyB64);
  }

  async generateMlDsaKeyPair() {
    return this.pqc.generateMlDsaKeyPair();
  }

  async mlDsaSign(data, secretKeyB64) {
    return this.pqc.sign(data, secretKeyB64);
  }

  async mlDsaVerify(data, signatureB64, publicKeyB64) {
    return this.pqc.verify(data, signatureB64, publicKeyB64);
  }
}

/**
 * Browser extension bridge (Manifest V3 compatible runtime messaging).
 */
class AbirGuardBrowserExtension {
  constructor(runtimeApi) {
    this.runtimeApi = runtimeApi || (globalThis.chrome ? globalThis.chrome.runtime : null);
    if (!this.runtimeApi || typeof this.runtimeApi.sendMessage !== 'function') {
      throw new Error('Browser extension runtime API not available');
    }
  }

  async sendSecureMessage(type, payload) {
    return new Promise((resolve, reject) => {
      this.runtimeApi.sendMessage({ type, payload }, (response) => {
        if (globalThis.chrome && globalThis.chrome.runtime && globalThis.chrome.runtime.lastError) {
          reject(globalThis.chrome.runtime.lastError);
          return;
        }
        resolve(response);
      });
    });
  }
}

/**
 * MCP Server Client
 */
class AbirGuardMCP {
  constructor(portOrOptions = 9090, apiKey = null) {
    if (typeof portOrOptions === 'object' && portOrOptions !== null) {
      const host = portOrOptions.host || 'localhost';
      const port = portOrOptions.port || 9090;
      const scheme = portOrOptions.https ? 'https' : 'http';
      this.port = port;
      this.apiKey = portOrOptions.apiKey || null;
      this.url = `${scheme}://${host}:${port}`;
    } else {
      this.port = portOrOptions;
      this.apiKey = apiKey;
      this.url = `http://localhost:${this.port}`;
    }
  }

  async request(method, params) {
    const headers = { 'Content-Type': 'application/json' };
    if (this.apiKey) {
      headers.Authorization = `Bearer ${this.apiKey}`;
    }
    const response = await fetch(this.url, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method,
        params
      })
    });

    return response.json();
  }

  async generateKeyPair(keyId) {
    return this.request('generate_key', { key_id: keyId });
  }

  async encrypt(keyId, data) {
    return this.request('encrypt', { key_id: keyId, data });
  }

  async decrypt(keyId, ciphertext) {
    return this.request('decrypt', { key_id: keyId, ciphertext });
  }
}

function appendLenPrefixed(part) {
  const buf = Buffer.isBuffer(part) ? part : Buffer.from(part || '');
  const len = Buffer.alloc(4);
  len.writeUInt32BE(buf.length, 0);
  return Buffer.concat([len, buf]);
}

/**
 * Domain-separated transcript-bound HKDF-SHA384 hybrid key combiner
 * matching Python HybridKem.derive_transcript_key, Rust hybrid_transcript_combine,
 * and Go DeriveTranscriptKey.
 */
function deriveTranscriptKey(mlSs, xSs, mlPk, xPk, mlCt, xCt, context = Buffer.alloc(0)) {
  const bMlSs = Buffer.isBuffer(mlSs) ? mlSs : Buffer.from(mlSs);
  const bXSs = Buffer.isBuffer(xSs) ? xSs : Buffer.from(xSs);
  if (bMlSs.length < 16 || bXSs.length < 16) {
    throw new Error('Mandatory hybrid KEM secret missing or too short');
  }
  const transcript = Buffer.concat([
    Buffer.from('Abir-Guard-Hybrid-Transcript-v1|'),
    appendLenPrefixed(context),
    appendLenPrefixed(mlPk),
    appendLenPrefixed(xPk),
    appendLenPrefixed(mlCt),
    appendLenPrefixed(xCt),
  ]);
  const ikm = Buffer.concat([bMlSs, bXSs]);
  return Buffer.from(
    crypto.hkdfSync('sha384', ikm, Buffer.from('Abir-Guard-Hybrid-KEM-v1'), transcript, 32)
  );
}

const SHAMIR_PRIME = 251;

function _sampleGf251(nonzero = false) {
  const min = nonzero ? 1 : 0;
  while (true) {
    const b = crypto.randomBytes(1)[0];
    if (b >= min && b < SHAMIR_PRIME) return b;
  }
}

function _gf251Inv(a) {
  if (a === 0) throw new Error('Cannot invert zero in GF(251)');
  let result = 1;
  let base = a;
  let exp = SHAMIR_PRIME - 2;
  while (exp > 0) {
    if (exp & 1) result = (result * base) % SHAMIR_PRIME;
    base = (base * base) % SHAMIR_PRIME;
    exp >>= 1;
  }
  return result;
}

/**
 * Split arbitrary binary bytes into GF(251) base-251 pair shares matching src/shamir.rs.
 */
function shamirSplit(secret, threshold, numShares) {
  const buf = Buffer.isBuffer(secret) ? secret : Buffer.from(secret);
  if (threshold < 2) throw new Error('Threshold must be >= 2');
  if (numShares < threshold) throw new Error('Shares must be >= threshold');
  if (numShares > 250) throw new Error('Shares must be <= 250 in GF(251)');

  const encodedLen = buf.length * 2;
  const shares = Array.from({ length: numShares }, (_, i) => ({
    index: i + 1,
    data: Buffer.alloc(encodedLen),
  }));

  for (let byteIdx = 0; byteIdx < buf.length; byteIdx += 1) {
    const b = buf[byteIdx];
    const digits = [Math.floor(b / SHAMIR_PRIME), b % SHAMIR_PRIME];
    for (let sub = 0; sub < 2; sub += 1) {
      const elemIdx = byteIdx * 2 + sub;
      const coeffs = new Array(threshold);
      coeffs[0] = digits[sub];
      for (let c = 1; c < threshold - 1; c += 1) coeffs[c] = _sampleGf251(false);
      coeffs[threshold - 1] = _sampleGf251(true);

      for (const share of shares) {
        let y = 0;
        let xPow = 1;
        for (let c = 0; c < threshold; c += 1) {
          y = (y + coeffs[c] * xPow) % SHAMIR_PRIME;
          xPow = (xPow * share.index) % SHAMIR_PRIME;
        }
        share.data[elemIdx] = y;
      }
    }
  }
  return shares;
}

/**
 * Reconstruct arbitrary binary secret from GF(251) base-251 pair shares matching src/shamir.rs.
 */
function shamirReconstruct(shares) {
  if (!Array.isArray(shares) || shares.length === 0) throw new Error('Need at least one share');
  const encodedLen = shares[0].data.length;
  if (encodedLen % 2 !== 0) throw new Error('Invalid share data length (must be even base-251 pairs)');
  const seen = new Set();
  for (const s of shares) {
    if (!Number.isInteger(s.index) || s.index < 1 || s.index >= SHAMIR_PRIME) {
      throw new Error(`Invalid share index ${s.index} (must be 1..250)`);
    }
    if (seen.has(s.index)) throw new Error(`Duplicate share index ${s.index}`);
    seen.add(s.index);
    if (s.data.length !== encodedLen) throw new Error('Mismatched share lengths');
  }

  const elements = Buffer.alloc(encodedLen);
  for (let elemIdx = 0; elemIdx < encodedLen; elemIdx += 1) {
    let result = 0;
    for (let i = 0; i < shares.length; i += 1) {
      const xi = shares[i].index;
      const yi = shares[i].data[elemIdx];
      let num = 1;
      let den = 1;
      for (let j = 0; j < shares.length; j += 1) {
        if (i === j) continue;
        const xj = shares[j].index;
        num = (num * ((SHAMIR_PRIME - xj) % SHAMIR_PRIME)) % SHAMIR_PRIME;
        den = (den * ((xi + SHAMIR_PRIME - xj) % SHAMIR_PRIME)) % SHAMIR_PRIME;
      }
      const lagrange = (num * _gf251Inv(den)) % SHAMIR_PRIME;
      result = (result + lagrange * yi) % SHAMIR_PRIME;
    }
    elements[elemIdx] = result;
  }

  const out = Buffer.alloc(encodedLen / 2);
  for (let i = 0; i < out.length; i += 1) {
    const val = elements[i * 2] * SHAMIR_PRIME + elements[i * 2 + 1];
    if (val > 255) throw new Error('Decoded byte out of 0..255 range');
    out[i] = val;
  }
  return out;
}

function encodeShares(shares) {
  return shares.map((s) => `${s.index}:${Buffer.from(s.data).toString('base64')}`);
}

function decodeShares(encoded) {
  return encoded.map((entry) => {
    const pos = entry.indexOf(':');
    if (pos <= 0) throw new Error(`Invalid encoded share format: ${entry}`);
    const index = Number(entry.slice(0, pos));
    if (!Number.isInteger(index) || index < 1 || index >= SHAMIR_PRIME) {
      throw new Error(`Invalid share index: ${entry.slice(0, pos)}`);
    }
    return { index, data: Buffer.from(entry.slice(pos + 1), 'base64') };
  });
}

// CommonJS exports
module.exports = {
  VERSION,
  AbirGuard,
  AbirGuardMCP,
  AbirGuardBrowserExtension,
  PQCAdapter,
  NoblePQCProvider,
  deriveTranscriptKey,
  shamirSplit,
  shamirReconstruct,
  encodeShares,
  decodeShares,
};
module.exports.default = AbirGuard;
