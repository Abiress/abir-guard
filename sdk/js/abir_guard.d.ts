/**
 * TypeScript declarations for the Abir-Guard JavaScript SDK (`v4.3.2`).
 * Developed by Artificial Quantum Dyson Intelligence Private Limited (AQDI) — https://aqdi.world
 */

export const VERSION: string;

export interface EncryptedEnvelope {
  keyId?: string;
  nonce: string;
  ciphertext: string;
  authTag: string;
}

export interface KeyPairInfo {
  keyId?: string;
  publicKey: string;
  secret?: string;
  secretKey?: string;
}

export interface PQCProvider {
  generateMlKemKeyPair?(): Promise<{ algorithm: string; publicKey: string; secretKey: string; simulated?: boolean }>;
  encapsulate?(publicKeyB64: string): Promise<{ ciphertext: string; sharedSecret: string; simulated?: boolean }>;
  decapsulate?(ciphertextB64: string, secretKeyB64: string): Promise<{ sharedSecret: string; simulated?: boolean }>;
  generateMlDsaKeyPair?(): Promise<{ algorithm: string; publicKey: string; secretKey: string; simulated?: boolean }>;
  mlDsaSign?(message: string | Buffer, secretKeyB64: string): Promise<{ signature: string; simulated?: boolean }>;
  mlDsaVerify?(message: string | Buffer, signatureB64: string, publicKeyB64: string): Promise<boolean>;
  sign?(data: string | Buffer, secretKeyB64: string): Promise<{ algorithm: string; signature: string; simulated?: boolean }>;
  verify?(data: string | Buffer, signatureB64: string, publicKeyB64: string): Promise<boolean>;
}

export interface NoblePQCProviderOptions {
  kem?: 'ml_kem768' | 'ml_kem1024' | 'ml_kem512';
  dsa?: 'ml_dsa44' | 'ml_dsa65' | 'ml_dsa87';
  slhDsa?: string;
}

export class NoblePQCProvider implements PQCProvider {
  readonly kemAlg: string;
  readonly dsaAlg: string;
  readonly slhDsaAlg: string;
  constructor(options?: NoblePQCProviderOptions);
  generateMlKemKeyPair(): Promise<{ algorithm: string; publicKey: string; secretKey: string; simulated: boolean }>;
  encapsulate(publicKeyB64: string): Promise<{ algorithm: string; ciphertext: string; sharedSecret: string; simulated: boolean }>;
  decapsulate(ciphertextB64: string, secretKeyB64: string): Promise<{ algorithm: string; sharedSecret: string; simulated: boolean }>;
  generateMlDsaKeyPair(): Promise<{ algorithm: string; publicKey: string; secretKey: string; simulated: boolean }>;
  sign(data: string | Buffer, secretKeyB64: string): Promise<{ algorithm: string; signature: string; simulated: boolean }>;
  verify(data: string | Buffer, signatureB64: string, publicKeyB64: string): Promise<boolean>;
  generateSlhDsaKeyPair(): Promise<{ algorithm: string; publicKey: string; secretKey: string; simulated: boolean }>;
  slhDsaSign(data: string | Buffer, secretKeyB64: string): Promise<{ algorithm: string; signature: string; simulated: boolean }>;
  slhDsaVerify(data: string | Buffer, signatureB64: string, publicKeyB64: string): Promise<boolean>;
}

export interface PQCAdapterOptions {
  provider?: PQCProvider | null;
  mode?: string;
  requirePq?: boolean;
}

export interface AbirGuardOptions {
  pqc?: PQCAdapterOptions;
}

export class PQCAdapter {
  readonly provider: PQCProvider | null;
  readonly mode: string;
  readonly requirePq: boolean;
  constructor(options?: PQCAdapterOptions);
  generateMlKemKeyPair(): Promise<{ algorithm: string; publicKey: string; secretKey: string; simulated?: boolean }>;
  encapsulate(publicKeyB64: string): Promise<{ ciphertext: string; sharedSecret: string; simulated?: boolean }>;
  decapsulate(ciphertextB64: string, secretKeyB64: string): Promise<{ sharedSecret: string; simulated?: boolean }>;
  generateMlDsaKeyPair(): Promise<{ algorithm: string; publicKey: string; secretKey: string; simulated?: boolean }>;
  sign(data: string | Buffer, secretKeyB64: string): Promise<{ algorithm: string; signature: string; simulated: boolean }>;
  verify(data: string | Buffer, signatureB64: string, publicKeyB64: string): Promise<boolean>;
}

export class AbirGuard {
  constructor(options?: AbirGuardOptions);
  readonly pqc: PQCAdapter;
  generateKeyPair(keyId: string): Promise<KeyPairInfo>;
  encrypt(keyId: string, plaintext: string | Buffer): Promise<EncryptedEnvelope>;
  decrypt(keyId: string, envelope: EncryptedEnvelope): Promise<string>;
  rotateKey(keyId: string): Promise<KeyPairInfo>;
  listKeys(): string[];
  deleteKey(keyId: string): Promise<void>;
  generateMlKemKeyPair(): Promise<{ algorithm: string; publicKey: string; secretKey: string; simulated?: boolean }>;
  kemEncapsulate(publicKeyB64: string): Promise<{ ciphertext: string; sharedSecret: string; simulated?: boolean }>;
  kemDecapsulate(ciphertextB64: string, secretKeyB64: string): Promise<{ sharedSecret: string; simulated?: boolean }>;
  generateMlDsaKeyPair(): Promise<{ algorithm: string; publicKey: string; secretKey: string; simulated?: boolean }>;
  mlDsaSign(message: string | Buffer, secretKeyB64: string): Promise<{ algorithm: string; signature: string; simulated?: boolean }>;
  mlDsaVerify(message: string | Buffer, signatureB64: string, publicKeyB64: string): Promise<boolean>;
}

export interface BrowserExtensionRuntime {
  sendMessage(message: { type: string; payload: unknown }, callback: (response: unknown) => void): void;
}

export class AbirGuardBrowserExtension {
  constructor(runtimeApi?: BrowserExtensionRuntime | null);
  sendSecureMessage(type: string, payload: unknown): Promise<unknown>;
}

export class AbirGuardMCP {
  constructor(portOrOptions?: number | { host?: string; port?: number; https?: boolean; apiKey?: string }, apiKey?: string | null);
  request(method: string, params: Record<string, unknown>): Promise<unknown>;
  generateKeyPair(keyId: string): Promise<unknown>;
  encrypt(keyId: string, data: string): Promise<unknown>;
  decrypt(keyId: string, ciphertext: EncryptedEnvelope): Promise<unknown>;
}

export function deriveTranscriptKey(
  mlSs: Buffer,
  xSs: Buffer,
  mlPk: Buffer,
  xPk: Buffer,
  mlCt: Buffer,
  xCt: Buffer,
  context?: Buffer
): Buffer;

export interface ShamirShare {
  index: number;
  data: Buffer;
}

export function shamirSplit(secret: Buffer | string, threshold: number, numShares: number): ShamirShare[];
export function shamirReconstruct(shares: ShamirShare[]): Buffer;
export function encodeShares(shares: ShamirShare[]): string[];
export function decodeShares(encoded: string[]): ShamirShare[];

export default AbirGuard;
