import { initMlDsa, ml_dsa65 } from 'fips-crypto/ml-dsa';

const utf8 = new TextEncoder();
const publicTag = 'pqc-release-public-v1';
const signatureTag = 'pqc-release-signature-v1';

export interface FileDigest {
  name: string;
  size: number;
  sha256: string;
}

export interface VerificationOptions {
  /** Trusted public key text, provisioned independently of the download. */
  publicKey: string;
  /** Detached signature text. */
  signature: string;
}

export class VerificationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'VerificationError';
  }
}

export function toBase64(bytes: Uint8Array): string {
  // Only called on bounded keys, signatures and key-encryption fields.
  return btoa(String.fromCharCode(...bytes)).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
}

export function fromBase64(text: string, length: number): Uint8Array<ArrayBuffer> {
  if (text.length !== Math.ceil(length * 4 / 3) || /[^A-Za-z0-9_-]/.test(text)) {
    throw new Error('Invalid field length or encoding');
  }
  const raw = atob(text.replaceAll('-', '+').replaceAll('_', '/'));
  const bytes = Uint8Array.from(raw, c => c.charCodeAt(0));
  if (bytes.length !== length || toBase64(bytes) !== text) throw new Error('Noncanonical encoding');
  return bytes;
}

export function fields(text: string, tag: string, count: number): string[] {
  if (typeof text !== 'string' || text.length > 16_384) throw new Error('Invalid envelope');
  const [prefix, ...parts] = text.replace(/\r?\n$/, '').split('.');
  if (prefix !== tag || parts.length !== count) throw new Error('Invalid envelope');
  return parts;
}

export function encodePublicKey(raw: Uint8Array): string {
  if (!(raw instanceof Uint8Array) || raw.length !== ml_dsa65.params.publicKeyBytes) {
    throw new TypeError('Expected a raw ML-DSA-65 public key');
  }
  return publicTag + '.' + toBase64(raw) + '\n';
}

export function decodePublicKey(text: string): Uint8Array<ArrayBuffer> {
  return fromBase64(fields(text, publicTag, 1)[0]!, ml_dsa65.params.publicKeyBytes);
}

export function encodeSignature(bytes: Uint8Array): string {
  if (!(bytes instanceof Uint8Array) || bytes.length !== ml_dsa65.params.signatureBytes) {
    throw new Error('Expected an ML-DSA-65 signature');
  }
  return signatureTag + '.' + toBase64(bytes) + '\n';
}

function decodeSignature(text: string) {
  try {
    return fromBase64(fields(text, signatureTag, 1)[0]!, ml_dsa65.params.signatureBytes);
  } catch {
    throw new VerificationError('Malformed signature');
  }
}

export function validName(name: string): boolean {
  return typeof name === 'string' && name !== '.' && name !== '..' && name.length > 0 &&
    name.length <= 255 && !/[\x00-\x1f\x7f/\\:\ud800-\udfff]/u.test(name) &&
    utf8.encode(name).length <= 255;
}

export function context(): Uint8Array {
  return utf8.encode('pqc-release/v1');
}

// v1 signs a small, deterministic record with pure ML-DSA, even for very large files.
// Both parties reconstruct it. No identity, algorithm or filename comes from the signature.
export function message({ name, size, sha256 }: FileDigest): Uint8Array {
  if (!validName(name) || !Number.isSafeInteger(size) || size < 0 || !/^[0-9a-f]{64}$/.test(sha256)) {
    throw new TypeError('Expected a safe basename, byte count and SHA-256 digest');
  }
  return utf8.encode(JSON.stringify({ v: 1, algorithm: 'ML-DSA-65', name, size, sha256 }));
}

// Reject malformed envelopes before allocating or streaming the download.
export function prepareVerification({ publicKey, signature }: VerificationOptions) {
  const key = decodePublicKey(publicKey);
  const sig = decodeSignature(signature);
  return async (file: FileDigest): Promise<boolean> => {
    const data = message(file);
    await initMlDsa();
    return ml_dsa65.verify(key, data, sig, context());
  };
}
