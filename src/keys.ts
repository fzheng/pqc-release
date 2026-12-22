import { createCipheriv, createDecipheriv, createHash, randomBytes, scrypt } from 'node:crypto';
import { initMlDsa, ml_dsa65 } from 'fips-crypto/ml-dsa';
import { context, decodePublicKey, encodePublicKey, encodeSignature, fields, fromBase64, message,
  toBase64, type FileDigest } from './format.js';

const privateTag = 'pqc-release-private-v1';

export interface KeyPair {
  /** Encrypted key file contents. */
  privateKey: string;
  /** Public key file contents. Distribute through an authenticated channel. */
  publicKey: string;
}

export interface LocalSigner {
  privateKey: string;
  passphrase: string;
  /** If supplied, require this trusted public key to match the encrypted key file. */
  publicKey?: string;
}

export interface ExternalSigner {
  publicKey: string;
  /** Sign these exact bytes with pure ML-DSA-65 and the supplied context. */
  sign(message: Uint8Array, context: Uint8Array): Promise<Uint8Array>;
}

export type SigningOptions = LocalSigner | ExternalSigner;

// Capture the selected key and method before the first asynchronous file read.
export function captureSigner(signer: SigningOptions): SigningOptions {
  if ('sign' in signer) {
    if ('privateKey' in signer || 'passphrase' in signer) throw new TypeError('Choose one signing method');
    return { publicKey: signer.publicKey, sign: signer.sign.bind(signer) };
  }
  const { privateKey, passphrase, publicKey } = signer;
  return publicKey === undefined ? { privateKey, passphrase } : { privateKey, passphrase, publicKey };
}

export function keyFingerprint(publicKey: string): string {
  return 'sha256:' + createHash('sha256').update(decodePublicKey(publicKey)).digest('hex');
}

function deriveKey(passphrase: string, salt: Uint8Array): Promise<Buffer> {
  if (typeof passphrase !== 'string' || Buffer.byteLength(passphrase) > 65536 ||
      [...passphrase].length < 12 || /[\ud800-\udfff]/u.test(passphrase)) {
    throw new Error('Use 12 or more Unicode characters and at most 64 KiB of UTF-8');
  }
  // Fixed costs avoid attacker-supplied memory or CPU settings when reading key files.
  return new Promise((resolve, reject) => {
    scrypt(passphrase, salt, 32, { N: 131072, r: 8, p: 1, maxmem: 192 * 1024 * 1024 },
      (error, key) => error ? reject(error) : resolve(key));
  });
}

export async function generateKeyPair(passphrase: string): Promise<KeyPair> {
  const salt = randomBytes(16);
  const nonce = randomBytes(12);
  const key = await deriveKey(passphrase, salt);
  try {
    await initMlDsa();
    const { publicKey, secretKey } = await ml_dsa65.keygen();
    try {
      const header = [privateTag, toBase64(salt), toBase64(nonce), toBase64(publicKey)].join('.');
      const cipher = createCipheriv('aes-256-gcm', key, nonce, { authTagLength: 16 });
      cipher.setAAD(Buffer.from(header, 'ascii'));
      const encrypted = Buffer.concat([cipher.update(secretKey), cipher.final()]);
      return {
        publicKey: encodePublicKey(publicKey),
        privateKey: [header, toBase64(encrypted), toBase64(cipher.getAuthTag())].join('.') + '\n',
      };
    } finally {
      secretKey.fill(0);
    }
  } finally {
    key.fill(0);
  }
}

async function signLocally({ privateKey, passphrase, publicKey: expected }: LocalSigner, data: Uint8Array) {
  const parts = fields(privateKey, privateTag, 5);
  const salt = fromBase64(parts[0]!, 16);
  const nonce = fromBase64(parts[1]!, 12);
  const publicKey = fromBase64(parts[2]!, ml_dsa65.params.publicKeyBytes);
  if (expected !== undefined && !Buffer.from(publicKey).equals(decodePublicKey(expected))) {
    throw new Error('Private key does not match the pinned public key');
  }
  const encrypted = fromBase64(parts[3]!, ml_dsa65.params.secretKeyBytes);
  const tag = fromBase64(parts[4]!, 16);
  await initMlDsa();
  const key = await deriveKey(passphrase, salt);
  let secretKey: Buffer | undefined;
  try {
    const decipher = createDecipheriv('aes-256-gcm', key, nonce, { authTagLength: 16 });
    decipher.setAAD(Buffer.from([privateTag, ...parts.slice(0, 3)].join('.'), 'ascii'));
    decipher.setAuthTag(tag);
    secretKey = decipher.update(encrypted);
    // Do not use decrypted bytes until GCM authenticates the entire envelope.
    decipher.final();
    const signature = await ml_dsa65.sign(secretKey, data, context());
    return { publicKey, signature };
  } finally {
    key.fill(0);
    secretKey?.fill(0);
  }
}

export async function signDigest(digest: FileDigest, signer: SigningOptions): Promise<string> {
  const data = message(digest);
  let result;
  if ('sign' in signer) {
    const publicKey = decodePublicKey(signer.publicKey);
    const signature = await signer.sign(data.slice(), context());
    if (!(signature instanceof Uint8Array) || signature.length !== ml_dsa65.params.signatureBytes) {
      throw new Error('Invalid signing service response');
    }
    result = { publicKey, signature: new Uint8Array(signature) };
  } else {
    result = await signLocally(signer, data);
  }
  await initMlDsa();
  if (!await ml_dsa65.verify(result.publicKey, data, result.signature, context())) {
    throw new Error('Signature did not match the expected public key and release');
  }
  return encodeSignature(result.signature);
}
