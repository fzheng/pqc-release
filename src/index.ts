import { createHash } from 'node:crypto';
import { hashFile } from './files.js';
import { captureSigner, signDigest, type SigningOptions } from './keys.js';

export { verifyBytes, encodePublicKey, decodePublicKey, VerificationError,
  type VerificationOptions, type VerifyBytesOptions } from './verify.js';
export { verifyFile, type VerifyFileOptions } from './files.js';
export { generateKeyPair, keyFingerprint, type KeyPair, type SigningOptions, type LocalSigner,
  type ExternalSigner } from './keys.js';

export type SignBytesOptions = SigningOptions & { name: string };

/** Stream a release file or checksum manifest and return its detached signature text. */
export async function signFile(path: string, signer: SigningOptions): Promise<string> {
  const selected = captureSigner(signer);
  const { digest } = await hashFile(path);
  return signDigest(digest, selected);
}

/** Sign in-memory contents using the intended release basename. */
export async function signBytes(bytes: Uint8Array, options: SignBytesOptions): Promise<string> {
  if (!(bytes instanceof Uint8Array)) throw new TypeError('Expected a Uint8Array');
  const sha256 = createHash('sha256').update(bytes).digest('hex');
  return signDigest({ name: options.name, size: bytes.byteLength, sha256 }, captureSigner(options));
}
