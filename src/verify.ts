import { prepareVerification, validName, type VerificationOptions } from './format.js';

export { encodePublicKey, decodePublicKey, VerificationError, type VerificationOptions } from './format.js';

export interface VerifyBytesOptions extends VerificationOptions {
  /** The expected original basename, including its extension. */
  name: string;
}

/** Verify an in-memory file in a secure browser context or Node.js. */
export async function verifyBytes(bytes: Uint8Array, { name, publicKey, signature }: VerifyBytesOptions): Promise<boolean> {
  if (!(bytes instanceof Uint8Array)) throw new TypeError('Expected a Uint8Array');
  if (!validName(name)) throw new TypeError('Expected a valid release basename');
  const verify = prepareVerification({ publicKey, signature });
  const copy = new Uint8Array(bytes);
  const hash = await globalThis.crypto.subtle.digest('SHA-256', copy);
  const sha256 = Array.from(new Uint8Array(hash), b => b.toString(16).padStart(2, '0')).join('');
  return verify({ name, size: copy.length, sha256 });
}
