import { createHash } from 'node:crypto';
import { constants } from 'node:fs';
import { open } from 'node:fs/promises';
import { basename, isAbsolute, resolve } from 'node:path';
import { prepareVerification, validName, VerificationError, type FileDigest, type VerificationOptions } from './format.js';

const maxManifest = 8 * 1024 * 1024;
const maxEntries = 50_000;
export const readFlags = constants.O_RDONLY | constants.O_NONBLOCK | (constants.O_NOFOLLOW ?? 0);

export interface VerifyFileOptions extends VerificationOptions {
  /** Explicit paths of artifacts to match by basename against a signed SHA256SUMS file. */
  artifacts?: readonly string[];
}

function fileName(path: string) {
  const name = basename(path);
  if (!validName(name)) throw new TypeError('Expected a file with a valid basename');
  return name;
}

// Anchor relative paths before any await. On POSIX preserve symlink/.. resolution by the OS.
function absoluteInput(path: string) {
  if (process.platform === 'win32') return resolve(path);
  return isAbsolute(path) ? path : process.cwd() + '/' + path;
}

export async function hashFile(path: string, manifest = false): Promise<{ digest: FileDigest; bytes: Uint8Array | undefined }> {
  const name = fileName(path);
  const file = await open(absoluteInput(path), readFlags);
  try {
    const before = await file.stat({ bigint: true });
    if (!before.isFile()) throw new Error('Expected a regular file');
    if (manifest && before.size > maxManifest) throw new VerificationError('Manifest too large');
    const hash = createHash('sha256');
    const chunks: Buffer[] = [];
    let size = 0;
    for await (const chunk of file.createReadStream({ autoClose: false, highWaterMark: 256 * 1024 })) {
      size += chunk.length;
      if (size > before.size) throw new Error('File changed while reading');
      hash.update(chunk);
      if (manifest) chunks.push(chunk);
    }
    const after = await file.stat({ bigint: true });
    if (BigInt(size) !== before.size || before.size !== after.size ||
        before.mtimeNs !== after.mtimeNs || before.ctimeNs !== after.ctimeNs) {
      throw new Error('File changed while reading');
    }
    const digest: FileDigest = { name, size, sha256: hash.digest('hex') };
    return { digest, bytes: manifest ? Buffer.concat(chunks, size) : undefined };
  } finally {
    await file.close();
  }
}

function parseChecksums(bytes: Uint8Array) {
  let text: string;
  try {
    text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    throw new VerificationError('Expected a UTF-8 manifest');
  }
  const entries = new Map<string, string>();
  // Consume lines incrementally to bound allocations even for invalid input.
  for (let start = 0; start < text.length;) {
    const end = text.indexOf('\n', start);
    const line = end < 0 ? text.slice(start) : text.slice(start, end).replace(/\r$/, '');
    const match = /^([a-f0-9]{64}) [ *]([^\r\n]+)$/u.exec(line);
    if (!match || !validName(match[2]!) || entries.has(match[2]!) || entries.size >= maxEntries) {
      throw new VerificationError('Invalid or duplicate checksum entry');
    }
    entries.set(match[2]!, match[1]!);
    if (end < 0) break;
    start = end + 1;
  }
  return entries;
}

/** Authenticate a single file, optionally checking specified local files against its signed checksums. */
export async function verifyFile(path: string, { publicKey, signature, artifacts }: VerifyFileOptions): Promise<boolean> {
  if (artifacts !== undefined && (!Array.isArray(artifacts) || !artifacts.length || artifacts.length > maxEntries)) {
    throw new TypeError('Specify at least one artifact or omit artifacts');
  }
  const verify = prepareVerification({ publicKey, signature });
  const requested = artifacts?.map(p => ({ name: fileName(p), path: absoluteInput(p) }));
  const { digest, bytes } = await hashFile(path, requested !== undefined);
  if (!await verify(digest)) return false;
  if (!requested) return true;

  // Parse exactly the bytes just authenticated. Never resolve or open a path from the manifest.
  const checksums = parseChecksums(bytes!);
  for (const artifact of requested) {
    const expected = checksums.get(artifact.name);
    if (!expected || (await hashFile(artifact.path)).digest.sha256 !== expected) return false;
    checksums.delete(artifact.name);
  }
  return true;
}
