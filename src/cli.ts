#!/usr/bin/env node
import { closeSync, fstatSync, lstatSync, openSync, readFileSync, readSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { parseArgs } from 'node:util';
import { generateKeyPair, keyFingerprint, signFile, VerificationError, verifyFile } from './index.js';
import { readFlags } from './files.js';

const help = `pqc-release · ML-DSA-65 release signatures

  pqc-release keygen [--private-key private.key] [--public-key public.key]
  pqc-release sign <file> --key private.key [--public-key public.key] [--out <file>.sig]
  pqc-release verify <file> --key public.key [--signature <file>.sig] [--artifact <path> ...]
  pqc-release fingerprint --key public.key
  pqc-release --help | --version

For keygen and sign, set PQC_RELEASE_PASSPHRASE or use --passphrase-file <path>.
Use at least 12 characters. Output files must be new.
Repeat --artifact to check specific local files against a signed SHA256SUMS.
Get the public key from a trusted source before verifying.`;

class CliError extends Error {}

const commands = new Map([
  ['keygen', ['private-key', 'public-key', 'passphrase-file']],
  ['sign', ['key', 'public-key', 'out', 'passphrase-file']],
  ['verify', ['key', 'signature', 'artifact']],
  ['fingerprint', ['key']],
]);

function parse(args: string[], allowed: string[]) {
  const options = {
    key: { type: 'string' }, 'private-key': { type: 'string' }, 'public-key': { type: 'string' },
    'passphrase-file': { type: 'string' }, out: { type: 'string' }, signature: { type: 'string' },
    artifact: { type: 'string', multiple: true },
  } as const;
  try {
    const { tokens, values, positionals } = parseArgs({ args, options, allowPositionals: true, tokens: true });
    const seen = new Set<string>();
    for (const token of tokens) {
      if (token.kind !== 'option') continue;
      if (!allowed.includes(token.name) || !token.value || seen.has(token.name)) throw new Error();
      if (token.name !== 'artifact') seen.add(token.name);
    }
    return { values, positionals };
  } catch {
    // An accidental secret on the command line must not appear in a diagnostic.
    throw new CliError('Invalid options. See pqc-release --help.');
  }
}

function readText(path: string, label: string, limit = 65536): string {
  // Bound the actual read even if a file changes after opening.
  const bytes = Buffer.alloc(limit + 1);
  try {
    const fd = openSync(path, readFlags);
    try {
      if (!fstatSync(fd).isFile()) throw new Error();
      let size = 0;
      while (size <= limit) {
        const count = readSync(fd, bytes, size, bytes.length - size, null);
        if (count === 0) return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes.subarray(0, size));
        size += count;
      }
      throw new Error();
    } finally {
      closeSync(fd);
    }
  } catch {
    throw new CliError(`Cannot read ${label}. Use a regular UTF-8 file of at most ${limit} bytes.`);
  } finally {
    bytes.fill(0);
  }
}

function passphrase(file?: string) {
  const value = process.env.PQC_RELEASE_PASSPHRASE;
  if ((file === undefined) === (value === undefined)) {
    throw new CliError('Use exactly one of PQC_RELEASE_PASSPHRASE or --passphrase-file.');
  }
  return file === undefined ? value! : readText(file, 'passphrase', 65538).replace(/\r?\n$/, '');
}

function writeNew(path: string, data: string, mode = 0o644) {
  try {
    writeFileSync(path, data, { flag: 'wx', mode });
  } catch {
    throw new CliError('Cannot create output file. Choose a new, writable destination.');
  }
}

async function main([command, ...args]: string[]) {
  if (command === '--version' && !args.length) {
    const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
    return console.log(pkg.version);
  }
  if (!command || (['--help', '-h'].includes(command) && !args.length)) {
    if (!command) process.exitCode = 2;
    return console.log(help);
  }
  const allowed = commands.get(command);
  if (!allowed) throw new CliError('Unknown command. See pqc-release --help.');
  if (args.length === 1 && args[0] === '--help') return console.log(help);
  const { values, positionals } = parse(args, allowed);
  const [file] = positionals;
  const needsFile = command === 'sign' || command === 'verify';
  if (needsFile ? !file || positionals.length !== 1 : positionals.length !== 0) {
    throw new CliError('Invalid file arguments. See pqc-release --help.');
  }
  if (command === 'keygen') {
    const priv = values['private-key'] ?? 'private.key';
    const pub = values['public-key'] ?? 'public.key';
    if (resolve(priv) === resolve(pub) || [priv, pub].some(p => lstatSync(p, { throwIfNoEntry: false }))) {
      throw new CliError('Choose two new key files. Existing files will never be overwritten.');
    }
    const pair = await generateKeyPair(passphrase(values['passphrase-file']));
    writeNew(priv, pair.privateKey, 0o600);
    writeNew(pub, pair.publicKey);
    return console.log('Created key pair. Public key fingerprint', keyFingerprint(pair.publicKey));
  }
  if (!values.key) throw new CliError('Specify --key with a path to the key file.');
  if (command === 'sign') {
    const signature = await signFile(file!, {
      privateKey: readText(values.key, 'private key'),
      ...(values['public-key'] && { publicKey: readText(values['public-key'], 'public key') }),
      passphrase: passphrase(values['passphrase-file']),
    });
    writeNew(values.out ?? file + '.sig', signature);
    return console.log('Created detached ML-DSA-65 signature.');
  }
  const publicKey = readText(values.key, 'public key');
  if (command === 'fingerprint') return console.log(keyFingerprint(publicKey));
  const signature = readText(values.signature ?? file + '.sig', 'signature');
  const valid = await verifyFile(file!, {
    publicKey, signature, ...(values.artifact && { artifacts: values.artifact }),
  });
  if (!valid) {
    process.exitCode = 1;
    return console.error('Verification failed.');
  }
  console.log('Signature verified (ML-DSA-65).');
  if (values.artifact) console.log(`Verified ${values.artifact.length} requested artifact(s).`);
}

main(process.argv.slice(2)).catch((error: unknown) => {
  if (error instanceof VerificationError) {
    process.exitCode = 1;
    console.error('Verification failed.');
  } else {
    process.exitCode = 2;
    console.error(error instanceof CliError ? error.message :
      'Operation failed. Check files, key and passphrase (12 or more characters, up to 64 KiB).');
  }
});
