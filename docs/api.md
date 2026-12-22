# CLI and programming guide

Use Node.js 22.13 or later. The npm package ships ES modules and TypeScript declarations. The examples use `pqc-release` as an installed dependency. See the [local installation steps](../README.md#install-the-npm-package).

## CLI

```text
pqc-release keygen [--private-key private.key] [--public-key public.key]
pqc-release sign <file> --key private.key [--public-key public.key] [--out <file>.sig]
pqc-release verify <file> --key public.key [--signature <file>.sig] [--artifact <path> ...]
pqc-release fingerprint --key public.key
pqc-release --help | --version
```

For `keygen` and `sign`, supply exactly one of the following.

- Set `PQC_RELEASE_PASSPHRASE` only for the process that needs it.
- Pass `--passphrase-file /protected/path`. The CLI removes one trailing LF or CRLF from this UTF-8 file. Other whitespace is significant.

Use a high-entropy passphrase of at least 12 Unicode characters and at most 65,536 UTF-8 bytes. Raw passphrases are never CLI arguments. Key and signature files are small UTF-8 text files. Keep the encrypted key and passphrase separate. Outputs use exclusive creation. If creation fails partway through key generation, check both output paths before retrying with fresh filenames.

`fingerprint` prints `sha256:` followed by the lowercase SHA-256 digest of the raw public key. Compare the entire fingerprint through an authenticated channel before trusting that key.

Use `sign --public-key` to pin the expected signer. A mismatch stops signing. In the API supply the same trusted key text in `LocalSigner.publicKey`. If omitted, the signer uses the authenticated key in the encrypted envelope. Use regular files for all inputs. On supported systems the CLI rejects final symlinks, including key and passphrase files.

| Exit code | Meaning |
| --- | --- |
| 0 | Requested operation succeeded. |
| 1 | Verification rejected a signature, checksum or malformed signed input. |
| 2 | Usage, I/O, key loading, signing or other operational error. |

The CLI only checks files requested by the caller. Verification with `--artifact` treats the signed file as a [checksum manifest](format.md#checksum-manifests). Without it the CLI verifies the file itself.

## Node.js and TypeScript

The API uses key and signature **text**. File arguments are paths. Byte API names are the original basenames, including extensions, with no directory components. Use `verifyFile` for large files because it streams their contents.

```ts
import { randomBytes } from 'node:crypto';
import { generateKeyPair, keyFingerprint, signFile, verifyFile } from 'pqc-release';
import type { LocalSigner, VerifyFileOptions } from 'pqc-release';

// A disposable example. For repeat releases, load the same protected key and passphrase.
const passphrase = randomBytes(32).toString('hex');
const { privateKey, publicKey } = await generateKeyPair(passphrase);
const signer: LocalSigner = { privateKey, passphrase, publicKey };
const signature = await signFile('app.tar.gz', signer);
const options: VerifyFileOptions = { signature, publicKey };
if (!await verifyFile('app.tar.gz', options)) throw new Error('Verification rejected');
console.log(keyFingerprint(publicKey));
```

Write the returned signature unchanged, for example with `await writeFile('app.tar.gz.sig', signature, { flag: 'wx' })` from `node:fs/promises`. Use `signFile('SHA256SUMS', signer)` to sign an existing checksum manifest. Set `artifacts: ['app.tar.gz', 'sbom.json']` in the verification options to check those downloads too.

| API | Result |
| --- | --- |
| `generateKeyPair(passphrase)` | Promise of `{ publicKey, privateKey }` containing encoded text. |
| `keyFingerprint(publicKey)` | Printable fingerprint of the raw ML-DSA-65 key. |
| `encodePublicKey(bytes)`, `decodePublicKey(text)` | Convert between the package text format and 1,952 raw public bytes. |
| `signFile(path, signer)`, `signBytes(bytes, { name, ...signer })` | Promise of detached signature text. |
| `verifyFile(path, { publicKey, signature, artifacts? })` | Promise of a boolean for the file and any requested artifacts. |
| `verifyBytes(bytes, { name, publicKey, signature })` | Promise of a boolean for one in-memory file. |

A validly formatted signature can fail to match, yielding `false`. Malformed signature envelopes and malformed signed checksum entries can throw `VerificationError`. Invalid keys, unavailable files and other operational problems can throw other errors. **Accept only an explicit `true`**. The verifier provides no automatic fallback.

## Existing signing service

Use an `ExternalSigner` for a dedicated immutable key held by a signing service. The adapter receives the exact [release record and context](format.md#signed-bytes). Its response must be a raw ML-DSA-65 signature. The package verifies the response against the supplied public key before returning the detached text.

```ts
import { encodePublicKey, signFile, type ExternalSigner } from 'pqc-release';

export function signWithService(
  trustedRawKey: Uint8Array,
  signPure: ExternalSigner['sign'],
): Promise<string> {
  const signer: ExternalSigner = {
    publicKey: encodePublicKey(trustedRawKey),
    sign: signPure,
  };
  return signFile('SHA256SUMS', signer);
}
```

Map `signPure(record, context)` to your authorized service operation. Verify that it supports pure ML-DSA-65 and the exact context. Reject unsupported modes. Keep the key reference and access policy stable until the request finishes.

## Browser verification

Import only `pqc-release/verify` in a browser bundle. This entry point exports `verifyBytes`, `encodePublicKey`, `decodePublicKey` and `VerificationError`. Run in a secure context with Web Crypto and WebAssembly available.

```js
import { verifyBytes } from 'pqc-release/verify';

export async function checkDownload(file, trustedPublicKey, signatureText) {
  const bytes = new Uint8Array(await file.arrayBuffer());
  if (!await verifyBytes(bytes, {
    name: file.name,
    publicKey: trustedPublicKey,
    signature: signatureText,
  })) throw new Error('Invalid download');
}
```

This API holds the file in memory. Limit file size before accepting uploads. For esbuild, bundle as an ES module and put the matching `fips_crypto_wasm_bg.wasm` from `fips-crypto/dist/pkg/` alongside the generated module. Serve it with MIME type `application/wasm`. The [Chromium test](https://github.com/fzheng/pqc-release/blob/main/test/browser.mjs) exercises this layout. See the [pinned library's browser guide](https://github.com/fzheng/fips-crypto/blob/v2.2.1/docs/BROWSERS.md) for other bundlers.
