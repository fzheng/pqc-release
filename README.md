# pqc-release

**Sign a software release once. Verify the download in Node.js, a browser or CI.**

`pqc-release` creates detached ML-DSA-65 signatures for archives, SBOMs and checksum manifests. It streams files in Node.js and supports offline verification after installation. Its only runtime dependency is [fips-crypto 2.2.1](https://www.npmjs.com/package/fips-crypto/v/2.2.1).

[JavaScript and TypeScript](docs/api.md) · [GitHub Actions](docs/github-actions.md) · [File format](docs/format.md) · [Security](SECURITY.md)

## Try it locally

Use Node.js 22.13 or newer. In this checkout, build once and run the CLI with a disposable key. These commands use a POSIX shell and OpenSSL.

```sh
npm ci --ignore-scripts
npm run build
export PQC_RELEASE_PASSPHRASE="$(openssl rand -hex 32)"
node dist/cli.js keygen
printf 'version 1\n' > app.txt
node dist/cli.js sign app.txt --key private.key
unset PQC_RELEASE_PASSPHRASE
node dist/cli.js verify app.txt --key public.key
```

The last command prints `Signature verified (ML-DSA-65).` Change `app.txt` and run verification again. It will fail with exit code 1.

The example discards the passphrase. For real releases, store it securely and separately from the encrypted private key. Use a new directory for each trial. The CLI refuses to overwrite keys and signatures.

## Install the npm package

Run `npm pack` in this checkout. In a separate project, install the resulting archive to use the API and the `pqc-release` executable.

```sh
npm install --ignore-scripts /path/to/pqc-release-0.1.0.tgz
./node_modules/.bin/pqc-release --help
```

## Sign several downloads together

In the release folder, create a checksum manifest using the filenames your users will download. With the CLI on your PATH, sign once and share the files, `SHA256SUMS` and `SHA256SUMS.sig`.

```sh
sha256sum app.tar.gz sbom.json > SHA256SUMS
pqc-release sign SHA256SUMS --key /secure/private.key \
  --public-key /trusted/public.key --passphrase-file /secure/passphrase
```

The optional `--public-key` check prevents signing with the wrong key. Consumers obtain the public key independently and check the files they want to use.

```sh
pqc-release verify SHA256SUMS --key /trusted/public.key \
  --artifact app.tar.gz --artifact sbom.json
```

Omitting `--artifact` checks only the signed manifest. Signatures bind each signed file to its original basename. Keep the expected version in your release policy to prevent reuse of older valid downloads.

## Verify from JavaScript

```js
import { readFile } from 'node:fs/promises';
import { verifyFile } from 'pqc-release';

const valid = await verifyFile('SHA256SUMS', {
  publicKey: await readFile('/trusted/public.key', 'utf8'),
  signature: await readFile('SHA256SUMS.sig', 'utf8'),
  artifacts: ['app.tar.gz', 'sbom.json'],
});
if (!valid) throw new Error('Release verification failed');
```

Only proceed on a result of `true`. Invalid inputs and I/O errors can also throw. The [API guide](docs/api.md) covers typed signers, browser verification, key fingerprints and all CLI options.

## Development

Run `npm test` for the API and CLI suite and `npm run test:pack` for a clean installation and TypeScript consumer test. For a browser test, run `npx playwright install chromium` and `npm run test:browser`. The [CI workflow](https://github.com/fzheng/pqc-release/blob/main/.github/workflows/ci.yml) also exercises the [composite GitHub Action](https://github.com/fzheng/pqc-release/blob/main/action.yml).

This is an initial release with a project-specific file format. Review the [security limits](SECURITY.md) before using it for production releases.

[MIT license](LICENSE)
