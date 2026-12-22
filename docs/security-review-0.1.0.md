# pqc-release 0.1.0 pre-publication security review

Reviewed on 2026-12-22. This internal engineering review covered the CLI, JavaScript and TypeScript entry points, file and key formats, dependency provenance, archive contents and GitHub Actions integration. It provides no independent audit, certification or guarantee that the code is free of vulnerabilities.

## Changes made during review

| Observation | Resolution and regression coverage |
| --- | --- |
| A local signing call could supply a public key that the implementation ignored. | The API, CLI and action accept a trusted public key for local signing. A mismatch stops signing. Tests cover both correct and incorrect pins and changes to the options object while reading. |
| The CLI followed symlinks on key, passphrase and signature inputs. | Shared input flags reject final symlinks on systems supporting [O_NOFOLLOW](https://nodejs.org/api/fs.html#file-open-constants). The CLI suite checks input links and exclusive output creation. |
| A change of the working directory could redirect a relative file open during verification. | File and artifact paths are anchored before asynchronous work. A regression test switches directories while checking a signed manifest. |
| Malformed key or signature text was decoded after reading the download. | Both verification entry points parse bounded envelopes first. A test verifies rejection before opening a missing file. |
| A broad npm file list could include leftovers from previous builds. | The package enumerates shipped files. The packed-consumer test checks exact paths and the CLI executable permission. |
| CI checked a changed artifact through the CLI alone. | The composite action now reports the CLI exit status. CI requires both step failure and a verification rejection when it changes the second file. |

## Security controls reviewed

- The verifier reconstructs the signed record from the expected basename, byte count and SHA-256 digest. The only signature algorithm is pure ML-DSA-65, with the fixed context documented in the [file format](format.md). Tests check the same record with the raw library API and Node 26's native verifier.
- Local keys use a fresh salt and nonce, fixed [scrypt settings](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html#scrypt) and AES-256-GCM. The implementation initializes the signing library before decrypting, checks [GCM authentication](https://nodejs.org/api/crypto.html#decipherfinaloutputencoding) before signing, and clears owned key buffers in cleanup handlers. Generated and delegated signatures are checked before being returned.
- Manifest verification parses the exact authenticated bytes, rejects duplicate and unsafe names, and opens only caller-specified files. Tests cover invalid manifests, changed content and omitted or incorrect files.
- Workflow permissions are read-only. CI uses disposable keys. Actions are pinned by commit ID and shell inputs pass through quoted environment variables. The composite builds from its own lockfile in a separate temporary directory. See [GitHub Actions guidance](https://docs.github.com/en/actions/reference/security/secure-use).

## Local evidence

- All 22 tests passed on Node 22.13.0, 24.24.0 and 26.15.1. The clean packed consumer compiled and ran a TypeScript program and invoked the installed CLI. Chromium checked valid and changed data using the browser module.
- The signing and verification shell step checked copies of all three release files against a freshly signed copy of the fips-crypto 2.2.1 checksum manifest. Changing the standards archive returned status 1.
- The runtime dependency is pinned to `fips-crypto@2.2.1`. Its lockfile integrity matched the release archive, and GitHub verified the build attestation against `fzheng/fips-crypto/.github/workflows/publish.yml` and `refs/tags/v2.2.1`.
- `npm audit` reported zero known advisories for this dependency tree. `npm audit signatures` verified eight installed registry signatures and five available attestations on the review platform. These are point-in-time observations.
- Adding unrelated files to the build and docs directories produced a byte-identical npm archive. The unrelated files were absent from both archives. The local npm 12.2.3 archive SHA-256 was `647b166dc9c1cdad0619a1d12f589ebdc0ac8924f43765ec0cb1ca0559ff33f1`. Recheck the actual tarball before publication.

## Remaining trust assumptions

Provision the authentic public key separately. Keep a trusted version policy to prevent replay of old valid releases. Protect parent directories and prevent replacement of files between verification and use. Verification covers only requested artifacts. Local signing uses process memory, and JavaScript cannot guarantee erasure of all secret copies. The custom format and calling code received review, with the underlying algorithms and runtime treated as dependencies. See [SECURITY.md](../SECURITY.md) for deployment limits.
