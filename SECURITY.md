# Security and trust

## What a successful check means

The selected ML-DSA-65 public key verifies a signature over a versioned record of a file's name, length and digest. With explicit artifact paths the verifier also matches each requested file against the authenticated checksum manifest. This says nothing about malware, vulnerabilities, the safety of the build environment or who owns an unauthenticated key.

A publisher must distribute the public key or its expected fingerprint through a trusted channel independent of the release download. Pin it in protected configuration. Plan for key rotation, revocation and compromise. Bind the expected release version to your policy, for example by checking a versioned filename and a trusted release index. A previously signed file remains valid under the same key. The format has no expiry, timestamp, transparency log or revocation service.

## Protect the signing key

- Generate a dedicated key for this tool in a trusted environment. Use a high-entropy, unique passphrase stored separately. Preserve secure backups of both. The passphrase length check alone cannot ensure adequate entropy.
- Store the encrypted key and passphrase outside any checkout, release bundle, cache or diagnostic log. The CLI creates a private key with mode `0600` on POSIX systems. Verify permissions and use appropriate ACLs elsewhere. Pin the expected public key when signing using `--public-key` or the local signer's `publicKey` option.
- Prefer a signing service in shared CI. Scope access to an immutable key version and authorized release jobs. The [API](docs/api.md) verifies each returned signature against the expected public key before returning it. Protect the service's authorization and input validation.
- Local signing decrypts the expanded private key in memory. The code clears owned secret byte arrays on exit where possible. Copies may remain in JavaScript strings, environment variables, system libraries, WebAssembly or runtime buffers. Avoid core dumps and untrusted plugins on signing hosts.
- Keep signing separate from untrusted builds, branch code and pull requests. Pin tools to reviewed versions and GitHub Actions to full commit IDs. Keep independent provenance and existing signatures in place. See [GitHub's security guidance](https://docs.github.com/en/actions/reference/security/secure-use).

## Verify before use

Use isolated directories whose contents and parent directories cannot be modified by another actor. Supply regular files. Where the operating system supports [O_NOFOLLOW](https://nodejs.org/api/fs.html#file-open-constants), input reads reject a symlink at the last path component. This check does not protect ancestor directories or hard links. Verify locally selected files and consume those same bytes. A checked file may be replaced after verification. No filesystem verification API here locks paths or protects subsequent installation. Keep untrusted archive extraction separate.

A successful signature over a manifest alone authenticates the manifest. Request every artifact your workflow will use. Reject both a `false` result and an exception. On the CLI require exit code 0. In a browser, serve trusted verifier code, its matching WASM, and your pinned public key over a trusted origin. A compromised verification page can misreport results.

## Assurance and disclosure

This project uses the [FIPS 204 ML-DSA algorithm](https://csrc.nist.gov/pubs/fips/204/final) through `fips-crypto@2.2.1`. The [envelope and release record](docs/format.md) are specific to this project. The package has no independent security audit or FIPS 140 module validation. Use it for evaluation where validation is required.

Report suspected security issues privately to the [repository maintainer](https://github.com/fzheng) or use GitHub's private vulnerability reporting if available. Share the affected version and reproduction steps with disposable inputs. Never send production signing keys or passphrases.
