# pqc-release v1 file format

This is a project-specific detached signature format. It uses pure [ML-DSA-65](https://csrc.nist.gov/pubs/fips/204/final) from `fips-crypto@2.2.1`. The framing, release records and encrypted key files are specific to this package.

## Signed bytes

Compute SHA-256 over the exact file bytes. Construct the UTF-8 encoding of `JSON.stringify({ v: 1, algorithm: 'ML-DSA-65', name, size, sha256 })` in that field order without indentation, extra whitespace, BOM or trailing newline. For an empty file named `empty.zip` the signed bytes decode to the following line.

```json
{"v":1,"algorithm":"ML-DSA-65","name":"empty.zip","size":0,"sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}
```

- `name` is the original basename. It must be 1–255 UTF-8 bytes. Reject dot and dot-dot names, ASCII controls, DEL, slash, backslash, colon and unpaired surrogates. Case and Unicode normalization are significant.
- `size` is the byte count as a nonnegative JavaScript safe integer.
- `sha256` is exactly 64 lowercase hexadecimal characters.
- Use the UTF-8 bytes of `pqc-release/v1` as the ML-DSA context. Pass the full record to pure ML-DSA-65. The record contains a digest and uses no HashML-DSA mode.

Verifiers reconstruct this record from the input file. The detached signature contains neither a trusted key nor a filename. Renaming the file invalidates verification. Moving it between directories with the same basename preserves verification.

## Text envelopes

Each envelope is one ASCII line. Writers append LF. Readers also accept CRLF or no newline. Fields after the literal tag are unpadded, canonical Base64url. A period separates fields. The sizes below refer to decoded bytes.

| File | Fields, in order |
| --- | --- |
| Public key | `pqc-release-public-v1`, 1,952-byte public key |
| Signature | `pqc-release-signature-v1`, 3,309-byte detached signature |
| Encrypted private key | `pqc-release-private-v1`, 16-byte salt, 12-byte nonce, 1,952-byte public key, 4,032-byte ciphertext, 16-byte authentication tag |

Derive a 32-byte key with [scrypt](https://nodejs.org/api/crypto.html#cryptoscryptpassword-salt-keylen-options-callback) from the exact UTF-8 passphrase and fresh random salt. Use `N = 131072`, `r = 8` and `p = 1`, requiring about 128 MiB of working memory. These costs follow the [OWASP scrypt guidance](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html#scrypt).

Encrypt the expanded private key using AES-256-GCM with a fresh random nonce. Authenticate the exact ASCII header `pqc-release-private-v1.salt.nonce.publicKey` through the last Base64url character of the public key. The GCM authentication tag must verify before the private bytes are used.

## Checksum manifests

Sign the entire `SHA256SUMS` file as an ordinary release file. The signature covers every byte, including line endings. When artifacts are requested the verifier parses the authenticated bytes as UTF-8 with one entry per line. Use a lowercase SHA-256 digest, one space, a mode character (space or `*`) and the exact basename. LF and CRLF lines are accepted. The final newline is optional.

```text
e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  empty.zip
```

The manifest is limited to 8 MiB and 50,000 entries. Reject duplicate names, nested paths, escaped GNU filenames, blank lines and comments. The caller supplies the local files to open. Each requested file must have a unique basename listed in the manifest and match its digest. Unrequested entries are syntax-checked only. Without an artifact list the verifier authenticates the manifest as a single file without parsing entries.
