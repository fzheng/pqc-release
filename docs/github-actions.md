# GitHub Actions

Use the composite action on an Ubuntu runner. Replace `REVIEWED_COMMIT_SHA` in the examples with the full commit ID of a reviewed revision of `fzheng/pqc-release`. In a checkout of this repository, `uses: ./` runs the same action.

The action sets up Node.js 24 and builds the CLI in a fresh runner temporary directory from the action's source and lockfile. It needs network access for setup and npm installation. npm lifecycle scripts are disabled during installation. File paths are relative to the workspace unless absolute.

## Verify a download

Place a previously authenticated public key at `keys/publisher.pub` in a trusted checkout. Download the expected version of the manifest, detached signature and artifacts into `downloads/` before this step. Keep the key and the list of expected files under your control.

```yaml
- name: Check the signature and downloaded files
  uses: fzheng/pqc-release@REVIEWED_COMMIT_SHA
  with:
    file: downloads/SHA256SUMS
    key: keys/publisher.pub
    artifacts: |
      downloads/app.tar
      downloads/sbom.json
```

This checks `downloads/SHA256SUMS.sig`, then checks both named files. Omitting `artifacts` verifies only the signed file itself. To verify a directly signed archive, set `file: downloads/app.tar`, supply its trusted public key and put the signature in `downloads/app.tar.sig`. Any verification or input error fails the step. Run installation or publication only after success.

## Sign in a protected release job

Generate keys outside the workflow. Store the base64 encoding of the **encrypted** private key file as `PQC_PRIVATE_KEY_BASE64` and its passphrase as `PQC_PASSPHRASE` in a protected `release` environment. Store the independently authenticated public key text in the environment variable `PQC_PUBLIC_KEY` under Actions configuration variables. Use environment reviewers, protected release tags and a fresh runner. Restrict who can change the workflow and the signing inputs.

The example assumes a workflow triggered by a tag push. Supply your previously tested files in `out/` from a trusted build. Keep the signing job separate from jobs that execute downloaded artifacts or pull request code. The caller controls which refs may sign.

```yaml
jobs:
  sign:
    if: github.event_name == 'push' && startsWith(github.ref, 'refs/tags/v') && github.ref_protected
    environment: release
    runs-on: ubuntu-24.04
    permissions:
      contents: read
    steps:
      # Fetch the approved build into out/ here.
      - name: Prepare the manifest and protected key file
        env:
          ENCRYPTED_KEY: ${{ secrets.PQC_PRIVATE_KEY_BASE64 }}
          EXPECTED_KEY: ${{ vars.PQC_PUBLIC_KEY }}
        run: |
          (cd out && sha256sum app.tar sbom.json > SHA256SUMS)
          umask 077
          printf '%s' "$ENCRYPTED_KEY" | base64 --decode > "$RUNNER_TEMP/private.key"
          printf '%s' "$EXPECTED_KEY" > "$RUNNER_TEMP/public.key"

      - name: Sign the checksum manifest
        uses: fzheng/pqc-release@REVIEWED_COMMIT_SHA
        with:
          operation: sign
          file: out/SHA256SUMS
          key: ${{ runner.temp }}/private.key
          public-key: ${{ runner.temp }}/public.key
          passphrase: ${{ secrets.PQC_PASSPHRASE }}

      - name: Remove the temporary key
        if: always()
        run: rm -f -- "$RUNNER_TEMP/private.key"
```

Verify the result with your pinned public key before distributing `out/SHA256SUMS`, `out/SHA256SUMS.sig` and the two downloads together. Keep existing release provenance and code-signing checks in place.

| Input | Purpose |
| --- | --- |
| `operation` | Defaults to `verify`. Use `sign` to create a detached signature. |
| `file` | Required local file or manifest path. |
| `key` | Required public key path for verification or encrypted private key path for signing. |
| `public-key` | Optional signing check. Require the private key to match the trusted public key at this path. |
| `signature` | Signature path to read or create. Defaults to the file path plus `.sig`. Existing signatures are never overwritten. |
| `artifacts` | Optional list of local files to check against a signed manifest, one per line. Verification only. |
| `passphrase` | Required for signing. Supply a secret through this input so the build runs without the passphrase. |

The action fails when the CLI returns a nonzero status. The `exit-code` output reports the CLI status when available. A missing status can indicate a setup failure. Keep the default failure behavior for a release gate.

See [GitHub's secure use guidance](https://docs.github.com/en/actions/reference/security/secure-use) for action pinning and secret handling. The [CI workflow](https://github.com/fzheng/pqc-release/blob/main/.github/workflows/ci.yml) uses fresh disposable keys to exercise both operations and reject a changed file.
