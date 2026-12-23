# Releasing pqc-release

[Publish](https://github.com/fzheng/pqc-release/actions/workflows/publish.yml) runs when a maintainer pushes a new version tag. A push to `main` alone runs CI. The release job uses the package's [npm trusted publisher](https://docs.npmjs.com/trusted-publishers/) for `fzheng/pqc-release`, workflow `publish.yml` and GitHub environment `npm`. That environment accepts only tags matching `v*`. GitHub-hosted runners request short-lived OIDC credentials. There is no npm token secret to maintain.

## Make a release

1. In a release branch, update the version in `package.json` and `package-lock.json` together. For a patch release, use `npm version patch --no-git-tag-version --ignore-scripts`. Review the README and run `npm test` and `npm run test:pack`.
2. Merge the reviewed changes into `main` and wait for CI. Review workflow changes as carefully as source changes. Only trusted maintainers should have permission to create release tags.
3. From a clean, up-to-date `main` checkout, push exactly one new tag. This starts a real publication. Wait for each release to finish before starting the next.

```sh
git switch main
git pull --ff-only origin main
tag="v$(node -p 'require("./package.json").version')"
git tag -a "$tag" -m "Release pqc-release $tag"
git push origin "refs/tags/$tag"
```

Use a stable tag such as `v1.2.3` to publish with the npm `latest` tag. A prerelease such as `v1.2.3-rc.1` goes to `next` and becomes a GitHub prerelease. Versions with build metadata are unsupported.

## What the workflow checks

- The tag must match the package and lockfile, point at the tip of `main` and be newer than the original `0.1.0` release. The workflow refuses to move the selected npm channel backwards.
- The release must pass the Node.js, Chromium, GitHub Action and packed-consumer checks. The exact tarball used by the consumer test is uploaded with `SHA256SUMS`. GitHub attests the archive.
- The isolated publisher checks the archive again and runs `npm publish` with provenance, public access and lifecycle scripts disabled. Only this job uses the `npm` environment.
- The read-only verifier checks the tarball against GitHub's attestation and the npm registry, verifies the installed files and dependency pin, checks npm signatures and provenance against the workflow, commit and tag, and exercises the CLI and JavaScript API. It compares the registry README for `latest` and the archived and installed READMEs for every release.
- After successful verification, GitHub creates release notes with installation instructions, the action's commit pin and generated changes. It attaches the tested tarball and checksum file, then downloads and compares both assets.

## Verify or recover a release

Use [Verify npm package and README](https://github.com/fzheng/pqc-release/actions/workflows/verify-npm.yml) on `main`. Enter a published version or tag. This workflow has read-only permissions and cannot publish.

```sh
gh workflow run verify-npm.yml --ref main -f tag=v0.1.0
```

The first version, `0.1.0`, was published locally without provenance. Only that release's exact commit and archive SHA-256 qualify for the historical check in `scripts/verify_npm.py`. Future versions must have both GitHub and npm provenance.

npm processing can take several minutes. Verification retries temporary propagation errors at 30-second intervals for up to 25 minutes. A mismatched archive or invalid signature fails the check. If npm accepted the release but a later job failed, inspect the failure and **re-run failed jobs** in the original Publish run. A full retry skips publishing an identical npm version and verifies it again. A release with different bytes or an existing draft requires review. Never move an existing release tag to repair a failed deployment.

To test the verification and publishing safeguards offline, run `python3 -B -m unittest discover -s test -p '*_test.py'` with Python 3.11 or newer.
