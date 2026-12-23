"""Read-only post-publish check of the release, npm consumer and signed build identity."""
import argparse
import base64
import hashlib
import http.client
import io
import json
import os
import re
import ssl
import subprocess
import tarfile
import time
from pathlib import Path
from tempfile import TemporaryDirectory

PACKAGE = "pqc-release"
DEPENDENCY = "fips-crypto"
REPOSITORY = "https://github.com/fzheng/pqc-release"
PROVENANCE = "https://slsa.dev/provenance/v1"
REGISTRY = "https://registry.npmjs.org/"
LIMIT = 16 * 1024 * 1024
# The initial release was published locally before trusted publishing was configured.
ORIGINAL = ("0.1.0", "4689e3b475b7858dd7e4899757d6975bfe812321",
            "647b166dc9c1cdad0619a1d12f589ebdc0ac8924f43765ec0cb1ca0559ff33f1")


class Pending(Exception):
    """Only transient transport failures and propagation delays may be retried."""


def require(condition, message):
    if not condition:
        raise ValueError(message)


def version_key(version):
    """Return a sortable SemVer key for stable or prerelease tags without build metadata."""
    require(isinstance(version, str) and len(version) <= 128, "Invalid version")
    core, sep, suffix = version.partition("-")
    require(re.fullmatch(r"(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}", core), "Invalid version")
    fields = []
    if sep:
        for part in suffix.split("."):
            require(re.fullmatch(r"[a-zA-Z0-9-]+", part), "Invalid prerelease")
            if part.isdigit():
                require(part == str(int(part)), "Invalid prerelease number")
                fields.append((0, int(part)))
            else:
                fields.append((1, part))
    return tuple(map(int, core.split("."))), not sep, fields


def tarball_url(name, version):
    return f"{REGISTRY}{name}/-/{name}-{version}.tgz"


def historical(version, commit, archive):
    if version != ORIGINAL[0]:
        return False
    require((version, commit, hashlib.sha256(archive).hexdigest()) == ORIGINAL,
            "Original release commit or archive mismatch")
    return True


def archive_files(archive, source, readme):
    files = {}
    remaining = LIMIT
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as tar:
        for member in tar:
            name = member.name.removeprefix("package/")
            require(member.name == "package/" + name and member.isfile() and name not in files and
                    not {"", ".", ".."}.intersection(name.split("/")) and "\\" not in name,
                    "Unexpected archive entry")
            remaining -= member.size
            require(remaining >= 0 and len(files) < 256, "Oversized archive contents")
            files[name] = tar.extractfile(member).read()
    require(json.loads(files["package.json"]) == source, "Archived package.json differs from release tag")
    require(files["README.md"] == readme, "Archived README differs from release tag")
    return files


def transient(status):
    return status in (404, 408, 429) or 500 <= status < 600


def metadata():
    conn = http.client.HTTPSConnection("registry.npmjs.org", timeout=20)
    try:
        conn.request("GET", "/" + PACKAGE, headers={"Accept": "application/json", "Cache-Control": "no-cache"})
        response = conn.getresponse()
        if transient(response.status):
            raise Pending(f"Registry metadata returned HTTP {response.status}")
        require(response.status == 200, f"Unexpected registry response HTTP {response.status}")
        data = response.read(LIMIT + 1)
        require(len(data) <= LIMIT, "Oversized registry metadata")
        return json.loads(data)
    except ssl.SSLCertVerificationError:
        raise
    except (OSError, http.client.HTTPException) as error:
        raise Pending(f"Registry connection failed ({type(error).__name__})") from error
    finally:
        conn.close()


def check_metadata(doc, source, integrity, readme, legacy, allow_older):
    version = source["version"]
    require(doc["name"] == PACKAGE, "Wrong registry package")
    versions = doc.get("versions", {})
    package = versions.get(version)
    if package is None:
        raise Pending("Version missing from npm")
    for field in ("name", "version", "dependencies", "bin", "repository"):
        require(package[field] == source[field], f"Registry {field} mismatch")
    dist = package["dist"]
    require(dist["tarball"] == tarball_url(PACKAGE, version) and dist["integrity"] == integrity,
            "Published URL or integrity mismatch")
    if not dist.get("signatures") or (not legacy and not dist.get("attestations")):
        raise Pending("Registry signature or provenance missing")
    if dist.get("attestations"):
        require(dist["attestations"]["url"] == f"{REGISTRY}-/npm/v1/attestations/{PACKAGE}@{version}",
                "Unexpected attestation URL")

    # Only latest has a registry-level README. Still compare archived and installed
    # READMEs for a prerelease or a manually requested older release.
    tags = doc.get("dist-tags", {})
    channel = "next" if "-" in version else "latest"
    current = tags.get(channel)
    if current != version and not (allow_older and current in versions and
                                   version_key(current) > version_key(version)):
        raise Pending(f"npm {channel} does not point to the expected version yet")
    if tags.get("latest") == version:
        if doc.get("readme") != readme.decode("utf-8"):
            raise Pending("Registry README missing or stale")
        print("Registry README matches the tagged README.", flush=True)
    else:
        print("This version is not latest. Comparing its archived and installed READMEs.", flush=True)


def npm(folder, *args):
    command = ["npm", *args, "--json", "--ignore-scripts", "--registry=" + REGISTRY,
               "--cache=" + str(folder / "cache"), "--fetch-retries=0", "--fetch-timeout=20000"]
    try:
        result = subprocess.run(command, cwd=folder, capture_output=True, timeout=90,
                                env={"HOME": str(folder), "PATH": os.environ["PATH"]})
    except subprocess.TimeoutExpired as error:
        raise Pending(f"npm {args[0]} timed out") from error
    if result.returncode:
        # Avoid printing registry-controlled data to the workflow log.
        if args[0] == "audit" and result.stdout:
            report = json.loads(result.stdout)
            require(not report.get("invalid"), "npm rejected the registry signature or attestation")
            if report.get("missing"):
                raise Pending("npm signature missing")
        match = re.search(rb"^npm (?:error|ERR!) code ([A-Z0-9_]+)$", result.stderr, re.M)
        code = match[1].decode() if match else "UNKNOWN"
        if (code in {"ETARGET", "ENOTFOUND", "ECONNRESET", "ECONNREFUSED", "ETIMEDOUT",
                     "EAI_AGAIN", "EPIPE", "ESOCKETTIMEDOUT", "FETCH_ERROR"} or
                (re.fullmatch(r"E[0-9]{3}", code) and transient(int(code[1:])))):
            raise Pending(f"npm {args[0]} returned {code}")
        raise ValueError(f"npm {args[0]} failed ({code})")
    return result.stdout


def check_provenance(report, version, commit, archive):
    require(report["invalid"] == [] and report["missing"] == [], "Invalid or missing registry signatures")
    # npm's verified array lists packages with verified attestations only. A
    # dependency's attestations must never be accepted as this package's proof.
    entries = [item for item in report["verified"] if item["name"] == PACKAGE]
    if not entries:
        if historical(version, commit, archive):
            return
        raise Pending("npm has no verified attestation yet")
    require(len(entries) == 1, "Expected a single verified release")
    entry = entries[0]
    require(entry["version"] == version and entry["registry"] == REGISTRY and
            entry["location"] == "node_modules/" + PACKAGE, "Unexpected npm signature subject")
    bundles = [item["bundle"] for item in entry["attestationBundles"] if item["predicateType"] == PROVENANCE]
    if not bundles:
        raise Pending("npm provenance missing")
    require(len(bundles) == 1, "Expected a single provenance statement")
    envelope = bundles[0]["dsseEnvelope"]
    statement = json.loads(base64.b64decode(envelope["payload"], validate=True))
    require(statement["predicateType"] == PROVENANCE and statement["subject"] == [
        {"name": f"pkg:npm/{PACKAGE}@{version}", "digest": {"sha512": hashlib.sha512(archive).hexdigest()}}
    ], "Provenance does not describe the tested package")
    build = statement["predicate"]["buildDefinition"]
    ref = "refs/tags/v" + version
    workflow = build["externalParameters"]["workflow"]
    require(workflow["repository"] == REPOSITORY and workflow["ref"] == ref and
            workflow["path"] == ".github/workflows/publish.yml", "Unexpected npm provenance workflow")
    require(any(item.get("uri") == f"git+{REPOSITORY}@{ref}" and item.get("digest", {}).get("gitCommit") == commit
                for item in build["resolvedDependencies"]), "Unexpected npm provenance commit")


def check_install(folder, version, integrity, dependency, files):
    packages = json.loads((folder / "package-lock.json").read_bytes())["packages"]
    require(set(packages) == {"", "node_modules/" + PACKAGE, "node_modules/" + DEPENDENCY},
            "Unexpected runtime dependencies")
    for name, expected, digest in [(PACKAGE, version, integrity),
                                   (DEPENDENCY, dependency["version"], dependency["integrity"])]:
        entry = packages["node_modules/" + name]
        require(entry["version"] == expected and entry["integrity"] == digest and
                entry["resolved"] == tarball_url(name, expected), "Installed lockfile mismatch")
    root = folder / "node_modules" / PACKAGE
    require(root.is_dir() and not root.is_symlink(), "Unexpected installation location")
    actual = {p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_symlink() or not p.is_dir()}
    require(actual == set(files), "Unexpected installed file set")
    for name, expected in files.items():
        require((root / name).read_bytes() == expected, "Installed file differs from tested archive")
    require((root.parent / ".bin" / PACKAGE).resolve(strict=True) == root.resolve() / "dist/cli.js",
            "Unexpected CLI location")


# Only run the package after the complete install and signature checks.
SMOKE = """
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { generateKeyPair, signFile, verifyFile } from 'pqc-release';
const bin = 'node_modules/.bin/pqc-release';
assert.equal(spawnSync(bin, ['--version'], {encoding: 'utf8'}).stdout.trim(), process.argv[1]);
const passphrase = randomBytes(32).toString('hex');
const { publicKey, privateKey } = await generateKeyPair(passphrase);
writeFileSync('sample.bin', 'test');
const signature = await signFile('sample.bin', { publicKey, privateKey, passphrase });
writeFileSync('public.key', publicKey);
writeFileSync('sample.bin.sig', signature);
const args = ['verify', 'sample.bin', '--key', 'public.key'];
for (const valid of [true, false]) {
  if (!valid) writeFileSync('sample.bin', 'changed');
  assert.equal(await verifyFile('sample.bin', {publicKey, signature}), valid);
  assert.equal(spawnSync(bin, args).status, valid ? 0 : 1);
}
"""


def check_public_copy(source, commit, archive, files, dependency, legacy, allow_older):
    version = source["version"]
    integrity = "sha512-" + base64.b64encode(hashlib.sha512(archive).digest()).decode()
    check_metadata(metadata(), source, integrity, files["README.md"], legacy, allow_older)
    spec = f"{PACKAGE}@{version}"
    with TemporaryDirectory() as temp:
        folder = Path(temp)
        (folder / "package.json").write_text('{"name":"release-check","private":true,"version":"1.0.0"}')
        npm(folder, "pack", spec)
        require((folder / f"{PACKAGE}-{version}.tgz").read_bytes() == archive,
                "Downloaded tarball differs from tested archive")
        npm(folder, "install", "--save-exact", "--no-fund", "--no-audit", spec)
        check_install(folder, version, integrity, dependency, files)
        report = json.loads(npm(folder, "audit", "signatures", "--include-attestations"))
        check_provenance(report, version, commit, archive)
        subprocess.run(["node", "--input-type=module", "-e", SMOKE, version], cwd=folder,
                       check=True, timeout=60, capture_output=True,
                       env={"HOME": str(folder), "PATH": os.environ["PATH"]})


def verify(tag, commit, directory, *, allow_older=False, attempts=50):
    require(attempts >= 1, "Expected a positive attempt limit")
    require(re.fullmatch("[a-f0-9]{40}", commit), "Expected a full release commit SHA")
    source = json.loads((directory / "package.json").read_bytes())
    version = source["version"]
    version_key(version)
    require(tag == "v" + version and source["name"] == PACKAGE, "Unexpected release identity")
    require(source["repository"]["url"] == "git+" + REPOSITORY + ".git", "Unexpected repository")
    dependency = json.loads((directory / "package-lock.json").read_bytes())["packages"]["node_modules/" + DEPENDENCY]
    version_key(dependency["version"])
    require(source["dependencies"] == {DEPENDENCY: dependency["version"]} and
            dependency["resolved"] == tarball_url(DEPENDENCY, dependency["version"]) and
            dependency["integrity"].startswith("sha512-"), "Expected exact fips-crypto pin and lockfile")
    filename = f"{PACKAGE}-{version}.tgz"
    path = directory / filename
    require(path.is_file() and not path.is_symlink() and path.stat().st_size <= LIMIT, "Invalid release archive")
    archive = path.read_bytes()
    digest = hashlib.sha256(archive).hexdigest()
    require((directory / "SHA256SUMS").read_bytes() == f"{digest}  {filename}\n".encode(), "Checksum mismatch")
    legacy = historical(version, commit, archive)
    files = archive_files(archive, source, (directory / "README.md").read_bytes())
    deadline = time.monotonic() + 25 * 60
    for attempt in range(1, attempts + 1):
        try:
            check_public_copy(source, commit, archive, files, dependency, legacy, allow_older)
            break
        except Pending as error:
            if attempt == attempts or time.monotonic() + 30 > deadline:
                raise TimeoutError(f"npm verification timed out after {attempt} attempts. {error}") from error
            print(f"Attempt {attempt} pending. {error}. Retrying in 30s.", flush=True)
            time.sleep(30)
    print(f"Verified {PACKAGE}@{version}, SHA-256 {digest}, README, clean install, registry signatures, CLI and JS.")
    if legacy:
        print("Historical 0.1.0 was published locally without provenance. Verified pinned commit and archive.")
    else:
        print(f"Verified npm provenance for {REPOSITORY} at {tag} ({commit}).")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tag")
    parser.add_argument("commit")
    parser.add_argument("directory", type=Path)
    parser.add_argument("--allow-older", action="store_true", help="Permit a newer release on this npm dist-tag")
    parser.add_argument("--attempts", type=int, default=50)
    args = parser.parse_args()
    verify(args.tag, args.commit, args.directory, allow_older=args.allow_older, attempts=args.attempts)
