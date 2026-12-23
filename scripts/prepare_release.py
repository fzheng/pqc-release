"""Validate the tested npm tarball and prepare an immutable release for the privileged jobs."""
import argparse
import base64
import hashlib
import json
from pathlib import Path

from .verify_npm import (ORIGINAL, PACKAGE, REPOSITORY, archive_files, metadata, require,
                        tarball_url, version_key)


def identity(tag, package, lock):
    version = package["version"]
    require(version_key(version) > version_key(ORIGINAL[0]) and tag == "v" + version,
            "Expected a new v<package version> tag")
    require(package["name"] == PACKAGE and package["repository"]["url"] == "git+" + REPOSITORY + ".git",
            "Unexpected package identity")
    for entry in (lock, lock["packages"][""]):
        require(entry["name"] == PACKAGE and entry["version"] == version, "Lockfile version mismatch")
    require(lock["packages"][""]["dependencies"] == package["dependencies"], "Lockfile dependencies mismatch")
    return version


def publication(doc, version, archive):
    """Never replace an immutable npm version or move the channel backwards."""
    require(doc["name"] == PACKAGE, "Unexpected npm metadata")
    channel = "next" if "-" in version else "latest"
    current = doc["dist-tags"].get(channel)
    if current:
        require(version_key(current) <= version_key(version), "Refusing to move the npm channel backwards")
    existing = doc["versions"].get(version)
    if existing is not None:
        integrity = "sha512-" + base64.b64encode(hashlib.sha512(archive).digest()).decode()
        require(existing["dist"]["integrity"] == integrity and
                existing["dist"]["tarball"] == tarball_url(PACKAGE, version),
                "npm already has different bytes for this version")
        return channel, False
    require(current != version, "Registry version is still propagating")
    return channel, True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tag")
    parser.add_argument("directory", type=Path, nargs="?")
    args = parser.parse_args()
    source = json.loads(Path("package.json").read_bytes())
    version = identity(args.tag, source, json.loads(Path("package-lock.json").read_bytes()))
    if not args.directory:
        return
    filename = f"{PACKAGE}-{version}.tgz"
    path = args.directory / filename
    archive = path.read_bytes()
    archive_files(archive, source, Path("README.md").read_bytes())
    channel, publish = publication(metadata(), version, archive)
    digest = hashlib.sha256(archive).hexdigest()
    (args.directory / "SHA256SUMS").write_bytes(f"{digest}  {filename}\n".encode())
    print(f"digest={digest}")
    print(f"channel={channel}")
    print(f"publish={str(publish).lower()}")


if __name__ == "__main__":
    main()
