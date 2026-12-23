"""Check release identity, npm channels and idempotent publication without credentials."""
import base64
import hashlib
import unittest

from scripts import prepare_release as release

PACKAGE = {"name": "pqc-release", "version": "0.2.0",
           "repository": {"url": "git+https://github.com/fzheng/pqc-release.git"},
           "dependencies": {"fips-crypto": "2.2.1"}}
LOCK = dict(PACKAGE, packages={"": PACKAGE})


class PrepareRelease(unittest.TestCase):
    def test_tag_matches_manifest_and_lock(self):
        self.assertEqual(release.identity("v0.2.0", PACKAGE, LOCK), "0.2.0")
        for tag in ("0.2.0", "v0.2.0-rc.1", "v0.2.1", "v0.2.0\n"):
            with self.subTest(tag=tag), self.assertRaises(ValueError):
                release.identity(tag, PACKAGE, LOCK)
        for field in ({"name": "other"}, {"version": "0.1.0"},
                      {"repository": {"url": "https://example.org/repo"}}):
            candidate = {**PACKAGE, **field}
            with self.subTest(field=field), self.assertRaises(ValueError):
                release.identity("v" + candidate["version"], candidate, dict(candidate, packages={"": candidate}))
        with self.assertRaises(ValueError):
            release.identity("v0.2.0", PACKAGE, dict(LOCK, version="0.1.0"))
        with self.assertRaises(ValueError):
            release.identity("v0.2.0", PACKAGE, dict(LOCK, packages={"": dict(PACKAGE, dependencies={})}))

    def test_select_stable_and_prerelease_channels(self):
        doc = {"name": "pqc-release", "versions": {}, "dist-tags": {"latest": "0.1.0"}}
        self.assertEqual(release.publication(doc, "0.2.0", b"new"), ("latest", True))
        self.assertEqual(release.publication(doc, "0.2.0-rc.1", b"new"), ("next", True))
        doc["dist-tags"].update(latest="0.2.1", next="0.2.0-rc.2")
        for version in ("0.2.0", "0.2.0-rc.1", "0.2.1"):
            with self.subTest(version=version), self.assertRaises(ValueError):
                release.publication(doc, version, b"old")

    def test_allow_retry_only_for_identical_archive(self):
        integrity = "sha512-" + base64.b64encode(hashlib.sha512(b"reviewed").digest()).decode()
        dist = {"integrity": integrity, "tarball": release.tarball_url("pqc-release", "0.2.0")}
        doc = {"name": "pqc-release", "versions": {"0.2.0": {"dist": dist}}, "dist-tags": {"latest": "0.2.0"}}
        self.assertEqual(release.publication(doc, "0.2.0", b"reviewed"), ("latest", False))
        with self.assertRaises(ValueError):
            release.publication(doc, "0.2.0", b"other")
        dist["tarball"] = "https://example.org/other.tgz"
        with self.assertRaises(ValueError):
            release.publication(doc, "0.2.0", b"reviewed")
