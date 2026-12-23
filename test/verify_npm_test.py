"""Offline tests for the public release checks. No registry writes or real credentials."""
import base64
import hashlib
import io
import json
import subprocess
import tarfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from scripts import verify_npm as public

VERSION = "1.2.3"
COMMIT = "a" * 40
FIPS = {"version": "2.2.1", "resolved": public.tarball_url("fips-crypto", "2.2.1"),
        "integrity": "sha512-pinned"}
SOURCE = {"name": "pqc-release", "version": VERSION, "dependencies": {"fips-crypto": "2.2.1"},
          "bin": {"pqc-release": "dist/cli.js"}, "repository": {"url": "git+" + public.REPOSITORY + ".git"}}
FILES = {"README.md": b"# Example\n", "package.json": json.dumps(SOURCE).encode(), "dist/cli.js": b"cli"}


def registry(version=VERSION):
    dist = {"tarball": public.tarball_url(public.PACKAGE, version), "integrity": "sha512-tested",
            "signatures": [{}], "attestations": {"url": public.REGISTRY + "-/npm/v1/attestations/pqc-release@" + version}}
    return {"name": public.PACKAGE, "versions": {version: dict(SOURCE, version=version, dist=dist)},
            "readme": FILES["README.md"].decode(), "dist-tags": {"latest": VERSION}}


def archive():
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as tar:
        for name, data in FILES.items():
            info = tarfile.TarInfo("package/" + name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def audit(commit=COMMIT, data=b"tested", **changes):
    ref = "refs/tags/v" + VERSION
    workflow = dict(repository=public.REPOSITORY, path=".github/workflows/publish.yml", ref=ref)
    workflow.update(changes)
    source = {"uri": f"git+{public.REPOSITORY}@{ref}", "digest": {"gitCommit": commit}}
    build = {"externalParameters": {"workflow": workflow}, "resolvedDependencies": [source]}
    subject = {"name": "pkg:npm/pqc-release@" + VERSION, "digest": {"sha512": hashlib.sha512(data).hexdigest()}}
    statement = {"predicateType": public.PROVENANCE, "subject": [subject], "predicate": {"buildDefinition": build}}
    payload = base64.b64encode(json.dumps(statement).encode()).decode()
    bundle = {"predicateType": public.PROVENANCE, "bundle": {"dsseEnvelope": {"payload": payload}}}
    entry = {"name": "pqc-release", "location": "node_modules/pqc-release", "version": VERSION,
             "registry": public.REGISTRY, "attestationBundles": [bundle]}
    return {"invalid": [], "missing": [], "verified": [{"name": "fips-crypto"}, entry]}


class Registry(unittest.TestCase):
    def check(self, doc, version=VERSION, older=False):
        public.check_metadata(doc, dict(SOURCE, version=version), "sha512-tested", FILES["README.md"], False, older)

    def test_dist_tags_and_registry_readme(self):
        doc = registry()
        self.check(doc)
        doc["readme"] = "stale"
        with self.assertRaises(public.Pending):
            self.check(doc, older=True)
        doc["dist-tags"]["latest"] = "1.3.0"
        doc["versions"]["1.3.0"] = {}
        self.check(doc, older=True)
        with self.assertRaises(public.Pending):
            self.check(doc)
        doc["versions"]["1.1.0"] = {}
        doc["dist-tags"]["latest"] = "1.1.0"
        with self.assertRaises(public.Pending):
            self.check(doc, older=True)

    def test_prerelease_channel_and_semver(self):
        rc = "2.0.0-rc.2"
        doc = registry(rc)
        with self.assertRaises(public.Pending):
            self.check(doc, rc)
        doc["dist-tags"]["next"] = rc
        self.check(doc, rc)
        self.assertLess(public.version_key(rc), public.version_key("2.0.0-rc.10"))
        for bad in ["1.2", "1.2.3-rc.04", "1.2.3-\n", "01.1.1", "1.2.3+build", "1.2.3-../"]:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                public.version_key(bad)

    def test_integrity_url_and_attestations(self):
        for name, value in [("tarball", "https://example.org"), ("integrity", "sha512-other"),
                            ("attestations", {"url": "https://example.org"})]:
            doc = registry()
            doc["versions"][VERSION]["dist"][name] = value
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.check(doc)
        for name in ["signatures", "attestations"]:
            doc = registry()
            del doc["versions"][VERSION]["dist"][name]
            with self.subTest(name=name), self.assertRaises(public.Pending):
                self.check(doc)

    def test_provenance_binds_signed_package_and_workflow(self):
        public.check_provenance(audit(), VERSION, COMMIT, b"tested")
        for report in (audit(commit="b" * 40), audit(path=".github/workflows/ci.yml"),
                       audit(repository="https://github.com/other/pqc-release"), audit(ref="refs/heads/main"),
                       audit(data=b"wrong"), dict(audit(), invalid=[{}]), dict(audit(), missing=[{}])):
            with self.assertRaises(ValueError):
                public.check_provenance(report, VERSION, COMMIT, b"tested")

    def test_dependency_attestation_cannot_replace_release_provenance(self):
        report = audit()
        report["verified"].pop()
        with self.assertRaises(public.Pending):
            public.check_provenance(report, VERSION, COMMIT, b"tested")
        first, commit, digest = public.ORIGINAL
        self.assertEqual(first, "0.1.0")
        with self.assertRaises(ValueError):
            public.check_provenance(report, first, commit, b"replacement")
        with patch.object(public, "ORIGINAL", (first, commit, hashlib.sha256(b"original").hexdigest())):
            public.check_provenance(report, first, commit, b"original")
            with self.assertRaises(ValueError):
                public.check_provenance(report, first, COMMIT, b"original")
            with self.assertRaises(ValueError):
                public.check_provenance(dict(report, missing=[{}]), first, commit, b"original")

    def test_transport_retries_exclude_integrity_and_access_failures(self):
        with patch.object(subprocess, "run") as run:
            for code in ("ETARGET", "ETIMEDOUT", "EAI_AGAIN", "E404", "E429", "E503", "EINTEGRITY", "E403"):
                run.return_value = subprocess.CompletedProcess([], 1, b"", f"npm error code {code}\n".encode())
                error = ValueError if code in ("EINTEGRITY", "E403") else public.Pending
                with self.subTest(code=code), self.assertRaisesRegex(error, code):
                    public.npm(Path("."), "pack")


class Consumer(unittest.TestCase):
    def setUp(self):
        self.folder = Path(self.enterContext(TemporaryDirectory()))
        self.tarball = archive()
        self.name = f"pqc-release-{VERSION}.tgz"
        self.digest = hashlib.sha256(self.tarball).hexdigest()
        self.integrity = "sha512-" + base64.b64encode(hashlib.sha512(self.tarball).digest()).decode()
        self.lock = {"packages": {"node_modules/fips-crypto": FIPS}}
        (self.folder / self.name).write_bytes(self.tarball)
        (self.folder / "SHA256SUMS").write_text(f"{self.digest}  {self.name}\n")
        (self.folder / "README.md").write_bytes(FILES["README.md"])
        (self.folder / "package.json").write_bytes(FILES["package.json"])
        (self.folder / "package-lock.json").write_text(json.dumps(self.lock))
        self.doc = registry()
        self.doc["versions"][VERSION]["dist"]["integrity"] = self.integrity
        self.files = FILES.copy()
        self.packages = {"": {}, "node_modules/fips-crypto": FIPS, "node_modules/pqc-release": {
            "version": VERSION, "integrity": self.integrity, "resolved": public.tarball_url(public.PACKAGE, VERSION)}}
        self.enterContext(redirect_stdout(io.StringIO()))
        self.fetch = self.enterContext(patch.object(public, "metadata", return_value=self.doc))
        self.sleep = self.enterContext(patch.object(public.time, "sleep"))
        self.run = self.enterContext(patch.object(subprocess, "run", side_effect=self.run_command))

    def run_command(self, command, cwd, **kwargs):
        if command[0] == "node":
            self.assertEqual(command[-1], VERSION)
            return
        self.assertIn("--ignore-scripts", command)
        self.assertIn("--registry=" + public.REGISTRY, command)
        self.assertIn("--cache=" + str(cwd / "cache"), command)
        if command[1] == "pack":
            (cwd / self.name).write_bytes(self.tarball)
        elif command[1] == "install":
            (cwd / "package-lock.json").write_text(json.dumps({"packages": self.packages}))
            root = cwd / "node_modules/pqc-release"
            for name, data in self.files.items():
                (root / name).parent.mkdir(parents=True, exist_ok=True)
                (root / name).write_bytes(data)
            (root.parent / ".bin").mkdir()
            (root.parent / ".bin/pqc-release").symlink_to("../pqc-release/dist/cli.js")
        else:
            self.assertEqual(command[1:4], ["audit", "signatures", "--include-attestations"])
        return subprocess.CompletedProcess(command, 0, json.dumps(audit(data=self.tarball)).encode(), b"")

    def check(self, attempts=5):
        public.verify("v" + VERSION, COMMIT, self.folder, attempts=attempts)

    def test_propagation_then_install_and_smoke(self):
        self.fetch.side_effect = [dict(self.doc, versions={}), dict(self.doc, readme="stale"), self.doc]
        self.check()
        self.assertEqual(self.sleep.call_count, 2)
        self.assertEqual([c.args[0][1] for c in self.run.call_args_list], ["pack", "install", "audit", "--input-type=module"])

    def test_retry_limit(self):
        self.doc.pop("readme")
        with self.assertRaisesRegex(TimeoutError, "README"):
            self.check(1)
        self.sleep.assert_not_called()
        self.run.assert_not_called()

    def test_wrong_archive_or_source_stops_before_download(self):
        for filename in ("README.md", "SHA256SUMS", self.name):
            path = self.folder / filename
            original = path.read_bytes()
            path.write_bytes(b"changed")
            with self.subTest(name=filename), self.assertRaises(ValueError):
                self.check()
            path.write_bytes(original)
        self.fetch.assert_not_called()

    def test_replaced_download_stops_before_install(self):
        self.tarball = b"different"
        with self.assertRaisesRegex(ValueError, "tarball"):
            self.check()
        self.assertEqual(self.run.call_count, 1)
        self.sleep.assert_not_called()

    def test_changed_installed_file_and_dependency_are_rejected(self):
        self.files["README.md"] = b"other"
        with self.assertRaisesRegex(ValueError, "Installed file"):
            self.check()
        self.files = FILES.copy()
        self.packages["node_modules/fips-crypto"] = dict(FIPS, integrity="sha512-wrong")
        with self.assertRaisesRegex(ValueError, "lockfile"):
            self.check()
        self.packages["node_modules/fips-crypto"] = FIPS
        self.packages["node_modules/other"] = {}
        with self.assertRaisesRegex(ValueError, "runtime dependencies"):
            self.check()
        self.sleep.assert_not_called()


if __name__ == "__main__":
    unittest.main()
