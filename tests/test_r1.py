"""End-to-end checks with synthetic manifests and temporary archives."""

import json
import stat
import struct
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures"
NORMAL = (FIXTURES / "normal.json").read_bytes()
BROAD = (FIXTURES / "broad.json").read_bytes()


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)

    def run_check(self, path, error=None):
        result = subprocess.run(
            [sys.executable, str(ROOT / "manifest_check.py"), str(path)],
            cwd=self.folder, capture_output=True, text=True, timeout=10,
        )
        if error:
            self.assertEqual(result.returncode, 2, result)
            self.assertEqual(result.stdout, "")
            self.assertIn(error, result.stderr)
            self.assertNotIn("Traceback", result.stderr)
            return
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, "")
        return json.loads(result.stdout)

    def check_fields(self, error=None, **fields):
        path = self.folder / "manifest.json"
        path.write_text(json.dumps({**json.loads(NORMAL), **fields}), encoding="utf-8")
        return self.run_check(path, error)

    def archive(self, entries, prefix=b""):
        path = self.folder / ("sample.crx" if prefix else "sample.zip")
        with path.open("wb") as stream:
            stream.write(prefix)
        # A real CRX stores the ZIP after its header, with ZIP-relative offsets.
        payload = self.folder / "content.zip"
        with zipfile.ZipFile(payload, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            for name, data in entries:
                archive.writestr(name, data)
        with path.open("ab") as stream:
            stream.write(payload.read_bytes())
        payload.unlink()
        return path

    def test_t01_and_t02_fixture_output(self):
        normal = self.run_check(FIXTURES / "normal.json")
        self.assertEqual(normal["findings"], [])
        report = self.run_check(FIXTURES / "broad.json")
        self.assertEqual((report["name"], report["version"], report["manifest_version"]),
                         ("Site helper", "1.0", 3))
        item, = report["findings"]
        self.assertEqual((item["field"], item["value"], item["access"]),
                         ("host_permissions", "<all_urls>", "requested"))

    def test_sensitive_api_permissions_and_duplicates(self):
        report = self.check_fields(permissions=["cookies", "cookies", "history", "storage"],
                                   host_permissions=["https://example.org/*"])
        first, second = report["findings"]
        self.assertEqual([first["value"], second["value"]], ["cookies", "history"])
        self.assertEqual(first["field"], "permissions")
        self.assertEqual(first["access"], "requested")
        self.assertIn("host", first["scope"])
        self.assertIn("history", second["scope"])
        self.assertTrue(first["reason"] and second["reason"])

    def test_optional_and_requested_sources_stay_separate(self):
        report = self.check_fields(optional_permissions=["history", "cookies"],
                                   host_permissions=["https://*/*"],
                                   optional_host_permissions=["*://*/*"])
        by_value = {item["value"]: item for item in report["findings"]}
        self.assertEqual(by_value["history"]["access"], "optional")
        self.assertEqual(by_value["cookies"]["field"], "optional_permissions")
        self.assertEqual(by_value["https://*/*"]["access"], "requested")
        self.assertEqual(by_value["*://*/*"]["access"], "optional")

    def test_mv2_host_and_api_permissions(self):
        report = self.check_fields(manifest_version=2, permissions=["http://*/*", "history"],
                                   optional_permissions=["cookies"])
        self.assertEqual([item["value"] for item in report["findings"]],
                         ["http://*/*", "history", "cookies"])

    def test_domain_wildcard_does_not_match_every_host(self):
        report = self.check_fields(host_permissions=["https://*.example.org/*"])
        self.assertEqual(report["findings"], [])

    def test_bad_fields_and_misplaced_permissions(self):
        self.check_fields("host_permissions", manifest_version=2, host_permissions=["<all_urls>"])
        self.check_fields("host", permissions=["https://*/*"])
        self.check_fields("host", host_permissions=["history"])
        self.check_fields("strings", permissions=[""])

    def test_duplicate_json_keys(self):
        path = self.folder / "manifest.json"
        path.write_bytes(NORMAL.rstrip()[:-1] + b', "permissions": []}')
        self.run_check(path, "duplicate")

    def test_zip_and_crx_read_only_root_manifest(self):
        for prefix in (b"", b"Cr24" + struct.pack("<II", 3, 2) + b"xx"):
            with self.subTest(prefix=prefix):
                path = self.archive([("manifest.json", BROAD), ("src/manifest.json", NORMAL),
                                     ("src/index.js", b"// inert fixture")], prefix)
                before = set(self.folder.iterdir())
                report = self.run_check(path)
                self.assertEqual(report["name"], "Site helper")
                self.assertEqual(set(self.folder.iterdir()), before)

    def test_unsafe_member_paths(self):
        for name in ("../escape", "/absolute", "C:/other", "a/../b", "a\\b", "x//y"):
            with self.subTest(name=name):
                path = self.archive([("manifest.json", NORMAL), (name, b"")])
                self.run_check(path, "path")

    def test_link_or_device_members(self):
        for kind in (stat.S_IFLNK, stat.S_IFCHR):
            entry = zipfile.ZipInfo("other")
            entry.create_system = 3
            entry.external_attr = (kind | 0o644) << 16
            path = self.archive([("manifest.json", NORMAL), (entry, b"unused")])
            self.run_check(path, "special")

    def test_absent_or_ambiguous_root(self):
        self.run_check(self.archive([("nested/manifest.json", NORMAL)]), "root")
        self.run_check(self.archive([("manifest.json", NORMAL), ("MANIFEST.JSON", BROAD)]),
                       "duplicate")

    def test_large_archived_manifest(self):
        path = self.archive([("manifest.json", b" " * (1024 * 1024 + 1))])
        self.run_check(path, "1 MiB")

    def test_broken_archive_and_crx_header(self):
        bad = self.folder / "broken.zip"
        bad.write_bytes(b"PK\x03\x04incomplete")
        self.run_check(bad, "archive")
        bad.write_bytes(b"Cr24" + struct.pack("<II", 3, 500) + b"short")
        self.run_check(bad, "CRX")

    def test_corrupt_manifest_data(self):
        path = self.archive([("manifest.json", NORMAL)])
        raw = bytearray(path.read_bytes())
        raw[30 + len("manifest.json")] ^= 255
        path.write_bytes(raw)
        self.run_check(path, "archive")

    def test_archive_size_limit(self):
        path = self.folder / "big.zip"
        with path.open("wb") as stream:
            stream.write(b"PK\x03\x04")
            stream.truncate(16 * 1024 * 1024 + 1)
        self.run_check(path, "16 MiB")

    def test_total_expanded_size_limit(self):
        # Reuse one small block rather than allocating a 64 MiB fixture.
        block = b" " * (1024 * 1024)
        path = self.archive([("manifest.json", NORMAL)] +
                            [(f"payload/{i}", block) for i in range(64)])
        self.run_check(path, "64 MiB")

    def test_member_count_limit(self):
        path = self.archive([("manifest.json", NORMAL)] +
                            [(f"files/{i}", b"") for i in range(2048)])
        self.run_check(path, "too many entries")

    def test_control_and_single_site_cookie_permission(self):
        report = self.check_fields(permissions=["cookies"],
                                   host_permissions=["https://example.org/*"])
        finding, = report["findings"]
        self.assertEqual(finding["value"], "cookies")
        self.assertEqual(report["declarations"]["host_permissions"], ["https://example.org/*"])

    def test_stored_zip_with_directory(self):
        path = self.folder / "stored.zip"
        with zipfile.ZipFile(path, "w") as archive:
            archive.mkdir("icons/")
            archive.writestr("manifest.json", NORMAL)
        self.assertEqual(self.run_check(path), self.run_check(FIXTURES / "normal.json"))

    def test_unknown_crx_version(self):
        path = self.archive([("manifest.json", NORMAL)], b"Cr24" + struct.pack("<II", 5, 0))
        self.run_check(path, "CRX version")
