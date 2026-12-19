"""Synthetic inputs only. No browser, network access or third-party files."""

import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from manifest_check import inspect_manifest, main
from manifest_input import MAX_BYTES


def sample(version=3, **fields):
    return {"name": "Test notes", "version": "1.0", "manifest_version": version, **fields}


class ManifestTests(unittest.TestCase):
    def run_cli(self, data):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "manifest.json"
            if data is not None:
                path.write_bytes(data)
            out, err = io.StringIO(), io.StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                status = main([str(path)])
            return status, out.getvalue(), err.getvalue()

    def assert_rejected(self, data, message):
        status, out, err = self.run_cli(data)
        self.assertEqual(status, 2)
        self.assertEqual(out, "")
        self.assertIn(message, err)

    def test_t01_storage_only(self):
        report = inspect_manifest(sample(permissions=["storage"]))
        self.assertEqual(report["declarations"]["permissions"], ["storage"])
        self.assertEqual(report["findings"], [])

    def test_t02_mv3_broad_access(self):
        data = json.dumps(sample(host_permissions=["<all_urls>"])).encode()
        status, out, err = self.run_cli(data)
        self.assertEqual((status, err), (0, ""))
        report = json.loads(out)
        self.assertEqual(report["name"], "Test notes")
        finding, = report["findings"]
        self.assertEqual(finding["field"], "host_permissions")
        self.assertEqual(finding["access"], "requested")
        self.assertEqual(finding["value"], "<all_urls>")

    def test_t03_mv2_broad_access(self):
        item, = inspect_manifest(sample(2, permissions=["<all_urls>"]))["findings"]
        self.assertEqual(item["field"], "permissions")

    def test_t04_optional_access(self):
        for version, key in [(2, "optional_permissions"), (3, "optional_host_permissions")]:
            with self.subTest(version=version):
                item, = inspect_manifest(sample(version, **{key: ["<all_urls>"]}))["findings"]
                self.assertEqual((item["field"], item["access"]), (key, "optional"))

    def test_t05_no_permissions(self):
        self.assertEqual(inspect_manifest(sample())["findings"], [])

    def test_t06_invalid_json(self):
        self.assert_rejected(b'{"name":', "Cannot inspect manifest")

    def test_t07_missing_file(self):
        self.assert_rejected(None, "regular file")

    def test_duplicate_patterns(self):
        report = inspect_manifest(sample(host_permissions=["<all_urls>"] * 2))
        self.assertEqual(len(report["findings"]), 1)

    def test_invalid_fields(self):
        for obj in [[], sample(4), sample(permissions="storage"), sample(host_permissions=[2]),
                    sample(permissions=["<all_urls>"]), sample(name="")]:
            with self.subTest(obj=obj), self.assertRaises(ValueError):
                inspect_manifest(obj)

    def test_oversized_file(self):
        self.assert_rejected(b" " * (MAX_BYTES + 1), "1 MiB")


if __name__ == "__main__":
    unittest.main()
