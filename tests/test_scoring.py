"""R3 checks with known totals and exact evidence, independent of the weight table."""

import json
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

from report_html import render
from review import review
from scoring import assess, RULES

ROOT = Path(__file__).resolve().parents[1]
FIX = ROOT / "tests" / "fixtures"
DEMO = FIX / "review.json"
JS = FIX / "review.js"


def by_rule(score):
    return {item["rule"]: item for item in score["warnings"]}


class ScoringTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)

    def inspect(self, **fields):
        path = self.folder / "example.json"
        data = {"name": "demo", "version": "1.0", "manifest_version": 3, **fields}
        path.write_text(json.dumps(data))
        return assess(review(path, [FIX / "theme.js"]))

    def cli(self, *args, status=0):
        result = subprocess.run([sys.executable, str(ROOT / "review.py"), *args],
                                cwd=self.folder, text=True, capture_output=True, timeout=15)
        self.assertEqual(result.returncode, status, result.stderr)
        if status == 2:
            self.assertEqual(result.stdout, "")
            self.assertNotIn("Traceback", result.stderr)
            return result.stderr
        self.assertEqual(result.stderr, "")
        return result.stdout

    def test_demo_manual_sum_and_refs(self):
        score = assess(review(DEMO, [JS]))
        self.assertEqual(score["ruleset"], "R3.1")
        self.assertEqual((score["total"], score["maximum"]), (11, 15))
        rows = by_rule(score)
        self.assertEqual({code: row["points"] for code, row in rows.items()},
                         {"M01": 2, "M02": 0, "M03": 1, "P01": 3, "P03": 0,
                          "J01": 1, "J02": 4})
        self.assertEqual(rows["M02"]["covered_by"], "P01")
        self.assertEqual(rows["P03"]["covered_by"], "M01")
        self.assertEqual(len(score["evidence"]), 6)
        sources = {s["id"]: s for s in score["evidence"]}
        used = set()
        for item in rows.values():
            self.assertTrue(item["reason"] and item["limitation"] and item["evidence"])
            used.update(item["evidence"])
        self.assertEqual(used, set(sources))
        self.assertEqual([sources[k]["field"] for k in rows["P01"]["evidence"]],
                         ["permissions", "host_permissions"])
        for rule, line in [("J01", 3), ("J02", 4)]:
            item = sources[rows[rule]["evidence"][0]]
            self.assertEqual((item["file"], item["line"]), ("review.js", line))
            snippet = JS.read_bytes()[item["start_byte"]:item["end_byte"]]
            self.assertEqual(snippet.decode(), item["excerpt"])

    def test_full_scale_and_all_rules(self):
        data = json.loads(DEMO.read_text())
        data.update(permissions=["cookies", "scripting", "history"], optional_permissions=[])
        path = self.folder / "full.json"
        path.write_text(json.dumps(data))
        result = assess(review(path, [JS]))
        self.assertEqual(set(by_rule(result)), set(RULES))
        self.assertEqual(result["total"], 15)
        self.assertEqual(sum(row["points"] for row in result["warnings"]), 15)
        self.assertNotIn("verdict", result)

    def test_declared_match_outranks_optional_host(self):
        result = self.inspect(optional_host_permissions=["<all_urls>"],
                              content_scripts=[{"matches": ["https://*/*"]}] * 2)
        self.assertEqual(result["total"], 2)
        self.assertEqual(by_rule(result)["M01"]["covered_by"], "P03")
        self.assertEqual(len(by_rule(result)["P03"]["evidence"]), 2)

    def test_mixed_optional_access_preserves_stronger_cookie_evidence(self):
        result = self.inspect(permissions=["cookies"], optional_host_permissions=["<all_urls>"])
        self.assertEqual(result["total"], 3)
        self.assertEqual(by_rule(result)["P01"]["covered_by"], "M02")
        self.assertEqual(by_rule(result)["P01"]["access"], "optional")

    def test_optional_permissions_are_discounted(self):
        result = self.inspect(optional_permissions=["scripting", "history"],
                              optional_host_permissions=["<all_urls>"])
        self.assertEqual(result["total"], 3)
        self.assertEqual(by_rule(result)["P02"]["points"], 1)

    def test_mv2_repeated_patterns_and_access_levels(self):
        result = self.inspect(manifest_version=2, permissions=["<all_urls>"] * 2,
                              optional_permissions=["https://*/*", "<all_urls>"])
        rule, = result["warnings"]
        self.assertEqual((rule["points"], rule["access"]), (2, "requested"))
        self.assertEqual(len(rule["evidence"]), 3)

    def test_repeated_script_locations_and_duplicate_rows(self):
        other = self.folder / "other.js"
        other.write_bytes(JS.read_bytes() * 2)
        report = review(DEMO, [JS, other])
        report["scripts"][0]["findings"] *= 2
        report["permissions"] *= 2
        score = assess(report)
        self.assertEqual(score["total"], 11)
        self.assertEqual(len(by_rule(score)["J02"]["evidence"]), 3)
        self.assertEqual(len(by_rule(score)["P01"]["evidence"]), 2)
        report["scripts"].reverse()
        self.assertEqual(assess(report), score)

    def test_broad_access_requires_review(self):
        result = self.inspect(host_permissions=["<all_urls>"])
        self.assertEqual(result["total"], 2)
        self.assertIn("Manual review required", result["guidance"])
        self.assertIn("Broad access alone does not establish", result["guidance"])
        self.assertNotIn("verdict", result)

    def test_zero_points_and_missing_evidence_are_distinct(self):
        complete = self.inspect(permissions=["storage"])
        self.assertEqual(complete["total"], 0)
        self.assertIn("cannot establish safety", complete["guidance"])
        missing = json.loads(self.cli(FIX / "normal.json", "--score", status=3))
        self.assertEqual(missing["status"], "no_scripts")
        self.assertIsNone(missing["assessment"]["total"])
        self.assertEqual(missing["assessment"]["subtotal"], 0)

    def test_partial_result_never_gets_a_total(self):
        bad = self.folder / "broken.js"
        bad.write_text("const broken = ;")
        result = json.loads(self.cli(DEMO, "--script", JS, "--script", bad, "--score", status=3))
        self.assertEqual(result["status"], "incomplete")
        self.assertIsNone(result["assessment"]["total"])
        self.assertEqual(result["assessment"]["subtotal"], 11)
        html = render(result)
        for phrase in ["Withheld", "broken.js", "Syntax error", "11 observed points"]:
            self.assertIn(phrase, html)

    def test_missing_declared_script(self):
        output = self.cli(DEMO, "--format", "html", status=3)
        self.assertIn("Declared script not supplied", output)
        self.assertIn("Withheld", output)

    def test_html_treats_input_as_text(self):
        report = review(DEMO, [JS])
        report["manifest"]["name"] = '</title><script>alert(1)</script>'
        report["scripts"][0]["findings"][0]["excerpt"] = '<img src=x>'
        report["scripts"][0]["file"] = '<script>bad</script>'
        report["assessment"] = assess(report)
        page = render(report)
        self.assertNotIn("<script", page)
        self.assertNotIn("<img", page)
        self.assertIn("&lt;img src=x&gt;", page)
        self.assertIn("default-src 'none'", page)

    def test_end_to_end_examples_and_database(self):
        args = [DEMO, "--script", JS]
        docs = ROOT / "docs"
        result = self.cli(*args, "--score")
        self.assertEqual(result, (docs / "R3-example.json").read_text())
        html = self.cli(*args, "--format", "html")
        self.assertEqual(html, (docs / "R3-example.html").read_text())
        for item in json.loads(result)["assessment"]["evidence"]:
            self.assertIn(f'href="#{item["id"]}"', html)
            self.assertEqual(html.count(f'id="{item["id"]}"'), 1)
        saved = json.loads(self.cli(*args, "--score", "--db", "results.db", "--sample-id", "demo"))
        run_id = str(saved.pop("run_id"))
        self.assertEqual(saved, json.loads(result))
        self.assertEqual(html, self.cli("--db", "results.db", "--read", run_id, "--format", "html"))

    def test_old_run_is_not_silently_rescored(self):
        self.cli(DEMO, "--script", JS, "--db", "old.db", "--sample-id", "demo")
        error = self.cli("--db", "old.db", "--read", "1", "--format", "html", status=2)
        self.assertIn("no assessment", error)

    def test_archive_matches_loose_inputs(self):
        package = self.folder / "sample.zip"
        with zipfile.ZipFile(package, "w") as archive:
            archive.writestr("manifest.json", DEMO.read_bytes())
            archive.writestr("review.js", JS.read_bytes())
        self.assertEqual(self.cli(package, "--score"),
                         self.cli(DEMO, "--script", JS, "--score"))

    def test_escaped_unpaired_unicode_in_name(self):
        data = json.loads(DEMO.read_text())
        data["name"] = "test" + chr(0xD800)
        path = self.folder / "odd.json"
        path.write_text(json.dumps(data))
        page = self.cli(path, "--script", JS, "--format", "html")
        self.assertIn(r"test\ud800", page)

    def test_bad_manifest_has_no_output(self):
        bad = self.folder / "bad.json"
        bad.write_text("{")
        self.cli(bad, "--score", status=2)
        self.cli("missing.json", "--format", "html", status=2)
