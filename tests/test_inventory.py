"""Regression checks for the pilot cohort and its exclusions."""

import unittest
from collections import Counter

from evaluation import inventory as inv


class InventoryTest(unittest.TestCase):
    def setUp(self):
        self.refs = inv.evidence()
        self.rows = inv.read_csv("dataset-index.csv")

    def test_pilot_counts_and_source_coverage(self):
        self.assertEqual(inv.validate(self.rows, self.refs), Counter({
            ("tuning", "reported_malicious"): 5,
            ("tuning", "benign_proxy"): 6,
            ("test", "reported_malicious"): 6,
            ("test", "benign_proxy"): 6,
            ("excluded", "uncertain"): 20,
        }))
        self.assertEqual(sum(len(r["observed_on"].split("|")) for r in self.rows), 78)
        self.assertEqual(len(self.refs), 41)
        self.assertEqual(len({r["extension_id"] for r in self.rows}), 34)
        self.assertEqual(Counter(r["exclusion"] for r in self.rows if r["exclusion"]),
                         {"different_version": 17, "insufficient_confirmation": 3})

    def test_observation_windows_and_extension_ids_do_not_overlap(self):
        groups = {split: [r for r in self.rows if r["split"] == split]
                  for split in ("tuning", "test")}
        early = groups["tuning"]
        late = groups["test"]
        self.assertLess(max(r["snapshot"] for r in early), min(r["snapshot"] for r in late))
        self.assertTrue({r["extension_id"] for r in early}.isdisjoint(
            r["extension_id"] for r in late))

    def test_version_is_compared_as_text(self):
        ref = {"reference_version": "4.00", "evidence": "corroborated"}
        self.assertEqual(inv.classify(ref, "4.00"), ("reported_malicious", ""))
        self.assertEqual(inv.classify(ref, "4.0"), ("uncertain", "different_version"))
        self.assertEqual(inv.classify(ref, "3.00"), ("uncertain", "different_version"))

    def test_no_label_from_one_indicator_list(self):
        ref = {"reference_version": "1", "evidence": "single_source"}
        self.assertEqual(inv.classify(ref, "1"), ("uncertain", "insufficient_confirmation"))

    def test_reject_duplicate_observation(self):
        with self.assertRaises(ValueError):
            inv.validate(self.rows + [self.rows[0]], self.refs)

    def test_reject_changed_group_or_label(self):
        for field, value in (("split", "tuning"), ("label", "benign_proxy")):
            with self.subTest(field=field):
                row = next(r for r in self.rows if r["split"] == "excluded")
                with self.assertRaises(ValueError):
                    inv.validate([{**row, field: value}], self.refs)

    def test_reject_control_date_change(self):
        row = next(r for r in self.rows if r["label"] == "benign_proxy")
        ref = self.refs[row["extension_id"]]
        day = inv.DATES[-1] if row["snapshot"] == inv.DATES[0] else inv.DATES[0]
        changed = inv.record(ref, row["version"], [day], row["manifest_sha256"], 3)
        with self.assertRaises(ValueError):
            inv.validate([changed], self.refs)
