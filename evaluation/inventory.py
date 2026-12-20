"""Check the December pilot index offline, optionally against pinned store snapshots."""

import argparse
import csv
import hashlib
import json
import re
import tarfile
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
DATES = ("2024-12-23", "2024-12-26", "2024-12-27")
CUTOFF = "2024-12-25"
COLLECTED = "2026-12-20"
BASE = "https://github.com/bored-engineer/chrome-extensions/releases/download/"
DIGESTS = {
    "dec23.bz2": "6d055336537ea71b64f0978581bf26e784b2f9c604d1052f86daa69648a23bea",
    "dec26.bz2": "070e18bba9b105d089b02f2c1373b9243931b03b6a0a3f5f6c1aff9d9cd4daa7",
    "dec27.bz2": "88f72c674f16084369cc34a522f149e2d3a39f1433d5bbd4939546cb04cfd6d2",
    "details.bz2": "19285d3e2123aa22a986892cc917a34efaf920edbc9ab8869debe5749658ada2",
}


def read_csv(name):
    with (HERE / name).open(encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f))


def evidence():
    catalog = {}
    for row in read_csv("evidence.csv"):
        key = row["extension_id"]
        if key in catalog or not re.fullmatch("[a-p]{32}", key) or not row["reference_version"]:
            raise ValueError(f"Duplicate or invalid evidence for {key}")
        if row["source"] == "store":
            if (row["evidence"] != "popular_control" or row["control_snapshot"] not in DATES
                    or int(row["users_min"]) < 500000 or not row["review_note"]):
                raise ValueError(f"Invalid control for {key}")
        elif (row["source"] != "incident" or row["control_snapshot"]
              or row["evidence"] not in {"corroborated", "single_source"}):
            raise ValueError(f"Invalid incident source for {key}")
        catalog[key] = row
    return catalog


def classify(ref, version):
    if version != ref["reference_version"]:
        return "uncertain", "different_version"
    if ref["evidence"] == "corroborated":
        return "reported_malicious", ""
    if ref["evidence"] == "popular_control":
        return "benign_proxy", ""
    return "uncertain", "insufficient_confirmation"


def record(ref, version, dates, digest, mv):
    label, reason = classify(ref, version)
    day = dates[0]
    split = "excluded" if reason else ("tuning" if day < CUTOFF else "test")
    return {
        "extension_id": ref["extension_id"], "version": version,
        "snapshot": day, "observed_on": "|".join(dates), "collected": COLLECTED,
        "manifest_version": str(mv), "manifest_sha256": digest,
        "label": label, "split": split, "exclusion": reason,
        "evidence": ref["evidence"], "use": "metadata_only",
        "source": BASE + day + "/manifests.tar.bz2",
    }


def validate(rows, catalog):
    seen = set()
    assigned = {}
    covered = set()
    for row in rows:
        key, version = row["extension_id"], row["version"]
        ref = catalog[key]
        dates = row["observed_on"].split("|")
        if (not version or (key, version) in seen or dates != sorted(set(dates))
                or not set(dates) <= set(DATES) or row["manifest_version"] not in {"2", "3"}
                or not re.fullmatch("[a-f0-9]{64}", row["manifest_sha256"])):
            raise ValueError(f"Invalid or repeated observation for {key}")
        if ref["source"] == "store" and dates != [ref["control_snapshot"]]:
            raise ValueError(f"Wrong control date for {key}")
        for day in dates:
            if (key, day) in covered:
                raise ValueError(f"Conflicting versions for {key} on {day}")
            covered.add((key, day))
        seen.add((key, version))
        if row != record(ref, version, dates, row["manifest_sha256"], row["manifest_version"]):
            raise ValueError(f"Review label, split or provenance for {key} {version}")
        if row["split"] != "excluded":
            if key in assigned:
                raise ValueError(f"Repeated extension in selected data: {key}")
            assigned[key] = row["split"]
    return Counter((r["split"], r["label"]) for r in rows)


def members(path, wanted):
    """Only parse small JSON members of the four known archives, never extract."""
    with path.open("rb") as source:
        if hashlib.file_digest(source, "sha256").hexdigest() != DIGESTS[path.name]:
            raise ValueError(f"Unexpected archive digest for {path.name}")
        source.seek(0)
        found = set()
        with tarfile.open(fileobj=source, mode="r:bz2") as archive:
            for entry in archive:
                key = entry.name.removesuffix(".json")
                if key not in wanted or entry.name != key + ".json":
                    continue
                if not entry.isfile() or entry.size > 1048576 or key in found:
                    raise ValueError(f"Invalid source member for {key}")
                found.add(key)
                raw = archive.extractfile(entry).read()
                yield key, json.loads(raw), hashlib.sha256(raw).hexdigest()


def rebuild(folder, catalog):
    controls = {k for k, v in catalog.items() if v["source"] == "store"}
    for key, details, _ in members(folder / "details.bz2", controls.copy()):
        ref = catalog[key]
        users = int(details["users"].replace(",", "").rstrip("+"))
        if (details["name"], details["version"], users) != (
                ref["review_note"], ref["reference_version"], int(ref["users_min"])):
            raise ValueError(f"Store evidence mismatch for {key}")
        controls.remove(key)
    if controls:
        raise ValueError(f"Missing control records: {sorted(controls)}")
    collected = {}
    for day in DATES:
        wanted = {k for k, v in catalog.items() if v["control_snapshot"] in ("", day)}
        for key, data, digest in members(folder / f"dec{day[-2:]}.bz2", wanted):
            pair = key, data["version"]
            dates, previous, mv = collected.setdefault(pair, ([], digest, data["manifest_version"]))
            if digest != previous:
                raise ValueError(f"Different contents for the same version: {pair}")
            dates.append(day)
    return [record(catalog[k], v, *values) for (k, v), values in sorted(collected.items())]


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archives", type=Path, help="Directory with four local metadata archives")
    args = parser.parse_args()
    references = evidence()
    index = read_csv("dataset-index.csv")
    totals = validate(index, references)
    if args.archives:
        if index != rebuild(args.archives, references):
            raise SystemExit("Snapshot comparison failed")
        print("All four archives matched the index.")
    for (split, label), count in sorted(totals.items()):
        print(split, label, count)
    print("Distinct versions:", len(index), "Distinct IDs:", len({r["extension_id"] for r in index}))
    print("Reference IDs absent:", len(set(references) - {r["extension_id"] for r in index}))
