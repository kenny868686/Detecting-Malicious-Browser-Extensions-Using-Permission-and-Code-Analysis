"""Produce a repeatable CLI evidence file using only synthetic scripts."""

import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures"


def run(folder, *args, expected=0):
    result = subprocess.run([sys.executable, str(ROOT / "review.py"), *args],
                            cwd=folder, capture_output=True, text=True, timeout=10)
    if result.returncode != expected or result.stderr:
        raise RuntimeError(f"Unexpected status {result.returncode}: {result.stderr}")
    return json.loads(result.stdout)


def cases(folder):
    theme = FIXTURES / "theme.json"
    control = run(folder, theme, "--script", FIXTURES / "theme.js")
    if [p["rule"] for p in control["permissions"]] != ["P02"] or control["scripts"][0]["findings"]:
        raise ValueError("Unexpected theme result")
    (folder / "broken.js").write_text("const broken = ;", encoding="utf-8")
    mixed = run(folder, theme, "--script", FIXTURES / "review.js", "--script", "broken.js",
                "--db", "demo.sqlite", "--sample-id", "demo", expected=3)
    stored = run(folder, "--db", "demo.sqlite", "--read", str(mixed.pop("run_id")))
    if stored != {"sample_id": "demo", "version": "1.0", "report": mixed}:
        raise ValueError("Read-back mismatch")
    first, second = mixed["scripts"]
    if [(f["rule"], f["line"]) for f in first["findings"]] != [("J01", 3), ("J02", 4)]:
        raise ValueError("Unexpected source positions")
    if mixed["status"] != "incomplete" or second["status"] != "failed" or not second["reason"]:
        raise ValueError("Missing failure evidence")
    return {"theme": control, "mixed": mixed, "database_round_trip": True}


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        print(json.dumps(cases(Path(directory)), indent=2))
