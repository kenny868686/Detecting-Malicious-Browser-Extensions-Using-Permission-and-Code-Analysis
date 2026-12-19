"""Run the seven R1 acceptance cases against the CLI and emit a JSON record."""

import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures"


def check(folder, case_id, filename, expected, status=0):
    result = subprocess.run(
        [sys.executable, str(ROOT / "manifest_check.py"), filename],
        cwd=folder, capture_output=True, text=True, timeout=10,
    )
    if result.returncode != status:
        raise RuntimeError(f"{case_id}: unexpected exit {result.returncode}, {result.stderr}")
    if status == 0:
        report = json.loads(result.stdout)
        inputs = json.loads((folder / filename).read_text(encoding="utf-8"))
        for key in ("name", "version", "manifest_version"):
            if report[key] != inputs[key]:
                raise ValueError(f"{case_id}: incorrect {key}")
        actual = [[v["field"], v["value"], v["access"]] for v in report["findings"]]
        if result.stderr or actual != expected:
            raise ValueError(f"{case_id}: unexpected findings or diagnostics")
    elif result.stdout or expected not in result.stderr or "Traceback" in result.stderr:
        raise ValueError(f"{case_id}: unexpected error handling")
    return {
        "case": case_id, "file": filename, "expected": expected,
        "exit": result.returncode, "report": json.loads(result.stdout) if result.stdout else None,
        "error": result.stderr.strip(), "passed": True,
    }


def run_cases(folder):
    for filename in ("normal.json", "broad.json"):
        (folder / filename).write_bytes((FIXTURES / filename).read_bytes())
    base = {"name": "Synthetic example", "version": "1.0", "manifest_version": 3}
    for filename, fields in [
        ("mv2.json", {"manifest_version": 2, "permissions": ["<all_urls>"]}),
        ("optional.json", {"optional_host_permissions": ["<all_urls>"]}),
        ("empty.json", {}),
    ]:
        (folder / filename).write_text(json.dumps({**base, **fields}), encoding="utf-8")
    (folder / "broken.json").write_bytes(b'{"name":')
    return [
        check(folder, "T01", "normal.json", []),
        check(folder, "T02", "broad.json", [["host_permissions", "<all_urls>", "requested"]]),
        check(folder, "T03", "mv2.json", [["permissions", "<all_urls>", "requested"]]),
        check(folder, "T04", "optional.json",
              [["optional_host_permissions", "<all_urls>", "optional"]]),
        check(folder, "T05", "empty.json", []),
        check(folder, "T06", "broken.json", "Expecting value", 2),
        check(folder, "T07", "missing.json", "regular file", 2),
    ]


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        print(json.dumps(run_cases(Path(tmp)), indent=2))
