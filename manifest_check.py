"""Inspect declared Chrome extension permissions without loading an extension."""

import argparse
import json
import sys
from pathlib import Path

MAX_BYTES = 1024 * 1024
FIELDS = {
    2: ("permissions", "optional_permissions"),
    3: ("permissions", "host_permissions", "optional_permissions",
        "optional_host_permissions"),
}


def inspect_manifest(manifest: dict) -> dict:
    """Preserve the source of each declaration and distinguish optional access."""
    if not isinstance(manifest, dict):
        raise ValueError("expected a JSON object")
    version = manifest.get("manifest_version")
    if type(version) is not int or version not in FIELDS:
        raise ValueError("manifest_version must be 2 or 3")
    for key in ("name", "version"):
        if not isinstance(manifest.get(key), str) or not manifest[key].strip():
            raise ValueError(f"expected a non-empty string for {key}")

    declarations = {}
    findings = []
    for field in FIELDS[version]:
        values = manifest.get(field, [])
        if not isinstance(values, list) or not all(isinstance(v, str) for v in values):
            raise ValueError(f"{field} must be an array of strings")
        declarations[field] = list(dict.fromkeys(values))
        if "<all_urls>" not in values:
            continue
        if version == 3 and not field.endswith("host_permissions"):
            raise ValueError(f"MV3 host patterns belong in a host permission field, not {field}")
        findings.append({
            "field": field,
            "value": "<all_urls>",
            "access": "optional" if field.startswith("optional_") else "requested",
            "reason": "Broad site access. Check whether the extension needs this scope.",
        })
    return {
        "name": manifest["name"],
        "version": manifest["version"],
        "manifest_version": version,
        "declarations": declarations,
        "findings": findings,
    }


def read_manifest(path: Path) -> dict:
    if not path.is_file():
        raise ValueError(f"expected a regular file at {path}")
    with path.open("rb") as stream:
        data = stream.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError("manifest exceeds the 1 MiB input limit")
    return inspect_manifest(json.loads(data.decode("utf-8-sig")))


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path, help="Path to an unpacked manifest.json")
    args = parser.parse_args(argv)
    try:
        report = read_manifest(args.manifest)
    except (OSError, ValueError, RecursionError) as error:
        print(f"Cannot inspect manifest: {error}", file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
