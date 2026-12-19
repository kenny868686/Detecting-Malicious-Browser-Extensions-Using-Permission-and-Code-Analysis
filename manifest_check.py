"""Inspect extension permissions from local JSON, ZIP or CRX3 without running code."""

import argparse
import json
import re
import sys
from pathlib import Path

from manifest_input import load_manifest

FIELDS = {
    2: ("permissions", "optional_permissions"),
    3: ("permissions", "host_permissions", "optional_permissions",
        "optional_host_permissions"),
}
API_RULES = {
    "cookies": (
        "Cookies on sites covered by host permissions",
        "Cookie access can expose session data. Review the matching host declarations.",
    ),
    "history": (
        "Browser history",
        "The history API can read and change browsing records. Check why this is needed.",
    ),
}
HOST_SCOPES = {
    "<all_urls>": "All supported URL schemes",
    "*": "All HTTP and HTTPS hosts",
    "http": "All HTTP hosts",
    "https": "All HTTPS hosts",
}


def permission_rule(value: str):
    """Return the review scope and explanation for a recognised declaration."""
    if value in API_RULES:
        return API_RULES[value]
    if value == "<all_urls>":
        scope = HOST_SCOPES[value]
    else:
        match = re.fullmatch(r"(https?|\*)://\*/.*", value)
        if not match:
            return None
        scope = HOST_SCOPES[match[1]]
    return scope, "Broad site access. Check if specific hosts would meet the same need."


def inspect_manifest(manifest: dict) -> dict:
    """Preserve source fields and distinguish optional from requested access."""
    if not isinstance(manifest, dict):
        raise ValueError("expected a JSON object")
    version = manifest.get("manifest_version")
    if type(version) is not int or version not in FIELDS:
        raise ValueError("manifest_version must be 2 or 3")
    for key in ("name", "version"):
        if not isinstance(manifest.get(key), str) or not manifest[key].strip():
            raise ValueError(f"expected a non-empty string for {key}")
    if version == 2 and any(key in manifest for key in ("host_permissions",
                                                        "optional_host_permissions")):
        raise ValueError("MV2 uses permissions and optional_permissions, not host_permissions")

    declarations = {}
    findings = []
    for field in FIELDS[version]:
        values = manifest.get(field, [])
        if not isinstance(values, list) or not all(isinstance(v, str) and v.strip()
                                                   for v in values):
            raise ValueError(f"{field} must be an array of non-empty strings")
        declarations[field] = list(dict.fromkeys(values))
        for value in declarations[field]:
            is_pattern = value == "<all_urls>" or "://" in value
            if version == 3 and is_pattern != field.endswith("host_permissions"):
                raise ValueError(f"MV3 requires separate API and host declarations in {field}")
            rule = permission_rule(value)
            if rule is None:
                continue
            scope, reason = rule
            findings.append({
                "field": field,
                "value": value,
                "access": "optional" if field.startswith("optional_") else "requested",
                "scope": scope,
                "reason": reason,
            })
    return {
        "name": manifest["name"],
        "version": manifest["version"],
        "manifest_version": version,
        "declarations": declarations,
        "findings": findings,
    }


def read_manifest(path: Path) -> dict:
    return inspect_manifest(load_manifest(path))


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path, help="Local manifest.json, ZIP or CRX3 package")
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
