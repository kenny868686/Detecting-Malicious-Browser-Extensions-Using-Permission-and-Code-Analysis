"""Review a manifest and selected scripts, or review a local ZIP/CRX3 in memory."""

import argparse
import json
import sqlite3
import sys
from pathlib import Path

import review_store
from report_html import render
from scoring import assess
from javascript_review import failure, inspect_script
from manifest_check import inspect_manifest, permission_rule
from manifest_input import (MAX_BYTES, MAX_SCRIPT_TOTAL, MAX_SCRIPTS, SCRIPT_SUFFIXES,
                            load_manifest)

COMBINATIONS = {
    "cookies": ("P01", "Cookie access combined with broad host coverage."),
    "scripting": ("P02", "Script injection capability combined with broad host coverage."),
}


def permission_checks(manifest, declarations):
    evidence = {}
    for field, values in declarations.items():
        for value in values:
            if value in COMBINATIONS:
                key = value
            elif (value == "<all_urls>" or "://" in value) and permission_rule(value):
                key = "host"
            else:
                continue
            evidence.setdefault(key, []).append({"field": field, "value": value})

    for api, (rule, reason) in COMBINATIONS.items():
        if api not in evidence or "host" not in evidence:
            continue
        # Keep optional evidence visible without presenting it as granted.
        parts = evidence[api] + evidence["host"]
        optional = any(all(x["field"].startswith("optional_") for x in evidence[k])
                       for k in (api, "host"))
        yield {"rule": rule, "reason": reason, "evidence": parts,
               "access": "optional" if optional else "requested"}

    for idx, item in enumerate(manifest.get("content_scripts", [])):
        matches = item.get("matches", [])
        if not isinstance(matches, list) or any(not isinstance(x, str) for x in matches):
            raise ValueError("Expected an array of content script match patterns")
        broad = [v for v in dict.fromkeys(matches)
                 if (v == "<all_urls>" or "://" in v) and permission_rule(v)]
        if broad:
            yield {"rule": "P03", "reason": "Broad content script matches. Inspect exclusions.",
                   "field": f"content_scripts[{idx}].matches", "values": broad}


def script_names(manifest):
    background = manifest.get("background", {})
    content = manifest.get("content_scripts", [])
    if (not isinstance(background, dict) or not isinstance(content, list)
            or not all(isinstance(item, dict) for item in content)):
        raise ValueError("Invalid script declarations")
    groups = [background.get("scripts", [])] + [item.get("js", []) for item in content]
    if "service_worker" in background:
        groups.append([background["service_worker"]])
    names = set()
    for group in groups:
        if not isinstance(group, list) or not all(isinstance(v, str) and v for v in group):
            raise ValueError("Invalid script names")
        names.update(v.removeprefix("/") for v in group)
    if len(names) > MAX_SCRIPTS:
        raise ValueError("too many declared JavaScript files")
    return names


def add_local_scripts(folder, paths, sources):
    total = sum(len(data) for _, data, _ in sources if data)
    if len(sources) + len(paths) > MAX_SCRIPTS:
        raise ValueError("too many JavaScript files")
    for path in paths:
        try:
            filename = path.absolute().relative_to(folder.absolute()).as_posix()
        except ValueError:
            filename = path.name
        if not path.name.lower().endswith(SCRIPT_SUFFIXES):
            sources.append((filename, None, "Unsupported script type"))
            continue
        if path.is_symlink() or not path.is_file():
            sources.append((filename, None, "Expected a regular script file"))
            continue
        try:
            with path.open("rb") as stream:
                data = stream.read(MAX_BYTES + 1)
        except OSError as exc:
            sources.append((filename, None, exc.strerror))
            continue
        if len(data) > MAX_BYTES or total + len(data) > MAX_SCRIPT_TOTAL:
            sources.append((filename, None, "Script byte limit exceeded"))
            continue
        total += len(data)
        sources.append((filename, data, None))


def review(path, scripts=()):
    sources = []
    manifest = load_manifest(path, scripts=sources)
    baseline = inspect_manifest(manifest)
    declared = script_names(manifest)
    permissions = list(permission_checks(manifest, baseline["declarations"]))
    add_local_scripts(path.parent, scripts, sources)
    names = {name for name, _, _ in sources}
    if len(names) != len(sources):
        raise ValueError("Duplicate script name")
    # Never open a path supplied by a manifest.
    files = [failure(name, reason) if reason else inspect_script(name, data)
             for name, data, reason in sources]
    files.extend(failure(name, "Declared script not supplied") for name in sorted(declared - names))
    if not files:
        status = "no_scripts"
    elif any(f["status"] == "failed" for f in files):
        status = "incomplete"
    else:
        status = "parsed"
    return {"status": status, "manifest": baseline, "permissions": permissions, "scripts": files}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path, nargs="?")
    parser.add_argument("--script", type=Path, action="append", default=[])
    parser.add_argument("--db", type=Path)
    parser.add_argument("--sample-id")
    parser.add_argument("--read", type=int, metavar="RUN_ID")
    parser.add_argument("--score", action="store_true", help="Include the R3 assessment in JSON")
    parser.add_argument("--format", choices=("json", "html"), default="json",
                        help="HTML includes the assessment and requires no external resources")
    args = parser.parse_args(argv)
    try:
        if args.read is not None:
            if not args.db or args.input or args.script or args.sample_id is not None:
                parser.error("--read requires just --db and a run ID")
            result = review_store.load(args.db, args.read)
            report = result["report"]
            if (args.score or args.format == "html") and "assessment" not in report:
                parser.error("Saved review has no assessment. Rerun the original input with --score.")
        else:
            if not args.input or bool(args.db) != (args.sample_id is not None):
                parser.error("Specify an input and pair --db with --sample-id when saving")
            result = review(args.input, args.script)
            report = result
            if args.score or args.format == "html":
                report["assessment"] = assess(report)
            if args.db:
                result["run_id"] = review_store.save(args.db, args.sample_id, result)
    except (ValueError, OSError, LookupError, sqlite3.Error, RecursionError, OverflowError) as exc:
        print(f"Review failed: {exc}", file=sys.stderr)
        return 2
    print(render(report) if args.format == "html" else json.dumps(result, indent=2))
    return 3 if result.get("status") in ("incomplete", "no_scripts") else 0


if __name__ == "__main__":
    sys.exit(main())
