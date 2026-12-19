# Detecting Malicious Browser Extensions Using Permission and Code Analysis

COMP3000HK Computing Project · University of Plymouth · 2026/27
**Supervisor** — Dr Chi Lap Yip (葉志立)

## Project vision

Before installing an extension, a user should be able to see what access it requests and why that access deserves review. The goal is a static checker that links each warning to a manifest field or a line of JavaScript, without installing or running the extension.

The project will compare a permissions-only baseline with a combined permissions and code analysis approach on the same labelled extensions. The evaluation will measure how many malicious extensions each method detects and how many legitimate ones it flags.

## Current scope

The command-line tool reads a single local Manifest V2 or V3 JSON file up to 1 MiB. It lists declared permissions and flags the literal `<all_urls>` pattern in the relevant permission fields. Optional access is labelled separately. A declaration does not establish that access was granted.

This first version does not unpack archives, inspect JavaScript, check every host pattern or classify an extension as safe or malicious. An empty findings list only means this rule did not match.

## Set up and test

Tested on macOS with Python 3.14.7 and Git 2.50.1. The checker and tests use the Python standard library. No packages or browser installation are needed.

From the repository root on macOS or Linux, run

```sh
python3 -m venv .venv
source .venv/bin/activate
python --version
python -m unittest discover -s tests -v
```

## Try the checker

Use the following synthetic example from the repository root with the environment active.

```sh
mkdir -p .venv/demo
cat > .venv/demo/manifest.json <<'JSON'
{
  "manifest_version": 3,
  "name": "Example reader",
  "version": "1.0",
  "permissions": ["storage"],
  "host_permissions": ["<all_urls>"]
}
JSON
python manifest_check.py .venv/demo/manifest.json
```

Expect one finding with `field` set to `host_permissions` and `access` set to `requested`. Change the key to `optional_host_permissions` and rerun the command to see the difference. For a storage-only example, remove the host entry and the preceding comma.

The CLI writes JSON to standard output and exits with status 0 on success, including when it finds broad access. Unreadable or malformed input produces a diagnostic on standard error and exit status 2.

Keep third-party samples, credentials and personal data outside the repository. Only synthetic inputs belong in tests.

See the [sprint backlog](BACKLOG.md) for the release plan and acceptance criteria.
