# Detecting Malicious Browser Extensions Using Permission and Code Analysis

COMP3000HK Computing Project · University of Plymouth · 2026/27
**Supervisor** — Dr Chi Lap Yip (葉志立)

## Project vision

Before installing an extension, a user should be able to see what access it requests and why that access deserves review. The goal is a static checker that links each warning to a manifest field or a line of JavaScript, without installing or running the extension.

The project will compare a permissions-only baseline with a combined permissions and code analysis approach on the same labelled extensions. The evaluation will measure how many malicious extensions each method detects and how many legitimate ones it flags.

## R3 · Risk scoring and evidence reports

After [setup](#set-up-and-test), run the synthetic example from the repository root.

```sh
mkdir -p reports
python review.py tests/fixtures/review.json --script tests/fixtures/review.js --score > reports/example.json
python review.py tests/fixtures/review.json --script tests/fixtures/review.js --format html > reports/example.html
```

Open `reports/example.html` offline. Select an evidence ID to find a manifest field or a script location. The example earns 11 of 15 provisional review points from six evidence items. Missing or failed scripts withhold the total. Broad permissions require human review and cannot establish malicious behaviour.

See the [R3.1 weights and worked calculation](docs/R3.md), [sample JSON](docs/R3-example.json) and [test log](docs/R3-tests.txt). Omit the new flags for the original R2 output.

## R2 · Review permissions and JavaScript

After setup below, try the cross-site theme and the two syntax examples.

```sh
python review.py tests/fixtures/theme.json --script tests/fixtures/theme.js
python review.py tests/fixtures/theme.json --script tests/fixtures/review.js --sample-id demo --db .venv/demo.sqlite
python review.py --db .venv/demo.sqlite --read 1
```

Use the returned `run_id` in the last command if the database already contains records. ZIP and CRX3 inputs are read in memory. For plain JSON, supply local scripts explicitly with repeated `--script` arguments. The tool never opens paths named by untrusted manifest fields. A report includes permission evidence, per-file syntax results and review hints. It does not assign a malware verdict.

See [R2 architecture, rule boundaries and evidence](docs/R2.md) and [recorded examples](docs/R2-results.json). Keep databases and reports private because evidence can contain source excerpts.

## R1 · Manifest and permission review

Run `python manifest_check.py tests/fixtures/broad.json` to see the source of a broad-access request. The JSON report lists the extension name and version, manifest version, declarations and findings. Each finding includes the field, exact value, requested or optional status, scope and a reason for review.

| Declaration | What the checker reports |
| --- | --- |
| `<all_urls>`, `*://*/*`, `http://*/*`, `https://*/*` | Access across supported schemes or all hosts for a web scheme. A wildcard under a specific domain does not trigger this rule. |
| `cookies` | Access to cookies depends on matching host permissions. Check the declared hosts alongside the warning. |
| `history` | Potential access to browsing records. |

MV2 mixes host patterns and API permissions. MV3 separates them. Repeated values within a field produce one finding. Optional declarations remain separate from requests. Neither proves that a user granted access. This is a focused review of declared permissions, not a full manifest validator, a JavaScript scanner or a malware verdict.

### Input boundaries

- Supply a local UTF-8 JSON file or a ZIP or CRX3 package with one root `manifest.json`. The checker reads only that member into memory. It never extracts files, installs the extension or runs its scripts.
- The manifest limit is 1 MiB. Package limits are 16 MiB on disk, 64 MiB of declared expanded content and 2,048 entries. The manifest must be stored or deflated.
- Archive checks reject unsafe paths, duplicate names, special files and encrypted entries. CRX3 support reads the container framing only. It does not verify signatures or publisher identity.
- Script matches, runtime actions, permission combinations and risk scores are outside R1. An empty report indicates no match for these rules.

## Set up and test

Tested on macOS with Python 3.14.7 and Git 2.50.1. The R1 CLI uses the standard library. R2 and the full test suite require the two pinned parser packages. No browser or JavaScript runtime is needed.

From the repository root on macOS or Linux, run

```sh
python3 -m venv .venv
source .venv/bin/activate
python --version
python -m pip install --only-binary=:all: -r requirements.txt
python -m unittest discover -s tests -v
python tests/check_r1.py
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

See [R1 results and reproduction steps](docs/R1.md) and the [sprint backlog](BACKLOG.md) for the release plan and acceptance criteria.

## Technical references

- [Chrome permission declarations](https://developer.chrome.com/docs/extensions/develop/concepts/declare-permissions)
- [Chrome match patterns](https://developer.chrome.com/docs/extensions/develop/concepts/match-patterns)
- [Chrome permissions list](https://developer.chrome.com/docs/extensions/reference/permissions-list)
- [Chromium CRX3 container format](https://chromium.googlesource.com/chromium/src/+/HEAD/components/crx_file/crx3.proto)

## Dataset inventory

The [December pilot](evaluation/README.md) records version-specific evidence, exclusions and the provisional tuning and test groups. Run `python evaluation/inventory.py` to check the index offline. Only metadata from that dataset is tracked.
