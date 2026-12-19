# Sprint backlog

The core work answers one question. On the same labelled extensions, does adding static JavaScript evidence detect more malicious cases, and at what cost in false positives?

The dates are planning targets, not completion records. S1 and S2 are the original targets from the project plan. Review unfinished work at the next sprint meeting and record any changes in the sprint diary. Keep the four release milestones separate from the smaller demonstrations at each review.

## Core work

| ID | Sprint and target | Deliverable | Acceptance criteria |
|---|---|---|---|
| C01 | S1 · 9–22 Nov 2026 | Reproducible environment | A fresh checkout can run the README example and unit tests. Record the interpreter, Git version and commit. |
| C02 | S1–S3 · 9 Nov–20 Dec | Dataset inventory | Each entry has an ID, version, source, acquisition date, permitted use and label evidence. Report counts, unknowns and gaps separately. |
| C03 | S2 · 23 Nov–6 Dec | Archive input | With synthetic archives, reject absolute paths, traversal, links and excessive extraction sizes. Verify that no file escapes the temporary directory and no scripts execute. |
| C04 | S2–S3 · 23 Nov–20 Dec | Manifest reader and CLI | T01–T07 pass for storage, broad MV3 and MV2 access, optional access, absent permissions, malformed input and missing files. Invalid input produces no report. |
| C05 | S3 · 7–20 Dec · R1 | Permission baseline | The CLI identifies the source field, reason and scope for broad access, cookies and history. Repeated values do not duplicate a finding. Show one control and one flagged example. |
| C06 | S4 · 21 Dec–3 Jan 2027 | Permission combinations | Compare two fixtures with similar permissions but different host scope. Explain why a legitimate broad-access extension may need review. |
| C07 | S5 · 4–17 Jan · R2 | Storage and syntax parsing | Round-trip an extension version and findings through storage. Locate a known syntax node in a harmless script and record parse failures explicitly. |
| C08 | S6 · 18–31 Jan | Static evidence | Each code rule has a positive and a negative fixture, a rule ID and an expected source location. Tests never execute input scripts. |
| C09 | S7 · 1–14 Feb · R3 | Explainable results | Each score contribution links to its manifest field or file and line. Duplicate evidence is counted once. A skipped file remains visible in the report. |
| C10 | S7–S8 · 1–28 Feb | Evaluation split and calibration | Separate development and held-out data by time and extension ID. Confirm no overlap, document exclusions and freeze thresholds before final testing. |
| C11 | S8–S9 · 15 Feb–14 Mar · R4 | Comparison runner | One documented command runs both methods against identical IDs. Save predictions, failures, configuration and rule versions for both runs. |
| C12 | S10 · 15–28 Mar | Integration and feature freeze | Rerun all tests in a clean checkout, document known limitations and tag the evaluation version. |
| C13 | S11–S12 · 29 Mar–25 Apr | Final evaluation | Report raw confusion matrices, precision, recall, F1 and false-positive rates with denominators. Explain undefined metrics and inspect false positives and false negatives where present. |
| C14 | S4–S12 · 21 Dec–25 Apr | Report draft and reflections | Complete the outline in S4, methods in S7, design in S8 and the full draft in S12. Link each key claim to evidence and complete three activity reflections. |
| C15 | S11–S14 · 29 Mar–23 May | Poster and demonstration | Confirm the print deadline early. Check the landscape A1 poster, thumbnail, description and a 4 min 30 s to 5 min 30 s video against the final build. |
| C16 | S13–S14 · 26 Apr–23 May | Portfolio and viva preparation | Verify the report and repository links from a signed-out browser. Rehearse a ten-minute technical presentation with a working demo and backup material. |
| C17 | Every sprint | Review and evidence | Record dates, completed work, a commit or test result, supervisor feedback where available, risks and the next measurable goal. |

## Secondary work

Start these only after the corresponding core tests pass. Defer unfinished extras at the S10 freeze.

| ID | Sprint | Feature | Acceptance criteria |
|---|---|---|---|
| O01 | S8 | Human-readable report | A reviewer can locate the same evidence IDs and scores in both the text view and the JSON output. |
| O02 | S9 | Batch comparison | A folder containing two synthetic manifests and one invalid input yields two reports and one isolated error, in a stable order. |
| O03 | S9 | Review interface | A local read-only view shows the source field or line for every finding without loading remote scripts or changing the underlying scores. |

## Submission window

Use 24–27 May 2027 for final checks and retain submission receipts. The poster and portfolio are due on 27 May. Confirm the time zone and assigned viva slot in the course portal. The viva window is 1–3 June 2027.
