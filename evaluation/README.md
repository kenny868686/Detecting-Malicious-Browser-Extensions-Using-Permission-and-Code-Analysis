# December 2024 Chrome extension pilot

Collected on 20 December 2026 for backlog C02. The unit is a Chrome extension ID and its exact version string. The [index](dataset-index.csv) contains 43 versions of 34 extensions. Use the [evidence register](evidence.csv) to look up the candidate version and label basis by ID. Import IDs and versions as **text** to preserve values such as `4.00`.

| Primary snapshot | Reported malicious | Benign proxy | Uncertain, excluded | Selected |
| --- | ---: | ---: | ---: | ---: |
| 23 Dec, tuning | 5 | 6 | 17 | 11 |
| 26 Dec, test | 4 | 0 | 3 | 4 |
| 27 Dec, test | 2 | 6 | 0 | 8 |
| Total | 11 | 12 | 20 | 23 |

The pilot supports a permissions study. It contains **zero paired JavaScript inputs**. The planned two-method comparison still needs authorised, matching code for all 23 selected versions, or a new documented cohort. The split is provisional until the evaluation freeze. No accuracy or false-positive rate is inferred here.

## How the labels were checked

- **Reported malicious.** The [Axon incident list](https://github.com/axon-git/rapid-response/blob/a31e5fdb51ae19e589fe2c559efbe2fb458b9305/Malicious%20Chrome%20Extensions%20%28Cyberhaven%29%20-%20December%202024/cs_malicious_extension.sql) contains 30 entries and 29 distinct ID/version pairs. A positive requires the same ID and literal version in the snapshot and a matching confirmed product version in the [RH-ISAC incident summary](https://rhisac.org/threat-intelligence/cyberhaven-extension-compromise-part-of-broader-campaign-affecting-multiple-chrome-extensions/). These reports can share upstream research. They are corroboration of a published attribution, not independent forensic analyses. The label applies only to that historical version.
- **Benign proxy.** The comparison panel consists of 12 popular utilities selected across several purposes. Each has an exact ID/version match in the [23 December store details](https://github.com/bored-engineer/chrome-extensions/releases/tag/2024-12-23), a recorded audience of at least 500,000, and no ID in the incident list. Names and user-count lower bounds are in the register. Popularity and absence from one incident list cannot certify safety. These controls need further independent review before drawing conclusions about false positives.
- **Uncertain.** Exclude 17 versions different from the evidence register and three exact matches without adequate confirmation. A different version may be earlier, patched or still affected. For example, 4.39 of Castorus stays uncertain while 4.40 matches both reports. A missing confirmation in the summary, conflicting version notation or a single report cannot establish a positive. The evidence column describes the reference, while the label describes the observed version. No scanner output determines a label.

Seven of the 29 incident IDs were absent from all three snapshots. Another 11 were present without a qualifying positive. These gaps overlap the uncertain group at ID level, so do not add the counts. The controls are a convenience sample. The narrow observation window and related incidents can bias results.

## Time and duplicate handling

The [archive project](https://github.com/bored-engineer/chrome-extensions) provides dated store observations. Use the manifest archives for [23](https://github.com/bored-engineer/chrome-extensions/releases/tag/2024-12-23), [26](https://github.com/bored-engineer/chrome-extensions/releases/tag/2024-12-26) and [27 December](https://github.com/bored-engineer/chrome-extensions/releases/tag/2024-12-27). Collection date, snapshot date and publication date have different meanings.

1. Look up incident IDs on each date. Sample each control once, alternating 23 and 27 December in sorted ID order. This balances control counts across observation windows. Later controls may already have existed earlier. The split tests disjoint observed versions, not generalisation to newly published extensions.
2. Collapse identical ID/version pairs, retaining the earliest sampled date and the full list of sampled dates. Stop if contents differ for the same pair. The 78 sampled observations give 43 rows after removing 35 repeats.
3. Use primary observations before 25 December for tuning and later observations for testing. Excluded rows enter neither group. No selected ID may appear twice, even with a new version. There are zero shared IDs. Later sightings in the same row do not create extra test inputs.

## Reproduce the audit

From the repository root, using Python 3.11 or newer, run these offline checks.

```sh
python evaluation/inventory.py
python -m unittest discover -s tests -p test_inventory.py -v
```

For a source-level check, keep the four metadata archives outside the checkout. Name the three `manifests.tar.bz2` files `dec23.bz2`, `dec26.bz2` and `dec27.bz2`, and the 23 December `details.tar.bz2` file `details.bz2`. Run `python evaluation/inventory.py --archives /path/to/archives`. The script checks the four pinned SHA-256 digests, verifies control metadata and reproduces the entire index without unpacking files. The two public reports still require review when changing the evidence register.

R1 accepted 41 of the 43 permission projections. Both Castorus versions (4.39 and 4.40) failed the MV3 separation check. Keep both in the audit. Among selected rows, 11/11 tuning and 11/12 test inputs parsed. Count the rejected test input as a processing failure in future comparisons.

## Use and storage

`metadata_only` records the project restriction on every row. The sources are public research and incident records. No permission to redistribute third-party packages, code or original manifests has been established. Store only factual references, counts and digests in Git. Do not install extensions or execute scripts. Retain no third-party bundles in shared storage or the submission.

R1 cases T01–T07 in [the acceptance runner](../tests/check_r1.py) are separate synthetic checks (five valid inputs, one malformed input and one missing path). None contributes to the 43 observations after deduplication or the evaluation denominators.
