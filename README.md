# BEAR Fair Reporting & Coverage Study

Empirical pilot for OpenSSF BEAR Open Design Question #5 (*"Fair reporting: How do we show where help is needed without shaming maintainers?"*) using live `deps.dev` v3 graphs, case-recovered OpenSSF Scorecard checks, and exact-version OSV advisories.

## Key Findings (24 Roots: 8 PyPI, 8 npm, 8 crates.io)

- **497** unique transitive dependency versions across **365** mapped GitHub repositories (**122** shared by ≥2 roots; **34** across multiple versions).
- **188** transitive repositories scored `< 5.0` on Scorecard, and **185 of them (98.4%) had 0 OSV advisories** on the exact versions in use.
- **48** of those `< 5.0` repositories had `Code-Review = 0` (direct-push / solo-maintainer workflow), while **25** were dominated by 1-PR workflow/policy fixes (`Token-Permissions`, `Pinned-Dependencies`, `Security-Policy`, `Dependency-Update-Tool`).
- **2** transitive repositories (`github.com/TimothyGu/generator-function` and `github.com/inspect-js/hasOwn`) were recovered only after retrying canonical mixed-case names from `deps.dev` `GetProject`.
- **5** recent `crates.io` releases (`axum@0.8.1`, `clap@4.5.26`, `regex@1.11.1`, `reqwest@0.12.12`, `serde@1.0.217`) returned `404` from `deps.dev :dependencies` ahead of the Dec 14 graph cutoff and are reported as `unavailable` rather than `0 dependencies`.

## Reproduce Locally

Replay the checked-in snapshot completely offline (no network required):

```bash
python3 fair_reporting.py analyze --input data/snapshot_2026_12_11.json --report REPORT.md
python3 fair_reporting.py analyze --input data/snapshot_2026_12_11.json --anonymize-repos
```

Run the unit and offline replay tests:

```bash
pytest -v
```

Re-collect live data:

```bash
python3 fair_reporting.py collect --output data/snapshot_2026_12_11.json
```
