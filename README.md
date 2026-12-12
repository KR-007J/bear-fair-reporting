# BEAR Fair Reporting & Coverage Study

Empirical pilot for OpenSSF BEAR Open Design Question #5 (*"Fair reporting: How do we show where help is needed without shaming maintainers?"*) using live `deps.dev` v3 graphs, `Cargo.lock` -> CycloneDX 1.6 SBOM fallback for post-cutoff `crates.io` releases, case-recovered OpenSSF Scorecard checks, and exact-version OSV advisories.

## Key Findings (24/24 Roots Resolved: 8 PyPI, 8 npm, 8 crates.io)

- **24 / 24** roots resolved (`19` via `deps.dev :dependencies` + `5` recent `crates.io` releases recovered via `cargo generate-lockfile` -> CycloneDX 1.6 SBOMs in `data/sboms/`).
- **618** unique transitive dependency versions across **429** mapped GitHub repositories (**168** shared by ≥2 roots; **54** across multiple versions).
- **220** transitive repositories scored `< 5.0` on Scorecard, and **216 of them (98.2%) had 0 OSV advisories** on the exact versions in use.
- **54** of those `< 5.0` repositories had `Code-Review = 0` (`181` had `Code-Review < 5`), while **39** were dominated by 1-PR workflow/policy fixes (`Token-Permissions`, `Pinned-Dependencies`, `Security-Policy`, `Dependency-Update-Tool`).
- **2** transitive repositories (`github.com/TimothyGu/generator-function` and `github.com/inspect-js/hasOwn`) were recovered only after retrying canonical mixed-case names from `deps.dev` `GetProject`.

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

Export GUAC v1.1.0-compatible CycloneDX 1.6 SBOMs (with normalized HTTPS VCS URLs) across all 24 roots:

```bash
python3 guac_bridge.py export data/snapshot_2026_12_11.json /tmp/guac_cdx16
```
