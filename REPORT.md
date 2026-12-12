# BEAR Fair Reporting & Coverage Study

- Roots analyzed: 24 (`{'cargo_lockfile_sbom': 5, 'depsdev_graph': 19}`)
- Unique transitive dependency versions: 618
- Shared packages (>=2 roots): 168 (54 across multiple versions)
- Unique mapped GitHub repos: 429 (2 recovered via case-sensitive Scorecard lookup)

## Why Raw Low-Scorecard Rankings Shame Solo Maintainers (< 5.0)

- Transitive repos with Scorecard < 5.0: **220**
- With **0** exact-version OSV advisories: **216**
- With `Code-Review = 0` (direct-push / solo workflow): **54** (`< 5`: **181**)
- Dominated by 1-PR automatable workflow/policy gaps: **39**

## Top Shared Support Leverage (Community PR / Funding Targets)

| Repository | Score | Roots | 1-PR Gaps | Structural Gaps | OSVs | Category | Leverage |
|---|---:|---:|---:|---:|---:|---|---:|
| `github.com/dtolnay/proc-macro2` | 5.1 | 6 | 2 | 3 | 0 | one_pr_automatable | 12 |
| `github.com/dtolnay/quote` | 4.3 | 6 | 2 | 3 | 0 | one_pr_automatable | 12 |
| `github.com/dtolnay/syn` | 5.8 | 6 | 2 | 3 | 0 | one_pr_automatable | 12 |
| `github.com/dtolnay/unicode-ident` | 5.0 | 6 | 2 | 3 | 0 | one_pr_automatable | 12 |
| `github.com/serde-rs/serde` | 5.2 | 6 | 2 | 2 | 0 | one_pr_automatable | 12 |
| `github.com/microsoft/windows-rs` | 5.0 | 5 | 2 | 2 | 0 | one_pr_automatable | 10 |
| `github.com/comex/rust-shlex` | 3.5 | 3 | 3 | 3 | 0 | one_pr_automatable | 9 |
| `github.com/dtolnay/itoa` | 5.0 | 4 | 2 | 3 | 0 | one_pr_automatable | 8 |
| `github.com/dtolnay/rustversion` | 4.0 | 4 | 2 | 3 | 0 | one_pr_automatable | 8 |
| `github.com/dtolnay/ryu` | 4.7 | 4 | 2 | 3 | 0 | one_pr_automatable | 8 |
| `github.com/rust-lang/cfg-if` | 3.9 | 4 | 2 | 3 | 0 | one_pr_automatable | 8 |
| `github.com/serde-rs/json` | 6.5 | 4 | 2 | 2 | 3 | active_exposure | 8 |
