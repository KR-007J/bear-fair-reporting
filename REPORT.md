# BEAR Fair Reporting & Coverage Study

- Roots analyzed: 24 (`{'depsdev_graph': 19, 'unavailable': 5}`)
- Unique transitive dependency versions: 497
- Shared packages (>=2 roots): 122 (34 across multiple versions)
- Unique mapped GitHub repos: 365 (2 recovered via case-sensitive Scorecard lookup)

## Why Raw Low-Scorecard Rankings Shame Solo Maintainers (< 5.0)

- Transitive repos with Scorecard < 5.0: **188**
- With **0** exact-version OSV advisories: **185**
- With `Code-Review = 0` (direct-push / solo workflow): **48** (`< 5`: **161**)
- Dominated by 1-PR automatable workflow/policy gaps: **25**

## Top Shared Support Leverage (Community PR / Funding Targets)

| Repository | Score | Roots | 1-PR Gaps | Structural Gaps | OSVs | Category | Leverage |
|---|---:|---:|---:|---:|---:|---|---:|
| `github.com/dtolnay/proc-macro2` | 5.1 | 3 | 2 | 3 | 0 | one_pr_automatable | 6 |
| `github.com/dtolnay/quote` | 4.3 | 3 | 2 | 3 | 0 | one_pr_automatable | 6 |
| `github.com/dtolnay/syn` | 5.8 | 3 | 2 | 3 | 0 | one_pr_automatable | 6 |
| `github.com/dtolnay/unicode-ident` | 5.0 | 3 | 2 | 3 | 0 | one_pr_automatable | 6 |
| `github.com/rust-lang/cfg-if` | 3.9 | 3 | 2 | 3 | 0 | one_pr_automatable | 6 |
| `github.com/serde-rs/serde` | 5.2 | 3 | 2 | 2 | 0 | one_pr_automatable | 6 |
| `github.com/vercel/ms` | 5.0 | 3 | 2 | 1 | 0 | one_pr_automatable | 6 |
| `github.com/BurntSushi/same-file` | 3.1 | 2 | 3 | 3 | 0 | one_pr_automatable | 6 |
| `github.com/Qix-/color-convert` | 3.3 | 2 | 3 | 3 | 0 | one_pr_automatable | 6 |
| `github.com/TimothyGu/generator-function` | 3.1 | 2 | 3 | 3 | 0 | one_pr_automatable | 6 |
| `github.com/agronholm/anyio` | 5.4 | 2 | 3 | 1 | 0 | one_pr_automatable | 6 |
| `github.com/alexcrichton/scoped-tls` | 3.3 | 2 | 3 | 2 | 0 | one_pr_automatable | 6 |
