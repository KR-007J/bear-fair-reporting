"""BEAR Supply Chain Risk PoC: Scorecard + SBOM + OSV inherited risk analyzer."""

from __future__ import annotations

import json
from collections import Counter, deque
from dataclasses import dataclass
from pathlib import Path

CRITICAL_CHECK_MIN = {"Maintained": 1, "Pinned-Dependencies": 1}


@dataclass
class DependencyRiskReport:
    root_project: str
    root_scorecard: float | None
    total_transitive: int
    low_scorecard_inherited: list[dict]
    failed_check_inherited: list[dict]
    osv_vulnerable_inherited: list[dict]
    shared_weak_bottlenecks: list[dict]
    missing_scorecard_count: int
    incomplete_sbom_count: int
    inherited_risk_detected: bool


def analyze_dependency_tree(
    data: dict,
    good_root_threshold: float = 7.5,
    weak_dep_threshold: float = 4.0,
) -> DependencyRiskReport:
    """Analyze transitive inherited risk without hiding missing Scorecard/SBOM data."""
    root = data["root"]
    packages = data.get("packages", {})
    edges = data.get("edges", {})

    root_score = packages.get(root, {}).get("scorecard")
    visited: dict[str, int] = {root: 0}
    in_degree: Counter[str] = Counter()
    queue: deque[str] = deque([root])

    while queue:
        cur = queue.popleft()
        cur_depth = visited[cur]
        for dep in edges.get(cur, []):
            in_degree[dep] += 1
            if dep not in visited:
                visited[dep] = cur_depth + 1
                queue.append(dep)

    low_sc: list[dict] = []
    failed_checks: list[dict] = []
    osv_vuln: list[dict] = []
    bottlenecks: list[dict] = []
    missing_sc = 0
    incomplete_sbom = 0

    for pkg, depth in sorted(visited.items()):
        if depth == 0:
            continue
        meta = packages.get(pkg)
        if meta is None or meta.get("sbom_incomplete", False):
            incomplete_sbom += 1
            if meta is None:
                continue

        sc = meta.get("scorecard")
        osvs = meta.get("osv_ids", [])
        checks = meta.get("checks", {})
        bad_checks = {
            k: checks[k]
            for k, min_val in CRITICAL_CHECK_MIN.items()
            if k in checks and checks[k] < min_val
        }

        if sc is None:
            missing_sc += 1
        elif sc < weak_dep_threshold:
            low_sc.append({"package": pkg, "depth": depth, "scorecard": sc})

        if bad_checks:
            failed_checks.append({"package": pkg, "depth": depth, "scorecard": sc, "failed_checks": bad_checks})

        if osvs:
            osv_vuln.append({"package": pkg, "depth": depth, "osv_ids": osvs})

        if in_degree[pkg] >= 2 and (sc is None or sc < weak_dep_threshold or bad_checks or osvs):
            bottlenecks.append({
                "package": pkg,
                "dependents": in_degree[pkg],
                "scorecard": sc,
                "failed_checks": bad_checks,
                "osv_ids": osvs,
            })

    root_looks_good = root_score is not None and root_score >= good_root_threshold
    inherited_risk = root_looks_good and (bool(low_sc) or bool(failed_checks) or bool(osv_vuln))

    return DependencyRiskReport(
        root_project=root,
        root_scorecard=root_score,
        total_transitive=max(len(visited) - 1, 0),
        low_scorecard_inherited=low_sc,
        failed_check_inherited=failed_checks,
        osv_vulnerable_inherited=osv_vuln,
        shared_weak_bottlenecks=bottlenecks,
        missing_scorecard_count=missing_sc,
        incomplete_sbom_count=incomplete_sbom,
        inherited_risk_detected=inherited_risk,
    )


if __name__ == "__main__":
    sample = json.loads((Path(__file__).parent / "sample_tree.json").read_text(encoding="utf-8"))
    print(json.dumps(analyze_dependency_tree(sample).__dict__, indent=2))
