from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from pipeline import analyze_dependency_tree


def test_bear_detects_inherited_risk_per_check_and_missing_coverage() -> None:
    sample = json.loads((Path(__file__).parent / "sample_tree.json").read_text(encoding="utf-8"))
    rep = analyze_dependency_tree(sample)
    assert rep.root_scorecard == 8.4
    assert rep.inherited_risk_detected is True
    assert rep.total_transitive == 4
    assert rep.missing_scorecard_count == 1
    assert rep.incomplete_sbom_count == 1
    # telemetry-sdk has overall score 5.5 (>= 4.0) yet fails Maintained == 0
    failed_pkgs = {x["package"] for x in rep.failed_check_inherited}
    assert "pkg:pypi/telemetry-sdk@0.9.0" in failed_pkgs
    assert rep.shared_weak_bottlenecks[0]["package"] == "pkg:pypi/legacy-xml@0.3.2"
    assert rep.shared_weak_bottlenecks[0]["dependents"] == 2
