"""Offline tests for GUAC v1.1.0 CycloneDX 1.6 bridge and drift reconciliation."""

from __future__ import annotations

import json
from pathlib import Path

from guac_bridge import (
    GUAC_SCORECARD_QUERY,
    export_snapshot_guac_sboms,
    normalize_vcs_url,
    reconcile_scorecard_drift,
)

SNAPSHOT_PATH = Path(__file__).resolve().parent / "data" / "snapshot_2026_12_11.json"


def test_normalize_vcs_url_fixes_legacy_schemes() -> None:
    assert normalize_vcs_url("git://github.com/debug-js/debug.git") == "https://github.com/debug-js/debug"
    assert normalize_vcs_url("git+https://github.com/pallets/click.git") == "https://github.com/pallets/click"
    assert normalize_vcs_url("git+ssh://git@github.com/org/repo.git") == "https://github.com/org/repo"
    assert normalize_vcs_url("github.com/gimli-rs/addr2line") == "https://github.com/gimli-rs/addr2line"


def test_export_snapshot_guac_sboms_all_24_roots_cdx16(tmp_path: Path) -> None:
    written = export_snapshot_guac_sboms(SNAPSHOT_PATH, tmp_path)
    assert len(written) == 24
    for path in written:
        doc = json.loads(path.read_text(encoding="utf-8"))
        assert doc["bomFormat"] == "CycloneDX"
        assert doc["specVersion"] == "1.6"
        assert doc["components"]
        assert doc["dependencies"]
        for comp in doc["components"]:
            for ref in comp.get("externalReferences", []):
                assert not ref["url"].startswith("git://")
                assert ref["url"].startswith("https://")


def test_reconcile_scorecard_drift_detects_threshold_flip() -> None:
    assert "CertifyScorecard" in GUAC_SCORECARD_QUERY or "scorecards" in GUAC_SCORECARD_QUERY
    guac_records = [
        {"repo": "github.com/dateutil/dateutil", "score": 4.4, "date": "2026-08-24"},
        {"repo": "github.com/pallets/click", "score": 7.4, "date": "2026-12-10"},
    ]
    direct_scorecards = {
        "github.com/dateutil/dateutil": {"score": 6.6, "date": "2026-12-10"},
        "github.com/pallets/click": {"score": 7.4, "date": "2026-12-10"},
    }
    summary = reconcile_scorecard_drift(guac_records, direct_scorecards, threshold=5.0)
    assert summary["compared"] == 2
    assert summary["stale_count"] == 1
    assert len(summary["threshold_flips"]) == 1
    assert summary["threshold_flips"][0]["repo"] == "github.com/dateutil/dateutil"
