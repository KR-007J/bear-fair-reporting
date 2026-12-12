# SPDX-License-Identifier: Apache-2.0
"""Offline unit tests for BEAR fair-reporting & post-Dec-14 fallback pipeline."""

from __future__ import annotations

import json
import sys
import urllib.error
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import fair_reporting as fr


def test_cyclonedx_sbom_ingestion_is_order_invariant() -> None:
    deps_forward = [
        {"ref": "app", "dependsOn": ["a"]},
        {"ref": "a", "dependsOn": ["b"]},
        {"ref": "b", "dependsOn": ["c"]},
        {"ref": "c", "dependsOn": []},
    ]
    base = {
        "bomFormat": "CycloneDX",
        "metadata": {"component": {"bom-ref": "app", "name": "app", "version": "1.0.0", "purl": "pkg:npm/app@1.0.0"}},
        "components": [
            {"bom-ref": x, "name": x, "version": "1.0.0", "purl": f"pkg:npm/{x}@1.0.0"}
            for x in ("a", "b", "c")
        ],
        "dependencies": deps_forward,
    }
    reversed_sbom = {**base, "dependencies": list(reversed(deps_forward))}

    r1 = fr.ingest_cyclonedx_sbom(base)
    r2 = fr.ingest_cyclonedx_sbom(reversed_sbom)
    assert r1["nodes"] == r2["nodes"]
    assert [(n["bom_ref"], n["depth"]) for n in r1["nodes"]] == [
        ("app", 0),
        ("a", 1),
        ("b", 2),
        ("c", 3),
    ]


def test_minus_one_scorecard_checks_are_unknown_not_zero() -> None:
    client = fr.ResilientHTTPClient()
    payload = {
        "score": 6.2,
        "checks": [
            {"name": "Packaging", "score": -1},
            {"name": "Signed-Releases", "score": -1},
            {"name": "Maintained", "score": 8},
        ],
    }
    with patch.object(client, "get_json", return_value=(200, payload)):
        res = fr.fetch_scorecard_with_case_recovery(client, "github.com/org/pkg")

    assert res["status"] == "ok"
    assert res["unknown_checks"] == ["Packaging", "Signed-Releases"]
    assert res["checks"] == {"Maintained": 8}


def test_case_sensitive_scorecard_404_recovers_via_depsdev_get_project() -> None:
    client = fr.ResilientHTTPClient()

    def fake_get(url: str):
        if url == "https://api.securityscorecards.dev/projects/github.com/chalker/safer-buffer":
            return 404, None
        if url == "https://api.deps.dev/v3/projects/github.com%2Fchalker%2Fsafer-buffer":
            return 200, {"scorecard": {"repository": {"name": "github.com/ChALkeR/safer-buffer"}}}
        if url == "https://api.securityscorecards.dev/projects/github.com/ChALkeR/safer-buffer":
            return 200, {"score": 2.1, "checks": [{"name": "Code-Review", "score": 0}]}
        return 404, None

    with patch.object(client, "get_json", side_effect=fake_get):
        res = fr.fetch_scorecard_with_case_recovery(client, "github.com/chalker/safer-buffer")

    assert res["status"] == "ok"
    assert res["case_recovered"] is True
    assert res["resolved_repo"] == "github.com/ChALkeR/safer-buffer"
    assert res["score"] == 2.1


def test_post_dec14_depsdev_404_falls_back_to_pypi_runtime_only_or_unavailable() -> None:
    client = fr.ResilientHTTPClient()

    def fake_get(url: str):
        if ":dependencies" in url:
            return 404, None
        if "pypi.org/pypi/fastapi/0.165.2/json" in url:
            return 200, {
                "info": {
                    "version": "0.165.2",
                    "requires_dist": [
                        "starlette==0.46.0",
                        "pytest>=8.0; extra == 'dev'",
                    ],
                }
            }
        if "pypi.org/pypi/starlette/0.46.0/json" in url:
            return 200, {"info": {"version": "0.46.0", "requires_dist": []}}
        return 404, None

    with patch.object(client, "get_json", side_effect=fake_get):
        ok_graph = fr.resolve_root_graph(client, "pypi", "fastapi", "0.165.2")
        bad_graph = fr.resolve_root_graph(client, "pypi", "nonexistent", "0.0.1")

    assert ok_graph["graph_source"] == "pypi_runtime_fallback"
    dep_names = {n["name"] for n in ok_graph["nodes"] if n["depth"] > 0}
    assert dep_names == {"starlette"}  # dev extra filtered out
    assert bad_graph["graph_status"] == "unavailable"
    assert bad_graph["graph_source"] == "unavailable"


def test_transient_503_is_not_cached_to_disk(tmp_path: Path) -> None:
    client = fr.ResilientHTTPClient(cache_dir=tmp_path)
    calls = 0

    def fake_urlopen(req, timeout=15.0):
        nonlocal calls
        calls += 1
        raise urllib.error.HTTPError(req.full_url, 503, "Unavailable", {}, None)  # type: ignore[arg-type]

    with patch("urllib.request.urlopen", side_effect=fake_urlopen), patch("time.sleep"):
        code, _ = client.get_json("https://example.org/test")

    assert code == 503
    assert calls == 3
    assert list(tmp_path.iterdir()) == []


def test_fair_reporting_decomposes_solo_maintainer_and_anonymizes() -> None:
    snap = {
        "graphs": [
            {
                "root": {"system": "npm", "name": "app-a", "version": "1.0.0"},
                "graph_source": "depsdev_graph",
                "nodes": [
                    {"system": "npm", "name": "tiny-helper", "version": "1.0.0", "depth": 1},
                ],
            },
            {
                "root": {"system": "npm", "name": "app-b", "version": "2.0.0"},
                "graph_source": "depsdev_graph",
                "nodes": [
                    {"system": "npm", "name": "tiny-helper", "version": "1.1.0", "depth": 2},
                ],
            },
        ],
        "version_repos": {
            "npm:tiny-helper@1.0.0": "github.com/solo/tiny-helper",
            "npm:tiny-helper@1.1.0": "github.com/solo/tiny-helper",
        },
        "scorecards": {
            "github.com/solo/tiny-helper": {
                "status": "ok",
                "case_recovered": False,
                "score": 3.8,
                "checks": {
                    "Code-Review": 0,
                    "Contributors": 1,
                    "Token-Permissions": 0,
                    "Pinned-Dependencies": 0,
                    "Security-Policy": 0,
                },
            }
        },
        "osv": {"npm:tiny-helper@1.0.0": [], "npm:tiny-helper@1.1.0": []},
    }
    summary = fr.analyze_fair_reporting(snap, anonymize_repos=True)
    assert summary["low_scorecard_repos"] == 1
    assert summary["low_scorecard_zero_osv"] == 1
    assert summary["low_scorecard_code_review_zero"] == 1
    assert summary["low_scorecard_one_pr_dominant"] == 1
    assert summary["version_split_shared_packages"] == 1
    row = summary["top_support_leverage"][0]
    assert row["repo"] == "repo-001"
    assert row["support_leverage"] == 6  # 2 roots * 3 one-PR gaps


def test_cargo_lock_to_cyclonedx_roundtrip() -> None:
    lock_text = (
        'version = 3\n\n'
        '[[package]]\nname = "demo"\nversion = "1.0.0"\ndependencies = ["mid"]\n\n'
        '[[package]]\nname = "mid"\nversion = "0.2.0"\ndependencies = ["leaf 0.1.0"]\n\n'
        '[[package]]\nname = "leaf"\nversion = "0.1.0"\n'
    )
    sbom = fr.cargo_lock_to_cyclonedx_sbom(lock_text, "demo", "1.0.0")
    assert sbom["specVersion"] == "1.6"
    assert sbom["metadata"]["component"]["purl"] == "pkg:cargo/demo@1.0.0"
    ingested = fr.ingest_cyclonedx_sbom(sbom)
    assert [(n["bom_ref"], n["depth"]) for n in ingested["nodes"]] == [
        ("pkg:cargo/demo@1.0.0", 0),
        ("pkg:cargo/mid@0.2.0", 1),
        ("pkg:cargo/leaf@0.1.0", 2),
    ]


def test_offline_snapshot_replay_is_deterministic() -> None:
    snap_path = Path(__file__).resolve().parent / "data" / "snapshot_2026_12_11.json"
    if not snap_path.exists():
        return
    snap = json.loads(snap_path.read_text(encoding="utf-8"))
    s1 = fr.analyze_fair_reporting(snap)
    s2 = fr.analyze_fair_reporting(snap)
    assert s1 == s2
    assert s1["roots_total"] == 24
    assert s1["graph_sources"].get("unavailable", 0) == 0
    assert s1["case_recovered_repos"] >= 2
