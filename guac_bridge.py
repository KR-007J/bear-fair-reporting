"""GUAC v1.1.0 CycloneDX 1.6 bridge and Scorecard drift reconciliation for BEAR."""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from urllib.parse import quote

GUAC_SCORECARD_QUERY = """
query BearInheritedRisk($purl: String!) {
  packages(pkgSpec: {purl: $purl}) {
    namespaces {
      names {
        versions {
          hasSourceAt {
            source {
              name
              scorecards {
                scorecard {
                  score
                  timeScanned
                }
              }
            }
          }
          certifyVuln {
            vulnerability {
              vulnerabilityIDs {
                vulnerabilityID
              }
            }
          }
        }
      }
    }
  }
}
""".strip()

_PURL_TYPE_MAP = {
    "cargo": "cargo",
    "pypi": "pypi",
    "npm": "npm",
    "go": "golang",
    "golang": "golang",
    "maven": "maven",
}


def normalize_vcs_url(url: str) -> str:
    """Normalize git://, git+https://, git+ssh://, and bare host/owner/repo URLs for GUAC."""
    raw = url.strip()
    if not raw:
        return ""
    if raw.startswith("git+ssh://git@"):
        raw = "https://" + raw.removeprefix("git+ssh://git@")
    elif raw.startswith("git+https://"):
        raw = raw.removeprefix("git+")
    elif raw.startswith("git://"):
        raw = "https://" + raw.removeprefix("git://")
    elif raw.startswith("ssh://git@"):
        raw = "https://" + raw.removeprefix("ssh://git@")
    elif "://" not in raw and "/" in raw:
        raw = "https://" + raw

    raw = re.sub(r"^https?://([^/:]+):", r"https://\1/", raw)
    raw = raw.removesuffix(".git")
    return raw.rstrip("/")


def make_purl(system: str, name: str, version: str) -> str:
    """Build a canonical Package URL for CycloneDX 1.6 and GUAC."""
    ptype = _PURL_TYPE_MAP.get(system.lower(), system.lower())
    if ptype == "npm" and name.startswith("@") and "/" in name:
        ns, pkg = name.split("/", 1)
        return f"pkg:npm/{quote(ns, safe='')}/{quote(pkg, safe='')}@{quote(version, safe='')}"
    if ptype == "maven" and ":" in name:
        group, artifact = name.split(":", 1)
        return f"pkg:maven/{quote(group, safe='')}/{quote(artifact, safe='')}@{quote(version, safe='')}"
    return f"pkg:{ptype}/{quote(name, safe='')}@{quote(version, safe='')}"


def snapshot_graph_to_guac_cdx16(graph: dict, version_repos: dict[str, str]) -> dict:
    """Convert one snapshot graph entry into a GUAC v1.1.0-compatible CycloneDX 1.6 SBOM."""
    root = graph["root"]
    root_purl = make_purl(root["system"], root["name"], root["version"])
    root_key = f"{root['system']}:{root['name']}@{root['version']}"

    seen: dict[str, dict] = {}
    for node in graph.get("nodes", []):
        sys_name = node["system"]
        name = node["name"]
        version = node["version"]
        purl = make_purl(sys_name, name, version)
        if purl in seen:
            continue
        comp: dict = {
            "type": "library",
            "bom-ref": purl,
            "name": name,
            "version": version,
            "purl": purl,
        }
        vkey = f"{sys_name}:{name}@{version}"
        repo_url = version_repos.get(vkey)
        if repo_url:
            norm_url = normalize_vcs_url(repo_url)
            if norm_url:
                comp["externalReferences"] = [{"type": "vcs", "url": norm_url}]
        seen[purl] = comp

    if root_purl not in seen:
        comp = {
            "type": "library",
            "bom-ref": root_purl,
            "name": root["name"],
            "version": root["version"],
            "purl": root_purl,
        }
        if root_key in version_repos:
            norm_url = normalize_vcs_url(version_repos[root_key])
            if norm_url:
                comp["externalReferences"] = [{"type": "vcs", "url": norm_url}]
        seen[root_purl] = comp

    dep_purls = sorted(p for p in seen if p != root_purl)
    components = [seen[p] for p in sorted(seen)]
    dependencies = [{"ref": root_purl, "dependsOn": dep_purls}]
    for p in dep_purls:
        dependencies.append({"ref": p, "dependsOn": []})

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "component": {
                "type": "application",
                "bom-ref": root_purl,
                "name": root["name"],
                "version": root["version"],
                "purl": root_purl,
            }
        },
        "components": components,
        "dependencies": dependencies,
    }


def export_snapshot_guac_sboms(snapshot_path: Path, out_dir: Path) -> list[Path]:
    """Export GUAC v1.1.0-compatible CycloneDX 1.6 SBOMs for all roots in a snapshot."""
    data = json.loads(snapshot_path.read_text(encoding="utf-8"))
    version_repos: dict[str, str] = data.get("version_repos", {})
    out_dir.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []

    for graph in data.get("graphs", []):
        root = graph["root"]
        safe_name = re.sub(r"[^A-Za-z0-9._-]+", "_", f"{root['system']}_{root['name']}_{root['version']}")
        dest = out_dir / f"{safe_name}.cdx16.json"
        sbom = snapshot_graph_to_guac_cdx16(graph, version_repos)
        dest.write_text(json.dumps(sbom, indent=2) + "\n", encoding="utf-8")
        written.append(dest)
    return written


def reconcile_scorecard_drift(
    guac_records: list[dict],
    direct_scorecards: dict[str, dict],
    threshold: float = 5.0,
) -> dict:
    """Compare GUAC-cached deps.dev Scorecard scores against direct Scorecard API results."""
    compared = 0
    stale_count = 0
    deltas: list[float] = []
    threshold_flips: list[dict] = []

    for rec in guac_records:
        repo = rec["repo"]
        direct = direct_scorecards.get(repo)
        if not direct or rec.get("score") is None or direct.get("score") is None:
            continue
        compared += 1
        g_score = float(rec["score"])
        d_score = float(direct["score"])
        deltas.append(round(d_score - g_score, 4))
        if rec.get("date") != direct.get("date"):
            stale_count += 1
        g_low = g_score < threshold
        d_low = d_score < threshold
        if g_low != d_low:
            threshold_flips.append(
                {
                    "repo": repo,
                    "guac_score": g_score,
                    "direct_score": d_score,
                    "guac_date": rec.get("date"),
                    "direct_date": direct.get("date"),
                }
            )

    mean_delta = round(sum(deltas) / len(deltas), 4) if deltas else 0.0
    return {
        "compared": compared,
        "stale_count": stale_count,
        "mean_score_delta": mean_delta,
        "threshold_flips": threshold_flips,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="guac_bridge")
    sub = parser.add_subparsers(dest="cmd", required=True)
    exp = sub.add_parser("export", help="Export GUAC-compatible CycloneDX 1.6 SBOMs")
    exp.add_argument("snapshot", type=Path)
    exp.add_argument("out_dir", type=Path)

    args = parser.parse_args(argv)
    if args.cmd == "export":
        paths = export_snapshot_guac_sboms(args.snapshot, args.out_dir)
        print(f"Exported {len(paths)} CycloneDX 1.6 SBOMs to {args.out_dir}")
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
