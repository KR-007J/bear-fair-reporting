# SPDX-License-Identifier: Apache-2.0
"""BEAR Fair-Reporting & Post-Dec-14 Supply Chain Risk Analyzer.

Addresses OpenSSF BEAR Open Design Question #5 (non-shaming support triage)
alongside:
- Order-independent CycloneDX SBOM ingestion (wg-bear#56 / guac#3361)
- Resilient caching that never freezes transient 429/5xx errors (wg-bear#71)
- Case-preserving Scorecard lookup via deps.dev GetProject
- Post-Dec-14 deps.dev :dependencies 404 fallback to PyPI runtime metadata
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import tempfile
import time
import tomllib
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter, defaultdict, deque
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any

USER_AGENT = "ossf-bear-fair-reporting/0.1"

ONE_PR_AUTOMATABLE = frozenset({
    "Token-Permissions",
    "Pinned-Dependencies",
    "Security-Policy",
    "Dependency-Update-Tool",
    "Binary-Artifacts",
    "Dangerous-Workflow",
})

STRUCTURAL_GOVERNANCE = frozenset({
    "Code-Review",
    "Contributors",
    "Branch-Protection",
    "CII-Best-Practices",
})

ACTIVE_EXPOSURE = frozenset({
    "Maintained",
    "Signed-Releases",
    "Packaging",
    "Vulnerabilities",
})

OSV_ECOSYSTEM = {
    "pypi": "PyPI",
    "npm": "npm",
    "cargo": "crates.io",
}

DEFAULT_ROOTS: list[tuple[str, str, str]] = [
    # 8 PyPI (includes post-cutoff fastapi@0.165.2 to test 404 runtime fallback)
    ("pypi", "fastapi", "0.165.2"),
    ("pypi", "requests", "2.32.3"),
    ("pypi", "flask", "3.1.0"),
    ("pypi", "pydantic", "2.10.3"),
    ("pypi", "httpx", "0.28.1"),
    ("pypi", "click", "8.1.7"),
    ("pypi", "rich", "13.9.4"),
    ("pypi", "cryptography", "44.0.0"),
    # 8 npm
    ("npm", "express", "5.0.1"),
    ("npm", "axios", "1.7.9"),
    ("npm", "fastify", "5.2.0"),
    ("npm", "mocha", "11.0.1"),
    ("npm", "eslint", "9.17.0"),
    ("npm", "chalk", "5.4.1"),
    ("npm", "commander", "13.0.0"),
    ("npm", "zod", "3.24.1"),
    # 8 crates.io
    ("cargo", "serde", "1.0.217"),
    ("cargo", "tokio", "1.43.0"),
    ("cargo", "reqwest", "0.12.12"),
    ("cargo", "clap", "4.5.26"),
    ("cargo", "axum", "0.8.1"),
    ("cargo", "tracing", "0.1.41"),
    ("cargo", "rand", "0.8.5"),
    ("cargo", "regex", "1.11.1"),
]

_PEP508_RE = re.compile(r"^\s*([A-Za-z0-9._-]+)")
_PIN_VER_RE = re.compile(r"==\s*([A-Za-z0-9._+-]+)")


def ingest_cyclonedx_sbom(sbom: dict[str, Any]) -> dict[str, Any]:
    """Ingest CycloneDX SBOM independently of dependencies[] ordering."""
    meta_comp = (sbom.get("metadata") or {}).get("component") or {}
    root_ref = meta_comp.get("bom-ref") or meta_comp.get("purl") or meta_comp.get("name")
    if not root_ref:
        raise ValueError("CycloneDX SBOM missing metadata.component")

    ref_to_pkg: dict[str, dict[str, Any]] = {}
    if meta_comp.get("purl") or meta_comp.get("name"):
        ref_to_pkg[root_ref] = {
            "bom_ref": root_ref,
            "purl": meta_comp.get("purl") or f"pkg:generic/{meta_comp.get('name')}@{meta_comp.get('version', '')}",
            "name": meta_comp.get("name"),
            "version": meta_comp.get("version"),
        }
    for comp in sbom.get("components") or []:
        ref = comp.get("bom-ref") or comp.get("purl") or comp.get("name")
        if ref:
            ref_to_pkg[ref] = {
                "bom_ref": ref,
                "purl": comp.get("purl") or f"pkg:generic/{comp.get('name')}@{comp.get('version', '')}",
                "name": comp.get("name"),
                "version": comp.get("version"),
            }

    adj: dict[str, list[str]] = defaultdict(list)
    for entry in sbom.get("dependencies") or []:
        src = entry.get("ref")
        if src:
            adj[src].extend(entry.get("dependsOn") or [])

    depths: dict[str, int] = {root_ref: 0}
    edges: list[dict[str, Any]] = []
    queue: deque[str] = deque([root_ref])
    while queue:
        cur = queue.popleft()
        cur_depth = depths[cur]
        for child in adj.get(cur, []):
            relation = "DIRECT" if cur_depth == 0 else "INDIRECT"
            edges.append({"from": cur, "to": child, "relation": relation})
            if child not in depths:
                depths[child] = cur_depth + 1
                queue.append(child)

    nodes = []
    for ref, depth in sorted(depths.items(), key=lambda kv: (kv[1], kv[0])):
        info = ref_to_pkg.get(ref, {"bom_ref": ref, "purl": ref})
        nodes.append({**info, "depth": depth})

    return {"root": root_ref, "nodes": nodes, "edges": edges}


class ResilientHTTPClient:
    """HTTP client that caches deterministic 200/404s and never freezes 429/5xx."""

    def __init__(self, cache_dir: Path | None = None, timeout: float = 15.0) -> None:
        self.cache_dir = cache_dir
        self.timeout = timeout
        if self.cache_dir is not None:
            self.cache_dir.mkdir(parents=True, exist_ok=True)

    def _cache_file(self, key: str) -> Path | None:
        if self.cache_dir is None:
            return None
        digest = hashlib.sha256(key.encode("utf-8")).hexdigest()
        return self.cache_dir / f"{digest}.json"

    def get_json(self, url: str) -> tuple[int, dict[str, Any] | None]:
        cpath = self._cache_file(f"GET:{url}")
        if cpath is not None and cpath.exists():
            cached = json.loads(cpath.read_text(encoding="utf-8"))
            if cached.get("status") in (200, 404):
                return cached["status"], cached.get("body")

        for attempt in range(3):
            req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    body = json.loads(resp.read().decode("utf-8"))
                    if cpath is not None:
                        cpath.write_text(json.dumps({"status": 200, "body": body}), encoding="utf-8")
                    return 200, body
            except urllib.error.HTTPError as exc:
                if exc.code == 404:
                    if cpath is not None:
                        cpath.write_text(json.dumps({"status": 404, "body": None}), encoding="utf-8")
                    return 404, None
                if exc.code in (429, 500, 502, 503, 504) and attempt < 2:
                    time.sleep(0.6 * (attempt + 1))
                    continue
                return exc.code, None
            except (urllib.error.URLError, TimeoutError, json.JSONDecodeError):
                if attempt < 2:
                    time.sleep(0.5 * (attempt + 1))
                    continue
                return 0, None
        return 0, None

    def post_json(self, url: str, payload: dict[str, Any]) -> tuple[int, dict[str, Any] | None]:
        raw = json.dumps(payload, sort_keys=True).encode("utf-8")
        cpath = self._cache_file(f"POST:{url}:{hashlib.sha256(raw).hexdigest()}")
        if cpath is not None and cpath.exists():
            cached = json.loads(cpath.read_text(encoding="utf-8"))
            if cached.get("status") == 200:
                return 200, cached.get("body")

        for attempt in range(3):
            req = urllib.request.Request(
                url,
                data=raw,
                method="POST",
                headers={"User-Agent": USER_AGENT, "Content-Type": "application/json"},
            )
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    body = json.loads(resp.read().decode("utf-8"))
                    if cpath is not None:
                        cpath.write_text(json.dumps({"status": 200, "body": body}), encoding="utf-8")
                    return 200, body
            except urllib.error.HTTPError as exc:
                if exc.code in (429, 500, 502, 503, 504) and attempt < 2:
                    time.sleep(0.6 * (attempt + 1))
                    continue
                return exc.code, None
            except (urllib.error.URLError, TimeoutError, json.JSONDecodeError):
                if attempt < 2:
                    time.sleep(0.5 * (attempt + 1))
                    continue
                return 0, None
        return 0, None


def _depsdev_version_url(system: str, name: str, version: str, suffix: str = "") -> str:
    sys_enc = urllib.parse.quote(system.upper(), safe="")
    pkg_enc = urllib.parse.quote(name, safe="")
    ver_enc = urllib.parse.quote(version, safe="")
    return f"https://api.deps.dev/v3/systems/{sys_enc}/packages/{pkg_enc}/versions/{ver_enc}{suffix}"


def _parse_pypi_runtime_requires(requires_dist: list[str] | None) -> list[tuple[str, str | None]]:
    """Extract runtime-only PyPI requirements (filtering out extra == markers)."""
    deps: list[tuple[str, str | None]] = []
    seen: set[str] = set()
    for spec in requires_dist or []:
        if ";" in spec:
            req_part, marker = spec.split(";", 1)
            if "extra" in marker:
                continue
        else:
            req_part = spec
        m = _PEP508_RE.match(req_part)
        if not m:
            continue
        pkg = m.group(1)
        norm = pkg.lower().replace("_", "-")
        if norm in seen:
            continue
        seen.add(norm)
        vm = _PIN_VER_RE.search(req_part)
        deps.append((pkg, vm.group(1) if vm else None))
    return deps


def _resolve_pypi_fallback(
    client: ResilientHTTPClient,
    name: str,
    version: str,
    max_depth: int = 2,
) -> tuple[str, list[dict[str, Any]]]:
    """Fallback when deps.dev :dependencies returns 404 on newer PyPI releases."""
    root_url = f"https://pypi.org/pypi/{urllib.parse.quote(name)}/{urllib.parse.quote(version)}/json"
    code, body = client.get_json(root_url)
    if code != 200 or not body:
        return "unavailable", []

    nodes: list[dict[str, Any]] = [
        {"system": "pypi", "name": name, "version": version, "depth": 0, "relation": "SELF"}
    ]
    seen: set[tuple[str, str]] = {(name.lower(), version)}
    queue: deque[tuple[str, str, int, dict[str, Any]]] = deque([(name, version, 0, body)])

    while queue:
        _, _, depth, pkg_json = queue.popleft()
        if depth >= max_depth:
            continue
        reqs = _parse_pypi_runtime_requires((pkg_json.get("info") or {}).get("requires_dist"))
        for dep_name, pinned_ver in reqs:
            dep_ver = pinned_ver
            dep_json = None
            if dep_ver:
                c, dep_json = client.get_json(
                    f"https://pypi.org/pypi/{urllib.parse.quote(dep_name)}/{urllib.parse.quote(dep_ver)}/json"
                )
                if c != 200:
                    dep_json = None
            if dep_json is None:
                c, dep_json = client.get_json(f"https://pypi.org/pypi/{urllib.parse.quote(dep_name)}/json")
                if c == 200 and dep_json:
                    dep_ver = (dep_json.get("info") or {}).get("version") or ""
            if not dep_ver:
                continue
            key = (dep_name.lower(), dep_ver)
            if key in seen:
                continue
            seen.add(key)
            nodes.append({
                "system": "pypi",
                "name": dep_name,
                "version": dep_ver,
                "depth": depth + 1,
                "relation": "DIRECT" if depth == 0 else "INDIRECT",
            })
            if dep_json is not None and depth + 1 < max_depth:
                queue.append((dep_name, dep_ver, depth + 1, dep_json))

    return "pypi_runtime_fallback", nodes


def cargo_lock_to_cyclonedx_sbom(
    lock_text: str,
    root_name: str,
    root_version: str,
) -> dict[str, Any]:
    """Convert Cargo.lock into a root-first CycloneDX 1.6 SBOM."""
    parsed = tomllib.loads(lock_text)
    packages = parsed.get("package") or []

    by_key: dict[tuple[str, str], dict[str, Any]] = {}
    by_name: dict[str, list[tuple[str, str]]] = defaultdict(list)
    for pkg in packages:
        pname = pkg.get("name")
        pver = pkg.get("version")
        if isinstance(pname, str) and isinstance(pver, str):
            key = (pname, pver)
            by_key[key] = pkg
            by_name[pname].append(key)

    root_key = (root_name, root_version)
    if root_key not in by_key and by_name.get(root_name):
        root_key = by_name[root_name][0]
    if root_key not in by_key:
        raise ValueError(f"Root crate {root_name}@{root_version} not found in Cargo.lock")

    def _ref(key: tuple[str, str]) -> str:
        return f"pkg:cargo/{key[0]}@{key[1]}"

    def _resolve_dep(spec: str) -> tuple[str, str] | None:
        parts = spec.split()
        dname = parts[0]
        if len(parts) >= 2 and (dname, parts[1]) in by_key:
            return (dname, parts[1])
        cands = by_name.get(dname) or []
        return cands[0] if cands else None

    depths: dict[tuple[str, str], int] = {root_key: 0}
    queue: deque[tuple[str, str]] = deque([root_key])
    dep_entries: list[dict[str, Any]] = []
    while queue:
        cur = queue.popleft()
        cur_pkg = by_key[cur]
        children: list[str] = []
        for raw_dep in cur_pkg.get("dependencies") or []:
            child = _resolve_dep(str(raw_dep))
            if child is None:
                continue
            children.append(_ref(child))
            if child not in depths:
                depths[child] = depths[cur] + 1
                queue.append(child)
        dep_entries.append({"ref": _ref(cur), "dependsOn": sorted(set(children))})

    components = [
        {
            "bom-ref": _ref(k),
            "type": "library",
            "name": k[0],
            "version": k[1],
            "purl": _ref(k),
        }
        for k, d in sorted(depths.items(), key=lambda kv: (kv[1], kv[0]))
        if d > 0
    ]

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "component": {
                "bom-ref": _ref(root_key),
                "type": "library",
                "name": root_key[0],
                "version": root_key[1],
                "purl": _ref(root_key),
            }
        },
        "components": components,
        "dependencies": dep_entries,
    }


def _resolve_cargo_fallback(
    name: str,
    version: str,
    sbom_dir: Path | None = None,
) -> tuple[str, list[dict[str, Any]]]:
    """Generate Cargo.lock -> CycloneDX 1.6 SBOM when deps.dev :dependencies returns 404."""
    with tempfile.TemporaryDirectory() as td:
        work = Path(td)
        (work / "src").mkdir()
        (work / "src" / "lib.rs").write_text("", encoding="utf-8")
        (work / "Cargo.toml").write_text(
            '[package]\nname = "bear-probe"\nversion = "0.1.0"\nedition = "2021"\nresolver = "2"\n\n'
            f'[dependencies]\n{name} = "={version}"\n',
            encoding="utf-8",
        )
        res = subprocess.run(
            ["cargo", "generate-lockfile"],
            cwd=str(work),
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        lock_file = work / "Cargo.lock"
        if res.returncode != 0 or not lock_file.is_file():
            return "unavailable", []

        sbom = cargo_lock_to_cyclonedx_sbom(lock_file.read_text(encoding="utf-8"), name, version)
        if sbom_dir is not None:
            sbom_dir.mkdir(parents=True, exist_ok=True)
            (sbom_dir / f"cargo_{name}_{version}.cdx.json").write_text(
                json.dumps(sbom, indent=2), encoding="utf-8"
            )

        ingested = ingest_cyclonedx_sbom(sbom)
        nodes = [
            {
                "system": "cargo",
                "name": n["name"],
                "version": n["version"],
                "depth": n["depth"],
                "relation": "SELF" if n["depth"] == 0 else ("DIRECT" if n["depth"] == 1 else "INDIRECT"),
            }
            for n in ingested["nodes"]
        ]
        return "cargo_lockfile_sbom", nodes


def resolve_root_graph(
    client: ResilientHTTPClient,
    system: str,
    name: str,
    version: str,
    *,
    sbom_dir: Path | None = None,
) -> dict[str, Any]:
    """Resolve dependency graph via deps.dev :dependencies with PyPI/Cargo fallbacks."""
    url = _depsdev_version_url(system, name, version, ":dependencies")
    code, body = client.get_json(url)
    if code == 200 and body and body.get("nodes"):
        raw_nodes = body["nodes"]
        adj: dict[int, list[int]] = defaultdict(list)
        for edge in body.get("edges") or []:
            adj[edge["fromNode"]].append(edge["toNode"])

        depths: dict[int, int] = {0: 0}
        q: deque[int] = deque([0])
        while q:
            cur = q.popleft()
            for nxt in adj.get(cur, []):
                if nxt not in depths:
                    depths[nxt] = depths[cur] + 1
                    q.append(nxt)

        nodes: list[dict[str, Any]] = []
        for idx, node in enumerate(raw_nodes):
            if idx not in depths:
                continue
            vk = node.get("versionKey") or {}
            d = depths[idx]
            nodes.append({
                "system": str(vk.get("system", system)).lower(),
                "name": str(vk.get("name", "")),
                "version": str(vk.get("version", "")),
                "depth": d,
                "relation": "SELF" if d == 0 else ("DIRECT" if d == 1 else "INDIRECT"),
            })
        return {
            "root": {"system": system.lower(), "name": name, "version": version},
            "graph_status": "ok",
            "graph_source": "depsdev_graph",
            "nodes": nodes,
        }

    if system.lower() == "pypi":
        status, fb_nodes = _resolve_pypi_fallback(client, name, version)
        return {
            "root": {"system": system.lower(), "name": name, "version": version},
            "graph_status": "ok" if status != "unavailable" else "unavailable",
            "graph_source": status,
            "nodes": fb_nodes,
        }

    if system.lower() == "cargo":
        status, fb_nodes = _resolve_cargo_fallback(name, version, sbom_dir=sbom_dir)
        return {
            "root": {"system": system.lower(), "name": name, "version": version},
            "graph_status": "ok" if status != "unavailable" else "unavailable",
            "graph_source": status,
            "nodes": fb_nodes,
        }

    return {
        "root": {"system": system.lower(), "name": name, "version": version},
        "graph_status": "unavailable",
        "graph_source": "unavailable",
        "nodes": [],
    }


def _extract_github_repo(links: list[dict[str, Any]] | None) -> str | None:
    for link in links or []:
        if link.get("label") == "SOURCE_REPO":
            url = str(link.get("url") or "")
            m = re.search(r"github\.com/([^/]+/[^/]+?)(?:\.git)?/?$", url, re.IGNORECASE)
            if m:
                return f"github.com/{m.group(1)}"
    return None


def fetch_scorecard_with_case_recovery(
    client: ResilientHTTPClient,
    repo_key: str,
) -> dict[str, Any]:
    """Query Scorecard API, recovering canonical GitHub casing via deps.dev on 404."""
    sc_url = f"https://api.securityscorecards.dev/projects/{repo_key}"
    code, body = client.get_json(sc_url)
    case_recovered = False
    resolved_repo = repo_key

    if code == 404:
        proj_enc = urllib.parse.quote(repo_key.lower(), safe="")
        pcode, pbody = client.get_json(f"https://api.deps.dev/v3/projects/{proj_enc}")
        if pcode == 200 and pbody:
            canon = ((pbody.get("scorecard") or {}).get("repository") or {}).get("name")
            if isinstance(canon, str) and canon and canon != repo_key:
                rc, rbody = client.get_json(f"https://api.securityscorecards.dev/projects/{canon}")
                if rc == 200 and rbody:
                    code, body = rc, rbody
                    resolved_repo = canon
                    case_recovered = True

    if code != 200 or not body:
        return {
            "repo": repo_key,
            "resolved_repo": resolved_repo,
            "status": "not_found" if code == 404 else "error",
            "case_recovered": False,
            "score": None,
            "checks": {},
            "unknown_checks": [],
        }

    checks: dict[str, int] = {}
    unknown_checks: list[str] = []
    for chk in body.get("checks") or []:
        cname = chk.get("name")
        cscore = chk.get("score")
        if not isinstance(cname, str) or not isinstance(cscore, int):
            continue
        if cscore < 0:
            unknown_checks.append(cname)
        else:
            checks[cname] = cscore

    return {
        "repo": repo_key,
        "resolved_repo": resolved_repo,
        "status": "ok",
        "case_recovered": case_recovered,
        "score": body.get("score"),
        "checks": checks,
        "unknown_checks": sorted(unknown_checks),
    }


def collect_corpus(
    roots: list[tuple[str, str, str]],
    cache_dir: Path | None = None,
    sbom_dir: Path | None = None,
    max_workers: int = 4,
) -> dict[str, Any]:
    """Collect live dependency graphs, SOURCE_REPO mappings, Scorecards, and OSVs."""
    client = ResilientHTTPClient(cache_dir=cache_dir)

    graphs: list[dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        futs = {
            pool.submit(resolve_root_graph, client, s, n, v, sbom_dir=sbom_dir): (s, n, v)
            for s, n, v in roots
        }
        for fut in as_completed(futs):
            graphs.append(fut.result())
    graphs.sort(key=lambda g: (g["root"]["system"], g["root"]["name"], g["root"]["version"]))

    unique_versions: set[tuple[str, str, str]] = set()
    for g in graphs:
        r = g["root"]
        unique_versions.add((r["system"], r["name"], r["version"]))
        for n in g["nodes"]:
            unique_versions.add((n["system"], n["name"], n["version"]))

    version_repos: dict[str, str | None] = {}
    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        vfuts = {
            pool.submit(client.get_json, _depsdev_version_url(s, n, v)): (s, n, v)
            for s, n, v in sorted(unique_versions)
        }
        for fut in as_completed(vfuts):
            s, n, v = vfuts[fut]
            code, body = fut.result()
            key = f"{s}:{n}@{v}"
            version_repos[key] = _extract_github_repo((body or {}).get("links")) if code == 200 else None

    unique_repos = sorted({r for r in version_repos.values() if r})
    scorecards: dict[str, dict[str, Any]] = {}
    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        sfuts = {pool.submit(fetch_scorecard_with_case_recovery, client, r): r for r in unique_repos}
        for fut in as_completed(sfuts):
            repo = sfuts[fut]
            scorecards[repo] = fut.result()

    osv_map: dict[str, list[str]] = {}
    ver_list = sorted(unique_versions)
    for idx in range(0, len(ver_list), 100):
        batch = ver_list[idx : idx + 100]
        queries = [
            {"package": {"ecosystem": OSV_ECOSYSTEM.get(s, s), "name": n}, "version": v}
            for s, n, v in batch
        ]
        code, body = client.post_json("https://api.osv.dev/v1/querybatch", {"queries": queries})
        results = (body or {}).get("results") or [] if code == 200 else []
        for (s, n, v), res in zip(batch, results):
            osv_map[f"{s}:{n}@{v}"] = [vul["id"] for vul in (res.get("vulns") or []) if "id" in vul]

    return {
        "collected_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "roots": [{"system": s, "name": n, "version": v} for s, n, v in roots],
        "graphs": graphs,
        "version_repos": version_repos,
        "scorecards": scorecards,
        "osv": osv_map,
    }


def analyze_fair_reporting(
    snapshot: dict[str, Any],
    *,
    weak_threshold: float = 5.0,
    anonymize_repos: bool = False,
) -> dict[str, Any]:
    """Compute non-shaming support triage & coverage metrics from a snapshot."""
    version_repos = snapshot.get("version_repos") or {}
    scorecards = snapshot.get("scorecards") or {}
    osv_map = snapshot.get("osv") or {}
    graphs = snapshot.get("graphs") or []

    graph_sources: Counter[str] = Counter()
    repo_to_roots: dict[str, set[str]] = defaultdict(set)
    repo_to_versions: dict[str, set[str]] = defaultdict(set)
    pkg_to_versions: dict[tuple[str, str], set[str]] = defaultdict(set)
    pkg_to_roots: dict[tuple[str, str], set[str]] = defaultdict(set)
    transitive_versions: set[str] = set()

    for g in graphs:
        graph_sources[g.get("graph_source", "unavailable")] += 1
        r = g["root"]
        root_id = f"{r['system']}:{r['name']}@{r['version']}"
        for node in g.get("nodes") or []:
            if node.get("depth", 0) < 1:
                continue
            vkey = f"{node['system']}:{node['name']}@{node['version']}"
            transitive_versions.add(vkey)
            pkg_to_versions[(node["system"], node["name"].lower())].add(node["version"])
            pkg_to_roots[(node["system"], node["name"].lower())].add(root_id)
            repo = version_repos.get(vkey)
            if repo:
                repo_to_roots[repo].add(root_id)
                repo_to_versions[repo].add(vkey)

    repo_alias: dict[str, str] = {}
    if anonymize_repos:
        for i, repo in enumerate(sorted(repo_to_roots), start=1):
            repo_alias[repo] = f"repo-{i:03d}"

    def _label(repo: str) -> str:
        return repo_alias.get(repo, repo)

    low_sc_repos = 0
    low_sc_zero_osv = 0
    low_sc_code_review_zero = 0
    low_sc_code_review_low = 0
    low_sc_one_pr_dominant = 0
    case_recovered_repos = 0
    leverage_rows: list[dict[str, Any]] = []

    for repo, roots_set in sorted(repo_to_roots.items()):
        sc = scorecards.get(repo) or {}
        if sc.get("case_recovered"):
            case_recovered_repos += 1
        if sc.get("status") != "ok" or sc.get("score") is None:
            continue

        score = float(sc["score"])
        checks = sc.get("checks") or {}
        osv_hits = sorted({vid for vk in repo_to_versions[repo] for vid in (osv_map.get(vk) or [])})

        one_pr_gaps = sorted(c for c in ONE_PR_AUTOMATABLE if c in checks and checks[c] < 5)
        struct_gaps = sorted(c for c in STRUCTURAL_GOVERNANCE if c in checks and checks[c] < 5)
        solo_sig = checks.get("Code-Review", 10) == 0 and checks.get("Contributors", 10) <= 3

        if score < weak_threshold:
            low_sc_repos += 1
            if not osv_hits:
                low_sc_zero_osv += 1
            if checks.get("Code-Review") == 0:
                low_sc_code_review_zero += 1
            if checks.get("Code-Review", 10) < 5:
                low_sc_code_review_low += 1
            if len(one_pr_gaps) > len(struct_gaps):
                low_sc_one_pr_dominant += 1

        if one_pr_gaps or osv_hits:
            if osv_hits:
                support_category = "active_exposure"
            elif solo_sig and len(one_pr_gaps) < 2:
                support_category = "structural_governance"
            else:
                support_category = "one_pr_automatable"

            leverage_rows.append({
                "repo": _label(repo),
                "score": score,
                "downstream_roots": len(roots_set),
                "one_pr_gaps": one_pr_gaps,
                "structural_gaps": struct_gaps,
                "osv_count": len(osv_hits),
                "support_category": support_category,
                "support_leverage": len(roots_set) * len(one_pr_gaps),
            })

    leverage_rows.sort(
        key=lambda row: (-row["support_leverage"], -row["downstream_roots"], row["repo"])
    )

    version_split_shared = sum(
        1 for p, vers in pkg_to_versions.items() if len(pkg_to_roots[p]) >= 2 and len(vers) >= 2
    )
    shared_pkgs = sum(1 for p, rs in pkg_to_roots.items() if len(rs) >= 2)

    return {
        "roots_total": len(graphs),
        "graph_sources": dict(sorted(graph_sources.items())),
        "unique_transitive_versions": len(transitive_versions),
        "shared_packages": shared_pkgs,
        "version_split_shared_packages": version_split_shared,
        "unique_mapped_repos": len(repo_to_roots),
        "case_recovered_repos": case_recovered_repos,
        "low_scorecard_repos": low_sc_repos,
        "low_scorecard_zero_osv": low_sc_zero_osv,
        "low_scorecard_code_review_zero": low_sc_code_review_zero,
        "low_scorecard_code_review_low": low_sc_code_review_low,
        "low_scorecard_one_pr_dominant": low_sc_one_pr_dominant,
        "top_support_leverage": leverage_rows[:12],
    }


def render_markdown_report(summary: dict[str, Any]) -> str:
    lines = [
        "# BEAR Fair Reporting & Coverage Study",
        "",
        f"- Roots analyzed: {summary['roots_total']} (`{summary['graph_sources']}`)",
        f"- Unique transitive dependency versions: {summary['unique_transitive_versions']}",
        f"- Shared packages (>=2 roots): {summary['shared_packages']} ({summary['version_split_shared_packages']} across multiple versions)",
        f"- Unique mapped GitHub repos: {summary['unique_mapped_repos']} ({summary['case_recovered_repos']} recovered via case-sensitive Scorecard lookup)",
        "",
        "## Why Raw Low-Scorecard Rankings Shame Solo Maintainers (< 5.0)",
        "",
        f"- Transitive repos with Scorecard < 5.0: **{summary['low_scorecard_repos']}**",
        f"- With **0** exact-version OSV advisories: **{summary['low_scorecard_zero_osv']}**",
        f"- With `Code-Review = 0` (direct-push / solo workflow): **{summary['low_scorecard_code_review_zero']}** (`< 5`: **{summary['low_scorecard_code_review_low']}**)",
        f"- Dominated by 1-PR automatable workflow/policy gaps: **{summary['low_scorecard_one_pr_dominant']}**",
        "",
        "## Top Shared Support Leverage (Community PR / Funding Targets)",
        "",
        "| Repository | Score | Roots | 1-PR Gaps | Structural Gaps | OSVs | Category | Leverage |",
        "|---|---:|---:|---:|---:|---:|---|---:|",
    ]
    for row in summary["top_support_leverage"]:
        lines.append(
            f"| `{row['repo']}` | {row['score']:.1f} | {row['downstream_roots']} | "
            f"{len(row['one_pr_gaps'])} | {len(row['structural_gaps'])} | "
            f"{row['osv_count']} | {row['support_category']} | {row['support_leverage']} |"
        )
    lines.append("")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="BEAR Fair Reporting & Coverage PoC")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_collect = sub.add_parser("collect", help="Collect live 24-root dataset")
    p_collect.add_argument("--output", required=True, type=Path)
    p_collect.add_argument("--cache-dir", type=Path, default=Path(__file__).parent / ".cache")

    p_analyze = sub.add_parser("analyze", help="Analyze collected snapshot offline")
    p_analyze.add_argument("--input", required=True, type=Path)
    p_analyze.add_argument("--report", type=Path)
    p_analyze.add_argument("--anonymize-repos", action="store_true")

    args = parser.parse_args()
    if args.cmd == "collect":
        sbom_dir = args.output.parent / "sboms"
        snap = collect_corpus(DEFAULT_ROOTS, cache_dir=args.cache_dir, sbom_dir=sbom_dir)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(snap, indent=2, sort_keys=True), encoding="utf-8")
        print(f"Collected {len(snap['graphs'])} roots -> {args.output}")
        return 0

    snap = json.loads(args.input.read_text(encoding="utf-8"))
    summary = analyze_fair_reporting(snap, anonymize_repos=args.anonymize_repos)
    md = render_markdown_report(summary)
    if args.report is not None:
        args.report.write_text(md, encoding="utf-8")
    print(md)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
