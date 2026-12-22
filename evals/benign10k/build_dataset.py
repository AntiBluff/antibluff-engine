#!/usr/bin/env python3
"""Reproducible >=10,500 Benign Packages & DataDog Malicious Manifest Builder.

Generates:
  - benign_manifest.jsonl    (>= 10,500 stratified legitimate packages across 9 ecosystems)
  - malicious_manifest.jsonl (DataDog clustered malicious samples: compromised_lib + malicious_intent)
  - manifest_summary.json    (counts, cross-filter exclusions, SHA-256 digests)

Anti-contamination guarantees:
  - Cross-filters against DataDog's cluster_index.json and recall_samples.json.
  - Cross-filters npm & PyPI candidates against OSV.dev batch queries for `MAL-*` advisories.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

USER_AGENT = "antibluff-benign10k-builder/1.0 (+https://github.com/AntiBluff/antibluff-engine)"

DEFAULT_STRATA: dict[str, int] = {
    "npm": 4600,
    "pypi": 4100,
    "vscode": 600,
    "obsidian": 400,
    "brew": 400,
    "raycast": 100,
    "nvim": 100,
    "omz": 100,
    "comfyui": 100,
}

# Over-fetch ratio so cross-filter removals never push us below the target count.
OVERFETCH_MULTIPLIER = 1.08


def normalize_pkg_name(ecosystem: str, name: str) -> str:
    """Normalize package names for cross-ecosystem contamination matching."""
    n = name.strip().lower()
    if ecosystem == "pypi":
        # PEP 503 normalization
        return re.sub(r"[-_.]+", "-", n)
    return n


def http_json(
    url: str,
    *,
    method: str = "GET",
    payload: Any | None = None,
    headers: dict[str, str] | None = None,
    timeout: int = 30,
    retries: int = 3,
) -> Any:
    req_headers = {"User-Agent": USER_AGENT}
    if headers:
        req_headers.update(headers)
    data: bytes | None = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        req_headers.setdefault("Content-Type", "application/json")

    last_err: Exception | None = None
    for attempt in range(retries):
        req = urllib.request.Request(url, data=data, method=method, headers=req_headers)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, json.JSONDecodeError) as e:
            last_err = e
            if attempt + 1 < retries:
                time.sleep(1.5 * (attempt + 1))
    raise RuntimeError(f"Failed to fetch {url} after {retries} attempts: {last_err}")


def load_or_fetch_json(cache_path: Path, fetcher, *, force: bool = False) -> Any:
    if cache_path.exists() and not force:
        return json.loads(cache_path.read_text(encoding="utf-8"))
    data = fetcher()
    cache_path.parent.mkdir(parents=True, exist_ok=True)
    cache_path.write_text(json.dumps(data), encoding="utf-8")
    return data


# ---------------------------------------------------------------------------
# Anti-contamination: DataDog & OSV MAL-* cross-filters
# ---------------------------------------------------------------------------


def load_datadog_malicious_index(guarddog_evals_dir: Path) -> dict[str, set[str]]:
    """Extract normalized malicious package names per ecosystem from DataDog guarddog evals."""
    index: dict[str, set[str]] = {"npm": set(), "pypi": set()}

    cluster_path = guarddog_evals_dir / "cluster_index.json"
    if cluster_path.exists():
        data = json.loads(cluster_path.read_text(encoding="utf-8"))
        for key in data.get("fingerprints", {}):
            parts = key.split("/", 2)
            if len(parts) == 3:
                eco, _cat, pkg = parts
                eco_l = eco.lower()
                index.setdefault(eco_l, set()).add(normalize_pkg_name(eco_l, pkg))
        for members in data.get("clusters", {}).values():
            for key in members:
                parts = key.split("/", 2)
                if len(parts) == 3:
                    eco, _cat, pkg = parts
                    eco_l = eco.lower()
                    index.setdefault(eco_l, set()).add(normalize_pkg_name(eco_l, pkg))

    recall_path = guarddog_evals_dir / "recall_samples.json"
    if recall_path.exists():
        data = json.loads(recall_path.read_text(encoding="utf-8"))
        for sample in data.get("samples", []):
            eco_l = str(sample.get("ecosystem", "")).lower()
            pkg = str(sample.get("package", ""))
            if eco_l and pkg:
                index.setdefault(eco_l, set()).add(normalize_pkg_name(eco_l, pkg))

    return index


def extract_osv_mal_hits(
    candidates: list[tuple[str, str]],
    batch_results: list[dict[str, Any]],
) -> set[tuple[str, str]]:
    """Return (ecosystem, normalized_name) pairs that have any OSV MAL-* advisory."""
    flagged: set[tuple[str, str]] = set()
    for (eco, name), res in zip(candidates, batch_results):
        for vuln in res.get("vulns") or []:
            vid = str(vuln.get("id", ""))
            if vid.startswith("MAL-"):
                flagged.add((eco, normalize_pkg_name(eco, name)))
                break
    return flagged


def query_osv_mal_advisories(
    candidates: list[tuple[str, str]],
    *,
    batch_size: int = 900,
) -> set[tuple[str, str]]:
    """Query OSV.dev /v1/querybatch for npm & PyPI packages and return those with MAL-* advisories."""
    osv_eco_map = {"npm": "npm", "pypi": "PyPI"}
    queryable = [(eco, name) for eco, name in candidates if eco in osv_eco_map]
    flagged: set[tuple[str, str]] = set()

    for start in range(0, len(queryable), batch_size):
        chunk = queryable[start : start + batch_size]
        payload = {
            "queries": [
                {"package": {"ecosystem": osv_eco_map[eco], "name": name}}
                for eco, name in chunk
            ]
        }
        resp = http_json(
            "https://api.osv.dev/v1/querybatch",
            method="POST",
            payload=payload,
            timeout=60,
        )
        results = resp.get("results", [])
        flagged.update(extract_osv_mal_hits(chunk, results))

    return flagged


# ---------------------------------------------------------------------------
# Ecosystem Fetchers
# ---------------------------------------------------------------------------


def fetch_pypi_candidates(limit: int, cache_dir: Path, force: bool) -> list[dict[str, Any]]:
    url = "https://hugovk.github.io/top-pypi-packages/top-pypi-packages-30-days.min.json"
    data = load_or_fetch_json(cache_dir / "pypi_top.json", lambda: http_json(url, timeout=45), force=force)
    rows = data.get("rows", [])
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for rank, row in enumerate(rows, start=1):
        name = str(row.get("project", "")).strip()
        if not name:
            continue
        norm = normalize_pkg_name("pypi", name)
        if norm in seen:
            continue
        seen.add(norm)
        out.append({"ecosystem": "pypi", "name": name, "target": f"pypi:{name}", "rank": rank, "source": "hugovk-top-pypi-30d"})
        if len(out) >= limit:
            break
    return out


def fetch_npm_candidates(limit: int, cache_dir: Path, force: bool) -> list[dict[str, Any]]:
    cache_file = cache_dir / f"npm_top_{limit}.json"

    def _fetch() -> list[str]:
        names: list[str] = []
        seen: set[str] = set()
        per_page = 100
        max_pages = (limit // per_page) + 8
        # Primary: ecosyste.ms top npm packages sorted by downloads
        for page in range(1, max_pages + 1):
            url = (
                "https://packages.ecosyste.ms/api/v1/registries/npmjs.org/packages"
                f"?sort=downloads&order=desc&per_page={per_page}&page={page}"
            )
            try:
                batch = http_json(url, timeout=45)
            except Exception as exc:
                print(f"  [npm] ecosyste.ms page {page} failed ({exc}); switching to npms.io fallback", file=sys.stderr)
                break
            if not isinstance(batch, list) or not batch:
                break
            for item in batch:
                pkg = str(item.get("name", "")).strip()
                if pkg and pkg.lower() not in seen:
                    seen.add(pkg.lower())
                    names.append(pkg)
            if len(names) >= limit:
                break
            if page % 10 == 0:
                print(f"  [npm] fetched {len(names)}/{limit} packages (page {page})...")

        # Fallback / top-up via npms.io if ecosyste.ms returned fewer than needed
        if len(names) < limit:
            page_size = 250
            for offset in range(0, limit * 2, page_size):
                url = f"https://api.npms.io/v2/search?q=not:unstable&size={page_size}&from={offset}"
                data = http_json(url, timeout=45)
                results = data.get("results", [])
                if not results:
                    break
                for obj in results:
                    pkg = str(obj.get("package", {}).get("name", "")).strip()
                    if pkg and pkg.lower() not in seen:
                        seen.add(pkg.lower())
                        names.append(pkg)
                if len(names) >= limit:
                    break
        return names[:limit]

    names = load_or_fetch_json(cache_file, _fetch, force=force)
    return [
        {"ecosystem": "npm", "name": name, "target": f"npm:{name}", "rank": rank, "source": "ecosystems-npm-downloads"}
        for rank, name in enumerate(names, start=1)
    ]


def fetch_vscode_candidates(limit: int, cache_dir: Path, force: bool) -> list[dict[str, Any]]:
    cache_file = cache_dir / f"vscode_top_{limit}.json"

    def _fetch() -> list[str]:
        ids: list[str] = []
        seen: set[str] = set()
        page_size = 100
        max_pages = (limit // page_size) + 4
        url = "https://marketplace.visualstudio.com/_apis/public/gallery/extensionquery"
        headers = {
            "Accept": "application/json;api-version=6.1-preview.1",
            "Content-Type": "application/json",
        }
        for page in range(1, max_pages + 1):
            payload = {
                "filters": [
                    {
                        "criteria": [{"filterType": 8, "value": "Microsoft.VisualStudio.Code"}],
                        "pageNumber": page,
                        "pageSize": page_size,
                        "sortBy": 4,  # InstallCount
                        "sortOrder": 2,  # Descending
                    }
                ],
                "assetTypes": [],
                "flags": 512,
            }
            data = http_json(url, method="POST", payload=payload, headers=headers, timeout=45)
            results = data.get("results", [])
            exts = results[0].get("extensions", []) if results else []
            if not exts:
                break
            for ext in exts:
                pub = ext.get("publisher", {}).get("publisherName", "")
                ename = ext.get("extensionName", "")
                if pub and ename:
                    ext_id = f"{pub}.{ename}"
                    if ext_id.lower() not in seen:
                        seen.add(ext_id.lower())
                        ids.append(ext_id)
            if len(ids) >= limit:
                break
        return ids[:limit]

    ids = load_or_fetch_json(cache_file, _fetch, force=force)
    return [
        {"ecosystem": "vscode", "name": eid, "target": f"vscode:{eid}", "rank": rank, "source": "vscode-marketplace-installs"}
        for rank, eid in enumerate(ids, start=1)
    ]


def fetch_obsidian_candidates(limit: int, cache_dir: Path, force: bool) -> list[dict[str, Any]]:
    plugins = load_or_fetch_json(
        cache_dir / "obsidian_plugins.json",
        lambda: http_json("https://raw.githubusercontent.com/obsidianmd/obsidian-releases/master/community-plugins.json"),
        force=force,
    )
    stats = load_or_fetch_json(
        cache_dir / "obsidian_stats.json",
        lambda: http_json("https://raw.githubusercontent.com/obsidianmd/obsidian-releases/master/community-plugin-stats.json"),
        force=force,
    )
    scored: list[tuple[int, str]] = []
    for p in plugins:
        pid = str(p.get("id", "")).strip()
        if not pid:
            continue
        downloads = int(stats.get(pid, {}).get("downloads", 0)) if isinstance(stats.get(pid), dict) else 0
        scored.append((downloads, pid))
    scored.sort(key=lambda x: (-x[0], x[1]))
    return [
        {"ecosystem": "obsidian", "name": pid, "target": f"obsidian:{pid}", "rank": rank, "source": "obsidian-community-downloads"}
        for rank, (_dl, pid) in enumerate(scored[:limit], start=1)
    ]


def fetch_brew_candidates(limit: int, cache_dir: Path, force: bool) -> list[dict[str, Any]]:
    data = load_or_fetch_json(
        cache_dir / "brew_365d.json",
        lambda: http_json("https://formulae.brew.sh/api/analytics/install/365d.json", timeout=45),
        force=force,
    )
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for item in data.get("items", []):
        formula = str(item.get("formula", "")).strip()
        # Strip flags/tap qualifiers if present (e.g. "git --HEAD" -> "git")
        formula = formula.split()[0] if formula else ""
        if not formula or "/" in formula or formula in seen:
            continue
        seen.add(formula)
        out.append({"ecosystem": "brew", "name": formula, "target": f"brew:{formula}", "rank": len(out) + 1, "source": "homebrew-analytics-365d"})
        if len(out) >= limit:
            break
    return out


def fetch_raycast_candidates(limit: int, cache_dir: Path, force: bool) -> list[dict[str, Any]]:
    data = load_or_fetch_json(
        cache_dir / "raycast_extensions.json",
        lambda: http_json("https://api.github.com/repos/raycast/extensions/contents/extensions", timeout=45),
        force=force,
    )
    names = sorted(
        str(entry["name"])
        for entry in data
        if isinstance(entry, dict) and entry.get("type") == "dir" and entry.get("name")
    )
    return [
        {"ecosystem": "raycast", "name": name, "target": f"raycast:{name}", "rank": rank, "source": "raycast-extensions-monorepo"}
        for rank, name in enumerate(names[:limit], start=1)
    ]


def fetch_omz_candidates(limit: int, cache_dir: Path, force: bool) -> list[dict[str, Any]]:
    data = load_or_fetch_json(
        cache_dir / "omz_plugins.json",
        lambda: http_json("https://api.github.com/repos/ohmyzsh/ohmyzsh/contents/plugins", timeout=45),
        force=force,
    )
    names = sorted(
        str(entry["name"])
        for entry in data
        if isinstance(entry, dict) and entry.get("type") == "dir" and entry.get("name")
    )
    return [
        {"ecosystem": "omz", "name": name, "target": f"omz:{name}", "rank": rank, "source": "ohmyzsh-builtin-plugins"}
        for rank, name in enumerate(names[:limit], start=1)
    ]


def fetch_nvim_candidates(limit: int, cache_dir: Path, force: bool) -> list[dict[str, Any]]:
    cache_file = cache_dir / f"nvim_top_{limit}.json"

    def _fetch() -> list[str]:
        repos: list[str] = []
        seen: set[str] = set()
        pages = (limit // 100) + 2
        for page in range(1, pages + 1):
            url = (
                "https://api.github.com/search/repositories"
                f"?q=topic:neovim-plugin+archived:false&sort=stars&order=desc&per_page=100&page={page}"
            )
            data = http_json(url, timeout=45)
            items = data.get("items", [])
            if not items:
                break
            for item in items:
                full = str(item.get("full_name", "")).strip()
                if full and full.lower() not in seen:
                    seen.add(full.lower())
                    repos.append(full)
            if len(repos) >= limit:
                break
        return repos[:limit]

    repos = load_or_fetch_json(cache_file, _fetch, force=force)
    return [
        {"ecosystem": "nvim", "name": repo, "target": f"nvim:{repo}", "rank": rank, "source": "github-neovim-plugin-stars"}
        for rank, repo in enumerate(repos, start=1)
    ]


def fetch_comfyui_candidates(limit: int, cache_dir: Path, force: bool) -> list[dict[str, Any]]:
    data = load_or_fetch_json(
        cache_dir / "comfyui_nodes.json",
        lambda: http_json("https://raw.githubusercontent.com/ltdrdata/ComfyUI-Manager/main/custom-node-list.json", timeout=45),
        force=force,
    )
    gh_re = re.compile(r"https?://github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)")
    repos: list[str] = []
    seen: set[str] = set()
    for node in data.get("custom_nodes", []):
        ref = str(node.get("reference", ""))
        m = gh_re.search(ref)
        if not m:
            continue
        repo = m.group(1).removesuffix(".git")
        if repo.lower() not in seen:
            seen.add(repo.lower())
            repos.append(repo)
        if len(repos) >= limit:
            break
    return [
        {"ecosystem": "comfyui", "name": repo, "target": f"comfyui:{repo}", "rank": rank, "source": "comfyui-manager-registry"}
        for rank, repo in enumerate(repos, start=1)
    ]


FETCHERS = {
    "npm": fetch_npm_candidates,
    "pypi": fetch_pypi_candidates,
    "vscode": fetch_vscode_candidates,
    "obsidian": fetch_obsidian_candidates,
    "brew": fetch_brew_candidates,
    "raycast": fetch_raycast_candidates,
    "nvim": fetch_nvim_candidates,
    "omz": fetch_omz_candidates,
    "comfyui": fetch_comfyui_candidates,
}


# ---------------------------------------------------------------------------
# Manifest Assembly
# ---------------------------------------------------------------------------


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def filter_benign_candidates(
    candidates_by_eco: dict[str, list[dict[str, Any]]],
    strata: dict[str, int],
    datadog_index: dict[str, set[str]],
    osv_mal_hits: set[tuple[str, str]],
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Apply DataDog & OSV MAL-* cross-filters and trim each ecosystem to its stratum target."""
    selected: list[dict[str, Any]] = []
    dd_removed: list[str] = []
    osv_removed: list[str] = []
    per_eco_counts: dict[str, int] = {}

    for eco, target_count in strata.items():
        dd_set = datadog_index.get(eco, set())
        kept: list[dict[str, Any]] = []
        for row in candidates_by_eco.get(eco, []):
            norm = normalize_pkg_name(eco, row["name"])
            if norm in dd_set:
                dd_removed.append(f"{eco}:{row['name']}")
                continue
            if (eco, norm) in osv_mal_hits:
                osv_removed.append(f"{eco}:{row['name']}")
                continue
            kept.append(
                {
                    "id": f"benign:{eco}:{row['name']}",
                    "target": row["target"],
                    "ecosystem": eco,
                    "name": row["name"],
                    "label": "benign",
                    "rank": row["rank"],
                    "source": row["source"],
                }
            )
            if len(kept) >= target_count:
                break
        per_eco_counts[eco] = len(kept)
        selected.extend(kept)

    stats = {
        "total_benign": len(selected),
        "per_ecosystem": per_eco_counts,
        "datadog_excluded_count": len(dd_removed),
        "datadog_excluded_sample": dd_removed[:25],
        "osv_mal_excluded_count": len(osv_removed),
        "osv_mal_excluded_sample": osv_removed[:25],
    }
    return selected, stats


def build_malicious_manifest(guarddog_evals_dir: Path) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    recall_path = guarddog_evals_dir / "recall_samples.json"
    if not recall_path.exists():
        raise FileNotFoundError(f"Missing DataDog recall_samples.json at {recall_path}")
    data = json.loads(recall_path.read_text(encoding="utf-8"))
    repo = data.get("dataset_repo", "DataDog/malicious-software-packages-dataset")
    sha = data.get("dataset_sha", "main")
    rows: list[dict[str, Any]] = []
    cat_counts: Counter[str] = Counter()
    eco_counts: Counter[str] = Counter()

    for idx, s in enumerate(data.get("samples", [])):
        eco = str(s["ecosystem"]).lower()
        cat = str(s["category"])
        pkg = str(s["package"])
        zip_path = str(s["zip_path"])
        cat_counts[cat] += 1
        eco_counts[eco] += 1
        rows.append(
            {
                "id": f"malicious:{eco}:{cat}:{pkg}:{idx}",
                "target": zip_path,
                "ecosystem": eco,
                "name": pkg,
                "label": "malicious",
                "category": cat,
                "zip_path": zip_path,
                "dataset_repo": repo,
                "dataset_sha": sha,
            }
        )

    stats = {
        "total_malicious": len(rows),
        "dataset_repo": repo,
        "dataset_sha": sha,
        "by_category": dict(cat_counts),
        "by_ecosystem": dict(eco_counts),
    }
    return rows, stats


def write_jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as f:
        for row in rows:
            f.write(json.dumps(row, separators=(",", ":")) + "\n")


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Build >=10,500 benign + DataDog malicious manifests")
    p.add_argument(
        "--guarddog-evals",
        type=Path,
        default=Path("../guarddog/evals"),
        help="Path to guarddog/evals containing cluster_index.json and recall_samples.json",
    )
    p.add_argument(
        "--out-dir",
        type=Path,
        default=Path("evals/benign10k/manifests"),
        help="Directory to write benign_manifest.jsonl, malicious_manifest.jsonl, manifest_summary.json",
    )
    p.add_argument(
        "--cache-dir",
        type=Path,
        default=Path("evals/benign10k/workdir/sources"),
        help="Directory to cache raw downloaded index JSONs (gitignored)",
    )
    p.add_argument("--skip-osv", action="store_true", help="Skip online OSV.dev MAL-* batch cross-filter")
    p.add_argument("--force-fetch", action="store_true", help="Ignore cached index JSONs and re-fetch")
    return p.parse_args()


def main() -> int:
    args = parse_args()
    print(f"Loading DataDog malicious index from {args.guarddog_evals}...")
    dd_index = load_datadog_malicious_index(args.guarddog_evals)
    print(
        "  DataDog index loaded: "
        + ", ".join(f"{eco}={len(pkgs)}" for eco, pkgs in sorted(dd_index.items()))
    )

    candidates_by_eco: dict[str, list[dict[str, Any]]] = {}
    for eco, target_count in DEFAULT_STRATA.items():
        overfetch = int(target_count * OVERFETCH_MULTIPLIER) + 20
        print(f"Fetching {eco} (target={target_count}, overfetch={overfetch})...")
        candidates_by_eco[eco] = FETCHERS[eco](overfetch, args.cache_dir, args.force_fetch)
        print(f"  -> fetched {len(candidates_by_eco[eco])} candidates")

    osv_mal_hits: set[tuple[str, str]] = set()
    if not args.skip_osv:
        all_pairs = [
            (eco, row["name"])
            for eco in ("npm", "pypi")
            for row in candidates_by_eco.get(eco, [])
        ]
        print(f"Cross-filtering {len(all_pairs)} npm/PyPI candidates against OSV.dev MAL-* advisories...")
        osv_mal_hits = query_osv_mal_advisories(all_pairs)
        print(f"  -> OSV MAL-* hits excluded: {len(osv_mal_hits)}")

    benign_rows, benign_stats = filter_benign_candidates(
        candidates_by_eco, DEFAULT_STRATA, dd_index, osv_mal_hits
    )
    malicious_rows, malicious_stats = build_malicious_manifest(args.guarddog_evals)

    benign_path = args.out_dir / "benign_manifest.jsonl"
    malicious_path = args.out_dir / "malicious_manifest.jsonl"
    summary_path = args.out_dir / "manifest_summary.json"

    write_jsonl(benign_path, benign_rows)
    write_jsonl(malicious_path, malicious_rows)

    summary = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "benign": benign_stats,
        "malicious": malicious_stats,
        "files": {
            "benign_manifest.jsonl": {
                "rows": len(benign_rows),
                "sha256": sha256_file(benign_path),
            },
            "malicious_manifest.jsonl": {
                "rows": len(malicious_rows),
                "sha256": sha256_file(malicious_path),
            },
        },
    }
    summary_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")

    print("\nManifest Summary:")
    print(json.dumps(summary, indent=2))
    if len(benign_rows) < 10500:
        print(f"WARNING: benign count {len(benign_rows)} is below 10,500 target!", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
