"""Find GitHub advisories whose package or versions do not match the registry.

An advisory names a package and a range in that package's versions. When either comes from
somewhere else, the range is wrong for every user of the package, in one of three ways this
script checks against the registry itself:

- ``every_release``: the range has a fixed version, yet it covers every release the registry
  publishes, so no release counts as fixed. The fixed version is often another package's
  number: GHSA-ffp3-3562-8cv3 said praisonaiagents was fixed in 4.5.128, a praisonai
  version, and GHSA-8w3f-4r8f-pf53 said pyload-ng was fixed in 0.20, a userscript's version.
- ``no_release``: the range starts above every release, so it covers none and nobody is
  alerted. GHSA-6mcc-q3mg-3qg6 used llama-index's 0.12.x numbers for a package at 0.3.x.
- ``other_project``: the registry says the package comes from a repository the advisory
  never mentions. GHSA-gqch-g4w5-7qcw named npm ``mlflow``, a Node.js client from another
  repository, for a bug in MLflow's Python server.
- ``other_registry``: this registry has none of the versions the range names, and another
  registry has all of them under the same name. GHSA-4vv7-w5fq-6r65 says npm ``browser-use``
  is fixed in 1.0.0, a release only PyPI has: the pull request that added the range said
  PyPI, and GitHub published it as npm.

Each finding is a candidate to check by hand, never a verdict: a project can stop
publishing to a registry (every release flagged, rightly), and a package can move between
repositories. ``registry_names_checked.json`` records the ones checked, with the outcome;
the weekly workflow fails only on new candidates.

Coverage is decided by ``depquiet.corrections.github_covers``, the check ``depquiet scan``
runs, so a finding here is what a scanner reading the advisory reports.

Usage: python corrections/registry_names.py ADVISORY_DATABASE_DIR [--since YYYY-MM-DD]
       [--out candidates.json]   (exit 1 if a range candidate is not in the checked list)
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "src"))
sys.path.insert(0, str(HERE))

from installable import _fetch  # noqa: E402

from depquiet.corrections import github_covers  # noqa: E402
from depquiet.rangecheck_locks import version_key  # noqa: E402

CHECKED = HERE / "registry_names_checked.json"
ECOSYSTEMS = ("PyPI", "npm", "crates.io", "RubyGems")
STRONG = ("every_release", "no_release", "other_registry")
_REPO = re.compile(r"github\.com[/:]([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)", re.I)


def repos(texts: Iterable[str]) -> set[str]:
    """``owner/repo`` of every GitHub repository named in ``texts``, lower case."""
    found = set()
    for text in texts:
        for owner, repo in _REPO.findall(text or ""):
            repo = repo.removesuffix(".git").rstrip(".")
            if owner.lower() not in ("advisories", "orgs", "sponsors") and repo:
                found.add(f"{owner}/{repo}".lower())
    return found


def _crates_path(name: str) -> str:
    n = name.lower()
    if len(n) <= 2:
        return f"{len(n)}/{n}"
    if len(n) == 3:
        return f"3/{n[0]}/{n}"
    return f"{n[:2]}/{n[2:4]}/{n}"


def registry(
    ecosystem: str, name: str, fetch: Callable[[str], bytes | None] = _fetch
) -> tuple[set[str], set[str]] | None:
    """(published versions, GitHub repositories the registry names), or None if unreadable."""
    if ecosystem == "PyPI":
        body = fetch(f"https://pypi.org/pypi/{name}/json")
        if not body:
            return None
        data = json.loads(body)
        info = data.get("info") or {}
        links = [info.get("home_page") or "", *(info.get("project_urls") or {}).values()]
        versions = {v for v, files in data.get("releases", {}).items() if files}
        return versions, repos(links)
    if ecosystem == "npm":
        body = fetch(f"https://registry.npmjs.org/{name.replace('/', '%2F')}")
        if not body:
            return None
        data = json.loads(body)
        repo = data.get("repository")
        url = repo.get("url", "") if isinstance(repo, dict) else str(repo or "")
        return set(data.get("versions", {})), repos([url, data.get("homepage") or ""])
    if ecosystem == "crates.io":
        body = fetch(f"https://index.crates.io/{_crates_path(name)}")
        if not body:
            return None
        lines = [json.loads(line) for line in body.decode().splitlines() if line.strip()]
        return {e["vers"] for e in lines}, set()
    if ecosystem == "RubyGems":
        body = fetch(f"https://rubygems.org/api/v1/versions/{name}.json")
        if not body:
            return None
        gem = fetch(f"https://rubygems.org/api/v1/gems/{name}.json")
        info = json.loads(gem) if gem else {}
        links = [str(info.get(k) or "") for k in ("source_code_uri", "homepage_uri")]
        return {e["number"] for e in json.loads(body)}, repos(links)
    return None


def _has_fix(entry: dict[str, Any]) -> bool:
    return any("fixed" in e for r in entry.get("ranges", []) for e in r.get("events", []))


def _lowest_introduced(entry: dict[str, Any], ecosystem: str) -> str | None:
    found = [
        e["introduced"]
        for r in entry.get("ranges", [])
        for e in r.get("events", [])
        if "introduced" in e
    ]
    keys = [(k, v) for v in found if (k := version_key(v, ecosystem)) is not None]
    return min(keys)[1] if keys else None


def judge(
    advisory: dict[str, Any], entry: dict[str, Any], versions: set[str], linked: set[str]
) -> list[str]:
    """The kinds of mismatch between one affected entry and the registry."""
    kinds: list[str] = []
    bound = (entry.get("database_specific") or {}).get("last_known_affected_version_range")
    gh = [{**entry, "last_known_affected_version_range": bound} if bound else entry]
    eco = (entry.get("package") or {}).get("ecosystem", "")
    readable = [v for v in versions if version_key(v, eco) is not None]
    if not readable:
        return kinds
    flagged = [v for v in readable if github_covers(gh, v)]
    if _has_fix(entry) and len(flagged) == len(readable):
        kinds.append("every_release")
    low = _lowest_introduced(entry, eco)
    low_key = version_key(low, eco) if low else None
    if (
        not flagged and low_key is not None and all(version_key(v, eco) < low_key for v in readable)  # type: ignore[operator]
    ):
        kinds.append("no_release")
    named = repos(r.get("url", "") for r in advisory.get("references", []))
    if linked and named and not (linked & named):
        kinds.append("other_project")
    return kinds


def _plain(version: str) -> str:
    """``7.0.0-rc3`` and ``7.0.0rc3`` are one release, written as two registries write it."""
    return re.sub(r"[-.+]", "", version.lower().removeprefix("v"))


def other_registry(
    advisory: dict[str, Any],
    entry: dict[str, Any],
    versions: set[str],
    lookup: Callable[[str, str], tuple[set[str], set[str]] | None],
) -> list[str]:
    """Registries that have every version this range names, when this one has none of them.

    A registry whose package links to a repository the advisory never mentions is another
    project with the same name, and is left out.
    """
    package = entry.get("package") or {}
    events = [e for r in entry.get("ranges", []) for e in r.get("events", [])]
    named = {_plain(v) for e in events for v in e.values() if v != "0"}
    if not named or named & {_plain(v) for v in versions}:
        return []
    already = {
        (p.get("ecosystem"), str(p.get("name", "")).lower())
        for a in advisory.get("affected", [])
        if (p := a.get("package") or {})
    }
    mentioned = repos(r.get("url", "") for r in advisory.get("references", []))
    found = []
    for other in ECOSYSTEMS:
        if (other, str(package.get("name", "")).lower()) in already:
            continue
        reg = lookup(other, package.get("name", ""))
        if reg is None or not named <= {_plain(v) for v in reg[0]}:
            continue
        if not reg[1] or not mentioned or reg[1] & mentioned:
            found.append(other)
    return found


def advisories(root: Path, since: str) -> Iterable[dict[str, Any]]:
    for path in sorted((root / "advisories" / "github-reviewed").rglob("GHSA-*.json")):
        data = json.loads(path.read_text())
        if data.get("withdrawn") or data.get("published", "") < since:
            continue
        data["_path"] = str(path.relative_to(root))
        yield data


def find(root: Path, since: str, workers: int = 12) -> list[dict[str, Any]]:
    wanted: dict[tuple[str, str], list[tuple[dict, dict]]] = {}
    for adv in advisories(root, since):
        for entry in adv.get("affected", []):
            pkg = entry.get("package") or {}
            if pkg.get("ecosystem") in ECOSYSTEMS and pkg.get("name"):
                wanted.setdefault((pkg["ecosystem"], pkg["name"]), []).append((adv, entry))

    seen: dict[tuple[str, str], tuple[set[str], set[str]] | None] = {}

    def lookup(ecosystem: str, name: str) -> tuple[set[str], set[str]] | None:
        if (ecosystem, name) not in seen:
            seen[ecosystem, name] = registry(ecosystem, name)
        return seen[ecosystem, name]

    def one(item: tuple[tuple[str, str], list[tuple[dict, dict]]]) -> list[dict[str, Any]]:
        (ecosystem, name), rows = item
        # A package its registry does not have can still be another registry's.
        versions, linked = registry(ecosystem, name) or (set(), set())
        out = []
        for adv, entry in rows:
            kinds = judge(adv, entry, versions, linked)
            if other_registry(adv, entry, versions, lookup):
                kinds.append("other_registry")
            for kind in kinds:
                out.append(
                    {
                        "id": adv["id"],
                        "kind": kind,
                        "ecosystem": ecosystem,
                        "package": name,
                        "published": adv.get("published", "")[:10],
                        "summary": adv.get("summary", ""),
                        "registry_repos": sorted(linked),
                        "releases": len(versions),
                    }
                )
        return out

    found: list[dict[str, Any]] = []
    with ThreadPoolExecutor(workers) as pool:
        for rows in pool.map(one, wanted.items()):
            found += rows
    return sorted(found, key=lambda r: (r["published"], r["id"], r["kind"]))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("database", type=Path)
    parser.add_argument("--since", default="2025-01-01", help="advisories published since")
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    found = find(args.database, args.since)
    checked = json.loads(CHECKED.read_text())["checked"]
    new = [r for r in found if f"{r['id']} {r['package']} {r['kind']}" not in checked]
    if args.out:
        args.out.write_text(json.dumps(found, indent=1) + "\n")
    # A repository mismatch alone is usually a renamed or transferred repository: listed,
    # but only a range that flags every release or none fails the run.
    strong = [r for r in new if r["kind"] in STRONG]
    print(f"{len(found)} candidates since {args.since}, {len(new)} not checked yet")
    for label, rows in (
        ("Range flags every release or none, or is another registry's", strong),
        ("Registry names another repository (often a rename)", [r for r in new if r not in strong]),
    ):
        if rows:
            print(f"\n{label}:")
        for r in rows:
            print(f"- {r['id']} {r['kind']}: {r['ecosystem']} {r['package']} ({r['published']})")
    return 1 if strong else 0


if __name__ == "__main__":
    sys.exit(main())
