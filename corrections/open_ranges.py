"""Build the open-range list depquiet checks lockfiles against, offline.

An advisory published before a fix exists ends its range at the release that was current
(``last_affected``) and names no fixed release. Every scanner then reports each later release
clean, fixed or not. Some later releases do have the fix; for others it shipped releases later
or never (the range study found 13 such advisories by hand, December 2026). Nothing in the
advisory says which, so depquiet shows the locked releases past such a range as unchecked,
never as vulnerable.

This script reads GitHub's reviewed advisories (a clone of github/advisory-database), keeps
every package entry whose ranges end in ``last_affected`` with no fixed release covering the
releases above it, asks the package's registry which releases came out since, and writes
``../src/depquiet/data/open_ranges.json``. An entry is left out when:

- the advisory names a fixed release above the open range: the open range is an old branch
  (a 2.x range ending at ``last_affected`` beside a 3.x one fixed in 3.0.14), and the
  releases above it are fixed or covered;
- the registry has no regular release above the range (nothing for a lockfile to hold);
- ``open_ranges_checked.json`` records that the fix shipped in the very next release (the
  advisory is right), that a correction already covers it (``depquiet scan`` reports those),
  or that it was read by hand and leaves no vulnerable release out (``no_gap``, with why).

Usage: python corrections/open_ranges.py ADVISORY_DATABASE_DIR [--workers N]
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "src"))

from depquiet.corrections import github_covers  # noqa: E402
from depquiet.rangecheck_locks import vkey  # noqa: E402

OUT = HERE.parent / "src" / "depquiet" / "data" / "open_ranges.json"
CHECKED = HERE / "open_ranges_checked.json"
UA = {"User-Agent": "depquiet-open-ranges (https://github.com/samuelrojas-dev/depquiet)"}
ECOSYSTEMS = ("PyPI", "npm", "crates.io", "RubyGems", "Packagist", "Go", "Maven")
LICENSE = (
    "CC-BY-4.0: includes data from the GitHub Advisory Database (CC-BY-4.0). "
    "See corrections/LICENSE.md."
)


def _get(url: str) -> bytes | None:
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=60) as r:
            return r.read()
    except Exception:
        return None


def _go_escape(module: str) -> str:
    return re.sub(r"[A-Z]", lambda m: "!" + m.group(0).lower(), module)


def releases(ecosystem: str, name: str) -> dict[str, str] | None:
    """Regular releases of a package, version -> upload day ("" when the registry has none)."""
    out: dict[str, str] = {}
    if ecosystem == "PyPI":
        raw = _get(f"https://pypi.org/pypi/{re.sub(r'[-_.]+', '-', name).lower()}/json")
        if raw is None:
            return None
        for version, files in json.loads(raw)["releases"].items():
            live = [f for f in files if not f.get("yanked")]
            if live:
                out[version] = min(f["upload_time_iso_8601"] for f in live)[:10]
    elif ecosystem == "npm":
        raw = _get("https://registry.npmjs.org/" + urllib.parse.quote(name, safe="@"))
        if raw is None:
            return None
        data = json.loads(raw)
        times = data.get("time", {})
        for version, meta in (data.get("versions") or {}).items():
            if not meta.get("deprecated"):
                out[version] = times.get(version, "")[:10]
    elif ecosystem == "crates.io":
        raw = _get(f"https://crates.io/api/v1/crates/{name}/versions?per_page=100")
        if raw is None:
            return None
        for v in json.loads(raw)["versions"]:
            if not v["yanked"]:
                out[v["num"]] = v["created_at"][:10]
    elif ecosystem == "RubyGems":
        raw = _get(f"https://rubygems.org/api/v1/versions/{name}.json")
        if raw is None:
            return None
        for v in json.loads(raw):
            out[v["number"]] = v["created_at"][:10]
    elif ecosystem == "Packagist":
        raw = _get(f"https://repo.packagist.org/p2/{name.lower()}.json")
        if raw is None:
            return None
        for v in json.loads(raw)["packages"].get(name.lower(), []):
            out[v["version"].removeprefix("v")] = (v.get("time") or "")[:10]
    elif ecosystem == "Go":
        raw = _get(f"https://proxy.golang.org/{_go_escape(name)}/@v/list")
        if raw is None:
            return None
        out = dict.fromkeys(raw.decode().split(), "")
    elif ecosystem == "Maven":
        group, _, artifact = name.partition(":")
        folder = f"https://repo1.maven.org/maven2/{group.replace('.', '/')}/{artifact}"
        raw = _get(f"{folder}/maven-metadata.xml")
        if raw is None:
            return None
        out = dict.fromkeys(re.findall(r"<version>([^<]+)</version>", raw.decode()), "")
    return out


def release_day(ecosystem: str, name: str, version: str, known: str) -> str:
    """The upload day of one release, for the registries whose listing has none."""
    if known or ecosystem not in ("Go", "Maven"):
        return known
    if ecosystem == "Go":
        raw = _get(f"https://proxy.golang.org/{_go_escape(name)}/@v/{version}.info")
        return json.loads(raw)["Time"][:10] if raw else ""
    group, _, artifact = name.partition(":")
    url = (
        f"https://repo1.maven.org/maven2/{group.replace('.', '/')}/{artifact}/{version}/"
        f"{artifact}-{version}.pom"
    )
    try:
        req = urllib.request.Request(url, headers=UA, method="HEAD")
        with urllib.request.urlopen(req, timeout=60) as r:
            stamp = r.headers.get("Last-Modified", "")
        return datetime.strptime(stamp, "%a, %d %b %Y %H:%M:%S %Z").date().isoformat()
    except Exception:
        return ""


NEAR_DAYS = 365
NEAR_MAX = 15  # releases: some packages publish daily, and a year of them is too many
NEAR_FALLBACK = 3  # releases, when the registry gives no dates


def near_releases(
    row: dict[str, Any], later: list[str], versions: dict[str, str], first_day: str
) -> list[str]:
    """The releases past the range that came out within a year of the first one.

    Nothing says where the fix landed. The releases right after the range are the likeliest to
    miss it (every confirmed case so far is within a year of the range's end), and the further a
    release is, the likelier it has it; depquiet shows only these by default.
    """
    if not first_day:
        return [v.removeprefix("v") for v in later[:NEAR_FALLBACK]]
    limit = (datetime.fromisoformat(first_day) + timedelta(days=NEAR_DAYS)).date().isoformat()
    near, outside = [], 0
    for version in later:
        day = release_day(row["ecosystem"], row["package"], version, versions[version])
        if day and day <= limit:
            near.append(version.removeprefix("v"))
            outside = 0
            if len(near) >= NEAR_MAX:
                break
        else:
            # Maintenance branches put dates out of version order; stop after a run of misses.
            outside += 1
            if outside >= 3:
                break
    return near or [later[0].removeprefix("v")]


def _regular(version: str) -> bool:
    key = vkey(version)
    return key is not None and key[1] != 0  # a pre-release sorts with flag 0


def fix_above(entries: list[dict[str, Any]], last: str) -> bool:
    """Whether the advisory names a fixed release above ``last``: the open range is then an
    old branch (Angular's 18.x while 19.x and later have the fix), and releases past it are
    fixed."""
    top = vkey(last)
    return top is not None and any(
        (fixed := vkey(event["fixed"])) is not None and fixed > top
        for entry in entries
        for rng in entry.get("ranges", [])
        for event in rng.get("events", [])
        if "fixed" in event
    )


def candidates(advisory_dir: Path) -> list[dict[str, Any]]:
    """Package entries whose ranges end in last_affected and name no fix above it."""
    found = []
    for path in sorted(advisory_dir.rglob("GHSA-*.json")):
        adv = json.loads(path.read_text("utf-8"))
        if adv.get("withdrawn"):
            continue
        by_package: dict[tuple[str, str], list[dict[str, Any]]] = {}
        for entry in adv.get("affected", []):
            pkg = entry.get("package", {})
            if pkg.get("ecosystem") in ECOSYSTEMS:
                by_package.setdefault((pkg["ecosystem"], pkg["name"]), []).append(entry)
        for (ecosystem, name), entries in by_package.items():
            lasts = [
                e["last_affected"]
                for entry in entries
                for r in entry.get("ranges", [])
                if r.get("type") == "ECOSYSTEM"
                for e in r.get("events", [])
                if "last_affected" in e
            ]
            keys = [k for k in map(vkey, lasts) if k is not None]
            if not keys:
                continue
            top = max(zip(keys, lasts, strict=True))[1]
            if fix_above(entries, top):
                continue  # an old branch left unfixed while a newer one has the fix
            found.append(
                {
                    "id": adv["id"],
                    "aliases": adv.get("aliases", []),
                    "severity": (adv.get("database_specific") or {}).get("severity") or "",
                    "summary": adv.get("summary", "")[:160],
                    "published": adv.get("published", "")[:10],
                    "ecosystem": ecosystem,
                    "package": name,
                    "last_affected": top,
                    "affected": [
                        {
                            k: entry[k]
                            for k in ("package", "ranges", "versions", "database_specific")
                            if k in entry
                        }
                        for entry in entries
                    ],
                }
            )
    return found


def build(advisory_dir: Path, workers: int = 16) -> dict[str, Any]:
    checked = json.loads(CHECKED.read_text("utf-8")) if CHECKED.is_file() else {}
    skip = (
        set(checked.get("fixed_in_next_release", []))
        | set(checked.get("corrected", []))
        | set(checked.get("no_gap", {}))
    )
    rows = [r for r in candidates(advisory_dir) if r["id"] not in skip]
    names = sorted({(r["ecosystem"], r["package"]) for r in rows})
    with ThreadPoolExecutor(workers) as pool:
        listed = dict(zip(names, pool.map(lambda n: releases(*n), names), strict=True))
    kept = []
    for row in rows:
        versions = listed[(row["ecosystem"], row["package"])]
        last = vkey(row["last_affected"])
        if not versions or last is None:
            continue
        later = sorted(
            (vkey(v), v)
            for v in versions
            if _regular(v)
            and (vkey(v) or last) > last
            # another range of the same advisory covers it: not an open range
            and not github_covers(row["affected"], v.removeprefix("v"))
        )
        if not later:
            continue
        first = later[0][1]
        first_day = release_day(row["ecosystem"], row["package"], first, versions[first])
        row["first_release_after"] = first.removeprefix("v")
        row["first_release_after_day"] = first_day
        row["releases_after"] = len(later)
        row["near"] = near_releases(row, [v for _, v in later], versions, first_day)
        kept.append(row)
    kept.sort(key=lambda r: (r["ecosystem"], r["package"].lower(), r["id"]))
    return {
        "license": LICENSE,
        "built": datetime.now(UTC).date().isoformat(),
        "open_ranges": kept,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("advisory_dir", type=Path, help="a clone of github/advisory-database")
    parser.add_argument("--workers", type=int, default=16)
    args = parser.parse_args()
    root = args.advisory_dir
    if (root / "advisories" / "github-reviewed").is_dir():
        root = root / "advisories" / "github-reviewed"
    data = build(root, args.workers)
    OUT.write_text(json.dumps(data, separators=(",", ":"), ensure_ascii=False) + "\n", "utf-8")
    counts: dict[str, int] = {}
    for row in data["open_ranges"]:
        counts[row["ecosystem"]] = counts.get(row["ecosystem"], 0) + 1
    print(f"{len(data['open_ranges'])} open ranges: {counts}")


if __name__ == "__main__":
    main()
