"""How many downloads the releases our open corrections add had.

For each open correction, this lists every release of the package that depquiet reports for
it (``depquiet.corrections.check``: the corrected range covers it and GitHub's range does not)
and adds up those releases' downloads, from the one source per registry that counts downloads
by version:

- npm: the last week (``api.npmjs.org/versions``);
- crates.io: the last 90 days (``/crates/{name}/{version}/downloads``);
- RubyGems and NuGet: all time (the only per-version count they publish).

PyPI, Go, Maven and Packagist publish no per-version counts that can be read without an
account, so their corrections get the number of releases only. A download is not a user (CI
systems download the same release many times), so the counts say how much a release is
fetched, not how many projects depend on it.

Usage: python corrections/impact.py [--out impact.json]
"""

from __future__ import annotations

import argparse
import json
import sys
import time
import urllib.error
import urllib.request
from collections import defaultdict
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "src"))

from depquiet import corrections as dc  # noqa: E402

UA = {"User-Agent": "depquiet-corrections (https://github.com/samuelrojas-dev/depquiet)"}
PERIOD = {
    "npm": "last week",
    "crates.io": "last 90 days",
    "RubyGems": "all time",
    "NuGet": "all time",
}


def get(url: str, tries: int = 6) -> Any:
    """GET a JSON document, waiting out rate limits (HTTP 429) as the server asks."""
    for attempt in range(tries):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=60) as r:
                return json.load(r)
        except urllib.error.HTTPError as err:
            if err.code != 429 or attempt == tries - 1:
                raise
            wait = err.headers.get("Retry-After", "")
            time.sleep(int(wait) if wait.isdigit() else 2 ** (attempt + 2))
    raise OSError(f"{url}: still rate limited")


def versions(ecosystem: str, name: str) -> dict[str, int | None]:
    """{version: downloads in PERIOD[ecosystem], or None where no count is published}."""
    if ecosystem == "npm":
        meta = get(f"https://registry.npmjs.org/{name.replace('/', '%2F')}")
        counts: dict[str, int] = {}
        try:
            counts = get(f"https://api.npmjs.org/versions/{name.replace('/', '%2F')}/last-week")[
                "downloads"
            ]
        except OSError as err:
            print(f"{name}: no per-version downloads ({err})", file=sys.stderr)
        return {v: counts.get(v) if counts else None for v in meta.get("versions", {})}
    if ecosystem == "crates.io":
        # The crate-wide endpoint covers only its most downloaded releases; counts are read
        # per release, and only for the releases a correction adds (see impact()).
        out: dict[str, int | None] = {}
        url = f"https://crates.io/api/v1/crates/{name}/versions?per_page=100"
        while url:
            page = get(url)
            out.update({v["num"]: None for v in page["versions"]})
            nxt = (page.get("meta") or {}).get("next_page")
            url = f"https://crates.io/api/v1/crates/{name}/versions{nxt}" if nxt else ""
        return out
    if ecosystem == "RubyGems":
        return {
            v["number"]: v["downloads_count"]
            for v in get(f"https://rubygems.org/api/v1/versions/{name}.json")
        }
    if ecosystem == "NuGet":
        data = get(
            f"https://azuresearch-usnc.nuget.org/query?q=packageid:{name}&prerelease=true&semVerLevel=2.0.0"
        )
        hit = next((d for d in data["data"] if d["id"].lower() == name.lower()), None)
        return {v["version"]: v["downloads"] for v in hit["versions"]} if hit else {}
    if ecosystem == "PyPI":
        return {
            v: None
            for v, files in get(f"https://pypi.org/pypi/{name}/json")["releases"].items()
            if files
        }
    if ecosystem == "Go":
        with urllib.request.urlopen(
            f"https://proxy.golang.org/{name.lower()}/@v/list", timeout=60
        ) as r:
            return {v.removeprefix("v"): None for v in r.read().decode().split()}
    if ecosystem == "Packagist":
        pkgs = get(f"https://repo.packagist.org/p2/{name}.json")["packages"][name]
        return {p["version"].removeprefix("v"): None for p in pkgs}
    return {}


def impact(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out = []
    cache: dict[tuple[str, str], dict[str, int | None]] = {}
    for rec in rows:
        if rec.get("status") != "open":
            continue
        packages = {(a["package"]["ecosystem"], a["package"]["name"]) for a in rec["affected"]}
        for ecosystem, name in sorted(packages):
            try:
                if (ecosystem, name) not in cache:
                    cache[ecosystem, name] = versions(ecosystem, name)
                known = dict(cache[ecosystem, name])
            except (OSError, ValueError, KeyError) as err:
                print(f"{rec['id']} {name}: {err}", file=sys.stderr)
                continue
            added = [
                v for v in known if any(c.id == rec["id"] for c in dc.check([(name, v, ecosystem)]))
            ]
            if ecosystem == "crates.io":
                for v in added:
                    if cache[ecosystem, name].get(v) is not None:
                        known[v] = cache[ecosystem, name][v]
                        continue
                    rows = get(f"https://crates.io/api/v1/crates/{name}/{v}/downloads")
                    known[v] = sum(d["downloads"] for d in rows["version_downloads"])
                    cache[ecosystem, name][v] = known[v]
            counts = [known[v] for v in added if known[v] is not None]
            out.append(
                {
                    "id": rec["id"],
                    "correction": rec["correction"],
                    "severity": rec["severity"],
                    "ecosystem": ecosystem,
                    "package": name,
                    "releases_added": len(added),
                    "added": {v: known[v] for v in added},
                    "downloads": sum(counts) if counts else None,
                    "period": PERIOD.get(ecosystem, ""),
                }
            )
    return out


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    rows = json.loads((HERE / "corrections.json").read_text())["corrections"]
    found = impact(rows)
    if args.out:
        args.out.write_text(json.dumps(found, indent=1) + "\n")
    # A release left out by several advisories is counted once.
    seen: dict[tuple[str, str, str], int] = {}
    for r in found:
        for v, n in r["added"].items():
            if n:
                seen[r["ecosystem"], r["package"], v] = n
    totals: dict[str, int] = defaultdict(int)
    for (ecosystem, _, _), n in seen.items():
        totals[f"{ecosystem} ({PERIOD[ecosystem]})"] += n
    print(f"{len(found)} package entries of open corrections")
    for label, n in sorted(totals.items()):
        print(
            f"- {label}: {n:,} downloads of releases GitHub's ranges leave out (each release once)"
        )
    print()
    for r in sorted(found, key=lambda r: -(r["downloads"] or 0)):
        if r["releases_added"]:
            dl = "n/a" if r["downloads"] is None else f"{r['downloads']:,} ({r['period']})"
            print(
                f"{r['id']} {r['ecosystem']} {r['package']}: {r['releases_added']} releases, {dl}"
            )
    return 0


if __name__ == "__main__":
    sys.exit(main())
