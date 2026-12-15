"""Build the list of Go advisories naming a module path their major was never published under.

A Go module at major version 2 or above has its own path: release 2.0.3 of
``github.com/foo/bar`` is published as ``github.com/foo/bar/v2``, and ``github.com/foo/bar``
itself never has a 2.0.3 (unless it has no ``go.mod``, the ``+incompatible`` case). Matching is
by exact path, so an advisory that names ``github.com/foo/bar`` with "fixed in 2.0.3" reaches
nobody: no lockfile holds ``github.com/foo/bar`` at a 2.x release, and the projects that do lock
``github.com/foo/bar/v2`` below 2.0.3 are reported clean. The range study found this in GitHub's
advisories for Dgraph 24 (December 2026); a scan of every reviewed Go advisory found it in more.

This script reads GitHub's reviewed advisories (a clone of github/advisory-database) and keeps a
package entry when all of these hold:

- it names a path with no ``/vN`` suffix, and a bound of one of its ranges (introduced, fixed or
  last_affected) is a release of major version N >= 2;
- the module proxy has no release of that major on the named path (not even ``+incompatible``),
  so the bound cannot mean the named path;
- the proxy serves ``PATH/vN`` releases inside the range, and the ``go.mod`` of the newest one
  declares ``module PATH/vN`` (releases a repository tagged before it moved to ``/vN`` are not
  installable under that path, and are left out: OpenBao's 2.0 to 2.6, December 2026). When it
  declares another path that ends in ``/vN`` (``d7y.io/dragonfly/v2`` for Dragonfly, a renamed
  repository), that path is the module, checked the same way;
- neither this advisory nor another with a shared alias names ``PATH/vN``;
- ``module_paths_checked.json`` does not record it as read by hand and right as it is.

It writes ``../src/depquiet/data/module_paths.json``, which ``depquiet scan`` checks lockfiles
against with no network. For each entry it also records the Go vulnerability database ids that
name ``PATH/vN`` (govulncheck and OSV.dev report those releases; tools that read GitHub's
advisory, such as Dependabot, do not).

Usage: python corrections/module_paths.py ADVISORY_DATABASE_DIR [--workers N]
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "src"))

from depquiet.rangecheck_locks import covered, vkey  # noqa: E402

OUT = HERE.parent / "src" / "depquiet" / "data" / "module_paths.json"
CHECKED = HERE / "module_paths_checked.json"
UA = {"User-Agent": "depquiet-module-paths (https://github.com/samuelrojas-dev/depquiet)"}
PROXY = "https://proxy.golang.org"
LICENSE = (
    "CC-BY-4.0: includes data from the GitHub Advisory Database (CC-BY-4.0). "
    "See corrections/LICENSE.md."
)
_SUFFIX = re.compile(r"/v\d+(/|$)")
_PSEUDO = re.compile(r"\d{14}-[0-9a-f]{12}$")


def _get(url: str) -> str | None:
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=60) as r:
            return r.read().decode("utf-8", "replace")
    except Exception:
        return None


def _escape(path: str) -> str:
    """The proxy's case encoding: an upper-case letter becomes ``!`` and its lower case."""
    return re.sub(r"[A-Z]", lambda m: "!" + m.group(0).lower(), path)


def _versions(module: str) -> list[str]:
    text = _get(f"{PROXY}/{_escape(module)}/@v/list") or ""
    return [v for v in text.split() if v]


def _declared(module: str, version: str) -> str:
    """The module path the ``go.mod`` of ``module`` at ``version`` declares, or ""."""
    text = _get(f"{PROXY}/{_escape(module)}/@v/{version}.mod") or ""
    for line in text.splitlines():
        line = line.split("//")[0].strip()
        if line.startswith("module "):
            return line.split()[1].strip('"')
    return ""


def _major(version: str) -> int | None:
    m = re.match(r"v?(\d+)\.", version)
    return int(m.group(1)) if m else None


def _majors(entry: dict[str, Any]) -> set[int]:
    """Majors >= 2 that the entry's range bounds name (pseudo-versions left out)."""
    out: set[int] = set()
    for rng in entry.get("ranges", []):
        for event in rng.get("events", []):
            for value in event.values():
                if not isinstance(value, str) or value == "0" or _PSEUDO.search(value):
                    continue
                major = _major(value)
                if major is not None and major >= 2:
                    out.add(major)
    return out


def candidates(db: Path) -> list[dict[str, Any]]:
    """Go package entries that name a bare path with a range bound of major >= 2."""
    names_by_alias: dict[str, set[str]] = {}
    rows: list[dict[str, Any]] = []
    for path in sorted((db / "advisories" / "github-reviewed").glob("**/GHSA-*.json")):
        adv = json.loads(path.read_text("utf-8"))
        if adv.get("withdrawn"):
            continue
        go = [e for e in adv.get("affected", []) if e["package"]["ecosystem"] == "Go"]
        if not go:
            continue
        names = {e["package"]["name"] for e in go}
        for alias in [adv["id"], *adv.get("aliases", [])]:
            names_by_alias.setdefault(alias, set()).update(names)
        for entry in go:
            name = entry["package"]["name"]
            if _SUFFIX.search(name):
                continue
            for major in sorted(_majors(entry)):
                rows.append(
                    {
                        "id": adv["id"],
                        "aliases": adv.get("aliases", []),
                        "severity": (adv.get("database_specific") or {}).get("severity") or "",
                        "summary": adv.get("summary") or "",
                        "published": adv.get("published", "")[:10],
                        "named": name,
                        "module": f"{name}/v{major}",
                        "major": major,
                        "names": sorted(names),
                        "ranges": entry.get("ranges", []),
                    }
                )
    for row in rows:
        row["alias_names"] = sorted(
            set().union(*(names_by_alias.get(a, set()) for a in [row["id"], *row["aliases"]]))
        )
    return rows


def verify(row: dict[str, Any]) -> dict[str, Any] | None:
    """The row with its in-range releases, or None when the named path is right after all."""
    module, major = row["module"], row["major"]
    if module in row["alias_names"]:
        return None  # this advisory, or another with a shared alias, names it
    if any(_major(v) == major for v in _versions(row["named"])):
        return None  # the named path has releases of this major (+incompatible): it is right
    inside = _inside(module, major, row["ranges"])
    if not inside:
        return None
    declared = _declared(module, inside[-1])
    if declared != module:
        # The repository publishes the major under another path (d7y.io/dragonfly/v2 for
        # github.com/dragonflyoss/dragonfly, a renamed repository): check that one instead.
        if not declared.endswith(f"/v{major}") or declared in row["alias_names"]:
            return None
        module, inside = declared, _inside(declared, major, row["ranges"])
        if not inside or _declared(module, inside[-1]) != module:
            return None
    return {k: row[k] for k in ("id", "aliases", "severity", "summary", "published", "named")} | {
        "module": module,
        "ranges": row["ranges"],
        "releases_in_range": len(inside),
        "newest_in_range": inside[-1],
    }


def _inside(module: str, major: int, ranges: list[dict[str, Any]]) -> list[str]:
    """Releases of ``module`` at ``major`` that ``ranges`` cover, oldest first."""
    entry = {"package": {"ecosystem": "Go", "name": module}, "ranges": ranges}
    return sorted(
        (
            v
            for v in _versions(module)
            if vkey(v.removeprefix("v")) is not None
            and _major(v) == major
            and covered([entry], v.removeprefix("v"))
        ),
        key=lambda v: vkey(v.removeprefix("v")) or (),
    )


def go_ids(row: dict[str, Any]) -> list[str]:
    """Go vulnerability database ids (via OSV.dev) whose record names the row's module."""
    out = []
    for alias in row["aliases"] + [row["id"]]:
        rec = _get(f"https://api.osv.dev/v1/vulns/{alias}")
        if not rec:
            continue
        for gid in json.loads(rec).get("aliases", []) + json.loads(rec).get("related", []):
            if not gid.startswith("GO-") or gid in out:
                continue
            go = _get(f"https://api.osv.dev/v1/vulns/{gid}")
            if go and any(
                a["package"]["name"] == row["module"] for a in json.loads(go).get("affected", [])
            ):
                out.append(gid)
        break  # the GHSA record's own aliases are enough
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("db", type=Path)
    ap.add_argument("--workers", type=int, default=16)
    args = ap.parse_args()
    checked = json.loads(CHECKED.read_text("utf-8"))["right_as_is"]
    rows = [r for r in candidates(args.db) if r["id"] not in checked]
    with ThreadPoolExecutor(args.workers) as ex:
        kept = [r for r in ex.map(verify, rows) if r]
        for row, ids in zip(kept, ex.map(go_ids, kept), strict=True):
            row["go_vulndb"] = ids
    kept.sort(key=lambda r: (r["module"].lower(), r["id"]))
    OUT.write_text(
        json.dumps(
            {
                "built": datetime.now(UTC).strftime("%Y-%m-%d"),
                "license": LICENSE,
                "module_paths": kept,
            },
            indent=1,
            ensure_ascii=False,
        )
        + "\n",
        "utf-8",
    )
    print(
        f"{len(rows)} candidate entries, {len(kept)} kept "
        f"({len({r['id'] for r in kept})} advisories, {len({r['module'] for r in kept})} modules)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
