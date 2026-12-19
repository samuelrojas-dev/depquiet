"""Rank npm advisories whose range starts at a new major, by use of the major before it.

Several of the late ranges found so far share one shape: the advisory starts at ``N.0.0`` and
lists nothing below it, though the previous major has the same code and is still downloaded a
lot (node-tar 6.x, Handlebars 3.x, glob-parent 3.1.0). This script lists every reviewed npm
advisory with that shape and the last week's downloads of the previous major, most downloaded
first, so the hand checks start where a wrong range leaves the most installs without a warning.

A range that starts at a major is often right: the bug may come with code new in that major
(minimatch's ``optimizationLevel`` in 7.0.0). Every row is a place to look, not a finding.

Usage: python corrections/major_gap.py ADVISORY_DATABASE_DIR [--top 60] [--out gaps.json]
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "src"))
sys.path.insert(0, str(HERE))

import fixed_in_release as fir  # noqa: E402
import impact  # noqa: E402
import introduced_late as il  # noqa: E402

from depquiet.rangecheck_locks import version_key  # noqa: E402

MAJOR_START = re.compile(r"(\d+)\.0\.0")


def gaps(root: Path) -> list[tuple[dict[str, Any], str, int]]:
    """(advisory, package, major) for npm ranges that start at ``major.0.0`` with nothing below."""
    out = []
    for adv in fir.advisories(root, "0000", "9999"):
        for _, name, start, ranges in il.starts(adv, ("npm",)):
            m = MAJOR_START.fullmatch(start)
            if not m or int(m.group(1)) < 1:
                continue
            key = version_key(start, "npm")
            starts = [
                e["introduced"]
                for r in ranges["ranges"]
                for e in r.get("events", [])
                if "introduced" in e and e["introduced"] != start
            ]
            if any(s == "0" or (version_key(s, "npm") or key) < key for s in starts):
                continue  # an older line is already listed
            out.append((adv, name, int(m.group(1))))
    return out


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("database", type=Path)
    parser.add_argument("--top", type=int, default=60)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    found = gaps(args.database)
    counts: dict[str, dict[str, int | None]] = {}
    rows = []
    for adv, name, major in found:
        if name not in counts:
            try:
                counts[name] = impact.versions("npm", name)
            except (OSError, ValueError, KeyError) as err:
                print(f"{name}: {err}", file=sys.stderr)
                counts[name] = {}
        prev = {v: n for v, n in counts[name].items() if v.split(".")[0] == str(major - 1)}
        stable = [v for v in prev if not il.is_prerelease(v)]
        if not stable:
            continue
        rows.append(
            {
                "id": adv["id"],
                "severity": (adv.get("database_specific") or {}).get("severity", ""),
                "package": name,
                "starts_at": f"{major}.0.0",
                "previous_major_last": max(stable, key=lambda v: version_key(v, "npm")),
                "previous_major_downloads_last_week": sum(n or 0 for n in prev.values()),
                "fix_commits": len(il.fix_commits(adv)),
                "summary": adv.get("summary", ""),
            }
        )
    rows.sort(key=lambda r: -r["previous_major_downloads_last_week"])
    if args.out:
        args.out.write_text(json.dumps(rows, indent=1) + "\n")
    print(
        f"{len(found)} npm ranges start at a major with nothing below;"
        f" {len(rows)} have an older major"
    )
    for r in rows[: args.top]:
        print(
            f"{r['previous_major_downloads_last_week']:>12,}  {r['id']} ({r['severity'].lower()})"
            f" {r['package']} starts at {r['starts_at']}; last of the previous major:"
            f" {r['previous_major_last']}; {r['fix_commits']} fix commit(s) | {r['summary'][:70]}"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
