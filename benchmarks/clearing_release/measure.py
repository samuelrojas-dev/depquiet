"""How often the highest fixed release of a package's alerts leaves one of them open.

Reads a clone of github.com/github/advisory-database. For each package, every release that its
reviewed advisories name (the bounds of their ranges) is taken as the installed one. Its alerts
are the advisories that cover it, and each has a fixed release. The highest of those is compared
with the same advisories, and then the one that ``depquiet.clears`` chooses.

Usage: python benchmarks/clearing_release/measure.py ADVISORY_DATABASE_DIR
"""

from __future__ import annotations

import collections
import json
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from depquiet.clears import _open, choose
from depquiet.corrections import normalize
from depquiet.models import version_key as shown_key
from depquiet.parsers.osv import _extract_fix_version
from depquiet.rangecheck_locks import version_key


def advisories(root: Path) -> dict[tuple[str, str], list[dict[str, Any]]]:
    found: dict[tuple[str, str], list[dict[str, Any]]] = collections.defaultdict(list)
    for path in sorted((root / "advisories" / "github-reviewed").rglob("*.json")):
        record = json.loads(path.read_text(encoding="utf-8"))
        if record.get("withdrawn"):
            continue
        for key in {
            (e["package"]["ecosystem"], normalize(e["package"]["ecosystem"], e["package"]["name"]))
            for e in record["affected"]
        }:
            found[key].append(record)
    return found


def releases(records: list[dict[str, Any]], ecosystem: str, name: str) -> set[str]:
    named = {
        str(bound)
        for record in records
        for entry in record["affected"]
        if entry["package"]["ecosystem"] == ecosystem
        and normalize(ecosystem, entry["package"]["name"]) == name
        for one in entry.get("ranges") or []
        for event in one["events"]
        for bound in event.values()
    }
    return {v for v in named if v != "0" and version_key(v, ecosystem) is not None}


def main(root: Path) -> None:
    looked = 0
    before: list[tuple[str, str]] = []
    after: list[tuple[str, str]] = []
    for (ecosystem, name), records in advisories(root).items():
        for installed in releases(records, ecosystem, name):
            alerts = [r for r in records if _open(r, name, installed, ecosystem)]
            fixes = [
                (r, fix)
                for r in alerts
                if (fix := _extract_fix_version(r, name, installed, ecosystem))
            ]
            if not fixes:
                continue
            looked += 1
            highest = max((fix for _, fix in fixes), key=shown_key)
            if not any(_open(r, name, highest, ecosystem) for r, _ in fixes):
                continue
            before.append((ecosystem, name))
            chosen, _ = choose(records, name, ecosystem, highest)
            if any(_open(r, name, chosen, ecosystem) for r, _ in fixes):
                after.append((ecosystem, name))
    print(f"{looked} releases with an alert that has a fix")
    for what, rows in (("highest fix", before), ("depquiet's choice", after)):
        print(f"{what}: an alert stays open in {len(rows)}, of {len(set(rows))} packages")
    print(*sorted(f"{ecosystem}:{name}" for ecosystem, name in set(before)), sep="\n")


if __name__ == "__main__":
    main(Path(sys.argv[1]))
