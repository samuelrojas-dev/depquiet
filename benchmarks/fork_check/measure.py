"""How often ``forkcheck`` is right, asked of published releases.

An advisory says which releases have the bug. This asks forkcheck about the code of a release, as if
it were a fork, and compares the answers. The release is left out of what forkcheck knows: it is not
compared with itself, and does not test the lines of the fix.

    python benchmarks/fork_check/measure.py DATABASE ECOSYSTEM ROWS.jsonl [ADVISORIES]

DATABASE is a clone of https://github.com/github/advisory-database. The advisories are a random
sample of the ones published since 2022 that give a fixed release. A second run with the same ROWS
file asks only about the ones that are not in it, and prints the totals of all. The ROWS are not
published: a wrong answer can be a release that its advisory is wrong about.
"""

from __future__ import annotations

import json
import random
import sys
from collections import Counter
from collections.abc import Iterable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from depquiet import forkcheck
from depquiet.forkcheck import HAS, LACKS, SEEMS, UNKNOWN
from depquiet.forkread import GitHub, Unreadable
from depquiet.rangecheck_locks import version_key

FIRST_YEAR = 2022
SEED = "fork check"
VERDICTS = (HAS, LACKS, SEEMS, UNKNOWN)
# What the advisory says of a release. A fix is copied to an older line, as it is to a fork.
AFFECTED, FIXED, BEFORE = "affected", "fixed", "before the bug"
OLDER = "fixed, of an older line"


def sample(database: Path, ecosystem: str, wanted: int) -> list[Path]:
    files = []
    for year in sorted((database / "advisories" / "github-reviewed").iterdir()):
        if int(year.name) >= FIRST_YEAR:
            files += sorted(year.rglob("*.json"))
    random.Random(SEED).shuffle(files)
    out: list[Path] = []
    for file in files:
        text = file.read_text(encoding="utf-8")
        named = f'"ecosystem": "{ecosystem}"' in text
        if named and '"fixed"' in text and '"withdrawn"' not in text:
            out.append(file)
        if len(out) == wanted:
            break
    return out


def ask(file: Path, ecosystem: str) -> dict[str, Any]:
    """What forkcheck says of up to 20 releases, and what the advisory says."""
    record = json.loads(file.read_text(encoding="utf-8"))
    chance = random.Random(record["id"])
    named = [a for a in record["affected"] if a["package"]["ecosystem"] == ecosystem]
    package = chance.choice(sorted({a["package"]["name"] for a in named}))
    entries = [a for a in named if a["package"]["name"] == package]
    row: dict[str, Any] = {"id": record["id"], "package": package, "answers": []}

    web = GitHub()
    found = forkcheck.find_fixes(record, package, ecosystem, web)
    if not found:
        return {**row, "why": "nothing tells an affected release from a fixed one"}
    row["how"] = "releases" if found.between else "commit"

    repository = "/".join(found.url.split("/")[3:5])
    lists = forkcheck.releases(package, ecosystem, repository, web.tags)
    with_ranges = (k for k in lists if forkcheck.boundaries(entries, ecosystem, k))
    known = next(with_ranges, lists[0] if lists else [])
    affected, clean = forkcheck.judged(entries, ecosystem, known)
    if not affected:
        return {**row, "why": "no tag of an affected release"}

    def key(release: forkcheck.Release) -> tuple[Any, ...]:
        return version_key(release.version, ecosystem) or ()

    before = [r for r in clean if key(r) < key(affected[0])]
    fixed = [r for r in clean if key(r) > key(affected[-1])]
    older = [r for r in clean if key(affected[0]) < key(r) < key(affected[-1])]
    groups = {
        AFFECTED: {affected[0], affected[len(affected) // 2], affected[-1]},
        FIXED: {*fixed[:2], *fixed[-1:]},
        OLDER: {*older[:1], *older[-1:]},
        BEFORE: {*before[:1], *before[-1:]},
    }
    for truth, some, more in ((AFFECTED, affected, 4), (FIXED, fixed, 3), (OLDER, older, 3)):
        groups[truth] |= set(chance.sample(some, min(more, len(some))))
    for truth, some in groups.items():
        for release in sorted(some, key=key):
            left = forkcheck.find_fixes(record, package, ecosystem, web, without=release.version)
            said = forkcheck.judge(left, web.tree(repository, release.ref), web)
            shown = [said.same_as, len(said.files), said.old, said.new, said.letters]
            row["answers"].append([truth, said.verdict, release.version, *shown])
    return row


def totals(rows: Iterable[dict[str, Any]]) -> str:
    """The answers, as the tables of README.md."""
    rows = list(rows)
    why = Counter(row["why"] for row in rows if "why" in row)
    out = [f"{len(rows)} advisories"]
    out += [f"  not asked, {reason}: {n}" for reason, n in why.most_common()]
    out += ["", f"| | The release is | Asked | {' | '.join(VERDICTS)} |"]
    out.append("|---|---|--:|--:|--:|--:|--:|")
    for how in ("commit", "releases"):
        some = [row for row in rows if row.get("how") == how and row["answers"]]
        for truth in (AFFECTED, FIXED, OLDER, BEFORE):
            said = Counter(a[1] for row in some for a in row["answers"] if a[0] == truth)
            n = sum(said.values())
            shares = [f"{said[v]} ({said[v] / n:.1%})" for v in VERDICTS if n]
            if shares:
                asked = [f"{how}, {len(some)} advisories", truth, str(n), *shares]
                out.append(f"| {' | '.join(asked)} |")
    return "\n".join(out)


def main(database: str, ecosystem: str, rows: str, wanted: str = "400") -> None:
    file = Path(rows)
    old = file.read_text(encoding="utf-8").splitlines() if file.exists() else []
    done = {json.loads(line)["id"] for line in old}
    todo = [p for p in sample(Path(database), ecosystem, int(wanted)) if p.stem not in done]

    def safe(path: Path) -> dict[str, Any]:
        try:
            return ask(path, ecosystem)
        except Unreadable:
            return {"id": path.stem, "answers": [], "why": "GitHub did not answer"}

    with ThreadPoolExecutor(8) as pool, file.open("a", encoding="utf-8") as out:
        for row in pool.map(safe, todo):
            out.write(json.dumps(row) + "\n")
            out.flush()
    print(ecosystem)
    print(totals(json.loads(line) for line in file.read_text(encoding="utf-8").splitlines()))


if __name__ == "__main__":
    main(*sys.argv[1:])
