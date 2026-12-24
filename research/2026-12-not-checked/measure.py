"""How many popular projects lock a package that does not come from a registry?

    python measure.py REPOSITORIES.json ROWS.jsonl [--workers 6]

``REPOSITORIES.json`` is a list of ``[full name, {"lang": ...}]``. For each one this fetches the
lockfiles of its default branch (nothing is installed or run), and reads them with depquiet:
the packages from git, a URL, a file, a branch or a fork, the alerts of the ones with a version
number, and the ones without a number that may lack the fix of an advisory.

The rows name projects and what they may be exposed to, so they are not published. ``--count``
prints the totals of a finished file, which are in the README.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import signal
import subprocess
import tempfile
from collections import Counter
from concurrent.futures import ProcessPoolExecutor, as_completed
from pathlib import Path
from typing import Any

from depquiet import elsewhere
from depquiet.history import _TEST_DATA
from depquiet.parsers.osv import _LOCKFILE_PARSERS, osv_alerts

NAMES = {name for name, _ in _LOCKFILE_PARSERS} | {"go.mod"}
FOLDERS = 60  # of one repository, the ones nearest to its root


def measure(repository: str) -> dict[str, Any]:
    row: dict[str, Any] = {"repository": repository, "folders": 0, "apart": []}
    row |= {"alerts": [], "not_checked": []}
    quiet = {**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_LFS_SKIP_SMUDGE": "1"}
    with tempfile.TemporaryDirectory(prefix="depquiet-") as tmp:

        def git(*args: str) -> str:
            command = ["git", "-C", tmp, *args]
            return subprocess.run(
                command, capture_output=True, text=True, timeout=150, env=quiet, check=True
            ).stdout

        url = f"https://github.com/{repository}.git"
        git("clone", "-q", "--depth", "1", "--filter=blob:none", "--no-checkout", url, ".")
        paths = git("ls-tree", "-r", "--name-only", "-z", "HEAD").split("\0")
        mine = [
            p
            for p in paths
            if p.rpartition("/")[2] in NAMES
            and not _TEST_DATA.search(p)
            and not re.search(r"(^|/)(node_modules|vendor)/", p)
        ]
        folders = sorted({p.rpartition("/")[0] for p in mine}, key=lambda f: (f.count("/"), f))
        folders = folders[:FOLDERS]
        chosen = [p for p in mine if p.rpartition("/")[0] in folders]
        if not chosen:
            return row
        git("checkout", "-q", "HEAD", "--", *chosen)
        found: dict[elsewhere.Elsewhere, None] = {}
        for folder in folders:
            here = Path(tmp, folder)
            if any((here / name).is_file() for name in NAMES - {"go.mod"}):
                row["folders"] += 1
                found |= dict.fromkeys(elsewhere.read(here))
        found = dict.fromkeys(elsewhere.name_them(found))
        row["apart"] = [
            [e.ecosystem, e.package, e.version, e.source, e.branch, e.fork] for e in found
        ]
        listed = elsewhere.numbered(found)
        for alert in osv_alerts(listed) if listed else []:
            if not alert.malware and not alert.outside_range:
                named = (alert.package, alert.version)
                one = next(e for e in found if (e.package, e.version) == named)
                row["alerts"].append(
                    [one.ecosystem, one.package, one.version, alert.cve, elsewhere.is_fork(one)]
                )
        row["not_checked"] = [n.to_dict() for n in elsewhere.unknown(found)]
    return row


def one(item: tuple[str, dict[str, Any]]) -> dict[str, Any]:
    def late(*_: Any) -> None:
        raise TimeoutError("took too long")

    signal.signal(signal.SIGALRM, late)
    signal.alarm(300)
    try:
        return {"lang": item[1]["lang"], **measure(item[0])}
    except Exception as err:  # one project must not stop the rest
        return {"lang": item[1]["lang"], "repository": item[0], "error": repr(err)[:200]}
    finally:
        signal.alarm(0)


def count(rows: list[dict[str, Any]]) -> None:
    read = [r for r in rows if "error" not in r and r["folders"]]
    print(f"{len(rows)} projects, {len(rows) - len(read)} without a lockfile or not read")
    groups = {"all": read}
    for row in read:
        groups.setdefault(row["lang"], []).append(row)
    for name, some in groups.items():
        apart = [r for r in some if r["apart"]]
        without = [r for r in some if any(not p[2] for p in r["apart"])]
        print(
            f"{name}: {len(some)} with a lockfile; "
            f"{len(apart)} take one from elsewhere, {len(without)} one without a number; "
            f"{sum(bool(r['alerts']) for r in some)} have an alert on one, "
            f"{sum(bool(r['not_checked']) for r in some)} have one not checked, "
            f"{sum(any(n['advisories'] for n in r['not_checked']) for r in some)} with advisories"
        )
    for start in ("git, ", "the fork ", "the folder ", "the file "):
        n = sum(any(p[3].startswith(start) for p in r["apart"]) for r in read)
        print(f"  {n} projects take one from: {start.strip(', ')}")
    kinds = Counter(
        (p[0], "fork or folder" if p[5] else "branch" if p[4] else "number" if p[2] else "commit")
        for r in read
        for p in r["apart"]
    )
    for kind, n in kinds.most_common():
        print(f"  {kind[0] or 'no name'}, {kind[1]}: {n}")


def main() -> None:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("repositories", type=Path)
    parser.add_argument("rows", type=Path)
    parser.add_argument("--workers", type=int, default=6)
    parser.add_argument("--count", action="store_true", help="print the totals of ROWS and stop")
    args = parser.parse_args()
    rows = []
    if args.rows.exists():
        rows = [json.loads(line) for line in args.rows.read_text("utf-8").splitlines()]
    if not args.count:
        done = {row["repository"] for row in rows}
        todo = [r for r in json.loads(args.repositories.read_text("utf-8")) if r[0] not in done]
        with (
            ProcessPoolExecutor(args.workers) as pool,
            args.rows.open("a", encoding="utf-8") as out,
        ):
            for future in as_completed([pool.submit(one, item) for item in todo]):
                rows.append(future.result())
                out.write(json.dumps(rows[-1]) + "\n")
                out.flush()
    count(rows)


if __name__ == "__main__":
    main()
