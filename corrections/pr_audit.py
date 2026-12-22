"""Check that each open pull request still says what its record says.

GitHub's *Suggest improvements* form can drop or keep more than the person sending it expects:
it can leave the old range next to the new one, or keep the old fixed release. A correction like
that would be merged with the mistake it was sent to fix. This reads the advisory file in every
open pull request and compares its packages and ranges with ``corrections.json``.

    python corrections/pr_audit.py CLONE_OF_ADVISORY_DATABASE [--json]

Exits 1 when a difference is not listed in ``pr_audit_known.json``.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
KNOWN = HERE / "pr_audit_known.json"
REMOTE = "https://github.com/github/advisory-database"
PULL = REMOTE + "/pull/"

Row = tuple[str, str, tuple[tuple[str, str], ...]]


def rows(affected: list[dict[str, Any]]) -> list[Row]:
    """One (ecosystem, package, events) per range, in a stable order."""
    out: list[Row] = []
    for a in affected:
        pkg = a.get("package", {})
        for r in a.get("ranges", []):
            events = tuple((k, str(v)) for e in r.get("events", []) for k, v in e.items())
            out.append((pkg.get("ecosystem", ""), pkg.get("name", ""), events))
    return sorted(out)


def compare(record: dict[str, Any], advisory: dict[str, Any]) -> dict[str, list[Row]] | None:
    """What only the pull request says and what only the record says; None when they agree."""
    ours, theirs = rows(record["affected"]), rows(advisory["affected"])
    if ours == theirs:
        return None
    # A repeated row is a difference too, so count rows instead of comparing sets.
    return {
        "only_in_pr": [r for r in set(theirs) if theirs.count(r) > ours.count(r)],
        "only_in_record": [r for r in set(ours) if ours.count(r) > theirs.count(r)],
    }


def _git(clone: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["git", "-C", str(clone), *args], capture_output=True, text=True)


def fetch(clone: Path, numbers: list[str], batch: int = 25) -> None:
    """Fetch the pull requests' refs, many at a time; one missing ref makes git drop its batch."""

    def get(wanted: list[str], side: str) -> bool:
        specs = [f"+pull/{n}/{side}:refs/pr-audit/{n}" for n in wanted]
        return not _git(clone, "fetch", "-q", "--depth", "1", REMOTE, *specs).returncode

    for i in range(0, len(numbers), batch):
        group = numbers[i : i + batch]
        if not get(group, "head"):
            for n in group:  # GitHub sometimes serves only one of a pull request's two refs
                get([n], "head") or get([n], "merge")


def pr_advisory(clone: Path, number: str, path: str) -> dict[str, Any] | None:
    """The advisory file as pull request ``number`` leaves it, or None when it can't be read."""
    shown = _git(clone, "show", f"refs/pr-audit/{number}:advisories/github-reviewed/{path}")
    return None if shown.returncode else json.loads(shown.stdout)


def is_open(record: dict[str, Any]) -> bool:
    return record["status"] == "open" and record["correction"].startswith(PULL)


def audit(records: list[dict[str, Any]], read) -> list[dict[str, Any]]:
    """``read(number, path)`` returns the pull request's advisory or None."""
    found = []
    for c in records:
        if not is_open(c):
            continue
        number = c["correction"].removeprefix(PULL)
        advisory = read(number, c["path"])
        if advisory is None:
            found.append({"id": c["id"], "pr": number, "unread": True})
        elif diff := compare(c, advisory):
            found.append({"id": c["id"], "pr": number, **diff})
    return found


def _show(row: Row) -> str:
    return f"{row[1]} " + ", ".join(f"{k} {v}" for k, v in row[2])


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("clone", type=Path)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()
    records = json.loads((HERE / "corrections.json").read_text())["corrections"]
    known = json.loads(KNOWN.read_text()) if KNOWN.exists() else {}
    fetch(args.clone, [c["correction"].removeprefix(PULL) for c in records if is_open(c)])
    found = audit(records, lambda n, p: pr_advisory(args.clone, n, p))
    if args.json:
        print(json.dumps(found, indent=1))
    else:
        for f in found:
            note = f" (known: {known[f['pr']]})" if f["pr"] in known else ""
            print(f"#{f['pr']} {f['id']}{note}")
            if f.get("unread"):
                print("  could not read the pull request")
            for r in f.get("only_in_pr", []):
                print(f"  only in the pull request: {_show(r)}")
            for r in f.get("only_in_record", []):
                print(f"  only in the record: {_show(r)}")
        print(f"{len(found)} open pull requests differ from their record")
    return 1 if any(f["pr"] not in known for f in found) else 0


if __name__ == "__main__":
    sys.exit(main())
