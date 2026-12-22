"""Check that each open pull request still says what its record says.

GitHub's *Suggest improvements* form can drop or keep more than the person sending it expects:
it can leave the old range next to the new one, or keep the old fixed release. A correction like
that would be merged with the mistake it was sent to fix. This reads the advisory file in every
open pull request and compares its packages and ranges with ``corrections.json``.

The form also holds one CVSS vector and rejects threat metrics (``E:``), so a pull request that
only meant to change a range can lose part of the severity. Those are listed too, and do not
fail the check: the form gives no way to avoid it (github/advisory-database#9628 and #5357).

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


def read_all(clone: Path, wanted: list[tuple[str, str]]) -> dict[str, dict[str, Any]]:
    """{number: the advisory as the pull request leaves it}, for each (number, path) readable.

    One ``git cat-file`` for all: in a partial clone git takes about a second to open a blob.
    """
    blobs: dict[str, str] = {}
    for n, path in wanted:
        spec = f"refs/pr-audit/{n}:advisories/github-reviewed/{path}"
        if blob := _git(clone, "rev-parse", "-q", "--verify", spec).stdout.strip():
            blobs[n] = blob
    if not blobs:
        return {}
    _git(clone, "fetch", "-q", "--no-write-fetch-head", REMOTE, *sorted(set(blobs.values())))
    out = subprocess.run(
        ["git", "-C", str(clone), "cat-file", "--batch"],
        input="\n".join(blobs.values()).encode() + b"\n",
        capture_output=True,
    ).stdout
    found, at = {}, 0
    for n in blobs:
        end = out.index(b"\n", at)
        header = out[at:end].split()
        at = end + 1
        if header[-1:] == [b"missing"]:
            continue
        size = int(header[2])
        found[n] = json.loads(out[at : at + size])
        at += size + 1
    return found


def lost_severity(advisory: dict[str, Any], current: dict[str, Any]) -> list[str]:
    """CVSS vectors the advisory has today that the pull request would drop or change."""
    kept = {s["score"] for s in advisory.get("severity", [])}
    return [s["score"] for s in current.get("severity", []) if s["score"] not in kept]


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
    records = json.loads((HERE / "corrections.json").read_text(encoding="utf-8"))["corrections"]
    known = json.loads(KNOWN.read_text(encoding="utf-8")) if KNOWN.exists() else {}
    wanted = [(c["correction"].removeprefix(PULL), c["path"]) for c in records if is_open(c)]
    fetch(args.clone, [n for n, _ in wanted])
    proposals = read_all(args.clone, wanted)
    found = audit(records, lambda n, p: proposals.get(n))
    severity = []
    for c in filter(is_open, records):
        number = c["correction"].removeprefix(PULL)
        proposed = proposals.get(number)
        now = args.clone / "advisories" / "github-reviewed" / c["path"]
        if not proposed or not now.exists():
            continue
        if lost := lost_severity(proposed, json.loads(now.read_text(encoding="utf-8"))):
            severity.append({"id": c["id"], "pr": number, "lost": lost})
    if args.json:
        print(json.dumps({"differ": found, "severity": severity}, indent=1))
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
        for r in severity:
            print(f"#{r['pr']} {r['id']} would drop {', '.join(r['lost'])}")
        print(f"{len(severity)} open pull requests lost part of the advisory's CVSS")
    return 1 if any(f["pr"] not in known for f in found) else 0


if __name__ == "__main__":
    sys.exit(main())
