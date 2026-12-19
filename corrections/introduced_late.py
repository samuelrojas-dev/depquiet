"""Find GitHub advisories whose range starts too late.

An advisory's range says which release first had the bug. When an older release already
had the same code, the range leaves it out, and every scanner that reads the advisory reports
it clean. GHSA-ww39-953v-wcq6 was moved to start glob-parent at 4.0.0, where the vulnerable
regex was hoisted into a variable, though 3.1.0 already ran it inline. GHSA-rgjp-p5j7-w36x
started node-tar at 7.5.0 for a parser unchanged since 3.0.0. GHSA-7wc2-qxgw-g8gg started
Authlib at 1.6.5, though its own text says 1.6.0.

Packages on PyPI, npm, Go (the module proxy), crates.io and RubyGems are read. For each
advisory that cites one to six fix commits, this script reads the lines the fixes remove from
shipped source files (``git fetch --depth 2``, never a full clone). Those lines are the
vulnerable code. For every range that starts above 0, it takes the newest stable release
below the range's start that no range of the advisory covers, and reads the published package
itself:

- ``older_release_has_it``: most of the removed lines are in that older release. The earliest
  release that has them is reported as the likely start. The finding is strong when the older
  release lacks none of the removed lines the range's first release has; otherwise one of
  the lines it lacks may be what brought the bug in, and only the strong ones fail the run.

Every finding is a candidate to check by hand, never a verdict. The removed lines can be
there while the bug is not, when the bug needs code added later: a feature the vulnerable
code calls, or a default that changed. ``introduced_late_checked.json`` records the ones
checked and their outcome.

Usage: python corrections/introduced_late.py ADVISORY_DATABASE_DIR [--since YYYY-MM-DD]
       [--until YYYY-MM-DD] [--out candidates.json]
       (exit 1 if a strong candidate is not in the checked list)
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "src"))
sys.path.insert(0, str(HERE))

import fixed_in_release as fir  # noqa: E402

from depquiet.rangecheck_locks import version_key  # noqa: E402

CHECKED = HERE / "introduced_late_checked.json"
PRESENT = fir.PRESENT
MIN_LINES = 3
PRERELEASE = re.compile(r"[a-zA-Z~-]")


def removed_lines(diff: str, minimum: int = 25) -> list[str]:
    """The code lines a diff removes from shipped source files, whitespace removed.

    The mirror of ``fir.added_lines``: short lines, comments, and lines the diff also adds
    or keeps as context are left out, and at most the longest ``fir.MAX_LINES`` are kept.
    """
    removed, seen, path = [], set(), ""
    for line in diff.splitlines():
        if line.startswith(("+++ ", "--- ")):
            path = line[6:] if line.startswith("+++ b/") else path
            continue
        if line.startswith("diff --git"):
            path = ""
            continue
        if not path.endswith(fir.SOURCE) or fir.SKIP_PATH.search(path) or line[:1] not in "+- ":
            continue
        text = line[1:].strip()
        if not text or text.startswith(("#", "//", "*", "/*")):
            continue
        norm = fir._norm(text)
        if line.startswith("-"):
            removed.append(norm)
        else:
            seen.add(norm)
    if len(removed) > fir.MAX_ADDED:
        return []
    kept = list(dict.fromkeys(r for r in removed if len(r) >= minimum and r not in seen))
    return sorted(kept, key=len, reverse=True)[: fir.MAX_LINES]


def is_prerelease(version: str) -> bool:
    """Whether a version is a pre-release (or a post or dev release), for any ecosystem."""
    return bool(PRERELEASE.search(version.removeprefix("v")))


def affected(version: str, entry: dict[str, Any], ecosystem: str) -> bool:
    """Whether ``version`` falls in any range of an affected entry."""
    key = version_key(version, ecosystem)
    if key is None:
        return False
    for r in entry.get("ranges", []):
        start = None
        for e in r.get("events", []):
            if "introduced" in e:
                start = () if e["introduced"] == "0" else version_key(e["introduced"], ecosystem)
            elif "fixed" in e or "last_affected" in e:
                end = version_key(e.get("fixed") or e["last_affected"], ecosystem)
                if (
                    start is not None
                    and end is not None
                    and (start <= key < end or ("last_affected" in e and key == end))
                ):
                    return True
                start = None
        if start is not None and start <= key:
            return True
    return any(version == v for v in entry.get("versions", []))


def patched(version: str, entry: dict[str, Any], ecosystem: str) -> bool:
    """Whether ``version`` is a fixed release of another range: at or past its fix, below the
    next range's start. Mongoose's GHSA-8332-j7wj-wjw4 fixes 8.x in 8.24.7 and starts a new
    range at 9.0.0: 8.24.15 is below 9.0.0 and has much of the old code, rewritten, but it
    is the fixed 8.x, not a release the range left out.
    """
    key = version_key(version, ecosystem)
    if key is None:
        return False
    for r in entry.get("ranges", []):
        start = None
        for e in r.get("events", []):
            if "introduced" in e:
                start = () if e["introduced"] == "0" else version_key(e["introduced"], ecosystem)
            elif "fixed" in e:
                end = version_key(e["fixed"], ecosystem)
                if start is not None and end is not None and start <= key and end <= key:
                    return True
                start = None
    return False


def fix_commits(advisory: dict[str, Any]) -> list[tuple[str, str, str]]:
    return sorted(
        {
            m.groups()
            for r in advisory.get("references", [])
            if (m := fir.COMMIT.match(r.get("url", "")))
        }
    )


def starts(
    advisory: dict[str, Any], ecosystems: tuple[str, ...]
) -> Iterable[tuple[str, str, str, dict[str, Any]]]:
    """(ecosystem, package, range start, ranges) for each range that starts above 0.

    ``ranges`` merges every entry of the advisory for the same package: an advisory can list
    each release line as its own entry (Vaadin's GHSA-25pm-c39m-65gr has four for one npm
    package), and a release covered by any of them is not left out.
    """
    merged: dict[tuple[str, str], dict[str, Any]] = {}
    for entry in advisory.get("affected", []):
        pkg = entry.get("package") or {}
        if pkg.get("ecosystem") not in ecosystems:
            continue
        both = merged.setdefault((pkg["ecosystem"], pkg["name"]), {"ranges": [], "versions": []})
        both["ranges"] += entry.get("ranges", [])
        both["versions"] += entry.get("versions", [])
    for (ecosystem, name), both in merged.items():
        for r in both["ranges"]:
            for e in r.get("events", []):
                if e.get("introduced") not in (None, "0"):
                    yield ecosystem, name, e["introduced"], both


def check(
    advisory: dict[str, Any],
    ecosystems: tuple[str, ...] = fir.ECOSYSTEMS,
    diff_of: Callable[[str, str, str], tuple[str, Any] | None] | None = None,
    releases_of: Callable[[str, str], dict[str, tuple[Any, str]] | None] | None = None,
    source_of: Callable[[str], str | None] | None = None,
) -> list[dict[str, Any]]:
    commits = fix_commits(advisory)
    if not 1 <= len(commits) <= fir.MAX_COMMITS:
        return []
    jobs = list(starts(advisory, ecosystems))
    if not jobs:
        return []
    diff_of = diff_of or fir.commit_diff
    releases_of = releases_of or fir.cached_releases
    source_of = source_of or fir.artifact_source
    lines: list[str] = []
    for owner, repo, sha in commits:
        got = diff_of(owner, repo, sha)
        if got is not None:
            lines += removed_lines(got[0])
    lines = list(dict.fromkeys(lines))
    if len(lines) < MIN_LINES:
        return []  # a fix that only adds code says nothing about where the bug began
    found = []
    for ecosystem, name, start, entry in jobs:
        rel = releases_of(ecosystem, name)
        hit = _older_has_it(rel, ecosystem, start, entry, lines, source_of)
        if hit is None:
            continue
        prev, in_prev, earliest, missing = hit
        found.append(
            {
                "id": advisory["id"],
                "kind": "older_release_has_it",
                # Strong when the older release lacks no removed line the first one has.
                "strong": missing == [],
                "missing_in_older": missing,
                "ecosystem": ecosystem,
                "package": name,
                "introduced": start,
                "older_release": prev,
                "lines_in_older": round(in_prev, 2),
                "earliest_with_lines": earliest,
                "fix_commit": [f"https://github.com/{o}/{n}/commit/{h}" for o, n, h in commits],
                "published": advisory.get("published", "")[:10],
                "severity": (advisory.get("database_specific") or {}).get("severity", ""),
                "summary": advisory.get("summary", ""),
            }
        )
    return found


def _older_has_it(
    rel: dict[str, tuple[Any, str]] | None,
    ecosystem: str,
    start: str,
    entry: dict[str, Any],
    lines: list[str],
    source_of: Callable[[str], str | None],
) -> tuple[str, float, str | None, list[str] | None] | None:
    """(older release, share of the removed lines in it, earliest release with them, missing).

    ``missing`` lists the removed lines the range's first release has and the older release
    lacks (``None`` when the first release cannot be read). Any such line may be the very
    code that brought the bug in: cross-spawn 7.0.3 has most of the function its fix
    rewrote, but not the two regular expressions 7.0.4 introduced with the bug.
    """
    start_key = version_key(start, ecosystem)
    if not rel or start_key is None:
        return None
    older = [v for v in fir._sorted(rel, ecosystem) if version_key(v, ecosystem) < start_key]  # type: ignore[operator]
    stable = [v for v in older if not is_prerelease(v)]
    if (
        not stable
        or affected(stable[-1], entry, ecosystem)
        or patched(stable[-1], entry, ecosystem)
    ):
        return None  # nothing older, or covered (or fixed) by another range of the same entry
    shares: dict[str, float | None] = {}

    def share_in(version: str) -> float | None:
        if version not in shares:
            src = source_of(rel[version][1])
            shares[version] = None if src is None else fir.fraction(lines, src)
        return shares[version]

    in_prev = share_in(stable[-1])
    if in_prev is None or in_prev < PRESENT:
        return None
    first, prev = rel.get(start), rel[stable[-1]]
    src_first = None if first is None else source_of(first[1])
    missing = None
    if src_first is not None:
        older_src, first_src = fir._norm(source_of(prev[1]) or ""), fir._norm(src_first)
        missing = [line for line in lines if line in first_src and line not in older_src]
    return stable[-1], in_prev, fir.first_with(stable, share_in), missing


def find(
    root: Path,
    since: str,
    workers: int = 3,
    until: str = "9999",
    ecosystems: tuple[str, ...] = fir.ECOSYSTEMS,
) -> tuple[list[dict[str, Any]], int, int]:
    """(candidates, advisories checked, advisories that could not be read)."""
    jobs = [
        adv
        for adv in fir.advisories(root, since, until)
        if any(True for _ in starts(adv, ecosystems))
        and 1 <= len(fix_commits(adv)) <= fir.MAX_COMMITS
    ]
    failed = 0

    def run(adv: dict[str, Any]) -> list[dict[str, Any]]:
        nonlocal failed
        try:
            return check(adv, ecosystems)
        except (OSError, ValueError, KeyError, subprocess.SubprocessError) as err:
            failed += 1
            print(f"{adv['id']}: {err}", file=sys.stderr)
            return []

    found: list[dict[str, Any]] = []
    with ThreadPoolExecutor(workers) as pool:
        for done, rows in enumerate(pool.map(run, jobs), 1):
            found += rows
            if done % 100 == 0:
                print(f"{done}/{len(jobs)} checked, {len(found)} candidates", file=sys.stderr)
    return sorted(found, key=lambda r: (r["published"], r["id"], r["package"])), len(jobs), failed


def key(row: dict[str, Any]) -> str:
    return f"{row['id']} {row['package']} {row['introduced']}"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("database", type=Path)
    parser.add_argument("--since", default="2026-01-01", help="advisories published since")
    parser.add_argument("--until", default="9999", help="and up to this day (YYYY-MM-DD)")
    parser.add_argument("--out", type=Path)
    parser.add_argument(
        "--ecosystem", action="append", choices=fir.ECOSYSTEMS, help="only these (repeatable)"
    )
    args = parser.parse_args()
    found, total, failed = find(
        args.database,
        args.since,
        until=args.until,
        ecosystems=tuple(args.ecosystem or fir.ECOSYSTEMS),
    )
    checked = json.loads(CHECKED.read_text())["checked"]
    sent = fir.already_sent()
    new = [r for r in found if key(r) not in checked and r["id"] not in sent]
    if args.out:
        args.out.write_text(json.dumps(found, indent=1) + "\n")
    print(
        f"{total} advisories with a range starting above 0 and 1 to {fir.MAX_COMMITS} fix commits"
        f" since {args.since} ({failed} unreadable): {len(found)} candidates,"
        f" {len(new)} not checked yet"
    )
    strong = [r for r in new if r["strong"]]
    for label, rows in (
        ("An older release has every removed line the first affected one has", strong),
        (
            "An older release has most removed lines, but not all",
            [r for r in new if r not in strong],
        ),
    ):
        if rows:
            print(f"\n{label}:")
        for r in rows:
            missing = r["missing_in_older"]
            print(
                f"- {r['id']} ({r['severity'].lower()}): {r['ecosystem']} {r['package']} starts at"
                f" {r['introduced']}, but {r['older_release']} has {r['lines_in_older']:.0%} of the"
                f" removed lines (earliest: {r['earliest_with_lines'] or 'unknown'};"
                f" missing there: {'unknown' if missing is None else len(missing)})"
            )
    return 1 if strong else 0


if __name__ == "__main__":
    sys.exit(main())
