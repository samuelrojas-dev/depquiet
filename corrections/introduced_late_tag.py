"""Find Maven, Packagist and NuGet advisories whose range starts too late, from git tags.

``introduced_late.py`` reads published packages. For Maven, Packagist and NuGet it cannot
(see ``fixed_in_tag.py``), so this script reads release tags instead, in the repository of
the fix commit the advisory cites. For each range that starts above 0, it takes the newest
release tag below the range's start that no range of the advisory covers or fixes, reads the
files the fix changed at that tag, and reports the range when most of the lines the fix
removes (the vulnerable code) are already there. A finding is strong when the older tag
lacks none of the removed lines that the tag of the range's first release has.

A tag is not the published package, and code can be present while the bug is not, so every
finding is a candidate to check by hand. ``introduced_late_checked.json`` records the checked
ones, shared with ``introduced_late.py``.

Usage: python corrections/introduced_late_tag.py ADVISORY_DATABASE_DIR [--since YYYY-MM-DD]
       [--until YYYY-MM-DD] [--ecosystem Maven] [--out candidates.json]
       (exit 1 if a strong candidate is not in the checked list)
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Iterable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "src"))
sys.path.insert(0, str(HERE))

import fixed_in_release as fir  # noqa: E402
import introduced_late as il  # noqa: E402
from fixed_in_tag import ECOSYSTEMS, Repo, changed_files, tag_for  # noqa: E402

from depquiet.rangecheck_locks import version_key  # noqa: E402

VERSION_IN_TAG = re.compile(r"(?:^|[^0-9A-Za-z.])[vV]?(\d+(?:\.\d+)+)$")


def release_tags(tags: Iterable[str], package: str, ecosystem: str) -> dict[str, str]:
    """{version: tag} for the stable release tags of ``package`` in a repository.

    A tag counts when its name ends in a plain version and ``tag_for`` picks it for that
    version, so a repository that tags several packages gives only this package's tags.
    """
    tags = list(tags)
    out: dict[str, str] = {}
    for tag in tags:
        m = VERSION_IN_TAG.search(tag)
        if not m or version_key(m.group(1), ecosystem) is None:
            continue
        if tag_for(m.group(1), tags, package) == tag:
            out[m.group(1)] = tag
    return out


def check(
    advisory: dict[str, Any],
    repo: Repo,
    sha: str,
    ecosystem: str,
    name: str,
    start: str,
    ranges: dict[str, Any],
) -> list[dict[str, Any]]:
    start_key = version_key(start, ecosystem)
    if start_key is None:
        return []
    releases = release_tags(repo.tags(), name, ecosystem)
    older = sorted(
        (v for v in releases if version_key(v, ecosystem) < start_key),  # type: ignore[operator]
        key=lambda v: version_key(v, ecosystem),  # type: ignore[arg-type,return-value]
    )
    if not older:
        return []
    prev = older[-1]
    if il.affected(prev, ranges, ecosystem) or il.patched(prev, ranges, ecosystem):
        return []
    first = tag_for(start, repo.tags(), name)
    if not repo.fetch(sha, releases[prev], *([first] if first else [])):
        return []
    diff = repo.git("diff", f"{sha}^", sha).stdout
    subject = repo.git("log", "-1", "--format=%s", sha).stdout
    if not diff or fir.updates_from_mainline(subject):
        return []
    lines = il.removed_lines(diff)
    files = changed_files(diff)
    if len(lines) < il.MIN_LINES or not files:
        return []

    def text_at(tag: str) -> str:
        shown = (repo.git("show", f"refs/tags/{tag}:{path}") for path in files)
        return "\n".join(s.stdout for s in shown if s.returncode == 0)

    older_text = text_at(releases[prev])
    share = fir.fraction(lines, older_text) if older_text else 0.0
    if share < fir.PRESENT:
        return []
    missing = None
    if first:
        first_text, old = fir._norm(text_at(first)), fir._norm(older_text)
        missing = [line for line in lines if line in first_text and line not in old]
    return [
        {
            "id": advisory["id"],
            "kind": "older_tag_has_it",
            "strong": missing == [],
            "missing_in_older": missing,
            "ecosystem": ecosystem,
            "package": name,
            "introduced": start,
            "older_release": prev,
            "older_tag": releases[prev],
            "lines_in_older": round(share, 2),
            "fix_commit": f"{repo.url}/commit/{sha}",
            "published": advisory.get("published", "")[:10],
            "severity": (advisory.get("database_specific") or {}).get("severity", ""),
            "summary": advisory.get("summary", ""),
        }
    ]


def jobs_for(advisory: dict[str, Any], ecosystems: tuple[str, ...]) -> Iterable[tuple[Any, ...]]:
    commits = il.fix_commits(advisory)
    if len(commits) != 1:
        return
    owner, name, sha = commits[0]
    for ecosystem, package, start, ranges in il.starts(advisory, ecosystems):
        yield owner, name, sha, ecosystem, package, start, ranges


def find(
    root: Path,
    since: str,
    until: str = "9999",
    ecosystems: tuple[str, ...] = ECOSYSTEMS,
    workers: int = 4,
) -> tuple[list[dict[str, Any]], int, int]:
    """(candidates, ranges checked, ranges that could not be read)."""
    jobs = [
        (adv, *j) for adv in fir.advisories(root, since, until) for j in jobs_for(adv, ecosystems)
    ]
    failed = 0
    found: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory() as tmp:
        repos: dict[tuple[str, str], Repo] = {}
        by_repo: dict[tuple[str, str], list[tuple[Any, ...]]] = {}
        for job in jobs:
            repos.setdefault((job[1], job[2]), Repo(Path(tmp), job[1], job[2]))
            by_repo.setdefault((job[1], job[2]), []).append(job)
        done = 0

        def run_repo(group: list[tuple[Any, ...]]) -> list[dict[str, Any]]:
            nonlocal failed, done
            rows = []
            for adv, owner, name, sha, eco, pkg, start, ranges in group:
                try:
                    rows += check(adv, repos[owner, name], sha, eco, pkg, start, ranges)
                except (OSError, ValueError, subprocess.SubprocessError) as err:
                    failed += 1
                    print(f"{adv['id']} {pkg}: {err}", file=sys.stderr)
            # Each repository is read once; dropping it keeps the disk use to a few at a time.
            shutil.rmtree(repos[group[0][1], group[0][2]].dir, ignore_errors=True)
            done += len(group)
            print(f"{done}/{len(jobs)} checked, {len(found)} candidates", file=sys.stderr)
            return rows

        with ThreadPoolExecutor(workers) as pool:
            for rows in pool.map(run_repo, by_repo.values()):
                found.extend(rows)
    return sorted(found, key=lambda r: (r["published"], r["id"], r["package"])), len(jobs), failed


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("database", type=Path)
    parser.add_argument("--since", default="2026-01-01", help="advisories published since")
    parser.add_argument("--until", default="9999", help="and up to this day (YYYY-MM-DD)")
    parser.add_argument("--out", type=Path)
    parser.add_argument("--ecosystem", action="append", choices=ECOSYSTEMS, help="only these")
    args = parser.parse_args()
    found, total, failed = find(
        args.database, args.since, args.until, tuple(args.ecosystem or ECOSYSTEMS)
    )
    checked = json.loads(il.CHECKED.read_text())["checked"]
    sent = fir.already_sent()
    new = [r for r in found if il.key(r) not in checked and r["id"] not in sent]
    if args.out:
        args.out.write_text(json.dumps(found, indent=1) + "\n")
    strong = [r for r in new if r["strong"]]
    print(
        f"{total} ranges starting above 0 with one fix commit since {args.since}"
        f" ({failed} unreadable): {len(found)} candidates, {len(new)} not checked yet,"
        f" {len(strong)} strong"
    )
    for r in sorted(new, key=lambda r: not r["strong"]):
        missing = r["missing_in_older"]
        print(
            f"- {'strong' if r['strong'] else 'weak'} {r['id']} ({r['severity'].lower()}):"
            f" {r['ecosystem']} {r['package']} starts at {r['introduced']}, but tag"
            f" {r['older_tag']} has {r['lines_in_older']:.0%} of the removed lines"
            f" (missing there: {'unknown' if missing is None else len(missing)})"
        )
    return 1 if strong else 0


if __name__ == "__main__":
    sys.exit(main())
