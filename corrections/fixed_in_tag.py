"""Find Maven, Packagist and NuGet advisories whose fixed version's release tag lacks the fix.

``fixed_in_release.py`` reads the published package itself. For Maven, Packagist and NuGet
it cannot: Maven Central refuses this tool's requests (HTTP 429), and Packagist and NuGet
cannot be reached from every place it runs. Their releases are cut from git tags, so this
script reads the tag instead, in the repository of the fix commit the advisory cites.

For each advisory entry that cites exactly one fix commit and gives one fixed version, it
finds the tag named after that version (``v1.2.3``, ``1.2.3``, ``artifact-1.2.3`` and the
like), then asks:

- is the fix commit an ancestor of the tag? Then the tag has the fix.
- if not, are the lines the fix adds in the tag's copies of the files it changed? A backport
  to a release branch has another hash but the same lines; it counts as the fix.

What is left is a tag that has neither: ``missing_in_tag``. A tag is not the published
package (PinchTab's GitHub tag v0.8.5 was moved after the Go proxy had stored the first one),
so every finding is a candidate to check by hand. ``fixed_in_tag_checked.json`` records the
checked ones and their outcome. The repositories are fetched without file contents
(``--filter=tree:0``); only the files the fix changed are read at the tag.

Usage: python corrections/fixed_in_tag.py ADVISORY_DATABASE_DIR [--since YYYY-MM-DD]
       [--until YYYY-MM-DD] [--ecosystem Maven] [--out candidates.json]
       (exit 1 if a candidate is not in the checked list)
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import tempfile
import threading
from collections import Counter
from collections.abc import Iterable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from fixed_in_release import (  # noqa: E402
    ABSENT,
    COMMIT,
    SKIP_PATH,
    SOURCE,
    added_lines,
    advisories,
    fraction,
    updates_from_mainline,
)

CHECKED = HERE / "fixed_in_tag_checked.json"
ECOSYSTEMS = ("Maven", "Packagist", "NuGet")
TAG_SOURCE = SOURCE


def tag_for(fixed: str, tags: Iterable[str], package: str) -> str | None:
    """The tag a release of ``fixed`` was cut from, or None if no single tag fits.

    A tag fits when it ends with the version, after a separator or a ``v``
    (``v1.2.3``, ``1.2.3``, ``jackson-core-1.2.3``, ``release/1.2.3``). When several fit
    (a repository that releases several packages), the one naming the package wins.
    """
    pattern = re.compile(r"(^|[^0-9A-Za-z.])[vV]?" + re.escape(fixed) + "$")
    fits = sorted(t for t in tags if pattern.search(t))
    if len(fits) <= 1:
        return fits[0] if fits else None
    short = re.split(r"[:/]", package)[-1].lower()
    named = [t for t in fits if short and short in t.lower()]
    if len(named) == 1:
        return named[0]
    plain = [t for t in fits if re.fullmatch(r"[vV]?" + re.escape(fixed), t)]
    return plain[0] if len(plain) == 1 else None


def changed_files(diff: str) -> list[str]:
    """Shipped source files a diff changes (not tests, docs or examples)."""
    files = []
    for line in diff.splitlines():
        if line.startswith("diff --git "):
            path = line.rsplit(" b/", 1)[-1]
            if path.endswith(TAG_SOURCE) and not SKIP_PATH.search(path):
                files.append(path)
    return files


class Repo:
    """One repository, fetched once without file contents and shared by all checks."""

    def __init__(self, root: Path, owner: str, name: str):
        self.url = f"https://github.com/{owner}/{name}"
        self.dir = root / f"{owner}__{name}"
        self.lock = threading.Lock()
        self._tags: list[str] | None = None

    def git(self, *args: str, timeout: int = 900) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["git", "-C", str(self.dir), *args],
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout,
        )

    def tags(self) -> list[str]:
        with self.lock:
            if self._tags is None:
                out = subprocess.run(
                    ["git", "ls-remote", "--tags", "--refs", self.url],
                    capture_output=True,
                    text=True,
                    timeout=300,
                )
                self._tags = [line.rpartition("refs/tags/")[2] for line in out.stdout.splitlines()]
            return self._tags

    def fetch(self, *refs: str) -> bool:
        with self.lock:
            if not self.dir.exists():
                self.dir.mkdir(parents=True)
                self.git("init", "-q", "--bare")
                self.git("remote", "add", "origin", self.url)
                self.git("config", "remote.origin.promisor", "true")
                self.git("config", "remote.origin.partialclonefilter", "tree:0")
            specs = [
                f"+refs/tags/{r}:refs/tags/{r}" if not re.fullmatch(r"[0-9a-f]{40}", r) else r
                for r in refs
            ]
            return self.git("fetch", "-q", "--filter=tree:0", "origin", *specs).returncode == 0


OUTCOMES: Counter[str] = Counter()
_OUTCOMES_LOCK = threading.Lock()


def _count(outcome: str) -> None:
    with _OUTCOMES_LOCK:
        OUTCOMES[outcome] += 1


def check_one(
    advisory: dict[str, Any], repo: Repo, sha: str, ecosystem: str, name: str, fixed: str
) -> list[dict[str, Any]]:
    tag = tag_for(fixed, repo.tags(), name)
    if tag is None:
        _count("no single tag for the fixed version")
        return []
    if not repo.fetch(sha, tag):
        _count("commit or tag could not be fetched")
        return []
    if repo.git("merge-base", "--is-ancestor", sha, f"refs/tags/{tag}").returncode == 0:
        _count("fix commit in the tag")
        return []
    subject = repo.git("log", "-1", "--format=%s", sha).stdout
    diff = repo.git("diff", f"{sha}^", sha).stdout
    if updates_from_mainline(subject) or not diff:
        _count("cited commit not readable as the fix")
        return []
    files = changed_files(diff)
    lines = added_lines(diff)
    if not files or len(lines) < 3:
        _count("fix too small to match by its lines")
        return []
    texts = []
    for path in files:
        shown = repo.git("show", f"refs/tags/{tag}:{path}")
        if shown.returncode == 0:
            texts.append(shown.stdout)
    share = fraction(lines, "\n".join(texts)) if texts else 0.0
    if share >= ABSENT:
        _count("fix's lines in the tag (backport)")
        return []
    _count("candidate")
    when = repo.git("log", "-1", "--format=%cI", f"refs/tags/{tag}^{{commit}}").stdout.strip()
    committed = repo.git("log", "-1", "--format=%aI", sha).stdout.strip()
    return [
        {
            "id": advisory["id"],
            "kind": "missing_in_tag",
            "ecosystem": ecosystem,
            "package": name,
            "fixed": fixed,
            "tag": tag,
            "tag_date": when[:10],
            "fix_commit": f"{repo.url}/commit/{sha}",
            "fix_committed": committed[:10],
            "lines_in_tag": round(share, 2),
            "files_found_at_tag": f"{len(texts)}/{len(files)}",
            "published": advisory.get("published", "")[:10],
            "summary": advisory.get("summary", ""),
        }
    ]


def jobs_for(advisory: dict[str, Any], ecosystems: tuple[str, ...]) -> Iterable[tuple[Any, ...]]:
    commits = {
        m.groups() for r in advisory.get("references", []) if (m := COMMIT.match(r.get("url", "")))
    }
    if len(commits) != 1:
        return
    owner, name, sha = commits.pop()
    for entry in advisory.get("affected", []):
        pkg = entry.get("package") or {}
        events = [e for r in entry.get("ranges", []) for e in r.get("events", [])]
        fixed = [e["fixed"] for e in events if "fixed" in e]
        if pkg.get("ecosystem") in ecosystems and len(fixed) == 1:
            yield owner, name, sha, pkg["ecosystem"], pkg["name"], fixed[0]


def find(
    root: Path,
    since: str,
    until: str = "9999",
    ecosystems: tuple[str, ...] = ECOSYSTEMS,
    workers: int = 4,
    cache: Path | None = None,
) -> tuple[list[dict[str, Any]], int, int]:
    """(candidates, entries checked, entries that could not be read)."""
    jobs = [(adv, *j) for adv in advisories(root, since, until) for j in jobs_for(adv, ecosystems)]
    with tempfile.TemporaryDirectory() as tmp:
        base = cache or Path(tmp)
        repos: dict[tuple[str, str], Repo] = {}
        for _, owner, name, *_ in jobs:
            repos.setdefault((owner, name), Repo(base, owner, name))
        failed = 0
        found: list[dict[str, Any]] = []

        def run(job: tuple[Any, ...]) -> list[dict[str, Any]]:
            nonlocal failed
            adv, owner, name, sha, eco, pkg, fixed = job
            try:
                return check_one(adv, repos[owner, name], sha, eco, pkg, fixed)
            except (OSError, ValueError, subprocess.SubprocessError) as err:
                failed += 1
                print(f"{adv['id']} {pkg}: {err}", file=sys.stderr)
                return []

        # Jobs of one repository run one after another (they share its fetches).
        by_repo: dict[tuple[str, str], list[tuple[Any, ...]]] = {}
        for job in jobs:
            by_repo.setdefault((job[1], job[2]), []).append(job)

        done = 0

        def run_repo(group: list[tuple[Any, ...]]) -> list[dict[str, Any]]:
            nonlocal done
            rows = [r for job in group for r in run(job)]
            done += len(group)
            print(f"{done}/{len(jobs)} checked", file=sys.stderr)
            return rows

        with ThreadPoolExecutor(workers) as pool:
            for rows in pool.map(run_repo, by_repo.values()):
                found.extend(rows)
    return sorted(found, key=lambda r: (r["published"], r["id"])), len(jobs), failed


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("database", type=Path)
    parser.add_argument("--since", default="2026-01-01")
    parser.add_argument("--until", default="9999")
    parser.add_argument("--ecosystem", action="append", choices=ECOSYSTEMS)
    parser.add_argument("--out", type=Path)
    parser.add_argument("--cache", type=Path, help="keep the fetched repositories here")
    args = parser.parse_args()
    found, total, failed = find(
        args.database,
        args.since,
        args.until,
        tuple(args.ecosystem or ECOSYSTEMS),
        cache=args.cache,
    )
    checked = json.loads(CHECKED.read_text())["checked"]
    new = [r for r in found if f"{r['id']} {r['package']}" not in checked]
    if args.out:
        args.out.write_text(json.dumps(found, indent=1) + "\n")
    print(
        f"{total} advisory entries with one fix commit since {args.since} ({failed} unreadable):"
        f" {len(found)} candidates, {len(new)} not checked yet"
    )
    for outcome, n in OUTCOMES.most_common():
        print(f"  {n:5d} {outcome}")
    for r in new:
        print(
            f"- {r['id']}: {r['ecosystem']} {r['package']} fixed {r['fixed']} (tag {r['tag']},"
            f" {r['tag_date']}), fix committed {r['fix_committed']}, {r['lines_in_tag']} of its"
            f" lines at the tag"
        )
    return 1 if new else 0


if __name__ == "__main__":
    sys.exit(main())
