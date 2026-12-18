"""Find GitHub advisories whose fixed version does not contain the fix.

An advisory's range says which release fixed the bug. When that release was cut before the
fix landed, everyone who upgraded to it is told they are safe and is not: GHSA-93jc-vqqc-vvvh
said signalk-server was fixed in 2.9.0, from 2024, for a commit from December 2025, and three
critical ExecuTorch advisories said 0.7.0, whose wheels lack all three fixes.

Packages on PyPI, npm, Go (the module proxy), crates.io and RubyGems are read. For each
advisory that cites exactly one fix commit and gives one fixed version, this script
reads the commit's diff with git (``git fetch --depth 2``, never a full clone), then reads the
published package itself, not a git tag, and asks two questions:

- ``after_release``: was the fix committed after the fixed version was published? Then that
  release cannot contain it, unless the same change was also committed earlier under
  another hash.
- ``missing_in_fixed``: are the lines the fix adds absent from the fixed release, yet present
  in a later one? The first later release that has them is reported as the likely fix.

When the fixed version sits on an older release line than the newest one published at the
time, the fix may have been rewritten for that branch, as it was for axios 0.32.0: such a case
is listed as ``backport_possible`` and does not fail the run. One on the newest line has no
newer branch to be backported from, as with ExecuTorch 0.7.0, and counts as missing.
Every finding is a candidate to check by hand, never a verdict:
``fixed_in_release_checked.json`` records the ones checked and their outcome.

Only the files a package ships as source are compared (.py, .js, .ts, .h and similar); a fix
in compiled code cannot be matched in a wheel, so it is judged by its date alone.

Usage: python corrections/fixed_in_release.py ADVISORY_DATABASE_DIR [--since YYYY-MM-DD]
       [--until YYYY-MM-DD] [--out candidates.json]
       (exit 1 if a strong candidate is not in the checked list)
"""

from __future__ import annotations

import argparse
import io
import json
import re
import subprocess
import sys
import tarfile
import tempfile
import threading
import urllib.request
import zipfile
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "src"))
sys.path.insert(0, str(HERE))

from installable import _fetch, _go_escape  # noqa: E402

from depquiet.rangecheck_locks import version_key  # noqa: E402

CHECKED = HERE / "fixed_in_release_checked.json"
ECOSYSTEMS = ("PyPI", "npm", "Go", "crates.io", "RubyGems")
STRONG = ("after_release", "missing_in_fixed")
SOURCE = (
    ".py",
    ".js",
    ".mjs",
    ".cjs",
    ".ts",
    ".tsx",
    ".jsx",
    ".h",
    ".hpp",
    ".go",
    ".rs",
    ".rb",
    ".java",
    ".kt",
    ".scala",
    ".groovy",
    ".php",
    ".cs",
    ".vb",
    ".fs",
)
SKIP_PATH = re.compile(
    r"(^|/)(tests?|__tests__|spec|docs?|examples?)(/|$)|test_|_test\.|\.spec\.|\.test\."
    r"|\.Tests?/|Tests?\.(java|kt|php|cs)$",
    re.I,
)
COMMIT = re.compile(r"^https://github\.com/([\w.-]+)/([\w.-]+)/commit/([0-9a-f]{40})$")
MAX_ARTIFACT = 40_000_000
PRESENT, ABSENT = 0.6, 0.2
MAX_LINES, MAX_ADDED = 40, 3000


def _norm(line: str) -> str:
    return re.sub(r"\s+", "", line)


def added_lines(diff: str, minimum: int = 25) -> list[str]:
    """The code lines a diff adds to shipped source files, whitespace removed.

    Short lines, comments, and lines the diff also shows as context or removed (a macro
    call that opens every check, say) are left out: they match too much by chance. At most
    the longest ``MAX_LINES`` are kept, and none from a diff adding over ``MAX_ADDED`` lines.
    """
    added, seen, path = [], set(), ""
    for line in diff.splitlines():
        if line.startswith(("+++ ", "--- ")):
            path = line[6:] if line.startswith("+++ b/") else path
            continue
        if line.startswith("diff --git"):
            path = ""
            continue
        if not path.endswith(SOURCE) or SKIP_PATH.search(path) or line[:1] not in "+- ":
            continue
        text = line[1:].strip()
        if not text or text.startswith(("#", "//", "*", "/*")):
            continue
        norm = _norm(text)
        if line.startswith("+"):
            added.append(norm)
        else:
            seen.add(norm)
    kept = list(dict.fromkeys(a for a in added if len(a) >= minimum and a not in seen))
    if len(added) > MAX_ADDED:
        return []  # a rewrite this large says little about one fix, and is slow to match
    # The longest lines are the least likely to match by chance; a sample is enough.
    return sorted(kept, key=len, reverse=True)[:MAX_LINES]


def touches_source(diff: str) -> bool:
    """Whether a diff changes any shipped source file (not only docs, tests or a changelog)."""
    for line in diff.splitlines():
        if line.startswith("diff --git "):
            path = line.rsplit(" b/", 1)[-1]
            if path.endswith(SOURCE) and not SKIP_PATH.search(path):
                return True
    return False


def fraction(lines: list[str], source: str) -> float:
    """Share of ``lines`` found in ``source`` (both without whitespace)."""
    if not lines:
        return 0.0
    blob = _norm(source)
    return sum(line in blob for line in lines) / len(lines)


def _line(version: str) -> tuple[str, ...]:
    """A version's release line: its major, or major.minor below 1.0."""
    parts = re.findall(r"\d+", version)[:2]
    return tuple(parts) if parts[:1] == ["0"] else tuple(parts[:1])


def judge(
    fixed: str,
    committed: datetime,
    released: datetime | None,
    in_fixed: float | None,
    first_with_fix: str | None,
    newest_line: bool = True,
) -> list[str]:
    """The kinds of mismatch between a fixed version and its fix commit.

    ``in_fixed`` is the share of the fix's added lines found in the fixed release (None when
    the lines could not be read there), ``first_with_fix`` the first later release that has
    most of them, ``newest_line`` whether the fixed release was on the newest release line
    published by then (if not, the fix may have been rewritten for it as a backport).
    """
    kinds: list[str] = []
    if released is not None and (committed - released).days >= 2:
        kinds.append("after_release")
    if in_fixed is not None and in_fixed < ABSENT and first_with_fix:
        same = _line(first_with_fix) == _line(fixed)
        kinds.append("missing_in_fixed" if same or newest_line or kinds else "backport_possible")
    return kinds


def releases(
    ecosystem: str, name: str, fetch: Callable[[str], bytes | None] = _fetch
) -> dict[str, tuple[datetime, str]] | None:
    """{version: (upload time, artifact URL)} from the registry, or None if unreadable."""
    if ecosystem == "PyPI":
        body = fetch(f"https://pypi.org/pypi/{name}/json")
        if not body:
            return None
        out = {}
        for version, files in json.loads(body).get("releases", {}).items():
            pick = [f for f in files if f["filename"].endswith(".whl")] or [
                f for f in files if f["filename"].endswith(".tar.gz")
            ]
            if pick and pick[0].get("size", 0) <= MAX_ARTIFACT:
                when = datetime.fromisoformat(
                    pick[0]["upload_time_iso_8601"].replace("Z", "+00:00")
                )
                out[version] = (when, pick[0]["url"])
        return out
    if ecosystem == "npm":
        body = fetch(f"https://registry.npmjs.org/{name.replace('/', '%2F')}")
        if not body:
            return None
        data = json.loads(body)
        times = data.get("time", {})
        out = {}
        for version, meta in data.get("versions", {}).items():
            dist = meta.get("dist") or {}
            if (
                version in times
                and dist.get("tarball")
                and dist.get("unpackedSize", 0) <= MAX_ARTIFACT * 2
            ):
                out[version] = (
                    datetime.fromisoformat(times[version].replace("Z", "+00:00")),
                    dist["tarball"],
                )
        return out
    if ecosystem == "Go":
        return _go_releases(name, fetch)
    if ecosystem == "crates.io":
        return _crate_releases(name, fetch)
    if ecosystem == "RubyGems":
        body = fetch(f"https://rubygems.org/api/v1/versions/{name}.json")
        if not body:
            return None
        return {
            e["number"]: (
                datetime.fromisoformat(e["created_at"].replace("Z", "+00:00")),
                f"https://rubygems.org/downloads/{name}-{e['number']}.gem",
            )
            for e in json.loads(body)
            if e.get("platform", "ruby") == "ruby"
        }
    return None


def go_modules(path: str) -> list[str]:
    """Module paths that could hold the Go package ``path``, longest first.

    Advisories often name a package inside a module (``github.com/juju/utils/v4/cert``);
    the proxy only knows the module.
    """
    parts = path.split("/")
    floor = 3 if parts[0] in ("github.com", "gitlab.com", "bitbucket.org", "golang.org") else 2
    return ["/".join(parts[:n]) for n in range(len(parts), floor - 1, -1)]


class _LazyTimes(dict):  # type: ignore[type-arg]
    """{version: (time, zip URL)} for a Go module, each time read from the proxy when asked.

    A module can have hundreds of tags and the proxy answers one ``.info`` per tag, so only
    the versions a check looks at are read.
    """

    def __init__(self, base: str, tags: list[str], fetch: Callable[[str], bytes | None]):
        super().__init__()
        self._base, self._fetch = base, fetch
        self._tags = {t.removeprefix("v"): t for t in tags}
        self._lock = threading.Lock()

    def __contains__(self, version: object) -> bool:
        return version in self._tags

    def __iter__(self):  # type: ignore[no-untyped-def]
        return iter(self._tags)

    def __len__(self) -> int:
        return len(self._tags)

    def __bool__(self) -> bool:
        return bool(self._tags)

    def __getitem__(self, version: str) -> tuple[datetime, str]:
        found = self.get(version)
        if found is None:
            raise KeyError(version)
        return found

    def get(self, version: str, default: Any = None) -> Any:  # type: ignore[override]
        tag = self._tags.get(version)
        if tag is None:
            return default
        with self._lock:
            if dict.__contains__(self, version):
                return dict.__getitem__(self, version)
        raw = self._fetch(f"{self._base}/{tag}.info")
        value = None
        if raw:
            when = json.loads(raw).get("Time", "").replace("Z", "+00:00")
            value = (datetime.fromisoformat(when), f"{self._base}/{tag}.zip")
        with self._lock:
            dict.__setitem__(self, version, value)
        return value if value is not None else default


def _go_releases(
    name: str, fetch: Callable[[str], bytes | None]
) -> dict[str, tuple[datetime, str]] | None:
    for module in go_modules(name):
        base = f"https://proxy.golang.org/{_go_escape(module)}/@v"
        body = fetch(f"{base}/list")
        tags = body.decode().split() if body else []
        if tags:
            return _LazyTimes(base, tags, fetch)
    return None


def _crate_releases(
    name: str, fetch: Callable[[str], bytes | None]
) -> dict[str, tuple[datetime, str]] | None:
    out: dict[str, tuple[datetime, str]] = {}
    url: str | None = f"https://crates.io/api/v1/crates/{name}/versions?per_page=100"
    while url:
        body = fetch(url)
        if not body:
            return out or None
        data = json.loads(body)
        for v in data.get("versions", []):
            if not v.get("yanked") and v.get("crate_size", 0) <= MAX_ARTIFACT:
                out[v["num"]] = (
                    datetime.fromisoformat(v["created_at"].replace("Z", "+00:00")),
                    f"https://static.crates.io/crates/{name}/{name}-{v['num']}.crate",
                )
        nxt = (data.get("meta") or {}).get("next_page")
        url = f"https://crates.io/api/v1/crates/{name}/versions{nxt}" if nxt else None
    return out


def _tar_sources(body: bytes) -> list[str]:
    parts = []
    with tarfile.open(fileobj=io.BytesIO(body)) as tf:
        for member in tf.getmembers():
            if not member.isfile():
                continue
            handle = tf.extractfile(member)
            if handle is None:
                continue
            if member.name == "data.tar.gz":  # a .gem holds its files in a second archive
                parts += _tar_sources(handle.read())
            elif member.name.endswith(SOURCE):
                parts.append(handle.read().decode("utf-8", "replace"))
    return parts


def _size(url: str) -> int | None:
    """The size a server reports for ``url`` without sending it, or None."""
    req = urllib.request.Request(url, method="HEAD", headers={"User-Agent": "depquiet-corrections"})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            length = r.headers.get("Content-Length")
    except OSError:
        return None
    return int(length) if length and length.isdigit() else None


def artifact_source(url: str, fetch: Callable[[str], bytes | None] = _fetch) -> str | None:
    """The shipped source files of a wheel, sdist, npm tarball, crate, gem or Go module."""
    if fetch is _fetch and url.endswith(".zip"):
        # A Go module zip can be hundreds of megabytes (a monorepo); ask before downloading.
        size = _size(url)
        if size is None or size > MAX_ARTIFACT * 2:
            return None
    body = fetch(url)
    if not body or len(body) > MAX_ARTIFACT * 2:
        return None
    parts = []
    try:
        if url.endswith((".whl", ".zip")):  # a wheel, or a Go module from the proxy
            with zipfile.ZipFile(io.BytesIO(body)) as zf:
                for name in zf.namelist():
                    if name.endswith(SOURCE) and not name.endswith("_test.go"):
                        parts.append(zf.read(name).decode("utf-8", "replace"))
        else:
            parts = _tar_sources(body)
    except (zipfile.BadZipFile, tarfile.TarError, OSError):
        return None
    return "\n".join(parts)


# "Merge branch 'master' into feature": its first parent is the feature branch, so its diff
# is the main branch's work, not the fix (MLflow's GHSA-969w-gqqr-g6j3 cites one).
UPDATE_FROM_MAINLINE = re.compile(
    r"^Merge (remote-tracking )?branch '(origin/)?(master|main|develop)' into ", re.I
)


def updates_from_mainline(subject: str) -> bool:
    return bool(UPDATE_FROM_MAINLINE.match(subject))


def commit_diff(owner: str, repo: str, sha: str) -> tuple[str, datetime] | None:
    """The diff of one commit and its author date, fetched with ``--depth 2``."""
    with tempfile.TemporaryDirectory() as tmp:

        def git(*args: str) -> subprocess.CompletedProcess[str]:
            return subprocess.run(
                ["git", "-C", tmp, *args],
                capture_output=True,
                text=True,
                errors="replace",
                timeout=600,
            )

        git("init", "-q")
        url = f"https://github.com/{owner}/{repo}"
        if git("fetch", "-q", "--depth", "2", "--filter=blob:none", url, sha).returncode:
            return None
        diff = git("diff", f"{sha}^", sha)
        # The author date: a rebase moves the committer date past the release it went into
        # (seroval's 1.6.2 commit was written on release day and rebased three weeks later).
        when = git("log", "-1", "--format=%aI", sha)
        subject = git("log", "-1", "--format=%s", sha)
        if diff.returncode or when.returncode or updates_from_mainline(subject.stdout):
            return None
        return diff.stdout, datetime.fromisoformat(when.stdout.strip())


def _sorted(versions: Iterable[str], ecosystem: str) -> list[str]:
    keyed = [(k, v) for v in versions if (k := version_key(v, ecosystem)) is not None]
    return [v for _, v in sorted(keyed)]


def first_with(later: list[str], share_in: Callable[[str], float | None]) -> str | None:
    """The first of ``later`` (in version order) whose share of the fix's lines is high.

    Binary search: a fix, once released, stays in every later release of the line it
    reached, so this reads about log2(len(later)) artifacts instead of all of them.
    """
    lo, hi, found = 0, len(later) - 1, None
    while lo <= hi:
        mid = (lo + hi) // 2
        share = share_in(later[mid])
        if share is not None and share >= PRESENT:
            found, hi = later[mid], mid - 1
        else:
            lo = mid + 1
    return found


def candidates(
    advisory: dict[str, Any],
) -> Iterable[tuple[str, str, str, str, str, dict[str, str]]]:
    """(owner, repo, sha, ecosystem, package, entry) for each checkable entry."""
    commits = {
        m.groups() for r in advisory.get("references", []) if (m := COMMIT.match(r.get("url", "")))
    }
    if len(commits) != 1:
        return
    owner, repo, sha = commits.pop()
    for entry in advisory.get("affected", []):
        pkg = entry.get("package") or {}
        events = [e for r in entry.get("ranges", []) for e in r.get("events", [])]
        fixed = [e["fixed"] for e in events if "fixed" in e]
        if pkg.get("ecosystem") in ECOSYSTEMS and len(fixed) == 1:
            yield owner, repo, sha, pkg["ecosystem"], pkg["name"], {"fixed": fixed[0]}


MAX_COMMITS = 6


def multi_candidates(
    advisory: dict[str, Any],
) -> Iterable[tuple[list[tuple[str, str, str]], str, str, str]]:
    """(commits, ecosystem, package, fixed) for entries of an advisory citing 2 to 6 commits.

    Such an advisory often cites one commit per release line (the fix and its backports),
    so a fixed release only counts as lacking the fix when it lacks every one of them.
    """
    commits = sorted(
        {
            m.groups()
            for r in advisory.get("references", [])
            if (m := COMMIT.match(r.get("url", "")))
        }
    )
    if not 2 <= len(commits) <= MAX_COMMITS:
        return
    for entry in advisory.get("affected", []):
        pkg = entry.get("package") or {}
        events = [e for r in entry.get("ranges", []) for e in r.get("events", [])]
        fixed = [e["fixed"] for e in events if "fixed" in e]
        if pkg.get("ecosystem") in ECOSYSTEMS and len(fixed) == 1:
            yield commits, pkg["ecosystem"], pkg["name"], fixed[0]


def check_many(
    advisory: dict[str, Any],
    commits: list[tuple[str, str, str]],
    ecosystem: str,
    name: str,
    fixed: str,
) -> list[dict[str, Any]]:
    """``check_one`` for each cited commit; a finding only when every commit gives it.

    A commit that cannot be judged (unreadable, docs only, too small to match) counts as
    possibly in the release, so it clears the entry: this misses errors rather than
    reporting a fixed release that has one of the fixes.
    """
    per_commit = [check_one(advisory, *c, ecosystem, name, fixed) for c in commits]
    if not all(per_commit):
        return []
    kinds = set.intersection(*({r["kind"] for r in rows} for rows in per_commit))
    if not kinds:
        return []
    rows = [r for r in per_commit[-1] if r["kind"] in kinds]
    for r in rows:
        r["fix_commit"] = [f"https://github.com/{o}/{n}/commit/{h}" for o, n, h in commits]
        r["fix_committed"] = min(x["fix_committed"] for rs in per_commit for x in rs)
    return rows


_RELEASES: dict[tuple[str, str], dict[str, tuple[datetime, str]] | None] = {}
_RELEASES_LOCK = threading.Lock()


def cached_releases(ecosystem: str, name: str) -> dict[str, tuple[datetime, str]] | None:
    """``releases``, read once per package in a run (Go modules need one call per tag)."""
    key = (ecosystem, name)
    with _RELEASES_LOCK:
        if key in _RELEASES:
            return _RELEASES[key]
    found = releases(ecosystem, name)
    with _RELEASES_LOCK:
        _RELEASES[key] = found
    return found


def newest_line(rel: dict[str, tuple[datetime, str]], ecosystem: str, fixed: str) -> bool:
    """Whether no newer release line than ``fixed``'s was out when ``fixed`` came out.

    A line is out once its first release is, so only each higher line's first release is
    read (for a Go module, every read is one request to the proxy).
    """
    then = rel[fixed][0]  # read once by check_one, so known
    fixed_key = version_key(fixed, ecosystem)
    firsts: dict[tuple[str, ...], str] = {}
    for v in _sorted(rel, ecosystem):
        if version_key(v, ecosystem) > fixed_key and _line(v) != _line(fixed):  # type: ignore[operator]
            firsts.setdefault(_line(v), v)
    return not any((got := rel.get(v)) is not None and got[0] <= then for v in firsts.values())


def check_one(
    advisory: dict[str, Any], owner: str, repo: str, sha: str, ecosystem: str, name: str, fixed: str
) -> list[dict[str, Any]]:
    got = commit_diff(owner, repo, sha)
    rel = cached_releases(ecosystem, name)
    if got is None or not rel or rel.get(fixed) is None:
        return []
    diff, committed = got
    if not touches_source(diff):
        # A changelog or docs commit cited as the fix (mcp-gitlab's GHSA-5648-rgj9-v224)
        # says nothing about which release has the fix.
        return []
    lines = added_lines(diff)
    shares: dict[str, float | None] = {}

    def share_in(version: str) -> float | None:
        # Keep the share, not the source: a release's source can be tens of megabytes.
        if version not in shares:
            found = rel.get(version)
            src = None if found is None else artifact_source(found[1])
            shares[version] = None if src is None else fraction(lines, src)
        return shares[version]

    in_fixed = None
    first = None
    if len(lines) >= 3:
        in_fixed = share_in(fixed)
        if in_fixed is not None and in_fixed < ABSENT:
            fixed_key = version_key(fixed, ecosystem)
            later = [v for v in _sorted(rel, ecosystem) if version_key(v, ecosystem) > fixed_key]  # type: ignore[operator]
            first = first_with(later, share_in)
    then = rel[fixed][0]
    kinds = judge(fixed, committed, then, in_fixed, first, newest_line(rel, ecosystem, fixed))
    if kinds and _commit_is_another_ranges(advisory, ecosystem, name, fixed, committed, rel):
        return []
    return [
        {
            "id": advisory["id"],
            "kind": kind,
            "ecosystem": ecosystem,
            "package": name,
            "fixed": fixed,
            "fixed_released": rel[fixed][0].date().isoformat(),
            "fix_commit": f"https://github.com/{owner}/{repo}/commit/{sha}",
            "fix_committed": committed.date().isoformat(),
            "lines_in_fixed": None if in_fixed is None else round(in_fixed, 2),
            "first_release_with_fix": first,
            "published": advisory.get("published", "")[:10],
            "summary": advisory.get("summary", ""),
        }
        for kind in kinds
    ]


def _commit_is_another_ranges(
    advisory: dict[str, Any],
    ecosystem: str,
    name: str,
    fixed: str,
    committed: datetime,
    rel: dict[str, tuple[datetime, str]],
    fetch_releases: Callable[[str, str], dict[str, tuple[datetime, str]] | None] | None = None,
) -> bool:
    """Whether the cited commit is the fix of another range of the same advisory.

    An advisory can fix one package, or one release line, earlier than another: Payload's
    GHSA-pj7x-6wpf-pgvp fixed its Postgres adapters in 3.73.0 and its SQLite ones in 3.90.0,
    and cites only the later commit. When another fixed version of the advisory was released
    no earlier than two days before the commit, the commit belongs to that release, and the
    earlier range was fixed by something else.
    """
    get = fetch_releases or cached_releases
    for entry in advisory.get("affected", []):
        pkg = entry.get("package") or {}
        eco, other = pkg.get("ecosystem"), pkg.get("name")
        if eco not in ECOSYSTEMS or not other:
            continue
        found = rel if (eco, other) == (ecosystem, name) else get(eco, other)
        for r in entry.get("ranges", []):
            for e in r.get("events", []):
                version = e.get("fixed")
                if not version or ((eco, other) == (ecosystem, name) and version == fixed):
                    continue
                when = (found or {}).get(version)
                if when is not None and (committed - when[0]).days < 2:
                    return True
    return False


def advisories(root: Path, since: str, until: str = "9999") -> Iterable[dict[str, Any]]:
    for path in sorted((root / "advisories" / "github-reviewed").rglob("GHSA-*.json")):
        data = json.loads(path.read_text())
        published = data.get("published", "")
        if data.get("withdrawn") or published < since or published[:10] > until:
            continue
        yield data


def find(
    root: Path,
    since: str,
    workers: int = 3,
    until: str = "9999",
    ecosystems: tuple[str, ...] = ECOSYSTEMS,
    many: bool = False,
) -> tuple[list[dict[str, Any]], int, int]:
    """(candidates, entries checked, entries that could not be read).

    With ``many``, the entries of advisories citing 2 to 6 commits are checked instead.
    """
    jobs: list[tuple[Any, ...]] = []
    for adv in advisories(root, since, until):
        if many:
            jobs += [(adv, *c) for c in multi_candidates(adv) if c[1] in ecosystems]
        else:
            jobs += [(adv, *c[:5], c[5]["fixed"]) for c in candidates(adv) if c[3] in ecosystems]
    failed = 0

    def run(job: tuple[Any, ...]) -> list[dict[str, Any]]:
        nonlocal failed
        try:
            return check_many(*job) if many else check_one(*job)
        except (OSError, ValueError, subprocess.SubprocessError) as err:
            failed += 1
            print(f"{job[0]['id']} {job[-2]}: {err}", file=sys.stderr)
            return []

    found: list[dict[str, Any]] = []
    with ThreadPoolExecutor(workers) as pool:
        for done, rows in enumerate(pool.map(run, jobs), 1):
            found += rows
            if done % 100 == 0:
                print(f"{done}/{len(jobs)} checked, {len(found)} candidates", file=sys.stderr)
    return sorted(found, key=lambda r: (r["published"], r["id"], r["kind"])), len(jobs), failed


def already_sent(path: Path | None = None) -> set[str]:
    """Advisories that already have a correction on record (``corrections.json``)."""
    records = json.loads((path or HERE / "corrections.json").read_text())
    return {r["id"] for r in records["corrections"]}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("database", type=Path)
    parser.add_argument("--since", default="2026-01-01", help="advisories published since")
    parser.add_argument("--until", default="9999", help="and up to this day (YYYY-MM-DD)")
    parser.add_argument("--out", type=Path)
    parser.add_argument(
        "--ecosystem", action="append", choices=ECOSYSTEMS, help="only these (repeatable)"
    )
    parser.add_argument(
        "--many", action="store_true", help="check advisories citing 2 to 6 commits instead"
    )
    args = parser.parse_args()
    found, total, failed = find(
        args.database,
        args.since,
        until=args.until,
        ecosystems=tuple(args.ecosystem or ECOSYSTEMS),
        many=args.many,
    )
    checked = json.loads(CHECKED.read_text())["checked"]
    sent = already_sent()
    new = [
        r
        for r in found
        if f"{r['id']} {r['package']} {r['kind']}" not in checked and r["id"] not in sent
    ]
    if args.out:
        args.out.write_text(json.dumps(found, indent=1) + "\n")
    strong = [r for r in new if r["kind"] in STRONG]
    print(
        f"{total} advisory entries with one fix commit since {args.since} ({failed} unreadable):"
        f" {len(found)} candidates, {len(new)} not checked yet"
    )
    for label, rows in (
        ("Fixed version lacks the fix", strong),
        ("Fix absent but maybe backported under another form", [r for r in new if r not in strong]),
    ):
        if rows:
            print(f"\n{label}:")
        for r in rows:
            print(
                f"- {r['id']} {r['kind']}: {r['ecosystem']} {r['package']} fixed {r['fixed']}"
                f" ({r['fixed_released']}), commit {r['fix_committed']},"
                f" first release with the fix: {r['first_release_with_fix'] or 'unknown'}"
            )
    return 1 if strong else 0


if __name__ == "__main__":
    sys.exit(main())
