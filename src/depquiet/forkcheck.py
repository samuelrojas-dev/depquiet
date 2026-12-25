"""Whether code that comes from git has the fix of an advisory.

A fork keeps the version number it started from and a commit has none, so a number cannot tell
whether the fix is in. The code can. An advisory says which releases have the bug, and most link the
commit that fixes it, so for each advisory:

1. **The files that the fix changed.** When the project's copy of them is, byte for byte, the one
   of an affected release, it lacks the fix. When it is the one of a release that is not affected,
   it does not have the bug.
2. **The lines**, when somebody changed those files. A commit removes some lines and adds others.
   Only the ones that tell the last affected release from the first fixed one are used, so a
   commit that brought the bug, or a test, is not taken for the fix. Most of the new lines and
   hardly any of the old: it has the fix. Old ones and hardly any of the new: it lacks it.
   Anything else: nobody can tell. The limits are in ``_verdict``.

Before those lines are believed, they are asked about other releases that the advisory judges. An
answer that they get wrong is not used.

"Has the fix" hides an alert, so it is the answer that must not be wrong. How often each one is
right was measured on published releases: benchmarks/fork_check/README.md. ``forkread`` gets the
code.
"""

from __future__ import annotations

import hashlib
import re
from collections import Counter
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field, replace
from functools import lru_cache
from typing import TYPE_CHECKING, Any

from depquiet.corrections import normalize
from depquiet.elsewhere import Record
from depquiet.fixevidence import Commit, fix_commits
from depquiet.rangecheck_locks import covered, is_regular, same_project, version_key

if TYPE_CHECKING:
    from depquiet.forkread import GitHub

MAX_FILES = 25  # a larger commit is a merge or a refactor, not a fix to compare line by line
MAX_CHANGED = 150  # files between two releases, when no commit says which of them is the fix
MAX_RELEASES = 60  # whose files are compared
SHORT = 6  # "}" and "else {" say nothing
LETTERS = 20  # and "return false" alone says little
TEXT = 16  # characters of git's name for a file's text

# SEEMS: it has none of the new lines, and what shows that the bug is there is weaker.
HAS, LACKS, SEEMS, UNKNOWN = "has", "lacks", "seems to lack", "unknown"

# The bytes of a file of one version of the code, None when that version has no such file.
Read = Callable[[str], "bytes | None"]
Tags = Callable[[str, str], "dict[str, str]"]


# ------------------------------------------------------------------------------ the fix


@dataclass
class FileDiff:
    """One file of a diff: its lines, without the white space that a formatter moves."""

    path: str
    before: str  # its path in the old version, "" when the diff creates the file
    removed: list[str] = field(default_factory=list)
    added: list[str] = field(default_factory=list)
    beside: list[str] = field(default_factory=list)  # next to a place where it only adds
    deleted: bool = False


def _plain(line: str) -> str:
    return " ".join(line.split())


def _says_something(line: str) -> bool:
    return len(line) >= SHORT and sum(c.isalnum() for c in line) >= 3


def parse_diff(diff: str) -> list[FileDiff]:
    """The files of a unified diff that a package runs: no tests, docs or lockfiles."""
    out: list[FileDiff] = []
    current: FileDiff | None = None
    old_left = new_left = 0
    hunk: list[tuple[str, str]] = []

    def close() -> None:
        if current is None or not hunk:
            return
        current.removed += [text for mark, text in hunk if mark == "-"]
        current.added += [text for mark, text in hunk if mark == "+"]
        if not any(mark == "-" for mark, _ in hunk):
            current.beside += [text for mark, text in hunk if mark == " "]
        hunk.clear()

    before = ""
    for line in diff.split("\n"):
        if old_left > 0 or new_left > 0:
            mark = line[:1] or " "  # or "\\", for "No newline at end of file"
            old_left -= mark in " -"
            new_left -= mark in " +"
            hunk.append((mark, _plain(line[1:])))
            if old_left <= 0 and new_left <= 0:
                close()
            continue
        if line.startswith("diff --git "):
            close()
            current, before = None, ""
        elif line.startswith("--- "):
            before = line[6:].rstrip("\t") if line.startswith("--- a/") else ""
        elif line.startswith("+++ "):
            deleted = not line.startswith("+++ b/")
            path = before if deleted else line[6:].rstrip("\t")
            current = FileDiff(path, before, deleted=deleted)
            if path and runs(path):
                out.append(current)
        elif found := re.match(r"@@ -\d+(?:,(\d+))? \+\d+(?:,(\d+))? @@", line):
            close()
            old_left, new_left = (int(n) if n is not None else 1 for n in found.groups())
    close()
    return out


_NOT_RUN = re.compile(
    r"(^|/)(tests?|testing|testdata|__tests__|spec|specs|fixtures|docs?|examples?|benchmarks?|"
    r"\.github|\.changeset|changelog\.d|node_modules)/"
    r"|(^|/)(test_[^/]*|conftest\.py|[^/]*[._-](test|tests|spec)\.[^/.]+|[^/]*Test\.(php|java))$"
    r"|\.(md|rst|txt|adoc|lock|sum|mod|snap|svg|png|jpg|gif|csv)$"
    r"|(^|/)(CHANGE|NEWS|README|LICENSE|VERSION)[^/]*$"
    r"|(^|/)(package|package-lock|composer|tsconfig)\.json$",
    re.IGNORECASE,
)
# What says which releases of other packages it takes: a fix can be a newer one of those.
_MANIFEST = re.compile(
    r"(^|/)(go\.mod|package\.json|composer\.json|Cargo\.toml|pyproject\.toml|setup\.(py|cfg)|"
    r"requirements[^/]*\.txt|Gemfile|[^/]+\.gemspec)$"
)


def runs(path: str) -> bool:
    return not _NOT_RUN.search(path)


@dataclass(frozen=True)
class Change:
    """What tells two versions of one file apart, among the lines of a fix."""

    path: str
    before: str
    old: frozenset[str]  # lines that only the version without the fix has
    new: frozenset[str]  # lines that only the version with the fix has
    beside: frozenset[str]  # lines that both have, next to a place where the fix only adds


def tell_apart(
    files: Iterable[FileDiff], old: Read | None, new: Read
) -> tuple[list[Change], float]:
    """The lines of a diff that tell the version ``old`` from the version ``new``, and which part
    of the diff's lines do. Without ``old``, ``new`` is the diff's own commit."""
    changes: list[Change] = []
    used = wanted = 0
    for f in files:
        now = Counter() if f.deleted else _lines(new(f.path))
        if old is not None:
            was = _lines(old(f.before)) if f.before else Counter()
        else:
            was = (now - Counter(f.added)) + Counter(f.removed)
        removed = {x for x in f.removed if _says_something(x)} - set(f.added)
        added = {x for x in f.added if _says_something(x)} - set(f.removed)
        gone = {x for x in removed if x in was and x not in now}
        came = {x for x in added if x in now and x not in was}
        beside = {x for x in f.beside if _says_something(x) and x in was and x in now}
        wanted += len(removed) + len(added)
        used += len(gone) + len(came)
        if gone or came:
            changes.append(
                Change(f.path, f.before, frozenset(gone), frozenset(came), frozenset(beside))
            )
    return changes, used / wanted if wanted else 0.0


@lru_cache(maxsize=128)
def _lines(data: bytes | None) -> Counter[str]:
    return Counter(_plain(line) for line in (data or b"").decode("utf-8", "replace").split("\n"))


# ------------------------------------------------------------------- where the fix is


@lru_cache(maxsize=50_000)
def _key(version: str, ecosystem: str) -> tuple[Any, ...]:
    return version_key(version, ecosystem) or ()


_TAG = re.compile(r"(.*?)(\d+(?:[._]\d+)+(?:[-_.+]?[0-9A-Za-z][0-9A-Za-z.+-]*)?)$")
_PLAIN_FAMILY = {"", "release", "releases", "rel", "version", "ver", "r", "stable"}


@dataclass(frozen=True)
class Release:
    """A version of the upstream code."""

    version: str
    ref: str  # its commit
    tag: str


def releases(package: str, ecosystem: str, repository: str, ask: Tags) -> list[list[Release]]:
    """The versions of ``package`` among the tags of its repository, oldest first.

    A repository with many packages names them: ``tokio-util-0.7.9``, ``langchain-core==0.3.1``,
    ``sdk/go/v1.2.0``. Those come first, and then the tags that name no package.
    """
    if ecosystem == "Go":
        base = f"github.com/{repository}/"
        inside = package[len(base) :] if package.lower().startswith(base.lower()) else ""
        major = re.search(r"/(v\d+)$", package)  # v3.1.0 is a release of ".../v3" and of no other
        inside = re.sub(r"(^|/)v\d+$", "", inside)
        start = f"{inside}/" if inside else ""
        found = ask(repository, f"{start}{major[1]}." if major else f"{start}v")
        names = {inside.lower()} - {""}
    else:
        last = package.lower().rpartition("/")[2]
        found = ask(repository, "")
        names = {package.lower().strip("@"), last, last.replace("_", "-"), last.replace("-", "_")}
    families: dict[str, dict[str, Release]] = {}
    for tag, commit in found.items():
        if parts := _TAG.match(tag):
            family = re.sub(r"(^|[-_/@.=])v$", "", parts[1].lower()).strip("-_/@.=")
            version = re.sub(r"_(?=\d)", ".", parts[2])
            if _key(version, ecosystem):
                families.setdefault(family, {})[version] = Release(version, commit, tag)
    out = []
    for wanted in (names, _PLAIN_FAMILY):
        some = {v: r for name in sorted(wanted) for v, r in families.get(name, {}).items()}
        out.append(sorted(some.values(), key=lambda r: _key(r.version, ecosystem)))
    return [versions for versions in out if versions]


def boundaries(
    entries: list[dict[str, Any]], ecosystem: str, known: list[Release]
) -> list[tuple[Release, Release]]:
    """For each range of an advisory, its last affected release and the first one after it."""
    out: list[tuple[Release, Release]] = []
    keyed = [(_key(r.version, ecosystem), is_regular(r.version), r) for r in known]
    for entry in entries:
        for one in entry.get("ranges") or []:
            low = ""
            for event in one.get("events") or []:
                if "introduced" in event:
                    low = str(event["introduced"])
                    continue
                end = _key(str(event.get("fixed") or event.get("last_affected") or ""), ecosystem)
                if not end or not low:
                    continue
                start, last = _key(low, ecosystem), "fixed" not in event
                below = [
                    r
                    for key, regular, r in keyed
                    if regular and start <= key and (key < end or (last and key == end))
                ]
                above = [
                    r
                    for key, regular, r in keyed
                    if (key > end and regular) or (key == end and not last)
                ]
                if below and above and (below[-1], above[0]) not in out:
                    out.append((below[-1], above[0]))
    return out


def judged(
    entries: list[dict[str, Any]], ecosystem: str, known: list[Release]
) -> tuple[list[Release], list[Release]]:
    """The releases that an advisory says are affected, and the ones that it says are not."""
    regular = [r for r in known if is_regular(r.version)]
    affected = [r for r in regular if covered(entries, r.version)]
    clean = [r for r in regular if r not in affected]
    if ecosystem == "Go":  # v2.0.0 is no release of a module whose name does not end in /v2
        ends = [int(after.version.split(".")[0]) for _, after in boundaries(entries, "Go", known)]
        clean = [r for r in clean if int(r.version.split(".")[0]) <= max([1, *ends])]
    return affected, clean


def _spread(some: list[Release], n: int, needed: Iterable[Release] = ()) -> list[Release]:
    """``n`` of the releases, evenly spaced, and the ones that are needed."""
    step = max(1.0, (len(some) - 1) / max(1, n - 1))
    picked = [some[round(i * step)] for i in range(min(n, len(some)))]
    return [r for r in some if r in picked or r in needed]


# ----------------------------------------------------------------- what is compared


@dataclass(frozen=True)
class Fix:
    """A commit that tells the release ``before`` from the release ``after``, and how."""

    url: str
    repository: str  # its name, without the owner
    before: str  # "" for the commit's own parent
    after: str
    changes: tuple[Change, ...]


Texts = dict[str, tuple[str, ...]]


@dataclass(frozen=True)
class Files:
    """The files that a fix changed, and their texts in the releases that the advisory judges: for
    each release, what git calls the text of each file ("" for a file that it does not have)."""

    paths: tuple[str, ...] = ()
    affected: Texts = field(default_factory=dict)
    clean: Texts = field(default_factory=dict)


@dataclass(frozen=True)
class Fixes:
    """What shows the fix of one advisory."""

    lines: tuple[Fix, ...] = ()
    files: Files = Files()
    url: str = ""  # the commit that changed those files, or everything between two releases
    # No commit is known, and ``files`` are all that changed between these releases of a
    # repository: the last affected one and the first fixed one, for each branch.
    between: tuple[tuple[str, Release, Release], ...] = ()
    # The answers that the lines get wrong about another release that the advisory judges.
    wrong: tuple[str, ...] = ()

    def __bool__(self) -> bool:
        return bool(self.lines or self.files.paths)


_PSEUDO = re.compile(r"[-.]\d{14}-([0-9a-f]{12})$")
ENOUGH = 0.5  # of a commit's lines, for the commit to be what changed between two releases


def find_fixes(
    record: Record, package: str, ecosystem: str, web: GitHub, *, without: str = ""
) -> Fixes:
    """What shows the fix of an advisory.

    ``without`` leaves out one release, for the measurement that asks about it afterwards.
    """
    name = normalize(ecosystem, package).lower()
    entries = [
        a
        for a in record.get("affected") or []
        if (a.get("package") or {}).get("ecosystem") == ecosystem
        and normalize(ecosystem, str(a["package"].get("name", ""))).lower() == name
    ]
    links = [str(r.get("url", "")) for r in record.get("references") or [] if isinstance(r, dict)]
    # Go names a fix that no release had yet by its commit: 0.0.0-20230731152917-f99041a5c027.
    named = {
        found[1]
        for a in entries
        for one in a.get("ranges") or []
        for event in one.get("events") or []
        if (found := _PSEUDO.search(str(event.get("fixed", ""))))
    }
    known: dict[str, list[Release]] = {}
    lines: list[Fix] = []
    paths: dict[str, None] = {}

    def pairs(repository: str) -> list[tuple[Release, Release]]:
        if repository not in known:
            lists = releases(package, ecosystem, repository, web.tags)
            rest = lists[0] if lists and named else []
            known[repository] = next((k for k in lists if boundaries(entries, ecosystem, k)), rest)
        found = boundaries(entries, ecosystem, known[repository])
        return [pair for pair in found if without not in (pair[0].version, pair[1].version)]

    def take(commit: Commit, some: list[tuple[Release, Release]], alone: bool = False) -> None:
        """Uses a commit when it tells a pair of releases apart, or ``alone`` its own parent."""
        repository = f"{commit.owner}/{commit.repo}"
        files = parse_diff(web.diff(commit))
        if not 0 < len(files) <= MAX_FILES:
            return
        found = []
        if alone:
            changes, _ = tell_apart(files, None, web.tree(repository, commit.sha))
            found += [("", commit.sha[:12], changes)] if changes else []
        for before, after in some:
            sides = (web.tree(repository, before.ref), web.tree(repository, after.ref))
            changes, share = tell_apart(files, *sides)
            if changes and share >= ENOUGH:
                found.append((before.version, after.version, changes))
        for old, new, changes in found:
            lines.append(Fix(commit.url, commit.repo.lower(), old, new, tuple(changes)))
            paths.update(dict.fromkeys(p for f in files for p in (f.path, f.before) if p))

    for commit in [c for c in fix_commits(links) if same_project(ecosystem, package, c)][:6]:
        some = pairs(f"{commit.owner}/{commit.repo}")
        if any(commit.sha.startswith(sha) for sha in named):
            take(commit, [], alone=True)
        else:
            take(commit, some)
    for owner, repo, says in [] if lines else _requests(links, package, ecosystem):
        for before, after in pairs(f"{owner}/{repo}"):
            log = web.log(f"{owner}/{repo}", before, after)
            for sha in [sha for sha, message in log if says.search(message)][:6]:
                take(Commit(owner, repo, sha), [(before, after)])

    url = lines[0].url if lines else ""
    between: list[tuple[str, Release, Release]] = []
    for owner, repo in [] if lines else _repositories(record, package, ecosystem):
        repository = f"{owner}/{repo}"
        for before, after in pairs(repository):
            changed = [p for p in web.changed(repository, before, after) if _matters(p)]
            if changed:
                paths.update(dict.fromkeys(changed))
                between.append((repository, before, after))
                url = f"https://github.com/{repository}/compare/{before.tag}...{after.tag}"
        if between:
            break

    files = Files()
    wrong: set[str] = set()
    for repository, all_ in known.items() if lines or between else ():
        judges = [r for r in all_ if r.version != without]
        affected, clean = judged(entries, ecosystem, judges)
        ends = [r for pair in pairs(repository) for r in pair]
        if not files.paths and len(paths) <= MAX_CHANGED:
            near = (_spread(these, MAX_RELEASES // 2, ends) for these in (affected, clean))
            files = _texts(web, repository, list(paths), *near)
        for these, bad in ((affected, {HAS}), (clean, {LACKS, SEEMS})) if lines else ():
            for release in _spread(these, 4, ends):
                others = tuple(f for f in lines if release.version not in (f.before, f.after))
                said = by_lines(others, web.tree(repository, release.ref))
                wrong |= bad if said.verdict in bad else set()
    return Fixes(tuple(lines), files, url, tuple(between), tuple(sorted(wrong)))


def _matters(path: str) -> bool:
    return runs(path) or bool(_MANIFEST.search(path))


def _texts(
    web: GitHub, repository: str, paths: list[str], affected: list[Release], clean: list[Release]
) -> Files:
    """The files that tell some of the affected releases from some of the others."""
    ids = web.ids(repository, paths, [r.ref for r in affected + clean])
    if not ids:
        return Files()

    def of(some: list[Release], path: str) -> set[str]:
        return {ids[r.ref, path] for r in some}

    kept = [path for path in paths if of(affected, path) != of(clean, path)]
    affected_, clean_ = (
        {r.version: tuple(ids[r.ref, path] for path in kept) for r in some}
        for some in (affected, clean)
    )
    return Files(tuple(kept), affected_, clean_) if kept else Files()


def _requests(
    links: list[str], package: str, ecosystem: str
) -> list[tuple[str, str, re.Pattern[str]]]:
    """The pull requests, and the changes in Go's Gerrit, that an advisory links: the repository
    of each, and how the message of its commit names it."""
    out = []
    for link in links:
        pull = re.match(r"https://github\.com/([^/]+)/([^/]+)/pull/(\d+)", link)
        change = re.match(r"https://(?:go\.dev/cl|go-review\.googlesource\.com/.*/\+)/(\d+)", link)
        module = re.match(r"golang\.org/x/([^/]+)", package)
        if pull and same_project(ecosystem, package, Commit(pull[1], pull[2], "")):
            number = pull[3]
            says = re.compile(rf"\A(?:[^\n]*\(#{number}\)|Merge pull request #{number} )")
            out.append((pull[1], pull[2], says))
        elif change and module:
            out.append(("golang", module[1], re.compile(rf"(?m)/\+/{change[1]}\s*$")))
    return list(dict.fromkeys(out))[:4]


def _repositories(record: Record, package: str, ecosystem: str) -> list[tuple[str, str]]:
    """The GitHub repositories that an advisory, or a Go module's name, gives for a package."""
    named = [
        str(r.get("url", ""))
        for r in record.get("references") or []
        if r.get("type") == "PACKAGE" or "/security/advisories/GHSA-" in str(r.get("url", ""))
    ]
    module = re.match(r"golang\.org/x/([^/]+)", package)
    named.append(f"https://github.com/golang/{module[1]}" if module else f"https://{package}")
    found = (re.match(r"https://github\.com/([^/]+)/([^/]+)", url) for url in named)
    pairs = [(one[1], one[2].removesuffix(".git")) for one in found if one]
    mine = [p for p in pairs if same_project(ecosystem, package, Commit(*p, ""))]
    return list(dict.fromkeys(mine))[:2]


# ------------------------------------------------------------------------- the answer


@dataclass(frozen=True)
class Reading:
    """What some code says about a fix."""

    verdict: str
    fix: str = ""
    files: tuple[str, ...] = ()
    same_as: str = ""  # the release whose files it has, when those tell
    old: tuple[int, int] = (0, 0)  # (found, of) the lines that the fix removes
    new: tuple[int, int] = (0, 0)  # the ones that it adds
    beside: tuple[int, int] = (0, 0)
    letters: tuple[int, int] = (0, 0)  # in the old lines and in the new lines that it found
    absent: int = 0  # lines in files that this code does not have


def judge(fixes: Fixes, read: Read, web: GitHub) -> Reading:
    """Whether the code that ``read`` gives has the fix of an advisory, and what shows it."""
    found = by_files(fixes, read, web) if fixes.files.paths else Reading(UNKNOWN)
    if found.verdict != UNKNOWN:
        return found
    found = by_lines(fixes.lines, read)
    return Reading(UNKNOWN) if found.verdict in fixes.wrong else found


def by_files(fixes: Fixes, read: Read, web: GitHub) -> Reading:
    """Whether the files of the fix are the ones of an affected release, or of one that is not."""
    paths, affected, clean = fixes.files.paths, fixes.files.affected, fixes.files.clean
    here = [read(path) for path in paths]
    if all(data is None for data in here):
        return Reading(UNKNOWN)
    texts = tuple("" if data is None else blob(data) for data in here)
    lacks = [release for release, those in affected.items() if those == texts]
    has = [release for release, those in clean.items() if those == texts]
    if bool(lacks) != bool(has):
        same_as = lacks[-1] if lacks else has[0]
        return Reading(LACKS if lacks else HAS, fixes.url, paths, same_as)

    # No release has them all: each file on its own.
    verdicts: dict[str, list[str]] = {HAS: [], LACKS: [], "both": []}
    exact = True
    for i, (path, data) in enumerate(zip(paths, here, strict=True)):
        old = any(those[i] == texts[i] for those in affected.values())
        new = any(those[i] == texts[i] for those in clean.values())
        if old or new:
            verdict = "both" if old and new else LACKS if old else HAS
        elif fixes.between and data is not None:
            verdict = _between(fixes, path, data, web)
            if not verdict:
                continue
            if not _MANIFEST.search(path):
                exact = False
            elif verdict == LACKS:
                verdict = "both"  # later releases change those numbers again
        else:
            verdict = UNKNOWN
        if verdict == UNKNOWN:
            return Reading(UNKNOWN)
        verdicts[verdict].append(path)
    if verdicts[HAS] and not verdicts[LACKS] and not verdicts["both"]:
        return Reading(HAS, fixes.url, tuple(verdicts[HAS]))
    if verdicts[LACKS] and not verdicts[HAS]:
        return Reading(LACKS if exact else SEEMS, fixes.url, tuple(verdicts[LACKS]))
    return Reading(UNKNOWN)


def blob(data: bytes) -> str:
    """The name that git gives a file's text."""
    whole = b"blob %d\0" % len(data) + data
    return hashlib.sha1(whole, usedforsecurity=False).hexdigest()[:TEXT]


def _between(fixes: Fixes, path: str, data: bytes, web: GitHub) -> str:
    """Whether a file that somebody changed has all that a release changed in it, or nothing. ""
    when that is only the number of the release, which is no fix."""
    said = set()
    here = _lines(data)
    for repository, before, after in fixes.between:
        old, new = (_lines(web.tree(repository, r.ref)(path)) for r in (before, after))
        came = {x for x in new if x not in old and _says_something(x) and after.version not in x}
        gone = {x for x in old if x not in new and _says_something(x) and before.version not in x}
        if not came and not gone:
            continue
        if came and not any(x in here for x in came):
            said.add(LACKS)
        elif came and all(x in here for x in came) and not any(x in here for x in gone):
            said.add(HAS)
        else:
            said.add(UNKNOWN)
    return UNKNOWN if len(said) > 1 else "".join(said)


def by_lines(fixes: Iterable[Fix], read: Read) -> Reading:
    """Whether the lines of the fix are there.

    The commits between the same two releases are parts of one fix, and all of them are needed.
    Between other releases, they are the same fix on another branch, and one is enough.
    """
    branches: dict[tuple[str, str], list[Reading]] = {}
    for fix in fixes:
        branch = branches.setdefault((fix.before, fix.after), [])
        branch.append(replace(compare(fix.changes, read), fix=fix.url))
    answers: dict[str, list[Reading]] = {HAS: [], LACKS: [], SEEMS: []}
    for parts in branches.values():
        verdicts = {part.verdict for part in parts}
        if HAS in verdicts:
            answers[HAS] += parts if verdicts == {HAS} else []
        else:
            for verdict in (LACKS, SEEMS):
                answers[verdict] += [part for part in parts if part.verdict == verdict]
    if not (answers[HAS] and answers[LACKS]):
        for shown in answers.values():
            if shown:
                return max(shown, key=lambda part: part.old[0] + part.new[1])
    return Reading(UNKNOWN)


def compare(changes: Iterable[Change], read: Read) -> Reading:
    """Whether the code that ``read`` gives has the lines of one commit."""
    counts = {"old": [0, 0, 0], "new": [0, 0, 0], "beside": [0, 0, 0]}  # found, of, letters
    absent = 0
    files: list[str] = []
    for c in changes:
        data = read(c.path)
        if data is None and c.before not in ("", c.path):
            data = read(c.before)
        if data is None and c.before:
            absent += len(c.old) + len(c.new)
            continue
        lines = _lines(data)
        if data is not None:
            files.append(c.path)
        for name, these in (("old", c.old), ("new", c.new), ("beside", c.beside)):
            found = [line for line in these if line in lines]
            now = (len(found), len(these), sum(map(len, found)))
            counts[name] = [x + y for x, y in zip(counts[name], now, strict=True)]
    old, new, beside = counts.values()
    reading = Reading(
        UNKNOWN,
        files=tuple(files),
        old=(old[0], old[1]),
        new=(new[0], new[1]),
        beside=(beside[0], beside[1]),
        letters=(old[2], new[2]),
        absent=absent,
    )
    return replace(reading, verdict=_verdict(reading))


def _verdict(r: Reading) -> str:
    """The limits come from the measurement: benchmarks/fork_check/README.md."""
    (old, all_old), (new, all_new), (beside, all_beside) = r.old, r.new, r.beside
    if new >= 0.8 * all_new and old <= 0.1 * all_old and r.letters[1] >= LETTERS:
        return UNKNOWN if r.absent else HAS
    if new <= 0.1 * all_new:
        if old >= 0.5 * all_old and r.letters[0] >= LETTERS:
            return LACKS
        if old > 0.1 * all_old or (not all_old and beside >= max(3, 0.8 * all_beside)):
            return SEEMS
    return UNKNOWN
