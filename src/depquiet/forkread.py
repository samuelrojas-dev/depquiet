"""Gets the code that ``forkcheck`` compares: the project's copy of a package that comes from git,
and the releases and commits of the package itself.

The code comes from raw.githubusercontent.com, from Go's module cache, or from a folder of the
project. Nothing is installed or run. What cannot be read says nothing: a request that fails is
``Unreadable``, and never a file that is not there.
"""

from __future__ import annotations

import http.client
import json
import os
import re
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import asdict
from pathlib import Path
from typing import Any, TypeVar

from depquiet.elsewhere import Elsewhere, Record, distinct, names
from depquiet.fixevidence import Commit
from depquiet.forkcheck import (
    MAX_FILES,
    TEXT,
    UNKNOWN,
    Change,
    Files,
    Fix,
    Fixes,
    Read,
    Release,
    blob,
    find_fixes,
    judge,
    runs,
)
from depquiet.gitenv import git_env
from depquiet.models import FixReading, Severity, Vulnerability
from depquiet.parsers.osv import osv_records, osv_severity
from depquiet.scanners import ScanError

MAX_FILE = 40 * 1024 * 1024
MAX_QUESTIONS = 300  # in one scan, the most severe first
CACHE_DIR = Path.home() / ".cache" / "depquiet" / "fixes-1"

Fetch = Callable[..., "bytes | None"]
T = TypeVar("T")


class Unreadable(Exception):
    """Some code could not be read, so nothing can be said about it."""


class NoAnswer(Unreadable):
    """The host does not answer, or wants no more requests."""


# ----------------------------------------------------------------------- the network


def fetch(
    url: str, body: bytes | None = None, headers: dict[str, str] | None = None
) -> bytes | None:
    """What is at ``url``, None when nothing is. Any other answer raises Unreadable."""
    headers = {"User-Agent": "depquiet", **(headers or {})}
    request = urllib.request.Request(url, data=body, headers=headers)
    for wait in (1, 3, 0):
        try:
            with urllib.request.urlopen(request, timeout=20) as response:
                data: bytes = response.read(MAX_FILE + 1)
            break
        except urllib.error.HTTPError as error:
            if error.code == 404:
                return None
            if error.code == 429 and not wait:
                raise NoAnswer("HTTP 429") from error
            if not wait or (error.code < 500 and error.code != 429):
                raise Unreadable(f"{url}: HTTP {error.code}") from error
        except (OSError, ValueError, http.client.HTTPException) as error:
            if not wait:
                raise NoAnswer(str(error)) from error
        time.sleep(wait)
    if len(data) > MAX_FILE:
        raise Unreadable(f"{url}: too large")
    return data


def _packet(text: str) -> bytes:
    return f"{len(text) + 4:04x}{text}".encode()


_NOTHING = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"  # what git calls a tree without files
_GIT = {"Git-Protocol": "version=2", "Content-Type": "application/x-git-upload-pack-request"}


def tags(repository: str, get: Fetch = fetch, *, start: str = "") -> dict[str, str]:
    """The tags of ``owner/repo`` on GitHub that start with ``start``, and the commit of each:
    what ``git ls-remote --tags`` asks for."""
    ask = _packet("command=ls-refs\n") + b"0001" + _packet("peel\n")
    ask += _packet(f"ref-prefix refs/tags/{start}\n") + b"0000"
    data = get(f"https://github.com/{repository}/git-upload-pack", ask, _GIT) or b""
    found: dict[str, str] = {}
    at = 0
    while at + 4 <= len(data):
        try:
            size = int(data[at : at + 4], 16)
        except ValueError:
            raise Unreadable(f"{repository}: not a list of tags") from None
        line = data[at + 4 : at + size].decode("utf-8", "replace") if size > 4 else ""
        at += max(size, 4)
        # An annotated tag has an id of its own, and "peeled" gives its commit.
        if tag := re.match(r"([0-9a-f]{40}) refs/tags/(\S+)(?: peeled:([0-9a-f]{40}))?", line):
            found[tag[2]] = tag[3] or tag[1]
    return found


class Clone:
    """An empty clone of ``owner/repo``, for the objects that are asked for and no others."""

    def __init__(self, repository: str) -> None:
        self._folder = tempfile.TemporaryDirectory(prefix="depquiet-", ignore_cleanup_errors=True)
        self.lock = threading.Lock()
        self.has: set[str] = set()  # the commits whose lists of files it has
        self("init", "-q")
        self("remote", "add", "origin", f"https://github.com/{repository}")

    def __call__(self, *args: str, stdin: str = "") -> str:
        return subprocess.run(
            ["git", "-c", "core.quotePath=false", "-C", self._folder.name, *args],
            input=stdin.encode(),
            capture_output=True,
            timeout=120,
            env=git_env(),
            check=True,
        ).stdout.decode("utf-8", "replace")


@contextmanager
def _git() -> Iterator[None]:
    """Without git, or when it fails, what it was asked for is not known."""
    try:
        yield
    except (OSError, subprocess.SubprocessError):
        return


def _git_diff(commit: Commit) -> str:
    """The diff of a commit with git, for a network that does not let its web page through."""
    text = ""
    with _git():
        if re.fullmatch(r"[0-9a-f]{40}", commit.sha):
            git = Clone(f"{commit.owner}/{commit.repo}")
            git("fetch", "-q", "--depth=2", "--filter=blob:none", "origin", commit.sha)
            sides = (f"{commit.sha}^1", commit.sha)
            names = git("diff-tree", "-r", "--name-only", "-z", *sides).split("\0")
            paths = [path for path in names if path and runs(path)]
            if 0 < len(paths) <= MAX_FILES:
                text = git("diff-tree", "-p", "--unified=3", "-M", *sides, "--", *paths)
    return text


def _git_log(repository: str, before: Release, after: Release) -> list[tuple[str, str]]:
    log: list[str] = []
    with _git():
        git = Clone(repository)
        past = f"--shallow-exclude=refs/tags/{before.tag}"
        git("fetch", "-q", "--filter=tree:0", past, "origin", after.ref)
        log = git("rev-list", "--format=%B%x00", after.ref).split("\0")
    found = (one.strip().removeprefix("commit ").partition("\n") for one in log)
    return [(sha, message) for sha, _, message in found if sha]


class GitHub:
    """What one scan reads from GitHub, each thing once. What shows a fix stays on disk: it
    changes only when the advisory does."""

    def __init__(self, get: Fetch = fetch, cache_dir: Path | None = None) -> None:
        self.silent: dict[str, str] = {}  # the hosts that do not answer, and why
        self.cache_dir = cache_dir or CACHE_DIR
        self._get = get
        self._lock = threading.Lock()
        self._made: dict[Any, tuple[threading.Lock, list[Any]]] = {}
        self._ids: dict[tuple[str, str, str], str] = {}  # (repository, commit, path)
        self._texts: dict[str, bytes] = {}

    def _once(self, key: tuple[Any, ...], make: Callable[[], T]) -> T:
        """What ``make`` gives, for every thread that asks. A failure is kept too."""
        with self._lock:
            lock, made = self._made.setdefault(key, (threading.Lock(), []))
        with lock:
            if not made:
                try:
                    made.append(make())
                except Unreadable as error:
                    made.append(error)
        if isinstance(made[0], Unreadable):
            raise made[0]
        answer: T = made[0]
        return answer

    def get(self, url: str, *more: Any) -> bytes | None:
        """What is at ``url``. Nobody waits twice for a host that does not answer."""
        host = urllib.parse.urlsplit(url).netloc
        if host in self.silent:
            raise Unreadable(f"{host} did not answer")
        try:
            return self._get(url, *more)
        except NoAnswer as error:
            self.silent[host] = str(error)
            raise

    def tags(self, repository: str, start: str) -> dict[str, str]:
        key = ("tags", repository.lower(), start)
        return self._once(key, lambda: tags(repository, self.get, start=start))

    def tree(self, repository: str, ref: str) -> Read:
        """The files of ``owner/repo`` at a tag or a commit."""
        name = repository.lower()

        def get(path: str) -> bytes | None:
            place = urllib.parse.quote(f"{repository}/{ref}/{path}", safe="/@+~!$&'()*,;=:")
            data = self.get(f"https://raw.githubusercontent.com/{place}")
            if data is not None:
                self._texts[blob(data)] = data
            return data

        def read(path: str) -> bytes | None:
            # Most files are the same in many releases.
            text = self._ids.get((name, ref, path))
            if text is not None and (not text or text in self._texts):
                return self._texts[text] if text else None
            return self._once(("file", name, ref, path), lambda: get(path))

        return read

    def diff(self, commit: Commit) -> str:
        def get() -> str:
            try:
                data = self.get(f"{commit.url}.diff")
            except Unreadable:
                data = None
            text = data.decode("utf-8", "replace") if data else ""
            return text if text.startswith("diff --git") else _git_diff(commit)

        return self._once(("diff", commit), get)

    def log(self, repository: str, before: Release, after: Release) -> list[tuple[str, str]]:
        """The commits between two releases, each with its message."""
        key = ("log", repository.lower(), before.tag, after.tag)
        return self._once(key, lambda: _git_log(repository, before, after))

    def _lists(self, repository: str, commits: list[str]) -> Clone | None:
        """A clone with the lists of files of some commits, None without git."""

        def clone() -> Clone | None:
            with _git():
                return Clone(repository)
            return None

        git = self._once(("clone", repository.lower()), clone)
        if git:
            with git.lock, _git():
                if missing := [c for c in dict.fromkeys(commits) if c not in git.has]:
                    git("fetch", "-q", "--depth=1", "--filter=blob:none", "origin", *missing)
                    git.has.update(missing)
                return git
        return None

    def changed(self, repository: str, before: Release, after: Release) -> list[str]:
        """The paths of the files that differ between two releases."""
        sides = [before.ref, after.ref]
        found = ""
        if git := self._lists(repository, sides):
            with _git():
                found = git("diff-tree", "-r", "--name-only", "-z", *sides)
        return [path for path in found.split("\0") if path]

    def ids(
        self, repository: str, paths: list[str], commits: list[str]
    ) -> dict[tuple[str, str], str]:
        """What git calls the text of each file at each commit, by (commit, path): "" for a file
        that is not there. Nothing at all when that cannot be known."""
        name = repository.lower()
        wanted = [(commit, path) for commit in dict.fromkeys(commits) for path in paths]
        missing = dict.fromkeys(c for c, path in wanted if (name, c, path) not in self._ids)
        if missing:
            git = self._lists(repository, list(missing))
            if git is None:
                return {}
            with _git():
                trees = git("rev-parse", *(f"{commit}^{{tree}}" for commit in missing)).split()
                pairs = "".join(f"{_NOTHING} {tree}\n" for tree in trees)
                show = ("diff-tree", "-r", "--raw", "--no-abbrev", "--stdin")
                listed = git(*show, "--", *paths, stdin=pairs)
                texts: dict[tuple[str, str], str] = {}
                tree = ""
                for line in listed.split("\n"):
                    about, tab, path = line.partition("\t")
                    if tab:
                        texts[tree, path] = about.split()[3][:TEXT]
                    elif line:
                        tree = line.split()[1]
                for commit, tree in zip(missing, trees, strict=True):
                    for path in paths:
                        self._ids[name, commit, path] = texts.get((tree, path), "")
        if any((name, *one) not in self._ids for one in wanted):
            return {}
        return {one: self._ids[(name, *one)] for one in wanted}

    def fixes(self, record: Record, package: str, ecosystem: str) -> Fixes:
        """``find_fixes``, kept on disk."""
        name = re.sub(r"[^A-Za-z0-9.-]", "_", f"{record['id']}_{package}_{record.get('modified')}")
        file = self.cache_dir / f"{name}.json"
        try:
            return _load(json.loads(file.read_text(encoding="utf-8")))
        except (OSError, ValueError, TypeError, KeyError):
            pass
        found = find_fixes(record, package, ecosystem, self)
        if found:
            try:
                file.parent.mkdir(parents=True, exist_ok=True)
                file.write_text(json.dumps(asdict(found), default=sorted), "utf-8")
            except OSError:
                pass
        return found


def _load(kept: dict[str, Any]) -> Fixes:
    def change(c: dict[str, Any]) -> Change:
        return Change(c["path"], c["before"], *(frozenset(c[k]) for k in ("old", "new", "beside")))

    lines = (Fix(**{**fix, "changes": tuple(map(change, fix["changes"]))}) for fix in kept["lines"])
    affected, clean = (
        {release: tuple(texts) for release, texts in kept["files"][which].items()}
        for which in ("affected", "clean")
    )
    return Fixes(
        tuple(lines),
        Files(tuple(kept["files"]["paths"]), affected, clean),
        kept["url"],
        tuple((name, Release(**old), Release(**new)) for name, old, new in kept["between"]),
        tuple(kept["wrong"]),
    )


# --------------------------------------------------------------- the project's own copy


def folder(root: Path) -> Read:
    """The files of a package that is in a folder of this computer."""

    def read(path: str) -> bytes | None:
        file = root / path
        try:
            if ".." in Path(path).parts or not file.is_file():
                return None
            if file.stat().st_size > MAX_FILE:
                raise Unreadable(f"{file}: too large")
            return file.read_bytes()
        except OSError as error:
            raise Unreadable(str(error)) from error

    return by_the_end(read)


def by_the_end(read: Read) -> Read:
    """Finds ``src/Symfony/Component/Process/Process.php`` as ``Process.php`` in a repository, or
    a folder, that has a part of the one that the fix is for."""
    cut: list[int] = []

    def find(path: str) -> bytes | None:
        parts = path.split("/")
        for start in [*cut, *(i for i in range(len(parts)) if i not in cut)]:
            if start < len(parts) and (data := read("/".join(parts[start:]))) is not None:
                cut[:] = [start]
                return data
        return None

    return find


def code_of(one: Elsewhere, project: Path, web: GitHub) -> tuple[str, Read] | None:
    """The name of the repository that the project takes a package from, and its files. None when
    it is not one that can be read: not on GitHub, and not on this computer."""
    if one.fork == ".":
        return "", folder(project / one.source.removeprefix("the folder "))
    if one.fork:
        found = re.match(r"github\.com/([^/]+/([^/]+))(?:/(.+))?$", one.fork, re.IGNORECASE)
        here = _module_cache(one.fork, one.built)
        if here:
            return found[2] if found else "", folder(here)
        if not found:
            return None
        inside = re.sub(r"(^|/)v\d+$", "", found[3] or "")
        commit = re.search(r"[-.]\d{14}-([0-9a-f]{12})$", one.built)
        version = one.built.removesuffix("+incompatible")
        ref = commit[1] if commit else f"{inside}/{version}" if inside else version
        return found[2], web.tree(found[1], ref)
    taken = re.match(r"git, github\.com/([^/\s]+/([^/\s]+))(?: at (\S+))?$", one.source)
    return (taken[2], web.tree(taken[1], taken[3] or "HEAD")) if taken else None


def _module_cache(module: str, version: str) -> Path | None:
    """The folder where Go keeps a module that was downloaded here."""
    root = os.environ.get("GOMODCACHE") or os.path.join(
        os.environ.get("GOPATH", "").split(os.pathsep)[0] or Path.home() / "go", "pkg", "mod"
    )
    escaped = re.sub(r"[A-Z]", lambda m: "!" + m[0].lower(), f"{module}@{version}")
    path = Path(root) / escaped
    return path if ".." not in Path(escaped).parts and path.is_dir() else None


# ------------------------------------------------------------------ the packages of a scan


def read_code(
    questions: list[tuple[Elsewhere, Record]], project: Path, web: GitHub
) -> dict[tuple[Elsewhere, str], FixReading]:
    """For each package from elsewhere and each advisory about it, what its code says about the
    fix, by the advisory's id. The ones that the code does not settle are left out."""

    def ask(question: tuple[Elsewhere, Record]) -> FixReading | None:
        one, record = question
        try:
            code = code_of(one, project, web)
            if code is None:
                return None
            name, read = code
            fixes = web.fixes(record, one.package, one.ecosystem)
            home = fixes.url.split("/")[4].lower() if fixes else ""
            if one.ecosystem == "Packagist" and home != name.lower():
                read = by_the_end(read)
            found = judge(fixes, read, web)
        except Unreadable:
            return None
        if found.verdict == UNKNOWN:
            return None
        return FixReading(
            found.verdict, found.fix, found.files, found.same_as, found.old, found.new
        )

    worst = sorted(questions, key=lambda q: _SEVERITY.index(osv_severity(q[1])), reverse=True)
    asked = worst[:MAX_QUESTIONS]
    if not asked:
        return {}
    with ThreadPoolExecutor(max_workers=16) as pool:
        answers = pool.map(ask, asked)
    return {(one, str(r["id"])): a for (one, r), a in zip(asked, answers, strict=True) if a}


_SEVERITY = [None, Severity.INFO, Severity.LOW, Severity.MODERATE, Severity.HIGH, Severity.CRITICAL]


def read_alerts(alerts: list[tuple[Vulnerability, Elsewhere]], project: Path, web: GitHub) -> None:
    """Sets what the code says about the fix on each alert of a package from elsewhere."""
    records: dict[tuple[str, str], list[Record]] = {}
    questions: list[tuple[Elsewhere, Record]] = []
    asked: list[tuple[Vulnerability, Elsewhere, str]] = []
    for vuln, one in alerts:
        key = (one.package, one.ecosystem)
        if key not in records:
            try:
                records[key] = distinct(osv_records(*key))
            except (ScanError, OSError):
                records[key] = []  # the alert stays as it is
        for record in records[key]:
            if names(record) & set(vuln.ids):
                questions.append((one, record))
                asked.append((vuln, one, str(record["id"])))
                break
    readings = read_code(questions, project, web)
    for vuln, one, advisory in asked:
        vuln.fix_reading = readings.get((one, advisory))
