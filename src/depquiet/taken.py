"""Names that a project asked for before anybody had them on PyPI or npm, and somebody has now.

A guide says ``pip install acme-tool``, and the package was never published. While nobody has the
name the command fails, and ``names`` says so. The day that somebody takes it, the command works
again, with their code. A tool that asks whether the package exists sees no problem, and the package
can look like a real one.

The history of the project tells the two apart: its own files named the package first. That is also
what happens when somebody writes a guide and publishes the package a week later, so the packages
that are the project's own are left out: the ones that say that they come from its owner on GitHub,
that share an account with its other packages, or whose author or description are in its files. So
are the ones that are there for more than a year: those were nearly always the work of a partner, or
had older releases that were removed. That does not count for a package with almost nothing inside.
"""

from __future__ import annotations

import re
import subprocess
import time
from bisect import bisect_right
from collections.abc import Collection, Iterable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta
from functools import cached_property
from pathlib import Path
from typing import Protocol

from depquiet.dependabot_check import repository
from depquiet.gitenv import git_env

NEW = timedelta(days=365)  # after that, an unknown package has been seen by many people
_NIGHTLY = 100  # releases: who publishes every night takes the old ones away
_PATIENCE = 120  # seconds for the whole history
_PLACES = 4  # files for each name
_MANIFESTS = ("pyproject.toml", "setup.cfg", "setup.py", "package.json")
_LISTS = re.compile(r"\.(?:toml|cfg|txt|in|json|jsonc|ya?ml)$")
_AT = re.compile(r"^(?P<file>.+?)(?::\d+|, cell \d+.*|#.*)?$")
_ON_GITHUB = re.compile(r"github\.com/([\w.-]+)/")
_CONTENT = re.compile(rb"[0-9a-f]{40,64} (?P<kind>\w+) (?P<size>\d+)\n")  # git cat-file --batch


class Package(Protocol):
    """What PyPI or npm says about who has a package."""

    @property
    def first(self) -> date | None: ...
    @property
    def earliest(self) -> date | None: ...  # the same, with the releases that were removed
    @property
    def releases(self) -> int: ...
    @property
    def accounts(self) -> frozenset[str]: ...
    @property
    def organization(self) -> str: ...
    @property
    def pages(self) -> frozenset[str]: ...
    @property
    def people(self) -> frozenset[str]: ...
    @property
    def summary(self) -> str: ...


@dataclass(frozen=True)
class Taken:
    """A name that the project's files had before PyPI or npm had a package with it."""

    name: str
    where: tuple[str, ...]
    asked: date  # when a file of the project first had it
    first: date  # its first release
    accounts: tuple[str, ...] = ()
    page: str = ""  # where it says that it comes from
    makes: bool = False  # the project makes a package with that name
    on: str = "PyPI"
    why: str = ""
    records: tuple[str, ...] = ()  # of malware with that name
    hollow: bool = False  # there is almost nothing inside


@dataclass
class Found:
    taken: list[Taken] = field(default_factory=list)
    unread: list[str] = field(default_factory=list)  # git did not answer about these


class OldFiles:
    """The files of a project as they were in its commits. One git reads all of them."""

    def __init__(self, git: subprocess.Popen[bytes], until: float) -> None:
        self._git, self._until = git, until
        self._last: tuple[tuple[str, str], bytes] = (("", ""), b"")

    def read(self, commit: str, file: str) -> bytes:
        """A file in lower case, b"" when it was not there. TimeoutError when git is silent."""
        if self._last[0] != (commit, file):
            self._last = (commit, file), self._content(f"{commit}:./{file}").lower()
        return self._last[1]

    def _content(self, name: str) -> bytes:
        git = self._git
        if git.stdin is None or git.stdout is None or time.monotonic() > self._until:
            raise TimeoutError
        if "\n" in name:
            return b""
        try:
            git.stdin.write(name.encode() + b"\n")
            git.stdin.flush()
            said = git.stdout.readline()
            if m := _CONTENT.fullmatch(said):
                data = git.stdout.read(int(m["size"]) + 1)[:-1]
                return data if m["kind"] == b"blob" else b""
        except OSError as e:
            raise TimeoutError from e
        if not said.endswith(b" missing\n"):
            raise TimeoutError
        return b""


class History:
    """Since when the files of a project have each name."""

    def __init__(self, path: Path) -> None:
        self.path, self.until = path, 0.0

    @cached_property
    def start(self) -> date | None:
        """The day of the first commit, None when there is no history."""
        oldest = (self._git("log", "--max-parents=0", "--format=%ct", "HEAD") or "").split()
        return datetime.fromtimestamp(min(map(int, oldest)), UTC).date() if oldest else None

    @cached_property
    def short(self) -> bool:
        """Whether the clone does not have the whole history, or not the old files."""
        if (self._git("rev-parse", "--is-shallow-repository") or "").strip() == "true":
            return True
        return bool(self._git("config", "--get-regexp", r"^remote\..*\.promisor$"))

    def has(self, place: str) -> bool:
        """Whether a file, or a folder, is in the repository."""
        return bool(self._git("ls-files", "--", f":(literal){place}"))

    @cached_property
    def _line(self) -> list[tuple[int, str]]:
        """The time of each commit of this branch, and the commit. The oldest is the first."""
        said = self._git("log", "--first-parent", "--format=%ct %H", "HEAD")
        if said is None:
            raise TimeoutError
        return [(int(when), commit) for when, commit in map(str.split, said.splitlines())][::-1]

    @cached_property
    def _sure(self) -> list[int]:
        """The places in the line of the commits whose time can be right.

        The times do not always go up: a clock was wrong, or somebody brought an old commit with
        its old date.
        """
        return _in_order([when for when, _ in self._line])

    @cached_property
    def _came(self) -> dict[str, int | None]:
        """When each commit was in this branch for sure, None when no time after it is right."""
        sure, when, came = set(self._sure), None, {}
        for place in range(len(self._line) - 1, -1, -1):
            said, commit = self._line[place]
            when = said if place in sure else when
            came[commit] = when
        return came

    def commit(self, when: datetime) -> str:
        """The commit that this branch was in at a moment, "" before the first one."""
        after = bisect_right(self._sure, when.timestamp(), key=lambda place: self._line[place][0])
        return self._line[self._sure[after - 1]][1] if after else ""

    @contextmanager
    def old_files(self) -> Iterator[OldFiles]:
        with subprocess.Popen(
            ["git", "-C", str(self.path), "cat-file", "--batch"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env=_env(),
        ) as git:
            yield OldFiles(git, self._deadline())

    def _deadline(self) -> float:
        self.until = self.until or time.monotonic() + _PATIENCE
        return self.until

    def _git(self, *args: str) -> str | None:
        """What git says, or None when it does not know or takes too long."""
        try:
            done = subprocess.run(
                ["git", "-C", str(self.path), *args],
                capture_output=True,
                timeout=max(self._deadline() - time.monotonic(), 0.1),
                check=False,
                env=_env(),
            )
        except (OSError, subprocess.SubprocessError):
            return None
        return done.stdout.decode("utf-8", "replace") if done.returncode == 0 else None

    def _first_day(self, file: str, name: str, npm: bool) -> date | None:
        """The day of the first commit where a line of this file asked for the package."""
        spelled = re.escape(name).replace(r"\-", "-")
        if npm:
            tools = "npm|npx|pnpm|pnpx|yarn|bun|bunx"
            if short := name.startswith("create-") and spelled.removeprefix("create-"):
                spelled = f"({spelled}|(create|init)[ \t]+{short})"  # npm create acme
        else:
            tools, spelled = "pip|uv|uvx|easy_install", spelled.replace("-", "[-_.]+")
        ends = r"($|[^A-Za-z0-9_/-])"
        if _LISTS.search(file):
            asks = rf"(^|[^A-Za-z0-9_./-]){spelled}{ends}"
        else:
            asks = rf"({tools})[^A-Za-z](.*[^A-Za-z0-9_./-])?{spelled}{ends}"
        # A file that was moved asked for the package in its old place too.
        looks = ("log", "--follow", "-i", "-G", asks, "--format=%H %ct")
        said = self._git(*looks, "--", f":(literal){file}")
        if said is None:
            raise TimeoutError
        times = [self._came.get(h, int(when)) for h, when in map(str.split, said.splitlines())]
        oldest = min((when for when in times if when), default=0)
        return datetime.fromtimestamp(oldest, UTC).date() if oldest else None

    def asked(self, name: str, places: Sequence[str], npm: bool = False) -> date | None:
        """When one of these places first had the name. TimeoutError when git did not answer."""
        files = dict.fromkeys(m["file"] for place in places if (m := _AT.match(place)))
        days = (self._first_day(file, name, npm) for file in list(files)[:_PLACES])
        return min((day for day in days if day), default=None)


def _in_order(times: Sequence[int]) -> list[int]:
    """The places of the longest row of times that go up, without the ones that are out of it.

    When two rows are as long, the one with the later times: an old date on a commit that came
    later is more common than a clock that is ahead.
    """
    first: list[int] = []  # the time of the best row of each length, from the end, below zero
    at: list[int] = []  # and its place
    after = [-1] * len(times)  # the place that goes after each one
    for place in range(len(times) - 1, -1, -1):
        length = bisect_right(first, -times[place])
        after[place] = at[length - 1] if length else -1
        first[length : length + 1], at[length : length + 1] = [-times[place]], [place]
    row = at[-1:]
    while row and after[row[-1]] >= 0:
        row.append(after[row[-1]])
    return row


def _env() -> dict[str, str]:
    # a clone without its old files would go and get them, one by one
    return {**git_env(), "GIT_NO_LAZY_FETCH": "1"}


def _is_ours(project: Package, manifests: str) -> bool:
    """Whether the project's own files name the author of the package, or describe it the same."""
    if len(project.summary) > 15 and project.summary.lower() in manifests:
        return True
    named = (rf"[\"'<]\s*{re.escape(who)}\s*[\"'<>]" for who in project.people)
    return any(re.search(one, manifests) for one in named)


def find(
    history: History,
    asked: Mapping[str, Sequence[str]],
    known: Mapping[str, Package],
    own: Iterable[Package],
    makes: Iterable[str] = (),
    manifests_of: Iterable[str] = (),
    npm: bool = False,
    hollow: Collection[str] = (),
) -> Found:
    """``asked`` is name -> the places of the project that ask for it, as "docs/a.md:3".

    ``manifests_of`` has the files where the packages of the project say what they are. ``hollow``
    has the packages with almost nothing inside: time does not make one of those the work of a
    partner, so they are reported after more than a year too.
    """
    out, made, path, start = Found(), set(makes), history.path, history.start
    if start is None:
        return out
    since = datetime.now(UTC).date() - NEW
    owner = repository(path).partition("/")[0].lower()
    ours = {who for project in own for who in project.accounts}
    manifests = "\n".join(
        manifest.read_text("utf-8", "replace").lower()
        for name in dict.fromkeys((*_MANIFESTS, *manifests_of))
        if (manifest := path / name).is_file()
    )
    for name, places in sorted(asked.items()):
        project = known.get(name)
        if project is None or project.first is None or project.organization:
            continue
        if project.releases >= _NIGHTLY:
            continue
        oldest = start + timedelta(days=1)
        if project.first <= (oldest if name in hollow else max(oldest, since)):
            continue
        if ours & project.accounts:
            continue
        owners = {m[1] for page in project.pages for m in _ON_GITHUB.finditer(f"{page}/")}
        if (owner and owner in owners) or _is_ours(project, manifests):
            continue
        try:
            day = history.asked(name, places, npm)
        except TimeoutError:
            out.unread.append(name)
            continue
        # A day or two before is somebody who writes about what comes out that week.
        if day and day + timedelta(days=1) < (project.earliest or project.first):
            out.taken.append(
                Taken(
                    *(name, tuple(places), day, project.first),
                    accounts=tuple(sorted(project.accounts)),
                    page=min(project.pages, default=""),
                    makes=name in made,
                    on="npm" if npm else "PyPI",
                    hollow=name in hollow,
                )
            )
    return out
