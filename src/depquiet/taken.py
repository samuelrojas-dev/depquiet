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
from collections.abc import Collection, Iterable, Mapping, Sequence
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
        """Whether the clone does not have the whole history."""
        return (self._git("rev-parse", "--is-shallow-repository") or "").strip() == "true"

    def _git(self, *args: str) -> str | None:
        """What git says, or None when it does not know or takes too long."""
        self.until = self.until or time.monotonic() + _PATIENCE
        try:
            done = subprocess.run(
                ["git", "-C", str(self.path), *args],
                capture_output=True,
                timeout=max(self.until - time.monotonic(), 0.1),
                check=False,
                # a clone without its old files would go and get them, one by one
                env={**git_env(), "GIT_NO_LAZY_FETCH": "1"},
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
        said = self._git("log", "-i", "-G", asks, "--format=%ct", "--", f":(literal){file}")
        if said is None:
            raise TimeoutError
        times = [int(line) for line in said.split()]
        return datetime.fromtimestamp(min(times), UTC).date() if times else None

    def asked(self, name: str, places: Sequence[str], npm: bool = False) -> date | None:
        """When one of these places first had the name. TimeoutError when git did not answer."""
        files = dict.fromkeys(m["file"] for place in places if (m := _AT.match(place)))
        days = (self._first_day(file, name, npm) for file in list(files)[:_PLACES])
        return min((day for day in days if day), default=None)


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
