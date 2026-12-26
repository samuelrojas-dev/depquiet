"""Names that a project asked for before anybody had them on PyPI, and that somebody has now.

A guide says ``pip install acme-tool``, and the package was never published. While nobody has the
name the command fails, and ``names`` says so. The day that somebody takes it, the command works
again, with their code. A tool that asks whether the package exists sees no problem, and the package
can look like a real one.

The history of the project tells the two apart: its own files named the package first. That is also
what happens when somebody writes a guide and publishes the package a week later, so the packages
that are the project's own are left out: the ones that say that they come from its owner on GitHub,
that share an account with its other packages, or whose author or description are in its files. So
are the ones that are on PyPI for more than a year: those were nearly always the work of a partner,
or had older releases that were removed.
"""

from __future__ import annotations

import re
import subprocess
import time
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

from depquiet.dependabot_check import repository
from depquiet.gitenv import git_env
from depquiet.pypi import Project

_NEW = 365  # days: after that, an unknown package has been seen by many people
_NIGHTLY = 100  # releases: who publishes every night takes the old ones away
_PATIENCE = 120  # seconds for the whole history
_PLACES = 4  # files for each name
_MANIFESTS = ("pyproject.toml", "setup.cfg", "setup.py", "package.json")
_LISTS = re.compile(r"\.(?:toml|cfg|txt|in|json|jsonc|ya?ml)$")
_AT = re.compile(r"^(?P<file>.+?)(?::\d+|, cell \d+.*|#.*)?$")
_ON_GITHUB = re.compile(r"github\.com/([\w.-]+)/")


@dataclass(frozen=True)
class Taken:
    """A name that the project's files had before PyPI had a package with it."""

    name: str
    where: tuple[str, ...]
    asked: date  # when a file of the project first had it
    first: date  # its first release on PyPI
    accounts: tuple[str, ...] = ()
    page: str = ""  # where its page on PyPI says that it comes from
    makes: bool = False  # the project makes a package with that name


@dataclass
class Found:
    taken: list[Taken] = field(default_factory=list)
    unread: list[str] = field(default_factory=list)  # git did not answer about these
    short: bool = False  # the clone does not have the whole history


class _Git:
    def __init__(self, path: Path) -> None:
        self.path, self.until = path, time.monotonic() + _PATIENCE

    def __call__(self, *args: str) -> str | None:
        """What git says, or None when it does not know or takes too long."""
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

    def first_day(self, file: str, name: str) -> date | None:
        """The day of the first commit where a line of this file asked for the package."""
        spelled = re.sub(r"-", "[-_.]+", re.escape(name).replace(r"\-", "-"))
        alone = rf"(^|[^A-Za-z0-9_./-]){spelled}($|[^A-Za-z0-9_/-])"
        asks = alone if _LISTS.search(file) else rf"(pip|uv|uvx|easy_install)[^A-Za-z].*{alone}"
        said = self("log", "-i", "-G", asks, "--format=%ct", "--", f":(literal){file}")
        if said is None:
            raise TimeoutError
        times = [int(line) for line in said.split()]
        return datetime.fromtimestamp(min(times), UTC).date() if times else None


def _is_ours(project: Project, manifests: str) -> bool:
    """Whether the project's own files name the author of the package, or describe it the same."""
    if len(project.summary) > 15 and project.summary.lower() in manifests:
        return True
    named = (rf"[\"'<]\s*{re.escape(who)}\s*[\"'<>]" for who in project.people)
    return any(re.search(one, manifests) for one in named)


def find(
    path: Path,
    asked: Mapping[str, Sequence[str]],
    known: Mapping[str, Project],
    own: Iterable[Project],
    makes: Iterable[str] = (),
    manifests_of: Iterable[str] = (),
) -> Found:
    """``asked`` is name -> the places of the project that ask for it, as "docs/a.md:3".

    ``manifests_of`` has the files where the packages of the project say what they are.
    """
    git, out, made = _Git(path), Found(), set(makes)
    oldest = git("log", "--max-parents=0", "--format=%ct", "HEAD")
    if not oldest or not oldest.split():
        return out
    start = datetime.fromtimestamp(min(int(line) for line in oldest.split()), UTC).date()
    since = datetime.now(UTC).date() - timedelta(days=_NEW)
    out.short = (git("rev-parse", "--is-shallow-repository") or "").strip() == "true"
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
        if project.first <= max(start + timedelta(days=1), since) or ours & project.accounts:
            continue
        owners = {m[1] for page in project.pages for m in _ON_GITHUB.finditer(f"{page}/")}
        if (owner and owner in owners) or _is_ours(project, manifests):
            continue
        files = dict.fromkeys(m["file"] for place in places if (m := _AT.match(place)))
        days: list[date] = []
        for file in list(files)[:_PLACES]:
            try:
                day = git.first_day(file, name)
            except TimeoutError:
                out.unread.append(name)
                break
            days += [day] if day else []
        # A day or two before is somebody who writes about what comes out that week.
        if days and min(days) + timedelta(days=1) < project.first:
            out.taken.append(
                Taken(
                    *(name, tuple(places), min(days), project.first),
                    accounts=tuple(sorted(project.accounts)),
                    page=min((page for page in project.pages), default=""),
                    makes=name in made,
                )
            )
    return out
