"""``depquiet names --scope @acme``: who has the names of a company's packages without its scope?

``@acme/tool`` can only be published by acme. ``tool`` can belong to anybody, and it is what a
person or a coding agent installs when they forget the scope. The programs of the packages are names
too: ``npx acme-run`` asks npm for ``acme-run`` where ``@acme/tool`` is not installed.

npm lists the packages of a scope, so this needs no repository. For each of those names it finds the
ones that somebody else took after the package was there, and the ones that were malware. The ones
that are older than the package belong to other projects, and only some are listed. The ones that
nobody has are counted: the public log of a CI should not tell everybody which are free.

It asks npm and OSV.dev. It installs nothing and runs nothing.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass, field
from datetime import date
from typing import Any

from depquiet import malware, npmnames
from depquiet.names import _day, _some, _wrap
from depquiet.pypi import NOBODY, THERE, UNKNOWN, Unanswered
from depquiet.scanners import ScanError

_LONGEST = 30_000_000  # bytes, packed: the history of one of the packages of the scope
_ON_GITHUB = re.compile(r"github\.com[/:]([\w.-]+)/")


@dataclass(frozen=True)
class Short:
    """A name that somebody else has, or had, and that is the one of a package without its scope."""

    name: str
    package: str  # "@acme/tool"
    ours: date | None  # since when the package is there
    first: date | None  # since when somebody has the name
    gone: date | None = None  # when npm took it away
    accounts: tuple[str, ...] = ()
    summary: str = ""
    acts: bool = False  # it runs something when it is installed
    records: tuple[str, ...] = ()  # of malware with that name
    program: bool = False  # it is a program of the package, and not its name


@dataclass
class Report:
    scope: str
    packages: int = 0
    names: int = 0
    taken: list[Short] = field(default_factory=list)
    pulled: list[Short] = field(default_factory=list)  # they were malware, and are not there
    free: list[str] = field(default_factory=list)
    kept: list[str] = field(default_factory=list)  # npm keeps them, without a record of malware
    older: list[str] = field(default_factory=list)  # of other people, since before the package
    own: list[str] = field(default_factory=list)  # whoever has the scope has these too
    unknown: list[str] = field(default_factory=list)  # npm did not answer about these
    unlisted: list[str] = field(default_factory=list)  # OSV.dev did not answer about these

    @property
    def found(self) -> bool:
        return bool(self.taken or self.pulled)

    @property
    def complete(self) -> bool:
        return not (self.unknown or self.unlisted)

    def to_dict(self) -> dict[str, Any]:
        def day(d: date | None) -> str | None:
            return d.isoformat() if d else None

        def short(s: Short) -> dict[str, Any]:
            return {
                **{"name": s.name, "package": s.package, "is_a_program": s.program},
                **{"package_since": day(s.ours), "taken_since": day(s.first)},
                **{"removed": day(s.gone), "accounts": list(s.accounts), "summary": s.summary},
                **{"runs_on_install": s.acts, "malware_records": list(s.records)},
            }

        return {
            **{"scope": self.scope, "packages": self.packages, "names_asked": self.names},
            "taken_by_somebody": [short(s) for s in self.taken],
            "were_malware": [short(s) for s in self.pulled],
            **{
                "nobody_has": self.free,
                "kept_by_npm": self.kept,
                "older_than_the_package": self.older,
            },
            **{"yours": self.own, "not_checked": self.unknown},
            "malware_not_checked": self.unlisted,
        }


def read(
    scope: str, accept: Sequence[str] = (), tell: Callable[[str], object] = lambda _: None
) -> Report:
    """Ask npm who has each name of the packages of a scope without the scope."""
    said = scope.strip()
    scope, _, package = said.strip("/").removeprefix("@").lower().partition("/")
    scope = f"@{scope}"
    if package:
        raise ScanError(f"{said} is a package. Its scope is {scope}: --scope {scope}")
    if not re.fullmatch(r"@[a-z0-9~-][a-z0-9._~-]*", scope):
        raise ScanError(f'"{said}" is not a scope of npm. It has to be like --scope @acme')
    npm, report = npmnames.Npm(), Report(scope)
    try:
        listed = npm.packages(scope)
    except Unanswered as e:
        raise ScanError("npm did not answer, so no name was checked.") from e
    if listed is None:
        raise ScanError(f"nobody has {scope} on npm.")
    packages = sorted(name for name in listed if name.startswith(f"{scope}/"))
    tell(f"Asking npm about the {len(packages)} packages of {scope}...")
    npm.many(npm.latest, ((name,) for name in packages))
    asked: dict[str, tuple[str, bool]] = {}
    for package in packages:
        asked.setdefault(package.partition("/")[2], (package, False))
    for package in packages:
        newest = npm.latest(package)
        for program in sorted(newest.programs) if newest else ():
            if npmnames.is_name(program) and "/" not in program:
                asked.setdefault(program, (package, True))
    report.packages, report.names = len(packages), len(asked)
    npm.many(npm.state, ((name,) for name in asked))

    # Who has the scope: its accounts, and the owners of its repositories.
    ours = [found for package in packages if (found := npm.latest(package))]
    accounts = {who for found in ours for who in found.accounts}
    owners = {who for found in ours for who in _owners(found.pages)}
    others, held = [], []
    for name in sorted(asked):
        state, newest = npm.state(name), npm.latest(name)
        if name in listed:
            report.own.append(name)
        elif state == UNKNOWN:
            report.unknown.append(name)
        elif state in (NOBODY, npmnames.REMOVED, npmnames.HELD):
            held.append(name)
        elif newest and (newest.accounts & accounts or _owners(newest.pages) & owners):
            report.own.append(name)
        elif state == THERE:
            others.append(name)
    npm.many(npm.package, ((name,) for name in others))
    npm.many(
        lambda package: npm.package(package, _LONGEST),
        ((asked[name][0],) for name in (*others, *(n for n in held if npm.latest(n)))),
    )
    records = _records([*others, *held], report)
    known = set(accept)
    for name in others:
        package, is_program = asked[name]
        theirs, mine = npm.package(name), npm.package(package, _LONGEST)
        newest = npm.latest(name)
        # A very long history is the one of a package that everybody knows.
        if theirs is None or theirs.first is None or newest is None:
            report.older.append(name)
        elif mine is None or mine.earliest is None:
            report.unknown.append(name)
        elif theirs.first <= mine.earliest:
            report.older.append(name)
        elif name not in known:
            report.taken.append(
                Short(
                    *(name, package, mine.earliest, theirs.first),
                    accounts=tuple(sorted(theirs.accounts)),
                    summary=newest.summary,
                    acts=newest.acts,
                    records=records.get(name, ()),
                    program=is_program,
                )
            )
    for name in held:
        package, is_program = asked[name]
        if name in npmnames.OF_NODE or not records.get(name):
            (report.kept if npm.latest(name) else report.free).append(name)
        elif name not in known:
            theirs = npm.package(name)
            mine = npm.package(package, _LONGEST)
            report.pulled.append(
                Short(
                    *(name, package, mine.earliest if mine else None),
                    theirs.earliest if theirs else None,
                    theirs.gone if theirs else None,
                    records=records[name],
                    program=is_program,
                )
            )
    report.unknown = sorted({*report.unknown, *npm.unanswered})
    return report


def _owners(pages: frozenset[str]) -> set[str]:
    return {m[1] for page in pages for m in _ON_GITHUB.finditer(f"{page}/")}


def _records(names: list[str], report: Report) -> dict[str, tuple[str, ...]]:
    try:
        found = malware.recorded((name, "npm") for name in names)
    except (ScanError, OSError, ValueError):
        report.unlisted = sorted(names)
        return {}
    return {name: tuple(ids) for name, ids in zip(names, found, strict=True) if ids}


# ------------------------------------------------------------------- the words


def _what(short: Short) -> str:
    return f"a program of {short.package}" if short.program else short.package


def _taken_lines(short: Short) -> Iterator[str]:
    yield from _wrap(f"{short.name}  {_what(short)}", 2)
    text = f"Somebody has it since {_day(short.first)}" if short.first else "Somebody has it"
    text += f" ({_some(short.accounts, 3)})." if short.accounts else "."
    if short.summary:
        says = short.summary if len(short.summary) <= 100 else f"{short.summary[:100].rstrip()}..."
        text += f' It says: "{says}"' + "." * (says[-1] not in ".!?")
    if short.acts:
        text += " It runs something when it is installed."
    if short.records:
        text += f" There is a record of malware with that name ({_some(short.records, 2)})."
    yield from _wrap(text)


def _pulled_lines(short: Short) -> Iterator[str]:
    yield from _wrap(f"{short.name}  {_what(short)}", 2)
    text = f"It is listed as malware ({_some(short.records, 2)})."
    if short.first:
        text += f" Its first release was of {_day(short.first)}"
        text += f", and npm has the name since {_day(short.gone)}." if short.gone else "."
    if not short.gone:
        text += " Today there is nothing to install under that name."
    yield from _wrap(text)


def lines(report: Report) -> Iterator[str]:
    """The report, for people."""
    if report.pulled:
        yield f"These are names of {report.scope} without the scope, and they were malware:"
        for short in sorted(report.pulled, key=lambda s: s.first or date.min, reverse=True):
            yield from _pulled_lines(short)
        yield ""
    if report.taken:
        these = "These too" if report.pulled else f"These are names of {report.scope}"
        yield f"{these}, and somebody took them, without the scope, after the package was there:"
        for short in sorted(report.taken, key=lambda s: s.first or date.min, reverse=True):
            yield from _taken_lines(short)
        yield from _wrap(
            "Most of the time that is a project with the same name, or somebody who protects it. "
            "Look at each one, and use --accept for the ones that are fine. Do not install one to "
            "see what it does.",
            0,
        )
        yield ""
    if report.free:
        one = len(report.free) == 1
        yield from _wrap(
            f"{len(report.free)} name{'' if one else 's'} that nobody has, and that anybody could "
            f"take. {'It is' if one else 'They are'} not listed here, because a log can be public: "
            "--json has them. npm does not allow to take names only to keep them, so ask its "
            "support for the ones that worry you, and write the whole name in your documents.",
            0,
        )
    if report.kept:
        yield from _wrap(
            f"npm keeps these names, and what it installs is empty: {_some(report.kept)}.", 0
        )
    if report.own:
        yield from _wrap(f"Yours: {_some(report.own)}.", 0)
    if report.older:
        yield from _wrap(f"Older than the package, and of other people: {_some(report.older)}.", 0)
    if report.unlisted:
        yield from _wrap(
            "NOT CHECKED, because OSV.dev did not answer: whether there is a record of malware for "
            f"{_some(report.unlisted)}.",
            0,
        )
    if report.unknown:
        yield from _wrap(f"NOT CHECKED, because npm did not answer: {_some(report.unknown)}.", 0)
    if not report.packages:
        yield f"{report.scope} has no public packages."
    elif not report.found and report.complete:
        yield f"Nobody took a name of {report.scope} after its package was there."
    yield (
        f"Looked at {report.names} names of {report.packages} packages of {report.scope}. Nothing "
        "was installed or run."
    )
