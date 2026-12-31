"""``depquiet names``: does this project ask PyPI or npm for a name that nobody has there?

Whoever registers such a name decides what the next install runs. Nothing warns about it: when the
newest release of a package asks for one, pip and uv go back to an older release that does not, and
the most that they say is that it "does not provide the extra".

Somebody may have taken it already, with an empty package. Then everything installs without a word,
and the next release can bring anything. ``bare`` has the ones with almost nothing inside that
belong to other people than the package that asks for them.

Three places can ask PyPI for a name:

1. ``held``: a dependency. This reads what the newest release that the project allows asks for, with
   the extras that the project uses, and goes on with the dependencies of the dependencies.
2. ``asks``: the requirements of the project, and what its lockfiles took from PyPI.
3. ``says``: the install commands in its documents, its messages and its Dockerfiles, and the
   messages that say to install a module.

``taken`` has the names that the project had first and that somebody else has there now, and
``pulled`` the ones that npm took away because of what was inside, and that the project still asks
for. OSV.dev says which names have a record of malware. ``brings`` has the ranges of the project
that get a bad release of a good package today.

For npm it looks at the last two: the package.json files, and commands such as ``npx acme``, which
runs whatever npm has under that name. The configuration of an MCP server is a command too, and so
are the instructions for a coding agent. ``parts`` has what npm installs by itself with the packages
of the project when it has it, and goes on without when it does not.

``hub`` has the repositories of GitHub that the project takes code from, when nobody has the
account, and ``web`` the domains, when nobody has registered them.

It asks the registries for names and for what each release declares. It installs nothing and runs
nothing. A name that they did not answer about is listed as not checked, never as fine.
"""

from __future__ import annotations

import re
import textwrap
from collections import Counter, defaultdict
from collections.abc import Iterable, Iterator, Mapping, Sequence
from contextlib import suppress
from dataclasses import dataclass, field, replace
from datetime import UTC, date, datetime
from functools import cache
from pathlib import Path
from typing import Any

from depquiet import domains, installcommands, malware, notyet, npmnames, repositories, taken
from depquiet.brings import Brings, Range, find, npm_allows
from depquiet.models import strip_control
from depquiet.pynames import pep503
from depquiet.pypi import (
    EMPTY,
    NOBODY,
    NOTHING,
    QUARANTINED,
    THERE,
    UNKNOWN,
    Project,
    PyPI,
    Release,
    Unanswered,
)
from depquiet.pyrequirements import Wanted, Written, only_for, parse, written
from depquiet.rangecheck_locks import pep440_key
from depquiet.scanners import ScanError

_TOGETHER = 16  # releases read at the same time
_FARTHEST = 400  # releases read to find one that can be installed
_SCOPES = 3  # scopes of a project that are looked for on npm
_SCOPE_OF_ONE = 5  # other packages in a scope that somebody could have made for one name
_SEVERAL = 3  # names that one account has: more than a coincidence
_KNOWN = 12  # packages of a project that are read to see whether it publishes on npm
_MOST = 3000  # packages followed from the project's requirements
_MINE = "Your project makes it, and it is not published yet."
_MODULE = (
    "The code imports it, and says to install it. If its package has another name, say that one."
)
_SOON = {
    "PyPI": (
        "Whoever reads your repository can take a name before you do, and a pending publisher of "
        "PyPI does not keep it. Publish a first version soon. If a package is not for PyPI, say so "
        'with the classifier "Private :: Do Not Upload".'
    ),
    "npm": (
        "Whoever reads your repository can take a name before you do. npm only sets up trusted "
        "publishing for a package that is there, so publish a first version by hand, and soon. If "
        'a package is not for npm, say so in its package.json with "private": true.'
    ),
}


@dataclass(frozen=True)
class Missing:
    """A name under which PyPI, or npm, has nothing to install."""

    name: str
    state: str
    refused: str = ""  # why PyPI would give it to nobody
    only: str = ""  # "only on Windows"
    on: str = "PyPI"
    records: tuple[str, ...] = ()  # of malware with that name
    local: str = ""  # the only version that is asked for, when PyPI cannot have it: "1.0+cu1"

    @property
    def what(self) -> str:
        before = ". It was there once" if self.state in (NOBODY, npmnames.REMOVED) else ""
        listed = f"{before}, and it is listed as malware ({_some(self.records, 2)})"
        return self._state + (listed if self.records else "")

    @property
    def _state(self) -> str:
        return {
            EMPTY: f"somebody has that name on {self.on}, without a release",
            QUARANTINED: f"{self.on} has that name in quarantine, because it may be malware",
            npmnames.REMOVED: f"{self.on} had it, it was removed, and anybody can take the name",
        }.get(self.state, f"nobody has that name on {self.on}")


@dataclass(frozen=True)
class Held:
    """A dependency whose newest release asks for such a name."""

    package: str  # "acme-office[slides]"
    through: tuple[str, ...]  # how the project gets to it
    where: str
    newest: str
    missing: tuple[Missing, ...]
    first: str  # the first release that asks for one, and its day
    since: date | None
    instead: str  # the newest that does not, "" when there is none
    day: date | None
    back: int  # how many releases that is
    lost: tuple[str, ...] = ()  # the extras that this one does not have
    unsure: bool = False  # PyPI does not know what this one asks for
    locked: str = ""  # the version in the lockfile


@dataclass(frozen=True)
class Asked:
    """The project asks for such a name, or tells people to install it."""

    missing: Missing
    where: tuple[str, ...]
    why: str = ""


@dataclass(frozen=True)
class Nearly:
    """A package with almost nothing in it, of other people than the one that asks for it."""

    name: str
    where: tuple[str, ...]
    through: tuple[str, ...]  # how the project gets to it: the last one asks for it
    version: str
    first: date | None
    releases: int
    lines: int
    acts: bool
    accounts: tuple[str, ...]
    askers: tuple[str, ...]  # who has the one that asks for it
    why: str = ""


@dataclass(frozen=True)
class Pulled:
    """A name that npm keeps, because the package that had it was malware."""

    name: str
    where: tuple[str, ...]
    records: tuple[str, ...]
    came: date | None  # the first release of that package
    gone: date | None  # when npm put its empty one there
    versions: tuple[str, ...] = ()
    asked: date | None = None  # since when the project asks for it
    why: str = ""


@dataclass(frozen=True)
class Holder:
    """An account that has several of the names, and none of the packages of the project."""

    account: str
    on: str
    names: tuple[str, ...]
    first: date | None  # the first release of the oldest of them, and of the newest
    last: date | None


@dataclass
class Report:
    held: list[Held] = field(default_factory=list)
    asks: list[Asked] = field(default_factory=list)
    says: list[Asked] = field(default_factory=list)
    parts: list[Asked] = field(default_factory=list)  # of the packages of npm
    bare: list[Nearly] = field(default_factory=list)
    taken: list[taken.Taken] = field(default_factory=list)  # somebody else has them now
    pulled: list[Pulled] = field(default_factory=list)  # npm took them away
    brings: list[Brings] = field(default_factory=list)  # malware, with the next install
    unsure: list[Brings] = field(default_factory=list)  # the same, or a false alarm
    new: list[Asked] = field(default_factory=list)  # the project makes them: not published yet
    kept: list[str] = field(default_factory=list)  # npm keeps them, without a record of malware
    unlisted: list[str] = field(default_factory=list)  # OSV.dev did not answer about these
    undated: list[str] = field(default_factory=list)  # git did not answer about these
    short: bool = False  # the clone does not have the whole history
    apart: list[str] = field(default_factory=list)  # not on PyPI, and not taken from there
    apart_npm: list[str] = field(default_factory=list)  # another registry has them
    owned: list[str] = field(default_factory=list)  # not on npm, and only their owner can take them
    unknown: list[str] = field(default_factory=list)  # there was no answer about these
    silent: list[str] = field(default_factory=list)  # PyPI does not know what they ask for
    files: list[str] = field(default_factory=list)  # where the requirements are
    unread: list[str] = field(default_factory=list)
    hub: repositories.Found = field(default_factory=repositories.Found)  # what GitHub says
    web: domains.Found = field(default_factory=domains.Found)  # what the registries of domains say
    scopes: list[str] = field(default_factory=list)  # on npm, of the project's packages
    names: int = 0
    npm_names: int = 0

    @property
    def found(self) -> bool:
        found = (self.held, self.asks, self.says, self.parts, self.bare, self.taken, self.pulled)
        addresses = (self.hub.nobodys, self.hub.later, self.web.nobodys, self.web.later)
        return any(found) or any(addresses) or bool(self.web.of_modules or self.brings)

    @property
    def holders(self) -> list[Holder]:
        """Who has at least three of the names that are almost empty or that somebody took."""
        by: dict[tuple[str, str], dict[str, date | None]] = defaultdict(dict)
        had_by = [(b.accounts, "PyPI", b.name, b.first) for b in self.bare]
        had_by += [(t.accounts, t.on, t.name, t.first) for t in self.taken]
        for accounts, on, name, day in had_by:
            for account in accounts:
                by[account, on][name] = day
        found = []
        for (account, on), had in by.items():
            if len(had) >= _SEVERAL:
                days = sorted(day for day in had.values() if day)
                first, last = (days[0], days[-1]) if days else (None, None)
                found.append(Holder(account, on, tuple(sorted(had)), first, last))
        return sorted(found, key=lambda h: (-len(h.names), h.account, h.on))

    @property
    def complete(self) -> bool:
        lost = (self.unknown, self.unread, self.undated, self.unlisted)
        web = (self.web.unknown, self.web.not_told)
        return not any((*lost, self.hub.unknown, *web)) and self.looked

    @property
    def looked(self) -> bool:
        """Whether there was something to look at. It may be the wrong folder."""
        asked = self.names or self.npm_names or self.hub.asked or self.web.asked
        return bool(self.files or asked)

    def to_dict(self) -> dict[str, Any]:
        def missing(m: Missing) -> dict[str, Any]:
            return {
                **{"name": m.name, m.on.lower(): m.state, "refused": m.refused, "only": m.only},
                "local_version": m.local,
                "malware_records": list(m.records),
            }

        def asked(a: Asked) -> dict[str, Any]:
            return {**missing(a.missing), "where": list(a.where), "why": a.why}

        def day(d: date | None) -> str | None:
            return d.isoformat() if d else None

        def gets(b: Brings) -> dict[str, Any]:
            return {
                **{"name": b.name, "on": b.on, "asks_for": b.asks, "where": list(b.where)},
                **{"gets": b.gets, "malware_records": list(b.records)},
                **{"instead": b.instead, "newest": b.newest, "doubt": b.doubt},
            }

        return {
            "brings_malware": [gets(b) for b in self.brings],
            "may_bring_malware": [gets(b) for b in self.unsure],
            "held": [
                {
                    **{"package": h.package, "through": list(h.through), "where": h.where},
                    **{"newest": h.newest, "asks_for": [missing(m) for m in h.missing]},
                    **{"since": h.first, "since_day": day(h.since)},
                    **{"instead": h.instead, "instead_day": day(h.day), "releases_back": h.back},
                    **{"lost_extras": list(h.lost), "unsure": h.unsure, "locked": h.locked},
                }
                for h in self.held
            ],
            "asks": [asked(a) for a in self.asks],
            "says": [asked(a) for a in self.says],
            "optional_parts": [asked(a) for a in self.parts],
            "almost_empty": [
                {
                    **{"name": b.name, "where": list(b.where), "through": list(b.through)},
                    **{"version": b.version, "since_day": day(b.first), "releases": b.releases},
                    **{"lines_of_code": b.lines, "setup_acts": b.acts},
                    **{"accounts": list(b.accounts), "asked_by_accounts": list(b.askers)},
                    "why": b.why,
                }
                for b in self.bare
            ],
            "taken_by_somebody": [
                {
                    **{"name": t.name, "where": list(t.where), "asked_since": day(t.asked)},
                    **{f"on_{t.on.lower()}_since": day(t.first), "accounts": list(t.accounts)},
                    **{"page": t.page, "made_here": t.makes, "why": t.why},
                    "almost_empty": t.hollow,
                    "malware_records": list(t.records),
                }
                for t in self.taken
            ],
            "same_account": [
                {
                    **{"account": h.account, "on": h.on, "names": list(h.names)},
                    **{"first_day": day(h.first), "last_day": day(h.last)},
                }
                for h in self.holders
            ],
            "removed_as_malware": [
                {
                    **{"name": p.name, "where": list(p.where), "malware_records": list(p.records)},
                    **{"published": day(p.came), "removed": day(p.gone)},
                    **{"versions": list(p.versions), "asked_since": day(p.asked), "why": p.why},
                }
                for p in self.pulled
            ],
            "github_accounts_not_there": [
                {"name": n.name, "where": list(n.where), "leads_to": n.now}
                for n in self.hub.nobodys
            ],
            "github_accounts_made_later": [one.to_dict() for one in self.hub.later],
            "github_repositories_moved": self.hub.moved,
            "github_repositories_not_there": self.hub.lost,
            "github_not_checked": self.hub.unknown,
            "github_dates_not_known": len(self.hub.dateless),
            "github_repositories_asked": self.hub.asked,
            "domains_not_there": [one.to_dict() for one in self.web.nobodys],
            "domains_registered_later": [one.to_dict() for one in self.web.later],
            "domains_of_go_modules": [one.to_dict() for one in self.web.of_modules],
            "domains_not_checked": self.web.unknown,
            "go_modules_not_checked": self.web.not_told,
            "domains_whose_registry_does_not_say": self.web.doubt,
            "domains_asked": self.web.asked,
            "not_published_yet": [asked(a) for a in self.new],
            "kept_by_npm": self.kept,
            "from_elsewhere": self.apart,
            "from_another_registry_than_npm": self.apart_npm,
            "only_for_the_owner_of_the_scope": self.owned,
            "not_checked": self.unknown,
            "only_source_code": self.silent,
            "requirement_files": self.files,
            "unreadable_files": self.unread,
            "malware_not_checked": self.unlisted,
            "history_not_read": self.undated,
            "history_is_cut": self.short,
            "scopes": self.scopes,
            "names_asked": self.names,
            "npm_names_asked": self.npm_names,
        }


# ------------------------------------------------------------------- the dependencies

_FINAL = re.compile(
    r"v?(?:\d+!)?\d+(?:\.\d+)*(?:[-._]?(?:post|rev|r)[-._]?\d*|-\d+)?(?:\+.*)?", re.IGNORECASE
)


def _allowed(project: Project, wanted: Wanted) -> list[str]:
    """The releases that a requirement allows, the newest first, as pip chooses among them."""
    keys = {v: key for v in project.days if (key := pep440_key(v)) and wanted.allows(v)}
    finals = [v for v in keys if _FINAL.fullmatch(v)]
    return sorted(finals or keys, key=lambda v: keys[v], reverse=True)


@cache
def _asked(release: Release, extras: tuple[str, ...]) -> tuple[tuple[Wanted, str], ...]:
    """What a release asks for with those extras, and on which machines."""
    out = []
    for line in release.asks:
        named = re.findall(r"extra\s*==\s*[\"']([^\"']+)", line)
        if named and " or " not in line and not {pep503(e) for e in named} & set(extras):
            continue
        if (wanted := parse(line)) and (only := only_for(wanted.marker, extras)) is not None:
            out.append((wanted, only))
    return tuple(out)


def _local(asks: Iterable[Wanted]) -> str:
    """The version that all of them ask for, when each one asks for exactly one with a "+".

    That is a local version: PyPI takes none, so nobody can publish there what is asked for.
    """
    found = [re.fullmatch(r"\s*={2,3}\s*([\w.!-]+\+[\w.-]+)\s*", w.versions) for w in asks]
    return ", ".join(dict.fromkeys(m[1] for m in found if m)) if found and all(found) else ""


def _missing(pypi: PyPI, release: Release, extras: tuple[str, ...]) -> tuple[Missing, ...]:
    found: dict[str, Missing] = {}
    for wanted, only in _asked(release, extras):
        known, local = found.get(wanted.name), _local([wanted])
        if known is not None:  # it asks twice: for some machines here, for others there
            only = only if known.only == only else ""
            found[wanted.name] = replace(known, only=only, local=known.local and local)
        elif (state := pypi.state(wanted.name)) in NOTHING:
            refused = pypi.refuses(wanted.name)
            found[wanted.name] = Missing(wanted.name, state, refused, only, local=local)
    return tuple(found.values())


def _go_back(pypi: PyPI, wanted: Wanted, allowed: list[str]) -> tuple[str, str, int]:
    """The newest release that asks for no such name, the first that does, and how far back."""
    first, extras = allowed[0], wanted.extras
    for start in range(0, min(len(allowed), _FARTHEST), _TOGETHER):
        some = allowed[start : start + _TOGETHER]
        pypi.many(pypi.release, ((wanted.name, version) for version in some))
        releases = [pypi.release(wanted.name, version) for version in some]
        pypi.many(pypi.state, ((w.name,) for r in releases for w, _ in _asked(r, extras)))
        for back, (version, release) in enumerate(zip(some, releases, strict=True), start):
            if not _missing(pypi, release, extras):
                return version, first, back
            first = version
    return "", first, len(allowed)


def _hold(
    pypi: PyPI, wanted: Wanted, project: Project, allowed: list[str], missing: tuple[Missing, ...]
) -> Held:
    newest, days = allowed[0], project.days
    lost: set[str] = set()
    try:
        instead, first, back = _go_back(pypi, wanted, allowed)
        older = pypi.release(wanted.name, instead) if instead else Release((), ())
    except Unanswered:
        instead, first, back, older = UNKNOWN, newest, 0, Release((), ())
    if instead not in ("", UNKNOWN) and not older.silent:
        lost = set(wanted.extras) - {pep503(e) for e in older.extras}
    return Held(
        *(wanted.text, (), wanted.where, newest, missing, first, days.get(first)),
        *(instead, days.get(instead), back, tuple(sorted(lost)), older.silent),
    )


@dataclass
class _Way:
    """How the project gets to a package the first time, and every package that asks for it."""

    where: str
    through: tuple[str, ...] = ()
    beside: str = ""
    by: set[str] = field(default_factory=set)  # "" is the project itself


def _follow(pypi: PyPI, roots: Iterable[Wanted], ways: dict[str, _Way]) -> Iterator[Held]:
    """Every dependency that asks for such a name, as far as the newest releases lead."""
    read: dict[str, set[str]] = defaultdict(set)
    level: list[tuple[Wanted, tuple[str, ...]]] = []

    def go_on(wanted: Wanted, through: tuple[str, ...]) -> None:
        new = {"", *wanted.extras} - read[wanted.name]
        if new and len(read) <= _MOST:
            read[wanted.name] |= new
            level.append((wanted, through))

    for root in roots:
        ways.setdefault(root.name, _Way(root.where, beside=root.beside)).by.add("")
        go_on(root, ())
    while level:
        now, level = level, []
        pypi.many(pypi.project, ((w.name,) for w, _ in now))
        chosen = []
        for wanted, through in now:
            project = pypi.known(wanted.name)
            if project is not None and (allowed := _allowed(project, wanted)):
                chosen.append((wanted, through, project, allowed))
        pypi.many(pypi.release, ((w.name, allowed[0]) for w, _, _, allowed in chosen))
        releases = []
        for wanted, through, project, allowed in chosen:
            try:
                release = pypi.release(wanted.name, allowed[0])
            except Unanswered:
                continue
            releases.append((wanted, through, project, allowed, _asked(release, wanted.extras)))
        pypi.many(pypi.state, ((w.name,) for *_, asked in releases for w, _ in asked))
        for wanted, through, project, allowed, asked in releases:
            for child, _ in asked:
                way = _Way(wanted.where, (*through, wanted.text))
                ways.setdefault(child.name, way).by.add(wanted.name)
                go_on(replace(child, where=wanted.where), way.through)
            release = pypi.release(wanted.name, allowed[0])
            if missing := _missing(pypi, release, wanted.extras):
                yield replace(_hold(pypi, wanted, project, allowed, missing), through=through)


# ------------------------------------------------------------------- the project


def _own(pypi: PyPI, path: Path, packages: Iterable[str]) -> dict[str, Project]:
    """The packages of this repository that are on PyPI, and not another one with that name."""
    pypi.many(pypi.project, ((package,) for package in packages))
    known = {package: found for package in packages if (found := pypi.known(package))}
    from_here = notyet.here(path)
    return {p: found for p, found in known.items() if from_here(found.pages)}


def _new_on_pypi(
    pypi: PyPI, path: Path, own: Mapping[str, Project], project: Written, report: Report
) -> None:
    """The packages of the project that are for PyPI, and that are not there yet."""
    if not own:  # nothing says that this project publishes there
        return
    from_here = notyet.here(path)
    askers: dict[str, dict[str, str]] = defaultdict(dict)  # name -> a package on PyPI -> where
    for w in project.wanted:
        if w.of in own and w.name in project.packages and only_for(w.marker) is not None:
            askers[w.name].setdefault(w.of, w.where)
    names = {n for n, made in project.made.items() if made.sure or from_here(made.pages)}
    pypi.many(pypi.state, ((name,) for name in {*names, *askers}))
    told = {a.missing.name for a in (*report.asks, *report.says)}
    for name in sorted({*names, *askers} - told):
        if pypi.state(name) in NOTHING:
            by, made = askers.get(name, {}), project.made.get(name)
            where = (made.where,) if made else tuple(by.values())
            report.new.append(Asked(_look(pypi, name), where, _next(list(by))))
    new = {a.missing.name for a in report.new}
    report.apart = [name for name in report.apart if name not in new]


def _next(askers: Sequence[str]) -> str:
    if not askers:
        return ""
    many = len(askers) > 1
    return (
        f"{_some(askers, 3)} {'ask' if many else 'asks'} for it, so "
        f"{'their' if many else 'its'} next release sends people there."
    )


def _asks(pypi: PyPI, own: dict[str, Project], project: Written, report: Report) -> None:
    """The requirements and the locked packages that PyPI does not have."""
    places: dict[str, list[Wanted]] = defaultdict(list)
    for w in project.wanted:
        if only_for(w.marker) is not None:
            places[w.name].append(w)
    asked: dict[str, tuple[str, ...]] = {}  # name -> what of ours on PyPI asks for it
    every = {name: list(wanted) for name, wanted in places.items()}
    for package, found in own.items():
        extras = tuple(sorted(pep503(extra) for extra in found.release.extras))
        pypi.many(pypi.state, ((w.name,) for w, _ in _asked(found.release, extras)))
        for w, _ in _asked(found.release, extras):
            if pypi.state(w.name) in NOTHING:
                asked[w.name] = (*asked.get(w.name, ()), f"{package} {found.newest}")
                every.setdefault(w.name, []).append(w)
    for name in sorted({n for n in {*places, *project.locked, *asked} if pypi.state(n) in NOTHING}):
        wanted = places[name]
        beside = next((w.beside for w in wanted if w.beside), "")
        version, lock = project.locked.get(name, ("", ""))
        source = next((w.source for w in wanted if w.source), "")
        source = source or ("this repository" if name in project.packages else "")
        ours = " and ".join(dict.fromkeys(asked.get(name, ())))
        local = _local(every.get(name, ()))
        if local and beside and not ours:  # only the other index can have that version
            report.apart.append(name)
            continue
        if ours:
            here = f"Here it comes from {source}, but y" if source else "Y"
            why = f"{here}our {ours} on PyPI asks for it, and sends its users there."
        elif beside.startswith("tool.poetry"):
            why = f"Poetry asks PyPI before your other index, unless you name it ({beside})."
        elif beside:
            why = _both(beside)
        elif version:
            why = f"{lock} took {version} from PyPI, and it is not there any more."
        elif not source:
            why = "It cannot be installed from there."
        else:
            report.apart.append(name)
            continue
        where = tuple(dict.fromkeys(w.where for w in wanted)) or ((lock,) if lock else ())
        report.asks.append(Asked(replace(_look(pypi, name), local=local), where, why))


def _look(pypi: PyPI, name: str) -> Missing:
    return Missing(name, pypi.state(name), pypi.refuses(name))


def _both(beside: str) -> str:
    """What happens with a name when there is another index."""
    if beside.startswith("$"):
        return (
            f"What {beside} has is not in the file. If it is --extra-index-url, PyPI is asked "
            "too, and the higher version of the two is taken."
        )
    return f"With {beside} PyPI is asked too, and the higher version of the two is taken."


def _right(name: str, package: str, runs: bool, npm: bool) -> str:
    """How to ask for a program by the name of the package that has it."""
    if not runs:
        return f"It is a program of {package}, so that is the package to install."
    if npm:
        return (
            f"It is a program of {package}. Where that one is not installed, npx asks npm for "
            f"{name}, and with an agent or in CI it does not ask you first. Write npx "
            f"--package={package} {name}."
        )
    return f"It is a program of {package}. Write uvx --from {package} {name}."


def _bare(
    pypi: PyPI, ways: dict[str, _Way], said: dict[str, dict[str, str]], own: dict[str, Project]
) -> Iterator[Nearly]:
    """The packages with almost nothing inside, except the ones of whoever asks for them.

    Not the ones of an organization either: PyPI looks at who it is before it approves one.
    """
    pypi.many(pypi.project, ((name,) for name in (*ways, *said)))
    ours = {account for project in own.values() for account in _people(project)}
    small = {
        name: found
        for name in sorted({*ways, *said})
        if (found := pypi.known(name)) and found.small[0] and not found.organization
    }
    pypi.many(pypi.small, ((name,) for name in small))
    for name, found in small.items():
        way = ways.get(name) or _Way("")
        askers: set[str] = set()
        for asker in way.by or {""}:
            project = pypi.known(asker) if asker else None
            askers |= _people(project) if project else ours
        try:
            inside = pypi.bare(name)
        except Unanswered:
            continue  # it is in the list of what could not be checked
        if inside is None or inside.brings or askers & found.accounts:
            continue
        last = pep503(way.through[-1].partition("[")[0]) if way.through else ""
        asks = pypi.known(last) if last else None
        beside = way.beside or next((b for b in said.get(name, {}).values() if b), "")
        yield Nearly(
            name=name,
            where=(way.where,) if way.where else tuple(said[name]),
            through=way.through,
            version=found.newest,
            first=found.first,
            releases=found.releases,
            lines=inside.lines,
            acts=inside.acts,
            accounts=tuple(sorted(found.accounts)),
            askers=tuple(sorted(_people(asks))) if asks else (),
            why=_both(beside) if beside else "",
        )


def _holds(pypi: PyPI, there: Iterable[str], makes: Iterable[str]) -> Iterator[str]:
    """The packages that have no code and ask for others, and are not another name of one of them.

    That alone says little. It counts when the project asked for the name before anybody had it.
    """
    ours = set(makes)
    for name in there:
        try:
            inside = pypi.bare(name)
        except Unanswered:
            continue
        if inside and inside.brings and not inside.alias(name) and not inside.brings & ours:
            yield name


def _people(project: Project) -> frozenset[str]:
    return project.accounts | ({project.organization} if project.organization else set())


def read(path: Path, *, exclude: Sequence[str] = (), accept: Sequence[str] = ()) -> Report:
    """Ask PyPI about every name that a project asks for, or tells people to install.

    ``accept`` has the almost empty packages that somebody has looked at already.
    """
    project, pypi = written(path), PyPI()
    report = Report(files=project.files, unread=project.unread)
    said: dict[str, dict[str, str]] = defaultdict(dict)
    said_npm: dict[str, list[str]] = defaultdict(list)
    shown: dict[str, list[str]] = defaultdict(list)  # examples of names: my-package
    runs: set[tuple[bool, str]] = set()  # what uvx (False) and npx (True) run
    ordered: set[str] = set()  # the names of PyPI that are in a command
    for place, command in installcommands.in_project(path, exclude):
        runs |= {(command.npm, name) for name in command.names if command.runs}
        for name in command.examples:
            if place not in shown[name]:
                shown[name].append(place)
        for name in command.names:
            if not command.npm:
                said[name].setdefault(place, command.beside)
                ordered |= set() if command.module else {name}
            elif place not in said_npm[name]:
                said_npm[name].append(place)
    names = {*(w.name for w in project.wanted), *project.locked, *said}
    if names and pypi.state(min(names)) == pypi.state(max(names)) == UNKNOWN:
        raise ScanError("PyPI did not answer, so no name was checked.")
    pypi.many(pypi.state, ((name,) for name in names))

    own = _own(pypi, path, sorted(project.packages))
    _asks(pypi, own, project, report)
    roots = [
        w
        for w in project.wanted
        if not w.source and w.name not in project.packages and only_for(w.marker) is not None
    ]
    ways: dict[str, _Way] = {}
    for held in _follow(pypi, roots, ways):
        name = pep503(held.package.partition("[")[0])
        report.held.append(replace(held, locked=project.locked.get(name, ("", ""))[0]))
    for name in sorted(set(said) - {a.missing.name for a in report.asks}):
        if pypi.state(name) in NOTHING:
            beside = next((b for b in said[name].values() if b), "")
            why = _both(beside) if beside else "" if name in ordered else _MODULE
            package = project.programs.get(name, name)
            if package != name:
                why = _right(name, package, (False, name) in runs, npm=False)
            elif name in project.packages:
                why = f"{_MINE} {why}".rstrip()
            report.says.append(Asked(_look(pypi, name), tuple(said[name]), why))
    known = {*project.packages, *(pep503(name) for name in accept)}
    report.bare = list(
        _bare(
            pypi,
            {name: way for name, way in ways.items() if name not in known},
            {name: places for name, places in said.items() if name not in known},
            own,
        )
    )
    _new_on_pypi(pypi, path, own, project, report)
    _brings_from_pypi(pypi, [w for w in roots if w.name not in known], report)
    history = taken.History(path)
    _taken(pypi, history, project, said, own, known - project.packages, report)
    report.unknown, report.silent, report.names = pypi.unanswered, pypi.silent, pypi.names
    asks = npmnames.asks(path)
    asked = _AskedNpm(asks, said_npm, shown, {name for npm, name in runs if npm}, set(accept))
    _ask_npm(asked, history, report)
    report.hub = repositories.find(path, exclude, accept, history)
    report.web = domains.find(path, exclude, accept, history)
    report.undated += report.hub.undated + report.web.undated
    fine = {*accept, *(pep503(name) for name in accept)}
    report.new = [a for a in report.new if a.missing.name not in fine]
    report.short = history.start is not None and history.short
    _look_up(report)
    report.unlisted = sorted(set(report.unlisted))
    return report


def _brings_from_pypi(pypi: PyPI, asked: Iterable[Wanted], report: Report) -> None:
    """What pip and uv get today for each requirement of the project."""
    ranges: dict[tuple[str, str], tuple[Wanted, list[str]]] = {}
    for wanted in asked:
        if pypi.known(wanted.name):
            places = ranges.setdefault((wanted.name, wanted.versions), (wanted, []))[1]
            if wanted.where not in places:
                places.append(wanted.where)
    listed = _records(((name, "PyPI") for name, _ in ranges), report)
    _bring(
        (
            Range(
                *(name, "PyPI", versions, tuple(places), tuple(_allowed(project, wanted))),
                newest=project.newest,
            )
            for (name, versions), (wanted, places) in ranges.items()
            if (name, "PyPI") in listed and (project := pypi.known(name))
        ),
        report,
    )


def _brings_from_npm(
    npm: npmnames.Npm, asks: npmnames.Asks, accepted: set[str], report: Report
) -> None:
    """What npm gets today for each range in the package.json files."""
    there = [n for n in asks.wanted if n not in accepted and npm.state(n) == THERE]
    listed = _records(((name, "npm") for name in there), report)
    npm.many(npm.versions, ((name,) for name, _ in listed))
    _bring(
        (
            Range(
                *(name, "npm", spec, tuple(places), npm_allows(package, spec)),
                newest=str((package.get("dist-tags") or {}).get("latest") or ""),
            )
            for (name, spec), places in asks.ranges.items()
            if (name, "npm") in listed and (package := npm.versions(name))
        ),
        report,
    )


def _bring(ranges: Iterable[Range], report: Report) -> None:
    found = find(ranges)
    report.brings += found.sure
    report.unsure += found.unsure
    report.unlisted += found.unanswered


def _taken(
    pypi: PyPI,
    history: taken.History,
    project: Written,
    said: dict[str, dict[str, str]],
    own: dict[str, Project],
    accepted: set[str],
    report: Report,
) -> None:
    """The names that the project had first, and that somebody else has on PyPI now."""
    asked: dict[str, list[str]] = defaultdict(list)
    for wanted in project.wanted:
        if not wanted.source and wanted.name not in project.packages:
            asked[wanted.name].append(wanted.where)
    for name, places in said.items():
        asked[name] += places
    there = {n: p for n in asked if n not in accepted and n not in own and (p := pypi.known(n))}
    hollow = {b.name for b in report.bare} | set(_holds(pypi, there, project.packages))
    found = taken.find(
        *(history, asked, there, own.values(), project.packages, project.manifests),
        hollow=hollow,
    )
    report.taken, report.undated = found.taken, found.unread
    late = {t.name for t in report.taken}
    report.bare = [b for b in report.bare if b.name not in late]


@dataclass(frozen=True)
class _AskedNpm:
    asks: npmnames.Asks
    said: dict[str, list[str]]  # in a command -> where
    shown: dict[str, list[str]]  # as an example, in a command: only when somebody has it -> where
    runs: set[str]  # with npx
    accepted: set[str]


def _scopes(npm: npmnames.Npm, asks: npmnames.Asks) -> list[str]:
    """The scopes on npm that hold packages of the project, first the one with the most."""
    many = Counter(p.partition("/")[0] for p in asks.packages if p.startswith("@"))
    found = []
    for scope, _ in sorted(many.items(), key=lambda x: (-x[1], x[0]))[:_SCOPES]:
        with suppress(Unanswered):
            if asks.packages & (npm.packages(scope) or set()):
                found.append(scope)
    return found


def _ask_npm(asked: _AskedNpm, history: taken.History, report: Report) -> None:
    """The names of npm in the package.json files, in the commands, and in the packages."""
    npm = npmnames.Npm()
    asks, said, runs, accepted = asked.asks, asked.said, asked.runs, asked.accepted
    npm.many(npm.state, ((name,) for name in (*asks.wanted, *said)))
    report.scopes = _scopes(npm, asks)
    newest = {name: found for name in sorted(asks.wanted) if (found := npm.latest(name))}
    programs = {p: name for name, found in newest.items() for p in found.programs} | asks.programs
    for name, found in newest.items():
        for part in found.parts:
            asker = f"{name} {found.version}".strip()
            asks.parts.setdefault(part, {}).setdefault(asker, asks.wanted[name][0])
    npm.many(npm.state, ((part,) for part in asks.parts))
    held: dict[str, Pulled] = {}
    there: dict[str, list[str]] = {}
    scoped: dict[str, list[str]] = {}
    for name in sorted({*asks.wanted, *said}):
        state = npm.state(name)
        places = [*asks.wanted.get(name, ()), *said.get(name, ())]
        package = programs.get(name, name)
        right = _right(name, package, name in runs, npm=True) if package != name else ""
        if state == npmnames.OWNED:
            report.owned.append(name)
        elif state == npmnames.HELD:
            # A program of a dependency is there before anybody runs it, and npm keeps the name.
            if package == name or name in asks.programs:
                held[name] = Pulled(name, tuple(places), (), None, None, why=right)
        elif state == THERE and not name.startswith("@") and name not in accepted:
            there[name] = places
        elif state == THERE and name in said and name not in accepted:
            scoped[name] = places
        elif state in (NOBODY, npmnames.REMOVED):
            missing = Missing(name, state, npm.refuses(name), on="npm")
            if name in asks.wanted:
                why = "npm goes on without it and does not say so." if name in asks.optional else ""
                report.asks.append(Asked(missing, tuple(asks.wanted[name]), why))
            if name in said:
                mine = _MINE if name in asks.packages else ""
                report.says.append(Asked(missing, tuple(said[name]), right or mine))
    for part in sorted(set(asks.parts) - set(asks.wanted)):
        if (state := npm.state(part)) in (NOBODY, npmnames.REMOVED):
            askers = asks.parts[part]
            where = tuple(dict.fromkeys(f"{by} ({file})" for by, file in askers.items()))
            report.parts.append(Asked(Missing(part, state, npm.refuses(part), on="npm"), where))
        elif state == npmnames.OWNED:
            report.owned.append(part)
    # "npm install my-package" is not wrong. It is a danger when somebody takes that name.
    examples = {n: places for n, places in asked.shown.items() if n not in asks.packages}
    npm.many(npm.state, ((name,) for name in examples))
    for name in sorted(set(examples) - set(there) - set(held)):
        if (state := npm.state(name)) == npmnames.HELD:
            held[name] = Pulled(name, tuple(examples[name]), (), None, None)
        elif state == THERE and not name.startswith("@") and name not in accepted:
            there[name] = examples[name]
    _new_on_npm(npm, history.path, asks, report)
    _pulled(npm, held, accepted, history, report)
    for late in _taken_npm(npm, there | scoped, asks, history, report):
        if late.name in scoped and not _new_scope(npm, late):
            continue
        package = programs.get(late.name, late.name)
        right = _right(late.name, package, late.name in runs, npm=True)
        report.taken.append(replace(late, why=right if package != late.name else ""))
    _brings_from_npm(npm, asks, accepted, report)
    report.files += asks.files
    report.unread += asks.unread
    report.apart_npm = sorted(asks.apart)
    report.unknown += npm.unanswered
    report.npm_names = npm.names


def _new_scope(npm: npmnames.Npm, late: taken.Taken) -> bool:
    """Whether somebody made the scope of a package after the project had its name.

    A company writes about @acme/tool some days before it publishes it, and nobody else can do it
    in its scope. When it had a package before that day, the scope was already of somebody.
    """
    try:
        others = (npm.packages(late.name.partition("/")[0]) or frozenset()) - {late.name}
    except Unanswered:
        return False
    if len(others) > _SCOPE_OF_ONE:
        return False
    npm.many(npm.package, ((name,) for name in others))
    stories = [npm.package(name) for name in others]
    return all(s and s.earliest and s.earliest > late.asked for s in stories)


def _new_on_npm(npm: npmnames.Npm, path: Path, asks: npmnames.Asks, report: Report) -> None:
    """The packages of the project that are for npm, and that are not there yet."""
    from_here = notyet.here(path)
    made = {n: m for n, m in asks.made.items() if m.sure or from_here(m.pages)}
    # Nobody else can publish in a scope that has an owner, so one name of each scope is enough.
    first = {name.partition("/")[0]: name for name in sorted(made, reverse=True) if name[0] == "@"}
    npm.many(npm.state, ((name,) for name in made if name[0] != "@" or name in first.values()))
    gone = (NOBODY, npmnames.REMOVED)
    scopes = {scope for scope, name in first.items() if npm.state(name) in gone}
    free = {n for n in made if n.partition("/")[0] in scopes}
    free |= {n for n in made if n[0] != "@" and npm.state(n) in gone}
    if not free:
        return
    others = sorted(set(asks.made) - free, key=lambda name: (name not in made, name))[:_KNOWN]
    npm.many(npm.latest, ((name,) for name in others))
    if not any((newest := npm.latest(name)) and from_here(newest.pages) for name in others):
        return  # nothing says that this project publishes there
    told = {a.missing.name for a in (*report.asks, *report.says) if a.missing.on == "npm"}
    for name in sorted(free - told):
        missing = Missing(name, npm.state(name), npm.refuses(name), on="npm")
        report.new.append(Asked(missing, (made[name].where,)))


def _pulled(
    npm: npmnames.Npm,
    held: dict[str, Pulled],
    accepted: set[str],
    history: taken.History,
    report: Report,
) -> None:
    """The names that npm keeps: the ones with a record of malware, and the others."""
    listed = _records(((name, "npm") for name in held), report)
    npm.many(npm.package, ((name,) for name, _ in listed))
    for name, pulled in held.items():
        records = listed.get((name, "npm"), ())
        if not records or name in npmnames.OF_NODE:
            report.kept.append(name)
        elif name not in accepted:
            package = npm.package(name)
            if package is not None:
                pulled = replace(pulled, came=package.earliest, gone=package.gone)
                pulled = replace(pulled, versions=package.versions)
            try:
                asked = history.asked(name, pulled.where, npm=True)
            except TimeoutError:
                asked = None
                report.undated.append(name)
            report.pulled.append(replace(pulled, records=records, asked=asked))


def _taken_npm(
    npm: npmnames.Npm,
    asked: dict[str, list[str]],
    asks: npmnames.Asks,
    history: taken.History,
    report: Report,
) -> list[taken.Taken]:
    """The names that the project had first, and that somebody else has on npm now."""
    since = datetime.now(UTC).date() - taken.NEW
    young = [
        name
        for name in asked
        if (newest := npm.latest(name)) and (newest.day is None or newest.day >= since)
    ]
    if history.start is None or not young:
        return []
    npm.many(npm.package, ((name,) for name in young))
    known = {name: package for name in young if (package := npm.package(name))}
    ours = npmnames.Npm()  # the packages that this project makes
    ours.many(ours.latest, ((name,) for name in asks.packages))
    from_here = notyet.here(history.path)
    own = [
        npmnames.Package(newest.day, newest.day, 1, newest.accounts)
        for name in asks.packages
        if (newest := ours.latest(name)) and from_here(newest.pages)
    ]
    found = taken.find(history, asked, known, own, asks.packages, asks.files, npm=True)
    report.undated += found.unread
    return found.taken


def _records(names: Iterable[tuple[str, str]], report: Report) -> dict[tuple[str, str], Any]:
    """The records of malware of each name and its registry."""
    asked = list(dict.fromkeys(names))
    try:
        ids = malware.recorded(asked)
    except (ScanError, OSError, ValueError):
        report.unlisted += [name for name, _ in asked]
        return {}
    return {name: tuple(found) for name, found in zip(asked, ids, strict=True) if found}


def _look_up(report: Report) -> None:
    """Whether a name of the report was malware before, or is."""
    listed: Mapping[tuple[str, str], Any] = _records(
        (
            *((m.name, m.on) for h in report.held for m in h.missing),
            *(
                (a.missing.name, a.missing.on)
                for a in (*report.asks, *report.says, *report.parts, *report.new)
            ),
            *((t.name, t.on) for t in report.taken),
        ),
        report,
    )

    def with_records(missing: Missing) -> Missing:
        return replace(missing, records=listed.get((missing.name, missing.on), ()))

    report.held = [
        replace(h, missing=tuple(with_records(m) for m in h.missing)) for h in report.held
    ]
    for asks in (report.asks, report.says, report.parts, report.new):
        asks[:] = [replace(a, missing=with_records(a.missing)) for a in asks]
    report.taken = [replace(t, records=listed.get((t.name, t.on), ())) for t in report.taken]


# ------------------------------------------------------------------- the words

SAME_PEOPLE = (
    "Whoever has one of these accounts decides what is at that address. It can be the same people, "
    "who keep their old name so that nobody else gets it, and that cannot be seen from outside."
)


def _some(items: Sequence[str], shown: int = 6) -> str:
    more = f" and {len(items) - shown} more" if len(items) > shown else ""
    return ", ".join(items[:shown]) + more


def _wrap(text: str, indent: int = 6) -> list[str]:
    pad, text = " " * indent, strip_control(text)
    return textwrap.wrap(
        text, 100, initial_indent=pad, subsequent_indent=pad, break_on_hyphens=False
    )


def _held_lines(held: Held) -> Iterator[str]:
    yield from _wrap(f"{held.package}  {held.where}", 2)
    if held.through:
        yield from _wrap(f"through {' > '.join(held.through)}")
    by_state: dict[str, list[str]] = defaultdict(list)
    for m in held.missing:
        by_state[m.what].append(f"{m.name} ({m.only})" if m.only else m.name)
    asked = "; ".join(f"{_some(names, 3)}, and {what}" for what, names in by_state.items())
    text = f"{held.newest} asks for {asked}. "
    if held.instead == UNKNOWN:
        text += "PyPI did not answer about its older releases."
    elif not held.instead:
        text += "Every release that you allow does, so none can be installed."
    else:
        day = f" of {held.day.day} {held.day:%B %Y}" if held.day else ""
        far = f"{held.back} release{'s' * (held.back > 1)} back"
        text += (
            f"The newest one that does not is {held.instead}{day}, {far}: pip and uv give you "
            "that one or an older one, without saying why."
        )
        if held.unsure:
            text += " It only has source code, so it may ask for one too."
        if held.lost:
            text += f" It has no extra called {' or '.join(held.lost)}."
        if held.locked and held.locked != held.instead:
            text += f" Your lockfile has {held.locked}."
    yield from _wrap(text)


def _bare_lines(bare: Nearly) -> Iterator[str]:
    yield from _wrap(f"{bare.name}  {_some(bare.where)}", 2)
    if bare.through:
        yield from _wrap(f"through {' > '.join(bare.through)}")
    has = f"{bare.lines} line{'s' * (bare.lines > 1)} of code" if bare.lines else "no code"
    if bare.acts:
        has = "nothing but a setup.py that runs programs or uses the network when it is installed,"
    day = f"{bare.first.day} {bare.first:%B %Y}" if bare.first else ""
    if bare.releases == 1:
        text = f"It has {has} and one release: {bare.version}{f', of {day}' if day else ''}."
    else:
        text = f"It has {has} and {bare.releases} releases{f' since {day}' if day else ''}."
    if bare.accounts:
        text += f" On PyPI it belongs to {_some(bare.accounts, 3)}"
        if bare.askers:
            asks = bare.through[-1].partition("[")[0]
            text += f", and {asks} to {_some(bare.askers, 3)}"
        text += "."
    yield from _wrap(f"{text} {bare.why}".rstrip())


def _day(when: date) -> str:
    return f"{when.day} {when:%B %Y}"


def _taken_lines(late: taken.Taken) -> Iterator[str]:
    yield from _wrap(f"{late.name}  {_some(late.where)}", 2)
    text = f"Your files ask for it since {_day(late.asked)}. Its first release on {late.on} is of "
    text += f"{_day(late.first)}"
    text += f", and it belongs to {_some(late.accounts, 3)}. " if late.accounts else ". "
    text += f"It says that it comes from {late.page}." if late.page else "It has no link to you."
    if late.hollow:
        text += " There is almost nothing inside."
    if late.records:
        text += f" There is a record of malware with that name ({_some(late.records, 2)})."
    if late.makes:
        text += " Your project makes a package with that name."
    yield from _wrap(f"{text} {late.why}".rstrip())


def _later_lines(one: repositories.Later, shown: int = 6) -> Iterator[str]:
    yield from _wrap(f"{one.name}  {_some(one.where, shown)}", 2)
    owner, _, repo = one.name.partition("/")
    day = one.account.day
    when = f"on {_day(day)}" if one.account.exact else f"in {day:%B %Y} or later"
    text = f"The account {owner.partition('.')[0]} was made {when}"
    if repositories.is_page(one.name):
        yield from _wrap(f"{text}. They decide what is in all the pages of {owner}.")
        return
    if one.repository and one.repository.day.date() == day.date():
        text += ", and the repository on the same day. It is not what was there before."
    elif one.repository:
        text += f", and the repository on {_day(one.repository.day)}. "
        text += "It is not what was there before."
    elif one.now:
        text += f". GitHub sends the address to {one.now} until they make a repository called "
        text += f"{repo}."
    elif one.now is None:
        text += ". GitHub did not say where the address leads."
    else:
        text += f". It has no repository called {repo}, and they can make it."
    yield from _wrap(text)


def _dateless_lines(accounts: Sequence[str], files: str) -> Iterator[str]:
    yield from _wrap(
        "GitHub did not say when it made some of the accounts, so it is not known whether these "
        f"are newer than {files}: {_some(accounts)}. Is your token still good?",
        0,
    )


def _holder_lines(holder: Holder) -> Iterator[str]:
    text = f"{len(holder.names)} of these names belong to one account on {holder.on}, "
    text += f"{holder.account}: {_some(holder.names, 5)}."
    if holder.first and holder.last:
        if holder.first == holder.last:
            text += f" It published all of them on {_day(holder.first)}."
        else:
            text += f" It published them from {_day(holder.first)} to {_day(holder.last)}."
    yield from _wrap(f"{text} Look at that account first.", 0)


def _pulled_lines(pulled: Pulled) -> Iterator[str]:
    yield from _wrap(f"{pulled.name}  {_some(pulled.where)}", 2)
    text = f"It is listed as malware ({_some(pulled.records, 2)})."
    if pulled.came and pulled.gone:
        text += f" Its first release was of {_day(pulled.came)}, and npm has the name since "
        text += f"{_day(pulled.gone)}."
    if pulled.asked:
        text += f" Your files ask for it since {_day(pulled.asked)}"
        if pulled.came and pulled.gone and pulled.asked < pulled.gone:
            since = max(pulled.asked, pulled.came)
            text += f": from {_day(since)} to {_day(pulled.gone)}, whoever did what they say got "
            text += "what somebody had put there"
        text += "."
    yield from _wrap(f"{text} {pulled.why}".rstrip())


def _brings_lines(one: Brings) -> Iterator[str]:
    yield from _wrap(f"{one.name} {one.asks}".rstrip() + f"  {_some(one.where)}", 2)
    if one.doubt:
        yield from _wrap(f"{one.on} gives {one.gets} for that. {one.doubt}")
        return
    text = f"{one.on} gives {one.gets} for that today, and it is listed as malware "
    text += f"({_some(one.records, 2)}). "
    newest = f"{one.newest}, the newest" if one.newest else ""
    if one.instead and newest and one.instead != one.newest:
        text += f"There is no record of malware for {one.instead}, nor for {newest}: ask for "
        text += "exactly one of them."
    elif other := newest or one.instead:
        text += f"There is no record of malware for {other}: ask for exactly that one."
    else:
        text += "The versions that depquiet looked at have a record too: look for another package."
    yield from _wrap(text)


def lines(report: Report) -> Iterator[str]:
    """The report, for people."""
    if report.brings:
        yield "An install without a lockfile, or an update, brings MALWARE today:"
        for one in report.brings:
            yield from _brings_lines(one)
        yield from _wrap(
            "A lockfile keeps the version that it has, until somebody updates it. Treat every "
            "computer and CI job that installed one of these as compromised, and change the "
            "passwords and tokens that they could read.",
            0,
        )
        yield ""
    if report.unsure:
        yield "These are listed as malware too, but something contradicts it:"
        for one in report.unsure:
            yield from _brings_lines(one)
        yield ""
    if report.held:
        yield "The newest release asks for a name that PyPI does not have, so you get an older one:"
        for held in report.held:
            yield from _held_lines(held)
        yield ""
    for title, listed in (
        ("Your project asks for names that {} does not have:", report.asks),
        ("Your files tell people to install names that {} does not have:", report.says),
    ):
        for on in ("PyPI", "npm"):
            groups: dict[tuple[str, ...], list[str]] = defaultdict(list)
            for asked in listed:
                if asked.missing.on == on:
                    groups[asked.missing.what, asked.why, *asked.where].append(asked.missing.name)
            if groups:
                yield title.format(on)
            for (what, why, *where), names in groups.items():
                yield from _wrap(f"{_some(names, 9)}  {_some(where)}", 2)
                yield from _wrap(f"{what[0].upper()}{what[1:]}. {why}".rstrip())
            if groups:
                yield ""
    if report.hub.nobodys:
        yield "Your files use addresses of GitHub whose account is not there:"
        for address in report.hub.nobodys:
            yield from _wrap(f"{address.name}  {_some(address.where)}", 2)
            owner = address.name.partition("/")[0]
            if repositories.is_page(address.name):
                text = f"There is no account {owner.partition('.')[0]}, so nothing is there today. "
                text += "GitHub does not send the pages of an old account to the new one."
            elif address.now:
                text = f"GitHub sends it to {address.now} today, until somebody registers {owner}. "
                text += f"Write {address.now}, with a commit after it, or the sha256 of the file."
            else:
                text = f"There is no account {owner}, and no such repository."
            yield from _wrap(text)
        yield from _wrap(
            "Whoever registers the account and makes a repository with that name puts their code "
            "in every place that uses the address. GitHub keeps some old addresses of repositories "
            "from being used again, and that cannot be seen from outside.",
            0,
        )
        yield ""
    if report.hub.later:
        yield "Your files had these addresses of GitHub before somebody made the account:"
        for newer in report.hub.later:
            yield from _later_lines(newer)
        yield from _wrap(
            f"{SAME_PEOPLE} Write the new address, with a commit after it or the sha256 of the "
            "file, or take it out. If you know whose the account is, use --accept.",
            0,
        )
        yield ""
    for title, runs, last in (
        ("Your files take code from domains that nobody has:", True, domains.TAKES),
        ("Your program asks domains that nobody has:", False, domains.TALKS),
    ):
        if not (free := [d for d in report.web.nobodys if d.runs is runs]):
            continue
        yield title
        for domain in free:
            yield from _wrap(f"{domain.name}  {_some(domain.where)}", 2)
            yield from _wrap(domains.what(domain))
        yield from _wrap(last, 0)
        yield ""
    if report.web.later:
        yield "Your files took code from these domains before somebody registered them:"
        for since in report.web.later:
            yield from _wrap(f"{since.name}  {_some(since.where)}", 2)
            yield from _wrap(domains.later(since))
        yield from _wrap(
            "It can be the same people, who let it go and took it back, and that cannot be seen "
            "from outside. If you know whose it is, use --accept. If not, take the address out.",
            0,
        )
        yield ""
    if report.web.of_modules:
        yield from _wrap(
            "These modules of Go have a domain that is free, that expired, or that is newer than "
            "them:",
            0,
        )
        for gone in report.web.of_modules:
            places: dict[str, list[str]] = defaultdict(list)
            for module in gone.modules:
                places[f"{module.path} {module.version}"].append(module.where)
            for module_name, where in places.items():
                yield from _wrap(f"{module_name}  {_some(where)}", 2)
            yield from _wrap(domains.of_modules(gone))
        yield from _wrap(domains.OF_MODULES, 0)
        yield ""
    if report.parts:
        yield "npm installs these by itself with your packages, and it does not have them:"
        by: dict[tuple[str, ...], list[str]] = defaultdict(list)
        for asked in report.parts:
            by[asked.missing.what, *asked.where].append(asked.missing.name)
        for (what, *where), names in by.items():
            yield from _wrap(f"{_some(names, 9)}  asked by {_some(where, 3)}", 2)
            yield from _wrap(f"{what[0].upper()}{what[1:]}.")
        yield from _wrap(
            "They are optional, so npm goes on without them and says nothing. If somebody takes "
            "one of the names, the next install brings what they put there.",
            0,
        )
        yield ""
    if report.bare:
        yield "PyPI has these, but there is almost nothing inside:"
        for bare in report.bare:
            yield from _bare_lines(bare)
        yield from _wrap(
            "Whoever has one can put anything in its next release, and you would install it. Look "
            f"at who that is, for example in https://pypi.org/project/{report.bare[0].name}/, and "
            "use --accept for the ones that are fine.",
            0,
        )
        yield ""
    for on in ("PyPI", "npm"):
        if not (found := [late for late in report.taken if late.on == on]):
            continue
        yield f"Your files had these names before {on} did, and somebody has them there now:"
        for late in found:
            yield from _taken_lines(late)
        yield from _wrap(
            "If the package is yours, or you know whose it is, use --accept. If not, whoever has "
            "it decides what the people who follow your files install: take the name out of them, "
            f"and write to {on} in private.",
            0,
        )
        yield ""
    for holder in report.holders:
        yield from _holder_lines(holder)
        yield ""
    if report.pulled:
        yield "npm took these packages away, and your files still ask for them:"
        for pulled in report.pulled:
            yield from _pulled_lines(pulled)
        yield from _wrap(
            "npm keeps these names and has an empty package there, so today the command does no "
            "harm. Correct it, and look for the old package in the computers and the CI that may "
            "have run it.",
            0,
        )
        yield ""
    for on in ("PyPI", "npm"):
        if not (new := [asked for asked in report.new if asked.missing.on == on]):
            continue
        yield f"Your project makes these packages, and they are not on {on} yet:"
        for asked in new:
            yield from _wrap(f"{asked.missing.name}  {_some(asked.where)}", 2)
            who = " Look whether that is you." if asked.missing.state == EMPTY else ""
            what = f"{asked.missing.what[0].upper()}{asked.missing.what[1:]}.{who}"
            yield from _wrap(f"{what} {asked.why}".rstrip())
        yield from _wrap(_SOON[on], 0)
        yield ""
    every = [m for h in report.held for m in h.missing]
    every += [a.missing for a in (*report.asks, *report.says, *report.parts)]
    takeable = [m for m in every if not m.refused and not m.local]
    if any(m.state in (NOBODY, EMPTY, npmnames.REMOVED) for m in takeable):
        yield from _wrap(
            "Anybody can register a name that nobody has, and whoever has one can publish under it "
            "at any time. Then their code is what gets installed. PyPI and npm block some names, "
            "and that cannot be seen from outside.",
            0,
        )
    if exact := {f"{m.name} {m.local}" for m in every if m.local}:
        yield from _wrap(
            f"Only these versions are asked for: {_some(sorted(exact), 4)}. PyPI takes no version "
            'with a "+", so nobody can publish them there. But what asks for them cannot be '
            "installed from there either.",
            0,
        )
    for on in ("PyPI", "npm"):
        if refused := {m.name: m.refused for m in every if m.refused and m.on == on}:
            shown = _some([f"{name} ({why})" for name, why in sorted(refused.items())], 4)
            yield from _wrap(f"{on} would not give these to anybody: {shown}.", 0)
    asked_npm = f" and npm about {report.npm_names}" if report.npm_names else ""
    if not report.files:
        text = "No requirements here (pyproject.toml, requirements.txt, setup.cfg, setup.py, "
        text += "package.json)"
        rest = "install commands" + " and addresses of GitHub" * bool(report.hub.asked)
        if report.web.asked:
            rest += " and the domains of your Go modules" if report.web.modules else " and domains"
        yield from _wrap(
            f"{text}: this is only about the {rest}."
            if report.looked
            else f"{text}, no install commands and no addresses of GitHub. Is it the right folder?",
            0,
        )
    elif not report.found and report.complete:
        both = "PyPI and npm have" if asked_npm else "PyPI has"
        yield f"{both} every {'other ' if report.new else ''}name that this project asks for."
    elif not report.found:
        yield "The names that could be checked are there, but these could not:"
    if report.web.modules_are_fine:
        yield from _wrap(
            f"None of the domains of your Go modules ({report.web.modules}) looks free, expired or "
            "taken by somebody else.",
            0,
        )
    if report.apart:
        yield from _wrap(f"Not on PyPI, and not taken from there: {_some(report.apart)}.", 0)
    if report.apart_npm:
        yield from _wrap(f"Taken from another registry than npm: {_some(report.apart_npm)}.", 0)
    if report.kept:
        yield from _wrap(
            f"npm keeps these names, and what it installs is empty: {_some(report.kept)}.", 0
        )
    if report.owned:
        yield from _wrap(
            "Not on npm, but nobody else can take them, because their scope has an owner: "
            f"{_some(report.owned)}.",
            0,
        )
    if report.hub.moved:
        moves = [f"{old} to {new}" for old, new in report.hub.moved.items()]
        yield from _wrap(
            "GitHub sends these to another account, until the owner of the old one makes a "
            f"repository with that name. Write the new address: {_some(moves)}.",
            0,
        )
    if report.hub.lost:
        yield from _wrap(
            "Not on GitHub, or private, and only the owner of the account can make them: "
            f"{_some(report.hub.lost)}.",
            0,
        )
    if report.silent:
        yield from _wrap(
            "These only have source code, so PyPI does not know what they ask for: "
            f"{_some(report.silent)}.",
            0,
        )
    if report.unread:
        yield from _wrap(f"NOT CHECKED, because they cannot be read: {_some(report.unread)}.", 0)
    if report.unlisted:
        yield from _wrap(
            "NOT CHECKED, because OSV.dev did not answer: whether there is a record of malware for "
            f"{_some(report.unlisted)}.",
            0,
        )
    if report.undated:
        yield from _wrap(
            "NOT CHECKED, because git did not answer: since when your files ask for "
            f"{_some(report.undated)}.",
            0,
        )
    if report.short:
        yield from _wrap(
            "This clone does not have the whole history, so it cannot tell since when your files "
            "ask for each name. In GitHub Actions, give actions/checkout fetch-depth: 0.",
            0,
        )
    if report.unknown:
        who = "PyPI or npm" if asked_npm else "PyPI"
        yield from _wrap(f"NOT CHECKED, because {who} did not answer: {_some(report.unknown)}.", 0)
    if report.hub.unknown:
        yield from _wrap(
            f"NOT CHECKED, because GitHub did not answer: {_some(report.hub.unknown)}.", 0
        )
    if report.web.unknown:
        yield from _wrap(
            "NOT CHECKED, because DNS or their registries did not answer, whether somebody has "
            f"these domains: {_some(report.web.unknown)}.",
            0,
        )
    if report.web.not_told:
        yield from _wrap(
            "NOT CHECKED, because proxy.golang.org was not asked or did not answer, whether these "
            f"modules of Go are older than their domain: {_some(report.web.not_told)}.",
            0,
        )
    if report.web.doubt:
        yield from _wrap(
            "DNS does not know these domains, and their registries have no public service to ask. "
            f"Look whether somebody has them: {_some(report.web.doubt)}.",
            0,
        )
    if report.hub.dateless and report.hub.token:
        yield from _dateless_lines(report.hub.dateless, "your files")
    if report.scopes:
        yield from _wrap(
            f"This project has packages of {_some(report.scopes, 3)}. To see who has their names "
            f"without the scope: depquiet names --scope {report.scopes[0]}",
            0,
        )
    hub = report.hub.asked
    asked_hub = f", and GitHub about {hub} {'address' if hub == 1 else 'addresses'}"
    web = report.web.asked
    asked_web = f", and DNS and the registries about {web} domain{'s' * (web > 1)}" * bool(web)
    yield from _wrap(
        f"Asked PyPI about {report.names} names{asked_npm}{asked_hub if hub else ''}{asked_web}. "
        "Nothing was installed or run.",
        0,
    )
