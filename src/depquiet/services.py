"""``depquiet services``: which online services that shut down does this project call?

A company closes an API on a date, and from that day on every call to it fails. Nothing in a lock
file says so: the package is there, it installs, and no scanner has an alert for it. This looks for
the addresses of those services, and for the calls of their libraries, in your files and in the
packages you installed.

It reads files, runs nothing, and nothing leaves the computer. The dates are the ones that each
company published (``data/services.json``, with the page of each one). It only knows the services
of that list.

Three answers, from the surest to the least sure:

1. ``calls``: your code has the address of the service, or a call that only goes there.
2. ``maybe``: your code has something that goes to that service, or to another one that stays.
3. ``inside``: a package that you installed has code for it. It matters if you use that part.
"""

from __future__ import annotations

import ast
import json
import re
import textwrap
from collections import defaultdict
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass, field
from datetime import date, timedelta
from functools import cache
from importlib.resources import files
from pathlib import Path
from typing import Any

from depquiet import installed
from depquiet.aimodels import _COMMENT, _doc_lines, _loaded, _own_files, _parsed
from depquiet.filters.reachability import is_test_path
from depquiet.fixevidence import Environment, _module_name

WITHIN = 90  # days ahead
SHOWN = 8  # places shown for each service, unless all are asked for
_LONGEST = 2_000  # characters of a line: a longer one is code that a program wrote
_CODE = {".py", ".js", ".mjs", ".cjs", ".ts", ".rb", ".php", ".sh"}
_COPIED = re.compile(r"(?:^|/)_?vendor(?:ed)?/")  # another package that a package brings inside
_ALSO = {  # files of yours that `depquiet models` does not read
    *(".dart", ".gradle", ".kts", ".xml", ".plist", ".entitlements", ".m", ".mm", ".properties"),
    *(".html", ".htm", ".lua", ".pl", ".cpp", ".ps1", ".bash"),
}


@dataclass(frozen=True)
class Service:
    """An online service with a last day."""

    name: str
    maker: str
    off: date  # the first day without it
    source: str  # the page where its maker says so
    has: tuple[str, ...]  # a file without any of these, in lower case, does not call it
    sure: re.Pattern[str]
    maybe: re.Pattern[str] | None = None
    needs: re.Pattern[str] | None = None  # something else that the file has to have
    unless: re.Pattern[str] | None = None  # with this in the file, it cannot tell
    use: str = ""  # what its maker recommends instead
    note: str = ""
    clients: frozenset[str] = frozenset()  # packages that are the library of the service

    def when(self, today: date) -> str:
        """``off since 26 August 2026``, or ``goes on 1 January 2027, in 3 days``."""
        day, left = f"{self.off.day} {self.off:%B %Y}", (self.off - today).days
        if left <= 0:
            return f"off since {day}"
        return f"goes on {day}, " + ("tomorrow" if left == 1 else f"in {left} days")

    def order(self, today: date) -> tuple[bool, int, str]:
        """What goes next comes first, and then what went last."""
        left = (self.off - today).days
        return left <= 0, abs(left), self.name

    @property
    def said(self) -> str:
        return f"{self.name} ({self.maker})"


def _compiled(pattern: str | None) -> re.Pattern[str] | None:
    return re.compile(pattern, re.IGNORECASE) if pattern else None


@cache
def _table() -> dict[str, Any]:
    raw = (files("depquiet") / "data" / "services.json").read_text("utf-8")
    data: dict[str, Any] = json.loads(raw)
    return data


@cache
def known() -> tuple[Service, ...]:
    """Every service of the table."""
    out = []
    for one in _table()["services"]:
        # An address is a whole one: notapi.bing.microsoft.com is something else.
        address = rf"(?<![\w.-])(?:{one['address']})" if "address" in one else ""
        sure = "|".join(p for p in (address, one.get("code", "")) if p)
        out.append(
            Service(
                name=one["name"],
                maker=one["maker"],
                source=one["source"],
                off=date.fromisoformat(one["off"]),
                has=tuple(one["has"]),
                sure=re.compile(sure, re.IGNORECASE),
                maybe=_compiled(one.get("maybe")),
                needs=_compiled(one.get("needs")),
                unless=_compiled(one.get("unless")),
                use=one.get("use", ""),
                note=one.get("note", ""),
                clients=frozenset(one.get("clients", ())),
            )
        )
    return tuple(out)


@dataclass(frozen=True)
class Place:
    where: str  # app.py:12
    service: Service


@dataclass(frozen=True)
class Inside:
    """A package with code for a service."""

    package: str
    version: str
    on: str  # "npm" or "PyPI"
    service: Service
    places: tuple[str, ...]
    loaded: bool | None = None  # whether the project's imports load it. None: it cannot tell
    imports: str = ""  # app.py:3 imports BingSearchAPIWrapper


@dataclass
class Report:
    today: date
    until: date
    calls: list[Place] = field(default_factory=list)
    maybe: list[Place] = field(default_factory=list)
    inside: list[Inside] = field(default_factory=list)
    files: int = 0
    packages: int = 0

    @property
    def found(self) -> bool:
        return bool(self.calls)

    def to_dict(self) -> dict[str, Any]:
        def about(s: Service) -> dict[str, Any]:
            return {
                **{"service": s.name, "maker": s.maker, "off": s.off.isoformat()},
                **{"use": s.use, "note": s.note, "source": s.source},
            }

        return {
            "today": self.today.isoformat(),
            "until": self.until.isoformat(),
            "dates_checked": _table()["checked"],
            "services_known": len(known()),
            "calls": [{"where": p.where, **about(p.service)} for p in self.calls],
            "maybe": [{"where": p.where, **about(p.service)} for p in self.maybe],
            "inside": [
                {
                    **{"package": i.package, "version": i.version, "on": i.on},
                    **about(i.service),
                    **{"places": list(i.places), "loaded": i.loaded, "imports": i.imports},
                }
                for i in self.inside
            ],
            "files_read": self.files,
            "packages_read": self.packages,
        }


def _lines_with(
    text: str, path: Path, services: Iterable[Service]
) -> Iterator[tuple[Service, int, bool]]:
    """Each line that goes to one of the services, and whether that is sure."""
    low = text.lower()
    here = [s for s in services if any(h in low for h in s.has)]
    if not (here := [s for s in here if s.needs is None or s.needs.search(text)]):
        return
    hidden = _doc_lines(text) if path.suffix == ".py" else set()
    for number, line in enumerate(text.splitlines(), 1):
        if number in hidden:
            continue
        low = line.lower()
        for service in here:
            if not any(h in low for h in service.has):
                continue
            code = line if len(line) > _LONGEST else _COMMENT.sub("", line)
            alone = service.unless is None or not service.unless.search(text)
            sure = alone and path.suffix != ".json"  # an address there can be only data
            if service.sure.search(code):
                yield service, number, sure
            elif alone and service.maybe and service.maybe.search(code):
                yield service, number, False


def _in_package(
    package: installed.Package, services: Sequence[Service]
) -> dict[Service, list[str]]:
    """The places in the code of a package that go to a service."""
    out: dict[Service, list[str]] = defaultdict(list)
    wanted = [s for s in services if package.name.lower() not in s.clients]
    stems = [h.encode() for s in wanted for h in s.has]
    for file in package.files:
        rel = Path(file)
        if rel.suffix not in _CODE or file.endswith((".d.ts", ".min.js")) or is_test_path(rel):
            continue
        if _COPIED.search(file):
            continue
        try:
            path = package.folder / file
            if path.stat().st_size > installed._LARGEST:
                continue
            data = path.read_bytes()
        except OSError:
            continue
        low = data.lower()
        if any(stem in low for stem in stems):
            for service, number, sure in _lines_with(data.decode("utf-8", "replace"), rel, wanted):
                if sure:
                    out[service].append(f"{file}:{number}")
    return out


def _imported(trees: dict[str, ast.Module]) -> dict[tuple[str, str], str]:
    """(package, name) -> where the project imports it: ``from pkg.part import Name``."""
    out: dict[tuple[str, str], str] = {}
    for rel, tree in trees.items():
        for n in ast.walk(tree):
            if isinstance(n, ast.ImportFrom) and n.module and not n.level:
                for a in n.names:
                    key = (n.module.partition(".")[0], a.name)
                    out.setdefault(key, f"{rel}:{n.lineno} imports {a.name}")
    return out


def _imports(
    package: installed.Package, places: Iterable[str], imported: dict[tuple[str, str], str]
) -> tuple[str, str]:
    """The place in a package whose class or function the project imports, and where it does.

    Many packages load their parts only when somebody asks for them, so what their modules import
    does not say it.
    """
    for file in dict.fromkeys(p.rpartition(":")[0] for p in places):
        root = file.partition("/")[0]
        if not any(top == root for top, _ in imported):
            continue
        try:
            tree = _parsed((package.folder / file).read_text("utf-8", "replace"))
        except OSError:
            continue
        for n in tree.body if tree else ():
            if not isinstance(n, ast.ClassDef | ast.FunctionDef | ast.AsyncFunctionDef):
                continue
            if said := imported.get((root, n.name)):
                return next(p for p in places if p.startswith(f"{file}:")), said
    return "", ""


def read(
    project: Path,
    *,
    within: int = WITHIN,
    environment: Path | None = None,
    exclude: Sequence[str] = (),
    today: date | None = None,
) -> Report:
    """Read a project and the packages it installed."""
    today = today or date.today()
    report = Report(today, today + timedelta(days=within))
    services = [s for s in known() if s.off <= report.until]
    trees: dict[str, ast.Module] = {}
    for rel, text in _own_files(project, exclude, _ALSO):
        report.files += 1
        for service, number, sure in _lines_with(text, rel, services):
            place = Place(f"{rel.as_posix()}:{number}", service)
            (report.calls if sure else report.maybe).append(place)
        if rel.suffix == ".py" and (tree := _parsed(text)):
            trees[rel.as_posix()] = tree
    told = {(p.where.rpartition(":")[0], p.service.name) for p in report.calls}
    report.maybe = [
        p for p in report.maybe if (p.where.rpartition(":")[0], p.service.name) not in told
    ]
    sites: dict[Path, None] = {}
    found: list[tuple[installed.Package, Service, list[str]]] = []
    folders = [project] if environment is None else [environment, project / "node_modules"]
    for package in (p for folder in folders if folder.is_dir() for p in installed.packages(folder)):
        report.packages += 1
        if package.on == "PyPI":
            sites[package.folder] = None
        found += [(package, s, w) for s, w in _in_package(package, services).items()]
    modules = {
        place: _module_name(place.rpartition(":")[0])
        for package, _, places in found
        for place in places
        if package.on == "PyPI" and place.rpartition(":")[0].endswith(".py")
    }
    env, imported = Environment(list(sites)), _imported(trees)
    loaded = _loaded(trees.values(), env, set(modules.values())) if modules else set()
    for package, service, places in found:
        places.sort(key=lambda p: modules.get(p) not in loaded)
        now = modules.get(places[0]) in loaded if package.on == "PyPI" else None
        first, said = _imports(package, places, imported) if package.on == "PyPI" else ("", "")
        if first:
            places, now = [first, *(p for p in places if p != first)], True
        report.inside.append(
            Inside(package.name, package.version, package.on, service, tuple(places), now, said)
        )
    report.inside.sort(
        key=lambda i: (not i.imports, i.loaded is False, i.service.order(today), i.package)
    )
    return report


_INDENT: dict[str, Any] = {
    **{"initial_indent": "      ", "subsequent_indent": "      "},
    **{"break_on_hyphens": False, "break_long_words": False},
}


def _by_service(places: Iterable[Place], today: date) -> list[tuple[Service, list[str]]]:
    out: dict[Service, list[str]] = defaultdict(list)
    for place in places:
        out[place.service].append(place.where)
    return sorted(out.items(), key=lambda x: x[0].order(today))


def lines(report: Report, *, everything: bool = False) -> Iterator[str]:
    """The report, for people."""
    today, shown = report.today, 10_000 if everything else SHOWN

    def told(service: Service, wheres: Sequence[str]) -> Iterator[str]:
        listed = list(wheres[:shown])
        if len(wheres) > shown:
            listed.append(f"{len(wheres) - shown} more (--all)")
        yield from textwrap.wrap(", ".join(listed), 100, **_INDENT)
        if service.note:
            yield from textwrap.wrap(f"Note: {service.note}.", 100, **_INDENT)
        if service.use:
            yield from textwrap.wrap(f"Instead: {service.use}.", 100, **_INDENT)
        yield f"      {service.source}"

    if report.calls:
        yield "Your code calls online services that shut down:"
        for service, wheres in _by_service(report.calls, today):
            yield f"  {service.said}, {service.when(today)}"
            yield from told(service, wheres)
        yield ""
    if report.maybe:
        yield "And these lines may call one. I cannot tell, look at them:"
        for service, wheres in _by_service(report.maybe, today):
            yield f"  {service.said}, {service.when(today)}"
            yield from told(service, wheres)
        yield ""
    now = [i for i in report.inside if i.loaded is not False or everything]
    if now:
        yield "Packages that have code for one. It matters if you use that part of them:"
        for one in now:
            more = len(one.places) - 1
            also = f" and {more} more place{'s' * (more > 1)}" if more else ""
            aside = ", which your code does not load at the start" if one.loaded is False else ""
            yield f"  {one.package} {one.version}  {one.service.said}, {one.service.when(today)}"
            yield f"      {one.places[0]}{also}{aside}"
            if one.imports:
                yield f"      Your code uses it: {one.imports}"
        yield ""
    if not report.calls and not report.maybe and not now:
        yield (
            f"I found no call to a service that shuts down before {report.until.day} "
            f"{report.until:%B %Y}, among the {len(known())} that I know."
        )
        yield ""
    rest = sorted({i.package for i in report.inside if i.loaded is False}, key=str.lower)
    if rest and not everything:
        names = ", ".join(rest[:6]) + (f" and {len(rest) - 6} more" if len(rest) > 6 else "")
        yield from textwrap.wrap(
            f"{names} {'has' if len(rest) == 1 else 'have'} code for one too, in modules that "
            "your code does not load at the start (--all).",
            100,
        )
    many = f"{report.packages} installed package{'s' * (report.packages != 1)}"
    yield from textwrap.wrap(
        f"Read {report.files} of your files and {many}. Nothing was run and nothing was sent."
        if report.packages
        else f"Read {report.files} of your files. NOT CHECKED: your packages, because none are "
        "installed here (no node_modules and no .venv; --env DIR for another place).",
        100,
    )
    checked = date.fromisoformat(_table()["checked"])
    yield from textwrap.wrap(
        f"I know {len(known())} services (--list), with the dates that their makers published, as "
        f"of {checked.day} {checked:%B %Y}. Others can shut down too.",
        100,
    )


def listed(today: date) -> Iterator[str]:
    """The table, for people."""
    for service in sorted(known(), key=lambda s: s.order(today)):
        yield f"{service.said}, {service.when(today)}"
        if service.note:
            yield from textwrap.wrap(f"Note: {service.note}.", 100, **_INDENT)
        yield f"      {service.source}"
