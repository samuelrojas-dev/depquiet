"""What npm has under a name, and which names of npm a project asks for in its package.json.

``npx acme`` runs whatever npm has under that name, right away. When nobody has it, the command
fails until the day that somebody takes it. An ``optionalDependencies`` that npm does not have is
worse: the installation goes on without it and says nothing. That is how many packages bring a part
for each kind of computer, so the parts of the packages of the project count too.

A name with a scope, ``@acme/tool``, can only be published by whoever has the scope.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from dataclasses import dataclass, field, replace
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

from depquiet import notyet
from depquiet.filters.reachability import _source_files, is_test_path
from depquiet.malware import placeholder
from depquiet.pypi import NOBODY, THERE, UNKNOWN, Registry, TooLong, Unanswered, _fetch, hyphens

REMOVED = "removed"  # npm had it, and now anybody can take the name
HELD = "held"  # npm took the package away, and keeps the name
OWNED = "owned"  # npm does not have it, and only the owner of its scope can publish it

_PARTS = ("dependencies", "devDependencies", "optionalDependencies")
_LOCKS = ("package-lock.json", "npm-shrinkwrap.json")
_NPM = r"https?://registry\.(?:npmjs\.org|yarnpkg\.com)"
# "npm install fs" does nothing, because these are part of Node.js.
OF_NODE = {
    *("assert", "async_hooks", "buffer", "child_process", "cluster", "console", "constants"),
    *("crypto", "dgram", "diagnostics_channel", "dns", "domain", "events", "fs", "http"),
    *("http2", "https", "inspector", "module", "net", "os", "path", "perf_hooks", "process"),
    *("punycode", "querystring", "readline", "repl", "stream", "string_decoder", "sys"),
    *("timers", "tls", "trace_events", "tty", "url", "util", "v8", "vm", "wasi"),
    *("worker_threads", "zlib"),
}
_LONG = 1_000_000  # bytes, packed: only packages with hundreds of releases have so much to say
_NPM_ITSELF = frozenset({"npm"})  # its account, when a package has one after it was taken away
_FOR_INSTALLS = "application/vnd.npm.install-v1+json"  # much shorter than all that npm knows
_STAGED = "0.0.0-stage"  # what npm publishes first, when somebody has to approve the release
_NAME = re.compile(r"(?:@[a-z0-9~-][a-z0-9._~-]*/)?[a-zA-Z0-9~-][a-zA-Z0-9._~-]*")


@dataclass(frozen=True)
class Latest:
    """The newest release of a package."""

    version: str
    programs: frozenset[str]  # the commands that it has
    parts: tuple[str, ...]  # what npm installs with it when npm has it
    day: date | None = None
    accounts: frozenset[str] = frozenset()  # who has it on npm
    pages: frozenset[str] = frozenset()  # the addresses that it gives, in small letters
    people: frozenset[str] = frozenset()  # its author, in small letters
    summary: str = ""
    acts: bool = False  # it runs something when it is installed


@dataclass(frozen=True)
class Package:
    """Since when somebody has a package, and who."""

    first: date | None  # of the releases that are there today
    earliest: date | None  # also of the ones that were removed
    releases: int
    accounts: frozenset[str] = frozenset()
    pages: frozenset[str] = frozenset()
    people: frozenset[str] = frozenset()
    summary: str = ""
    organization: str = ""
    versions: tuple[str, ...] = ()
    gone: date | None = None  # when npm took it away


class Npm(Registry):
    """What npm says about each name."""

    def latest(self, name: str) -> Latest | None:
        """The newest release, None when there is none or when npm did not answer."""
        try:
            found: Latest | None = self._ask(name, lambda: _look(name))[1]
        except Unanswered:
            return None
        return found

    def state(self, name: str) -> str:
        """Whether somebody has the name, and whether anybody else can take it."""
        try:
            state: str = self._ask(name, lambda: _look(name))[0]
            if state == NOBODY and name.startswith("@"):
                scope = name.partition("/")[0]
                if self._ask(f"{name} @", lambda: self.scope(scope)):
                    return OWNED
        except Unanswered:
            return UNKNOWN
        return state

    def package(self, name: str, most: int = _LONG) -> Package | None:
        """The whole story of a package. None when npm did not answer, or when it is very long."""
        try:
            found: Package | None = self._ask(f"{name} *{most}", lambda: _package(name, most))
        except Unanswered:
            return None
        newest = self.latest(name)
        if found is None or newest is None:
            return found
        return replace(
            found,
            accounts=found.accounts | newest.accounts,
            pages=newest.pages,
            people=newest.people,
            summary=newest.summary,
        )

    def versions(self, name: str) -> dict[str, Any] | None:
        """The versions that npm has, as it tells them to whoever installs. None without them."""

        def ask() -> dict[str, Any]:
            raw = _fetch(f"https://registry.npmjs.org/{name.replace('/', '%2f')}", _FOR_INSTALLS)
            return dict(json.loads(raw)) if raw else {}

        try:
            found: dict[str, Any] = self._ask(f"{name} versions", ask)
        except Unanswered:
            return None
        return found

    def refuses(self, name: str) -> str:
        """Why npm gives this name to nobody, when that can be known from outside."""
        if name != name.lower() and self.state(name) == NOBODY:  # only old packages have one
            return "it has a capital letter"
        if name.startswith("@"):
            return ""
        other = self._taken(n for n in (*with_scope(name), *hyphens(name)) if n != name)
        return f"{other} is too similar" if other else ""

    def scope(self, scope: str) -> bool:
        """Whether somebody has the scope: a user or an organization with that name."""
        return self.packages(scope) is not None

    def packages(self, scope: str) -> frozenset[str] | None:
        """Every package of whoever has the scope, also without it. None when nobody has it."""

        def ask() -> frozenset[str] | None:
            listed = _json(f"-/org/{scope[1:]}/package")
            return None if listed is None else frozenset(listed)

        found: frozenset[str] | None = self._ask(scope, ask)
        return found


def with_scope(name: str) -> Iterator[str]:
    """The packages with a scope that are written the same: @acme/tool-kit, @acme-tool/kit.

    npm compares names without their signs, and the ones with a scope count too. It refused
    commitlint-config-conventional because of @commitlint/config-conventional (December 2026).
    """
    parts = name.split("-")
    for i in range(1, len(parts)):
        scope, rest = "-".join(parts[:i]), "-".join(parts[i:])
        if scope and rest:
            yield f"@{scope}/{rest}"


def _json(path: str) -> Any:
    raw = _fetch(f"https://registry.npmjs.org/{path}")
    return None if raw is None else json.loads(raw)


def _look(name: str) -> tuple[str, Latest | None]:
    path = name.replace("/", "%2f")
    newest = _json(f"{path}/latest")  # it is much shorter than the whole package
    if newest is not None:
        parts = {"optionalDependencies": newest.get("optionalDependencies")}
        found = Latest(
            str(newest.get("version") or ""),
            frozenset(_programs(name, newest.get("bin"))),
            tuple(part for _, part, _ in _names(parts)),
            _published(newest),
            _accounts(newest),
            _pages(newest),
            _people(newest.get("author")),
            str(newest.get("description") or "").strip(),
            bool({"preinstall", "install", "postinstall"} & set(newest.get("scripts") or ())),
        )
        # Only npm can take the last account away from a package, or put its own there.
        held = placeholder(found.version) and found.accounts <= _NPM_ITSELF
        return HELD if held else THERE, found
    whole = _json(path)
    if whole is None:
        return NOBODY, None
    return (THERE if whole.get("versions") else REMOVED), None


def is_name(text: str) -> bool:
    """Whether npm could have a package with this name."""
    return bool(_NAME.fullmatch(text))


def _package(name: str, most: int) -> Package | None:
    try:
        raw = _fetch(f"https://registry.npmjs.org/{name.replace('/', '%2f')}", most=most)
    except TooLong:
        return None
    whole = json.loads(raw) if raw else {}
    days = {
        version: date.fromisoformat(when[:10])
        for version, when in (whole.get("time") or {}).items()
        if version not in ("created", "modified", _STAGED) and isinstance(when, str)
    }
    accounts = _accounts(whole)
    of_npm = {v for v in days if accounts <= _NPM_ITSELF and placeholder(v)}
    theirs = {version: day for version, day in days.items() if version not in of_npm}
    today, last = whole.get("versions") or {}, max(theirs.values(), default=date.min)
    return Package(
        first=min((day for version, day in theirs.items() if version in today), default=None),
        earliest=min(theirs.values(), default=None),
        releases=len(theirs),
        accounts=accounts,
        versions=tuple(theirs),
        gone=min((days[version] for version in of_npm if days[version] >= last), default=None),
    )


def _published(release: dict[str, Any]) -> date | None:
    """The day of a release, which npm only writes down in the name of a file that it used."""
    used = str((release.get("_npmOperationalInternal") or {}).get("tmp") or "")
    when = re.search(r"_(\d{13})_[\d.]+$", used)
    return datetime.fromtimestamp(int(when[1]) / 1000, UTC).date() if when else None


def _accounts(package: dict[str, Any]) -> frozenset[str]:
    listed = package.get("maintainers")
    names = (m.get("name") for m in listed or () if isinstance(m, dict))
    return frozenset(str(name) for name in names if name)


def _pages(release: dict[str, Any]) -> frozenset[str]:
    """The repository and the other addresses of a release. "acme/app" is one on GitHub."""
    found = []
    for key in ("repository", "homepage", "bugs"):
        page = release.get(key)
        page = str((page.get("url") if isinstance(page, dict) else page) or "").lower()
        short = re.fullmatch(r"(?:github:)?([\w.-]+/[\w.-]+)", page)
        page = f"https://github.com/{short[1]}" if short else page
        found.append(re.sub(r"^git\+|\.git$", "", page))
    return frozenset(page for page in found if page)


def _people(author: Any) -> frozenset[str]:
    """The name and the address in "Ada <ada@acme.example> (https://acme.example)"."""
    said = author if isinstance(author, str) else ""
    if isinstance(author, dict):
        said = f"{author.get('name') or ''}<{author.get('email') or ''}>"
    parts = re.split(r"[<>]", said.partition("(")[0].lower())
    return frozenset(one for part in parts if (one := part.strip()))


def _programs(package: str, listed: Any) -> Iterator[str]:
    """The commands of a package. One that is not named has the name of the package."""
    if isinstance(listed, dict):
        yield from listed
    elif isinstance(listed, str):
        yield package.rpartition("/")[2]


# ------------------------------------------------------------------- the project


@dataclass
class Asks:
    """The names in every package.json of a project."""

    wanted: dict[str, list[str]] = field(default_factory=dict)  # name -> where
    ranges: dict[tuple[str, str], list[str]] = field(default_factory=dict)  # name, range -> where
    optional: set[str] = field(default_factory=set)  # in no other part than optionalDependencies
    apart: set[str] = field(default_factory=set)  # another registry has them
    packages: set[str] = field(default_factory=set)  # the names of the project's own packages
    made: dict[str, notyet.Made] = field(default_factory=dict)  # the ones that are for npm
    programs: dict[str, str] = field(default_factory=dict)  # command -> the one that has it
    parts: dict[str, dict[str, str]] = field(default_factory=dict)  # name -> who asks, lockfile
    files: list[str] = field(default_factory=list)
    unread: list[str] = field(default_factory=list)


def asks(project: Path) -> Asks:
    """What the project asks npm for. What comes from a folder, git or an address is left out."""
    found, required, data = Asks(), set(), {}
    for path in sorted(_source_files(project, {".json"})):
        rel = path.relative_to(project)
        if path.name not in ("package.json", *_LOCKS) or is_test_path(rel):
            continue
        try:
            read = json.loads(path.read_text(encoding="utf-8-sig"))
        except (OSError, ValueError, RecursionError):
            found.unread.append(rel.as_posix())
            continue
        if not isinstance(read, dict):
            continue
        if path.name in _LOCKS:
            for name, asker in _lost(read):
                found.parts.setdefault(name, {}).setdefault(asker, rel.as_posix())
            continue
        data[rel] = read
        found.files.append(rel.as_posix())
        if isinstance(own := read.get("name"), str):
            found.packages.add(own)
            for program in _programs(own, read.get("bin")):
                found.programs.setdefault(program, own)
    for rel, read in data.items():
        elsewhere, own = _registries(project, rel.parent), str(read.get("name"))
        if own in found.packages and is_name(own) and not elsewhere & {"", own.partition("/")[0]}:
            made = notyet.for_npm(rel.as_posix(), read, _pages(read))
            found.made |= {own: made} if made and own not in found.made else {}
        for part, name, spec in _names(read):
            if name in found.packages:
                continue
            if "" in elsewhere or name.partition("/")[0] in elsewhere:
                found.apart.add(name)
                continue
            for places in (
                found.wanted.setdefault(name, []),
                found.ranges.setdefault((name, spec), []),
            ):
                if rel.as_posix() not in places:
                    places.append(rel.as_posix())
            if part != "optionalDependencies":
                required.add(name)
    found.optional = set(found.wanted) - required
    return found


def _lost(lock: dict[str, Any]) -> Iterator[tuple[str, str]]:
    """The parts that a lockfile does not have, and the package that asks for each.

    npm writes down the parts for every kind of computer. It leaves out the ones that it did not
    find, and says nothing.
    """
    packages = lock.get("packages")
    if not isinstance(packages, dict):  # an old lockfile, which does not say who asks for what
        return
    has = {place.rpartition("node_modules/")[2] for place in packages}
    for place, package in packages.items():
        if "node_modules/" not in place or not isinstance(package, dict):
            continue
        parts, from_npm = package.get("optionalDependencies"), package.get("resolved")
        if not isinstance(parts, dict) or (from_npm and not re.match(_NPM, str(from_npm))):
            continue
        asker = package.get("name") or place.rpartition("node_modules/")[2]
        for written, spec in parts.items():
            if written not in has:
                for _, name, _ in _names({"optionalDependencies": {written: spec}}):
                    yield name, f"{asker} {package.get('version') or ''}".strip()


def _names(package: dict[str, Any]) -> Iterator[tuple[str, str, str]]:
    """The part of a package.json, the name, and the range of each package that it asks npm for."""
    for part in _PARTS:
        listed = package.get(part)
        for name, spec in listed.items() if isinstance(listed, dict) else ():
            if not isinstance(spec, str):
                continue
            if spec.startswith("npm:"):  # another name for a package: "npm:acme@^1"
                name, _, spec = re.sub(
                    r"(?<=.)@", " ", spec.removeprefix("npm:"), count=1
                ).partition(" ")
            elif "/" in spec or (":" in spec and not spec.startswith("catalog:")):
                continue
            if _NAME.fullmatch(name):
                yield part, name, spec


def _registries(project: Path, folder: Path) -> set[str]:
    """The scopes that have a registry of their own, and "" when every package has another one."""
    found: set[str] = set()
    for where in {project, project / folder}:
        for name, pattern in (
            (".npmrc", r"^\s*(?:(@[\w.-]+):)?registry\s*=\s*(\S+)"),
            (".yarnrc.yml", r"^()npmRegistryServer:\s*[\"']?([^\s\"']+)"),
        ):
            try:
                text = (where / name).read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError):
                continue
            for scope, url in re.findall(pattern, text, re.MULTILINE):
                if not re.match(_NPM, url):
                    found.add(scope)
            if name == ".yarnrc.yml" and "npmScopes:" in text:
                rest = text.split("npmScopes:", 1)[1]
                block = re.match(r"(?:\s*\n(?:[ \t]+.*)?)*", rest)
                scopes = (
                    re.findall(r"^[ \t]+[\"']?([\w.-]+)[\"']?:\s*$", block[0], re.M)
                    if block
                    else []
                )
                found |= {f"@{scope}" for scope in scopes}
    return found
