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
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from depquiet.filters.reachability import _source_files, is_test_path
from depquiet.pypi import NOBODY, THERE, UNKNOWN, Registry, Unanswered, _fetch, hyphens

REMOVED = "removed"  # npm had it, and now anybody can take the name
OWNED = "owned"  # npm does not have it, and only the owner of its scope can publish it

_PARTS = ("dependencies", "devDependencies", "optionalDependencies")
_LOCKS = ("package-lock.json", "npm-shrinkwrap.json")
_NPM = r"https?://registry\.(?:npmjs\.org|yarnpkg\.com)"
_NAME = re.compile(r"(?:@[a-z0-9~-][a-z0-9._~-]*/)?[a-zA-Z0-9~-][a-zA-Z0-9._~-]*")


@dataclass(frozen=True)
class Latest:
    """The newest release of a package."""

    version: str
    programs: frozenset[str]  # the commands that it has
    parts: tuple[str, ...]  # what npm installs with it when npm has it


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

    def refuses(self, name: str) -> str:
        """Why npm gives this name to nobody, when that can be known from outside."""
        if name.startswith("@"):
            return ""
        other = self._taken(n for n in hyphens(name) if n != name)
        return f"{other} is too similar" if other else ""

    def scope(self, scope: str) -> bool:
        """Whether somebody has the scope: a user or an organization with that name."""
        found: bool = self._ask(scope, lambda: _json(f"-/org/{scope[1:]}/package") is not None)
        return found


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
            tuple(part for _, part in _names(parts)),
        )
        return THERE, found
    whole = _json(path)
    if whole is None:
        return NOBODY, None
    return (THERE if whole.get("versions") else REMOVED), None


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
    optional: set[str] = field(default_factory=set)  # in no other part than optionalDependencies
    apart: set[str] = field(default_factory=set)  # another registry has them
    packages: set[str] = field(default_factory=set)  # the names of the project's own packages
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
        elsewhere = _registries(project, rel.parent)
        for part, name in _names(read):
            if name in found.packages:
                continue
            if "" in elsewhere or name.partition("/")[0] in elsewhere:
                found.apart.add(name)
                continue
            places = found.wanted.setdefault(name, [])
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
                for _, name in _names({"optionalDependencies": {written: spec}}):
                    yield name, f"{asker} {package.get('version') or ''}".strip()


def _names(package: dict[str, Any]) -> Iterator[tuple[str, str]]:
    for part in _PARTS:
        listed = package.get(part)
        for name, spec in listed.items() if isinstance(listed, dict) else ():
            if not isinstance(spec, str):
                continue
            if spec.startswith("npm:"):  # another name for a package: "npm:acme@^1"
                name = re.sub(r"(?<=.)@.*", "", spec.removeprefix("npm:"))
            elif "/" in spec or (":" in spec and not spec.startswith("catalog:")):
                continue
            if _NAME.fullmatch(name):
                yield part, name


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
