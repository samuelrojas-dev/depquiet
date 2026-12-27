"""Read ``bun.lock``, the text lockfile of Bun (1.2 and newer).

It is JSON with a comma after the last item. ``workspaces`` has what each package.json asks for, and
``packages`` one entry per place in node_modules::

    "lodash": ["lodash@4.17.20", "", {}, "sha512-..."],
    "@acme/web/lodash": ["lodash@3.10.1", "", {}, "sha512-..."],   (only for @acme/web)
    "my-lodash": ["lodash@4.17.20", "", {}, "sha512-..."],         (an alias)
    "@acme/lib": ["@acme/lib@workspace:packages/lib"],
    "xlsx": ["xlsx@https://example.com/xlsx-0.20.3.tgz", {}],

The second item of a release is its registry, empty for the usual one. A file that does not have
this shape raises ``ValueError``: a partial list would look like a whole one.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

_NEWEST = 3  # lockfileVersion
# A comma before a closing bracket, or a text, which may have one inside.
_LAST_COMMA = re.compile(r'("(?:\\.|[^"\\])*")|,(?=\s*[}\]])')
_NAMED = re.compile(r"((?:@[^/@]+/)?[^/@]+)@(.+)", re.DOTALL)
_EDGES = ("dependencies", "optionalDependencies", "peerDependencies")


@dataclass(frozen=True)
class Entry:
    """A package in one place of node_modules."""

    key: str  # "@acme/web/lodash": where it is
    name: str  # its real name, also under an alias
    version: str  # "" when it is not a release of a registry
    source: str = ""  # "github:owner/repo#1a2b3c4", when it is not a release of a registry
    registry: str = ""  # "" for the usual one
    about: dict[str, Any] = field(default_factory=dict)

    @property
    def installed_as(self) -> str:
        """The name of its folder: the last part of the place."""
        parts = self.key.split("/")
        return "/".join(parts[-2:]) if len(parts) > 1 and parts[-2].startswith("@") else parts[-1]

    @property
    def needs(self) -> list[str]:
        """What it asks for, with its peers: when somebody installs those, it uses them."""
        return list(dict.fromkeys(name for part in _EDGES for name in self.about.get(part) or {}))


@dataclass(frozen=True)
class BunLock:
    workspaces: dict[str, dict[str, Any]]  # "packages/web" -> what its package.json asks for
    entries: list[Entry]


def parse(text: str) -> BunLock:
    data = json.loads(_LAST_COMMA.sub(lambda m: m[1] or "", text))
    if not isinstance(data, dict):
        raise ValueError("bun.lock must be an object")
    version = data.get("lockfileVersion")
    if not isinstance(version, int) or not 0 <= version <= _NEWEST:
        raise ValueError(f"lockfileVersion {version} is not one that depquiet knows")
    workspaces, packages = data.get("workspaces", {}), data.get("packages", {})
    for part in (workspaces, packages):
        if not isinstance(part, dict):
            raise ValueError("workspaces and packages must be objects")
    if not all(isinstance(asked, dict) for asked in workspaces.values()):
        raise ValueError("each workspace must be an object")
    return BunLock(workspaces, [_entry(key, value) for key, value in packages.items()])


def read(path: Path) -> BunLock:
    return parse(path.read_text(encoding="utf-8"))


def _entry(key: str, value: Any) -> Entry:
    named = _NAMED.fullmatch(value[0]) if isinstance(value, list) and value else None
    if named is None:
        raise ValueError(f"the entry {key} is not one that depquiet knows")
    name, what = named[1], named[2]
    about = next((part for part in value[1:] if isinstance(part, dict)), {})
    if re.match(r"\d", what):
        registry = value[1] if len(value) > 1 and isinstance(value[1], str) else ""
        return Entry(key, name, what, registry=registry, about=about)
    return Entry(key, name, "", what, about=about)
