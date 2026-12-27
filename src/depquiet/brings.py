"""What the next install brings, when that is a release that is listed as malware.

A lockfile keeps a project on the versions that it has. Without one, and in every update, the ranges
of the project decide: ``"acme": "^0.2.0"`` gets the newest 0.2.x that the registry has that day.
When somebody hijacks a package, that is the bad release until the registry removes it, and
sometimes the registry forgets one.

This only looks at what the files of the project ask for, not at what its dependencies do.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

from depquiet import malware
from depquiet.npm_semver import is_exact_npm_version, match_npm_range
from depquiet.scanners import ScanError

_NEAR = 12  # versions that are looked up to find one to ask for instead


@dataclass(frozen=True)
class Range:
    """What a file asks for, and the versions that the registry has for that, the best first."""

    name: str
    on: str
    asks: str  # as the file says it: "^0.2.0"
    where: tuple[str, ...]
    allowed: tuple[str, ...]
    newest: str = ""


@dataclass(frozen=True)
class Brings:
    """A range that gets a release that is listed as malware."""

    name: str
    on: str
    asks: str
    where: tuple[str, ...]
    gets: str
    records: tuple[str, ...]
    instead: str = ""  # the best version for that range without a record
    newest: str = ""  # the newest one of all, when it has no record either
    doubt: str = ""  # why it may be a false alarm


@dataclass
class Found:
    sure: list[Brings] = field(default_factory=list)
    unsure: list[Brings] = field(default_factory=list)
    unanswered: list[str] = field(default_factory=list)


def npm_allows(package: Mapping[str, Any], asks: str) -> tuple[str, ...]:
    """The versions that npm has for a range or a tag, first the one that it installs.

    That is ``latest`` when the range allows it. If not, the highest one, and one that is deprecated
    only when all of them are. The versions before a release (1.0.0-beta.1) are left out, unless
    the file asks for exactly one.
    """
    versions, tags = package.get("versions") or {}, package.get("dist-tags") or {}
    asks, latest = asks.strip() or "*", tags.get("latest")
    # Babel has a tag "v7", and npm reads that as a range.
    tag = asks in tags and match_npm_range("1.0.0", asks)[0] == "unknown"
    exact = tags[asks] if tag else asks.lstrip("=v ")
    if tag or is_exact_npm_version(exact):
        return (exact,) if exact in versions else ()

    def old(version: str) -> bool:
        return bool(versions[version].get("deprecated"))

    allowed = [v for v in versions if match_npm_range(v, asks)[0] == "matched"]
    allowed.sort(key=_numbers, reverse=True)
    if latest in versions and (latest in allowed or asks == "*"):
        allowed = [latest, *(v for v in allowed if v != latest)]
    return tuple(sorted(allowed, key=old))


def _numbers(version: str) -> tuple[int, ...]:
    return tuple(map(int, version.partition("+")[0].lstrip("v").split(".")))


def find(ranges: Iterable[Range]) -> Found:
    """The ranges that get a release that is listed as malware."""
    found = Found()
    for one in ranges:
        if not one.allowed:
            continue
        near = list(dict.fromkeys([*one.allowed[:_NEAR], *([one.newest] if one.newest else [])]))
        try:
            records = dict(zip(near, malware.of_versions(one.name, near, one.on), strict=True))
            if not (listed := records[gets := one.allowed[0]]) or malware.placeholder(gets):
                continue
            doubt = malware.doubt(one.name, gets, one.on)
        except (ScanError, OSError, ValueError):
            found.unanswered.append(one.name)
            continue
        clean = [version for version in near if not records[version]]
        brings = Brings(
            *(one.name, one.on, one.asks, one.where, gets, tuple(listed)),
            instead=next((v for v in one.allowed if v in clean), ""),
            newest=one.newest if one.newest in clean else "",
            doubt=doubt,
        )
        (found.unsure if doubt else found.sure).append(brings)
    return found
