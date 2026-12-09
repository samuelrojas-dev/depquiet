"""Advisory ranges depquiet found wrong, and the locked releases they leave out.

Every scanner decides "affected or not" from the advisory's version range. The range study
(benchmarks/range_check) found advisories whose range leaves out releases that still have
the vulnerable code; each one was checked by hand against the fix commit and the release, and
a correction was proposed to GitHub's advisory database. Until GitHub accepts it, every
scanner that reads the advisory reports those releases clean.

This module ships those corrections with depquiet (``data/advisory_corrections.json``, built
from ``corrections/corrections.json`` by ``corrections/build.py``) and checks the project's
lockfiles against them. It needs no network: a correction is data, not a guess made at scan
time. Corrections GitHub has merged are skipped, since scanners already alert on them.

A release is reported only when the corrected range covers it and GitHub's range does not.
GitHub's range is the OSV range plus the ``last_known_affected_version_range`` bound GitHub
keeps beside it, which is what Dependabot matches.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable
from dataclasses import asdict, dataclass
from functools import cache
from importlib.resources import files
from typing import Any

from depquiet.rangecheck_locks import covered, vkey

_CONSTRAINT = re.compile(r"^\s*(<=|>=|<|>|=)?\s*v?(\S+)\s*$")


@dataclass(frozen=True)
class Correction:
    """One locked release an advisory's range leaves out."""

    id: str
    ecosystem: str
    package: str
    version: str
    severity: str
    note: str
    upgrade_to: str
    correction: str
    confirmed_by_maintainer: bool

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def line(self) -> str:
        sev = f" ({self.severity.lower()})" if self.severity else ""
        upgrade = f" Upgrade to {self.upgrade_to}." if self.upgrade_to else ""
        who = ", confirmed by the package's maintainer" if self.confirmed_by_maintainer else ""
        return (
            f"   {self.package} {self.version}: {self.id}{sev} leaves this release out. "
            f"{self.note}{upgrade} Correction proposed to GitHub: {self.correction}{who}."
        )


@cache
def load() -> tuple[dict[str, Any], ...]:
    """The corrections shipped with depquiet, merged ones included."""
    raw = (files("depquiet") / "data" / "advisory_corrections.json").read_text("utf-8")
    return tuple(json.loads(raw)["corrections"])


def normalize(ecosystem: str, name: str) -> str:
    if ecosystem == "PyPI":
        return re.sub(r"[-_.]+", "-", name).lower()
    if ecosystem == "Packagist":
        return name.lower()
    return name


def _satisfies(bound: str, version: str) -> bool:
    """Whether ``version`` meets a GitHub range like ``< 1.2.3`` or ``>= 1.0, <= 1.4``."""
    key = vkey(version)
    if key is None:
        return True
    for part in bound.split(","):
        match = _CONSTRAINT.match(part)
        if not match:
            return True  # unknown syntax: do not claim it leaves anything out
        op, other = match.group(1) or "=", vkey(match.group(2))
        if other is None:
            return True
        ok = {
            "<": key < other,
            "<=": key <= other,
            ">": key > other,
            ">=": key >= other,
            "=": key == other,
        }[op]
        if not ok:
            return False
    return True


def github_covers(entries: list[dict[str, Any]], version: str) -> bool:
    """Whether GitHub's advisory, as Dependabot reads it, flags ``version``."""
    for entry in entries:
        if not covered([entry], version):
            continue
        bound = entry.get("last_known_affected_version_range")
        if not bound or _satisfies(bound, version):
            return True
    return False


def _upgrade_to(entries: list[dict[str, Any]], version: str) -> str:
    """The patched release of the corrected range that covers ``version``, if it names one."""
    key = vkey(version)
    for entry in entries:
        for rng in entry.get("ranges", []):
            low = None
            for event in rng.get("events", []):
                if "introduced" in event:
                    low = vkey(event["introduced"])
                elif "fixed" in event and low is not None:
                    high = vkey(event["fixed"])
                    if key is not None and high is not None and low <= key < high:
                        return str(event["fixed"])
                    low = None
                elif "last_affected" in event:
                    low = None
    return ""


def _for_package(entries: list[dict[str, Any]], ecosystem: str, name: str) -> list[dict[str, Any]]:
    want = normalize(ecosystem, name)
    return [
        e
        for e in entries
        if e["package"]["ecosystem"] == ecosystem
        and normalize(ecosystem, e["package"]["name"]) == want
    ]


def check(packages: Iterable[tuple[str, str, str]]) -> list[Correction]:
    """Corrections that apply to ``packages``, each (name, version, ecosystem)."""
    found: list[Correction] = []
    seen: set[tuple[str, str, str]] = set()
    pins = sorted({(n, v.removeprefix("v"), e) for n, v, e in packages})
    for record in load():
        if record["status"] != "open":
            continue
        for name, version, ecosystem in pins:
            if vkey(version) is None:
                continue  # covered() treats an unknown version as covered
            mine = _for_package(record["affected"], ecosystem, name)
            if not mine or not covered(mine, version):
                continue
            if github_covers(_for_package(record["upstream_affected"], ecosystem, name), version):
                continue
            key = (record["id"], name, version)
            if key in seen:
                continue
            seen.add(key)
            found.append(
                Correction(
                    id=record["id"],
                    ecosystem=ecosystem,
                    package=name,
                    version=version,
                    severity=record.get("severity") or "",
                    note=record["note"],
                    upgrade_to=_upgrade_to(mine, version),
                    correction=record["correction"],
                    confirmed_by_maintainer=bool(record.get("confirmed_by_maintainer")),
                )
            )
    return found


def correction_lines(found: list[Correction]) -> list[str]:
    if not found:
        return []
    return [
        f"Advisory ranges that leave out a release you lock ({len(found)}): scanners report "
        "these releases clean. Each was checked by hand against the advisory's fix commit.",
        *(c.line() for c in found),
    ]
