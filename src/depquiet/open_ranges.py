"""Locked releases past an advisory range that never named a fix.

An advisory published before a fix exists ends its range at the release that was current
(``last_affected``) and names no fixed release. Every scanner then reports each later release
clean. Some do have the fix; in others it shipped releases later, or never: the range study
found 13 such advisories by hand (lmdb, scrapy, flash-attn, wish and others, December 2026).

Nothing in the advisory tells the two apart, and most often the fix did ship in the next
release and the range was never updated (pyjwt's GHSA-gvp8-978c-rx2q, December 2026). So the
check is opt-in (``--open-ranges``) and never calls a release vulnerable: it gives leads.
It lists the locked releases that came out within a year of the range's end (every confirmed
case so far is in that window; further out the fix is likely in), so a person can look at the
package's release notes (for Python, ``--range-check`` reads the code itself). The list ships
with depquiet (``data/open_ranges.json``, built by ``corrections/open_ranges.py``) and the
check needs no network. Advisories whose fix is known to be in the next release, and those a
correction already covers, are left out when the list is built.
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from dataclasses import asdict, dataclass
from functools import cache
from importlib.resources import files
from typing import Any

from depquiet.corrections import github_covers, normalize
from depquiet.rangecheck_locks import vkey

_SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MODERATE": 2, "MEDIUM": 2, "LOW": 3}
SHOWN = 10


@dataclass(frozen=True)
class OpenRange:
    """One locked release past the end of an advisory range that names no fix."""

    id: str
    ecosystem: str
    package: str
    version: str
    severity: str
    summary: str
    last_affected: str
    first_release_after: str
    published: str
    near: bool  # within a year of the range's end: shown by default

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def line(self) -> str:
        sev = f" ({self.severity.lower()})" if self.severity else ""
        return (
            f"   {self.package} {self.version}: {self.id}{sev} ends at {self.last_affected} "
            f"and names no fix. {self.summary.rstrip('.')}."
        )


@cache
def load() -> tuple[dict[str, Any], ...]:
    raw = (files("depquiet") / "data" / "open_ranges.json").read_text("utf-8")
    return tuple(json.loads(raw)["open_ranges"])


@cache
def _index() -> dict[tuple[str, str], tuple[dict[str, Any], ...]]:
    out: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for row in load():
        out.setdefault((row["ecosystem"], normalize(row["ecosystem"], row["package"])), []).append(
            row
        )
    return {k: tuple(v) for k, v in out.items()}


def _fix_above(entries: list[dict[str, Any]], last: tuple[Any, ...]) -> bool:
    return any(
        (fixed := vkey(event["fixed"])) is not None and fixed > last
        for entry in entries
        for rng in entry.get("ranges", [])
        for event in rng.get("events", [])
        if "fixed" in event
    )


def check(packages: Iterable[tuple[str, str, str]]) -> list[OpenRange]:
    """Open ranges that ``packages`` (name, version, ecosystem) are past, most severe first."""
    found: dict[tuple[str, str, str], OpenRange] = {}
    index = _index()
    for name, version, ecosystem in packages:
        version = version.removeprefix("v")
        key = vkey(version)
        if key is None:
            continue
        for row in index.get((ecosystem, normalize(ecosystem, name)), ()):
            last = vkey(row["last_affected"])
            if last is None or key <= last:
                continue  # inside the range: every scanner already reports it
            if _fix_above(row["affected"], last):
                continue  # an old branch: the newer releases have the fix
            if github_covers(row["affected"], version):
                continue  # another range of the advisory covers it
            near = any(vkey(v) == key for v in row.get("near") or ())
            found.setdefault(
                (row["id"], name, version),
                OpenRange(
                    id=row["id"],
                    ecosystem=ecosystem,
                    package=name,
                    version=version,
                    severity=row.get("severity") or "",
                    summary=row.get("summary") or "",
                    last_affected=row["last_affected"],
                    first_release_after=row.get("first_release_after") or "",
                    published=row.get("published") or "",
                    near=near,
                ),
            )
    return sorted(
        found.values(),
        key=lambda o: (_SEVERITY_ORDER.get(o.severity.upper(), 4), o.package.lower(), o.id),
    )


def open_range_lines(found: list[OpenRange]) -> list[str]:
    """Text for the releases near a range's end; the rest are counted, and --json lists them."""
    near = [o for o in found if o.near]
    far = len(found) - len(near)
    lines: list[str] = []
    if near:
        lines += [
            f"Advisories that name no fix, and you lock a release from the year after their "
            f"range ended ({len(near)}): scanners report these clean, but nothing shows the fix "
            "is in. Check the package's release notes (for Python, --range-check reads the "
            "code).",
            *(o.line() for o in near[:SHOWN]),
        ]
        if len(near) > SHOWN:
            lines.append(f"   ... and {len(near) - SHOWN} more (--json lists them all).")
    if far:
        lines.append(
            f"{far} locked release{'s are' if far > 1 else ' is'} more than a year past an "
            "advisory range that names no fix; the fix is likely in, so they are not listed "
            "(--json lists them)."
        )
    return lines
