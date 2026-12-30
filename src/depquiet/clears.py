"""The release to move to: one that leaves none of a package's alerts open.

Each alert names the release that fixes it, and the highest of them was taken for the one that
fixes all. It is not when an advisory has a range for each release line: PostgreSQL's Java driver
42.1.0 has an alert fixed in 42.3.3, and 42.3.3 is still in the range 42.3.0 to 42.3.9 of the SQL
injection CVE-2024-1597. In GitHub's reviewed advisories that happens to 100 packages, among them
langchain-core, litellm, next and jetty-http (``benchmarks/clearing_release``).

So OSV.dev is asked what it knows about the release that would be named. When it knows
something, the package's advisories are read, and the lowest release out of all of them is named.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from depquiet.models import (
    TriageResult,
    Verdict,
    is_prerelease,
    package_key,
    registry_of,
    same_registry,
    version_key,
)

Package = tuple[str, str, str]  # (name, version, ecosystem)
Ids = Callable[[list[Package]], list[list[str]]]
Records = Callable[[str, str], list[dict[str, Any]]]


def ids(packages: list[Package]) -> list[list[str]]:
    """What OSV.dev has for each release."""
    from depquiet.parsers.osv import osv_ids

    return osv_ids(packages, timeout=20)


def records(name: str, ecosystem: str) -> list[dict[str, Any]]:
    """Every advisory of a package, from OSV.dev."""
    from depquiet.parsers.osv import osv_records

    return osv_records(name, ecosystem, timeout=20)


def _entries(record: dict[str, Any], name: str, ecosystem: str) -> list[dict[str, Any]]:
    return [
        entry
        for entry in record.get("affected") or []
        if same_registry(entry.get("package"), ecosystem)
        and package_key(str((entry.get("package") or {}).get("name", "")), ecosystem)
        == package_key(name, ecosystem)
    ]


def _open(record: dict[str, Any], name: str, version: str, ecosystem: str) -> bool:
    """Whether the advisory still covers ``version``, as GitHub reads its ranges."""
    from depquiet.corrections import github_end
    from depquiet.rangecheck_locks import covered

    return covered(_entries(record, name, ecosystem), version) and not github_end(
        record, name, version, ecosystem
    )


def choose(
    advisories: list[dict[str, Any]],
    name: str,
    ecosystem: str,
    start: str,
    skip: Iterable[str] = (),
) -> tuple[str, list[str]]:
    """The lowest fixed release from ``start`` up with the fewest advisories, and their ids.

    ``skip`` are the advisories the scan has already filtered: they ask for no upgrade. A release
    candidate is named only when no final release does as well, or when ``start`` is one.
    """
    from depquiet.rangecheck_locks import version_key as key

    skipped = set(skip)
    known = [
        r
        for r in advisories
        if not r.get("withdrawn") and not skipped & {r.get("id"), *(r.get("aliases") or [])}
    ]
    first = key(start, ecosystem)
    found = {start}
    for record in known:
        for entry in _entries(record, name, ecosystem):
            for one in entry.get("ranges") or []:
                if one.get("type") == "GIT":
                    continue
                for event in one.get("events") or []:
                    fixed = str(event.get("fixed") or "")
                    mine = key(fixed, ecosystem) if fixed else None
                    if mine is not None and first is not None and mine > first:
                        found.add(fixed)
    unusual = is_prerelease(start)

    def rank(version: str) -> tuple[Any, ...]:
        left = _left(known, name, version, ecosystem)
        early = is_prerelease(version) and not unusual
        return len(left), early, key(version, ecosystem)

    best = start if first is None else min(found, key=rank)
    return best, _left(known, name, best, ecosystem)


def _left(advisories: list[dict[str, Any]], name: str, version: str, ecosystem: str) -> list[str]:
    """The advisories that cover ``version``, one id for each vulnerability."""
    found: list[str] = []
    seen: set[str] = set()
    for record in advisories:
        names = {str(record.get("id")), *(record.get("aliases") or [])}
        if names & seen or not _open(record, name, version, ecosystem):
            continue
        seen |= names
        cves = [i for i in sorted(names) if i.startswith("CVE-")]
        found.append(cves[0] if cves else str(record.get("id")))
    return sorted(found)


def fill(results: list[TriageResult], manager: str, look: Ids, read: Records) -> None:
    """Write in each alert the release that clears its package, and what stays open in it.

    The alerts that ask for action decide; when a package has none, the ones to review do.
    """
    groups: dict[tuple[str, str], list[TriageResult]] = {}
    for r in results:
        registry = registry_of(r.vuln, manager)
        if registry and not (r.vuln.application or r.vuln.malware or r.vuln.locked_from):
            groups.setdefault(package_key(r.vuln.package, registry), []).append(r)
    asked: list[tuple[list[TriageResult], Package, list[str]]] = []
    for (registry, _), rows in groups.items():
        for verdict in (Verdict.ACTION, Verdict.REVIEW):
            mine = [r for r in rows if r.verdict is verdict]
            fixes = [r.vuln.fix_version for r in mine if r.vuln.fix_version]
            if any(r.vuln.fix_package for r in mine):
                break  # npm's own answer: a release of the package that brings this one
            if fixes:
                skip = [i for r in rows if r.verdict is Verdict.FILTERED for i in _names(r)]
                package = (mine[0].vuln.package, max(fixes, key=version_key), registry)
                asked.append((rows, package, skip))
                break
    if not asked:
        return
    known = look([package for _, package, _ in asked])

    def answer(n: int) -> tuple[str, list[str]]:
        _, (name, start, registry), skip = asked[n]
        if not set(known[n]) - set(skip):
            return start, []
        return choose(read(name, registry), name, registry, start, skip)

    with ThreadPoolExecutor(6) as pool:
        answers = list(pool.map(answer, range(len(asked))))
    for (rows, _, _), (version, left) in zip(asked, answers, strict=True):
        for r in rows:
            r.vuln.upgrade_to, r.vuln.upgrade_leaves = version, left


def _names(r: TriageResult) -> list[str]:
    return [*r.vuln.ids, *r.vuln.advisory_ids]


def best(rows: Iterable[TriageResult]) -> tuple[str, str, list[str]]:
    """The package to upgrade when it is another one, the release, and what stays open in it."""
    mine = list(rows)
    told = next((r.vuln for r in mine if r.vuln.upgrade_to), None)
    if told is not None:
        return "", told.upgrade_to, told.upgrade_leaves
    fixes = [(r.vuln.fix_package, r.vuln.fix_version) for r in mine if r.vuln.fix_version]
    package, version = max(fixes, key=lambda f: version_key(f[1])) if fixes else ("", "")
    return package, version, []
