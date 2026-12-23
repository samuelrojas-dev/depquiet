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

The same check covers a second kind of error, found by code rather than by hand: a Go advisory
that names ``github.com/foo/bar`` with a range in 2.x, a major only ever published as
``github.com/foo/bar/v2``. Matching is by exact module path, so the advisory reaches no lockfile
(``data/module_paths.json``, built by ``corrections/module_paths.py``; see
docs/module-paths.md).
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable
from dataclasses import asdict, dataclass, replace
from functools import cache
from importlib.resources import files
from pathlib import Path
from typing import Any

from depquiet.rangecheck_locks import covered, version_key, vkey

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
    # "module_path": the advisory names a path this major is not published under;
    # "package_path": it names a package inside the module instead of the module.
    kind: str = "range"
    named: str = ""  # for the two path kinds, the path the advisory names
    # For "package_path", whether a .go file of the project imports the named package
    # ("yes" or "no"); "" when the project's Go source was not read.
    imported: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def line(self) -> str:
        sev = f" ({self.severity.lower()})" if self.severity else ""
        upgrade = f" Upgrade to {self.upgrade_to}." if self.upgrade_to else ""
        who = ", confirmed by the package's maintainer" if self.confirmed_by_maintainer else ""
        if self.kind in ("module_path", "package_path"):
            what = (
                f"names {self.named}, but this major is published only as {self.package}"
                if self.kind == "module_path"
                else f"names {self.named}, a package inside {self.package}, not the module a "
                "lockfile holds"
            )
            uses = {
                "yes": f" Your code imports {self.named}.",
                "no": f" No .go file here imports {self.named}; a dependency still may.",
            }.get(self.imported, "")
            return (
                f"   {self.package} {self.version}: {self.id}{sev} {what}, so the advisory "
                f"matches no lockfile. Its range covers this release.{upgrade}{uses} "
                f"{self.note}"
                + (
                    f" Correction proposed to GitHub: {self.correction}{who}."
                    if self.correction
                    else ""
                )
            ).rstrip()
        return (
            f"   {self.package} {self.version}: {self.id}{sev} leaves this release out. "
            f"{self.note}{upgrade} Correction proposed to GitHub: {self.correction}{who}."
        )


@cache
def load_module_paths() -> tuple[dict[str, Any], ...]:
    """Go advisories that name a module path their range's major was never published under."""
    raw = (files("depquiet") / "data" / "module_paths.json").read_text("utf-8")
    return tuple(json.loads(raw)["module_paths"])


def _module_path_note(row: dict[str, Any]) -> str:
    # A missing /vN is shown to reach no Dependabot alert: GitHub's advisory API returns no
    # match for the major module, and GitHub merges corrections that add it. For a package
    # path, only tools that match by module are shown to miss it (Trivy's maintainers point to
    # the advisory: aquasecurity/trivy discussion 11018); how Dependabot matches it is unknown.
    who = (
        "tools that match GitHub's advisory by module path, such as Trivy, do not"
        if row.get("kind") == "package_path"
        else "tools that read GitHub's advisory, such as Dependabot, do not"
    )
    ids = row.get("go_vulndb") or []
    if ids:
        return (
            f"The Go vulnerability database names {row['module']} ({', '.join(ids)}), so "
            f"govulncheck and OSV.dev report it; {who}."
        )
    return "Neither GitHub's advisory nor the Go vulnerability database names this module."


@cache
def load_wrong_packages() -> tuple[dict[str, Any], ...]:
    """PyPI records about another product, each checked against the published releases."""
    raw = (files("depquiet") / "data" / "wrong_packages.json").read_text("utf-8")
    return tuple(json.loads(raw)["records"])


def wrong_package(ids: Iterable[str], name: str, version: str) -> dict[str, Any] | None:
    """The row saying this alert is about another product, or None.

    PYSEC-2022-43167 names PyPI's ``selenium``, but the bug is in Selenium Server, which is
    Java. A version outside the row's range, or one that cannot be read, is never matched.
    """
    if not version.strip() or version_key(version, "PyPI") is None:
        return None
    known = {i.upper() for i in ids}
    for row in load_wrong_packages():
        if (
            normalize("PyPI", name) == row["package"]["name"]
            and known & {row["id"], *row["aliases"]}
            and covered([row], version)
        ):
            return row
    return None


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


def _satisfies(bound: str, version: str, ecosystem: str = "") -> bool:
    """Whether ``version`` meets a GitHub range like ``< 1.2.3`` or ``>= 1.0, <= 1.4``."""
    key = version_key(version, ecosystem)
    if key is None:
        return True
    for part in bound.split(","):
        match = _CONSTRAINT.match(part)
        if not match:
            return True  # unknown syntax: do not claim it leaves anything out
        op, other = match.group(1) or "=", version_key(match.group(2), ecosystem)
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


def github_end(record: dict[str, Any], name: str, version: str) -> str:
    """The bound (``< 6.0.0``) by which GitHub leaves out a version its OSV record flags.

    GitHub's OSV export has no event for "affected below 6.0.0, no patched release": it writes
    an open range and keeps the bound in ``database_specific``, which OSV tools do not read.
    So OSV.dev flags every later release, the fixed ones included. Empty when GitHub flags
    the version too, or when nothing says otherwise.
    """
    ends = []
    for entry in record.get("affected") or []:
        package = entry.get("package") or {}
        eco = str(package.get("ecosystem", "")).split(":")[0]
        if normalize(eco, str(package.get("name", ""))) != normalize(eco, name):
            continue
        if not covered([entry], version):
            continue
        bound = (entry.get("database_specific") or {}).get("last_known_affected_version_range")
        if not bound or _satisfies(bound, version, eco):
            return ""
        ends.append(str(bound))
    return ends[0] if ends else ""


def github_covers(entries: list[dict[str, Any]], version: str) -> bool:
    """Whether GitHub's advisory, as Dependabot reads it, flags ``version``."""
    for entry in entries:
        if not covered([entry], version):
            continue
        bound = entry.get("last_known_affected_version_range")
        eco = (entry.get("package") or {}).get("ecosystem", "")
        if not bound or _satisfies(bound, version, eco):
            return True
    return False


def _upgrade_to(entries: list[dict[str, Any]], version: str) -> str:
    """The patched release of the corrected range that covers ``version``, if it names one."""
    for entry in entries:
        eco = (entry.get("package") or {}).get("ecosystem", "")
        key = version_key(version, eco)
        for rng in entry.get("ranges", []):
            low = None
            for event in rng.get("events", []):
                if "introduced" in event:
                    low = version_key(event["introduced"], eco)
                elif "fixed" in event and low is not None:
                    high = version_key(event["fixed"], eco)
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
            if vkey(version) is None and version_key(version, ecosystem) is None:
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
    for row in load_module_paths():
        entry: list[dict[str, Any]] = [
            {"package": {"ecosystem": "Go", "name": row["module"]}, "ranges": row["ranges"]}
        ]
        if row.get("bound"):
            entry[0]["last_known_affected_version_range"] = row["bound"]
        for name, version, ecosystem in pins:
            if ecosystem != "Go" or name != row["module"] or vkey(version) is None:
                continue
            if not github_covers(entry, version):
                continue  # the range as GitHub reads it, with its last_known_affected bound
            key = (row["id"], name, version)
            if key in seen:
                continue
            seen.add(key)
            found.append(
                Correction(
                    id=row["id"],
                    ecosystem="Go",
                    package=name,
                    version=version,
                    severity=row.get("severity") or "",
                    note=_module_path_note(row),
                    upgrade_to=_upgrade_to(entry, version),
                    correction=row.get("correction") or "",
                    confirmed_by_maintainer=bool(row.get("confirmed_by_maintainer")),
                    kind=row.get("kind") or "module_path",
                    named=row["named"],
                )
            )
    return found


def with_go_imports(found: list[Correction], project: Path) -> list[Correction]:
    """``found``, with each package path correction saying whether the project's own Go code
    imports the package the advisory names. A package the project does not import can still
    reach it through a dependency, so this informs and never drops a correction."""
    if not any(c.kind == "package_path" for c in found):
        return found
    from depquiet.filters.reachability import _go_extract_imports, _read_text, _source_files

    errors: list[OSError] = []
    files = _source_files(project, {".go"}, onerror=errors.append)
    if errors or not files:
        return found  # incomplete or no Go source: say nothing rather than "not imported"
    imports: set[str] = set()
    for f in files:
        try:
            imports |= _go_extract_imports(_read_text(f))
        except OSError:
            return found  # incomplete: say nothing rather than "not imported"
    out = []
    for c in found:
        if c.kind == "package_path":
            hit = any(i == c.named or i.startswith(c.named + "/") for i in imports)
            c = replace(c, imported="yes" if hit else "no")
        out.append(c)
    return out


def correction_lines(found: list[Correction]) -> list[str]:
    if not found:
        return []
    ranges = [c for c in found if c.kind == "range"]
    paths = [c for c in found if c.kind in ("module_path", "package_path")]
    lines: list[str] = []
    if ranges:
        lines += [
            f"Advisory ranges that leave out a release you lock ({len(ranges)}): scanners "
            "report these releases clean. Each was checked by hand against the advisory's fix "
            "commit.",
            *(c.line() for c in ranges),
        ]
    if paths:
        lines += [
            f"Go advisories that name the wrong module path for a release you lock "
            f"({len(paths)}): GitHub's advisory gives the range under a path this release is "
            "not published under (a missing /vN), or under a package instead of its module, so "
            "tools that match the module path report it clean.",
            *(c.line() for c in paths),
        ]
    return lines
