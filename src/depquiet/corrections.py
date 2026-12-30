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

And a third: a package that installs a program published elsewhere. ``npm install deno`` installs
the Deno runtime, whose advisories name only the ``deno`` crate, so ``npm audit`` reports every
release clean (``data/bundled_programs.json``, built by ``corrections/bundled_programs.py``; see
docs/bundled-programs.md).

A fourth: the advisory names a package that does not hold the vulnerable code, or not the only
one. GitHub's advisory for the exploited code injection in Spring Cloud Gateway names
``spring-cloud-gateway``, a parent POM no build depends on, instead of
``spring-cloud-gateway-server`` (``data/unnamed_packages.json``, built by
``corrections/unnamed_packages.py``; see docs/unnamed-packages.md).

A fifth, the Node.js runtime itself. ``npm install node@22.10.0`` installs Node.js 22.10.0, and
PyPI's ``nodejs-wheel-binaries`` and ``playwright`` carry one too. Node.js publishes its own
list of vulnerabilities, and no scanner crosses it with those packages
(``data/node_runtime.json``, built by ``corrections/node_runtime.py``; see
docs/node-runtime.md).

And a sixth, the Chromium inside Electron: npm's ``electron`` is named in the advisories of 3 of
the Chromium bugs that were used in real attacks and that Electron had to patch
(``data/electron_chromium.json``, built by ``corrections/electron_chromium.py``; see
docs/electron.md).

A seventh, the browser Playwright and Puppeteer install. Each release asks for one Chromium, so an
old ``playwright`` opens pages with an old browser, and no advisory for it says so
(``data/browsers.json``, built by ``corrections/browsers.py``; see docs/browsers.md).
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

from depquiet.models import Vulnerability, same_registry
from depquiet.rangecheck_locks import covered, version_key, vkey

_PNPM_RUNTIME = "pnpm runtime"  # as parsers.osv names what pnpm locks as ``node@runtime:``
_NAMES_ONLY = ". The advisory names only "
_INSIDE = ". It is in the Node.js runtime: "
_FIXED_IN = ". Chrome fixed it in "
_AND = " and "
_NO_SANDBOX = " It starts it without its sandbox."
_RANK = {"CRITICAL": 0, "HIGH": 1, "MODERATE": 2, "LOW": 3}
_SHOWN = 5  # advisories listed for one package; --json has them all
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
    # "package_path": it names a package inside the module instead of the module;
    # "bundled_program": it names a program this package installs, in another registry;
    # "unnamed_package": it names other packages, and this one holds the vulnerable code;
    # "node_runtime": it is in the Node.js this package carries;
    # "chromium": it is in the Chromium an Electron release carries;
    # "browser": it is in the browser this package installs.
    kind: str = "range"
    named: str = ""  # for every kind but "range", what the advisory names
    # For "package_path", whether a .go file of the project imports the named package
    # ("yes" or "no"); "" when the project's Go source was not read.
    imported: str = ""
    program: str = ""  # for "bundled_program", "node_runtime" and "browser", the program
    # The day CISA listed it as used in real attacks, for the last four kinds; "" if it is not.
    exploited: str = ""

    def said_by(self, vuln: Vulnerability) -> bool:
        """Whether this alert of the scan already says it."""
        if self.id not in (*vuln.ids, *vuln.advisory_ids) or normalize(
            self.ecosystem, vuln.package
        ) != normalize(self.ecosystem, self.package):
            return False
        # An alert has one of the locked versions. It is enough when the claim is that no advisory
        # names the package, and not when it is that a range leaves this release out.
        names_none = bool(self.named) and self.kind in ("unnamed_package", "chromium", "browser")
        return names_none or vuln.version.removeprefix("v") == self.version

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @property
    def url(self) -> str:
        """Where the vulnerability is described."""
        if self.id.startswith("GHSA-"):
            return f"https://github.com/advisories/{self.id}"
        if self.id.startswith("CVE-"):
            return f"https://www.cve.org/CVERecord?id={self.id}"
        number = self.id.rpartition("-")[2]  # nodejs-core-26, one Node.js gave no CVE
        return f"https://github.com/nodejs/security-wg/blob/main/vuln/core/{number}.json"

    def line(self) -> str:
        sev = f" ({self.severity.lower()})" if self.severity else ""
        if self.kind == "unnamed_package":
            what, _, why = self.note.partition(_NAMES_ONLY)
            why = why.partition(" has the vulnerable code. ")[2]
            upgrade = f" Upgrade to {self.upgrade_to}." if self.upgrade_to else ""
            names = (
                f"names {self.named}, not this package, which has the vulnerable code"
                if self.named
                else "covers other releases of this package, but this one has the vulnerable code"
            )
            return (
                f"   {self.package} {self.version} ({self.ecosystem}): {self.id}{sev} "
                f"{names}. {what}. {why}{upgrade}"
            )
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
def load_bundled_programs() -> tuple[dict[str, Any], ...]:
    """Packages that install a program whose advisories name it in another registry only."""
    raw = (files("depquiet") / "data" / "bundled_programs.json").read_text("utf-8")
    return tuple(json.loads(raw)["programs"])


@cache
def load_unnamed_packages() -> dict[tuple[str, str], tuple[dict[str, Any], ...]]:
    """Packages that hold the code an advisory describes and that it does not name."""
    raw = (files("depquiet") / "data" / "unnamed_packages.json").read_text("utf-8")
    found: dict[tuple[str, str], tuple[dict[str, Any], ...]] = {}
    for row in json.loads(raw)["records"]:
        key = (row["package"]["ecosystem"], row["package"]["name"])
        found[key] = (*found.get(key, ()), row)
    return found


@cache
def load_node_runtime() -> dict[str, Any]:
    """Node.js's published vulnerabilities, and the packages that carry a Node.js."""
    raw = (files("depquiet") / "data" / "node_runtime.json").read_text("utf-8")
    return dict(json.loads(raw))


@cache
def load_electron_chromium() -> tuple[dict[str, Any], ...]:
    """Exploited Chromium bugs, with the first fixed release of each Electron line."""
    raw = (files("depquiet") / "data" / "electron_chromium.json").read_text("utf-8")
    return tuple(json.loads(raw)["bugs"])


@cache
def load_browsers() -> dict[str, Any]:
    """The Chromium each Playwright and Puppeteer release installs, and the exploited bugs."""
    raw = (files("depquiet") / "data" / "browsers.json").read_text("utf-8")
    return dict(json.loads(raw))


def program_covered(entries: list[dict[str, Any]], version: str) -> bool:
    """Whether an advisory covers this release of a program, by every name it gives it.

    GHSA-w5pc-m664-r62v names PinchTab twice, once "0.8.3 to 0.8.5" and once "0.8.3 and later",
    and its text says 0.8.5 is the last one affected. When the names disagree the release is
    not reported. A Go path ending in ``/v2`` is only about 2.x releases.
    """
    names: dict[str, list[dict[str, Any]]] = {}
    for entry in entries:
        name = str(entry["package"]["name"])
        major = re.search(r"/v(\d+)$", name)
        if major and major.group(1) != version.split(".")[0]:
            continue
        names.setdefault(name.lower(), []).append(entry)
    return bool(names) and all(github_covers(mine, version) for mine in names.values())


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


def github_end(record: dict[str, Any], name: str, version: str, ecosystem: str = "") -> str:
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
        if not same_registry(package, ecosystem):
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
    return found + _bundled(pins) + _unnamed(pins) + _node(pins) + _chromium(pins) + _browser(pins)


def _unnamed(pins: Iterable[tuple[str, str, str]]) -> list[Correction]:
    """Locked packages that hold the vulnerable code of an advisory naming other packages."""
    rows = load_unnamed_packages()
    found = []
    for name, version, ecosystem in pins:
        for row in rows.get((ecosystem, normalize(ecosystem, name)), ()):
            # Each release was read to see that it has the code.
            if version not in row["releases"]:
                continue
            # "" when it names this package too, with a range that leaves this release out.
            named = "" if row["other_releases"] else _list(row["named"])
            only = f"{named}, but" if named else "other releases, but"
            found.append(
                Correction(
                    id=row["id"],
                    ecosystem=ecosystem,
                    package=name,
                    version=version,
                    severity=row["severity"],
                    note=(
                        f"{row['summary'].rstrip('.')}{_NAMES_ONLY}{only} {name} {version} "
                        f"has the vulnerable code. {row['note']}"
                    ),
                    upgrade_to=_next(row["fixed"], version, ecosystem),
                    correction="",
                    confirmed_by_maintainer=False,
                    kind="unnamed_package",
                    named=named,
                    exploited=row.get("exploited") or "",
                )
            )
    found.sort(key=lambda c: (_RANK.get(c.severity, 4), c.ecosystem, c.package, c.version, c.id))
    return found


def _list(names: list[str]) -> str:
    return names[0] if len(names) == 1 else f"{', '.join(names[:-1])} and {names[-1]}"


def _next(releases: Iterable[str], version: str, ecosystem: str) -> str:
    """The lowest of ``releases`` above ``version``, or ""."""
    mine = version_key(version, ecosystem)
    later = [
        (k, r)
        for r in releases
        if (k := version_key(r, ecosystem)) is not None and mine is not None and k > mine
    ]
    return min(later)[1] if later else ""


def _node(pins: Iterable[tuple[str, str, str]]) -> list[Correction]:
    """Known vulnerabilities of the Node.js a locked package carries, exploited ones first."""
    data = load_node_runtime()
    rows = {(p["package"]["ecosystem"], p["package"]["name"]): p for p in data["packages"]}
    found = []
    for name, version, ecosystem in pins:
        registry = "npm" if ecosystem == _PNPM_RUNTIME else ecosystem
        row = rows.get((registry, normalize(registry, name)))
        if row is None or version not in row["releases"]:
            continue
        carried = row["releases"]
        node = str(carried[version]) if isinstance(carried, dict) else version
        for bug in data["vulnerabilities"]:
            if bug["id"] not in row.get("only", [bug["id"]]) or not _in_lines(bug["lines"], node):
                continue
            if bug.get("github") and (ecosystem, name) == ("npm", "node"):
                continue  # the one npm audit reports
            systems = bug["systems"]
            if systems and row.get("system", systems[0]) not in systems:
                continue
            where = f" (only on {_AND.join(systems)})" if systems else ""
            found.append(
                Correction(
                    id=bug["id"],
                    ecosystem=ecosystem,
                    package=name,
                    version=version,
                    severity=bug["severity"],
                    note=(
                        f"{bug['summary'].rstrip('.')}{where}{_INSIDE}{name} {version} carries "
                        f"Node.js {node}." + (f" {row['how']}." if row.get("how") else "")
                    ),
                    upgrade_to=_next(row["clean"], version, "npm"),
                    correction="",
                    confirmed_by_maintainer=False,
                    kind="node_runtime",
                    named="Node.js",
                    program=f"Node.js {node}",
                    exploited=bug["exploited"],
                )
            )
    found.sort(
        key=lambda c: (
            c.ecosystem,
            c.package,
            c.version,
            not c.exploited,
            _RANK.get(c.severity, 4),
            c.id,
        )
    )
    return found


def _in_lines(lines: dict[str, list[str]], node: str) -> bool:
    """Whether a Node.js release is between the first affected one of its line and the fix."""
    major, minor = node.split(".")[:2]
    bounds = lines.get(f"0.{minor}" if major == "0" else major)
    if bounds is None:
        return False
    mine = version_key(node, "npm")
    low, high = (version_key(b, "npm") if b else None for b in bounds)
    return mine is not None and (low is None or mine >= low) and (high is None or mine < high)


def _chromium(pins: Iterable[tuple[str, str, str]]) -> list[Correction]:
    """Chromium bugs used in real attacks that a locked Electron release still has.

    Only release lines with evidence count: Electron backported the fix to the line, or the
    line runs the Chrome milestone that got it. An older line may have the bug too.
    """
    found = []
    for name, version, ecosystem in pins:
        if ecosystem != "npm" or name != "electron":
            continue
        for bug in load_electron_chromium():
            if not _electron_has(bug, version):
                continue
            found.append(
                Correction(
                    id=bug["id"],
                    ecosystem=ecosystem,
                    package=name,
                    version=version,
                    severity=bug["severity"],
                    note=(
                        f"{bug['summary'].rstrip('.')}{_FIXED_IN}{bug['chrome']}, "
                        f"and the Chromium inside electron {version} does not have the fix. "
                        "No advisory in GitHub's database names electron for it."
                    ),
                    upgrade_to=_electron_fix(version),
                    correction="",
                    confirmed_by_maintainer=False,
                    kind="chromium",
                    named="Chromium",
                    program="Chromium",
                    exploited=bug["exploited"],
                )
            )
    found.sort(key=lambda c: (c.version, c.exploited), reverse=True)
    return found


def _electron_has(bug: dict[str, Any], version: str) -> bool:
    line = version.split(".")[0]
    if line not in bug["fixed"]:
        return False
    fixed = bug["fixed"][line]
    mine, first = version_key(version, "npm"), version_key(fixed, "npm") if fixed else None
    return not fixed or (mine is not None and first is not None and mine < first)


def _electron_lines() -> set[int]:
    """The release lines that got the fix of the newest of these bugs: the supported ones."""
    newest = max(load_electron_chromium(), key=lambda b: [int(p) for p in b["chrome"].split(".")])
    return {int(line) for line, fixed in newest["fixed"].items() if fixed}


def _electron_fix(version: str) -> str:
    """The first release, in this line or a later one, with every one of these bugs fixed.

    Only in a line Electron still fixes. The last release of an older one can have all the fixes
    listed for it and still lack the ones for the bugs found after it ended.
    """
    line = int(version.split(".")[0])
    for major in sorted(m for m in _electron_lines() if m >= line):
        fixes = [
            b["fixed"][str(major)] for b in load_electron_chromium() if str(major) in b["fixed"]
        ]
        if all(fixes):
            return str(max(fixes, key=lambda v: version_key(v, "npm") or ()))
    return ""


def _browser(pins: Iterable[tuple[str, str, str]]) -> list[Correction]:
    """Bugs used in real attacks that the browser a locked package installs is proved to have."""
    data = load_browsers()
    rows = {(p["package"]["ecosystem"], p["package"]["name"]): p for p in data["packages"]}
    found = []
    for name, version, ecosystem in pins:
        row = rows.get((ecosystem, normalize(ecosystem, name)))
        chromium = row["releases"].get(version) if row else ""
        if not row or not chromium:
            continue
        for bug in data["bugs"]:
            if not _browser_has(bug, chromium):
                continue
            found.append(
                Correction(
                    id=bug["id"],
                    ecosystem=ecosystem,
                    package=name,
                    version=version,
                    severity=bug["severity"],
                    note=(
                        f"{bug['summary'].rstrip('.')}{_FIXED_IN}{bug['chrome']}, and {name} "
                        f"{version} installs Chromium {chromium}."
                        + ("" if row["sandbox"] else _NO_SANDBOX)
                        + " It matters if it opens pages you do not control."
                    ),
                    upgrade_to=_browser_fix(row["releases"], version, ecosystem),
                    correction="",
                    confirmed_by_maintainer=False,
                    kind="browser",
                    named="Chromium",
                    program=f"Chromium {chromium}",
                    exploited=bug["exploited"],
                )
            )
    found.sort(key=lambda c: (c.ecosystem, c.package, c.version, c.exploited), reverse=True)
    return found


def _chrome_key(version: str) -> tuple[int, ...]:
    return tuple(int(p) for p in version.split("."))


def _browser_has(bug: dict[str, Any], chromium: str) -> bool:
    mine = _chrome_key(chromium)
    return bool(bug["since"] <= mine[0] and mine < _chrome_key(bug["chrome"]))


def _browser_fix(releases: dict[str, str], version: str, ecosystem: str) -> str:
    """The first later release whose browser has the fix of every one of these bugs.

    One in between can be proved to have none of them only because the proof does not reach it.
    """
    newest = max(_chrome_key(b["chrome"]) for b in load_browsers()["bugs"])
    return _next(
        (v for v, c in releases.items() if c and _chrome_key(c) >= newest), version, ecosystem
    )


# What the code of a project imports to drive each browser.
_DRIVERS = {
    "playwright": {"playwright"},
    "patchright": {"patchright"},
    "playwright-core": {"playwright", "playwright-core", "@playwright/test"},
    "patchright-core": {"patchright", "patchright-core"},
    "puppeteer": {"puppeteer"},
}


def without_test_browsers(
    found: list[Correction], project: Path, packages: Iterable[tuple[str, str, str]]
) -> list[Correction]:
    """``found`` without the browsers a project only uses to test itself.

    These bugs need a page someone else wrote, and a project's tests open its own. A browser is
    left out when the lockfile or manifest marks it as development-only, or when the only code
    that imports it is tests. When nothing in the project says, it stays.
    """
    if not any(c.kind == "browser" for c in found):
        return found
    names = {(e, normalize(e, n)) for n, _, e in packages}
    verdicts: dict[tuple[str, str], bool] = {}
    out = []
    for c in found:
        if c.kind == "browser":
            key = (c.ecosystem, normalize(c.ecosystem, c.package))
            if key not in verdicts:
                verdicts[key] = _only_tests(project, *key, names)
            if verdicts[key]:
                continue
        out.append(c)
    return out


def _only_tests(project: Path, ecosystem: str, name: str, names: set[tuple[str, str]]) -> bool:
    from depquiet.filters.reachability import (
        _js_file_imports_package,
        _py_file_imports_package,
        _source_files,
        is_test_path,
    )

    if ecosystem == "npm" and _npm_development_only(project, name):
        return True
    python = ecosystem == "PyPI"
    kinds = {".py"} if python else {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts"}
    imports = _py_file_imports_package if python else _js_file_imports_package
    used = [f for f in _source_files(project, kinds) if any(imports(f, d) for d in _DRIVERS[name])]
    if used:
        return all(is_test_path(f.relative_to(project)) for f in used)
    return python and ("PyPI", "pytest-playwright") in names


def _npm_development_only(project: Path, name: str) -> bool:
    try:
        lock = json.loads((project / "package-lock.json").read_text(encoding="utf-8"))
        copies = [e for k, e in lock["packages"].items() if k.endswith(f"node_modules/{name}")]
        if copies:
            return all(e.get("dev") is True for e in copies)
    except (OSError, ValueError, KeyError, AttributeError):
        pass  # another package manager: ask the manifest
    try:
        manifest = json.loads((project / "package.json").read_text(encoding="utf-8"))
        shipped = {*manifest.get("dependencies", {}), *manifest.get("optionalDependencies", {})}
        return bool(
            _DRIVERS[name] & set(manifest.get("devDependencies", {}))
            and not _DRIVERS[name] & shipped
        )
    except (OSError, ValueError, TypeError, AttributeError):
        return False


def _bundled(pins: Iterable[tuple[str, str, str]]) -> list[Correction]:
    """Known vulnerabilities of the program a locked package installs, worst first."""
    programs = {
        (p["package"]["ecosystem"], p["package"]["name"]): p for p in load_bundled_programs()
    }
    found = []
    for name, version, ecosystem in pins:
        registry = "npm" if ecosystem == _PNPM_RUNTIME else ecosystem
        row = programs.get((registry, normalize(registry, name)))
        # Each release was read to see that it installs this release of the program.
        if row is None or version not in row["releases"]:
            continue
        for advisory in row["advisories"]:
            if not program_covered(advisory["affected"], version):
                continue
            named = sorted({_registry_name(e["package"]) for e in advisory["affected"]})
            fixed = _upgrade_to(advisory["affected"], version)
            found.append(
                Correction(
                    id=advisory["id"],
                    ecosystem=ecosystem,
                    package=name,
                    version=version,
                    severity=advisory["severity"],
                    note=(
                        f"{advisory['summary'].rstrip('.')}{_NAMES_ONLY}"
                        f"{' and '.join(named)}, but {name} {version} on {ecosystem} installs "
                        f"{row['program']} {version}."
                    ),
                    upgrade_to=advisory["upgrade"].get(fixed, ""),
                    correction="",
                    confirmed_by_maintainer=False,
                    kind="bundled_program",
                    named=", ".join(named),
                    program=row["program"],
                )
            )
    found.sort(key=lambda c: (c.ecosystem, c.package, c.version, _RANK.get(c.severity, 4), c.id))
    return found


def _registry_name(package: dict[str, str]) -> str:
    return f"{package['name']} ({package['ecosystem']})"


def without_alerts(
    found: list[Correction],
    vulns: Iterable[Vulnerability],
    packages: Iterable[tuple[str, str, str]],
) -> list[Correction]:
    """``found`` without what the scan already reports.

    The lists come with depquiet, and an advisory can be corrected between two releases: GitHub
    added ``pyarrow`` to the one of CVE-2026-111497, and "your scanner does not report it" was
    false from that day on.
    """
    vulns = list(vulns)
    registries: dict[str, set[str]] = {}
    for name, _, ecosystem in packages:
        registries.setdefault(name.lower(), set()).add(ecosystem)

    def reported(c: Correction) -> bool:
        # A report from another tool may not say the registry: it is clear when only one has it.
        only = len(registries.get(c.package.lower(), ())) < 2
        return any(
            (v.registry == c.ecosystem or (not v.registry and only)) and c.said_by(v) for v in vulns
        )

    return [c for c in found if not reported(c)]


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
    unnamed = [c for c in found if c.kind == "unnamed_package"]
    lines += _chromium_lines([c for c in found if c.kind == "chromium"])
    lines += _browser_lines([c for c in found if c.kind == "browser"])
    lines += _node_lines([c for c in found if c.kind == "node_runtime"])
    if attacked := [c for c in unnamed if c.exploited]:
        lines += [
            f"Used in real attacks, and your scanner does not report it ({len(attacked)}): CISA "
            "lists these as exploited, but their advisories name other packages. Each was checked "
            "in the published package.",
            *(c.line() for c in attacked),
        ]
    if ranges:
        lines += [
            f"Advisory ranges that leave out a release you lock ({len(ranges)}): scanners "
            "that use them report these releases clean. Each was checked by hand against the "
            "advisory's fix commit.",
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
    lines += _bundled_lines([c for c in found if c.kind == "bundled_program"])
    if others := [c for c in unnamed if not c.exploited]:
        lines += [
            f"Vulnerable code in a package the advisory does not name ({len(others)}): scanners "
            "match names, so they do not report it. Each was checked in the published package.",
            *(c.line() for c in others),
        ]
    return lines


def group(found: list[Correction]) -> list[list[Correction]]:
    """The corrections of each package and release together, in order."""
    groups: dict[tuple[str, str, str, str], list[Correction]] = {}
    for c in found:
        groups.setdefault((c.kind, c.ecosystem, c.package, c.version), []).append(c)
    return list(groups.values())


def title(mine: list[Correction]) -> str:
    """One line for a program inside a locked package: what it is, how bad, and the way out."""
    first = mine[0]
    package, version, target = first.package, first.version, first.upgrade_to
    counts = [f"{n} {s.lower()}" for s in _RANK if (n := sum(c.severity == s for c in mine))]
    known = (
        f"{len(mine)} known {'vulnerability' if len(mine) == 1 else 'vulnerabilities'} "
        f"({', '.join(counts)})"
    )
    if first.kind == "chromium":
        bugs = "a Chromium bug" if len(mine) == 1 else f"{len(mine)} Chromium bugs"
        ended = int(version.split(".")[0]) not in _electron_lines()
        why = f": Electron {version.split('.')[0]} gets no more fixes" if ended else ""
        return (
            f"electron {version} has {bugs} used in real attacks, and npm audit does not report "
            f"{'it' if len(mine) == 1 else 'them'}: no advisory names electron."
            + (f" Upgrade to {target}{why}." if target else "")
        )
    if first.kind == "browser":
        bugs = "a bug" if len(mine) == 1 else f"{len(mine)} bugs"
        off = ", and starts it without its sandbox" if _NO_SANDBOX in first.note else ""
        return (
            f"{package} {version} ({first.ecosystem}) installs {first.program}, which has {bugs} "
            f"used in real attacks{off}. No advisory for {package} says so. It matters if it opens "
            "pages you do not control. "
            + (
                f"Upgrade to {target}."
                if target
                else f"No release of {package} installs a fixed one as of "
                f"{load_browsers()['built']}."
            )
        )
    if first.kind == "bundled_program":
        target = _clean_release(mine)
        return f"{package} {version} ({first.ecosystem}) installs {first.program} {version}: " + (
            f"{known}. Upgrade to {target}."
            if target
            else f"{known}. The advisories do not name a fixed release for all of them."
        )
    how = first.note.partition(f" carries {first.program}.")[2].strip()
    attacked = sum(bool(c.exploited) for c in mine)
    if how:  # only the vulnerabilities the package's own code reaches are listed
        known = f"its code reaches this vulnerability. {how.rstrip('.')}"
    elif attacked:
        known += f", {attacked} used in real attacks"
    way_out = (
        f"Upgrade to {target}."
        if target
        else f"No release of {package} carries a fixed Node.js as of "
        f"{load_node_runtime()['built']}."
    )
    return f"{package} {version} ({first.ecosystem}) carries {first.program}: {known}. {way_out}"


def _node_lines(found: list[Correction]) -> list[str]:
    if not found:
        return []
    groups = group(found)
    lines = [
        f"The Node.js inside a package you lock ({len(groups)}): npm audit and pip-audit do not "
        "report its vulnerabilities, which Node.js publishes in a list of its own."
    ]
    for mine in groups:
        lines.append(f"   {title(mine)}")
        for c in mine[:_SHOWN]:
            used = ", used in real attacks" if c.exploited else ""
            lines.append(
                f"      {c.id} ({c.severity.lower() or 'severity not given'}{used}): "
                f"{c.note.split(_INSIDE)[0]}."
            )
        if len(mine) > _SHOWN:
            lines.append(f"      and {len(mine) - _SHOWN} more (--json lists them all).")
    return lines


def _chromium_lines(found: list[Correction]) -> list[str]:
    """One entry per Electron release: every bug here has been used in real attacks."""
    lines = []
    for mine in group(found):
        lines.append(title(mine))
        lines += [
            f"   {c.id} (on CISA's list of exploited bugs since {c.exploited}): "
            f"{c.note.split(_FIXED_IN)[0]}."
            for c in mine
        ]
    return lines


def _browser_lines(found: list[Correction]) -> list[str]:
    lines = []
    for mine in group(found):
        lines.append(title(mine))
        lines += [
            f"   {c.id} (on CISA's list of exploited bugs since {c.exploited}): "
            f"{c.note.split(_FIXED_IN)[0]}."
            for c in mine
        ]
    return lines


def _bundled_lines(found: list[Correction]) -> list[str]:
    if not found:
        return []
    groups = group(found)
    lines = [
        f"Vulnerable programs inside a package you lock ({len(groups)}): the advisories name the "
        "program in another registry only, so npm audit and pip-audit do not report them."
    ]
    for mine in groups:
        lines.append(f"   {title(mine)}")
        for c in mine[:_SHOWN]:
            what = c.note.split(_NAMES_ONLY)[0]
            lines.append(f"      {c.id} ({c.severity.lower()}) names {c.named}: {what}.")
        if len(mine) > _SHOWN:
            lines.append(f"      and {len(mine) - _SHOWN} more (--json lists them all).")
    return lines


def _clean_release(mine: list[Correction]) -> str:
    """The release that fixes every one of these, or "" when one has no fix."""
    todo, target = mine, ""
    for _ in range(5):
        if not todo:
            return target
        if not all(c.upgrade_to for c in todo):
            return ""
        eco = todo[0].ecosystem
        target = max((c.upgrade_to for c in todo), key=lambda v: version_key(v, eco) or ())
        todo = _bundled([(todo[0].package, target, eco)])
    return ""
