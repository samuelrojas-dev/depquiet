"""``depquiet advisory``: which published versions does an advisory really flag?

An advisory names a package and a range. Whether anybody is alerted depends on the versions the
registry publishes, and nothing in the advisory shows when the two do not meet: a range can end
at a version that was never released, start above every release, or, in Go, give a version no
commit has. This reads an OSV record (by ID, or a file still being written), asks each package's
registry what it publishes, and says what the range flags.

It reports facts about versions, never whether the code is vulnerable.
"""

from __future__ import annotations

import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Iterable
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from depquiet.corrections import github_end
from depquiet.rangecheck_locks import covered, version_key

OSV_VULN = "https://api.osv.dev/v1/vulns/"
GO_PROXY = "https://proxy.golang.org"
ECOSYSTEMS = ("npm", "PyPI", "crates.io", "RubyGems", "Go", "Packagist", "Maven")
COMMIT = re.compile(r"[-.](\d{12,14})-([0-9a-f]{7,})$")  # a pseudo-version, right or mistyped
DATE_ONLY = re.compile(r"-(?:0\.)?\d{8,14}$")
_ID = re.compile(r"[A-Za-z][A-Za-z0-9]*-[A-Za-z0-9-]+")

Fetch = Callable[[str], "bytes | None"]


class Unreadable(Exception):
    """A registry gave no answer. Not the same as "there is no such package"."""


@dataclass
class Problem:
    code: str
    message: str


@dataclass
class PackageReport:
    ecosystem: str
    name: str
    ranges: list[str]
    published: int | None = None  # None: the registry was not read
    unordered: int = 0  # published versions whose number could not be compared
    flagged: int = 0
    lowest_flagged: str = ""
    highest_flagged: str = ""
    below: str = ""  # the newest release under the range, which it leaves out
    newest: str = ""
    newest_flagged: bool = False
    problems: list[Problem] = field(default_factory=list)
    unread: str = ""

    @property
    def unknown(self) -> int:
        """Published versions the range says nothing about: their number cannot be put in order,
        or a bound of the range has no real place in it."""
        if any(p.code in ("date-without-commit", "wrong-go-version") for p in self.problems):
            return (self.published or 0) - self.flagged
        return self.unordered

    @property
    def unaffected(self) -> int:
        return (self.published or 0) - self.flagged - self.unknown

    def to_dict(self) -> dict[str, Any]:
        return {**asdict(self), "unaffected": self.unaffected, "unknown": self.unknown}


@dataclass
class AdvisoryReport:
    id: str
    summary: str
    packages: list[PackageReport]
    withdrawn: str = ""

    @property
    def problems(self) -> int:
        return sum(len(p.problems) for p in self.packages)

    @property
    def unread(self) -> int:
        return sum(1 for p in self.packages if p.unread)

    def to_dict(self) -> dict[str, Any]:
        return {
            **asdict(self),
            "packages": [p.to_dict() for p in self.packages],
            "problems": self.problems,
            "unread": self.unread,
        }


def fetch(url: str) -> bytes | None:
    """The body of ``url``; None when the server says it does not exist."""
    headers = {"User-Agent": "depquiet"}
    if url.startswith("https://registry.npmjs.org/"):
        headers["Accept"] = "application/vnd.npm.install-v1+json"  # versions without readmes
    for attempt in range(2):
        try:
            request = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(request, timeout=60) as response:
                body: bytes = response.read()
                return body
        except urllib.error.HTTPError as err:
            if err.code not in (404, 410):
                if attempt:
                    raise Unreadable(f"{url}: HTTP {err.code}") from err
                wait = str(err.headers.get("Retry-After") or 3)
                time.sleep(min(int(wait), 20) if wait.isdigit() else 3)
                continue
            # The Go proxy also answers 404 when it could not reach the repository.
            if url.startswith(GO_PROXY):
                reason = err.read().decode(errors="replace")
                if "timed out" in reason or "temporarily" in reason:
                    if attempt:
                        raise Unreadable(f"{url}: {reason.strip()[:120]}") from err
                    continue
            return None
        except (OSError, ValueError) as err:
            if attempt:
                raise Unreadable(f"{url}: {err}") from err
    raise Unreadable(url)


# ------------------------------------------------------------------ registries


def _go_path(module: str) -> str:
    return re.sub(r"[A-Z]", lambda m: "!" + m.group(0).lower(), module)


def published(ecosystem: str, name: str, get: Fetch = fetch) -> list[str] | None:
    """Every version the registry lists, or None when it has no such package."""

    def js(url: str) -> Any:
        body = get(url)
        return None if body is None else json.loads(body)

    if ecosystem == "npm":
        data = js(f"https://registry.npmjs.org/{name.replace('/', '%2F')}")
        return None if data is None else list(data.get("versions") or {})
    if ecosystem == "PyPI":
        data = js(f"https://pypi.org/pypi/{urllib.parse.quote(name)}/json")
        return None if data is None else [v for v, files in data["releases"].items() if files]
    if ecosystem == "crates.io":
        out: list[str] = []
        url = f"https://crates.io/api/v1/crates/{name}/versions?per_page=100"
        while url:
            data = js(url)
            if data is None:
                return None
            out += [v["num"] for v in data.get("versions", [])]
            more = (data.get("meta") or {}).get("next_page")
            url = f"https://crates.io/api/v1/crates/{name}/versions{more}" if more else ""
        return out
    if ecosystem == "RubyGems":
        data = js(f"https://rubygems.org/api/v1/versions/{name}.json")
        return None if data is None else list(dict.fromkeys(v["number"] for v in data))
    if ecosystem == "Packagist":
        data = js(f"https://repo.packagist.org/p2/{name.lower()}.json")
        entries = [] if data is None else (data.get("packages") or {}).get(name.lower()) or []
        return None if data is None else [str(e.get("version", "")) for e in entries]
    if ecosystem == "Maven":
        group, _, artifact = name.partition(":")
        path = f"{group.replace('.', '/')}/{artifact}/maven-metadata.xml"
        body = get(f"https://repo1.maven.org/maven2/{path}")
        if body is None:
            # Many artifacts live in other repositories, so "not in Central" proves nothing.
            raise Unreadable("not on Maven Central; other Maven repositories are not read")
        return re.findall(r"<version>([^<]+)</version>", body.decode(errors="replace"))
    raise Unreadable(f"{ecosystem} is not supported yet")


@dataclass
class GoModule:
    """What the Go proxy knows of a module: its usable tags, and the shape of its commits."""

    name: str
    tags: list[str]
    latest: str

    def commit_prefixes(self) -> set[str]:
        """The part before the date in every pseudo-version the module can have.

        ``v0.0.0-`` before any tag, ``v1.9.2-0.`` after tag v1.9.1, ``v2.0.0-rc.1.0.`` after a
        pre-release; a ``/v8`` module starts at ``v8.0.0-``.
        """
        major = re.search(r"/v(\d+)$", self.name) or re.search(r"^gopkg\.in/.*\.v(\d+)$", self.name)
        out = {f"{major.group(1) if major else 0}.0.0-"}
        for tag in [*self.tags, self.latest]:
            found = re.match(r"v?(\d+)\.(\d+)\.(\d+)(-[0-9A-Za-z.-]+)?(\+incompatible)?$", tag)
            if not found:
                continue
            a, b, c, pre, _ = found.groups()
            if pre and (dated := COMMIT.search(tag)):
                out.add(tag.removeprefix("v")[: -len(dated.group(0)) + 1])
            elif pre:
                out.add(f"{a}.{b}.{c}{pre}.0.")
            else:
                out.add(f"{a}.{b}.{int(c) + 1}-0.")
        return out


def go_module(name: str, get: Fetch = fetch) -> GoModule | None:
    base = f"{GO_PROXY}/{_go_path(name)}"
    listed, latest = get(f"{base}/@v/list"), get(f"{base}/@latest")
    tags = (listed or b"").decode().split()
    version = json.loads(latest)["Version"] if latest else ""
    return GoModule(name, tags, version) if tags or version else None


def _commit_samples(module: GoModule, entries: list[dict[str, Any]]) -> Iterable[str]:
    """Pseudo-versions the module can have, dense enough to hit any range that allows one:
    twice a year, and just before, at and after each date the ranges name."""
    dates = {
        f"{y}{m}01000000" for y in range(2011, datetime.now(UTC).year + 1) for m in ("01", "07")
    }
    for _, bound in bounds(entries):
        for digits in re.findall(r"\d{8,14}", bound):
            near = int(digits.ljust(14, "0"))
            dates |= {f"{near + d:014d}" for d in (-1, 0, 1, 20000)}
    for prefix in module.commit_prefixes():
        for date in dates:
            for commit in ("0" * 12, "f" * 12):
                yield f"{prefix}{date}-{commit}"


# ----------------------------------------------------------------------- checks


def bounds(entries: list[dict[str, Any]]) -> list[tuple[str, str]]:
    """(event, version) for every bound, leaving out ``introduced: 0``."""
    return [
        (kind, str(version))
        for entry in entries
        for rng in entry.get("ranges") or []
        if rng.get("type") != "GIT"
        for event in rng.get("events") or []
        for kind, version in event.items()
        if kind != "limit" and str(version) != "0"
    ]


def describe(entry: dict[str, Any]) -> list[str]:
    out = []
    if (listed := entry.get("versions")) and not entry.get("ranges"):
        out.append(f"= {listed[0]}" if len(listed) == 1 else f"{len(listed)} listed versions")
    for rng in entry.get("ranges") or []:
        if rng.get("type") == "GIT":
            continue
        low = ""
        for event in rng.get("events") or []:
            if "introduced" in event:
                low = "" if str(event["introduced"]) == "0" else f">= {event['introduced']}"
            elif "fixed" in event:
                out.append(", ".join(filter(None, (low, f"< {event['fixed']}"))))
                low = "done"
            elif "last_affected" in event:
                out.append(", ".join(filter(None, (low, f"<= {event['last_affected']}"))))
                low = "done"
            elif event.get("limit", "*") != "*" and low != "done":
                out.append(", ".join(filter(None, (low, f"< {event['limit']} (no fix named)"))))
                low = "done"
        if low != "done":
            out.append(low or "every version")
    return out


def _go_problems(
    module: GoModule, entries: list[dict[str, Any]], matches: bool, get: Fetch
) -> list[Problem]:
    out = []
    for kind, bound in dict.fromkeys(bounds(entries)):
        found = COMMIT.search(bound)  # first: a commit's hash can be all digits
        if not found and DATE_ONLY.search(bound):
            out.append(
                Problem(
                    "date-without-commit",
                    f"{kind} {bound} is a date with no commit. Go orders it before every real "
                    "version that starts the same way"
                    + ("." if kind == "introduced" else ", so it flags none of them."),
                )
            )
        elif found:
            commit = found.group(2)[:12]
            answer = get(f"{GO_PROXY}/{_go_path(module.name)}/@v/{commit}.info")
            real = json.loads(answer)["Version"].removeprefix("v") if answer else ""
            listed, true = version_key(bound, "Go"), version_key(real, "Go")
            if not real or listed is None or true is None or listed == true:
                continue
            effect = {
                (False, True): "vulnerable versions before it are missed",
                (False, False): "the fixed version is still flagged",
                (True, True): "versions from before the bug are flagged",
                (True, False): "the first vulnerable versions are missed",
            }[(kind == "introduced", listed < true)]
            out.append(
                Problem(
                    "wrong-go-version",
                    f"{kind} {bound}: Go calls commit {commit} {real}, so {effect}.",
                )
            )
    if matches:
        return out
    root = re.sub(r"/v\d+$", "", module.name)
    majors = {int(m.group(1)) for _, b in bounds(entries) if (m := re.match(r"v?(\d+)\.", b))}
    homes = []
    for major in sorted(majors):
        other = root if major < 2 else f"{root}/v{major}"
        if other == module.name:
            continue
        listed_there = get(f"{GO_PROXY}/{_go_path(other)}/@v/list") or b""
        there = [t.removeprefix("v") for t in listed_there.decode().split()]
        moved = [{**e, "package": {"ecosystem": "Go", "name": other}} for e in entries]
        if any(covered(moved, v) for v in there):
            homes.append(other)
    newest = module.latest or max(module.tags, key=lambda t: version_key(t, "Go") or ())
    where = (
        f"The range matches releases of {' and '.join(homes)}."
        if homes
        else f"Go's newest version of this module is {newest}."
    )
    return [
        *out,
        Problem("matches-nothing", f"No version Go can install is in this range. {where}"),
    ]


def _overlaps(
    entries: list[dict[str, Any]], name: str, ecosystem: str, flagged: list[str]
) -> list[Problem]:
    """Versions the advisory flags although it says elsewhere that they are not affected."""
    record = {"affected": entries}
    past_end = [(v, end) for v in flagged if (end := github_end(record, name, v))]
    out = []
    for end in dict.fromkeys(e for _, e in past_end):
        versions = [v for v, e in past_end if e == end]
        out.append(
            Problem(
                "end-lost",
                f"GitHub ends a range at {end}, but its OSV record has no end there, so tools "
                f"that read OSV also flag {len(versions)} later versions, {versions[0]} to "
                f"{versions[-1]}. Naming the last affected version, or a fixed one, closes it.",
            )
        )
    for kind, bound in dict.fromkeys(bounds(entries)):
        if kind != "fixed" or version_key(bound, ecosystem) is None or not covered(entries, bound):
            continue
        if not github_end(record, name, bound):
            out.append(
                Problem(
                    "fix-still-flagged",
                    f"{bound} is named as fixed, but another range of this advisory flags it.",
                )
            )
    return out


def check_package(
    ecosystem: str, name: str, entries: list[dict[str, Any]], get: Fetch = fetch
) -> PackageReport:
    report = PackageReport(ecosystem, name, [text for e in entries for text in describe(e)])
    module = None
    try:
        if ecosystem == "Go":
            if name in ("stdlib", "toolchain"):
                raise Unreadable("Go's own releases are not read")
            module = go_module(name, get)
            versions = module.tags if module else None
        else:
            versions = published(ecosystem, name, get)
        if versions is None:
            where = "proxy.golang.org" if ecosystem == "Go" else ecosystem
            report.problems.append(
                Problem(
                    "no-such-package",
                    f"{where} has no {name}, so nothing installed from there can match.",
                )
            )
            return report
        keyed = []
        for version in versions:
            key = version_key(version.removeprefix("v"), ecosystem)
            if key is not None:
                keyed.append((key, version.removeprefix("v")))
        keyed.sort()
        flagged = [v for _, v in keyed if covered(entries, v)]
        report.published, report.flagged = len(versions), len(flagged)
        report.unordered = len(versions) - len(keyed)
        if flagged:
            report.lowest_flagged, report.highest_flagged = flagged[0], flagged[-1]
            first = version_key(flagged[0], ecosystem) or ()
            report.below = next((v for k, v in reversed(keyed) if k < first), "")
        if module:
            matches = bool(flagged) or any(
                covered(entries, v) for v in _commit_samples(module, entries)
            )
            report.problems += _go_problems(module, entries, matches, get)
        elif keyed and not flagged and not report.unordered:
            report.problems.append(
                Problem(
                    "matches-nothing",
                    f"None of the {len(keyed)} published versions is in this range "
                    f"({keyed[0][1]} to {keyed[-1][1]}).",
                )
            )
        have = {v for _, v in keyed}
        for kind, bound in dict.fromkeys(bounds(entries)):
            if (
                kind != "fixed"
                or not flagged
                or bound in versions
                or COMMIT.search(bound)
                or DATE_ONLY.search(bound)
            ):
                continue
            wanted = version_key(bound, ecosystem)
            if bound in have or any(k == wanted for k, _ in keyed):
                continue
            above = next((v for k, v in keyed if wanted is not None and k > wanted), "")
            report.problems.append(
                Problem(
                    "fix-not-published",
                    f"{bound} is named as fixed, but the registry does not list it "
                    "(never released, or withdrawn)."
                    + (
                        f" The next release is {above}." if above else " There is no later release."
                    ),
                )
            )
        report.problems += _overlaps(entries, name, ecosystem, flagged)
        if keyed:
            report.newest = keyed[-1][1]
            report.newest_flagged = report.newest in flagged
    except Unreadable as err:
        report.unread = str(err)
    except (KeyError, ValueError, TypeError) as err:
        report.unread = f"unexpected answer from the registry: {err!r}"
    return report


def check(record: dict[str, Any], get: Fetch = fetch) -> AdvisoryReport:
    grouped: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for entry in record.get("affected") or []:
        package = entry.get("package") or {}
        ecosystem = str(package.get("ecosystem", "")).split(":")[0]
        if package.get("name"):
            grouped.setdefault((ecosystem, package["name"]), []).append(entry)
    return AdvisoryReport(
        id=str(record.get("id", "")),
        summary=str(record.get("summary", "")),
        packages=[check_package(eco, name, es, get) for (eco, name), es in grouped.items()],
        withdrawn=str(record.get("withdrawn") or "")[:10],
    )


def load(source: str, get: Fetch = fetch) -> dict[str, Any]:
    """An OSV record from a file, or from OSV.dev by ID. Raises ValueError with the reason."""
    path = Path(source)
    if path.is_file():
        try:
            record = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as err:
            raise ValueError(f"{source}: not readable as JSON ({err})") from err
    elif _ID.fullmatch(source) and not source.endswith(".json"):
        try:
            body = get(OSV_VULN + source)
        except Unreadable as err:
            raise ValueError(f"OSV.dev did not answer for {source}: {err}") from err
        if body is None:
            raise ValueError(f"OSV.dev has no record {source}")
        record = json.loads(body)
    else:
        raise ValueError(f"{source}: no such file, and not an advisory ID")
    if not isinstance(record, dict) or not isinstance(record.get("affected", []), list):
        raise ValueError(f"{source}: not an OSV record")
    return record


# ----------------------------------------------------------------------- output


def format_report(report: AdvisoryReport) -> str:
    lines = [f"{report.id} {report.summary}".strip()]
    if report.withdrawn:
        lines.append(f"  Withdrawn on {report.withdrawn}: scanners ignore it.")
    if not report.packages:
        lines.append("  Names no package, so nothing can match it.")
    for p in report.packages:
        lines.append(f"\n  {p.ecosystem} {p.name}: {' or '.join(p.ranges) or 'no range'}")
        if p.unread:
            lines.append(f"    ? not checked: {p.unread}")
            continue
        for problem in p.problems:
            lines.append(f"    ✗ {problem.message}")
        if p.published:
            lines.append(
                f"    Published versions: {p.flagged} affected, {p.unaffected} not affected, "
                f"{p.unknown} unknown."
            )
        if p.flagged:
            span = p.lowest_flagged
            if p.highest_flagged != span:
                span += f" to {p.highest_flagged}"
            lines.append(f"    Affected: {span}.")
            if p.below:
                lines.append(
                    f"    Leaves out {p.below} and older: worth checking that they lack the bug."
                )
        if p.newest:
            state = "flagged" if p.newest_flagged else "not flagged"
            lines.append(f"    The newest version, {p.newest}, is {state}.")
    return "\n".join(lines)
