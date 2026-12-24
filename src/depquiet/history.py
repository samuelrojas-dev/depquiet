"""``depquiet history``: did this project ever depend on a release that is malware?

A hijacked release is on the registry for hours, and by the time its advisory is out the
lockfile has usually moved on. Every scanner then reads today's files and finds nothing, though
the malware ran on each laptop and CI job that installed in between. Git still has the answer:
every version of every lockfile, and of package.json. GitHub's own guide to a compromised
dependency says that its code search covers only the default branch as it is now, and to look at
the older revisions by hand.

This reads them all, asks OSV.dev which of the releases they name are malware, and says when each
one came in, when it left, and where it still is. Nothing is installed or run, and only package
names and versions leave the computer.
"""

from __future__ import annotations

import json
import re
import subprocess
import tempfile
import textwrap
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from depquiet import malware
from depquiet.models import Vulnerability, first_items
from depquiet.parsers import osv
from depquiet.parsers.osv import PackageInfo
from depquiet.scanners import ScanError

_LARGEST = 60_000_000  # bytes of one lockfile
_FILES = 6  # files shown for one release
_NONE = "0" * 40


def _parse_bun_lock(path: Path) -> list[PackageInfo]:
    """bun.lock: ``"axios": ["axios@1.14.1", "", {...}, "sha512-..."]``, one package per line."""
    line = re.compile(r'^\s*"[^"]+": \["((?:@[^/"@]+/)?[^@"]+)@(\d[^"]*)"', re.MULTILINE)
    return [(name, version, "npm") for name, version in line.findall(path.read_text("utf-8"))]


_SECTIONS = ("dependencies", "devDependencies", "optionalDependencies")
_NAMED = re.compile(
    r"^(?:npm:(?P<real>(?:@[^/@]+/)?[^/@]+)@)?[\^~=v]*(?P<version>\d+\.\d+\.\d+[\w.+-]*)$"
)


def _parse_package_json(path: Path) -> list[PackageInfo]:
    """The release each requirement of a package.json starts from (``1.14.1``, ``^1.14.1``).

    Not a lockfile, but a project without one installs from here, and update bots write the
    newest release into it: while axios 1.14.1 was the newest, ``^1.14.1`` installed it.
    """
    found = []
    data = json.loads(path.read_text("utf-8"))
    for section in _SECTIONS:
        for name, wanted in (data.get(section) or {}).items():
            match = _NAMED.match(wanted) if isinstance(wanted, str) else None
            if match:
                found.append((match["real"] or name, match["version"], "npm"))
    return found


_READERS: dict[str, Callable[[Path], list[PackageInfo]]] = {
    **dict(osv._LOCKFILE_PARSERS),
    "npm-shrinkwrap.json": osv._parse_package_lock,
    "bun.lock": _parse_bun_lock,
    "package.json": _parse_package_json,
}
_REQUIREMENTS = re.compile(r"(^|/)([\w.-]*requirements[\w.-]*\.txt|requirements/[\w.-]+\.txt)$")
_ENDINGS = tuple(name.encode() for name in [*_READERS, ".txt"])


_TEST_DATA = re.compile(r"(^|/)([^/]*fixtures?[^/]*|__tests__|__mocks__|test-?data)/")


def _reader(path: str) -> Callable[[Path], list[PackageInfo]] | None:
    if "node_modules/" in path:
        return None  # a package's own lockfile, which no install reads
    found = _READERS.get(path.rsplit("/", 1)[-1])
    return found or (osv._parse_requirements_txt if _REQUIREMENTS.search(path) else None)


@dataclass(frozen=True)
class Commit:
    sha: str
    time: int

    @property
    def when(self) -> str:
        return datetime.fromtimestamp(self.time, UTC).strftime("%Y-%m-%d %H:%M UTC")

    def to_dict(self) -> dict[str, str]:
        return {"commit": self.sha, "time": datetime.fromtimestamp(self.time, UTC).isoformat()}


@dataclass
class Stay:
    """A release that is malware, from the commit that locked it to the one that dropped it."""

    package: str
    version: str
    ecosystem: str
    path: str
    advisory: str
    title: str
    since: Commit
    until: Commit | None = None  # None: it is still there
    # In the history of the branch that was checked out; False: only on another branch, or in
    # commits of a pull request that changed again before it was merged.
    on_branch: bool = True
    # npm's lockfile and package.json say whether a production install leaves it out.
    development: bool | None = None
    # What contradicts the report that it is malware (see ``malware.doubt``).
    doubt: str = ""

    @property
    def lasted(self) -> str:
        if self.until is None:
            return ""
        minutes = max(0, self.until.time - self.since.time) // 60
        for size, unit in ((60 * 24, "day"), (60, "hour"), (1, "minute")):
            if minutes >= size:
                n = minutes // size
                return f"{n} {unit}" if n == 1 else f"{n} {unit}s"
        return "less than a minute"

    def to_dict(self) -> dict[str, Any]:
        return {
            "package": self.package,
            "version": self.version,
            "ecosystem": self.ecosystem,
            "file": self.path,
            "advisory": self.advisory,
            "title": self.title,
            "since": self.since.to_dict(),
            "until": self.until.to_dict() if self.until else None,
            "on_branch": self.on_branch,
            "development": self.development,
            "doubt": self.doubt,
        }


@dataclass
class History:
    """What was read, and the malware in it."""

    stays: list[Stay] = field(default_factory=list)
    files: list[str] = field(default_factory=list)
    versions: int = 0  # versions of those files
    releases: int = 0  # releases they name
    first: Commit | None = None
    last: Commit | None = None
    shallow: bool = False
    unreadable: list[str] = field(default_factory=list)  # "path (commit)"
    # Branches whose lockfiles have malware now: (branch, package, version, path).
    branches: list[tuple[str, str, str, str]] = field(default_factory=list)

    @property
    def malware(self) -> list[Stay]:
        """The stays that nothing contradicts."""
        return [stay for stay in self.stays if not stay.doubt]

    def to_dict(self) -> dict[str, Any]:
        return {
            "malware": [stay.to_dict() for stay in self.stays],
            "branches": [
                {"branch": b, "package": n, "version": v, "file": p} for b, n, v, p in self.branches
            ],
            "files": self.files,
            "versions": self.versions,
            "releases": self.releases,
            "first": self.first.to_dict() if self.first else None,
            "last": self.last.to_dict() if self.last else None,
            "shallow": self.shallow,
            "unreadable": self.unreadable,
        }


class NotARepository(ScanError):
    """``path`` is not in a git repository, or git is not installed."""


class _Git:
    """Git in one repository, from its top folder."""

    def __init__(self, path: Path) -> None:
        self.path = path
        top = self._run("rev-parse", "--show-toplevel")
        if top:
            self.path = Path(top.strip())
        elif (self._run("rev-parse", "--is-bare-repository") or "").strip() != "true":
            raise NotARepository(f"{path.resolve()} is not in a git repository.")

    def _run(self, *args: str) -> str | None:
        try:
            return self.text(*args)
        except (OSError, subprocess.CalledProcessError):
            return None

    def text(self, *args: str) -> str:
        done = subprocess.run(
            ["git", "-c", "core.quotePath=off", "-C", str(self.path), *args],
            capture_output=True,
            check=True,
        )
        return done.stdout.decode("utf-8", errors="replace")

    def changes(self, *which: str) -> list[tuple[Commit, str, str, str]]:
        """(commit, path, old blob, new blob) for each change to a dependency file, oldest first.

        Git lists every changed file and the names are matched here: with sixteen patterns on
        its command line it took three times as long.
        """
        found = []
        commit = Commit("", 0)
        with subprocess.Popen(
            ["git", "-c", "core.quotePath=off", "-C", str(self.path), "log", "--raw",
             "--no-abbrev", "--no-renames", "--format=%x01%H %ct", *which, "--"],
            stdout=subprocess.PIPE,
        ) as log:  # fmt: skip
            assert log.stdout is not None
            for raw in log.stdout:
                if raw.startswith(b"\x01"):
                    sha, time = raw[1:].split()
                    commit = Commit(sha.decode(), int(time))
                elif raw.startswith(b":") and raw.rstrip().endswith(_ENDINGS):
                    meta, _, name = (
                        raw.decode("utf-8", errors="replace").rstrip("\n").partition("\t")
                    )
                    new_mode, old, new = meta.split()[1:4]
                    if _reader(name) and new_mode != "120000":  # a symlink's target is there too
                        found.append((commit, name, old, new))
        if log.returncode:
            raise ScanError("git could not read this repository's history.")
        found.reverse()
        return found

    def blobs(self, oids: Iterable[str]) -> Iterator[tuple[str, bytes]]:
        """The contents of each blob, one at a time."""
        wanted = list(oids)
        self._fetch(wanted)
        with tempfile.TemporaryFile() as names:
            names.write("".join(f"{oid}\n" for oid in wanted).encode())
            names.seek(0)
            with subprocess.Popen(
                ["git", "-C", str(self.path), "cat-file", "--batch"],
                stdin=names,
                stdout=subprocess.PIPE,
            ) as reader:
                assert reader.stdout is not None
                for oid in wanted:
                    header = reader.stdout.readline().split()
                    if len(header) != 3:  # "<oid> missing"
                        continue
                    size = int(header[2])
                    data = reader.stdout.read(size)
                    reader.stdout.read(1)
                    if size <= _LARGEST:
                        yield oid, data

    def _fetch(self, oids: list[str]) -> None:
        """In a partial clone, get the missing blobs together: git asks for them one by one."""
        remote = (self._run("config", "--get-regexp", r"^remote\..*\.promisor$") or "").split()
        if not remote:
            return
        name = remote[0].removeprefix("remote.").removesuffix(".promisor")
        for start in range(0, len(oids), 500):
            self._run(
                "-c", "fetch.negotiationAlgorithm=noop", "fetch", "-q", "--no-tags",
                "--no-write-fetch-head", "--filter=blob:none", name, *oids[start : start + 500],
            )  # fmt: skip


def _known_malware(packages: Iterable[PackageInfo]) -> dict[PackageInfo, Vulnerability]:
    """The releases among ``packages`` that OSV.dev has as malware.

    Asked in two steps, because a long history names tens of thousands of releases of a few
    thousand packages: which packages ever had a malicious release, then which releases.
    """
    everything = list(packages)
    names = list(dict.fromkeys((name, "", ecosystem) for name, _, ecosystem in everything))
    suspects = {
        (name, ecosystem)
        for (name, _, ecosystem), ids in zip(names, osv.osv_ids(names), strict=True)
        if any(i.startswith(malware.PREFIX) for i in ids)
    }
    asked = [p for p in everything if (p[0], p[2]) in suspects]
    found: dict[PackageInfo, Vulnerability] = {}
    for start in range(0, len(asked), 1000):
        batch = asked[start : start + 1000]
        answers = osv.query_osv_batch(batch, prefix=malware.PREFIX)["results"]
        for package, answer in zip(batch, answers, strict=True):
            alerts = osv.parse_osv_response({"results": [answer]}, [package])
            if alerts:
                found[package] = alerts[0]
    malware.question(found.values())
    return found


def _development(path: str, data: bytes, package: PackageInfo) -> bool | None:
    """Whether the file has the release for development only; None where it does not say."""
    name, version = package[:2]
    marks: list[bool] = []
    try:
        if path.endswith(("package-lock.json", "npm-shrinkwrap.json")):
            for key, info in (json.loads(data).get("packages") or {}).items():
                real = info.get("name") or key.rsplit("node_modules/", 1)[-1]
                if "node_modules/" in key and (real, info.get("version")) == (name, version):
                    marks.append(bool(info.get("dev") or info.get("devOptional")))
        elif path.endswith("package.json"):
            manifest = json.loads(data)
            for section in _SECTIONS:
                wanted = (manifest.get(section) or {}).get(name)
                if isinstance(wanted, str) and version in wanted:
                    marks.append(section == "devDependencies")
    except (ValueError, AttributeError):
        return None
    return all(marks) if marks else None


def read(path: Path, *, since: str = "", everywhere: bool = True) -> History:
    """Read the lockfiles of ``path``'s git history.

    ``since`` is any date git understands; ``everywhere`` also reads the other branches and
    tags, not only the one checked out. Raises ScanError when git or OSV.dev cannot answer.
    """
    git = _Git(path)
    report = History(
        shallow=(git._run("rev-parse", "--is-shallow-repository") or "").strip() == "true"
    )
    when = [f"--since={since}"] if since else []
    if git._run("rev-parse", "--verify", "-q", "HEAD") is None:
        return report  # no commit yet
    # The branch: each merge as one step, so a pull request counts when it is merged.
    branch = git.changes("--first-parent", "-m", *when, "HEAD")
    if since:
        # What the lockfiles were when the period began is part of it.
        branch = _before(git, branch, since) + branch
    others = git.changes("--all", *when) if everywhere else []

    paths: dict[str, str] = {}  # blob -> a path it had
    commits: dict[str, Commit] = {}
    for commit, name, _, new in [*branch, *others]:
        if new != _NONE:
            paths.setdefault(new, name)
            commits.setdefault(new, commit)
    report.files = sorted({name for _, name, _, _ in [*branch, *others]})
    times = sorted({c for c, *_ in [*branch, *others]}, key=lambda c: c.time)
    report.first, report.last = (times[0], times[-1]) if times else (None, None)

    held: dict[str, set[int]] = {}  # blob -> its releases, as numbers
    numbers: dict[PackageInfo, int] = {}
    manifests: list[str] = []
    own: set[str] = set()  # the packages this repository is the source of
    with tempfile.TemporaryDirectory(prefix="depquiet-history-") as tmp:
        for oid, data in git.blobs(paths):
            name = paths[oid]
            reader = _reader(name)
            copy = Path(tmp) / name.rsplit("/", 1)[-1]
            copy.write_bytes(data)
            try:
                packages = reader(copy) if reader else []
            except (ValueError, KeyError, IndexError, TypeError, AttributeError):
                report.unreadable.append(f"{name} ({commits[oid].sha[:7]})")
                continue
            held[oid] = {numbers.setdefault(package, len(numbers)) for package in packages}
            if name.endswith("package.json"):
                manifests.append(oid)
                own.add(str(json.loads(data).get("name")))
    # A package.json that asks for one of them gets the workspace, not what npm has under that
    # name: Strapi's own ``vitest-config`` is not the malware somebody published as that.
    local = {number for (name, _, _), number in numbers.items() if name in own}
    for oid in manifests:
        held[oid] -= local
    report.versions, report.releases = len(held), len(numbers)

    known = _known_malware(numbers)
    bad = {numbers[package]: (package, alert) for package, alert in known.items()}
    if not bad:
        return report
    guilty = {oid: found for oid, held_ in held.items() if (found := held_ & bad.keys())}

    def stay(number: int, name: str, commit: Commit, **more: Any) -> Stay:
        (package, version, ecosystem), alert = bad[number]
        doubt = alert.malware_doubt
        return Stay(
            package, version, ecosystem, name, alert.cve, alert.title, commit, doubt=doubt, **more
        )

    open_: dict[tuple[str, int], Stay] = {}
    for commit, name, _, new in branch:
        now = guilty.get(new, set())
        for key in [k for k in open_ if k[0] == name and k[1] not in now]:
            open_.pop(key).until = commit
        for number in sorted(now):
            if (name, number) not in open_:
                open_[(name, number)] = stay(number, name, commit)
                report.stays.append(open_[(name, number)])
    seen = {(s.path, s.package, s.version) for s in report.stays}
    elsewhere: dict[tuple[str, int], Stay] = {}
    for commit, name, old, new in others:
        for number in guilty.get(new, set()) - guilty.get(old, set()):
            package = bad[number][0]
            if (name, package[0], package[1]) not in seen and (name, number) not in elsewhere:
                elsewhere[(name, number)] = stay(number, name, commit, on_branch=False)
        for number in guilty.get(old, set()) - guilty.get(new, set()):
            if (name, number) in elsewhere:
                elsewhere[(name, number)].until = commit
    report.stays += elsewhere.values()
    report.stays.sort(key=lambda s: (s.since.time, s.path, s.package))

    texts = dict(git.blobs(guilty))
    by_release: dict[tuple[str, PackageInfo], str] = {}
    for oid, found in guilty.items():
        for number in found:
            by_release[(paths[oid], bad[number][0])] = oid
    for one in report.stays:
        release = (one.package, one.version, one.ecosystem)
        text = texts.get(by_release.get((one.path, release), ""))
        if text:
            one.development = _development(one.path, text, release)
            hosts = malware.registries(one.path.rsplit("/", 1)[-1], text.decode("utf-8", "replace"))
            one.doubt = one.doubt or malware.private(known[release], hosts)
        if not one.doubt and _TEST_DATA.search(one.path) and _made_up(known[release], one):
            one.doubt = (
                f"Every public release of {one.package} is malware, but this file is the data of a "
                "test, which probably made the name up."
            )
    if everywhere:
        sure = {(s.package, s.version) for s in report.malware}
        report.branches = [
            row
            for row in _branches(git, {s.path for s in report.malware}, guilty, bad)
            if row[1:3] in sure
        ]
    return report


def _made_up(alert: Vulnerability, stay: Stay) -> bool:
    return alert.every_release or malware.only_malware(stay.package, stay.ecosystem)


def _before(
    git: _Git, branch: list[tuple[Commit, str, str, str]], since: str
) -> list[tuple[Commit, str, str, str]]:
    """The lockfiles as they were at ``since``, as if that commit had added them."""
    start = (
        git._run("rev-list", "-1", "--first-parent", f"--before={since}", "HEAD") or ""
    ).strip()
    if not start:
        return []
    time = int(git.text("show", "-s", "--format=%ct", start).strip())
    found = []
    for line in git.text("ls-tree", "-r", "--full-tree", start).splitlines():
        meta, _, name = line.partition("\t")
        mode, _, oid = meta.split()
        if mode != "120000" and _reader(name):
            found.append((Commit(start, time), name, _NONE, oid))
    return found


def _branches(
    git: _Git, names: set[str], guilty: dict[str, set[int]], bad: dict[int, Any]
) -> list[tuple[str, str, str, str]]:
    """The branches whose lockfiles name malware now, without the one checked out."""
    refs = git.text(
        "for-each-ref", "--format=%(refname) %(objectname)", "refs/heads", "refs/remotes"
    )
    head = git.text("rev-parse", "HEAD").strip()
    found = []
    for line in refs.splitlines():
        ref, sha = line.split()
        if sha == head or ref.endswith("/HEAD"):
            continue
        listed = git._run("ls-tree", "--full-tree", sha, "--", *sorted(names)) or ""
        for entry in listed.splitlines():
            meta, _, name = entry.partition("\t")
            for number in sorted(guilty.get(meta.split()[2], set())):
                package, version, _ = bad[number][0]
                short = re.sub(r"^refs/(heads|remotes)/", "", ref)
                found.append((short, package, version, name))
    return found


ADVICE = (
    "Named in a file is not the same as installed. Look for installs between those dates: CI runs, "
    "deployments, laptops. Treat each computer that ran one as compromised, and change the "
    "passwords and tokens it could read."
)
LIMITS = (
    "This reads what git has: an install without a lockfile, or malware nobody has reported, "
    "leaves no trace here."
)


def _n(count: int, noun: str, plural: str = "") -> str:
    return f"{count:,} {noun if count == 1 else plural or noun + 's'}"


def lines(report: History) -> list[str]:
    """The report for a terminal."""
    out = []
    read_ = f"{_n(report.versions, 'version')} of {_n(len(report.files), 'file')}"
    if report.first and report.last:
        read_ += f", {report.first.when[:10]} to {report.last.when[:10]}"
    out += ["", f"depquiet history — {read_}", ""]
    on_branch = [s for s in report.malware if s.on_branch]
    for heading, stays in (
        ("MALWARE was in your dependency files", on_branch),
        (
            "On other branches, or in commits a pull request changed before it was merged",
            [s for s in report.malware if not s.on_branch],
        ),
    ):
        if not stays:
            continue
        out.append(f"🦠 {heading}: {_n(len(_by_release(stays)), 'release')}")
        for rows in _by_release(stays).values():
            out += _stay_lines(rows)
        out.append("")
    if report.branches:
        now = first_items([f"{b} ({p} {v})" for b, p, v, _ in report.branches], 6)
        out += [f"   Branches that still have it: {now}", ""]
    if report.malware:
        out += [f"   {ADVICE}", ""]
    doubted = _by_release([s for s in report.stays if s.doubt])
    if doubted:
        out.append(f"⚠️  Reported as malware, but maybe not: {_n(len(doubted), 'release')}")
        for rows in doubted.values():
            out += _stay_lines(rows)
            out += textwrap.wrap(
                rows[0].doubt, 95, initial_indent="     ", subsequent_indent="     "
            )
        out.append("")
    if report.versions and not report.malware:
        rest = "None of the other" if doubted else "None of the"
        named = _n(report.releases - len(doubted), "release")
        out += [f"✅ {rest} {named} they ever named is known malware.", f"   {LIMITS}", ""]
    if not report.versions:
        out += ["⚠️  No lockfile or package.json in this repository's history.", ""]
    if report.shallow:
        out += [
            "⚠️  This clone is shallow: git has only its latest commits. "
            "Run `git fetch --unshallow` and try again.",
            "",
        ]
    if report.unreadable:
        out += [
            f"⚠️  Could not read {_n(len(report.unreadable), 'version')}: "
            f"{first_items(report.unreadable, 3)}.",
            "",
        ]
    return out


def _stay_lines(rows: list[Stay]) -> list[str]:
    """One release and each of its stays."""
    first = rows[0]
    kind = first.ecosystem + (", development" if all(s.development for s in rows) else "")
    out = [
        f"   • {first.package} {first.version} ({kind})  {first.advisory}",
        f"     {first.title}",
    ]
    for s in rows[:_FILES]:
        start = f"{s.since.when} ({s.since.sha[:7]})"
        if s.until:
            out.append(
                f"     {s.path}: {s.lasted}, from {start} to {s.until.when} ({s.until.sha[:7]})"
            )
        else:
            still = "still there" if s.on_branch else "never removed there"
            out.append(f"     {s.path}: since {start}, {still}")
    if len(rows) > _FILES:
        out.append(f"     and {len(rows) - _FILES} more (--json has them all)")
    return out


def _by_release(stays: list[Stay]) -> dict[tuple[str, str], list[Stay]]:
    found: dict[tuple[str, str], list[Stay]] = {}
    for s in stays:
        found.setdefault((s.package, s.version), []).append(s)
    return found
