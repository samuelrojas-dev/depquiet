"""Locked packages that are not a release from a registry.

An advisory names the releases of a package on PyPI, npm or another registry. A lockfile can
also take a package from git, a URL, a file or a folder. When it gives that package's version
number, the number is compared, as npm audit, uv audit and osv-scanner do. When there is no
number to compare (a branch in ``composer.lock``, a fork in ``go.mod``, a commit in
``requirements.txt``), its code is compared with the fix (``forkcheck``), and what that does not
settle is reported as not checked, with the advisories to read.

The project's own code is not listed: workspace members, ``link:`` and ``-e .`` entries.
The rules, and what other scanners say: docs/not-checked.md.
"""

from __future__ import annotations

import json
import re
import tomllib
import urllib.parse
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import TYPE_CHECKING, Any

from depquiet import bunlock
from depquiet.models import (
    CheckedInCode,
    FixReading,
    NotChecked,
    Severity,
    Vulnerability,
    same_registry,
    strip_control,
)

if TYPE_CHECKING:
    from depquiet.rangecheck_locks import LockSources

PackageInfo = tuple[str, str, str]  # (name, version, ecosystem), as in parsers.osv
Record = dict[str, Any]  # an advisory, as OSV.dev gives it

_NUMBER = re.compile(r"v?(\d+(?:\.\d+)+(?:[.+-]?[A-Za-z0-9])*)$")
_COMMIT = re.compile(r"[0-9a-f]{7,64}$")


@dataclass(frozen=True)
class Elsewhere:
    """One locked package that does not come from a registry."""

    package: str
    ecosystem: str  # "" when the file does not even give the package's name
    lockfile: str
    source: str  # in words: "git, github.com/pallets/jinja at d9de4bb215fd"
    version: str = ""  # its version number, when an advisory can be compared with it
    # Without that number, what tells which advisories to read:
    branch: str = ""  # composer.lock: "dev-main"
    line: str = ""  # the releases that branch leads to: "6.4", when the lockfile says
    fork: str = ""  # go.mod: the module that is built instead, or "." for a folder
    built: str = ""  # go.mod: the version of that fork
    near: str = ""  # go.mod: the release the fork is named after, or stands in for
    when: str = ""  # the day of the locked commit
    moving: bool = False  # a git address without a commit: the newest one gets installed

    def __post_init__(self) -> None:
        # Reports print these texts, and a lockfile can hold anything.
        for name, text in list(vars(self).items()):
            if isinstance(text, str):
                object.__setattr__(self, name, strip_control(" ".join(text.split())))

    @property
    def comparable(self) -> bool:
        """Whether it has the name and the version number that an advisory gives."""
        return bool(self.ecosystem and self.version)

    @property
    def repository(self) -> str:
        """``github.com/pallets/jinja``, for what comes from git."""
        found = re.match(r"git, (\S+)", self.source)
        return found[1].lower() if found else ""


# --------------------------------------------------------------------------- addresses

_SHORT = {"github": "github.com", "gitlab": "gitlab.com", "bitbucket": "bitbucket.org"}


def place(url: str) -> str:
    """``github.com/pallets/jinja`` for each way to write it: without the scheme, ``.git``, or
    the user and password that an address can hold."""
    url = url.strip().removeprefix("git+")
    if short := re.match(r"(github|gitlab|bitbucket):(?!//)", url):
        url = f"https://{_SHORT[short[1]]}/{url[short.end() :]}"
    url = re.sub(r"^(?:ssh://)?git@([^/:]+)[:/]", r"https://\1/", url)
    parts = urllib.parse.urlsplit(url if "://" in url else f"https://{url}")
    path = parts.path.rstrip("/").removesuffix(".git")
    if parts.hostname == "codeload.github.com":  # /owner/repo/tar.gz/COMMIT
        return "github.com" + "/".join(path.split("/")[:3])
    return f"{parts.hostname or ''}{path}"


def _git(url: str, ref: str = "") -> str:
    ref = ref[:12] if _COMMIT.match(ref) else ref
    return f"git, {place(url)}" + (f" at {ref}" if ref else "")


def _number(ref: str) -> str:
    """``3.1.3`` for the tags ``3.1.3`` and ``v3.1.3``; nothing for a branch or a commit."""
    found = _NUMBER.match(ref)
    return found[1] if found else ""


# ------------------------------------------------------------------- one lockfile each


def _uv(text: str) -> Iterable[Elsewhere]:
    data = tomllib.loads(text)
    own = set((data.get("manifest") or {}).get("members") or [])
    for pkg in data.get("package") or []:
        source = pkg.get("source") or {}
        folder = source.get("editable") or source.get("directory")
        if pkg["name"] in own or "virtual" in source or folder == ".":
            continue
        if "git" in source:
            url, _, commit = source["git"].partition("#")
            where = _git(url.partition("?")[0], commit)
        elif folder:
            if not pkg.get("version"):
                continue  # what the project itself gives a number when it is released
            where = f"the folder {folder}"
        elif "path" in source:
            where = f"the file {source['path']}"
        else:
            continue
        yield Elsewhere(pkg["name"], "PyPI", "uv.lock", where, str(pkg.get("version") or ""))


def _poetry(text: str) -> Iterable[Elsewhere]:
    for pkg in tomllib.loads(text).get("package") or []:
        source = pkg.get("source") or {}
        kind, url = source.get("type"), str(source.get("url") or "")
        if kind == "git":
            ref = source.get("resolved_reference") or source.get("reference") or ""
            where = _git(url, str(ref))
        elif kind == "url":
            where = place(url)
        elif kind in ("file", "directory"):
            where = f"the {'file' if kind == 'file' else 'folder'} {url}"
        else:
            continue
        yield Elsewhere(pkg["name"], "PyPI", "poetry.lock", where, str(pkg.get("version") or ""))


def _pipfile(text: str) -> Iterable[Elsewhere]:
    data = json.loads(text)
    for section in ("default", "develop"):
        for name, info in (data.get(section) or {}).items():
            file = str(info.get("file") or info.get("path") or "")
            archive = _ARCHIVE.match(urllib.parse.unquote(file.rsplit("/", 1)[-1]))
            if info.get("git"):
                ref = str(info.get("ref") or "")
                where, version, moving = _git(info["git"], ref), _number(ref), not ref
            elif re.match(r"https?:", file) or archive:
                where = place(file) if "://" in file else f"the file {file}"
                version, moving = archive["version"] if archive else "", False
            else:
                continue
            yield Elsewhere(name.lower(), "PyPI", "Pipfile.lock", where, version, moving=moving)


def _npm(text: str) -> Iterable[Elsewhere]:
    for key, info in (json.loads(text).get("packages") or {}).items():
        resolved, version = str(info.get("resolved") or ""), info.get("version")
        if "node_modules/" not in key or info.get("link") or not version:
            continue
        if resolved.startswith(("git", "ssh:")):
            url, _, commit = resolved.partition("#")
            where = _git(url, commit)
        elif resolved.startswith("file:"):
            where = f"the file {resolved.removeprefix('file:')}"
        else:
            continue
        name = info.get("name") or key.rsplit("node_modules/", 1)[1]
        yield Elsewhere(name, "npm", "package-lock.json", where, version)


_YARN_NAME = re.compile(r'"?((?:@[^/@\s"]+/)?[^@\s"]+)@(.*)')


def yarn_source(spec: str, resolved: str) -> str:
    """Where a yarn.lock entry comes from, when that is not a registry; "" when it is one.

    ``spec`` is what follows the name in its header, and ``resolved`` the address Yarn 1 writes
    in ``resolved`` or Berry in ``resolution``.
    """
    commit = re.search(r"(?:#(?:commit=)?|/tar\.gz/)([0-9a-f]{7,64})$", resolved)
    if commit and re.match(r"git|https://codeload\.|https?://[^#]*\.git#", resolved):
        return _git(resolved[: commit.start()], commit[1])
    if re.match(r"https?:", spec):
        return place(resolved.partition("#")[0])
    if spec.startswith("file:") and re.search(r"\.(?:tgz|tar\.gz)\b", spec):
        return f"the file {spec.removeprefix('file:').partition('#')[0]}"
    return ""


def _yarn(text: str) -> Iterable[Elsewhere]:
    for block in re.split(r"\n(?=\S)", text):
        head, _, body = block.partition("\n")
        named = _YARN_NAME.match(head.rstrip(":").strip("\"'").split(", ")[0].strip("\"'"))
        version = re.search(r'^  version:? "?([^"\s]+)', body, re.MULTILINE)
        found = re.search(r'^  resol(?:ved|ution):? "?([^"\n]+)', body, re.MULTILINE)
        if named and version and found and version[1] != "0.0.0-use.local":
            where = yarn_source(named[2], found[1].removeprefix(f"{named[1]}@"))
            if where:
                yield Elsewhere(named[1], "npm", "yarn.lock", where, version[1])


def _bun(text: str) -> Iterable[Elsewhere]:
    for entry in bunlock.parse(text).entries:
        url, _, commit = entry.source.partition("#")
        archive = re.search(r"-v?(\d+\.\d+\.\d+[\w.+-]*?)\.(?:tgz|tar\.gz)$", url)
        if re.match(r"git|ssh:", url):
            where = _git(url, commit)
        elif re.match(r"https?:", url):
            where = place(url)
        elif archive or url.endswith((".tgz", ".tar.gz")):
            where = f"the file {url.removeprefix('file:')}"
        else:
            continue  # a release, a workspace or a folder of the project
        yield Elsewhere(entry.name, "npm", "bun.lock", where, archive[1] if archive else "")


def _pnpm(text: str) -> Iterable[Elsewhere]:
    inside = False
    for block in re.split(r"\n(?=(?: {2})?\S)", text):
        head, _, body = block.partition("\n")
        if not head.startswith(" "):
            inside = head.startswith("packages:")
            continue
        # pnpm writes a version only for what is not a registry's release.
        version = re.search(r"^ {4}version: '?([^'\s]+)", body, re.MULTILINE)
        if not inside or not version:
            continue
        key = head.strip().rstrip(":").strip("'\"").split("(", 1)[0]
        name = re.search(r"^ {4}name: '?([^'\s]+)", body, re.MULTILINE)
        real = name[1] if name else key[: key.find("@", 1)]
        url = key.removeprefix(f"{real}@")
        commit = re.search(r"[#/]([0-9a-f]{40})$", url)
        if commit:
            # ``https://codeload.github.com/owner/repo/tar.gz/COMMIT``, ``git+ssh://...#COMMIT``
            # or, in older lockfiles, ``github.com/owner/repo/COMMIT``.
            where = _git(url[: commit.start()].removesuffix("/tar.gz"), commit[1])
        elif url.startswith("file:"):
            where = f"the file {url.removeprefix('file:')}"
        else:
            where = place(url)
        yield Elsewhere(real, "npm", "pnpm-lock.yaml", where, version[1])


def _gemfile(text: str) -> Iterable[Elsewhere]:
    section = remote = commit = ""
    for line in text.splitlines():
        spec = re.match(r"^ {4}([A-Za-z0-9_.-]+) \(([^)\s]+)\)$", line)
        if line and not line.startswith(" "):
            section, remote, commit = line.strip(), "", ""
        elif line.startswith("  remote: "):
            remote = line.split(": ", 1)[1].strip()
        elif line.startswith("  revision: "):
            commit = line.split(": ", 1)[1].strip()
        elif spec and (section == "GIT" or (section == "PATH" and remote != ".")):
            where = _git(remote, commit) if section == "GIT" else f"the folder {remote}"
            version = spec[2].split("-", 1)[0]  # without the platform
            yield Elsewhere(spec[1], "RubyGems", "Gemfile.lock", where, version)


def _cargo(text: str) -> Iterable[Elsewhere]:
    for pkg in tomllib.loads(text).get("package") or []:
        source = str(pkg.get("source") or "")
        if source.startswith("git+"):
            url, _, commit = source.partition("#")
            where = _git(url.partition("?")[0], commit)
            yield Elsewhere(pkg["name"], "crates.io", "Cargo.lock", where, str(pkg["version"]))


_LINE = re.compile(r"v?(\d+(?:\.\d+)*)(?:\.x)?-dev$")  # "6.4.x-dev" and "2.x-dev"


def _composer(text: str) -> Iterable[Elsewhere]:
    """The packages locked at a branch. ``dev-main`` is no release, and neither is ``2.x-dev``."""
    data = json.loads(text)
    for pkg in [*(data.get("packages") or []), *(data.get("packages-dev") or [])]:
        branch, dist = str(pkg.get("version") or ""), pkg.get("dist") or {}
        if not branch.startswith("dev-") and not branch.endswith("-dev"):
            continue
        if dist.get("type") == "path":
            continue  # a folder of the project: its own code
        source = pkg.get("source") or dist
        aliases = (pkg.get("extra") or {}).get("branch-alias") or {}
        line = _LINE.match(branch) or _LINE.match(str(aliases.get(branch) or ""))
        yield Elsewhere(
            pkg["name"],
            "Packagist",
            "composer.lock",
            _git(str(source.get("url") or ""), str(source.get("reference") or "")),
            branch=branch,
            line=line[1] if line else "",
            when=str(pkg.get("time") or "")[:10],
        )


def _go_mod(text: str) -> Iterable[Elsewhere]:
    """The modules that ``go.mod`` replaces with a fork or a folder.

    A fork's tag starts with the release it was made from (``v9.6.1-teleport.1``). One without
    tags has a date instead, and then the release that ``go.mod`` requires is the nearest.
    """
    from depquiet.parsers.osv import go_mod_replaced

    for module, required, target, version in go_mod_replaced(text):
        folder = target.startswith((".", "/"))
        commit = re.search(r"[-.](\d{4})(\d\d)(\d\d)\d{6}-[0-9a-f]{12}", version)
        named = None if commit else re.match(r"v(\d+\.\d+\.\d+)", version)
        yield Elsewhere(
            module,
            "Go",
            "go.mod",
            f"the folder {target}" if folder else f"the fork {target} {version}".rstrip(),
            fork="." if folder else target,
            built=version,
            near=named[1] if named else required.removeprefix("v"),
            when="-".join(commit.groups()) if commit else "",
        )


_ARCHIVE = re.compile(
    r"(?:(?P<name>[A-Za-z0-9][\w.]*(?:-[A-Za-z][\w.]*)*)-)?v?(?P<version>\d+\.[\w.!+]*?)"
    r"(?:-[^/]*\.whl|\.tar\.\w+|\.tgz|\.zip)$"
)


def _requirement(line: str, lockfile: str) -> Elsewhere | None:
    """A line of a requirements file that gives an address instead of a release."""
    line = re.sub(r"^(?:-e|--editable)[= ]\s*", "", line)
    named = re.match(r"([A-Za-z0-9][\w.-]*)\s*(?:\[[^\]]*\])?\s*@\s*(\S+)", line)
    url = (named[2] if named else line.split()[0] if "://" in line else "").rstrip(";")
    if "://" not in url or url.startswith("file:"):
        return None
    address, _, fragment = url.partition("#")
    egg = re.search(r"(?:^|&)egg=([A-Za-z0-9][\w.-]*)", fragment)
    name, ref = (named or egg or ["", ""])[1], ""
    if address.startswith("git+"):
        # ``git+https://user:password@host/owner/repo@v1.2.3``: only the last @ is a version.
        parts = urllib.parse.urlsplit(address.removeprefix("git+"))
        path, _, ref = parts.path.partition("@")
        address = f"https://{parts.hostname}{path}"
        where, version = _git(address, ref), _number(ref)
        moving = not version and not _COMMIT.match(ref)
    else:
        archive = _ARCHIVE.match(urllib.parse.unquote(address.rsplit("/", 1)[-1]))
        name = name or (archive["name"] if archive else "") or ""
        where, version, moving = place(address), archive["version"] if archive else "", False
    if not name:
        return Elsewhere(place(address), "", lockfile, where, version, moving=moving)
    return Elsewhere(same(name), "PyPI", lockfile, where, version, moving=moving)


def same(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


_READERS: dict[str, Callable[[str], Iterable[Elsewhere]]] = {
    "uv.lock": _uv,
    "poetry.lock": _poetry,
    "Pipfile.lock": _pipfile,
    "package-lock.json": _npm,
    "yarn.lock": _yarn,
    "pnpm-lock.yaml": _pnpm,
    "bun.lock": _bun,
    "Gemfile.lock": _gemfile,
    "Cargo.lock": _cargo,
    "composer.lock": _composer,
    "go.sum": _go_mod,  # the versions come from the go.mod beside it
}


def read(
    project: Path, only: Iterable[str] | None = None, unreadable: list[str] | None = None
) -> list[Elsewhere]:
    """The packages from elsewhere in the project's lockfiles, or in those named in ``only``.

    The name of a lockfile that cannot be read is appended to ``unreadable``.
    """
    from depquiet.scanners import requirement_lines

    wanted = {*_READERS, "requirements.txt"} if only is None else set(only)
    found: dict[Elsewhere, None] = {}
    for name, parse in _READERS.items():
        path = project / ("go.mod" if name == "go.sum" else name)
        if name in wanted and path.is_file():
            try:
                found |= dict.fromkeys(parse(path.read_text(encoding="utf-8")))
            except (ValueError, KeyError, IndexError, TypeError, AttributeError, OSError):
                if unreadable is not None:
                    unreadable.append(path.name)
    if "requirements.txt" in wanted:
        for name, line in requirement_lines(project):
            if one := _requirement(line, name):
                found[one] = None
    return list(found)


def name_them(
    found: Iterable[Elsewhere],
    audited: Iterable[tuple[str, str]] = (),
    get: Callable[[str], Any] | None = None,
    *,
    offline: bool = False,
) -> list[Elsewhere]:
    """The same packages, and the name of the ones that a requirements file gives as an address
    only. ``git+https://github.com/huggingface/peft`` is PyPI's ``peft`` when the audit has a
    package of that name, or when PyPI says that ``peft`` comes from that repository."""
    out = []
    for one in found:
        name = same(one.repository.rpartition("/")[2])
        if name and not one.ecosystem:
            home = "" if offline else _home(one.repository)
            if ("PyPI", name) in audited or (home and home in _homes(name, "PyPI", get)):
                one = replace(one, package=name, ecosystem="PyPI")
        out.append(one)
    return list(dict.fromkeys(out))


def is_fork(one: Elsewhere, get: Callable[[str], Any] | None = None) -> bool:
    """Whether the package comes from another repository than the one its registry names.

    A fork is often made to have a fix sooner, and keeps the version number it started from. When
    the registry names no repository, or does not answer, it is not called a fork.
    """
    homes = _homes(one.package, one.ecosystem, get) if one.repository else set()
    return bool(homes) and _home(one.repository) not in homes


def _homes(package: str, ecosystem: str, get: Callable[[str], Any] | None) -> set[str]:
    """The repositories that a registry names for a package, as ``_home`` writes them."""
    from depquiet.rangecheck_locks import LockSources

    url = {
        "npm": f"https://registry.npmjs.org/{package.replace('/', '%2f')}/latest",
        "PyPI": f"https://pypi.org/pypi/{package}/json",
        "RubyGems": f"https://rubygems.org/api/v1/gems/{package}.json",
        "crates.io": f"https://crates.io/api/v1/crates/{package}",
    }.get(ecosystem)
    about = (get or LockSources().get_json)(url) if url else None
    inside = {"PyPI": "info", "crates.io": "crate"}.get(ecosystem)
    if inside and isinstance(about, dict):
        about = about.get(inside)
    if not isinstance(about, dict):
        return set()
    repository = about.get("repository")
    named = [
        repository.get("url") if isinstance(repository, dict) else repository,
        about.get("source_code_uri"),
        about.get("homepage_uri"),
        about.get("home_page"),
        *(about.get("project_urls") or {}).values(),
    ]
    return {_home(str(url)) for url in named if url} - {""}


def _home(url: str) -> str:
    """``github.com/owner/repo`` of an address in it, for the hosts that have such addresses."""
    parts = place(url).lower().split("/")
    known = parts[0] in (*_SHORT.values(), "codeberg.org") and len(parts) > 2
    return "/".join(parts[:3]).removesuffix(".git") if known else ""


def numbered(found: Iterable[Elsewhere]) -> list[PackageInfo]:
    """The ones with a version number that an advisory can be compared with."""
    return list(dict.fromkeys((e.package, e.version, e.ecosystem) for e in found if e.comparable))


# ------------------------------------------------------- what has no number to compare


@dataclass
class Unnumbered:
    """What is known about the packages that have no version number to compare."""

    alerts: list[Vulnerability] = field(default_factory=list)  # their code lacks the fix
    clear: list[CheckedInCode] = field(default_factory=list)  # their code does not have the bug
    not_checked: list[NotChecked] = field(default_factory=list)  # nobody knows, worst first


# What the code says of each package and advisory, by the advisory's id: ``forkread.read_code``.
Reader = Callable[[list[tuple[Elsewhere, Record]]], dict[tuple[Elsewhere, str], FixReading]]


def unnumbered(
    found: Iterable[Elsewhere],
    reported: Iterable[str] = (),
    *,
    offline: bool = False,
    read_code: Reader = lambda _: {},
) -> Unnumbered:
    """The packages without a version number that may lack the fix of an advisory.

    One that no advisory names is left out: there is nothing to miss. So are the advisories in
    ``reported``, which have an alert already. Raises ScanError when OSV.dev cannot be asked.
    """
    from depquiet.parsers.osv import osv_ids, osv_records
    from depquiet.rangecheck_locks import LockSources

    left = list(dict.fromkeys(e for e in found if not e.comparable))
    named = [e for e in left if e.ecosystem]
    nameless = "The file does not give its name, so no advisory could be looked up."
    out = Unnumbered(not_checked=[_not_checked(e, nameless) for e in left if not e.ecosystem])
    if offline:
        why = "Whether an advisory names it was not looked up (--offline)."
        out.not_checked = [_not_checked(e, why) for e in named] + out.not_checked
        return out
    ids = osv_ids([(e.package, "", e.ecosystem) for e in named]) if named else []
    asked = [e for e, some in zip(named, ids, strict=True) if any(map(_ordinary, some))]
    registry, known = LockSources(), set(reported)
    may_lack: list[tuple[Elsewhere, list[Record], bool]] = []
    for e in asked:
        records = [r for r in osv_records(e.package, e.ecosystem) if _ordinary(str(r.get("id")))]
        about = [r for r in distinct(records) if not known & names(r) and _may_lack(e, r, registry)]
        may_lack.append((e, about, any(known & names(r) for r in records)))
    readings = read_code([(e, r) for e, about, _ in may_lack for r in about])
    for e, about, more in may_lack:
        said = [(r, readings.get((e, str(r["id"])))) for r in about]
        clear = tuple((str(r["id"]), one) for r, one in said if one and one.verdict == "has")
        if clear:
            about_it = (e.package, _instead(e), e.ecosystem, e.lockfile, e.source)
            out.clear.append(CheckedInCode(*about_it, clear))
        lacking = [_alert(e, r, one) for r, one in said if one and one.verdict != "has"]
        out.alerts += lacking
        if left_open := [r for r, one in said if not one]:
            meaning = _lacks(e, len(left_open), more or bool(lacking))
            out.not_checked.append(_not_checked(e, meaning, left_open))
    out.not_checked.sort(key=lambda n: (-_rank(n.severity), -len(n.advisories), n.package))
    return out


def _alert(e: Elsewhere, record: Record, reading: FixReading) -> Vulnerability:
    """The alert of a package whose code lacks a fix."""
    from depquiet.parsers.osv import parse_osv_response

    answer = {"results": [{"vulns": [record]}]}
    [vuln] = parse_osv_response(answer, [(e.package, e.near, e.ecosystem)])
    return replace(
        vuln,
        version=_instead(e),
        manifest=e.lockfile,
        locked_from=e.source,
        fix_reading=reading,
        by_code=True,
    )


def _instead(e: Elsewhere) -> str:
    """What the lockfile gives instead of a release."""
    return e.built or e.branch or e.source.partition(" at ")[2]


def _ordinary(advisory: str) -> bool:
    return not advisory.startswith("MAL-")  # malware is in a release, not in a repository


def _may_lack(e: Elsewhere, record: Record, registry: LockSources) -> bool:
    """Whether the locked code can be without this fix, as far as numbers and dates tell."""
    from depquiet.rangecheck_locks import covered, version_key

    affected = record.get("affected") or []
    about = [str((a.get("package") or {}).get("name", "")).lower() for a in affected]
    entries = [
        a
        for a, name in zip(affected, about, strict=True)
        if name == e.package.lower() and same_registry(a.get("package"), e.ecosystem)
    ]
    if record.get("withdrawn") or not entries or e.fork.lower() in about:
        return False  # an advisory that names the fork itself is compared with its version
    if not (e.fork or e.branch or e.moving):
        return True  # a commit, and nothing says when it was made
    # The last release the locked code can be: a branch leads up to the end of its line.
    newest = e.near if e.fork else f"{e.line}.99999999" if e.line else "99999999"
    if newest and covered(entries, newest):
        return True
    events = [
        event for a in entries for one in a.get("ranges") or [] for event in one.get("events") or []
    ]
    last = version_key(newest, e.ecosystem) if newest else None
    starts = [version_key(str(x["introduced"]), e.ecosystem) for x in events if "introduced" in x]
    if not e.when or (last and starts and all(first and first > last for first in starts)):
        return False
    fixes = sorted({str(event["fixed"]) for event in events if "fixed" in event})
    days = [registry.released(e.ecosystem, e.package, fix) for fix in fixes[:8]]
    return min(filter(None, days), default=str(record.get("published"))[:10]) > e.when


def _lacks(e: Elsewhere, n: int, more: bool) -> str:
    several = f"{n} {'more ' if more else ''}{'advisory' if n == 1 else 'advisories'}"
    if e.moving:
        return f"No release fixes {several}:"
    return f"It may lack the fix of {several}:"


def _not_checked(e: Elsewhere, meaning: str, about: Iterable[Record] = ()) -> NotChecked:
    from depquiet.parsers.osv import osv_severity

    if e.fork:
        day = f", a commit of {e.when}," if e.when else ""
        how = f"go.mod builds {e.source}{day} instead."
    elif e.branch:
        day = f", of {e.when}" if e.when else ""
        how = f"{e.branch} is a branch, not a release: {e.source}{day}."
    elif not e.ecosystem:
        how = f"From {e.source}."
    elif e.moving:
        how = f"From {e.source}: whatever is newest when it is installed."
    else:
        how = f"From {e.source}, with no version number."
    worst = max((s for r in about if (s := osv_severity(r))), key=_RANK.index, default=None)
    return NotChecked(
        e.package,
        e.built or e.branch,
        e.ecosystem,
        e.lockfile,
        f"{how} {meaning}",
        tuple(str(r["id"]) for r in about),
        worst.value if worst else "",
        e.fork.removeprefix("."),
    )


_RANK = [Severity.INFO, Severity.LOW, Severity.MODERATE, Severity.HIGH, Severity.CRITICAL]


def _rank(severity: str) -> int:
    return next((i for i, s in enumerate(_RANK) if s.value == severity), 0)


def names(record: Record) -> set[str]:
    """The ids of an advisory."""
    return {str(record["id"]), *(record.get("aliases") or [])}


def distinct(records: list[Record]) -> list[Record]:
    """One record per vulnerability, GitHub's when there is one, newest first. It gets the links
    of the others too: Go's own names the change that fixes golang.org/x/net."""
    out: list[Record] = []
    for record in sorted(records, key=lambda r: not str(r["id"]).startswith("GHSA-")):
        links = record.get("references") or []
        kept = next((r for r in out if names(r) & names(record)), None)
        if kept:
            kept["references"] = [*kept["references"], *links]
        else:
            out.append({**record, "references": links})
    return sorted(out, key=lambda r: str(r.get("published")), reverse=True)
