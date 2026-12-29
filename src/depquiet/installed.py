"""``depquiet names --installed``: what the code of your packages takes from GitHub.

A package can download a program when it is installed, or later, from an address of GitHub. Its
authors change the name of their account, and the releases that people have go on with the old one.
This reads the packages in ``node_modules`` and in the virtual environment of a project, as texts,
and asks GitHub whether the account of each address is there.
"""

from __future__ import annotations

import csv
import json
import os
import re
from collections import defaultdict
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from depquiet import incode, repositories
from depquiet.catalogs import _many, ask
from depquiet.filters.reachability import is_test_path
from depquiet.fixevidence import _venv_sites, project_site_dirs
from depquiet.names import _some, _wrap
from depquiet.scanners import ScanError

_LARGEST = 5_000_000  # bytes of one file
_PLACES = 6  # of the same address in one package
_CODE = {
    *(".py", ".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".json", ".sh", ".bash", ".ps1"),
    *(".bat", ".rb", ".php", ".lua"),
}
_HAS = re.compile(
    rb"github(?:usercontent)?\.com|\bgh:\w|(?:marketplace|skills)[\w@.\"'\s,]{1,20}\badd\b"
    rb"|\b(?:degit|tiged|giget)\b|updateElectronApp"
)
_TYPES = re.compile(r"\.d\.[mc]?ts$|\.map$")
_COMMENT = re.compile(r"[ \t]*(?://|/?\*|<!--).*")
_ALSO = re.compile(r"[ \t]*#.*")  # in Python and in a shell


# What npm reads in the package.json of a package that somebody else installs.
_READ = ("dependencies", "optionalDependencies", "binary")
_RUN = ("preinstall", "install", "postinstall")


@dataclass(frozen=True)
class Package:
    name: str
    version: str
    on: str  # "npm" or "PyPI"
    folder: Path
    files: tuple[str, ...]  # inside the folder

    @property
    def said(self) -> str:
        return f"{self.name} {self.version}".rstrip()


@dataclass
class Report:
    path: str
    npm: int = 0  # packages
    pypi: int = 0
    addresses: int = 0
    accounts: int = 0
    nobodys: list[repositories.Nobodys] = field(default_factory=list)
    unknown: list[str] = field(default_factory=list)
    asked_too_much: bool = False

    @property
    def found(self) -> bool:
        return bool(self.nobodys)

    @property
    def complete(self) -> bool:
        return not self.unknown

    def to_dict(self) -> dict[str, Any]:
        return {
            "project": self.path,
            "npm_packages": self.npm,
            "python_packages": self.pypi,
            "addresses": self.addresses,
            "accounts_asked": self.accounts,
            "github_accounts_not_there": [
                {"name": n.name, "where": list(n.where), "leads_to": n.now} for n in self.nobodys
            ],
            "github_not_checked": self.unknown,
        }


# ------------------------------------------------------------------- the packages


def _npm_folders(modules: Path) -> Iterator[Path]:
    """The folder of each package in a node_modules, and in the ones that are inside."""
    try:
        entries = sorted(os.scandir(modules), key=lambda e: e.name)
    except OSError:
        return
    for entry in entries:
        # A link goes to a package of the same project, or to one that is also in .pnpm.
        if entry.is_symlink() or not entry.is_dir():
            continue
        path = Path(entry.path)
        if entry.name == ".pnpm":
            for one in sorted(path.iterdir()):
                yield from _npm_folders(one / "node_modules")
        elif entry.name.startswith("@"):
            yield from _npm_folders(path)
        elif not entry.name.startswith("."):
            yield path
            yield from _npm_folders(path / "node_modules")


def _npm_package(folder: Path) -> Package | None:
    try:
        said = json.loads((folder / "package.json").read_bytes())
        name, version = str(said["name"]), str(said.get("version", ""))
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        return None
    files = []
    for root, dirs, names in os.walk(folder):
        dirs[:] = sorted(d for d in dirs if d != "node_modules")
        files += [(Path(root) / n).relative_to(folder).as_posix() for n in sorted(names)]
    return Package(name, version, "npm", folder, tuple(files))


def _python_packages(site: Path) -> Iterator[Package]:
    for info in sorted(site.glob("*.dist-info")):
        name, _, version = info.name.removesuffix(".dist-info").partition("-")
        try:
            with (info / "RECORD").open(encoding="utf-8", newline="") as f:
                files = [row[0] for row in csv.reader(f) if row and not row[0].startswith("..")]
        except (OSError, ValueError, csv.Error):
            continue
        yield Package(name.replace("_", "-"), version, "PyPI", site, tuple(sorted(files)))


def _modules(project: Path) -> Iterator[Path]:
    """Each node_modules of a project, which can have several packages of its own."""
    for root, dirs, _ in os.walk(project):
        if "node_modules" in dirs:
            yield Path(root) / "node_modules"
        dirs[:] = sorted(d for d in dirs if d != "node_modules" and not d.startswith("."))


def packages(project: Path) -> Iterator[Package]:
    """The packages that are installed in a project, or in the folder of an environment."""
    seen: set[tuple[str, str, str]] = set()
    if project.name == "node_modules":
        modules: Iterable[Path] = [project]
    else:
        modules = _modules(project)
    for folder in (f for m in modules for f in _npm_folders(m)):
        if (one := _npm_package(folder)) and (one.on, one.name, one.version) not in seen:
            seen.add((one.on, one.name, one.version))
            yield one
    sites = [project] if project.name == "site-packages" else []
    for site in dict.fromkeys((*sites, *_venv_sites(project), *project_site_dirs(project))):
        yield from _python_packages(site)


# ------------------------------------------------------------------- their code


def _without_comments(text: str, path: Path) -> str:
    """The text with an empty line in place of each one that is only a comment."""
    shell = path.suffix in (".py", ".sh", ".bash", ".ps1", ".rb")
    kind = _ALSO if shell else _COMMENT
    return "\n".join("" if kind.fullmatch(line) else line for line in text.splitlines())


def _of_npm(text: str) -> str:
    """What a package.json says to the ones who install the package, and not to its authors."""
    try:
        said = json.loads(text)
        scripts = said.get("scripts") or {}
        return json.dumps([[said.get(key) for key in _READ], [scripts.get(key) for key in _RUN]])
    except (ValueError, AttributeError, RecursionError):
        return ""


def addresses(package: Package) -> dict[str, list[str]]:
    """owner/repository -> the places in the code of a package that take something from there."""
    out: dict[str, list[str]] = defaultdict(list)
    for file in package.files:
        rel = Path(file)
        if rel.suffix not in _CODE or _TYPES.search(file) or is_test_path(rel):
            continue
        if incode.is_test(rel) or rel.name in ("package-lock.json", "npm-shrinkwrap.json"):
            continue
        if rel.parts[0].endswith(".dist-info"):
            continue
        path = package.folder / file
        try:
            if path.stat().st_size > _LARGEST or not _HAS.search(data := path.read_bytes()):
                continue
        except OSError:
            continue
        text = _without_comments(data.decode("utf-8", "replace"), rel)
        only = _of_npm(text).lower() if package.on == "npm" and file == "package.json" else None
        for name, line in repositories.used(text, rel):
            if repositories.is_page(name) or (only is not None and name.lower() not in only):
                continue
            if len(out[name]) < _PLACES:
                out[name].append(f"{file}:{line}")
    return dict(out)


def read(
    path: Path, accept: Iterable[str] = (), tell: Callable[[str], None] = lambda text: None
) -> Report:
    """Ask GitHub about the accounts in the code of the packages that are installed."""
    report = Report(str(path))
    fine = {name.lower() for name in accept}
    places: dict[str, list[str]] = defaultdict(list)
    spelled: dict[str, str] = {}
    tell("Reading the packages that are installed")
    for package in packages(path):
        report.npm += package.on == "npm"
        report.pypi += package.on == "PyPI"
        if package.name.lower() in fine:
            continue
        for name, where in addresses(package).items():
            if name.lower() not in fine:
                known = places[spelled.setdefault(name.lower(), name)]
                known.extend(f"{package.said}: {place}" for place in where)
    if not report.npm + report.pypi:
        raise ScanError(
            f"there are no installed packages in {path}: no node_modules with packages, and no "
            "virtual environment (.venv). Install them first"
        )
    report.addresses = len(places)
    hub, key = repositories.GitHub(), repositories.token()
    owners, report.nobodys = ask(hub, key, places, tell)
    report.accounts = len(owners)
    report.unknown = [name.removesuffix(" @") for name in hub.unanswered if "/" not in name]
    report.asked_too_much = hub.tired
    return report


def lines(report: Report) -> Iterator[str]:
    """The report for a person."""
    if report.nobodys:
        yield "The code of your packages has addresses of GitHub whose account is not there:"
        for one in report.nobodys:
            yield from _wrap(f"{one.name}  {_some(one.where, 3)}", 2)
            owner = one.name.partition("/")[0]
            if one.now:
                yield from _wrap(
                    f"GitHub sends it to {one.now} today, until somebody registers {owner}."
                )
            elif one.now is None:
                yield from _wrap("GitHub did not say where it leads.")
            else:
                yield from _wrap(f"There is no account {owner}, and no such repository.")
        yield from _wrap(
            "Whoever registers the account and makes a repository with that name puts their files "
            "at that address. This does not say whether your project runs those lines: look at "
            "them. Then look for a newer release of the package, and tell its authors in private. "
            "GitHub keeps some old addresses of repositories from being used again, and that "
            "cannot be seen from outside.",
            0,
        )
        yield ""
    elif report.complete and report.addresses:
        yield "Every account of GitHub in the code of your packages is there."
    if report.unknown:
        yield from _wrap(f"NOT CHECKED, because GitHub did not answer: {_some(report.unknown)}.", 0)
    if report.asked_too_much:
        yield from _wrap(
            "GitHub answers only some questions of each connection. With a token of yours in "
            "GITHUB_TOKEN (gh auth token shows one) it answers about 200 accounts at a time.",
            0,
        )
    had = [f"{n} of {on}" for n, on in ((report.npm, "npm"), (report.pypi, "PyPI")) if n]
    yield from _wrap(
        f"Read the code of {_many(report.npm + report.pypi, 'package')} ({' and '.join(had)}): "
        f"{_many(report.addresses, 'address')} of GitHub, and asked it about "
        f"{_many(report.accounts, 'account')}. Nothing was installed or run.",
        0,
    )
