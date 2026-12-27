"""What a Python project asks for: every requirement that it writes, and where it comes from.

It reads ``pyproject.toml`` (also Poetry's tables, dependency groups and uv's sources), requirement
files with the ones that they include, ``setup.cfg``, and the lists that a ``setup.py`` writes out.
Nothing is run. A package that a file takes from git, a folder or another index says so.
"""

from __future__ import annotations

import ast
import configparser
import re
import tomllib
from collections.abc import Iterator
from dataclasses import dataclass, field, replace
from functools import cache
from pathlib import Path
from typing import Any

from depquiet import notyet
from depquiet.filters.reachability import _source_files, is_test_path
from depquiet.fixplan import _CLAUSE, _REQUIREMENT, _member_pyprojects, _satisfies, _unparen
from depquiet.poetryplan import allows as poetry_allows
from depquiet.pynames import pep503
from depquiet.pypi import PYTHONS


@dataclass(frozen=True)
class Wanted:
    """A requirement."""

    name: str
    extras: tuple[str, ...]
    versions: str  # as the file says it: ">=4,<6"
    where: str = ""  # "requirements.txt:3", "pyproject.toml, extra pdf"
    marker: str = ""
    poetry: bool = False
    source: str = ""  # where the project takes it from, when it is not PyPI: "git", "a folder"
    beside: str = ""  # what makes the tool look in another place at the same time as PyPI
    of: str = ""  # the package that has it, so that whoever installs that one gets it too

    @property
    def text(self) -> str:
        return f"{self.name}[{','.join(self.extras)}]" if self.extras else self.name

    def allows(self, version: str) -> bool:
        if self.poetry:
            return poetry_allows(self.versions, version) is not False
        clauses = [_CLAUSE.match(c) for c in self.versions.split(",") if c.strip()]
        return all(_satisfies(version, c[1], c[2]) for c in clauses if c)


def parse(line: str, where: str = "", of: str = "") -> Wanted | None:
    """A requirement as pip writes it; None for an address, a file, a folder or an option."""
    match = _REQUIREMENT.match(_unparen(line))
    if match is None or "://" in line or re.match(r"[^;]*\s@\s", line):
        return None
    if re.search(r"\.(?:whl|zip|tar\.\w+|tgz)$", match["name"], re.IGNORECASE):
        return None
    spec = match["spec"].strip()
    if not all(_CLAUSE.match(c) for c in spec.split(",") if c.strip()):
        return None
    extras = sorted(pep503(e) for e in (match["extras"] or "[]")[1:-1].split(",") if e.strip())
    marker = (match["marker"] or "").lstrip("; ")
    return Wanted(pep503(match["name"]), tuple(extras), spec, where, marker, of=of)


# ------------------------------------------------------------------- markers

_MACHINES = {
    "Linux": ("linux", "Linux", "x86_64"),
    "Linux on ARM": ("linux", "Linux", "aarch64"),
    "macOS": ("darwin", "Darwin", "arm64"),
    "macOS on Intel": ("darwin", "Darwin", "x86_64"),
    "Windows": ("win32", "Windows", "AMD64"),
}
_VERSIONS = {"python_version", "python_full_version", "implementation_version"}
_SIGNS: dict[type[ast.AST], str] = {
    **{ast.Eq: "==", ast.NotEq: "!=", ast.Lt: "<", ast.LtE: "<=", ast.Gt: ">", ast.GtE: ">="},
    **{ast.In: "in", ast.NotIn: "not in"},
}
_TURNED = {"<": ">", "<=": ">=", ">": "<", ">=": "<="}


@cache
def _machines() -> tuple[tuple[str, str, dict[str, str]], ...]:
    """The machines that a requirement can be for: name, Python, and what a marker can ask."""
    return tuple(
        (
            label,
            python,
            {
                **{"python_version": python, "python_full_version": f"{python}.0"},
                **{"implementation_version": f"{python}.0", "implementation_name": "cpython"},
                **{"platform_python_implementation": "CPython", "sys_platform": platform},
                **{"platform_system": system, "platform_machine": machine},
                "os_name": "nt" if platform == "win32" else "posix",
            },
        )
        for label, (platform, system, machine) in _MACHINES.items()
        for python in PYTHONS
    )


def _true(node: ast.expr, machine: dict[str, str], extras: tuple[str, ...]) -> bool:
    """A marker on one machine. What cannot be read counts as true: it may apply."""
    if isinstance(node, ast.BoolOp):
        join = all if isinstance(node.op, ast.And) else any
        return join(_true(value, machine, extras) for value in node.values)
    if isinstance(node, ast.Compare) and len(node.ops) == 1:
        left, right, sign = node.left, node.comparators[0], _SIGNS.get(type(node.ops[0]), "")
    elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.MatMult):
        left, right, sign = node.left, node.right, "~="  # see ``only_for``
    else:
        return True
    asked = [side.id if isinstance(side, ast.Name) else "" for side in (left, right)]
    a, b = (
        str(side.value) if isinstance(side, ast.Constant) else machine.get(name)
        for side, name in zip((left, right), asked, strict=True)
    )
    if "extra" in asked:
        named = pep503((b if asked[0] == "extra" else a) or "")
        return (named in extras) == (sign != "!=")
    if a is None or b is None:
        return True
    if sign in ("in", "not in"):
        return (a in b) == (sign == "in")
    if asked[0] in _VERSIONS:
        return _satisfies(a, sign, b)
    if asked[1] in _VERSIONS:
        return _satisfies(b, _TURNED.get(sign, sign), a)
    return (a == b) == (sign == "==") if sign in ("==", "!=") else True


@cache
def only_for(marker: str, extras: tuple[str, ...] = ()) -> str | None:
    """Which machines a requirement is for: "" for all of them, None for none."""
    if not marker:
        return ""
    try:  # a marker is a Python expression, but for two signs
        tree = ast.parse(marker.replace("~=", "@").replace("===", "=="), mode="eval").body
    except (SyntaxError, ValueError):
        return ""
    hits = [(label, python) for label, python, m in _machines() if _true(tree, m, extras)]
    if not hits:
        return None
    labels = [label for label in _MACHINES if any(label == hit for hit, _ in hits)]
    pythons = [python for python in PYTHONS if any(python == hit for _, hit in hits)]
    words = []
    if len(labels) < len(_MACHINES):
        words.append(f"on {' and '.join(labels)}")
    if len(pythons) < len(PYTHONS):
        to = f" to {pythons[-1]}" if len(pythons) > 1 else ""
        words.append(f"with Python {pythons[0]}{to}")
    return f"only {' '.join(words)}" if words else ""


# ------------------------------------------------------------------- where packages come from


def is_pypi(url: Any) -> bool:
    return bool(re.match(r"https?://(?:www\.)?pypi(?:\.python)?\.org(?:/|$)", str(url)))


def _table(data: Any, *path: str) -> dict[str, Any]:
    for key in path:
        data = data.get(key) if isinstance(data, dict) else None
    return data if isinstance(data, dict) else {}


def _tables(data: Any) -> list[dict[str, Any]]:
    return [d for d in data if isinstance(d, dict)] if isinstance(data, list) else []


def _strings(data: Any) -> list[str]:
    return [d for d in data if isinstance(d, str)] if isinstance(data, list) else []


@dataclass(frozen=True)
class _Indexes:
    """What a project's settings say for the packages that do not say where they come from."""

    source: str = ""  # PyPI is not asked, or only after another index
    beside: str = ""  # another index and PyPI are asked for the same package
    named: dict[str, str] = field(default_factory=dict)  # the address of each index


def _uv_indexes(uv: dict[str, Any]) -> _Indexes:
    """uv asks the other indexes first and stops at the first that has the package, unless told."""
    listed = _tables(uv.get("index"))
    named = {str(i.get("name")): str(i.get("url")) for i in listed}
    listed += [{"url": url} for url in _strings(uv.get("extra-index-url"))]
    listed += [{"url": uv["index-url"], "default": True}] if uv.get("index-url") else []
    others = [i for i in listed if not is_pypi(i.get("url"))]
    if uv.get("no-index") or any(i.get("default") for i in others):
        return _Indexes("another index, not PyPI", named=named)
    if all(i.get("explicit") for i in others):
        return _Indexes(named=named)
    if str(strategy := uv.get("index-strategy", "")).startswith("unsafe"):
        return _Indexes(beside=f"index-strategy = {strategy}", named=named)
    return _Indexes("another index, which uv asks before PyPI", named=named)


def _poetry_indexes(poetry: dict[str, Any]) -> _Indexes:
    """A primary source takes the place of PyPI; a supplemental one is asked after PyPI."""
    listed = _tables(poetry.get("source"))
    named = {str(s.get("name")): str(s.get("url")) for s in listed}
    pypi = [s for s in listed if str(s.get("name")).lower() == "pypi" or is_pypi(s.get("url"))]
    others = [s for s in listed if s not in pypi and s.get("priority") != "explicit"]
    if not others:
        return _Indexes(named=named)
    if not pypi and any(s.get("priority", "primary") in ("primary", "default") for s in others):
        return _Indexes("another index, not PyPI", named=named)
    return _Indexes(beside="tool.poetry.source", named=named)


def _taken_from(entry: dict[str, Any], indexes: _Indexes) -> str | None:
    """Where ``tool.uv.sources`` or a Poetry table takes a package from; None when it is silent."""
    if "path" in entry or "workspace" in entry:
        return "a folder"
    if "git" in entry or "url" in entry:
        return "git" if "git" in entry else "an address"
    if index := str(entry.get("index") or entry.get("source") or ""):
        pypi = index.lower() == "pypi" or is_pypi(indexes.named.get(index))
        return "" if pypi else f"the index {index}"
    return None


# ------------------------------------------------------------------- the files


def _pyproject(path: Path, rel: str, root_uv: dict[str, Any]) -> tuple[list[Wanted], str]:
    """The requirements of a pyproject.toml, and the name of its package."""
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    project, poetry = _table(data, "project"), _table(data, "tool", "poetry")
    own = pep503(str(project.get("name") or poetry.get("name") or ""))
    uv = {**root_uv, **_table(data, "tool", "uv")}
    indexes = _poetry_indexes(poetry) if poetry.get("source") else _uv_indexes(uv)
    pinned: dict[str, str] = {}
    for name, value in {**_table(root_uv, "sources"), **_table(uv, "sources")}.items():
        for entry in _tables(value if isinstance(value, list) else [value]):
            if (source := _taken_from(entry, indexes)) is not None:
                pinned.setdefault(pep503(name), source)
    out: list[Wanted] = []

    def add(wanted: Wanted | None, source: str | None = None) -> None:
        if wanted and wanted.name not in ("python", own):
            source = pinned.get(wanted.name) if source is None else source
            if source is None:
                wanted = replace(wanted, source=indexes.source, beside=indexes.beside)
            out.append(replace(wanted, source=source) if source is not None else wanted)

    def lines(value: Any, part: str = "", of: str = "") -> None:
        for line in _strings(value):
            add(parse(line, f"{rel}{part}", of))

    def table(value: Any, part: str = "", of: str = "") -> None:
        for name, entries in _table(value).items():
            for one in entries if isinstance(entries, list) else [entries]:
                entry = one if isinstance(one, dict) else {"version": str(one)}
                extras = tuple(sorted(pep503(e) for e in _strings(entry.get("extras"))))
                versions, marker = entry.get("version") or "*", entry.get("markers") or ""
                wanted = Wanted(
                    *(pep503(name), extras, str(versions), f"{rel}{part}", str(marker)),
                    poetry=True,
                    of=of,
                )
                add(wanted, _taken_from(entry, indexes))

    lines(project.get("dependencies"), of=own)
    for extra, value in _table(project, "optional-dependencies").items():
        lines(value, f", extra {extra}", own)
    for group, value in _table(data, "dependency-groups").items():
        lines(value, f", group {group}")
    lines(uv.get("dev-dependencies"), ", dev-dependencies")
    table(poetry.get("dependencies"), of=own)
    table(poetry.get("dev-dependencies"), ", group dev")
    for group, value in _table(poetry, "group").items():
        table(_table(value, "dependencies"), f", group {group}")
    return out, own


def _scripts(path: Path) -> Iterator[str]:
    """The commands of the package of a pyproject.toml, as PyPI writes a name."""
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    for table in (_table(data, "project", "scripts"), _table(data, "tool", "poetry", "scripts")):
        yield from (pep503(program) for program in table)


def _numbered(path: Path) -> Iterator[tuple[int, str]]:
    """The lines of a requirements file, joined where they go on, with their number."""
    start, pending = 0, ""
    for number, raw in enumerate(path.read_text("utf-8", "replace").splitlines(), 1):
        start = start if pending else number
        text = pending + raw.strip()
        pending = f"{text[:-1].rstrip()} " if text.endswith("\\") else ""
        if not pending:
            text = re.split(r"(?:^|\s)#", text, maxsplit=1)[0]
            if text := re.sub(r"\s+--hash[= ]\S+", "", text).strip():
                yield start, text


def _requirements(path: Path, project: Path, seen: set[Path]) -> list[Wanted]:
    """The requirements of a file, and of the files that it includes."""
    if path in seen or not path.is_file() or not path.is_relative_to(project):
        return []
    seen.add(path)
    rel = path.relative_to(project).as_posix()
    out: list[Wanted] = []
    source = beside = ""
    for number, line in _numbered(path):
        if option := re.match(r"(-[rcif]|--[\w-]+)\s*=?\s*[\"']?([^\"']*)", line):
            name, value = option[1], option[2].strip()
            if name in ("-r", "--requirement"):
                out += _requirements((path.parent / value).resolve(), project, seen)
            elif name == "--no-index" or (name in ("-i", "--index-url") and not is_pypi(value)):
                source = "another index, not PyPI"
            elif name in ("--extra-index-url", "-f", "--find-links") and not is_pypi(value):
                beside = name
        elif not re.match(r"-|\.{0,2}/", line) and (wanted := parse(line, f"{rel}:{number}")):
            out.append(wanted)
    # In pip these options are for everything that the command installs.
    return [
        replace(w, source=w.source or source, beside="" if source else w.beside or beside)
        for w in out
    ]


def _setup_cfg(path: Path, rel: str) -> tuple[list[Wanted], str]:
    parser = configparser.ConfigParser(interpolation=None)
    parser.read_string(path.read_text(encoding="utf-8"))
    own = pep503(parser.get("metadata", "name", fallback=""))
    parts = [("", parser.get("options", "install_requires", fallback=""))]
    if parser.has_section("options.extras_require"):
        parts += [(f", extra {k}", v) for k, v in parser.items("options.extras_require")]
    found = (parse(line, f"{rel}{part}", own) for part, v in parts for line in v.splitlines())
    return [w for w in found if w and w.name != own], own


def _setup_py(path: Path, rel: str) -> tuple[list[Wanted], str]:
    """The requirements that a setup.py writes out as lists."""
    parts: list[tuple[str, Any]] = []
    own = ""
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if not isinstance(node, ast.keyword):
            continue
        try:
            value = ast.literal_eval(node.value)
        except (ValueError, TypeError):
            continue
        if node.arg == "name" and isinstance(value, str):
            own = pep503(value)
        elif node.arg in ("install_requires", "setup_requires"):
            parts.append(("", value))
        elif node.arg == "extras_require" and isinstance(value, dict):
            parts += [(f", extra {extra}", v) for extra, v in value.items()]
    lines = ((part, [v] if isinstance(v, str) else list(v)) for part, v in parts)
    found = (parse(line, f"{rel}{part}", own) for part, v in lines for line in _strings(v))
    return [w for w in found if w and w.name != own], own


_FILES = re.compile(
    r"(?:^|/)(?:pyproject\.toml|setup\.(?:py|cfg)|requirements[^/]*\.(?:txt|in)"
    r"|requirements/[^/]+\.(?:txt|in))$"
)
_LOCKS = ("uv.lock", "poetry.lock", "pdm.lock")
# A list for apt or conda can have the name of a requirements file, and it is not for pip.
_NOT_FOR_PIP = re.compile(
    r"(?:^|[-_.])(?:apt|apk|bindep|brew|conda|deb|dnf|rpm|yum)(?:[-_.]|$)", re.IGNORECASE
)
_OF_THE_SYSTEM = re.compile(
    r"^(?:lib[\w.+-]+-dev(?:el)?|build-essential|python3-(?:dev|pip|venv))\s*(?:#.*)?$",
    re.MULTILINE,
)


@dataclass
class Written:
    """Everything that the files of a project ask for."""

    wanted: list[Wanted] = field(default_factory=list)
    packages: set[str] = field(default_factory=set)  # the ones that the project itself makes
    made: dict[str, notyet.Made] = field(default_factory=dict)  # the ones that are for PyPI
    manifests: list[str] = field(default_factory=list)  # the files where those say what they are
    programs: dict[str, str] = field(default_factory=dict)  # command -> the one that has it
    locked: dict[str, tuple[str, str]] = field(default_factory=dict)  # from PyPI: version, file
    files: list[str] = field(default_factory=list)
    unread: list[str] = field(default_factory=list)


def written(project: Path) -> Written:
    """Read every requirement of a project, also in the folders of a repository with many."""
    out = Written()
    root_uv: dict[str, Any] = {}
    for file in ("pyproject.toml", "uv.toml"):
        try:
            data = tomllib.loads((project / file).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        root_uv |= _table(data, "tool", "uv") if file == "pyproject.toml" else data
    members = {path.resolve() for path in _member_pyprojects(project)}
    included: set[Path] = set()

    def read(path: Path, rel: str) -> tuple[list[Wanted], str]:
        if path.name == "pyproject.toml":
            found, own = _pyproject(path, rel, root_uv if path.resolve() in members else {})
            for program in _scripts(path) if own else ():
                out.programs.setdefault(program, own)
            if own and (made := notyet.for_pypi(rel, path)):
                out.made.setdefault(own, made)
            return found, own
        if path.name in ("setup.cfg", "setup.py"):
            return (_setup_cfg if path.name == "setup.cfg" else _setup_py)(path, rel)
        if _NOT_FOR_PIP.search(path.stem) or _OF_THE_SYSTEM.search(
            path.read_text("utf-8", "replace")
        ):
            return [], ""
        return _requirements(path.resolve(), project.resolve(), included), ""

    for path in sorted(_source_files(project, {".toml", ".txt", ".in", ".cfg", ".py", ".lock"})):
        rel = path.relative_to(project)
        if is_test_path(rel):
            continue
        if path.name in _LOCKS:
            out.locked |= _locked(path, rel.as_posix())
        elif _FILES.search(rel.as_posix()):
            try:
                found, own = read(path, rel.as_posix())
            except (OSError, ValueError, SyntaxError, configparser.Error):
                out.unread.append(rel.as_posix())
                continue
            out.files += [rel.as_posix()] if found else []
            out.wanted += found
            out.packages |= {own} - {""}
            out.manifests += [rel.as_posix()] if own else []
    return out


def _locked(path: Path, rel: str) -> dict[str, tuple[str, str]]:
    """Name -> version and lockfile, for what a lockfile took from PyPI."""
    found: dict[str, tuple[str, str]] = {}
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return found
    for package in _tables(data.get("package")):
        source = _table(package, "source")
        pypi = is_pypi(source.get("registry")) if path.name == "uv.lock" else not source
        away = any(key in package for key in ("git", "path", "url"))  # pdm.lock
        if pypi and not away and package.get("name"):
            found[pep503(str(package["name"]))] = (str(package.get("version") or ""), rel)
    return found
