"""Lockfile scanner backed by the OSV.dev API.

OSV.dev (https://osv.dev) is Google's open, free vulnerability database
covering npm, PyPI, crates.io, Go, Maven, NuGet, Packagist, RubyGems,
Pub, and more.  It powers ``osv-scanner``, ``deps.dev``, and GitHub's
advisory database.

This module parses lockfiles directly (no external scanner required) and
queries OSV.dev's batch API to find known vulnerabilities, making depquiet
a fully standalone tool::

    depquiet                  # auto-detects lockfile, queries OSV.dev
    depquiet --offline        # skips OSV.dev (and EPSS), scan-only mode

Supported lockfiles:
- package-lock.json (npm)
- yarn.lock (Yarn v1 and Berry)
- pnpm-lock.yaml (pnpm)
- bun.lock (Bun)
- requirements.txt / Pipfile.lock (Python)
- go.sum (Go)
- Cargo.lock (Rust)
- pom.xml (Maven — top-level dependencies only)
- pubspec.lock (Dart/Flutter)
- Gemfile.lock (Ruby)
- composer.lock (PHP)
- packages.lock.json (NuGet / C#)

The batch API accepts up to 1000 queries per request, so even large projects
need only a single HTTP call.
"""

from __future__ import annotations

import json
import re
import tomllib
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from typing import Any

from depquiet import applications, bunlock, elsewhere, malware
from depquiet.models import (
    Severity,
    Vulnerability,
    package_key,
    same_registry,
    short_title,
)
from depquiet.scanners import ScanError, is_tooling_requirements, requirement_files

_OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
_OSV_QUERY_URL = "https://api.osv.dev/v1/query"
_OSV_VULN_URL = "https://api.osv.dev/v1/vulns/"

# Ecosystem names as OSV.dev expects them
_ECOSYSTEM_NPM = "npm"
PNPM_RUNTIME = "pnpm runtime"
_ECOSYSTEM_PYPI = "PyPI"
_ECOSYSTEM_GO = "Go"
_ECOSYSTEM_CARGO = "crates.io"
_ECOSYSTEM_MAVEN = "Maven"
_ECOSYSTEM_NUGET = "NuGet"
_ECOSYSTEM_PACKAGIST = "Packagist"
_ECOSYSTEM_RUBYGEMS = "RubyGems"
_ECOSYSTEM_PUB = "Pub"


# ---------------------------------------------------------------------------
# Lockfile parsers — each returns [(name, version, ecosystem)]
# ---------------------------------------------------------------------------

PackageInfo = tuple[str, str, str]  # (name, version, ecosystem)


def _from_npm(info: dict[str, Any]) -> bool:
    """Whether a package-lock entry is a release from a registry: a folder, a git repository or
    the project's own workspace is not the npm package of that name."""
    source = str(info.get("resolved") or info.get("version") or "")
    return not info.get("link") and not source.startswith(("file:", "git", "ssh:", "github:"))


def _parse_package_lock(path: Path) -> list[PackageInfo]:
    """Parse npm package-lock.json: ``packages`` (versions 2 and 3), or the nested
    ``dependencies`` of version 1."""
    data = json.loads(path.read_text(encoding="utf-8"))
    found: dict[PackageInfo, None] = {}

    for key, info in data.get("packages", {}).items():
        if "node_modules/" not in key or not _from_npm(info):
            continue  # the project itself and its workspaces
        # "node_modules/lodash" or "node_modules/a/node_modules/@scope/name"; under an alias
        # the entry has the real name.
        name = info.get("name") or key.rsplit("node_modules/", 1)[1]
        if name and info.get("version"):
            found[(name, info["version"], _ECOSYSTEM_NPM)] = None

    if not data.get("packages"):
        levels = [data.get("dependencies", {})]
        while levels:
            for name, info in levels.pop().items():
                version = str(info.get("version") or "")
                if version.startswith("npm:"):  # an alias: "npm:lodash@4.17.20"
                    name, version = version.removeprefix("npm:").rsplit("@", 1)
                if version and _from_npm(info):
                    found[(name, version, _ECOSYSTEM_NPM)] = None
                levels.append(info.get("dependencies") or {})

    return list(found)


_YARN_REAL_NAME = re.compile(r"^((?:@[^/@\s]+/)?[^/@\s]+)@npm:")
# ``eslint-v7@npm:eslint@^7.7.0``: the project's own name for a package, then the real one.
_YARN_ALIAS = re.compile(r"^(?:@[^/@\s]+/)?[^/@\s]+@npm:((?:@[^/@\s]+/)?[^/@\s\d^~*<>=][^/@\s]*)@")
_YARN_LOCAL = re.compile(r"@(?:link|file|portal|workspace|exec|git\+?\w*|https?):")


def _parse_yarn_lock(path: Path) -> list[PackageInfo]:
    """Parse yarn.lock: Yarn 1 (``version "1.2.3"``) and Berry (``version: 1.2.3``)."""
    results: list[PackageInfo] = []
    seen: set[str] = set()
    name = version = spec = ""

    def flush() -> None:
        # Berry lists the project's own workspaces with a placeholder version.
        local = name == "__metadata" or version == "0.0.0-use.local"
        if name and version and not local and f"{name}@{version}" not in seen:
            seen.add(f"{name}@{version}")
            results.append((name, version, _ECOSYSTEM_NPM))

    for line in path.read_text(encoding="utf-8").splitlines():
        if line and not line.startswith((" ", "#")):
            flush()
            # Header: ``lodash@^4.17.20:`` or ``"@scope/pkg@npm:^1.0.0, @scope/pkg@npm:^1.1.0":``
            header = line.rstrip(":").strip("\"'")
            alias = _YARN_ALIAS.match(header)
            at = header.find("@", 1)
            name, version = (header[:at] if at > 0 else header), ""
            spec = header[at + 1 :].split(",")[0]
            if alias:
                name = alias[1]
            elif _YARN_LOCAL.search(header.split(",")[0]):
                name = ""  # a folder, a git repository or a file: not npm's package of that name
        elif line.startswith(("  version ", "  version:")) and name:
            version = line.split('"')[1] if '"' in line else line.split()[-1]
        elif line.startswith("  resolved ") and name:
            if elsewhere.yarn_source(spec, line.split('"')[1] if '"' in line else line.split()[-1]):
                name = ""  # ``owner/repo#v1.2.3``: GitHub, though the header does not say it
        elif line.startswith("  resolution:") and name:
            # Berry names the installed package here. Under an alias
            # (``"x-cjs@npm:x@^4"``) the header carries only the alias.
            real = _YARN_REAL_NAME.match(line.split(":", 1)[1].strip().strip("\"'"))
            if real:
                name = real.group(1)
    flush()
    return results


def _parse_requirements_txt(path: Path) -> list[PackageInfo]:
    """Parse requirements.txt (pinned versions only). pip reads these files as UTF-8."""
    results: list[PackageInfo] = []
    seen: set[str] = set()

    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or line.startswith("-"):
            continue
        # Handle "package==version" or "package===version"
        match = re.match(r"^([a-zA-Z0-9._-]+)\s*={2,3}\s*([^\s;#]+)", line)
        if match:
            name = match.group(1).lower()
            version = match.group(2)
            k = f"{name}@{version}"
            if k not in seen:
                seen.add(k)
                results.append((name, version, _ECOSYSTEM_PYPI))

    return results


def _parse_pipfile_lock(path: Path) -> list[PackageInfo]:
    """Parse Pipfile.lock."""
    data = json.loads(path.read_text())
    results: list[PackageInfo] = []
    seen: set[str] = set()

    for section in ("default", "develop"):
        packages = data.get(section, {})
        for name, info in packages.items():
            version = info.get("version", "").lstrip("=")
            if version:
                k = f"{name}@{version}"
                if k not in seen:
                    seen.add(k)
                    results.append((name.lower(), version, _ECOSYSTEM_PYPI))

    return results


def _go_mod_version(text: str) -> tuple[int, int] | None:
    """The ``go`` directive of a ``go.mod`` (``go 1.22.3`` -> (1, 22)), or None."""
    for raw in text.splitlines():
        m = re.match(r"\s*go\s+(\d+)\.(\d+)", raw.split("//", 1)[0])
        if m:
            return int(m.group(1)), int(m.group(2))
    return None


def _go_mod_lines(text: str) -> tuple[dict[str, str], dict[str, tuple[str, str]], str]:
    """What ``go.mod`` requires, what it replaces each module with, and its own module path."""
    require: dict[str, str] = {}
    replace: dict[str, tuple[str, str]] = {}
    own = ""
    block = ""
    for raw in text.splitlines():
        line = raw.split("//", 1)[0].strip()
        if not line:
            continue
        if line == ")":
            block = ""
            continue
        words = line.split()
        if words[0] in ("require", "replace", "exclude", "retract", "module", "go", "toolchain",
                        "godebug", "tool", "ignore"):  # fmt: skip
            if len(words) > 1 and words[1] == "(":
                block = words[0]
                continue
            block_now, words = words[0], words[1:]
        else:
            block_now = block
        if block_now == "require" and len(words) >= 2:
            require[words[0]] = words[1]
        elif block_now == "module" and words:
            own = words[0].strip('"')
        elif block_now == "replace" and "=>" in words:
            left, right = words[: words.index("=>")], words[words.index("=>") + 1 :]
            replace[left[0]] = (right[0] if right else ".", right[1] if len(right) > 1 else "")
    return require, replace, own


def _go_mod_selected(text: str) -> tuple[dict[str, str], set[str]]:
    """Module -> version that ``go.mod`` builds with: its ``require`` lines, after its
    ``replace`` lines (a replacement by a local directory drops the module), and every module
    its ``require`` lines name, kept or dropped."""
    require, replace, _ = _go_mod_lines(text)
    out: dict[str, str] = {}
    for module, version in require.items():
        if module in replace:
            target, chosen = replace[module]
            if target.startswith((".", "/")):
                continue  # built from a local directory: no released version
            module, version = target, chosen or version
        out[module] = version
    return out, set(require)


def go_mod_replaced(text: str) -> list[tuple[str, str, str, str]]:
    """The modules ``go.mod`` builds from a fork or a folder: (module, the version it requires,
    fork or folder, the fork's version). Not the ones of the project's own repository."""
    require, replace, own = _go_mod_lines(text)
    parts = own.split("/") if own else ["?"]
    # ``github.com/owner/repo``; a host of one's own (``go.etcd.io``) has a single owner.
    forge = parts[0] in ("github.com", "gitlab.com", "bitbucket.org", "codeberg.org")
    owner, home = "/".join(parts[: 2 if forge else 1]), "/".join(parts[: 3 if forge else 1])
    out = []
    for module, version in require.items():
        target, chosen = replace.get(module, ("", ""))
        # What a module that was never released is required at: the project's own.
        unreleased = version in ("v0.0.0", "v0.0.0-00010101000000-000000000000")
        folder = target.startswith((".", "/"))
        if not target or target == module or (folder and unreleased):
            continue
        if folder and set(target.split("/")) <= {"..", ".", ""}:
            continue  # the project is inside it: an example of that module
        # A folder with a module of the same owner is the next folder of the same repository.
        if not f"{module}/".startswith(f"{owner if folder else home}/"):
            out.append((module, "" if unreleased else version, target, chosen))
    return out


def _parse_go_sum(path: Path) -> list[PackageInfo]:
    """The Go modules a project builds with.

    ``go.sum`` is no lockfile: it keeps hashes for every module version the build looked at,
    and its ``/go.mod`` lines are versions whose ``go.mod`` alone was read to resolve the
    graph, never compiled. Reporting them calls a project vulnerable for versions it does
    not use. So the versions come from the ``go.mod`` beside it, which since Go 1.17 lists
    every module the build needs, at the version it selects; a module such a ``go.mod`` does
    not name is not built, though ``go.sum`` may keep its hashes (Tencent/WeKnora's lists
    nats-server, which no go.mod there requires). Only with an older ``go.mod`` (``go`` below
    1.17), or none, does a module ``go.sum`` has count, at the highest version whose code it
    holds.
    """
    code: dict[str, str] = {}
    for line in path.read_text().splitlines():
        parts = line.split()
        if len(parts) < 3 or parts[1].endswith("/go.mod"):
            continue  # a /go.mod line: only the module's go.mod was read
        module, version = parts[0], parts[1]
        old = code.get(module)
        if old is None or (_go_vkey(version) or ()) > (_go_vkey(old) or ()):
            code[module] = version
    go_mod = path.with_name("go.mod")
    if go_mod.is_file():
        text = go_mod.read_text()
        selected, named = _go_mod_selected(text)
        if (_go_mod_version(text) or (1, 0)) >= (1, 17):
            # Pruned module graph: go.mod lists every module the build uses.
            return sorted((m, v.lstrip("v"), _ECOSYSTEM_GO) for m, v in selected.items())
    else:
        selected, named = {}, set()
    merged = {m: v for m, v in code.items() if m not in named} | selected
    return sorted((m, v.lstrip("v"), _ECOSYSTEM_GO) for m, v in merged.items())


def _go_vkey(version: str) -> tuple[Any, ...] | None:
    from depquiet.rangecheck_locks import vkey

    return vkey(version.lstrip("v").removesuffix("+incompatible"))


def _parse_gradle_lockfile(path: Path) -> list[PackageInfo]:
    """Parse gradle.lockfile: one ``group:artifact:version=configurations`` line per pin.

    Comment lines start with ``#`` and the ``empty=`` line lists configurations
    without dependencies; both are skipped.
    """
    results: list[PackageInfo] = []
    seen: set[str] = set()
    for line in path.read_text(encoding="utf-8").splitlines():
        coords = line.strip().split("=", 1)[0]
        parts = coords.split(":")
        if line.lstrip().startswith("#") or len(parts) != 3 or not all(parts):
            continue
        name, version = f"{parts[0]}:{parts[1]}", parts[2]
        if f"{name}@{version}" not in seen:
            seen.add(f"{name}@{version}")
            results.append((name, version, _ECOSYSTEM_MAVEN))
    return results


def _parse_cargo_lock(path: Path) -> list[PackageInfo]:
    """Parse Cargo.lock with tomllib.

    Real lockfiles start with a bare ``version = 3`` (or 4) line, so only the
    ``[[package]]`` tables are read. A crate from git is not crates.io's crate of that name.
    """
    results: list[PackageInfo] = []
    seen: set[str] = set()
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    for pkg in data.get("package", []):
        name = pkg.get("name")
        version = pkg.get("version")
        if not isinstance(name, str) or not isinstance(version, str):
            continue
        if str(pkg.get("source") or "").startswith("git+"):
            continue
        k = f"{name}@{version}"
        if k not in seen:
            seen.add(k)
            results.append((name, version, _ECOSYSTEM_CARGO))

    return results


def _parse_pubspec_lock(path: Path) -> list[PackageInfo]:
    """Parse pubspec.lock (YAML-like, simple line parsing)."""
    results: list[PackageInfo] = []
    seen: set[str] = set()
    text = path.read_text()

    current_name = ""
    for line in text.splitlines():
        # Package name at indent level 2: "  package_name:"
        if line.startswith("  ") and not line.startswith("    ") and line.endswith(":"):
            current_name = line.strip().rstrip(":")
        elif '    version: "' in line and current_name:
            version = line.split('"')[1]
            k = f"{current_name}@{version}"
            if k not in seen:
                seen.add(k)
                results.append((current_name, version, _ECOSYSTEM_PUB))
            current_name = ""

    return results


def _parse_gemfile_lock(path: Path) -> list[PackageInfo]:
    """Parse Gemfile.lock: the gems of its GEM sections (GIT and PATH gems are not on a
    gem server), with the platform dropped (``nokogiri (1.16.2-x86_64-linux)`` is
    nokogiri 1.16.2; OSV knows no version "1.16.2-x86_64-linux")."""
    results: list[PackageInfo] = []
    seen: set[str] = set()
    section = ""
    for line in path.read_text().splitlines():
        if line and not line.startswith(" "):
            section = line.strip()
            continue
        if section != "GEM":
            continue
        match = re.match(r"^ {4}([A-Za-z0-9_.-]+) \(([^)\s]+)\)$", line)
        if not match:
            continue
        name, version = match.group(1), match.group(2).split("-", 1)[0]
        k = f"{name}@{version}"
        if k not in seen:
            seen.add(k)
            results.append((name, version, _ECOSYSTEM_RUBYGEMS))
    return results


def _parse_composer_lock(path: Path) -> list[PackageInfo]:
    """Parse composer.lock (PHP)."""
    data = json.loads(path.read_text())
    results: list[PackageInfo] = []
    seen: set[str] = set()

    for section in ("packages", "packages-dev"):
        for pkg in data.get(section, []):
            name = pkg.get("name", "")
            version = pkg.get("version", "").lstrip("v")
            if name and version:
                k = f"{name}@{version}"
                if k not in seen:
                    seen.add(k)
                    results.append((name, version, _ECOSYSTEM_PACKAGIST))

    return results


def _parse_packages_lock_json(path: Path) -> list[PackageInfo]:
    """Parse packages.lock.json (NuGet / C#)."""
    data = json.loads(path.read_text())
    results: list[PackageInfo] = []
    seen: set[str] = set()

    deps = data.get("dependencies", {})
    for _framework, packages in deps.items():
        for name, info in packages.items():
            resolved = info.get("resolved", "")
            if resolved:
                k = f"{name}@{resolved}"
                if k not in seen:
                    seen.add(k)
                    results.append((name, resolved, _ECOSYSTEM_NUGET))

    return results


# Lockfile → parser mapping
def _parse_pnpm_lock(path: Path) -> list[PackageInfo]:
    """Parse pnpm-lock.yaml (lockfile v5 to v9)."""
    from depquiet.pnpm_lock import parse_pnpm_lock

    return [(name, version, _ECOSYSTEM_NPM) for name, version in parse_pnpm_lock(path).packages]


def _parse_python_lock(path: Path) -> list[PackageInfo]:
    """Parse uv.lock / poetry.lock (every registry package they pin)."""
    from depquiet.scanners import lock_pins

    pins, dropped = lock_pins(path)
    out: list[PackageInfo] = []
    for pin in pins + dropped:
        name, version = pin.split("==", 1)
        out.append((name, version, _ECOSYSTEM_PYPI))
    return out


def _parse_bun_lock(path: Path) -> list[PackageInfo]:
    """Parse bun.lock: the releases that come from a registry."""
    found = ((e.name, e.version, _ECOSYSTEM_NPM) for e in bunlock.read(path).entries if e.version)
    return list(dict.fromkeys(found))


_LOCKFILE_PARSERS: list[tuple[str, Any]] = [
    ("uv.lock", _parse_python_lock),
    ("poetry.lock", _parse_python_lock),
    ("package-lock.json", _parse_package_lock),
    ("yarn.lock", _parse_yarn_lock),
    ("pnpm-lock.yaml", _parse_pnpm_lock),
    ("bun.lock", _parse_bun_lock),
    ("Pipfile.lock", _parse_pipfile_lock),
    ("requirements.txt", _parse_requirements_txt),
    ("go.sum", _parse_go_sum),
    ("Cargo.lock", _parse_cargo_lock),
    ("pubspec.lock", _parse_pubspec_lock),
    ("Gemfile.lock", _parse_gemfile_lock),
    ("composer.lock", _parse_composer_lock),
    ("packages.lock.json", _parse_packages_lock_json),
    ("gradle.lockfile", _parse_gradle_lockfile),
]


# What a native scanner's run covers, npm audit's or pnpm audit's, pip-audit's or uv audit's.
OWN_LOCKFILES = {
    "npm": ["package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock"],
    "python": ["uv.lock", "poetry.lock", "Pipfile.lock", "requirements.txt"],
}


# The file to point at for each ecosystem's alerts: the first one the project has.
_HOLDERS = {
    "PyPI": ("uv.lock", "poetry.lock", "Pipfile.lock", "requirements.txt"),
    "npm": ("package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock"),
    "Go": ("go.mod", "go.sum"),
    "crates.io": ("Cargo.lock",),
    "Pub": ("pubspec.lock",),
    "RubyGems": ("Gemfile.lock",),
    "Packagist": ("composer.lock",),
    "NuGet": ("packages.lock.json",),
    "Maven": ("gradle.lockfile",),
}


def _holder(project: Path, ecosystem: str) -> str:
    names = _HOLDERS.get(ecosystem, ())
    return next((name for name in names if (project / name).exists()), "")


def other_lockfiles(project: Path, covered: set[str]) -> list[str]:
    """The project's lockfiles that the native scanners of the ``covered`` ecosystems ("npm",
    "python") do not read: ``composer.lock``, ``Gemfile.lock``, ``go.sum``, ``Cargo.lock``, and
    ``yarn.lock`` and ``bun.lock`` where neither npm nor pnpm runs."""
    read = {name for ecosystem in covered for name in OWN_LOCKFILES[ecosystem]}
    return [name for name, _ in _LOCKFILE_PARSERS if name not in read and (project / name).exists()]


def requirement_variants(project: Path) -> list[Path]:
    """Requirement files other than ``requirements.txt``: ``requirements-*.txt`` and
    ``requirements/*.txt``.

    Development files (``requirements-dev.txt``, ``requirements/test.txt``) are left out
    unless they are all the project has, as the pip-audit path does.
    """
    files = requirement_files(project)
    kept = [f for f in files if not is_tooling_requirements(f)] or files
    return [f for f in kept if f != project / "requirements.txt"]


def detect_lockfiles(project: Path) -> list[tuple[Path, str]]:
    """Find all lockfiles in a project directory.

    Returns list of (path, lockfile_name) tuples; a requirement variant is named by its
    path relative to the project.
    """
    found: list[tuple[Path, str]] = []
    for lockfile_name, _ in _LOCKFILE_PARSERS:
        path = project / lockfile_name
        if path.exists():
            found.append((path, lockfile_name))
    found += [(f, f.relative_to(project).as_posix()) for f in requirement_variants(project)]
    return found


def parse_runtimes(project: Path) -> list[PackageInfo]:
    """The runtimes a ``pnpm-lock.yaml`` pins (``node@runtime:22.10.0``).

    pnpm downloads them from their own site, so they are kept apart from npm's packages.
    """
    from depquiet.pnpm_lock import parse_pnpm_lock

    try:
        lock = parse_pnpm_lock(project / "pnpm-lock.yaml")
    except (OSError, ValueError):
        return []
    return [(name, version, PNPM_RUNTIME) for name, version in lock.runtimes]


def parse_lockfiles(
    project: Path,
    unreadable: list[str] | None = None,
    only: list[str] | None = None,
    *,
    released: bool = False,
) -> list[PackageInfo]:
    """Parse all lockfiles in a project, or those named in ``only``, deduplicated.

    A package from git, a URL or a file counts by its version number, unless ``released`` asks
    only for what a registry published. A lockfile that cannot be parsed is skipped; its name
    is appended to ``unreadable`` so the caller can refuse to present the rest as a full scan.
    """
    all_packages: list[PackageInfo] = []
    seen: set[str] = set()

    sources: list[tuple[str, Path, Any]] = [
        (name, project / name, parser) for name, parser in _LOCKFILE_PARSERS
    ]
    sources += [
        (f.relative_to(project).as_posix(), f, _parse_requirements_txt)
        for f in requirement_variants(project)
    ]
    for lockfile_name, path, parser_func in sources:
        if path.exists() and (only is None or lockfile_name in only):
            try:
                packages = parser_func(path)
            except (ValueError, KeyError, IndexError, TypeError, AttributeError, OSError) as e:
                if unreadable is not None:
                    unreadable.append(f"{lockfile_name} ({e})")
                continue
            for pkg in packages:
                key = f"{pkg[2]}:{pkg[0]}@{pkg[1]}"
                if key not in seen:
                    seen.add(key)
                    all_packages.append(pkg)

    others = [] if released else elsewhere.numbered(elsewhere.read(project, only))
    return all_packages + [p for p in others if f"{p[2]}:{p[0]}@{p[1]}" not in seen]


# ---------------------------------------------------------------------------
# OSV.dev API
# ---------------------------------------------------------------------------

_SEVERITY_MAP: dict[str, Severity] = {
    "CRITICAL": Severity.CRITICAL,
    "HIGH": Severity.HIGH,
    "MODERATE": Severity.MODERATE,
    "MEDIUM": Severity.MODERATE,
    "LOW": Severity.LOW,
}


def _cvss3_base_score(vector: str) -> float | None:
    """Compute CVSS 3.0/3.1 Base using FIRST's section 7.1 equations.

    https://www.first.org/cvss/v3.1/specification-document#7-CVSS-v31-Equations
    Temporal/environmental metrics do not lower the advisory's Base severity.
    """
    parts = vector.split("/")
    if parts[0] not in ("CVSS:3.0", "CVSS:3.1"):
        return None
    try:
        metrics = dict(part.split(":") for part in parts[1:])
        if len(metrics) != len(parts) - 1 or metrics["S"] not in ("U", "C"):
            return None
        changed = metrics["S"] == "C"
        av = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}[metrics["AV"]]
        ac = {"L": 0.77, "H": 0.44}[metrics["AC"]]
        pr = {"N": 0.85, "L": 0.68 if changed else 0.62, "H": 0.5 if changed else 0.27}[
            metrics["PR"]
        ]
        ui = {"N": 0.85, "R": 0.62}[metrics["UI"]]
        impact_values = {"H": 0.56, "L": 0.22, "N": 0.0}
        c, i, a = (impact_values[metrics[key]] for key in ("C", "I", "A"))
    except (KeyError, ValueError):
        return None
    iss = 1 - (1 - c) * (1 - i) * (1 - a)
    impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if changed else 6.42 * iss
    if impact <= 0:
        return 0.0
    exploitability = 8.22 * av * ac * pr * ui
    base = min((1.08 if changed else 1) * (impact + exploitability), 10)
    # FIRST Appendix A avoids floating-point errors when rounding up to tenths.
    scaled = round(base * 100000)
    return ((scaled + 9999) // 10000) / 10


def osv_severity(vuln_data: dict[str, Any]) -> Severity | None:
    """Extract severity from OSV vulnerability data; None when it gives none."""
    # database_specific may have severity
    db_specific = vuln_data.get("database_specific", {})
    sev = db_specific.get("severity", "")
    if sev and sev.upper() in _SEVERITY_MAP:
        return _SEVERITY_MAP[sev.upper()]

    # CVSS from severity[] array: the API normally supplies vectors, not numbers.
    scores: list[float] = []
    for sev_entry in vuln_data.get("severity", []):
        score_str = sev_entry.get("score", "")
        if score_str:
            score: float | None
            try:
                score = float(score_str)
            except (ValueError, TypeError):
                score = _cvss3_base_score(str(score_str))
            if score is not None and 0 <= score <= 10:
                scores.append(score)
    if scores:
        score = max(scores)
        if score >= 9.0:
            return Severity.CRITICAL
        if score >= 7.0:
            return Severity.HIGH
        if score >= 4.0:
            return Severity.MODERATE
        return Severity.LOW if score > 0 else Severity.INFO
    # A vector depquiet cannot score (CVSS v4, say) makes the severity unknown, not
    # moderate: the alert is kept with severity_known=False and reported as
    # "unknown". It used to end the whole scan, which hid every other alert
    # (textual's poetry.lock, PYSEC-2026-4320, Blocker Index study 2026-11-27).
    return None


def _vkey(version: str) -> tuple[Any, ...] | None:
    """A loose sort key: the release numbers, 0 for a pre-release or 1 otherwise, then the
    number of a patch to that release (Composer's ``2.4.7-p8``)."""
    match = re.match(r"v?(\d+(?:\.\d+)*)(.*)", version.strip())
    if not match:
        return None
    parts = [int(p) for p in match[1].split(".")]
    while len(parts) > 1 and parts[-1] == 0:
        parts.pop()
    rest = match[2].lstrip(".-+_").lower()
    pre = bool(rest) and not re.match(r"(post|patch|pl|p\d|\d)", rest)
    patch = re.match(r"(?:post|patch|pl|p)[.-]?(\d+)", rest)
    return (tuple(parts), 0 if pre else 1, int(patch[1]) if patch else 0)


def _extract_fix_version(
    vuln_data: dict[str, Any], package_name: str, installed: str = "", ecosystem: str = ""
) -> str:
    """The release that fixes ``installed``, from OSV affected[].ranges[].events[].

    An advisory has one range per release branch (kyverno: 1.16 fixed in 1.16.4, 1.17
    in a 1.17 release). The fix is the one of the range that holds ``installed``; else
    the lowest fixed release above it; else nothing, never a release below it (the
    first range's fix used to be shown, "update to 1.16.4" for kyverno 1.17.1).

    With ``ecosystem``, the ranges for a package of that name in another registry do not count
    (npm's fix used to be shown for PyPI's langsmith: "update to 0.5.19", not 0.7.31), and
    ``flask_cors`` is ``flask-cors``.
    """
    fixes: list[str] = []
    key = _vkey(installed) if installed else None
    for affected in vuln_data.get("affected", []):
        pkg = affected.get("package", {})
        if not same_registry(pkg, ecosystem) or package_key(
            pkg.get("name", ""), ecosystem
        ) != package_key(package_name, ecosystem):
            continue
        for range_info in affected.get("ranges", []):
            low: tuple[Any, ...] | None = None
            for event in range_info.get("events", []):
                if "introduced" in event:
                    low = _vkey(str(event["introduced"]) or "0") or ((0,), 1)
                fixed = str(event.get("fixed", ""))
                if not fixed:
                    if "last_affected" in event:
                        low = None
                    continue
                fixes.append(fixed)
                high = _vkey(fixed)
                if key is not None and low is not None and high is not None and low <= key < high:
                    return fixed
                low = None
    if not fixes:
        return ""
    if key is None:
        return fixes[0]
    above = [f for f in fixes if (k := _vkey(f)) is not None and k > key]
    return min(above, key=lambda f: _vkey(f) or ((0,), 0)) if above else ""


def _osv_request(req: urllib.request.Request, timeout: int) -> dict[str, Any]:
    """Read one OSV response, preserving lookup failures as scan failures."""
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read())
    except (OSError, ValueError) as e:
        raise ScanError(f"could not query OSV.dev ({e}).") from e
    if not isinstance(data, dict) or "error" in data:
        raise ScanError("OSV.dev returned an invalid response.")
    return data


def query_osv_batch(
    packages: list[PackageInfo], timeout: int = 30, prefix: str = ""
) -> dict[str, Any]:
    """Query package versions and hydrate every advisory with its full record, or only those
    whose id starts with ``prefix``.

    ``querybatch`` only returns advisory IDs and modification timestamps. The
    detail endpoint supplies severity, aliases, fixes and descriptions needed
    for triage. Pagination and 1000-query batches must both complete before a
    report can be treated as scanned.
    """
    all_results: list[dict[str, Any]] = [{"vulns": []} for _ in packages]
    wanted: list[tuple[int, str]] = []
    for start in range(0, len(packages), 1000):
        pending: list[tuple[int, dict[str, Any]]] = [
            (start + i, {"version": version, "package": {"name": name, "ecosystem": ecosystem}})
            for i, (name, version, ecosystem) in enumerate(packages[start : start + 1000])
        ]
        seen_tokens: set[tuple[int, str]] = set()
        while pending:
            req = urllib.request.Request(
                _OSV_BATCH_URL,
                data=json.dumps({"queries": [query for _, query in pending]}).encode(),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            response = _osv_request(req, timeout)
            results = response.get("results")
            if not isinstance(results, list) or len(results) != len(pending):
                raise ScanError("OSV.dev returned an incomplete batch response.")
            next_pending: list[tuple[int, dict[str, Any]]] = []
            for (index, query), result in zip(pending, results, strict=True):
                if not isinstance(result, dict) or not isinstance(result.get("vulns", []), list):
                    raise ScanError("OSV.dev returned an invalid package result.")
                for stub in result.get("vulns", []):
                    vuln_id = stub.get("id") if isinstance(stub, dict) else None
                    if not isinstance(vuln_id, str) or not vuln_id:
                        raise ScanError("OSV.dev returned an advisory without an ID.")
                    if not vuln_id.startswith(prefix):
                        continue
                    wanted.append((index, vuln_id))
                token = result.get("next_page_token")
                if token:
                    if not isinstance(token, str) or (index, token) in seen_tokens:
                        raise ScanError("OSV.dev returned an invalid pagination token.")
                    seen_tokens.add((index, token))
                    next_pending.append((index, {**query, "page_token": token}))
            pending = next_pending
    with ThreadPoolExecutor(8) as pool:
        each = list(dict.fromkeys(vuln_id for _, vuln_id in wanted))
        details = dict(zip(each, pool.map(lambda i: osv_record(i, timeout), each), strict=True))
    for index, vuln_id in wanted:
        all_results[index]["vulns"].append(details[vuln_id])
    return {"results": all_results}


def osv_record(vuln_id: str, timeout: int = 30) -> dict[str, Any]:
    """OSV.dev's full record of one advisory."""
    url = _OSV_VULN_URL + urllib.parse.quote(vuln_id, safe="")
    record = _osv_request(urllib.request.Request(url), timeout)
    if record.get("id") != vuln_id:
        raise ScanError(f"OSV.dev returned an invalid record for {vuln_id}.")
    return record


def osv_ids(packages: list[PackageInfo], timeout: int = 60) -> list[list[str]]:
    """The ids OSV.dev has for each package, without reading the records. A package without a
    version gets the ids of all its releases."""
    found: list[list[str]] = [[] for _ in packages]
    pending: list[tuple[int, str]] = [(i, "") for i in range(len(packages))]
    while pending:
        batch, pending = pending[:1000], pending[1000:]
        queries = []
        for i, token in batch:
            name, version, ecosystem = packages[i]
            query: dict[str, Any] = {"package": {"name": name, "ecosystem": ecosystem}}
            if version:
                query["version"] = version
            if token:
                query["page_token"] = token
            queries.append(query)
        req = urllib.request.Request(
            _OSV_BATCH_URL,
            data=json.dumps({"queries": queries}).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        results = _osv_request(req, timeout).get("results")
        if not isinstance(results, list) or len(results) != len(batch):
            raise ScanError("OSV.dev returned an incomplete batch response.")
        for (i, token), result in zip(batch, results, strict=True):
            found[i] += [str(stub.get("id")) for stub in result.get("vulns") or []]
            more = result.get("next_page_token")
            if more and more != token:
                pending.append((i, more))
    return found


def osv_records(name: str, ecosystem: str, timeout: int = 60) -> list[dict[str, Any]]:
    """OSV.dev's full record of every advisory about a package, whatever the release."""
    found: list[dict[str, Any]] = []
    query: dict[str, Any] = {"package": {"name": name, "ecosystem": ecosystem}}
    tokens: set[str] = set()
    while True:
        req = urllib.request.Request(
            _OSV_QUERY_URL,
            data=json.dumps(query).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        answer = _osv_request(req, timeout)
        found += [r for r in answer.get("vulns") or [] if isinstance(r, dict) and r.get("id")]
        token = answer.get("next_page_token")
        if not token:
            return found
        if token in tokens:
            raise ScanError("OSV.dev returned an invalid pagination token.")
        tokens.add(token)
        query["page_token"] = token


def parse_osv_response(
    response: dict[str, Any],
    packages: list[PackageInfo],
) -> list[Vulnerability]:
    """Convert OSV batch response into Vulnerability objects."""
    from depquiet.corrections import github_end  # it imports this module

    found: dict[str, Vulnerability] = {}

    results_list = response.get("results", [])
    for i, result in enumerate(results_list):
        if i >= len(packages):
            break
        pkg_name, pkg_version, ecosystem = packages[i]

        for osv_vuln in result.get("vulns", []):
            outside = github_end(osv_vuln, pkg_name, pkg_version, ecosystem)
            vuln_id = osv_vuln.get("id", "")

            # Prefer CVE alias over OSV ID
            cve = vuln_id
            for alias in osv_vuln.get("aliases", []):
                if alias.startswith("CVE-"):
                    cve = alias
                    break

            key = f"{cve}:{ecosystem}:{pkg_name}"
            named = [vuln_id, *osv_vuln.get("aliases", [])]
            # One alert per CVE and package. A record or a locked version that GitHub's own
            # range does cover replaces one that it leaves out, never the other way round.
            if key in found and (outside or not found[key].outside_range):
                continue

            summary = osv_vuln.get("summary", "")
            details = osv_vuln.get("details", "")
            title = summary or short_title(details, 200) or cve

            measured = osv_severity(osv_vuln)
            fix_version = _extract_fix_version(osv_vuln, pkg_name, pkg_version, ecosystem)
            bad = malware.marked(named, malware.weaknesses(osv_vuln), summary)
            if bad and malware.placeholder(pkg_version):
                continue
            if bad and measured is None:
                # The malicious-packages database gives no severity; GitHub's advisories for
                # the same releases say critical.
                measured = Severity.CRITICAL

            # URL: prefer the first reference of type WEB or ADVISORY
            url = ""
            for ref in osv_vuln.get("references", []):
                ref_type = ref.get("type", "")
                if ref_type in ("WEB", "ADVISORY"):
                    url = ref.get("url", "")
                    break
            if not url:
                refs = osv_vuln.get("references", [])
                url = refs[0].get("url", "") if refs else ""
            if vuln_id.startswith(malware.PREFIX):
                url = f"https://osv.dev/vulnerability/{vuln_id}"

            found[key] = Vulnerability(
                cve=cve,
                package=pkg_name,
                version=pkg_version,
                severity=measured or Severity.MODERATE,
                title=short_title(title, 200),
                url=url,
                fix_version=fix_version,
                is_direct=True,
                severity_known=measured is not None,
                outside_range=outside,
                malware=bad,
                every_release=bad and malware.every_release(osv_vuln, pkg_name, ecosystem),
                aliases=[i for i in named if i != cve] if bad else [],
                ecosystem=ecosystem,
                advisory_ids=named,
            )

    return list(found.values())


def osv_alerts(
    packages: list[PackageInfo], apps: list[applications.Application] | None = None
) -> list[Vulnerability]:
    """Every alert OSV.dev has for ``packages``, and for the applications among them or in
    ``apps``, which its advisories know by another name."""
    try:
        vulns: list[Vulnerability] = []
        for i in range(0, len(packages), 1000):
            batch = packages[i : i + 1000]
            vulns.extend(parse_osv_response(query_osv_batch(batch), batch))
        for app in applications.distinct([*applications.among(packages), *(apps or [])]):
            for named in app.named if app.released else ():
                asked = [(named, app.version, _ECOSYSTEM_PACKAGIST)]
                vulns.extend(_application_alerts(app, asked, packages, vulns))
    except (OSError, json.JSONDecodeError, urllib.error.URLError) as e:
        raise ScanError(f"could not reach OSV.dev ({e}).") from e
    return vulns


def _application_alerts(
    app: applications.Application,
    asked: list[PackageInfo],
    packages: list[PackageInfo],
    reported: list[Vulnerability],
) -> list[Vulnerability]:
    """The alerts OSV.dev has for ``app`` under the name ``asked``, without the ones reported.

    An advisory that also names a locked package was matched, or ruled out, by that name.
    """
    locked = {name.lower() for name, _, ecosystem in packages if ecosystem == _ECOSYSTEM_PACKAGIST}
    seen = {v.cve for v in reported}
    kept = [
        record
        for record in query_osv_batch(asked)["results"][0].get("vulns", [])
        if not locked
        & {a.get("package", {}).get("name", "").lower() for a in record.get("affected", [])}
    ]
    return [
        replace(vuln, package=app.package, application=app.title, advisory_name=asked[0][0])
        for vuln in parse_osv_response({"results": [{"vulns": kept}]}, asked)
        if vuln.cve not in seen
    ]


class OsvScanner:
    """Standalone vulnerability scanner using lockfiles + OSV.dev."""

    name = "osv"

    @staticmethod
    def detect(project: Path) -> bool:
        """Detect if any supported lockfile exists, or an application depquiet knows."""
        return len(detect_lockfiles(project)) > 0 or bool(applications.at(project))

    @staticmethod
    def parse(audit_json: dict[str, Any], project: Path) -> list[Vulnerability]:
        """Parse pre-fetched OSV response. Not typically used directly."""
        # This would need the packages list context, so it's a no-op
        # for the JSON piping path. OSV is used via scan().
        return []

    @classmethod
    def scan_checked(
        cls, project: Path, only: list[str] | None = None, *, application: bool = True
    ) -> list[Vulnerability]:
        """Like :meth:`scan`, but raise ScanError if any OSV.dev query fails.

        A partial or failed lookup must not read as "no vulnerabilities". ``only`` names the
        lockfiles to read, when other scanners read the rest; ``application``, whether to look
        up the application the project is, which one of them does.
        """
        unreadable: list[str] = []
        packages = parse_lockfiles(project, unreadable, only)
        if unreadable:
            # Scanning the lockfiles that did parse would look like a full report.
            raise ScanError("could not read " + "; ".join(unreadable) + ".")
        apps = applications.at(project) if application else []
        if not packages and not apps:
            if elsewhere.read(project, only):
                return []  # nothing but git, a fork or a file: the engine asks about those
            held = " and ".join(name for name in only or [] if (project / name).exists())
            raise ScanError(
                f"{held} gives no exact version."
                if held
                else "found lockfiles but could not read any packages from them."
            )
        alerts = osv_alerts(packages, apps)
        # Malware is in a registry's release. A repository of that name is something else.
        apart = set(packages) - set(parse_lockfiles(project, only=only, released=True))
        alerts = [
            a for a in alerts if not (a.malware and (a.package, a.version, a.ecosystem) in apart)
        ]
        holders = {pkg: _holder(project, pkg[2]) for pkg in packages}
        files = {app.title: app.file for app in apps if (project / app.file).is_file()}
        for vuln in alerts:
            vuln.manifest = holders.get((vuln.package, vuln.version, vuln.ecosystem)) or files.get(
                vuln.application, ""
            )
        return alerts

    @classmethod
    def scan(cls, project: Path) -> list[Vulnerability]:
        """Scan lockfiles, raising ScanError instead of returning partial results."""
        if not cls.detect(project):
            return []
        return cls.scan_checked(project)
