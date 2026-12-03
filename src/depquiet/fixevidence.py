"""Where an advisory's fix lands, and whether the project's imports load that code.

An advisory names a package; its fix commit names files. urwid's
CVE-2026-103022 is fixed in ``urwid/display/web.py`` (commit b79d9a9), and
``import urwid`` never loads that module: urwid's ``__init__`` maps
``web_display`` to it and imports it only when that attribute is used.
Of the 2,746 PyPI advisories GitHub reviewed that were published in 2026 (as of
November 28), 1,639 (60%) link a fix commit on GitHub.

This is evidence, never a verdict: nothing here filters or hides an alert. A
fix can land in a module other than the one with the bug, and code can be
loaded in ways a static reading does not see (a computed import name read
from a setting, a plugin chosen at run time).

Per advisory:

1. Fix commits: the GitHub commit links in its OSV record (OSV.dev; GitHub's
   advisory API for a GHSA id when OSV.dev does not answer).
2. Files: what each commit changed, from GitHub's API or a ``git fetch`` of
   the commit. A commit never changes, so the answer is cached for good.
3. Modules: each changed ``.py`` file that the installed package ships, by its
   path in the package's ``RECORD``. Tests, docs and build files are skipped.
4. What loads it: every module the project's code imports (tests excluded)
   and, from those, everything imported at import time in the installed
   environment (``.venv``): module-level imports and the parents of each
   module. Then what could load a module later: an import inside a function,
   a module that imports by computed name and names it (urwid's lazy loaders),
   an entry point, the dotted name in the project's files.
"""

from __future__ import annotations

import ast
import json
import os
import re
import shutil
import subprocess
import sys
import sysconfig
import tempfile
import time
import urllib.error
import urllib.request
import warnings
from collections import deque
from collections.abc import Callable, Iterable, Iterator
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from functools import lru_cache, partial
from pathlib import Path
from typing import Any

from depquiet.filters.dynamic_imports import python_dynamic_imports
from depquiet.filters.reachability import _source_files, is_test_path
from depquiet.fixsymbols import (
    Change,
    Index,
    Lazy,
    Pending,
    Reading,
    Ref,
    SymbolEvidence,
    diff_change,
    read_module,
)
from depquiet.fixsymbols import judge as judge_symbols
from depquiet.pynames import pep503

CACHE_DIR = Path.home() / ".cache" / "depquiet" / "fix-evidence"
HTTP_STATUS = "__http_status__"
ADVISORY_TTL = 7 * 24 * 3600
PYTHON_MANAGERS = {"pip", "uv", "poetry"}
_VENV_DIRS = (".venv", "venv", "env", ".env")
_CONFIG_SUFFIXES = {".toml", ".cfg", ".ini", ".yaml", ".yml", ".json", ".env"}

_COMMIT = re.compile(
    r"https?://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)/"
    r"(?:pull/\d+/)?commits?/([0-9a-fA-F]{7,40})(?:[/?#.].*)?$"
)
# Files a fix touches that never run in the installed package.
_NOT_SHIPPED_DIRS = {
    "test",
    "tests",
    "testing",
    "doc",
    "docs",
    "examples",
    "example",
    "benchmarks",
    "bench",
    ".github",
    "scripts",
    "tools",
    "ci",
}
_NOT_SHIPPED_FILES = {"setup.py", "conftest.py", "noxfile.py", "tasks.py", "fabfile.py"}
_TEXT_SUFFIXES = {".md", ".rst", ".txt", ".toml", ".cfg", ".ini", ".yml", ".yaml", ".lock"}
_NATIVE_SUFFIXES = {".c", ".h", ".cc", ".cpp", ".hpp", ".pyx", ".pxd", ".rs", ".go", ".f90"}

# Strongest first: the verdict of an advisory is the strongest of its modules.
# Function-level evidence stops after this long on one project (posthog loads
# thousands of modules); the rest say "can't tell".
SYMBOL_BUDGET = 900
_WORD = re.compile(r"[A-Za-z_]\w*")

RANK = {"imported": 5, "loaded": 4, "on_demand": 3, "unknown": 2, "not_loaded": 1}

Fetch = Callable[[str, dict[str, str]], Any]
Git = Callable[[str, str], list[tuple[str, str]] | None]


@dataclass(frozen=True)
class Commit:
    owner: str
    repo: str
    sha: str

    @property
    def url(self) -> str:
        return f"https://github.com/{self.owner}/{self.repo}/commit/{self.sha}"

    @property
    def short(self) -> str:
        return self.sha[:7]


@dataclass
class FixEvidence:
    """What the fix of one advisory changed, and whether the project loads it.

    verdict is one of:
    - imported: the project's code imports a changed module (or uses a name
      that loads it);
    - loaded: importing what the project imports loads a changed module;
    - on_demand: not loaded at import, but something loaded can load it later
      (an import inside a function, a lazy loader whose name is used, an entry
      point, a mention in the project's files);
    - not_loaded: no changed module is loaded by the project's imports, and
      nothing found can load one later;
    - unknown: the analysis cannot say (no environment, compiled code, a fix
      file the installed version does not have, a module that did not parse);
    - no_commit: the advisory links no fix commit on GitHub;
    - unavailable: the advisory or its commits could not be fetched.
    """

    advisory: str
    verdict: str
    detail: str
    commits: list[str] = field(default_factory=list)
    files: list[str] = field(default_factory=list)
    modules: list[str] = field(default_factory=list)
    chain: list[str] = field(default_factory=list)
    checked_version: str = ""
    # For a loaded or loadable fix: whether anything that runs refers to the
    # functions it changes (depquiet.fixsymbols).
    functions: SymbolEvidence | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "advisory": self.advisory,
            "verdict": self.verdict,
            "detail": self.detail,
            "commits": self.commits,
            "files": self.files,
            "modules": self.modules,
            "chain": self.chain,
            "checked_version": self.checked_version,
            "functions": self.functions.to_dict() if self.functions else None,
        }

    def line(self) -> str:
        """One terminal line, without the leading marker."""
        files = _first(self.files, 2) if self.files else ""
        head = f"fix changes {files}" if files else "fix"
        return f"{head}: {self.detail}"


def _first(items: list[str], n: int) -> str:
    shown = ", ".join(items[:n])
    return shown + (f" and {len(items) - n} more" if len(items) > n else "")


# --------------------------------------------------------------------- network


def _get_json(url: str, headers: dict[str, str]) -> Any:
    """The JSON at ``url``, or None when it cannot be fetched or read."""
    request = urllib.request.Request(url, headers={"User-Agent": "depquiet", **headers})
    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            return json.load(response)
    except urllib.error.HTTPError as error:
        # An answer, not a failure: 404 is "no such advisory", 403/429 a rate limit.
        return {HTTP_STATUS: error.code}
    except (urllib.error.URLError, OSError, ValueError, TimeoutError):
        return None


def _git_files(url: str, sha: str) -> list[tuple[str, str]] | None:
    """(status, path) for each file ``sha`` changed, from a shallow ``git fetch``."""
    if not re.fullmatch(r"[0-9a-f]{40}", sha):
        return None  # a fetch by commit needs the full id
    with tempfile.TemporaryDirectory(prefix="depquiet-fix-") as tmp:
        env = {**os.environ, "GIT_TERMINAL_PROMPT": "0"}

        def git(*args: str) -> subprocess.CompletedProcess[str]:
            return subprocess.run(
                ["git", "-C", tmp, *args],
                capture_output=True,
                text=True,
                timeout=90,
                env=env,
                check=False,
            )

        try:
            if git("init", "-q").returncode:
                return None
            fetched = git("fetch", "-q", "--depth=2", "--filter=blob:none", url, sha)
            if fetched.returncode:
                return None
            # Against the first parent: diff-tree prints nothing for a merge commit.
            diff = git("diff", "--name-status", "-M", "FETCH_HEAD^1", "FETCH_HEAD")
            if diff.returncode:  # a root commit has no parent
                diff = git("diff-tree", "-r", "--root", "--name-status", "FETCH_HEAD")
        except (OSError, subprocess.TimeoutExpired):
            return None
        if diff.returncode:
            return None
        out = []
        for row in diff.stdout.splitlines():
            parts = row.split("\t")
            if len(parts) >= 2:
                out.append((_status(parts[0]), parts[-1]))
        return out


def _get_text(url: str) -> str | None:
    """The text at ``url``; "" for a 404 (no such file there), None on failure."""
    request = urllib.request.Request(url, headers={"User-Agent": "depquiet"})
    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            return str(response.read(4_000_000).decode("utf-8", errors="replace"))
    except urllib.error.HTTPError as error:
        return "" if error.code == 404 else None
    except (urllib.error.URLError, OSError, ValueError, TimeoutError):
        return None


def _git_parent(url: str, sha: str) -> str | None:
    """The first parent of ``sha``, from a shallow ``git fetch``."""
    if not re.fullmatch(r"[0-9a-f]{40}", sha):
        return None
    with tempfile.TemporaryDirectory(prefix="depquiet-fix-") as tmp:
        env = {**os.environ, "GIT_TERMINAL_PROMPT": "0"}
        try:
            for args in (
                ["init", "-q"],
                ["fetch", "-q", "--depth=2", "--filter=blob:none", url, sha],
            ):
                done = subprocess.run(
                    ["git", "-C", tmp, *args], capture_output=True, timeout=90, env=env
                )
                if done.returncode:
                    return None
            parent = subprocess.run(
                ["git", "-C", tmp, "rev-parse", "FETCH_HEAD^1"],
                capture_output=True,
                text=True,
                timeout=30,
                env=env,
            )
        except (OSError, subprocess.TimeoutExpired):
            return None
        found = parent.stdout.strip()
        return found if parent.returncode == 0 and re.fullmatch(r"[0-9a-f]{40}", found) else None


def _status(code: str) -> str:
    return {"A": "added", "D": "removed", "R": "renamed", "C": "copied"}.get(code[:1], "modified")


class Sources:
    """Advisory records and commit files, from the network with a disk cache."""

    def __init__(
        self,
        cache_dir: Path | None = None,
        *,
        fetch: Fetch = _get_json,
        git: Git = _git_files,
        token: str | None = None,
        fetch_text: Callable[[str], str | None] | None = None,
        git_parent: Callable[[str, str], str | None] | None = None,
    ) -> None:
        self.cache_dir = cache_dir or CACHE_DIR
        self.fetch = fetch
        self.git = git
        # Looked up when called, so tests can replace the module's functions.
        self.fetch_text = fetch_text or (lambda url: _get_text(url))
        self.git_parent = git_parent or (lambda url, sha: _git_parent(url, sha))
        self.token = (
            token
            if token is not None
            else os.environ.get("DEPQUIET_GITHUB_TOKEN")
            or os.environ.get("GITHUB_TOKEN")
            or os.environ.get("GH_TOKEN")
            or ""
        )
        # Set when GitHub's API refused once (rate limit): the rest go by git.
        self.api_refused = False

    def _cache(self, *parts: str) -> Path:
        return self.cache_dir.joinpath(*[re.sub(r"[^A-Za-z0-9_.-]", "_", p) for p in parts])

    def _read(self, path: Path, ttl: float | None) -> Any:
        try:
            if ttl is not None and time.time() - path.stat().st_mtime > ttl:
                return None
            return json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None

    def _write(self, path: Path, data: Any) -> None:
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(data), encoding="utf-8")
        except OSError:
            pass  # a cache that cannot be written only costs a fetch next time

    def _github_headers(self) -> dict[str, str]:
        headers = {"Accept": "application/vnd.github+json"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        return headers

    def references(self, ids: list[str]) -> list[str] | None:
        """Every reference URL of the advisory under any of ``ids``; None if none answered."""
        urls: list[str] = []
        answered = False
        for advisory in ids:
            path = self._cache("advisories", f"{advisory}.json")
            refs = self._read(path, ADVISORY_TTL)
            if not isinstance(refs, list):
                refs = self._fetch_references(advisory)
                if refs is None:
                    continue
                self._write(path, refs)
            answered = True
            urls += [u for u in refs if isinstance(u, str) and u not in urls]
        return urls if answered else None

    def _fetch_references(self, advisory: str) -> list[str] | None:
        record = self.fetch(f"https://api.osv.dev/v1/vulns/{advisory}", {})
        if isinstance(record, dict) and isinstance(record.get("references"), list):
            return [
                r["url"]
                for r in record["references"]
                if isinstance(r, dict) and isinstance(r.get("url"), str)
            ]
        osv_missing = isinstance(record, dict) and record.get(HTTP_STATUS) == 404
        if advisory.startswith("GHSA-") and not self.api_refused:
            answer = self.fetch(
                f"https://api.github.com/advisories/{advisory}", self._github_headers()
            )
            if isinstance(answer, dict) and isinstance(answer.get("references"), list):
                return [r for r in answer["references"] if isinstance(r, str)]
            if isinstance(answer, dict) and answer.get(HTTP_STATUS) in (403, 429):
                self.api_refused = True
            elif isinstance(answer, dict) and answer.get(HTTP_STATUS) == 404 and osv_missing:
                return []
            return None
        return [] if osv_missing else None

    def files(self, commit: Commit) -> list[tuple[str, str]] | None:
        """(status, path) for each file the commit changed, or None."""
        path = self._cache("commits", commit.owner, commit.repo, f"{commit.sha}.json")
        cached = self._read(path, None)
        if isinstance(cached, list):
            return [(s, p) for s, p in cached]
        found: list[tuple[str, str]] | None = None
        if not self.api_refused:
            data = self.fetch(
                f"https://api.github.com/repos/{commit.owner}/{commit.repo}/commits/{commit.sha}",
                self._github_headers(),
            )
            if isinstance(data, dict) and isinstance(data.get("files"), list):
                found = [
                    (str(f.get("status", "modified")), f["filename"])
                    for f in data["files"]
                    if isinstance(f, dict) and isinstance(f.get("filename"), str)
                ]
            elif isinstance(data, dict) and data.get(HTTP_STATUS) in (403, 429):
                self.api_refused = True
        if found is None:
            found = self.git(f"https://github.com/{commit.owner}/{commit.repo}", commit.sha)
        if found:
            self._write(path, found)
        # No file at all is not an answer to keep: a commit changes something.
        return found or None

    def parent(self, commit: Commit) -> str | None:
        """The commit's first parent: the code the fix changed is in it."""
        path = self._cache("parents", commit.owner, commit.repo, f"{commit.sha}.json")
        cached = self._read(path, None)
        if isinstance(cached, str):
            return cached
        found: str | None = None
        if not self.api_refused:
            data = self.fetch(
                f"https://api.github.com/repos/{commit.owner}/{commit.repo}/commits/{commit.sha}",
                self._github_headers(),
            )
            if isinstance(data, dict) and isinstance(data.get("parents"), list):
                parents = [p.get("sha") for p in data["parents"] if isinstance(p, dict)]
                found = parents[0] if parents and isinstance(parents[0], str) else None
            elif isinstance(data, dict) and data.get(HTTP_STATUS) in (403, 429):
                self.api_refused = True
        if found is None:
            found = self.git_parent(f"https://github.com/{commit.owner}/{commit.repo}", commit.sha)
        if found:
            self._write(path, found)
        return found

    def text(self, commit: Commit, ref: str, path: str) -> str | None:
        """A file of the commit's repository at ``ref``: "" when it is not there."""
        cache = self._cache("blobs", commit.owner, commit.repo, ref, f"{path}.json")
        cached = self._read(cache, None)
        if isinstance(cached, str):
            return cached
        found = self.fetch_text(
            f"https://raw.githubusercontent.com/{commit.owner}/{commit.repo}/{ref}/{path}"
        )
        if found is not None:
            self._write(cache, found)
        return found


def fix_commits(references: Iterable[str]) -> list[Commit]:
    """The GitHub commits among an advisory's references, one per commit."""
    out: list[Commit] = []
    for url in references:
        match = _COMMIT.match(url.strip())
        if not match:
            continue
        commit = Commit(match[1], match[2].removesuffix(".git"), match[3].lower())
        if not any(
            c.owner.lower() == commit.owner.lower()
            and c.repo.lower() == commit.repo.lower()
            and (c.sha.startswith(commit.sha) or commit.sha.startswith(c.sha))
            for c in out
        ):
            out.append(commit)
    return out


# ------------------------------------------------------------- the environment


def _venv_sites(root: Path) -> list[Path]:
    out: list[Path] = []
    lib = root / "lib"
    if lib.is_dir():
        out += sorted(lib.glob("python3*/site-packages"))
    if (root / "Lib" / "site-packages").is_dir():
        out.append(root / "Lib" / "site-packages")
    return out


def project_site_dirs(project: Path) -> list[Path]:
    """site-packages of the project's own virtualenv (.venv, venv, env), if any."""
    out: list[Path] = []
    for name in _VENV_DIRS:
        out += _venv_sites(project / name)
    return out


def site_dirs(project: Path) -> list[Path]:
    """site-packages of the project's virtualenv; without one, of the running Python.

    Never both: the analysis follows imports through one environment, and a
    module found in depquiet's own would be another installation's code.
    """
    out = project_site_dirs(project)
    if out:
        return out
    for key in ("purelib", "platlib"):
        try:
            path = Path(sysconfig.get_paths()[key])
        except KeyError:
            continue
        if path.is_dir() and path not in out:
            out.append(path)
    return out


Sync = Callable[[Path, Path], str | None]


def _uv_sync(project: Path, target: Path) -> str | None:
    """``uv sync --frozen --no-install-project`` into ``target``; the error, or None.

    The project's folder is left as it was: the environment goes to ``target``,
    and ``--frozen`` neither writes nor checks the lock.
    """
    uv = shutil.which("uv")
    if uv is None:
        return "uv is not installed"
    env = {**os.environ, "UV_PROJECT_ENVIRONMENT": str(target)}
    env.pop("VIRTUAL_ENV", None)
    try:
        done = subprocess.run(
            [uv, "sync", "--frozen", "--no-install-project", "--quiet"],
            cwd=project,
            env=env,
            capture_output=True,
            text=True,
            timeout=900,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        return str(error)
    if done.returncode:
        lines = (done.stderr or done.stdout).strip().splitlines()
        return lines[-1] if lines else f"exit code {done.returncode}"
    return None


@dataclass
class Dist:
    name: str
    version: str
    site: Path
    files: list[str]  # RECORD paths, relative to site
    entry_points: str = ""


@lru_cache(maxsize=64)
def _dists(site: Path) -> dict[str, Dist]:
    out: dict[str, Dist] = {}
    try:
        infos = list(site.glob("*.dist-info"))
    except OSError:
        return out
    for info in infos:
        try:
            meta = (info / "METADATA").read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        name = re.search(r"^Name:\s*(.+)$", meta, re.M)
        version = re.search(r"^Version:\s*(.+)$", meta, re.M)
        if not name or not version:
            continue
        try:
            record = (info / "RECORD").read_text(encoding="utf-8", errors="replace")
        except OSError:
            record = ""
        try:
            entry_points = (info / "entry_points.txt").read_text(encoding="utf-8")
        except OSError:
            entry_points = ""
        files = [row.split(",")[0] for row in record.splitlines() if row.strip()]
        dist = Dist(name[1].strip(), version[1].strip(), site, files, entry_points)
        out[pep503(dist.name)] = dist
    return out


class Environment:
    """The installed packages one analysis reads: modules, sources, entry points."""

    def __init__(self, sites: list[Path]) -> None:
        self.sites = sites
        self._facts: dict[str, _Facts | None] = {}
        self._found: dict[str, _Module | None] = {}
        self._entry_points: list[tuple[str, str, str]] | None = None
        self._binary_hits: dict[tuple[str, str], bool | None] = {}

    def dist(self, name: str) -> Dist | None:
        for site in self.sites:
            found = _dists(site).get(pep503(name))
            if found is not None:
                return found
        return None

    def entry_points(self) -> list[tuple[str, str, str]]:
        """(distribution, group, entry point value) for every installed entry point."""
        if self._entry_points is not None:
            return self._entry_points
        out = []
        for site in self.sites:
            for dist in _dists(site).values():
                group = ""
                for row in dist.entry_points.splitlines():
                    row = row.strip()
                    if row.startswith("[") and row.endswith("]"):
                        group = row[1:-1].strip()
                    elif "=" in row and not row.startswith("#"):
                        out.append((dist.name, group, row.split("=", 1)[1].strip()))
        self._entry_points = out
        return out

    def find(self, name: str) -> _Module | None:
        if name in self._found:
            return self._found[name]
        found = None
        parts = name.split(".")
        if all(p.isidentifier() for p in parts):
            for site in self.sites:
                base = site.joinpath(*parts)
                if (base / "__init__.py").is_file():
                    found = _Module(name, base / "__init__.py", package=True)
                elif base.with_suffix(".py").is_file():
                    found = _Module(name, base.with_suffix(".py"))
                elif base.parent.is_dir() and (
                    binary := next(
                        iter(
                            [
                                *base.parent.glob(f"{parts[-1]}.*.so"),
                                *base.parent.glob(f"{parts[-1]}.*.pyd"),
                            ]
                        ),
                        None,
                    )
                ):
                    found = _Module(name, None, compiled=True, binary=binary)
                elif base.is_dir():
                    found = _Module(name, None, package=True)  # namespace package
                if found is not None:
                    break
        self._found[name] = found
        return found

    def names_in_binary(self, module: _Module, wanted: str) -> bool | None:
        """Whether a compiled module's file holds ``wanted`` as a string; None if unread.

        A C or Cython extension imports a module by its name, which is then a
        string in the binary. Not finding the name rules out an import by it.
        """
        if module.binary is None:
            return None
        key = (str(module.binary), wanted)
        if key not in self._binary_hits:
            try:
                if module.binary.stat().st_size > 64_000_000:
                    self._binary_hits[key] = None
                else:
                    data = module.binary.read_bytes()
                    last = wanted.rpartition(".")[2].encode()
                    self._binary_hits[key] = wanted.encode() in data or bool(
                        re.search(
                            rb"(?<![A-Za-z0-9_.])" + re.escape(last) + rb"(?![A-Za-z0-9_])", data
                        )
                    )
            except OSError:
                self._binary_hits[key] = None
        return self._binary_hits[key]

    def facts(self, module: _Module) -> _Facts | None:
        if module.path is None:
            return None
        if module.name not in self._facts:
            try:
                text = module.path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                self._facts[module.name] = None
            else:
                self._facts[module.name] = read_facts(text, module.package_name)
        return self._facts[module.name]


@dataclass(frozen=True)
class _Module:
    name: str
    path: Path | None
    package: bool = False
    compiled: bool = False
    binary: Path | None = None

    @property
    def package_name(self) -> str:
        return self.name if self.package else self.name.rpartition(".")[0]


# ------------------------------------------------------------ reading modules


@dataclass
class _Facts:
    """What one module's source says about loading other modules."""

    # Imported when the module runs: (module, line). A ``from a import b``
    # lists both a and a.b; only the ones that are modules count.
    eager: list[tuple[str, int]] = field(default_factory=list)
    # Imported inside a function: (module, line, function).
    lazy: list[tuple[str, int, str]] = field(default_factory=list)
    # Dotted names the code uses: imports, and attribute chains on imported names.
    refs: list[tuple[str, int]] = field(default_factory=list)
    stars: list[str] = field(default_factory=list)
    # String constants other than docstrings, and str -> str dict entries.
    literals: dict[str, int] = field(default_factory=dict)
    pairs: list[tuple[str, str, int]] = field(default_factory=list)
    all_names: set[str] = field(default_factory=set)
    # Names assigned outside functions (module and class level): an enum member
    # like dnspython's ``WKS = 11`` becomes a module name in a computed import.
    assigned: set[str] = field(default_factory=set)
    # Lines that import a module by a computed name.
    computed: list[int] = field(default_factory=list)
    # The same, with the function each one is in ("" at module level).
    computed_in: list[tuple[int, str]] = field(default_factory=list)
    parsed: bool = True


def _resolve(module: str | None, level: int, package: str) -> str | None:
    if not level:
        return module
    base = package.split(".") if package else []
    if level - 1 > len(base):
        return None
    base = base[: len(base) - (level - 1)]
    return ".".join([*base, module] if module else base) or None


def _is_type_checking(test: ast.expr) -> bool:
    return (isinstance(test, ast.Name) and test.id == "TYPE_CHECKING") or (
        isinstance(test, ast.Attribute) and test.attr == "TYPE_CHECKING"
    )


def _docstrings(tree: ast.AST) -> set[int]:
    ids: set[int] = set()
    for node in ast.walk(tree):
        body = getattr(node, "body", None)
        if isinstance(body, list) and body:
            first = body[0]
            if (
                isinstance(first, ast.Expr)
                and isinstance(first.value, ast.Constant)
                and isinstance(first.value.value, str)
            ):
                ids.add(id(first.value))
    return ids


def read_facts(text: str, package: str) -> _Facts:
    """Parse one module. ``package`` resolves its relative imports."""
    facts = _Facts()
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError):
        facts.parsed = False
        return facts
    bindings: dict[str, str] = {}

    def chain(node: ast.expr) -> str | None:
        attrs: list[str] = []
        while isinstance(node, ast.Attribute):
            attrs.append(node.attr)
            node = node.value
        if isinstance(node, ast.Name) and node.id in bindings:
            return ".".join([bindings[node.id], *reversed(attrs)])
        return None

    def visit(statements: list[ast.stmt], function: str) -> None:
        for stmt in statements:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                for deco in stmt.decorator_list:
                    expressions(deco, function)
                visit(stmt.body, f"{function}.{stmt.name}" if function else stmt.name)
                continue
            if isinstance(stmt, ast.If) and _is_type_checking(stmt.test):
                visit(stmt.orelse, function)
                continue
            if isinstance(stmt, ast.Import):
                for alias in stmt.names:
                    record(alias.name, stmt.lineno, function)
                    if alias.asname:
                        bindings[alias.asname] = alias.name
                    else:
                        bindings[alias.name.split(".")[0]] = alias.name.split(".")[0]
                continue
            if isinstance(stmt, ast.ImportFrom):
                base = _resolve(stmt.module, stmt.level, package)
                if base is None:
                    continue
                record(base, stmt.lineno, function)
                for alias in stmt.names:
                    if alias.name == "*":
                        facts.stars.append(base)
                        continue
                    full = f"{base}.{alias.name}"
                    record(full, stmt.lineno, function)
                    bindings[alias.asname or alias.name] = full
                continue
            if not function and isinstance(stmt, (ast.Assign, ast.AnnAssign)):
                targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
                facts.assigned.update(t.id for t in targets if isinstance(t, ast.Name))
            if (
                isinstance(stmt, ast.Assign)
                and len(stmt.targets) == 1
                and isinstance(stmt.targets[0], ast.Name)
            ):
                target = stmt.targets[0].id
                if target == "__all__" and isinstance(stmt.value, (ast.List, ast.Tuple)):
                    facts.all_names.update(
                        e.value
                        for e in stmt.value.elts
                        if isinstance(e, ast.Constant) and isinstance(e.value, str)
                    )
                bound = chain(stmt.value) if isinstance(stmt.value, ast.Attribute) else None
                if bound:
                    bindings[target] = bound
            for child in ast.iter_child_nodes(stmt):
                if isinstance(child, ast.stmt):
                    continue
                expressions(child, function)
            for name in ("body", "orelse", "finalbody"):
                block = getattr(stmt, name, None)
                if isinstance(block, list) and block and isinstance(block[0], ast.stmt):
                    visit(block, function)
            for handler in getattr(stmt, "handlers", []) or []:
                visit(handler.body, function)
            if isinstance(stmt, ast.Match):
                for case in stmt.cases:
                    visit(case.body, function)

    def record(module: str, line: int, function: str) -> None:
        facts.refs.append((module, line))
        if function:
            facts.lazy.append((module, line, function))
        else:
            facts.eager.append((module, line))

    def expressions(node: ast.AST, function: str) -> None:
        for sub in ast.walk(node):
            if isinstance(sub, ast.Attribute):
                found = chain(sub)
                if found:
                    facts.refs.append((found, sub.lineno))
            elif isinstance(sub, ast.Call):
                func = sub.func
                if (
                    isinstance(func, ast.Name)
                    and func.id == "getattr"
                    and len(sub.args) >= 2
                    and isinstance(sub.args[1], ast.Constant)
                    and isinstance(sub.args[1].value, str)
                ):
                    owner = (
                        chain(sub.args[0])
                        if isinstance(sub.args[0], (ast.Attribute, ast.Name))
                        else None
                    )
                    if isinstance(sub.args[0], ast.Name) and sub.args[0].id in bindings:
                        owner = bindings[sub.args[0].id]
                    if owner:
                        facts.refs.append((f"{owner}.{sub.args[1].value}", sub.lineno))
            elif isinstance(sub, ast.Dict):
                for key, value in zip(sub.keys, sub.values, strict=False):
                    if (
                        isinstance(key, ast.Constant)
                        and isinstance(key.value, str)
                        and isinstance(value, ast.Constant)
                        and isinstance(value.value, str)
                    ):
                        facts.pairs.append((key.value, value.value, sub.lineno))
            elif (
                isinstance(sub, ast.Constant)
                and isinstance(sub.value, str)
                and id(sub) not in docstrings
                and len(sub.value) < 200
            ):
                facts.literals.setdefault(sub.value, getattr(sub, "lineno", 0))

    docstrings = _docstrings(tree)
    if isinstance(tree, ast.Module):
        visit(tree.body, "")
    spans = [
        (node.lineno, getattr(node, "end_lineno", node.lineno) or node.lineno, node.name)
        for node in ast.walk(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    ]

    def enclosing(line: int) -> str:
        inside = [(end - start, name) for start, end, name in spans if start <= line <= end]
        return min(inside)[1] if inside else ""

    for observation in python_dynamic_imports(text):
        if observation.target is None:
            facts.computed.append(observation.line)
            facts.computed_in.append((observation.line, enclosing(observation.line)))
        else:
            bare = observation.target.lstrip(".")
            target = _resolve(bare or None, len(observation.target) - len(bare), package)
            if target:
                facts.lazy.append((target, observation.line, ""))
                facts.refs.append((target, observation.line))
    return facts


def _prefixes(name: str) -> list[str]:
    parts = name.split(".")
    return [".".join(parts[: i + 1]) for i in range(len(parts))]


def _hits(ref: str, module: str) -> bool:
    return ref == module or ref.startswith(module + ".")


# ------------------------------------------------------------------ analysis


@dataclass
class _ProjectFile:
    rel: str
    facts: _Facts
    text: str


class Analysis:
    """The project's imports and what they load, built once per scan."""

    def __init__(self, project: Path, env: Environment) -> None:
        self.project = project
        self.env = env
        self.files: list[_ProjectFile] = []
        self.unparsed: list[str] = []
        self.tests_skipped = False
        for path in _source_files(project, {".py"}):
            rel = path.relative_to(project)
            if is_test_path(rel):
                self.tests_skipped = True
                continue
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            facts = read_facts(text, "")
            if not facts.parsed:
                self.unparsed.append(rel.as_posix())
            self.files.append(_ProjectFile(rel.as_posix(), facts, text))
        self.config: list[tuple[str, str]] = []
        for path in _source_files(project, _CONFIG_SUFFIXES):
            rel = path.relative_to(project)
            if is_test_path(rel) or path.name in {"uv.lock", "package-lock.json"}:
                continue
            try:
                if path.stat().st_size > 1_000_000:
                    continue
                self.config.append((rel.as_posix(), path.read_text(errors="replace")))
            except OSError:
                continue
        # module -> (the module that imported it, where); None for the project's own imports
        self.parent: dict[str, tuple[str | None, str]] = {}
        self._later_cache: dict[str, tuple[str, str]] | None = None
        self._read: dict[str, Reading | None] = {}  # module -> its reading
        self._project_read: list[tuple[str, Reading | Pending]] | None = None
        self._words: dict[str, frozenset[str]] = {}
        self._indexes: dict[str, tuple[Index, list[tuple[str, Reading | Pending]], set[str]]] = {}
        self.symbol_seconds = 0.0  # time spent on function-level evidence
        self.symbol_deadline: float | None = None  # when it stops, on this project
        self._close()

    def read(self, name: str) -> Reading | None:
        """A loaded module's references by function (depquiet.fixsymbols), cached."""
        if name not in self._read:
            module = self.env.find(name)
            text = None
            if module is not None and module.path is not None:
                try:
                    text = module.path.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    text = None
            self._read[name] = (
                read_module(text, name, package=module.package)
                if text is not None and module is not None
                else None
            )
        return self._read[name]

    def symbol_index(
        self, dist: Dist
    ) -> tuple[Index, list[tuple[str, Reading | Pending]], set[str]]:
        """The vulnerable package's readings, everything else that runs, and which
        of the package's modules load: built once per package, for all its advisories."""
        key = dist.name
        if key not in self._indexes:
            tops = set(_top_levels(dist))
            package: dict[str, Reading] = {}
            for record in dist.files:
                if record.endswith(".py") and not record.startswith(".."):
                    name = _module_name(record)
                    reading = self.read(name)
                    if reading is not None:
                        package[name] = reading
            reachable = set(self.parent) | set(self._later())
            loaded = {name for name in package if name in reachable}
            outside = list(self.outside(tops))
            others = Lazy(
                [where for where, item in outside if isinstance(item, Pending)], self.read
            )
            self._indexes[key] = (Index(package, others), outside, loaded)
        return self._indexes[key]

    def words(self, name: str) -> frozenset[str]:
        """Every identifier in a module's text, cached: a quick test before parsing it."""
        if name not in self._words:
            module = self.env.find(name)
            text = ""
            if module is not None and module.path is not None:
                try:
                    text = module.path.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    text = ""
            self._words[name] = frozenset(sys.intern(w) for w in _WORD.findall(text))
        return self._words[name]

    def outside(self, tops: set[str]) -> Iterator[tuple[str, Reading | Pending]]:
        """(where, reading) for the project's files and every module that can run
        outside the packages ``tops``: loaded at import, or loadable later.
        Modules come unread (``Pending``): most never need parsing."""
        if self._project_read is None:
            self._project_read = [(pf.rel, read_module(pf.text, "")) for pf in self.files]
            # Config files name code too: "myapp.handlers:on_event", logging classes.
            for rel, text in self.config:
                names = re.findall(r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+(?::[A-Za-z_]\w*)?", text)
                if names:
                    config = Reading("")
                    config.module_level = [
                        Ref("string", word, "?")
                        for name in names
                        for word in re.split(r"[.:]", name)
                    ]
                    self._project_read.append((rel, config))
        yield from self._project_read
        for name in [*self.parent, *self._later()]:
            if name.split(".")[0] in tops:
                continue
            yield name, Pending(partial(self.words, name), partial(self.read, name))

    def _close(self) -> None:
        queue: deque[str] = deque()

        def add(name: str, by: str | None, where: str) -> None:
            for prefix in _prefixes(name):
                if prefix in self.parent:
                    continue
                module = self.env.find(prefix)
                if module is None:
                    return
                self.parent[prefix] = (by, where)
                queue.append(prefix)
                by, where = prefix, where

        # Every import in the project's code counts, inside a function or not:
        # the project's own code is what runs.
        for pf in self.files:
            for name, line in pf.facts.eager:
                add(name, None, f"{pf.rel}:{line}")
            for name, line, _ in pf.facts.lazy:
                add(name, None, f"{pf.rel}:{line}")
        while queue:
            name = queue.popleft()
            module = self.env.find(name)
            facts = self.env.facts(module) if module is not None else None
            if facts is None:
                continue
            for target, line in facts.eager:
                add(target, name, f"{name}:{line}")

    def _later(self) -> dict[str, tuple[str, str]]:
        """Modules that can load after import: module -> (what loads it, how).

        Started from what loaded modules import inside functions and from the
        modules a computed import of their package can reach by a name in the
        package's code; then everything those import, at import time or later.
        PdfParser is here because PdfImagePlugin imports it and Pillow's
        Image.init() can import PdfImagePlugin.
        """
        if self._later_cache is not None:
            return self._later_cache
        later: dict[str, tuple[str, str]] = {}
        queue: deque[str] = deque()

        def add(target: str, by: str, how: str) -> None:
            for prefix in _prefixes(target):
                if prefix in self.parent or prefix in later or self.env.find(prefix) is None:
                    continue
                later[prefix] = (by, how)
                queue.append(prefix)

        loaded = self.loaded()
        for name, facts in loaded:
            for target, line, fn in facts.lazy:
                add(
                    target,
                    name,
                    f"imports it inside {fn}() (line {line})"
                    if fn
                    else f"imports it by name (line {line})",
                )
        for top in {
            n.split(".")[0]
            for n, f in loaded
            if any(fn != "__getattr__" for _, fn in f.computed_in)
        }:
            loader, (line, fn) = next(
                (n, c)
                for n, f in loaded
                if n.split(".")[0] == top
                for c in f.computed_in
                if c[1] != "__getattr__"
            )
            # The name a computed import builds comes from the package's own code:
            # a string, or an identifier it defines (dnspython builds
            # dns.rdtypes.IN.WKS from the enum member WKS). Any module of the
            # package named by one of those can load.
            words = {
                w
                for n, f in loaded
                if n.split(".")[0] == top
                for w in [*f.literals, *f.assigned]
                if w.isidentifier()
            }
            for candidate in self._package_modules(top):
                if candidate.rpartition(".")[2] in words:
                    add(candidate, loader, f"imports modules by a computed name (line {line})")
        while queue:
            name = queue.popleft()
            module = self.env.find(name)
            read = self.env.facts(module) if module is not None else None
            if read is None:
                continue
            for target, line in read.eager:
                add(target, name, f"imports it (line {line})")
            for target, line, fn in read.lazy:
                add(
                    target,
                    name,
                    f"imports it inside {fn}() (line {line})"
                    if fn
                    else f"imports it by name (line {line})",
                )
        self._later_cache = later
        return later

    def _package_modules(self, top: str) -> list[str]:
        """Every Python module of an installed top-level package, by dotted name."""
        module = self.env.find(top)
        if module is None or module.path is None or not module.package:
            return []
        root = module.path.parent
        out = []
        for path in root.rglob("*.py"):
            rel = path.relative_to(root).with_suffix("")
            parts = [top, *rel.parts]
            if parts[-1] == "__init__":
                parts = parts[:-1]
            if all(p.isidentifier() for p in parts):
                out.append(".".join(parts))
        return out

    def loaded(self) -> list[tuple[str, _Facts]]:
        out = []
        for name in self.parent:
            module = self.env.find(name)
            facts = self.env.facts(module) if module is not None else None
            if facts is not None:
                out.append((name, facts))
        return out

    def chain(self, module: str) -> tuple[list[str], str]:
        """[first module the project imports, ..., module] and where the project imports it."""
        names = [module]
        where = ""
        current = module
        seen = {module}
        while True:
            by, at = self.parent[current]
            if by is None or by in seen:
                where = at
                break
            names.append(by)
            seen.add(by)
            current = by
        return list(reversed(names)), where

    def judge(self, module: str) -> tuple[str, str, list[str]]:
        """(verdict, detail, chain) for one changed module."""
        top = module.split(".")[0]
        # Names that load ``module`` through a lazy loader: (name, loader, line).
        gates: list[tuple[str, str, int]] = []
        free: list[tuple[str, int]] = []
        for name, facts in self.loaded():
            package = name if self._is_package(name) else name.rpartition(".")[0]
            for key, value, line in facts.pairs:
                if not key.isidentifier():
                    continue  # a gate is an attribute name
                if value == module or (package and f"{package}.{value}" == module):
                    gates.append((f"{name}.{key}", name, line))
            if module in facts.literals and module not in {v for _, v, _ in facts.pairs}:
                free.append((name, facts.literals[module]))
            relative = module.removeprefix(f"{package}.") if package else ""
            # PEP 562: a computed import inside __getattr__ runs only when that
            # attribute is asked for, so the name gates it.
            if (
                any(fn == "__getattr__" for _, fn in facts.computed_in)
                and package
                and module.startswith(f"{package}.")
                and relative in facts.literals
                and "." not in relative
            ):
                gates.append((module, name, facts.literals[relative]))
        gate_names = {g for g, _, _ in gates}

        def uses(ref: str) -> str | None:
            if _hits(ref, module):
                return module
            return next((g for g in gate_names if _hits(ref, g)), None)

        for pf in self.files:
            for ref, line in pf.facts.refs + self._star_refs(pf.facts):
                used = uses(ref)
                if used == module:
                    return "imported", f"{pf.rel}:{line} imports {module}.", [module]
                if used:
                    return (
                        "imported",
                        f"{pf.rel}:{line} uses {used}, which loads {module}.",
                        [used, module],
                    )
        if module in self.parent:
            names, where = self.chain(module)
            start = names[0]
            how = " → ".join(names)
            return (
                "loaded",
                f"importing {start} loads it ({how}); {where} imports {start}.",
                names,
            )
        for name, facts in self.loaded():
            if name == module:
                continue
            for target, line, function in facts.lazy:
                if _hits(target, module):
                    how = f"inside {function}()" if function else "by name"
                    return (
                        "on_demand",
                        f"not loaded at import, but {name} imports it {how} (line {line}), "
                        "so it loads if that code runs.",
                        [name, module],
                    )
            for ref, line in facts.refs + self._star_refs(facts):
                used = uses(ref)
                if used:
                    return (
                        "on_demand",
                        f"not loaded at import, but {name} uses {used} (line {line}), "
                        f"which loads {module}.",
                        [name, module],
                    )
        # A computed import in an ordinary function can load any module of its
        # package named in the package's code: Pillow's Image.init() imports every
        # format plugin listed in PIL/__init__.py when an image needs one.
        relative = module.rpartition(".")[2]
        loaders = [
            (name, line, fn)
            for name, facts in self.loaded()
            if name.split(".")[0] == top
            for line, fn in facts.computed_in
            if fn != "__getattr__"
        ]
        if loaders:
            for name, facts in self.loaded():
                if name.split(".")[0] == top and relative in facts.literals:
                    loader, at, fn = loaders[0]
                    where = f"in {fn}() " if fn else ""
                    return (
                        "on_demand",
                        f"not loaded at import, but {loader} imports modules by a computed "
                        f"name {where}(line {at}) and {name} names {relative!r} "
                        f"(line {facts.literals[relative]}), so it can load.",
                        [loader, module],
                    )
        later = self._later()
        if module in later:
            names = [module]
            while names[-1] in later and later[names[-1]][0] not in names:
                names.append(later[names[-1]][0])
            names.reverse()
            how = later[names[1]][1] if len(names) > 1 else ""
            return (
                "on_demand",
                f"not loaded at import, but it can load later: {' → '.join(names)} "
                f"({names[0]} {how}).",
                names,
            )
        for name, line in free:
            return (
                "on_demand",
                f"not loaded at import, but {name} names it in a string (line {line}) "
                "and may import it by that name.",
                [name, module],
            )
        for dist, group, value in self.env.entry_points():
            if not _hits(value.split(":")[0].strip(), module):
                continue
            # A plugin loads only when the code that reads its group runs: that
            # code names the group, or is the package the group is named after.
            # Commands (console_scripts) run as programs, not through imports.
            if group in {"console_scripts", "gui_scripts"} or not self._group_read(group):
                continue
            return (
                "on_demand",
                f"not loaded at import, but {dist} registers it as a {group} entry point, "
                "and code that loads those plugins is loaded.",
                [module],
            )
        pattern = re.compile(rf"(?<![\w.]){re.escape(module)}(?![\w])")
        for pf in self.files:
            match = pattern.search(pf.text)
            if match:
                line = pf.text.count("\n", 0, match.start()) + 1
                return (
                    "on_demand",
                    f"not loaded at import, but {pf.rel}:{line} names it and may import it "
                    "by that name.",
                    [module],
                )
        for rel, text in self.config:
            match = pattern.search(text)
            if match:
                line = text.count("\n", 0, match.start()) + 1
                return (
                    "on_demand",
                    f"not loaded at import, but {rel}:{line} names it (a setting can "
                    "import it by that name).",
                    [module],
                )
        named = self._compiled_naming(module)
        if named:
            return (
                "on_demand",
                f"not loaded at import, but the compiled {named} names it and may import it.",
                [named, module],
            )
        gaps = self._gaps(top, module)
        if gaps:
            return "unknown", f"can't tell: {gaps}.", []
        imports = sorted(
            {
                name
                for name, (by, _) in self.parent.items()
                if by is None and name.split(".")[0] == top
            }
        )
        aside = " (tests aside)" if self.tests_skipped else ""
        if not imports:
            said = f"your code{aside} does not import {top}, and nothing it loads imports {module}"
        else:
            said = f"your code imports {_first(imports, 3)}, which does not load {module}"
        if gates:
            names = sorted(gate_names)
            said += f"; only using {' or '.join(names[:3])} would, and nothing does"
        # A computed import takes its name from a literal (searched for above), a
        # setting (searched for above) or input at run time, which no reading of the
        # code can know. It does not decide the verdict; it is named so it can be checked.
        computed = [(pf.rel, line) for pf in self.files for line in pf.facts.computed]
        if computed:
            rel, line = computed[0]
            said += f" ({rel}:{line} imports a computed name; none of your files names it)"
        # The package's name in the project's files: often a tool run as a command,
        # which imports do not cover.
        mention = re.compile(rf"(?<![\w.]){re.escape(top)}(?![\w])")
        for rel, text in [(pf.rel, pf.text) for pf in self.files] + self.config:
            match = mention.search(text)
            if match and not imports:
                line = text.count("\n", 0, match.start()) + 1
                said += (
                    f"; {rel}:{line} mentions {top}, and running it as a command is not "
                    "an import this check sees"
                )
                break
        return "not_loaded", said + ".", []

    def _group_read(self, group: str) -> bool:
        """Whether something loaded may load the plugins of entry point ``group``."""
        owner = re.split(r"[._-]", group)[0] if group else ""
        if owner and any(name.split(".")[0] == owner for name in self.parent):
            return True
        if any(group in facts.literals for _, facts in self.loaded()):
            return True
        return any(group in pf.facts.literals for pf in self.files)

    def _is_package(self, name: str) -> bool:
        module = self.env.find(name)
        return bool(module and module.package)

    def _star_refs(self, facts: _Facts) -> list[tuple[str, int]]:
        out = []
        for target in facts.stars:
            module = self.env.find(target)
            loader = self.env.facts(module) if module is not None else None
            if loader is not None:
                out += [(f"{target}.{n}", 0) for n in loader.all_names]
        return out

    def _compiled_naming(self, wanted: str) -> str:
        """A loaded compiled module of the same package whose binary names ``wanted``."""
        top = wanted.split(".")[0]
        for name in self.parent:
            module = self.env.find(name)
            if module is None or not module.compiled or name.split(".")[0] != top:
                continue
            if self.env.names_in_binary(module, wanted):
                return name
        return ""

    def _gaps(self, top: str, wanted: str) -> str:
        if self.unparsed:
            return f"{_first(self.unparsed, 2)} did not parse as Python"
        for name in self.parent:
            if name.split(".")[0] != top:
                continue
            module = self.env.find(name)
            if module is not None and module.compiled:
                if self.env.names_in_binary(module, wanted) is None:
                    return f"{name} is compiled and too large to read"
                continue  # read: it does not name the module (checked above)
            if module is not None and module.path is not None:
                facts = self.env.facts(module)
                if facts is not None and not facts.parsed:
                    return f"{name} did not parse"
        return ""


# ----------------------------------------------------------------- per alert


def _is_test(path: str) -> bool:
    parts = Path(path).parts
    name = parts[-1] if parts else path
    return (
        name == "conftest.py"
        or name.startswith("test_")
        or name.endswith("_test.py")
        or any(p in {"test", "tests", "testing"} for p in parts[:-1])
    )


def _repo_only(path: str) -> bool:
    """A file of the repository that a package does not ship: docs, CI, build scripts."""
    parts = Path(path).parts
    return (
        _is_test(path)
        or (len(parts) > 1 and parts[0] in _NOT_SHIPPED_DIRS)
        or (len(parts) == 1 and (parts[0] in _NOT_SHIPPED_FILES or parts[0].startswith(".")))
        or Path(path).suffix in _TEXT_SUFFIXES
        or Path(path).name.upper().split(".")[0] in {"CHANGES", "CHANGELOG", "NEWS", "README"}
    )


def _installed_as(path: str, dist: Dist) -> str | None:
    """The RECORD path a repository path is installed as, the longest match."""
    best = ""
    for record in dist.files:
        if record.startswith(("..", "/")):
            continue
        if (path == record or path.endswith("/" + record)) and len(record) > len(best):
            best = record
    return best or None


def _in_package_dir(path: str, dist: Dist) -> bool:
    """True when ``path`` sits in a folder the package installs (``src/pkg/x.py``)."""
    folder = path.rpartition("/")[0]
    if not folder:
        return False
    dirs = {r.rpartition("/")[0] for r in dist.files if r.endswith(".py") and "/" in r}
    return any(folder == d or folder.endswith("/" + d) for d in dirs)


def _module_name(record: str) -> str:
    return record[: -len(".py")].replace("/", ".").removesuffix(".__init__")


def evidence_for(
    advisory: str,
    ids: list[str],
    package: str,
    version: str,
    sources: Sources,
    analysis: Analysis | None,
    env: Environment | None,
) -> FixEvidence:
    refs = sources.references(ids)
    if refs is None:
        return FixEvidence(advisory, "unavailable", "the advisory could not be fetched.")
    commits = fix_commits(refs)
    if not commits:
        return FixEvidence(advisory, "no_commit", "the advisory links no fix commit on GitHub.")
    urls = [c.url for c in commits]
    changed: list[tuple[str, str]] = []
    fetched = False
    for commit in commits:
        files = sources.files(commit)
        if files is not None:
            fetched = True
            changed += [f for f in files if f not in changed]
    if not fetched:
        return FixEvidence(
            advisory, "unavailable", "its fix commits could not be fetched.", commits=urls
        )
    live = [(st, p) for st, p in changed if st != "removed" and not _is_test(p)]
    if env is None or analysis is None or env.dist(package) is None:
        found = [
            p
            for _, p in live
            if not _repo_only(p) and (p.endswith(".py") or Path(p).suffix in _NATIVE_SUFFIXES)
        ]
        if not found:
            return FixEvidence(
                advisory,
                "unknown",
                "can't tell: the fix changes no Python file of the package (only tests, docs "
                "or build files).",
                commits=urls,
                files=sorted({p for _, p in changed})[:5],
            )
        why = (
            "no Python environment found for the project (run uv sync)"
            if env is None
            else f"{package} is not in the project's environment (on a uv project, usually "
            "an extra or an optional dependency group that uv sync leaves out)"
        )
        return FixEvidence(advisory, "unknown", f"not checked: {why}.", commits=urls, files=found)
    dist = env.dist(package)
    assert dist is not None
    checked = dist.version
    note = (
        f" (checked against the installed {dist.version}, not {version})"
        if version and pep503(dist.version) != pep503(version)
        else ""
    )
    compiled = any(f.endswith((".so", ".pyd")) for f in dist.files)
    modules: list[str] = []
    missing: list[str] = []
    native: list[str] = []
    other: list[str] = []
    shown: list[str] = []
    for status, path in live:
        record = _installed_as(path, dist)
        if record is not None:
            shown.append(path)
            if record.endswith(".py"):
                if _module_name(record) not in modules:
                    modules.append(_module_name(record))
            else:
                other.append(path)  # a data file the package ships (.js, .html, ...)
        elif _repo_only(path):
            continue
        elif Path(path).suffix in _NATIVE_SUFFIXES and compiled:
            native.append(path)
            shown.append(path)
        elif (
            path.endswith(".py")
            and status not in {"added", "copied"}
            and _in_package_dir(path, dist)
        ):
            # In a folder the package installs, but not in this version.
            missing.append(path)
            shown.append(path)
    if not shown:
        unused = _package_not_loaded(dist, analysis)
        if unused:
            return FixEvidence(
                advisory,
                "not_loaded",
                _sentence(unused, note),
                urls,
                sorted({p for _, p in changed})[:5],
                [],
                [],
                checked,
            )
        return FixEvidence(
            advisory,
            "unknown",
            f"can't tell: the fix changes no file that {package} {dist.version} installs "
            "(only tests, docs or build files).",
            commits=urls,
            files=sorted({p for _, p in changed})[:5],
            checked_version=checked,
        )
    verdicts = [(m, *analysis.judge(m)) for m in modules]
    verdicts.sort(key=lambda v: -RANK[v[1]])
    if verdicts and RANK[verdicts[0][1]] >= RANK["on_demand"]:
        _, verdict, detail, chain = verdicts[0]
        functions = (
            symbol_evidence(commits, dist, analysis, sources)
            if not (native or other or missing)
            else SymbolEvidence(
                "unknown", "can't tell: the fix also changes files this check does not read."
            )
        )
        return FixEvidence(
            advisory,
            verdict,
            _sentence(detail, note),
            urls,
            shown,
            modules,
            chain,
            checked,
            functions,
        )
    # The whole package unused settles it, whatever the fix changed in it.
    unused = _package_not_loaded(dist, analysis)
    if unused and (native or other or missing or not verdicts):
        return FixEvidence(
            advisory,
            "not_loaded",
            _sentence(unused, note),
            urls,
            shown,
            modules,
            [],
            checked,
        )
    if native or other:
        what = _first(native + other, 2)
        return FixEvidence(
            advisory,
            "unknown",
            f"can't tell: the fix also changes {what}, which this check does not read{note}.",
            urls,
            shown,
            modules,
            [],
            checked,
        )
    if missing:
        return FixEvidence(
            advisory,
            "unknown",
            f"can't tell: {package} {dist.version} has no {_first(missing, 2)} (the code may "
            f"live elsewhere in this version){note}.",
            urls,
            shown,
            modules,
            [],
            checked,
        )
    if not verdicts:
        return FixEvidence(
            advisory,
            "unknown",
            "can't tell: no changed file maps to a module.",
            urls,
            shown,
            checked_version=checked,
        )
    _, verdict, detail, chain = verdicts[0]
    return FixEvidence(
        advisory, verdict, _sentence(detail, note), urls, shown, modules, chain, checked
    )


def symbol_evidence(
    commits: list[Commit], dist: Dist, analysis: Analysis, sources: Sources
) -> SymbolEvidence:
    """Whether anything that runs refers to the functions the fix changes."""
    budget = _symbol_budget()
    if analysis.symbol_deadline is None:
        analysis.symbol_deadline = time.monotonic() + budget
    if time.monotonic() > analysis.symbol_deadline:
        return SymbolEvidence(
            "unknown",
            f"can't tell: skipped, the function check used its {budget // 60} minutes "
            "on this project.",
        )
    started = time.monotonic()
    try:
        return _symbol_evidence(commits, dist, analysis, sources)
    finally:
        analysis.symbol_seconds += time.monotonic() - started


def _symbol_budget() -> int:
    """Seconds for the function check on one project; the benchmark may raise it."""
    try:
        return max(1, int(os.environ.get("DEPQUIET_SYMBOL_BUDGET", "")))
    except ValueError:
        return SYMBOL_BUDGET


def _symbol_evidence(
    commits: list[Commit], dist: Dist, analysis: Analysis, sources: Sources
) -> SymbolEvidence:
    changes: dict[str, Change] = {}
    for commit in commits:
        files = sources.files(commit) or []
        parent = sources.parent(commit)
        if parent is None:
            return SymbolEvidence(
                "unknown", "can't tell: the fix commit's parent could not be read."
            )
        for status, path in files:
            if status in {"removed", "added", "copied"} or _is_test(path):
                continue  # a file the fix adds is not in the vulnerable version
            record = _installed_as(path, dist)
            if record is None or not record.endswith(".py"):
                continue
            old = sources.text(commit, parent, path)
            new = sources.text(commit, commit.sha, path)
            if not old or new is None:
                return SymbolEvidence("unknown", f"can't tell: {path} could not be read.")
            change = diff_change(old, new)
            merged = changes.setdefault(_module_name(record), Change())
            merged.functions |= change.functions
            merged.classes |= change.classes
            merged.module_level += change.module_level
            merged.unparsed = merged.unparsed or change.unparsed
    if not changes:
        return SymbolEvidence("unknown", "can't tell: no changed Python file is installed.")
    started = time.monotonic()
    index, outside, loaded = analysis.symbol_index(dist)
    built = time.monotonic()
    evidence = judge_symbols(changes, index, outside, loaded, analysis.symbol_deadline)
    if os.environ.get("DEPQUIET_SYMBOL_PROBE"):
        # The benchmark's ceiling: what a type-aware analysis could say at best.
        evidence.probe = {"index_seconds": f"{built - started:.1f}"}
        evidence.probe["judge_seconds"] = f"{time.monotonic() - built:.1f}"
        for name, assume in (("typed", {"typed"}), ("typed_static", {"typed", "static"})):
            ceiling = judge_symbols(
                changes, index, outside, loaded, analysis.symbol_deadline, frozenset(assume)
            )
            evidence.probe[name] = ceiling.verdict
            evidence.probe[f"{name}_detail"] = ceiling.detail
    return evidence


def _top_levels(dist: Dist) -> list[str]:
    """The import names a distribution installs: its top-level modules and packages."""
    tops: list[str] = []
    for record in dist.files:
        first = record.split("/")[0]
        if (
            first.endswith((".dist-info", ".data", ".pth"))
            or first in {"..", "__pycache__", "bin"}
            or not (record.endswith((".py", ".so", ".pyd")))
        ):
            continue
        name = first.split(".")[0]
        if name.isidentifier() and name not in tops:
            tops.append(name)
    return tops


def _package_not_loaded(dist: Dist, analysis: Analysis) -> str:
    """The detail when nothing the project loads touches the package at all, else ''."""
    tops = _top_levels(dist)
    if not tops:
        return ""
    details = []
    for top in tops:
        verdict, detail, _ = analysis.judge(top)
        if verdict != "not_loaded":
            return ""
        details.append(detail)
    return (
        details[0]
        if len(details) == 1
        else (f"nothing your code loads imports {_first(tops, 3)} ({dist.name}'s modules).")
    )


def _sentence(detail: str, note: str = "") -> str:
    """``detail`` with ``note`` before the closing period."""
    return detail.removesuffix(".") + note + "." if note else detail


def collect(
    result: Any,
    project: Path,
    *,
    sources: Sources | None = None,
    sites: list[Path] | None = None,
    sync: Sync = _uv_sync,
) -> dict[int, FixEvidence]:
    """id(TriageResult) -> its fix evidence, for every Python alert of the scan.

    The environment is the project's own (.venv). A uv project without one gets
    a temporary environment synced from its uv.lock, removed afterwards, so the
    check works on a fresh clone. Any other project without one is read in the
    running Python's, where ``pip install -r requirements.txt`` put them in CI.
    """
    sources = sources or Sources()
    targets = [
        tr
        for tr in result.results
        if (tr.vuln.package_manager or result.package_manager).split("+")[0] in PYTHON_MANAGERS
        or tr.vuln.package_manager in PYTHON_MANAGERS
    ]
    if not targets:
        return {}
    with tempfile.TemporaryDirectory(prefix="depquiet-env-") as scratch:
        if sites is not None:
            found_sites = sites
        elif project_site_dirs(project):
            found_sites = project_site_dirs(project)
        elif (project / "uv.lock").is_file():
            print(
                "depquiet: no .venv here; syncing a temporary one from uv.lock for "
                "--fix-evidence (uv sync --frozen --no-install-project)...",
                file=sys.stderr,
            )
            target = Path(scratch) / "venv"
            error = sync(project, target)
            if error:
                print(
                    f"depquiet: that sync failed ({error}); fix evidence is reported "
                    "without the environment.",
                    file=sys.stderr,
                )
            # Never depquiet's own packages for a uv project: they are not the lock's.
            found_sites = [] if error else _venv_sites(target)
        else:
            found_sites = site_dirs(project)
        return _collect(result, project, targets, sources, found_sites)


def _collect(
    result: Any, project: Path, targets: list[Any], sources: Sources, found_sites: list[Path]
) -> dict[int, FixEvidence]:
    env = Environment(found_sites) if found_sites else None
    analysis = Analysis(project, env) if env is not None else None

    def ids(tr: Any) -> list[str]:
        names = [tr.vuln.cve, *tr.vuln.aliases]
        ordered = [n for n in names if n.startswith("GHSA-")]
        ordered += [n for n in names if n.startswith("PYSEC-")]
        ordered += [n for n in names if n not in ordered]
        return list(dict.fromkeys(n for n in ordered if n))[:4]

    # Fetch first, in parallel; the analysis then reads the cache.
    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(lambda tr: _prefetch(sources, ids(tr)), targets))
    out: dict[int, FixEvidence] = {}
    for tr in targets:
        out[id(tr)] = evidence_for(
            tr.vuln.cve, ids(tr), tr.vuln.package, tr.vuln.version, sources, analysis, env
        )
    return out


def _prefetch(sources: Sources, ids: list[str]) -> None:
    refs = sources.references(ids)
    for commit in fix_commits(refs or []):
        sources.files(commit)


MARKS = {"imported": "🔴", "loaded": "🔴", "on_demand": "🟡", "not_loaded": "🟢"}
DOCS = "https://github.com/samuelrojas-dev/depquiet/blob/main/docs/fix-evidence.md"


def markdown(results: Iterable[Any]) -> list[str]:
    """A section for a pull request or the dashboard; empty without evidence.

    One row per advisory, open alerts only, the loaded ones first: the
    reader's question is which fixes matter for this code.
    """
    rows = [
        tr
        for tr in results
        if getattr(tr, "fix_evidence", None) is not None
        and getattr(getattr(tr, "verdict", None), "value", "") != "filtered"
    ]
    if not rows:
        return []
    rows.sort(key=lambda tr: (-RANK.get(tr.fix_evidence.verdict, 0), tr.vuln.package))

    def cell(text: str) -> str:
        return " ".join(str(text).split()).replace("|", "\\|")

    lines = [
        "",
        "### Is the fixed code loaded?",
        "",
        f"Read from each advisory's fix commit and the project's imports ([how]({DOCS})). "
        "Evidence only: it changes no verdict.",
        "",
        "| | Package | Advisory | What the fix changed, and whether your imports load it |",
        "|:-:|:--|:--|:--|",
    ]
    for tr in rows:
        ev = tr.fix_evidence
        changed = ", ".join(f"`{cell(f)}`" for f in ev.files[:2])
        if len(ev.files) > 2:
            changed += f" and {len(ev.files) - 2} more"
        head = f"{changed}: " if changed else ""
        functions = (
            f" Functions: {cell(clip_text(ev.functions.detail, 220))}" if ev.functions else ""
        )
        lines.append(
            f"| {MARKS.get(ev.verdict, '⚪')} | `{cell(tr.vuln.package)}` | {cell(tr.vuln.cve)} "
            f"| {head}{cell(clip_text(ev.detail, 300))}{functions} |"
        )
    return lines


def clip_text(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[: limit - 1].rstrip() + "…"


def summary(evidence: Iterable[FixEvidence]) -> str:
    """'Fix evidence for 3 alerts: 1 not loaded, 1 loaded, 1 no fix commit.'"""
    counts: dict[str, int] = {}
    items = list(evidence)
    for item in items:
        counts[item.verdict] = counts.get(item.verdict, 0) + 1
    if not counts:
        return ""
    labels = {
        "imported": "imported by your code",
        "loaded": "loaded by your imports",
        "on_demand": "can load later",
        "not_loaded": "not loaded by your imports",
        "unknown": "can't tell",
        "no_commit": "no fix commit linked",
        "unavailable": "could not be fetched",
    }
    order = [
        "imported",
        "loaded",
        "on_demand",
        "not_loaded",
        "unknown",
        "no_commit",
        "unavailable",
    ]
    total = sum(counts.values())
    parts = [f"{counts[k]} {labels[k]}" for k in order if counts.get(k)]
    noun = "alert" if total == 1 else "alerts"
    unreferenced = sum(
        1 for item in items if item.functions and item.functions.verdict == "not_referenced"
    )
    checked = sum(1 for item in items if item.functions)
    functions = (
        f" Of the {checked} loaded or loadable, {unreferenced} change only functions nothing "
        "the project runs refers to."
        if checked
        else ""
    )
    return (
        f"Fix code of {total} Python {noun}: {', '.join(parts)}.{functions} "
        "Evidence only: no alert was filtered."
    )
