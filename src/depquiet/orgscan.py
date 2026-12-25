"""``depquiet org OWNER``: what scanners miss, across every repository of an organization.

Two checks a security team cannot get from its scanners, run over each active, non-fork,
non-archived repository's root lockfiles and Dependabot config, fetched read-only:

- **corrections**: a locked release an advisory's range leaves out, from the corrections
  depquiet ships (``corrections.py``). pip-audit, Dependabot and every scanner that reads the
  advisory report these releases clean. Offline once the files are fetched.
- **uv.lock not covered**: a ``uv.lock`` whose Dependabot config lists ``pip`` and not ``uv``,
  so the version updates never refresh it; only security updates, a separate repository
  setting, do, for packages with an alert (``dependabot_check``).

Found by hand first (December 12, 2026): across 534 active Python repositories of 54 large
organizations, 6 locked a transformers or nltk release whose advisory range leaves it out, and
9 had a ``uv.lock`` that only "pip" was configured for (a tenth set version updates off
on purpose with ``open-pull-requests-limit: 0``). This command does that run.

By default it reads root files only; ``--deep`` lists each repository's files with a
tree-only shallow clone (no file contents) and reads every lockfile outside test fixtures
and vendored folders. A repository
whose files could not be fetched is reported as not checked, never as clean.
"""

from __future__ import annotations

import os
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from depquiet.corrections import Correction, group, title, without_test_browsers
from depquiet.corrections import check as check_corrections
from depquiet.dependabot_check import config as dependabot_config
from depquiet.fixevidence import HTTP_STATUS, _get_json
from depquiet.gitenv import git_env
from depquiet.open_ranges import OpenRange
from depquiet.open_ranges import check as check_open_ranges
from depquiet.parsers.osv import _LOCKFILE_PARSERS, parse_lockfiles, parse_runtimes
from depquiet.scanners import is_tooling_requirements

RAW_URL = "https://raw.githubusercontent.com/{repo}/HEAD/{path}"
LOCKFILES = tuple(name for name, _ in _LOCKFILE_PARSERS)
DEPENDABOT_FILES = (".github/dependabot.yml", ".github/dependabot.yaml")

Fetch = Callable[[str, dict[str, str]], Any]
FetchText = Callable[[str], "str | None"]


class OrgScanError(Exception):
    """The organization's repositories could not be listed."""


@dataclass
class RepoResult:
    repository: str
    lockfiles: list[str] = field(default_factory=list)
    corrections: list[Correction] = field(default_factory=list)
    correction_paths: list[str] = field(default_factory=list)  # the lockfile of each one
    unreadable: list[str] = field(default_factory=list)  # "path: why", read past
    uv_lock_uncovered: bool = False
    problem: str = ""  # why this repository was not checked, if it was not
    open_ranges: list[OpenRange] = field(default_factory=list)
    open_range_paths: list[str] = field(default_factory=list)  # the lockfile of each one

    def to_dict(self) -> dict[str, Any]:
        out = asdict(self)
        out["corrections"] = [c.to_dict() for c in self.corrections]
        out["open_ranges"] = [o.to_dict() for o in self.open_ranges]
        return out


def _raw_url(repo: str, path: str) -> str:
    """The raw URL of ``path``; folder names can have spaces ("1. Fabric/Fabric App")."""
    return RAW_URL.format(repo=repo, path=urllib.parse.quote(path))


RETRIES = 4


def _raw_text(url: str, *, sleep: Callable[[float], None] = time.sleep) -> str | None:
    """The file at ``url``; ``""`` when it does not exist, ``None`` when it cannot be read.

    GitHub answers 429 when many files are fetched in a row (microsoft/vscode's lockfiles,
    December 2026): wait as long as it asks, up to a minute, and try again."""
    request = urllib.request.Request(url, headers={"User-Agent": "depquiet"})
    for attempt in range(RETRIES):
        try:
            with urllib.request.urlopen(request, timeout=60) as response:
                data: bytes = response.read()
                return data.decode("utf-8", errors="replace")
        except urllib.error.HTTPError as error:
            if error.code == 404:
                return ""
            if error.code not in (429, 502, 503) or attempt == RETRIES - 1:
                return None
            try:
                wait = float(error.headers.get("Retry-After") or 0)
            except (TypeError, ValueError):
                wait = 0.0
            sleep(min(max(wait, 2.0 ** (attempt + 1)), 60.0))
        except (urllib.error.URLError, OSError, TimeoutError, ValueError):
            return None
    return None


def _headers(token: str | None) -> dict[str, str]:
    token = (
        token
        if token is not None
        else (
            os.environ.get("DEPQUIET_GITHUB_TOKEN")
            or os.environ.get("GITHUB_TOKEN")
            or os.environ.get("GH_TOKEN")
            or ""
        )
    )
    headers = {"Accept": "application/vnd.github+json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def list_repositories(
    owner: str,
    *,
    days: int,
    fetch: Fetch = _get_json,
    token: str | None = None,
    now: datetime | None = None,
    limit: int = 1000,
) -> list[str]:
    """Active repositories of ``owner`` (an organization or a user): pushed in the last
    ``days``, not forks, not archived, most recently pushed first."""
    headers = _headers(token)
    since = (now or datetime.now(UTC)) - timedelta(days=days)
    owner_q = urllib.parse.quote(owner, safe="")
    found: list[dict[str, Any]] = []
    kind = "orgs"
    page = 1
    while len(found) < limit:
        url = (
            f"https://api.github.com/{kind}/{owner_q}/repos"
            f"?type=public&sort=pushed&direction=desc&per_page=100&page={page}"
        )
        answer = fetch(url, headers)
        not_org = isinstance(answer, dict) and answer.get(HTTP_STATUS) == 404
        if kind == "orgs" and page == 1 and not_org:
            kind = "users"  # not an organization: list it as a user
            continue
        if not isinstance(answer, list) and page == 1:
            # Some tokens (an app scoped to other repositories) may not list an owner's
            # repositories; the search API covers organizations and users alike.
            searched = _search_repositories(owner, since, fetch, headers, limit)
            if searched is not None:
                return searched
        if not isinstance(answer, list):
            code = answer.get(HTTP_STATUS) if isinstance(answer, dict) else None
            raise OrgScanError(
                f"GitHub answered {code} listing {owner}'s repositories"
                if code
                else "GitHub's API is unreachable"
            )
        found += answer
        if len(answer) < 100 or _pushed(answer[-1]) < since:
            break
        page += 1
    repos = [
        str(r["full_name"])
        for r in found
        if not r.get("fork") and not r.get("archived") and _pushed(r) >= since
    ]
    return repos[:limit]


def _search_repositories(
    owner: str, since: datetime, fetch: Fetch, headers: dict[str, str], limit: int
) -> list[str] | None:
    """The same repositories through the search API, or None when it fails too."""
    query = urllib.parse.quote(
        f"user:{owner} fork:false archived:false pushed:>={since:%Y-%m-%d}", safe=":>="
    )
    repos: list[str] = []
    for page in range(1, 11):  # the search API stops at 1,000 results
        answer = fetch(
            f"https://api.github.com/search/repositories?q={query}"
            f"&sort=updated&order=desc&per_page=100&page={page}",
            headers,
        )
        items = answer.get("items") if isinstance(answer, dict) else None
        if not isinstance(items, list):
            return repos or None
        repos += [str(r["full_name"]) for r in items if not r.get("fork")]
        if len(items) < 100 or len(repos) >= limit:
            break
    return repos[:limit]


def _pushed(repo: dict[str, Any]) -> datetime:
    try:
        return datetime.fromisoformat(str(repo.get("pushed_at", "")).replace("Z", "+00:00"))
    except ValueError:
        return datetime.min.replace(tzinfo=UTC)


# Lockfiles under these folders are fixtures or vendored code, not what the project installs.
SKIP_DIRS = frozenset(
    {"node_modules", "vendor", "third_party", "test", "tests", "testdata", "fixtures",
     "__fixtures__", "test_data", "__snapshots__"}
)  # fmt: skip
MAX_LOCKFILES = 60
ORG_OPEN_SHOWN = 20
_SEVERITY = {"CRITICAL": 0, "HIGH": 1, "MODERATE": 2, "MEDIUM": 2, "LOW": 3}

ReadTree = Callable[[str], "dict[str, str] | None"]


def _sibling(path: str, name: str) -> str:
    """``name`` in the directory of ``path`` ("a/go.sum" -> "a/go.mod")."""
    return f"{path.rsplit('/', 1)[0]}/{name}" if "/" in path else name


def _git_lockfiles(repo: str) -> dict[str, str] | None:
    """``repo``'s lockfiles and Dependabot config, path -> text, from one shallow clone.

    The clone holds no file contents until asked (``--filter=blob:none``); only the
    lockfiles are read, with ``git cat-file``. Reading them from GitHub's raw file host one
    by one hit its rate limit on large repositories (microsoft/vscode, December 2026).
    Symlinks are left out: the file they point to is listed under its own path."""
    with tempfile.TemporaryDirectory(prefix="depquiet-org-tree-") as tmp:
        env = git_env()

        def git(*args: str, stdin: str | None = None, timeout: int = 300) -> Any:
            return subprocess.run(
                ["git", "-C", tmp, *args], input=stdin, capture_output=True, text=True,
                timeout=timeout, env=env, check=False,
            )  # fmt: skip

        try:
            cloned = subprocess.run(
                ["git", "clone", "-q", "--depth", "1", "--filter=blob:none", "--no-checkout",
                 f"https://github.com/{repo}", tmp],
                capture_output=True, text=True, timeout=300, env=env, check=False,
            )  # fmt: skip
            if cloned.returncode:
                return None
            if git("rev-parse", "--verify", "-q", "HEAD", timeout=60).returncode:
                return {}  # an empty repository: no commit, so no files
            listed = git("ls-tree", "-r", "HEAD", timeout=120)
            if listed.returncode:
                return None
            # "<mode> <type> <oid>\t<path>"; a symlink (120000) is left out.
            oids = {}
            for line in listed.stdout.splitlines():
                meta, tab, path = line.partition("\t")
                if tab and not meta.startswith("120000 "):
                    oids[path] = meta.split()[2]
            locks = lockfile_paths(list(oids))
            # A go.sum is read with the go.mod beside it, which says the versions in use.
            mods = [m for p in locks if p.rsplit("/", 1)[-1] == "go.sum"
                    for m in [_sibling(p, "go.mod")] if m in oids]  # fmt: skip
            wanted = [*locks, *mods, *(p for p in DEPENDABOT_FILES if p in oids)]
            if not wanted:
                return {}
            # Fetch every wanted file's contents in one request first: cat-file fetches a
            # missing object one request at a time, which on a slow link ran past the
            # timeout for microsoft/vscode's nine lockfiles (December 2026). If this fails,
            # cat-file still fetches what is missing.
            oid_list = list(dict.fromkeys(oids[p] for p in wanted))
            for start in range(0, len(oid_list), 200):
                git(
                    "-c", "fetch.negotiationAlgorithm=noop", "fetch", "-q", "--no-tags",
                    "--no-write-fetch-head", "--filter=blob:none", "origin",
                    *oid_list[start : start + 200],
                )  # fmt: skip
            batch = subprocess.run(
                ["git", "-C", tmp, "cat-file", "--batch"],
                input="".join(oids[p] + "\n" for p in wanted).encode(),
                capture_output=True, timeout=300, env=env, check=False,
            )  # fmt: skip
        except (OSError, subprocess.SubprocessError):
            return None
        if batch.returncode:
            return None
        out: dict[str, str] = {}
        data, pos = batch.stdout, 0
        for path in wanted:
            end = data.find(b"\n", pos)
            header = data[pos:end].decode(errors="replace").split()
            if end < 0 or len(header) != 3 or header[1] != "blob":
                return None
            size = int(header[2])
            out[path] = data[end + 1 : end + 1 + size].decode("utf-8", errors="replace")
            pos = end + 1 + size + 1
        return out


def _symlink_target(name: str, text: str) -> str | None:
    """The path a symlinked lockfile points to, as GitHub's raw files serve it, or None."""
    body = text.strip()
    base = name.rsplit("/", 1)[-1]
    if "\n" in body or len(body) > 300 or not body.endswith(base) or body == base:
        return None
    folder = name.rsplit("/", 1)[0] if "/" in name else ""
    parts = [p for p in (folder.split("/") if folder else [])]
    for piece in body.split("/"):
        if piece == "..":
            if not parts:
                return None  # points outside the repository
            parts.pop()
        elif piece not in ("", "."):
            parts.append(piece)
    return "/".join(parts)


def is_requirement_variant(path: str) -> bool:
    """``requirements-prod.txt`` or ``requirements/base.txt``, not a development file
    (``requirements-dev.txt``, ``requirements/test.txt``) and not ``requirements.txt``."""
    parts = path.split("/")
    base = parts[-1]
    named = base.startswith("requirements") and base.endswith(".txt")
    in_folder = len(parts) > 1 and parts[-2] == "requirements" and base.endswith(".txt")
    return (
        base != "requirements.txt"
        and (named or in_folder)
        and not is_tooling_requirements(Path(base))
    )


def lockfile_paths(paths: list[str]) -> list[str]:
    """The project lockfiles among ``paths``: known names and requirement variants, outside
    fixtures and vendored code. Lockfiles come before requirement variants under the cap."""
    out = []
    for path in paths:
        parts = path.split("/")
        known = parts[-1] in LOCKFILES or is_requirement_variant(path)
        if known and not SKIP_DIRS.intersection(p.lower() for p in parts[:-1]):
            out.append(path)
    return sorted(out, key=lambda p: (is_requirement_variant(p), p.count("/"), p))[:MAX_LOCKFILES]


def check_repository(
    repo: str,
    *,
    fetch_text: FetchText = _raw_text,
    deep: bool = False,
    read_tree: ReadTree | None = None,
    open_ranges: bool = False,
) -> RepoResult:
    """Fetch ``repo``'s lockfiles (root ones, or every one with ``deep``) and Dependabot
    config, and run both checks."""
    result = RepoResult(repo)
    if deep:
        tree = (read_tree or _git_lockfiles)(repo)
        if tree is None:
            result.problem = "could not read its files"
            return result
        candidates = lockfile_paths(list(tree))

        def get(name: str) -> str | None:
            return tree.get(name, "")
    else:
        candidates = list(LOCKFILES)

        def get(name: str) -> str | None:
            return fetch_text(_raw_url(repo, name))

    with tempfile.TemporaryDirectory(prefix="depquiet-org-") as tmp:
        root = Path(tmp)
        for i, name in enumerate(candidates):
            text = get(name)
            if text is None:
                result.unreadable.append(f"{name}: could not fetch it")
                continue
            target = _symlink_target(name, text)
            if target is not None:
                # GitHub serves a symlink as its target path: read the file it points to,
                # unless --deep reads that file anyway.
                if deep or target in candidates:
                    continue
                text = get(target) or ""
            if not text:
                continue
            # One folder per lockfile: parse_lockfiles reads a project directory.
            folder = root / str(i)
            folder.mkdir()
            # A requirement variant is read alone, as the folder's requirements.txt.
            base = "requirements.txt" if is_requirement_variant(name) else name.rsplit("/", 1)[-1]
            (folder / base).write_text(text, encoding="utf-8")
            if base == "go.sum":
                go_mod = get(_sibling(name, "go.mod"))
                if go_mod:
                    (folder / "go.mod").write_text(go_mod, encoding="utf-8")
            unreadable: list[str] = []
            packages = parse_lockfiles(folder, unreadable)
            if unreadable:
                # One broken lockfile (a missing comma, a stray control character) is reported;
                # the repository's other lockfiles are still read.
                reason = unreadable[0].split("(", 1)[-1].rstrip(")")
                result.unreadable.append(f"{name}: {reason}"[:200])
                continue
            result.lockfiles.append(name)
            locked = packages + parse_runtimes(folder)
            for found in without_test_browsers(check_corrections(locked), folder, locked):
                result.corrections.append(found)
                result.correction_paths.append(name)
            if open_ranges:
                for past in check_open_ranges(packages):
                    result.open_ranges.append(past)
                    result.open_range_paths.append(name)
        config_dir = root / "config"
        for name in DEPENDABOT_FILES:
            text = get(name)
            if text:
                (config_dir / ".github").mkdir(parents=True, exist_ok=True)
                (config_dir / name).write_text(text, encoding="utf-8")
        configured = dependabot_config(config_dir)
        result.uv_lock_uncovered = (
            "uv.lock" in result.lockfiles and "pip" in configured and "uv" not in configured
        )
    return result


def scan(
    owner: str,
    *,
    days: int = 90,
    limit: int = 1000,
    fetch: Fetch = _get_json,
    fetch_text: FetchText = _raw_text,
    token: str | None = None,
    workers: int = 8,
    deep: bool = False,
    open_ranges: bool = False,
) -> list[RepoResult]:
    repos = list_repositories(owner, days=days, fetch=fetch, token=token, limit=limit)

    def one(repo: str) -> RepoResult:
        # One repository that cannot be read must not stop the others, nor read as clean.
        try:
            return check_repository(repo, fetch_text=fetch_text, deep=deep, open_ranges=open_ranges)
        except Exception as exc:
            return RepoResult(repo, problem=f"failed: {type(exc).__name__}: {exc}"[:200])

    with ThreadPoolExecutor(max_workers=workers) as pool:
        return list(pool.map(one, repos))


def report_lines(owner: str, results: list[RepoResult], days: int, deep: bool = False) -> list[str]:
    with_locks = [r for r in results if r.lockfiles]
    failed = [r for r in results if r.problem]
    missed = [r for r in results if r.corrections]
    uncovered = [r for r in results if r.uv_lock_uncovered]
    out = [
        f"depquiet org {owner}: {len(results)} repositories pushed in the last {days} days, "
        f"{len(with_locks)} with a lockfile" + ("." if deep else " at the root."),
        "",
    ]
    if missed:
        out.append(
            "Locked releases your scanners report clean (the advisory's range or module path is "
            "wrong, or the bug is in another package or in a program this one carries):"
        )
        for r in missed:
            inside: dict[str, list[Correction]] = {}
            for c, path in zip(r.corrections, r.correction_paths, strict=True):
                where = r.repository + ("" if "/" not in path else f" ({path})")
                if c.kind in ("node_runtime", "bundled_program", "chromium", "browser"):
                    inside.setdefault(where, []).append(c)
                    continue
                out.append(
                    f"  {where}: {c.package} {c.version} ({c.id}, {c.severity or 'n/a'}). "
                    + (
                        f"The advisory names {c.named}, a path this major is not published under. "
                        if c.kind == "module_path"
                        else f"The advisory names {c.named}, a package, not this module. "
                        if c.kind == "package_path"
                        else ""
                    )
                    + f"{c.note}"
                    + (f" Upgrade to {c.upgrade_to}." if c.upgrade_to else "")
                )
            for where, carried in inside.items():
                for mine in group(carried):
                    named = " and ".join(sorted({c.named for c in mine}))
                    bundled = mine[0].kind == "bundled_program"
                    only = f" The advisories name only {named}." if bundled else ""
                    out.append(f"  {where}: {title(mine)}{only}")
        out.append("")
    else:
        out.append("No locked release that an advisory's range leaves out.")
        out.append("")
    past = [
        (r, o, path)
        for r in results
        for o, path in zip(r.open_ranges, r.open_range_paths, strict=True)
        if o.near
    ]
    if past:
        past.sort(key=lambda x: (_SEVERITY.get(x[1].severity.upper(), 4), x[0].repository))
        out.append(
            f"Locked releases from the year after an advisory range that names no fix ended "
            f"({len(past)}): scanners report them clean, but nothing shows the fix is in. Check "
            "the release notes."
        )
        for r, o, path in past[:ORG_OPEN_SHOWN]:
            where = r.repository + ("" if "/" not in path else f" ({path})")
            out.append(
                f"  {where}: {o.package} {o.version} ({o.id}, {o.severity or 'n/a'}) ends at "
                f"{o.last_affected}."
            )
        if len(past) > ORG_OPEN_SHOWN:
            out.append(f"  ... and {len(past) - ORG_OPEN_SHOWN} more (--json lists them all).")
        out.append("")
    if uncovered:
        out.append(
            "uv.lock that Dependabot version updates never refresh "
            '(dependabot.yml: "pip", not "uv"):'
        )
        out += [f"  {r.repository}" for r in uncovered]
        out.append("")
    partly = [r for r in results if r.unreadable]
    if partly:
        out.append(f"Lockfiles that could not be read ({sum(len(r.unreadable) for r in partly)}):")
        for r in partly:
            out += [f"  {r.repository}: {u}" for u in r.unreadable]
        out.append("")
    if failed:
        out.append(
            f"Not checked ({len(failed)}): "
            + ", ".join(f"{r.repository} ({r.problem})" for r in failed)
        )
        out.append("")
    scope = (
        "Every lockfile outside test fixtures and vendored folders was read."
        if deep
        else "Root files only: add --deep to read lockfiles in subdirectories."
    )
    out.append(
        f"{scope} Each finding names the release to upgrade to; check whether your code "
        "reaches the advisory's bug before treating it as urgent (depquiet explain, "
        "--fix-evidence)."
    )
    return out
