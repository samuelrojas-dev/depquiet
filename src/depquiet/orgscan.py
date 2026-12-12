"""``depquiet org OWNER``: what scanners miss, across every repository of an organization.

Two checks a security team cannot get from its scanners, run over each active, non-fork,
non-archived repository's root lockfiles and Dependabot config, fetched read-only:

- **corrections**: a locked release an advisory's range leaves out, from the corrections
  depquiet ships (``corrections.py``). pip-audit, Dependabot and every scanner that reads the
  advisory report these releases clean. Offline once the files are fetched.
- **uv.lock not covered**: a ``uv.lock`` whose Dependabot config lists ``pip`` and not ``uv``,
  so the version updates never refresh it (``dependabot_check``).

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
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from depquiet.corrections import Correction
from depquiet.corrections import check as check_corrections
from depquiet.dependabot_check import config as dependabot_config
from depquiet.fixevidence import HTTP_STATUS, _get_json
from depquiet.parsers.osv import _LOCKFILE_PARSERS, parse_lockfiles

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
    uv_lock_uncovered: bool = False
    problem: str = ""  # why this repository was not checked, if it was not

    def to_dict(self) -> dict[str, Any]:
        out = asdict(self)
        out["corrections"] = [c.to_dict() for c in self.corrections]
        return out


def _raw_url(repo: str, path: str) -> str:
    """The raw URL of ``path``; folder names can have spaces ("1. Fabric/Fabric App")."""
    return RAW_URL.format(repo=repo, path=urllib.parse.quote(path))


def _raw_text(url: str) -> str | None:
    """The file at ``url``; ``""`` when it does not exist, ``None`` when it cannot be read."""
    request = urllib.request.Request(url, headers={"User-Agent": "depquiet"})
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            data: bytes = response.read()
            return data.decode("utf-8", errors="replace")
    except urllib.error.HTTPError as error:
        return "" if error.code == 404 else None
    except (urllib.error.URLError, OSError, TimeoutError, ValueError):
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

ListPaths = Callable[[str], "list[str] | None"]


def _git_paths(repo: str) -> list[str] | None:
    """Every file path at ``repo``'s default branch, from a tree-only shallow clone."""
    with tempfile.TemporaryDirectory(prefix="depquiet-org-tree-") as tmp:
        env = {**os.environ, "GIT_TERMINAL_PROMPT": "0"}
        try:
            cloned = subprocess.run(
                ["git", "clone", "-q", "--depth", "1", "--filter=blob:none", "--no-checkout",
                 f"https://github.com/{repo}", tmp],
                capture_output=True, text=True, timeout=300, env=env, check=False,
            )  # fmt: skip
            if cloned.returncode:
                return None
            listed = subprocess.run(
                ["git", "-C", tmp, "ls-tree", "-r", "--name-only", "HEAD"],
                capture_output=True, text=True, timeout=120, env=env, check=False,
            )  # fmt: skip
        except (OSError, subprocess.SubprocessError):
            return None
        return listed.stdout.splitlines() if listed.returncode == 0 else None


def lockfile_paths(paths: list[str]) -> list[str]:
    """The project lockfiles among ``paths``: known names, outside fixtures and vendored code."""
    out = []
    for path in paths:
        parts = path.split("/")
        if parts[-1] in LOCKFILES and not SKIP_DIRS.intersection(p.lower() for p in parts[:-1]):
            out.append(path)
    return sorted(out, key=lambda p: (p.count("/"), p))[:MAX_LOCKFILES]


def check_repository(
    repo: str,
    *,
    fetch_text: FetchText = _raw_text,
    deep: bool = False,
    list_paths: ListPaths = _git_paths,
) -> RepoResult:
    """Fetch ``repo``'s lockfiles (root ones, or every one with ``deep``) and Dependabot
    config, and run both checks."""
    result = RepoResult(repo)
    if deep:
        listed = list_paths(repo)
        if listed is None:
            result.problem = "could not list its files"
            return result
        candidates = lockfile_paths(listed)
    else:
        candidates = list(LOCKFILES)
    with tempfile.TemporaryDirectory(prefix="depquiet-org-") as tmp:
        root = Path(tmp)
        for i, name in enumerate(candidates):
            text = fetch_text(_raw_url(repo, name))
            if text is None:
                result.problem = f"could not fetch {name}"
                return result
            if not text:
                continue
            # One folder per lockfile: parse_lockfiles reads a project directory.
            folder = root / str(i)
            folder.mkdir()
            (folder / name.rsplit("/", 1)[-1]).write_text(text, encoding="utf-8")
            unreadable: list[str] = []
            packages = parse_lockfiles(folder, unreadable)
            if unreadable:
                result.problem = f"could not read {name}"
                return result
            result.lockfiles.append(name)
            for found in check_corrections(packages):
                result.corrections.append(found)
                result.correction_paths.append(name)
        config_dir = root / "config"
        for name in DEPENDABOT_FILES:
            text = fetch_text(_raw_url(repo, name))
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
) -> list[RepoResult]:
    repos = list_repositories(owner, days=days, fetch=fetch, token=token, limit=limit)

    def one(repo: str) -> RepoResult:
        # One repository that cannot be read must not stop the others, nor read as clean.
        try:
            return check_repository(repo, fetch_text=fetch_text, deep=deep)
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
        out.append("Locked releases your scanners report clean (the advisory's range is wrong):")
        for r in missed:
            for c, path in zip(r.corrections, r.correction_paths, strict=True):
                where = r.repository + ("" if "/" not in path else f" ({path})")
                out.append(
                    f"  {where}: {c.package} {c.version} ({c.id}, {c.severity or 'n/a'}). "
                    f"{c.note} Upgrade to {c.upgrade_to}."
                )
        out.append("")
    else:
        out.append("No locked release that an advisory's range leaves out.")
        out.append("")
    if uncovered:
        out.append(
            'uv.lock that Dependabot never refreshes (dependabot.yml lists "pip", not "uv"):'
        )
        out += [f"  {r.repository}" for r in uncovered]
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
