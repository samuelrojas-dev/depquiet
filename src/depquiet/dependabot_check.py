"""Is Dependabot already fixing these alerts, or has it stopped?

A scan says what is vulnerable and what release fixes it. This says what Dependabot is doing
about it in the same repository: which fixable alerts already have an open Dependabot pull
request, which have none, and whether Dependabot's version updates look stalled (configured,
yet no pull request for far longer than their schedule, while fixes are waiting).

It reads ``.github/dependabot.yml`` and the repository's pull requests through GitHub's API,
read-only. What it cannot see, it says: Dependabot *security* updates are a repository setting
the API does not show to a read-only token, so "not configured" is about version updates only.
"""

from __future__ import annotations

import os
import re
import subprocess
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from depquiet.fixevidence import HTTP_STATUS, _get_json

Fetch = Callable[[str, dict[str, str]], Any]

# depquiet's package managers -> the package-ecosystem values Dependabot uses for them.
# A scan reports "pip" when pip-audit read a uv project, so every Python manager maps to both.
ECOSYSTEMS = {
    "uv": {"uv", "pip"},
    "poetry": {"uv", "pip"},
    "pip": {"uv", "pip"},
    "npm": {"npm"},
    "pnpm": {"npm"},
}
# The branch folder Dependabot uses for each package-ecosystem.
BRANCHES = {"npm": "npm_and_yarn"}
INTERVAL_DAYS = {
    "daily": 1,
    "weekly": 7,
    "monthly": 31,
    "quarterly": 92,
    "semiannually": 183,
    "yearly": 366,
}
# Stalled: no Dependabot pull request for this many schedule intervals, and at least two weeks.
STALL_INTERVALS = 3
# GitHub pauses Dependabot when one of its pull requests has been open this long untouched.
PAUSE_DAYS = 90


def _norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def repository(path: Path) -> str:
    """``owner/name`` from GITHUB_REPOSITORY or the git remote ``origin``, or ""."""
    slug = os.environ.get("GITHUB_REPOSITORY", "")
    if re.fullmatch(r"[\w.-]+/[\w.-]+", slug):
        return slug
    try:
        url = subprocess.run(
            ["git", "-C", str(path), "remote", "get-url", "origin"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        ).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return ""
    match = re.search(r"github\.com[:/]([\w.-]+)/([\w.-]+?)(?:\.git)?/?$", url)
    return f"{match.group(1)}/{match.group(2)}" if match else ""


def config(path: Path) -> dict[str, str]:
    """package-ecosystem -> schedule interval, from ``.github/dependabot.yml``.

    A small reader for the fields this needs, not a YAML parser: each ``- package-ecosystem:``
    starts an update block, and the block's ``interval:`` is its schedule."""
    for name in ("dependabot.yml", "dependabot.yaml"):
        file = path / ".github" / name
        if file.is_file():
            text = file.read_text(encoding="utf-8", errors="replace")
            break
    else:
        return {}
    out: dict[str, str] = {}
    disabled: set[str] = set()
    current = None
    for line in text.splitlines():
        line = line.split("#", 1)[0]
        eco = re.match(r"\s*-?\s*package-ecosystem:\s*[\"']?([\w-]+)", line)
        if eco:
            current = eco.group(1)
            out.setdefault(current, "")
            continue
        interval = re.match(r"\s*interval:\s*[\"']?(\w+)", line)
        if interval and current and not out[current]:
            out[current] = interval.group(1)
        # open-pull-requests-limit: 0 turns version updates off on purpose (security updates
        # only), so such a block neither stalls nor leaves a lockfile uncovered.
        if current and re.match(r"\s*open-pull-requests-limit:\s*[\"']?0[\"']?\s*$", line):
            disabled.add(current)
    return {e: i for e, i in out.items() if e not in disabled}


def grouped(path: Path) -> set[str]:
    """The package-ecosystems whose update block in ``.github/dependabot.yml`` has ``groups:``."""
    for name in ("dependabot.yml", "dependabot.yaml"):
        file = path / ".github" / name
        if file.is_file():
            text = file.read_text(encoding="utf-8", errors="replace")
            break
    else:
        return set()
    out: set[str] = set()
    current = None
    for line in text.splitlines():
        line = line.split("#", 1)[0]
        eco = re.match(r"\s*-?\s*package-ecosystem:\s*[\"']?([\w-]+)", line)
        if eco:
            current = eco.group(1)
            continue
        if current and re.match(r"\s*groups:\s*$", line):
            out.add(current)
    return out


def grouped_pip_skips_uv_lock(path: Path, has_uv_lock: bool) -> bool:
    """A ``uv.lock`` that only a grouped ``pip`` block covers, whose grouped updates skip it.

    Observed, not documented: with ``package-ecosystem: "pip"``, Dependabot's grouped
    updates edited ``pyproject.toml`` and left ``uv.lock`` as it was (EverOS before
    December 16, 2026; Azure-Samples' chat-with-your-data accelerator), while ungrouped
    ones did change ``uv.lock`` (superdesigndev/treg, microsoft/magentic-ui, and a single
    update in that accelerator). After EverOS switched the block to ``"uv"``, its grouped
    updates changed ``uv.lock``. So only the grouped case is reported: "pip never
    refreshes uv.lock", which depquiet said before 0.106.7, was wrong.
    """
    configured = config(path)
    return has_uv_lock and "pip" in configured and "uv" not in configured and "pip" in grouped(path)


@dataclass
class DependabotStatus:
    repository: str
    configured: dict[str, str]  # package-ecosystem -> interval, for this project's ones
    covered: dict[str, list[int]]  # package -> open Dependabot pull requests naming it
    uncovered: list[str]  # fixable packages with no open Dependabot pull request
    last_pr: str = ""  # date of the newest Dependabot pull request, any state
    stalled: bool = False
    oldest_open: str = ""  # date of the oldest open Dependabot pull request
    paused: bool = False  # stalled, with a pull request open past GitHub's 90-day pause rule
    # uv.lock is there, and only a grouped "pip" block covers it: grouped "pip" updates edit
    # pyproject.toml and leave uv.lock as it was (``grouped_pip_skips_uv_lock``).
    uv_lock_uncovered: bool = False
    problem: str = ""  # why the API part could not be read, if it could not
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "repository": self.repository,
            "configured": self.configured,
            "covered": self.covered,
            "uncovered": self.uncovered,
            "last_pr": self.last_pr,
            "stalled": self.stalled,
            "oldest_open": self.oldest_open,
            "likely_paused": self.paused,
            "uv_lock_not_covered": self.uv_lock_uncovered,
            "problem": self.problem,
        }

    def lines(self) -> list[str]:
        out = ["Dependabot:"]
        if self.problem:
            out.append(
                f"   Could not read {self.repository or 'the repository'}'s pull "
                f"requests ({self.problem})."
            )
            return out
        if not self.configured:
            out.append(
                "   No Dependabot version updates are configured for this project's "
                "packages (.github/dependabot.yml). Security updates are a repository "
                "setting depquiet cannot see."
            )
        if self.covered:
            listed = ", ".join(f"{p} (#{', #'.join(map(str, n))})" for p, n in self.covered.items())
            out.append(f"   Already has an open Dependabot pull request: {listed}.")
        if self.uncovered:
            out.append(f"   No open Dependabot pull request: {', '.join(self.uncovered)}.")
        if self.uv_lock_uncovered:
            out.append(
                '   ⚠️  dependabot.yml groups the "pip" updates for this uv.lock. Grouped '
                '"pip" updates have edited pyproject.toml and left uv.lock as it was, while '
                'grouped "uv" updates change uv.lock. Use package-ecosystem "uv" for it.'
            )
        if self.stalled:
            schedule = ", ".join(f"{e} {i}" for e, i in self.configured.items() if i)
            out.append(
                f"   ⚠️  Version updates are scheduled ({schedule}), but the newest "
                f"Dependabot pull request here was opened on {self.last_pr or 'no date'}: "
                "Dependabot looks stalled for these."
            )
        if self.paused:
            out.append(
                f"   A Dependabot pull request has been open since {self.oldest_open}. GitHub "
                "pauses Dependabot (security updates too) once one has been open 90 days and "
                "nobody has merged, closed or commented on a Dependabot pull request in that "
                "time, so this is likely that pause. Merging or closing one of them resumes it."
            )
        return out


def check(
    path: Path,
    package_manager: str,
    fixable: list[str],
    *,
    fetch: Fetch = _get_json,
    token: str | None = None,
    now: datetime | None = None,
) -> DependabotStatus:
    """What Dependabot is doing about ``fixable`` (packages with a fixed release)."""
    slug = repository(path)
    wanted = set().union(*(ECOSYSTEMS.get(m, set()) for m in package_manager.split("+")))
    configured = {e: i for e, i in config(path).items() if e in wanted}
    fixable = sorted(dict.fromkeys(fixable), key=str.lower)
    status = DependabotStatus(slug, configured, {}, fixable)
    status.uv_lock_uncovered = grouped_pip_skips_uv_lock(path, (path / "uv.lock").is_file())
    if not slug:
        status.problem = "no GitHub repository found: set GITHUB_REPOSITORY or a github.com origin"
        return status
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
    # Dependabot's own pull requests for this project's ecosystems, newest first: its branches
    # are dependabot/<ecosystem>/..., so updates for docs or Actions do not hide a stalled uv.
    bot: list[dict[str, Any]] = []
    for eco in sorted(wanted):
        branch = BRANCHES.get(eco, eco)
        query = f"repo:{slug}+is:pr+author:app/dependabot+head:dependabot/{branch}"
        found = fetch(
            f"https://api.github.com/search/issues?q={query}&sort=created&order=desc&per_page=100",
            headers,
        )
        if not isinstance(found, dict) or not isinstance(found.get("items"), list):
            code = found.get(HTTP_STATUS) if isinstance(found, dict) else None
            status.problem = f"GitHub answered {code}" if code else "GitHub's API is unreachable"
            return status
        bot += found["items"]
    bot = list({p.get("number"): p for p in bot}.values())
    bot.sort(key=lambda p: str(p.get("created_at", "")), reverse=True)
    if bot:
        status.last_pr = str(bot[0].get("created_at", ""))[:10]
    open_text = [
        (p["number"], _norm(f"{p.get('title', '')}\n{p.get('body') or ''}"))
        for p in bot
        if p.get("state") == "open"
    ]
    for package in fixable:
        word = re.compile(rf"(?<![\w-]){re.escape(_norm(package))}(?![\w-])")
        numbers = [n for n, text in open_text if word.search(text)]
        if numbers:
            status.covered[package] = numbers
    status.uncovered = [p for p in fixable if p not in status.covered]
    opened = sorted(str(p.get("created_at", ""))[:10] for p in bot if p.get("state") == "open")
    status.oldest_open = next((d for d in opened if d), "")
    days = [INTERVAL_DAYS.get(i, 0) for i in configured.values() if i]
    # With uv.lock uncovered the missing pull requests are explained; "stalled" would mislead.
    if status.uncovered and days and not status.uv_lock_uncovered:
        limit = max(14, STALL_INTERVALS * min(days))
        now = now or datetime.now(UTC)
        if not status.last_pr:
            status.stalled = True
        else:
            last = datetime.fromisoformat(status.last_pr).replace(tzinfo=UTC)
            status.stalled = (now - last).days > limit
        if status.stalled and status.oldest_open:
            oldest = datetime.fromisoformat(status.oldest_open).replace(tzinfo=UTC)
            status.paused = (now - oldest).days > PAUSE_DAYS
    return status
