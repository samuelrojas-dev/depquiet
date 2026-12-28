"""``depquiet names --catalog plugins.json``: does every account of a list of repositories exist?

Many programs install their plugins from a list that has an address of GitHub for each one. When
the author of a plugin changes the name of the account or deletes it, the entry stays, and whoever
registers the old name and makes a repository called the same is in the list, with the trust that
the list has. Some lists even take the newest release of each repository by themselves.

It reads every address of GitHub in a file or in the files of a folder, whatever the format is, and
the short form ``"acme/tool"`` in JSON. It asks GitHub about each account, not about each
repository, and only looks where an address leads when its account is not there.
"""

from __future__ import annotations

import json
import re
from collections import defaultdict
from collections.abc import Callable, Iterable, Iterator
from contextlib import suppress
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from depquiet.names import _some, _wrap
from depquiet.pypi import Unanswered
from depquiet.repositories import _END, _HUB, _THERE, GitHub, Nobodys, _is_shown, _owner
from depquiet.scanners import ScanError

_LARGEST = 50_000_000  # bytes of one file
_ADDRESS = re.compile(
    rf"(?:{_HUB}|\braw\.githubusercontent\.com/|(?<![\w.])github\.com/){_THERE}{_END}"
)
_NAMED = re.compile(rf"\"(?:repo|repository|github)\"\s*:\s*\"{_THERE}\"")  # "repo": "acme/tool"
_ALONE = re.compile(rf"\"{_THERE}\"")  # in a list that only has texts
# The first word of the addresses of GitHub itself: github.com/sponsors/ada.
_NOT_ACCOUNTS = {
    *("about", "apps", "collections", "customer-stories", "enterprise", "events", "explore"),
    *("features", "issues", "login", "marketplace", "notifications", "orgs", "pulls", "search"),
    *("security", "settings", "site", "sponsors", "stars", "topics", "trending"),
    *("user-attachments", "users"),
}


@dataclass
class Report:
    path: str
    repositories: int = 0
    accounts: int = 0
    nobodys: list[Nobodys] = field(default_factory=list)
    unknown: list[str] = field(default_factory=list)  # accounts that GitHub did not answer about

    @property
    def found(self) -> bool:
        return bool(self.nobodys)

    @property
    def complete(self) -> bool:
        return not self.unknown

    def to_dict(self) -> dict[str, Any]:
        return {
            "catalog": self.path,
            "repositories": self.repositories,
            "accounts_asked": self.accounts,
            "github_accounts_not_there": [
                {"name": n.name, "where": list(n.where), "leads_to": n.now} for n in self.nobodys
            ],
            "github_not_checked": self.unknown,
        }


def _only_texts(text: str) -> bool:
    """Whether it is ``["acme/tool", "acme/other"]``."""
    if not text.lstrip().startswith("["):
        return False
    try:
        return all(isinstance(item, str) for item in json.loads(text))
    except (ValueError, RecursionError):
        return False


def listed(text: str, is_json: bool = False) -> Iterator[tuple[str, int]]:
    """Each repository that a text names, and its line."""
    kinds = [_ADDRESS]
    if is_json:
        kinds.append(_ALONE if _only_texts(text) else _NAMED)
    found = [m for kind in kinds for m in kind.finditer(text)]
    line, at = 1, 0
    for m in sorted(found, key=lambda m: m.start("owner")):
        line, at = line + text.count("\n", at, m.start("owner")), m.start("owner")
        owner, repo = m["owner"], m["repo"].rstrip(".")
        if repo and owner.lower() not in _NOT_ACCOUNTS and not _is_shown(owner, repo):
            yield f"{owner}/{repo}", line


def _many(number: int, what: str) -> str:
    several = what[:-1] + "ies" if what.endswith("y") else what + "s"
    return f"{number} {what if number == 1 else several}"


def _files(path: Path) -> Iterator[tuple[str, Path]]:
    if not path.is_dir():
        yield "", path
        return
    for file in sorted(path.rglob("*")):
        rel = file.relative_to(path)
        if file.is_file() and not any(part.startswith(".git") for part in rel.parts):
            yield rel.as_posix(), file


def read(
    path: Path, accept: Iterable[str] = (), tell: Callable[[str], None] = lambda text: None
) -> Report:
    """Ask GitHub about the account of every repository in a list."""
    fine = {name.lower() for name in accept}
    places: dict[str, list[str]] = defaultdict(list)
    spelled: dict[str, str] = {}
    try:
        for place, file in _files(path):
            if file.stat().st_size > _LARGEST:
                raise ScanError(f"{file} is too large to be a list")
            text = file.read_bytes().decode("utf-8", "replace")
            for name, line in listed(text, file.suffix in (".json", ".jsonc")):
                if name.lower() in fine:
                    continue
                where = f"{place}:{line}" if place else f"line {line}"
                known = places[spelled.setdefault(name.lower(), name)]
                if where not in known:
                    known.append(where)
    except OSError as e:
        raise ScanError(f"{path} cannot be read: {e.strerror or e}") from e
    if not places:
        raise ScanError(f"{path} has no address of a repository of GitHub")
    owners = {_owner(name): name.partition("/")[0] for name in places}
    report, hub = Report(str(path), len(places), len(owners)), GitHub()
    tell(f"Asking GitHub about {_many(len(owners), 'account')}...")
    hub.many(hub.there, ((owner,) for owner in list(owners.values())[:1]))
    if not hub.unanswered:  # when it does not answer about one, it would not about the others
        hub.many(hub.there, ((owner,) for owner in owners.values()))
    else:
        report.unknown = sorted(owners.values(), key=str.lower)
        return report
    gone = set()
    for owner, name in owners.items():
        with suppress(Unanswered):
            if not hub.there(name):
                gone.add(owner)
    lost = sorted((name for name in places if _owner(name) in gone), key=str.lower)
    hub.many(hub.where, ((name,) for name in lost))
    for name in lost:
        now = None
        with suppress(Unanswered):
            now = hub.where(name)
        report.nobodys.append(Nobodys(name, tuple(places[name]), now))
    report.unknown = [name for name in hub.unanswered if "/" not in name]
    return report


def lines(report: Report) -> Iterator[str]:
    """The report for a person."""
    many = len(report.nobodys)
    if many:
        yield f"{report.path}: the account of {many} of its repositories is not on GitHub:"
        for one in report.nobodys:
            yield from _wrap(f"{one.name}  {_some(one.where, 3)}", 2)
            if one.now:
                yield from _wrap(f"GitHub sends it to {one.now} today.")
            elif one.now is None:
                yield from _wrap("GitHub did not say where it leads.")
            else:
                yield from _wrap("There is no such repository either.")
        yield from _wrap(
            "Whoever registers one of these accounts and makes a repository with that name is in "
            "your list, and gets the people who install from it. Write the new address, or take "
            "the entry out. GitHub keeps some old addresses from being used again, and that cannot "
            "be seen from outside.",
            0,
        )
        yield ""
    elif report.complete:
        yield f"{report.path}: every account is on GitHub."
    if report.unknown:
        yield from _wrap(f"NOT CHECKED, because GitHub did not answer: {_some(report.unknown)}.", 0)
    yield from _wrap(
        f"{_many(report.repositories, 'repository')}, and asked GitHub about "
        f"{_many(report.accounts, 'account')}. Nothing was downloaded or run.",
        0,
    )
