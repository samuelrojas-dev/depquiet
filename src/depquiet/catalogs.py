"""``depquiet names --catalog plugins.json``: does every account of a list of repositories exist?

Many programs install their plugins from a list that has an address of GitHub for each one. When
the author of a plugin changes the name of the account or deletes it, the entry stays, and whoever
registers the old name and makes a repository called the same is in the list, with the trust that
the list has. Some lists even take the newest release of each repository by themselves.

It reads every address of GitHub in a file or in the files of a folder, whatever the format is, and
the short form ``"acme/tool"`` in JSON. It asks GitHub about each account, not about each
repository, and only looks where an address leads when its account is not there, or when the list
had the address before somebody made the account.
"""

from __future__ import annotations

import json
import re
from collections import defaultdict
from collections.abc import Callable, Iterable, Iterator
from contextlib import suppress
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from depquiet.names import SAME_PEOPLE, _dateless_lines, _later_lines, _some, _wrap
from depquiet.pypi import Unanswered
from depquiet.repositories import (
    _END,
    _HUB,
    _THERE,
    GitHub,
    Later,
    Nobodys,
    _is_shown,
    _owner,
    later,
    token,
)
from depquiet.scanners import ScanError
from depquiet.taken import History

_LARGEST = 50_000_000  # bytes of one file
_STEP = 500  # accounts, to say how it goes
_ADDRESS = re.compile(
    rf"(?:{_HUB}|\braw\.githubusercontent\.com/|(?<![\w.])github\.com/){_THERE}{_END}"
)
_NAMED = re.compile(rf"\"(?:repo|repository|github)\"\s*:\s*\"{_THERE}\"")  # "repo": "acme/tool"
_ALONE = re.compile(rf"\"{_THERE}\"")  # in a list that only has texts
_SILENT = "git did not answer"
_NO_HISTORY = "git does not have it"
_CUT = "this clone does not have the whole history"
# The first word of the addresses of GitHub itself: github.com/sponsors/ada.
_NOT_ACCOUNTS = {
    *("about", "apps", "c", "collections", "customer-stories", "enterprise", "events", "explore"),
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
    later: list[Later] = field(default_factory=list)  # somebody made the account afterwards
    unknown: list[str] = field(default_factory=list)  # what GitHub did not answer about
    asked_too_much: bool = False  # and it said that it was because of that
    token: bool = False
    dateless: list[str] = field(default_factory=list)  # accounts, about when GitHub made them
    history: str = ""  # why it is not known since when the list has each address

    @property
    def found(self) -> bool:
        return bool(self.nobodys or self.later)

    @property
    def complete(self) -> bool:
        return not self.unknown and self.history != _SILENT

    def to_dict(self) -> dict[str, Any]:
        return {
            "catalog": self.path,
            "repositories": self.repositories,
            "accounts_asked": self.accounts,
            "github_accounts_not_there": [
                {"name": n.name, "where": list(n.where), "leads_to": n.now} for n in self.nobodys
            ],
            "github_accounts_made_later": [one.to_dict() for one in self.later],
            "github_not_checked": self.unknown,
            "github_dates_not_known": len(self.dateless),
            "history_not_read": self.history,
        }


def _is_json(file: Path, text: str) -> bool:
    """Some lists have no ending in the name of the file."""
    said = file.suffix in (".json", ".jsonc")
    return said or (not file.suffix and text.lstrip().startswith(("[", "{")))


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
    files: dict[str, list[str]] = defaultdict(list)
    spelled: dict[str, str] = {}
    try:
        for place, file in _files(path):
            if file.stat().st_size > _LARGEST:
                raise ScanError(f"{file} is too large to be a list")
            text = file.read_bytes().decode("utf-8", "replace")
            for name, line in listed(text, _is_json(file, text)):
                if name.lower() in fine:
                    continue
                where = f"{place}:{line}" if place else f"line {line}"
                known = places[spelled.setdefault(name.lower(), name)]
                if where not in known:
                    known.append(where)
                if (rel := place or file.name) not in files[spelled[name.lower()]]:
                    files[spelled[name.lower()]].append(rel)
    except OSError as e:
        raise ScanError(f"{path} cannot be read: {e.strerror or e}") from e
    if not places:
        raise ScanError(f"{path} has no address of a repository of GitHub")
    of: dict[str, list[str]] = defaultdict(list)  # the repositories of each account
    for name in places:
        of[_owner(name)].append(name)
    owners = {account: names[0].partition("/")[0] for account, names in of.items()}
    hub, key = GitHub(), token()
    report = Report(str(path), len(places), len(owners), token=bool(key))
    tell(f"Asking GitHub about {_many(len(owners), 'account')}{', with your token' * bool(key)}")
    if key:
        hub.ask_api(key, owners.values())
    questions = [(owner, *of[account][:3]) for account, owner in owners.items()]
    for start in range(0, len(questions), _STEP):
        if start:
            tell(f"{start} of {len(questions)}")
        hub.many(hub.there, questions[start : start + _STEP])
    gone = set()
    for account, owner in owners.items():
        with suppress(Unanswered):
            if not hub.there(owner):
                gone.add(account)
    lost = sorted((name for name in places if _owner(name) in gone), key=str.lower)
    if key:
        hub.ask_api(key, lost)
    hub.many(hub.where, ((name,) for name in lost))
    for name in lost:
        now = None
        with suppress(Unanswered):
            now = hub.where(name)
        report.nobodys.append(Nobodys(name, tuple(places[name]), now))
    folder, place = (path, ".") if path.is_dir() else (path.parent, path.name)
    history = History(folder)
    if history.start is None or not history.has(place):
        report.history = _NO_HISTORY
    elif history.short:
        report.history = _CUT
    else:
        tell("Reading since when the list has each address")
    unsure = []
    try:
        for one in later(hub, key, history, files):
            if one.unsure:
                unsure.append(one.name)
            else:
                report.later.append(replace(one, where=tuple(places[one.name])))
    except TimeoutError:
        report.history = report.history or _SILENT
    report.later.sort(key=lambda one: one.name.lower())
    report.unknown = [*(name for name in hub.unanswered if "/" not in name), *sorted(unsure)]
    report.dateless = hub.dateless(owners.values())
    report.asked_too_much = hub.tired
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
    if many := len(report.later):
        yield f"{report.path}: the account of {many} of its repositories is newer than the entry:"
        for late in report.later:
            yield from _later_lines(late, 3)
        yield from _wrap(
            f"{SAME_PEOPLE} Write the new address, or take the entry out. If you know whose the "
            "account is, use --accept.",
            0,
        )
        yield ""
    if not report.found and report.complete:
        sure = not report.dateless and not report.history
        yield f"{report.path}: every account is on GitHub{', and older than its entry' * sure}."
    if report.unknown:
        yield from _wrap(f"NOT CHECKED, because GitHub did not answer: {_some(report.unknown)}.", 0)
    if report.asked_too_much:
        yield from _wrap(
            "GitHub answers only some questions of each connection. With a token of yours in "
            "GITHUB_TOKEN (gh auth token shows one) it answers about 200 accounts at a time.",
            0,
        )
    if report.history == _SILENT:
        yield from _wrap(
            "NOT CHECKED, because git did not answer: whether somebody made one of the accounts "
            "after the list had its address.",
            0,
        )
    elif report.history:
        yield from _wrap(
            "To see whether somebody took the name of an account afterwards, it needs the history "
            f"of the list, and {report.history}."
            + " In GitHub Actions, give actions/checkout fetch-depth: 0."
            * (report.history == _CUT),
            0,
        )
    elif report.dateless and report.token:
        yield from _dateless_lines(report.dateless, "the list")
    elif report.dateless:
        yield from _wrap(
            "Without a token it only looks at when an account was made if its repositories are not "
            "in their place. With one in GITHUB_TOKEN it looks at all of them.",
            0,
        )
    yield from _wrap(
        f"{_many(report.repositories, 'repository')}, and asked GitHub about "
        f"{_many(report.accounts, 'account')}. Nothing was downloaded or run.",
        0,
    )
