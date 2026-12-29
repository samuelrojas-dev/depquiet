"""The repositories of GitHub that a project takes code from, when nobody has the account.

``pip install git+https://github.com/acme-dev/tool`` works for years after acme-dev changed its name
to acme, because GitHub sends the old address to the new one. But the old name is free, and whoever
registers it and makes a repository called ``tool`` gets everybody who still uses that address. An
address that was never right, or whose account was deleted, is the same without the redirect.

It looks at what installs or runs that code: ``git+https`` in requirements, in documents and in the
messages of the code, ``git = "https://..."`` in a TOML file, ``git clone``, ``curl`` and ``wget``,
the actions of a workflow, the hooks of pre-commit, ``github:`` in npm, the plugins and skills of
coding agents, ``go install``, ``brew tap``, and the modules of Terraform, CMake and Kustomize. In
a program, also the commands that are lists, the downloads and the updates (depquiet.incode). An
address with a whole commit is safe: nobody can make another repository with the same commit.

And the pages, ``https://acme-dev.github.io/charts``: GitHub sends nobody from the page of the old
name to the new one, so it is gone until somebody registers the name and puts something there.

GitHub keeps some of the old addresses from being used again: the ones of an action of its
Marketplace, or with more than 100 clones in the week before the change. Nobody can see that from
outside, so the report says it.

When somebody has taken the old name already, its account is there and everything looks fine. What
gives it away is the date, as with the names of PyPI: the account is newer than the address in the
files of the project.
"""

from __future__ import annotations

import http.client
import json
import os
import re
import time
import urllib.parse
from bisect import bisect_right
from collections import defaultdict
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping, Sequence
from contextlib import suppress
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from fnmatch import fnmatch
from pathlib import Path
from typing import Any

from depquiet import incode, variables
from depquiet.dependabot_check import repository
from depquiet.filters.reachability import _source_files
from depquiet.incode import HUB, THERE
from depquiet.installcommands import _BARE, _IMAGE, _LARGEST, _WRITTEN, is_left_out
from depquiet.pypi import Registry, Unanswered, _connect
from depquiet.taken import History

_END = r"(?=[\s\"'`@#)\]>;,&|\\/?]|$)"
_TOOL = r"\b(?:curl|wget|iwr|irm|Invoke-WebRequest|ADD|kubectl)\b[^\n]{0,200}?https?://"
_FILE = (  # a file, whose hash can be in one of the next lines
    re.compile(rf"{_TOOL}raw\.githubusercontent\.com/(?:wiki/)?{THERE}(?P<at>/[^\s\"'`]+)"),
    re.compile(rf"{_TOOL}github\.com/{THERE}/(?:releases|raw|archive)(?P<at>/[^\s\"'`]+)"),
)
_KINDS = (
    re.compile(rf"git\+{HUB}{THERE}{_END}(?P<at>[@#][^\s\"'`)]+)?"),
    re.compile(rf"\bgit\s+(?:-\S+\s+\S+\s+)*clone\s[^\n|;&\[\]]{{0,120}}?{HUB}{THERE}{_END}"),
    *_FILE,
    re.compile(rf"(?<![\w:/.(-])github:{THERE}{_END}(?P<at>[#/][^\s\"'`]+)?"),
    re.compile(
        rf"\b(?:cargo\s+install\s[^\n|;&]{{0,80}}?--git[ =]|asdf\s+plugin[\s-]add\s+\S+\s+)[\"']?"
        rf"{HUB}{THERE}{_END}(?P<at>[^\n|;&]{{0,80}})"
    ),
    re.compile(
        rf"\bgh\s+(?:ext(?:ension)?s?\s+install|repo\s+clone)\s+(?:{HUB})?{THERE}{_END}(?P<at>)"
    ),
    re.compile(  # copies a template, and most of them install or run something afterwards
        r"\b(?:(?:degit|tiged|gitpick)(?:@\S+)?\s+(?:-\S+\s+)*(?:gh:|github:)?"
        r"|(?:giget(?:@\S+)?(?:\s+copy)?|cookiecutter|copier\s+copy)\s+(?:-\S+\s+)*(?:gh:|github:)"
        rf"|(?:degit|tiged|gitpick|cookiecutter|copier\s+copy)(?:@\S+)?\s+(?:-\S+\s+)*{HUB})"
        rf"{THERE}(?=[\s\"'`#/)]|$)(?P<at>#[^\s\"'`]+)?"
    ),
    # The checksum database of Go has the releases of everybody, so only the newest can change.
    re.compile(
        rf"\bgo\s+(?:install|get|run)\s+(?:-\S+\s+)*github\.com/{THERE}(?:/[^\s@\"'`]*)?"
        r"(?P<at>@(?:latest|upgrade|main|master|HEAD)\b|(?=[\"'`)]|\s*(?:$|[&|;#]))|(?=\s+\./))"
    ),
)
_TAP = re.compile(  # acme/tools is github.com/acme/homebrew-tools
    r"\bbrew\s+(?:tap\s+(?P<owner>[A-Za-z\d][A-Za-z\d-]{0,38})/(?:homebrew-)?(?P<repo>[\w.-]+)"
    r"(?=[\s\"'`&;|)]*(?:$|[&;|\"'`)]|#))"
    r"|install\s+(?:-\S+\s+)*(?P<owner2>[A-Za-z\d][A-Za-z\d-]{0,38})/(?:homebrew-)?(?P<repo2>[\w.-]+)"
    r"/[\w.@+-]+)"
)
_MODULE = re.compile(  # of Terraform
    rf"^\s*source\s*=\s*\"(?:git::)?(?:https?://|(?:ssh://)?git@)?github\.com[/:]{THERE}"
    r"(?=[/?\"])(?P<at>[^\"]*)\""
)
_FETCHED = re.compile(rf"\bGIT_REPOSITORY\s+[\"']?{HUB}{THERE}{_END}")  # by CMake
_RESOURCE = re.compile(  # of Kustomize
    rf"^\s*-\s+[\"']?(?:git::)?(?:https?://)?github\.com/{THERE}/"
    r"(?P<at>[^\s\"'?]*\?(?:ref|version)=[^\s\"']+)"
)
_PAGE = r"https?://(?P<owner>[A-Za-z\d][A-Za-z\d-]{0,38})\.github\.io(?:/(?P<repo>[\w.-]*))?"
_PAGES = (
    re.compile(rf"{_TOOL.removesuffix('https?://')}{_PAGE}"),
    re.compile(
        r"\bhelm\s+(?:repo\s+add\s+(?:-\S+\s+)*\S+|[a-z][^\n|;&]{0,200}?\s--repo)[\s=]+[\"']?"
        + _PAGE
    ),
    re.compile(r"\bdeb(?:-src)?\s+(?:\[[^\]\n]*\]\s+)?" + _PAGE),
    re.compile(
        r"(?:^|\s)(?:--(?:extra-)?index-url|--find-links|-f|--add-repo|--repository)[\s=]+[\"']?"
        + _PAGE
    ),
    re.compile(r"\b(?:repository|repoURL|repo_?url|baseurl)[\"']?\s*[:=]\s*[\"']?" + _PAGE, re.I),
    re.compile(r"<script\b[^>\n]{0,200}?\bsrc\s*=\s*[\"']" + _PAGE, re.I),
)
_IO = ".github.io"
_MORE_FILES = {".tf", ".tofu", ".hcl", ".cmake", ".html", *incode.PROGRAMS}  # without commands
_TABLE = re.compile(rf"\bgit\s*=\s*[\"']{HUB}{THERE}{_END}")
# A coding agent does what is in there: claude plugin marketplace add acme/tool, npx skills add ...
_AGENT = re.compile(
    r"\b(?:(?:plugin\s+marketplace|(?:npx|bunx|dlx)\s+(?:-\S+\s+)*skills(?:@\S+)?)\s+add\s+"
    rf"(?:{HUB})?"
    rf"|(?:plugins?|extensions?)\s+(?:install|add)\s+{HUB}){THERE}{_END}(?P<at>[@#][^\s\"'`)]+)?"
)
_USES = re.compile(rf"^\s*(?:-\s*)?uses:\s*[\"']?{THERE}(?:/[^@\s\"']*)?(?P<at>@[^\s\"'#]+)")
_HOOK = re.compile(rf"^\s*(?:-\s*)?repo:\s*[\"']?{HUB}{THERE}{_END}")
_LOCK = Path(".github/workflows/actions.lock")  # gh actions-lock writes it
_LOCKED = re.compile(
    r"\s*(?:['\"]?(?P<file>\.github/workflows/[^'\":]+)['\"]?:"
    r"|-\s*['\"]?(?P<repository>[\w.-]+/[\w.-]+)(?:/[^@'\"]*)?@(?P<ref>[^'\"\s]+))"
)
# In a package.json, where the package comes from: that installs nothing.
_ABOUT = re.compile(r"\"(?:url|repository|homepage|bugs)\"\s*:\s*\"$")
_QUICK = re.compile(
    rb"github|uses:|(?:marketplace|skills\S*)[\"']?[\s,]+[\"']?add|brew\s|gh\s+(?:ext|repo)"
    rb"|degit|tiged|giget|gitpick|gh:|updateElectronApp|setGitHubUser"
)
_SAID = re.compile(_QUICK.pattern.decode())
_COMMIT = re.compile(r"(?<![0-9a-f])[0-9a-f]{40}(?![0-9a-f])")
_OF_GITHUB = {"actions", "github"}
_PATIENCE = 90  # seconds that GitHub can make it wait
_TOKENS = ("DEPQUIET_GITHUB_TOKEN", "GITHUB_TOKEN", "GH_TOKEN")
_FILES = "codeload.github.com"  # the server of its downloads
_MANY = 200  # accounts in one question to its API, which gives up after 10 seconds
_FEWER = 100  # repositories
_FEW = 25  # and the least, when it does not answer about more
_FAILURES = 4  # questions without an answer, one after the other, before it goes on without it
_TOO_MUCH = "it was asked too much"
_VERSION = r"(?:v?\d.*-\d+-g)?[\da-f]{7,40}"  # at the end of the name of a download
_PICTURE = re.compile(r"githubusercontent\.com/u/(\d+)")
# The numbers of the accounts of GitHub go up with time. Here is one of the first of each month, in
# thousands: whoever has a larger one made the account in that month or later. Taken in December
# 2026 from the dates of 8,400 accounts, and right for 5,900 others.
_SINCE = 2016
# fmt: off
_NUMBERS = (
    16537, 16998, 17614, 18238, 19171, 19719, 20247, 20810, 21686, 22557, 23189, 24291,
    24878, 25530, 26151, 26855, 28624, 29125, 29933, 30662, 31560, 32470, 33401, 34217,
    35013, 36153, 36996, 37994, 38952, 39823, 40804, 42151, 42965, 43815, 44702, 45530,
    46309, 47235, 48117, 49147, 50165, 51269, 52389, 53603, 54758, 56029, 57271, 58378,
    59420, 60542, 61640, 62988, 64649, 66236, 67684, 69080, 70552, 72179, 73769, 75310,
    76828, 78332, 79841, 81738, 83492, 85195, 86757, 88278, 89942, 91720, 93503, 95353,
    96963, 98801, 100729, 102796, 104721, 106647, 108548, 110460, 112646, 114832, 117189, 119562,
    121738, 124115, 126702, 129584, 132266, 135424, 138327, 141126, 143765, 146609, 149635, 152579,
    155347, 158453, 161806, 165700, 168622, 171448, 174299, 177182, 180155, 183455, 187061, 190361,
    193476, 197339, 201325, 205752, 209910, 214500, 218734, 223976, 229752, 235523, 241458, 247085,
    252415, 258570, 264761, 272699, 280838, 289709, 298663, 311693, 324118, 336407, 351207, 363365,
)
# fmt: on
_BEFORE = datetime(2008, 1, 1, tzinfo=UTC)  # the first accounts
_OWNERS = ("User", "Organization")
_LATER = timedelta(days=1)  # who writes about an account on the day that they make it
_COPIES = 20  # files that have the same address
# What comes before an address of GitHub in a file, and what makes another address of it.
_HERE = re.compile(
    rb"(?:(?<![\w-])github(?:\.com(?:/repos/|[:/])|:)|githubusercontent\.com/|(?:^|[^\w./:@-]))\Z"
)
_MORE = re.compile(rb"[\w-]|\.(?!git\b)\w")
_LONGEST = 2_000  # characters of a line: a longer one is data
_AROUND = 6  # lines around an address with a variable, where its commit or its hash can be
_NEXT = 3  # lines where the commit of a hook, of a clone or of a table can be
# Where a line that starts with # is a comment, and not a title.
_COMMENTS = {".yml", ".yaml", ".sh", ".bash", ".zsh", ".toml", ".cfg", ".txt", ".in", ".py", ""}
# The first word of the addresses of GitHub itself: github.com/sponsors/ada.
_NOT_ACCOUNTS = {
    *("about", "apps", "c", "collections", "customer-stories", "enterprise", "events", "explore"),
    *("features", "issues", "login", "marketplace", "new", "notifications", "orgs", "pulls"),
    *("search", "security", "settings", "site", "sponsors", "stars", "topics", "trending"),
    *("user-attachments", "users"),
}
# Accounts that only show where the real one goes: your-org, <user>, username.
_SHOWN = re.compile(
    r"your.*|my-?(?:org|user|name|account|company|team|github).*|.*user-?name|(?:git)?-?user"
    r"|org(?:ani[sz]ation)?|owner|example.*|foo|bar|baz|some(?:one|body)|contributor|you|me|name"
    r"|account|contoso|fabrikam|attacker|evil.*|octocat|path|repo|project|company|namespace"
    r"|login|git-?name|fork|xxx+"
    r"|(?:dein|tu|seu|ditt?|votre|ton|tuo|twoja|vase)-.*",
    re.IGNORECASE,
)


class TooMany(Unanswered):
    """It was asked too much. It would not answer about anything else either."""


@dataclass(frozen=True, order=True)
class Made:
    """When somebody made an account or a repository."""

    day: datetime
    exact: bool = True  # or it was then or later, when only the number of the account is known


def token() -> str:
    """The token of the user for GitHub, "" when there is none."""
    return next((said for name in _TOKENS if (said := os.environ.get(name))), "")


class GitHub(Registry):
    """What GitHub says about each account and each repository.

    Its pages stop answering a connection that asks about some tens of them. So it asks first the
    server of its downloads, which names the account that a repository is in today, and looks only
    at the pages of what is not where it was. With a token, its API answers about many at once.
    """

    at_once = 4

    def __init__(self) -> None:
        super().__init__()
        self._made: dict[str, Made] = {}
        self._over: dict[str, str] = {}  # a server that is not asked any more, and why
        self._failed: dict[str, int] = defaultdict(int)  # times in a row

    def where(self, repository: str) -> str:
        """The repository that an address leads to today, "" when it leads nowhere."""
        found: str = self._ask(
            repository, lambda: self._now(repository) or _leads_to(repository, self._page)
        )
        return found

    def there(self, owner: str, *repositories: str) -> bool:
        """Whether there is an account with that name: it is, when one of its repositories is."""
        found: bool = self._ask(
            f"{owner} @",
            lambda: (
                any(_owner(self._now(name)) == owner.lower() for name in repositories)
                or self._picture(owner)
            ),
        )
        return found

    def made(self, name: str) -> Made | None:
        """When somebody made an account (``acme``) or a repository (``acme/tool``), if known."""
        return self._made.get(name.lower())

    def dateless(self, owners: Iterable[str]) -> list[str]:
        """The accounts that are there, when it is not known since when."""
        there = (o for o in owners if self._known.get(f"{o} @", True) is True)
        return sorted(o for o in there if not self.made(o))

    def _picture(self, owner: str) -> bool:
        """Whether an account has a picture. They all have one, and nobody else.

        The page of an account does not say it: for one that GitHub hides, it is a 404 too.
        """
        status, place = self._page(f"/{owner}.png")
        if m := _PICTURE.search(place):
            self._made[owner.lower()] = _made(int(m[1]))
        return status != 404

    @property
    def tired(self) -> bool:
        """Whether it stopped answering because it was asked too much."""
        return _TOO_MUCH in self._over.values()

    def ask_api(self, token: str, names: Iterable[str]) -> None:
        """Ask about many accounts (``acme``) or repositories (``acme/tool``) in few questions.

        It keeps what the API says. The pages are asked about the rest, or about all of them when
        the token is not good.
        """
        every = sorted(dict.fromkeys(names), key=lambda name: "/" in name)
        accounts = sum("/" not in name for name in every)
        parts = [every[i : min(i + _MANY, accounts)] for i in range(0, accounts, _MANY)]
        parts += [every[i : i + _FEWER] for i in range(accounts, len(every), _FEWER)]
        lost = 0
        while parts:
            some = parts.pop(0)
            said = _api(token, "{" + " ".join(map(_question, range(len(some)), some)) + "}")
            data, errors = (said or {}).get("data"), (said or {}).get("errors") or []
            if not isinstance(data, dict) or not all(e.get("path") for e in errors):
                lost += 1
                over = any(e.get("type") == "RATE_LIMITED" for e in errors)  # for this hour
                if said is None or over or lost > _FAILURES:
                    return
                if (half := len(some) // 2) >= _FEW:  # it may be too long for GitHub
                    parts[:0] = [some[:half], some[half:]]
                continue
            lost = 0
            # Not found is an answer. That the token cannot see it, for example, is not.
            unsure = {e["path"][0] for e in errors if e.get("type") != "NOT_FOUND"}
            for i, name in enumerate(some):
                if (key := f"a{i}") in data and key not in unsure:
                    one = data[key] or {}
                    if "/" in name:
                        self._known[name] = one.get("name", "")
                    else:
                        self._known[f"{name} @"] = bool(one)
                    if "made" in one:
                        day, number = datetime.fromisoformat(one["made"]), one.get("number")
                        self._made[name.lower()] = _made(number, day) if number else Made(day)

    def _server(self, host: str, path: str) -> tuple[int, str]:
        if host in self._over:
            raise Unanswered(self._over[host])
        try:
            answer = _head(path, host)
        except Unanswered as e:
            self._failed[host] += 1
            if isinstance(e, TooMany) or self._failed[host] >= self.at_once:
                self._over[host] = _TOO_MUCH if isinstance(e, TooMany) else str(e)
            raise
        self._failed[host] = 0
        return answer

    def _page(self, path: str) -> tuple[int, str]:
        return self._server("github.com", path)

    def _now(self, repository: str) -> str:
        """Where a repository is today, for the server of the downloads. "" is no answer.

        A download is called acme-tool-1.2-0-g0123456: the account, the repository, the version and
        the commit. Another one has only the name of the repository. As the version can have words,
        acme-tool-tool-1.2 is acme/tool or acme-tool/tool: the one whose download is called that.
        """
        with suppress(Unanswered):
            whole = self._file(repository, "legacy.tar.gz")
            if re.fullmatch(rf"{re.escape(repository.replace('/', '-'))}-{_VERSION}", whole, re.I):
                return repository
            if name := self._file(repository, "tar.gz").removesuffix("-HEAD") if whole else "":
                places = [
                    whole[: m.start()] for m in re.finditer(rf"-(?={re.escape(name)}-)", whole)
                ]
                if len(places) > 1:
                    own = [p for p in places if p.lower() == _owner(repository)]
                    others = (p for p in places if p not in own)
                    places = [
                        p for p in others if self._file(f"{p}/{name}", "legacy.tar.gz") == whole
                    ] or own
                if len(places) == 1:
                    return f"{places[0]}/{name}"
        return ""

    def _file(self, repository: str, kind: str) -> str:
        """The name of a download without .tar.gz, "" when there is none."""
        _, said = self._server(_FILES, f"/{repository}/{kind}/HEAD")
        return said.partition("filename=")[2].strip('"').removesuffix(".tar.gz")


def _month(number: int) -> datetime:
    return datetime(_SINCE + number // 12, number % 12 + 1, 1, tzinfo=UTC)


def _made(number: int, day: datetime | None = None) -> Made:
    """When somebody made an account, for its number and for the day that GitHub says.

    The day of a few accounts is years after their number. Those are as old as the number says.
    """
    months = bisect_right(_NUMBERS, number // 1000)  # that had begun
    if day and (months == len(_NUMBERS) or day < _month(months) + timedelta(days=31)):
        return Made(day)
    return Made(_month(months - 1) if months else _BEFORE, exact=False)


def _question(number: int, name: str) -> str:
    owner, _, repo = name.partition("/")
    if repo:
        about = f"repository(owner: {json.dumps(owner)}, name: {json.dumps(repo)})"
        return f"a{number}: {about} {{ name: nameWithOwner made: createdAt }}"
    since = " ".join(f"... on {kind} {{ number: databaseId made: createdAt }}" for kind in _OWNERS)
    return f"a{number}: repositoryOwner(login: {json.dumps(owner)}) {{ name: login {since} }}"


def _api(token: str, query: str) -> dict[str, Any] | None:
    """What the API says, {} when it could not answer that, None when it will not answer more."""
    body = json.dumps({"query": query}).encode()
    headers = {"User-Agent": "depquiet", "Authorization": f"Bearer {token}"}
    wait, busy = 0, False
    for after in (2, 5, 0):
        time.sleep(wait)
        wait = after
        way = _connect("api.github.com")
        try:
            way.request("POST", "/graphql", body, headers)
            answer = way.getresponse()
            said = answer.read()
        except (OSError, http.client.HTTPException):
            continue
        finally:
            way.close()
        if busy := answer.status >= 500:
            continue
        if answer.status in (403, 429) and b"rate limit" in said.lower():
            told = answer.headers.get("Retry-After") or ""
            wait = int(told) if told.isdigit() else 60
            if wait > _PATIENCE or answer.headers.get("X-RateLimit-Remaining") == "0":
                return None  # it is for the rest of the hour
            continue
        try:
            found = json.loads(said) if answer.status == 200 else None
        except ValueError:
            return None
        return found if isinstance(found, dict) else None
    return {} if busy else None


def _head(path: str, host: str = "github.com") -> tuple[int, str]:
    """What github.com answers: 200, 404, or that it is somewhere else, and where.

    The server of the downloads says the name of the file, and is asked only once: when it does
    not answer, there is still the page.
    """
    failure, wait = "", 0
    for after in (2, 5, 30, 60, 0) if host != _FILES else (0,):
        time.sleep(wait)
        wait = after
        way = _connect(host)
        try:
            way.request("HEAD", path, headers={"User-Agent": "depquiet"})
            answer = way.getresponse()
        except (OSError, http.client.HTTPException) as e:
            failure = str(e) or type(e).__name__
            if after > 5:
                break
            continue
        finally:
            way.close()
        if answer.status in (200, 301, 302, 307, 308, 404):
            told = answer.headers.get("Location" if host != _FILES else "Content-Disposition")
            return answer.status, told or ""
        failure = f"it answered {answer.status}"
        if answer.status == 429:  # too many questions: it says for how many seconds to wait
            said = answer.headers.get("Retry-After") or ""
            wait = int(said) if said.isdigit() else max(wait, 30)
            if wait > _PATIENCE or not after:
                raise TooMany(failure)
        elif answer.status not in (500, 502, 503, 504) or after > 5:
            break
    raise Unanswered(failure)


def _leads_to(repository: str, page: Callable[[str], tuple[int, str]]) -> str:
    now = repository
    for _ in range(4):
        status, place = page(f"/{now}")
        if status in (200, 404):
            return now if status == 200 else ""
        parts = urllib.parse.urlsplit(place)
        if parts.hostname not in (None, "github.com") or parts.path.count("/") != 2:
            break  # to sign in, or somewhere that is not a repository
        now = parts.path.strip("/")
    raise Unanswered("it leads somewhere else")


@dataclass(frozen=True)
class Nobodys:
    """An address of GitHub that the project uses, under an account that is not there."""

    name: str  # "acme-dev/tool"
    where: tuple[str, ...]
    now: str | None = ""  # "acme/tool", where GitHub sends it today; None when it did not say


@dataclass(frozen=True)
class Later:
    """An address that the files had before its account was there: somebody has the name now."""

    name: str  # "acme-dev/tool"
    where: tuple[str, ...]
    account: Made
    now: str | None  # where GitHub sends it today: "acme/tool", itself, "", None as in Nobodys
    repository: Made | None = None  # the one that is there now, when it is at the same address

    @property
    def unsure(self) -> bool:
        """Its repository can be the one of before: GitHub did not say since when it is there."""
        return not self.repository and (self.now or "").lower() == self.name.lower()

    def to_dict(self) -> dict[str, Any]:
        made = self.repository.day.date().isoformat() if self.repository else None
        return {
            **{"name": self.name, "where": list(self.where), "leads_to": self.now},
            **{"account_made": self.account.day.date().isoformat(), "exact": self.account.exact},
            "repository_made": made,
        }


@dataclass
class Found:
    nobodys: list[Nobodys] = field(default_factory=list)
    later: list[Later] = field(default_factory=list)
    undated: list[str] = field(default_factory=list)  # git did not answer about these
    moved: dict[str, str] = field(default_factory=dict)  # both accounts are there: old -> new
    lost: list[str] = field(default_factory=list)  # the account is there, the repository is not
    unknown: list[str] = field(default_factory=list)  # GitHub did not answer
    dateless: list[str] = field(default_factory=list)  # the accounts, about when it made them
    token: bool = False
    asked: int = 0


def used(
    text: str,
    path: Path,
    locked: Collection[str] = (),
    others: variables.Known | None = None,
) -> Iterator[tuple[str, variables.Place]]:
    """Each repository that a file takes code from without saying which commit, and its line.

    ``locked`` has the actions that the lock file of GitHub Actions has for this workflow, and
    ``others`` the constants of the other files.
    """
    said: dict[tuple[str, variables.Place], None] = dict.fromkeys(
        (*_in_lines(text, path, locked), *_in_code(text, path))
    )
    names = {name.lower() for name, _ in said}
    lines = text.splitlines()
    for number, line, where in variables.filled(text, path, others):
        start = max(number - 1 - _AROUND, 0)
        near = "\n".join([*lines[start : number - 1], line, *lines[number : number + _AROUND]])
        for name, line_of in (*_in_lines(near, path, locked), *_in_code(near, path)):
            if line_of == number - start and name.lower() not in names:
                owner = name.partition("/")[0]
                # The line to correct is the one that sets the variable.
                set_at = (n for value, n in where.items() if owner in re.split(r"[/:]", value))
                said[name, next(set_at, 0) or number] = None
    for name, place in said:
        if not _is_shown(*name.split("/")) and len(name) > len("o/r"):
            yield name, place


def _in_lines(text: str, path: Path, locked: Collection[str]) -> Iterator[tuple[str, int]]:
    lines = text.splitlines()
    workflow = path.suffix in (".yml", ".yaml")
    kinds = (*_KINDS, _AGENT) + ((_USES,) if workflow else ())
    kinds += (_HOOK,) if path.name.startswith(".pre-commit-config") else ()
    kinds += (_TABLE,) if path.suffix == ".toml" else ()
    kinds += (_MODULE,) if path.suffix in (".tf", ".tofu", ".hcl", ".md") else ()
    kinds += (_FETCHED,) if path.suffix == ".cmake" or path.name == "CMakeLists.txt" else ()
    kinds += (_RESOURCE,) if workflow else ()
    for number, line in enumerate(lines, 1):
        if len(line) > _LONGEST or not _SAID.search(line):
            continue
        if path.suffix in _COMMENTS and line.lstrip().startswith("#"):
            continue
        for kind in kinds:
            for m in kind.finditer(line):
                near = m.groupdict("")
                if "at" not in near:  # a clone goes to its commit afterwards, a hook has it below
                    after = "\n".join([line[m.end() :], *lines[number : number + _NEXT]])
                    near["at"] = re.split(r"github|\brepo:", after, maxsplit=1)[0]
                # The end of a sentence, and the wiki of a repository.
                owner, repo = m["owner"], m["repo"].rstrip(".").removesuffix(".wiki")
                if _ABOUT.search(line, 0, m.start()):
                    continue
                if f"{owner}/{repo}{near['at']}".lower() in locked and "/.github/" not in m[0]:
                    continue
                if kind in _FILE and incode.has_hash(lines, number, incode.SHA256):
                    continue
                if repo and not _COMMIT.search(near["at"]):
                    yield f"{owner}/{repo}", number
        for m in _TAP.finditer(line):
            owner, repo = m["owner"] or m["owner2"], m["repo"] or m["repo2"]
            yield f"{owner}/homebrew-{repo}", number
        for m in (m for kind in _PAGES for m in kind.finditer(line)):
            yield f"{m['owner']}{_IO}/{(m['repo'] or '').rstrip('.')}".rstrip("/"), number


def _in_code(text: str, path: Path) -> Iterator[tuple[str, int]]:
    """The ones that are not a command in one line."""
    for said, number in incode.lists(text):
        for m in (m for kind in (*_KINDS, _AGENT) for m in kind.finditer(said)):
            repo = m["repo"].rstrip(".")
            if repo and not _COMMIT.search(said, m.end("repo")):
                yield f"{m['owner']}/{repo}", number
        for m in _TAP.finditer(said):
            yield f"{m['owner'] or m['owner2']}/homebrew-{m['repo'] or m['repo2']}", number
    for owner, repo, number in (
        *incode.downloads(text, path),
        *incode.templates(text),
        *incode.updates(text),
        *incode.settings(text, path),
    ):
        yield f"{owner}/{repo}", number


def _locked(project: Path) -> dict[str, set[str]]:
    """The actions of each workflow that are in the lock file of GitHub Actions, as acme/tool@v1.

    It has the commit of each one, and the numbers of the repository and of its owner, which GitHub
    compares in every run. It does not protect the calls to a workflow of another repository.
    """
    try:
        text = (project / _LOCK).read_text("utf-8", "replace")
    except OSError:
        return {}
    found: dict[str, set[str]] = defaultdict(set)
    workflow = ""
    for line in re.split(r"^dependencies:", text, maxsplit=1, flags=re.M)[0].splitlines():
        if m := _LOCKED.match(line):
            if m["file"]:
                workflow = m["file"]
            else:
                found[workflow].add(f"{m['repository']}@{m['ref']}".lower())
    return found


def _is_shown(owner: str, repo: str = "") -> bool:
    owner = _account(owner)
    return bool(owner.lower() in _NOT_ACCOUNTS or _SHOWN.fullmatch(owner) or _SHOWN.fullmatch(repo))


def _files(project: Path, exclude: Sequence[str]) -> Iterator[tuple[str, Path]]:
    """The files of a project that can take code from somewhere, without the tests."""
    for path in sorted(_source_files(project, _WRITTEN | _MORE_FILES, also=_IMAGE)):
        rel = path.relative_to(project)
        if (path.suffix == "" and not _BARE.match(path.name)) or is_left_out(rel):
            continue
        place = rel.as_posix()
        if not incode.is_test(rel) and not any(fnmatch(place, one) for one in exclude):
            yield place, path


def _text(path: Path, has: re.Pattern[bytes]) -> str:
    """The text of a file that has some words, without its tests."""
    try:
        data = path.read_bytes()
    except OSError:
        return ""
    if len(data) > _LARGEST or not has.search(data):
        return ""
    return incode.without_tests(data.decode("utf-8", "replace"), path)


def in_project(project: Path, exclude: Sequence[str] = ()) -> dict[str, list[str]]:
    """owner/repository -> the places that take code from it, without the tests."""
    found: dict[str, list[str]] = defaultdict(list)
    spelled: dict[str, str] = {}
    locked = _locked(project)
    files = list(_files(project, exclude))

    def look(place: str, path: Path, text: str, others: variables.Known | None = None) -> None:
        for name, line in used(text, path, locked.get(place, ()), others):
            places = found[spelled.setdefault(name.lower(), name)]
            where = f"{place}:{line}" if isinstance(line, int) else line
            if where not in places:
                places.append(where)

    apart: dict[str, set[str]] = {}  # the files with constants that they do not set
    for place, path in files:
        if text := _text(path, _QUICK):
            look(place, path, text)
            if names := variables.constants(text, path):
                apart[place] = names
    if apart:
        names = set().union(*apart.values())
        has = re.compile(rf"\b(?:{'|'.join(sorted(names))})\b".encode())
        others = variables.shared(
            names, ((place, text, path) for place, path in files if (text := _text(path, has)))
        )
        for place, path in files:
            if apart.get(place, set()) & others.keys():
                look(place, path, _text(path, _QUICK), others)
    return dict(found)


def _names(text: bytes, name: str) -> bool:
    """Whether a text in lower case has an address of GitHub, and not one that only begins so."""
    if is_page(name):  # all the pages of an account are of whoever has it
        return f"//{_owner(name)}{_IO}".encode() in text
    address, at = name.lower().encode(), -1
    while (at := text.find(address, at + 1)) >= 0:
        if _HERE.search(text, max(0, at - 40), at) and not _MORE.match(text, at + len(address)):
            return True
    return False


def later(
    hub: GitHub, key: str, history: History, files: Mapping[str, Sequence[str]]
) -> Iterator[Later]:
    """The addresses that a file had before somebody made the account, without their places.

    ``files`` has the files where each address is today. The account of a plugin is older than the
    plugin's entry in a list. When it is newer, it is not the one that was there: somebody took the
    name after its owner left it. TimeoutError when git does not answer.
    """
    if history.start is None:
        return
    with history.old_files() as old:

        def had(name: str, made: Made) -> bool:
            commit = history.commit(made.day - _LATER)
            some = files[name][:_COPIES] if commit else ()
            return any(_names(old.read(commit, file), name) for file in some)

        dated = ((made, name) for name in files if (made := hub.made(_owner(name))))
        before = {name: made for made, name in sorted(dated) if had(name, made)}
        repositories = [name for name in before if not is_page(name)]
        if key:
            hub.ask_api(key, repositories)
        hub.many(hub.where, ((name,) for name in repositories))
        for name, made in before.items():
            now, itself = None, None
            if is_page(name):
                yield Later(name, (), made, "")
                continue
            with suppress(Unanswered):
                now = hub.where(name)
            if now and now.lower() == name.lower():
                itself = hub.made(name)
                if itself and not had(name, itself):
                    continue  # its owner brought it to this account, or the file means this one
            yield Later(name, (), made, now, itself)


def find(
    project: Path,
    exclude: Sequence[str] = (),
    accepted: Iterable[str] = (),
    history: History | None = None,
) -> Found:
    """Ask GitHub about each address, and about the account when it leads somewhere else.

    With a token it asks about every account, so it also sees that somebody took the name of one
    and made the repository again.
    """
    own, _, itself = repository(project).lower().partition("/")
    fine = {name.lower() for name in accepted}
    wanted = {
        name: places
        for name, places in in_project(project, exclude).items()
        if name.lower() not in fine and _owner(name) not in (own, *_OF_GITHUB)
    }
    accounts = {_account(name) for name in wanted}
    hub, key = GitHub(), token()
    out = Found(asked=len(wanted), token=bool(key))
    asked = [name for name in wanted if not is_page(name)]
    if key:
        hub.ask_api(key, [*asked, *accounts])
    hub.many(hub.where, ((name,) for name in asked))
    apart: dict[str, str] = {}
    for name in sorted(wanted, key=str.lower):
        with suppress(Unanswered):
            if is_page(name):
                apart[name] = ""
            elif _owner(now := hub.where(name)) != _owner(name):
                apart[name] = now
    hub.many(hub.there, ((_account(name),) for name in apart))

    def example(name: str, now: str | None) -> bool:
        """A guide for contributors clones the fork of each one: github.com/ada/this-project."""
        return now == "" and name.lower().partition("/")[2] == itself and not is_page(name)

    for name, now in apart.items():
        if example(name, now):
            continue
        with suppress(Unanswered):
            if not hub.there(_account(name)):
                out.nobodys.append(Nobodys(name, tuple(wanted[name]), now))
            elif now:
                out.moved[name] = now
            elif not is_page(name):
                out.lost.append(name)
    files = {
        name: list(dict.fromkeys(place.rpartition(":")[0] for place in places))
        for name, places in wanted.items()
    }
    unsure = []
    try:
        for one in later(hub, key, history or History(project), files):
            if one.unsure:
                unsure.append(one.name)
            elif not example(one.name, one.now):
                out.later.append(replace(one, where=tuple(wanted[one.name])))
                out.moved.pop(one.name, None)
                out.lost = [name for name in out.lost if name != one.name]
    except TimeoutError:
        out.undated = sorted(files)
    out.unknown = sorted({*hub.unanswered, *unsure})
    out.dateless = hub.dateless(accounts)
    return out


def is_page(name: str) -> bool:
    """Whether it is acme.github.io/charts, and not acme/charts."""
    return name.partition("/")[0].lower().endswith(_IO)


def _account(name: str) -> str:
    first = name.partition("/")[0]
    return first[: -len(_IO)] if is_page(name) else first


def _owner(name: str) -> str:
    return _account(name).lower()
