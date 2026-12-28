"""The repositories of GitHub that a project takes code from, when nobody has the account.

``pip install git+https://github.com/acme-dev/tool`` works for years after acme-dev changed its name
to acme, because GitHub sends the old address to the new one. But the old name is free, and whoever
registers it and makes a repository called ``tool`` gets everybody who still uses that address. An
address that was never right, or whose account was deleted, is the same without the redirect.

It looks at what installs or runs that code: ``git+https`` in requirements, in documents and in the
messages of the code, ``git = "https://..."`` in a TOML file, ``git clone``, ``curl`` and ``wget``,
the actions of a workflow, the hooks of pre-commit, ``github:`` in npm, and the plugins and skills
of coding agents. An address with a whole commit is safe: nobody can make another repository with
the same commit.

GitHub keeps some of the old addresses from being used again: the ones of an action of its
Marketplace, or with more than 100 clones in the week before the change. Nobody can see that from
outside, so the report says it.
"""

from __future__ import annotations

import http.client
import json
import re
import time
import urllib.parse
from collections import defaultdict
from collections.abc import Callable, Iterable, Iterator, Sequence
from contextlib import suppress
from dataclasses import dataclass, field
from fnmatch import fnmatch
from pathlib import Path
from typing import Any

from depquiet.dependabot_check import repository
from depquiet.filters.reachability import _source_files, is_test_path
from depquiet.installcommands import _BARE, _IMAGE, _LARGEST, _PAST, _WRITTEN
from depquiet.pypi import Registry, Unanswered, _connect

_THERE = r"(?P<owner>[A-Za-z\d](?:[A-Za-z\d-]{0,38}))/(?P<repo>[\w.-]+?)(?:\.git)?"
_END = r"(?=[\s\"'`@#)\]>;,&|\\/?]|$)"
_HUB = r"(?:(?:https?|git|ssh)://(?:[^@/\s]{1,80}@)?github\.com/|git@github\.com:)"
_TOOL = r"\b(?:curl|wget|iwr|irm|Invoke-WebRequest|ADD)\b[^\n]{0,200}?https?://"
_KINDS = (
    re.compile(rf"git\+{_HUB}{_THERE}{_END}(?P<at>[@#][^\s\"'`)]+)?"),
    re.compile(rf"\bgit\s+(?:-\S+\s+\S+\s+)*clone\s[^\n|;&]{{0,120}}?{_HUB}{_THERE}{_END}"),
    re.compile(rf"{_TOOL}raw\.githubusercontent\.com/{_THERE}(?P<at>/[^\s\"'`]+)"),
    re.compile(rf"{_TOOL}github\.com/{_THERE}/(?:releases|raw|archive)(?P<at>/[^\s\"'`]+)"),
    re.compile(rf"(?<![\w:/.-])github:{_THERE}{_END}(?P<at>[#/][^\s\"'`]+)?"),
)
_TABLE = re.compile(rf"\bgit\s*=\s*[\"']{_HUB}{_THERE}{_END}")
# A coding agent does what is in there: claude plugin marketplace add acme/tool, npx skills add ...
_AGENT = re.compile(
    r"\b(?:(?:plugin\s+marketplace|(?:npx|bunx|dlx)\s+(?:-\S+\s+)*skills(?:@\S+)?)\s+add\s+"
    rf"(?:{_HUB})?"
    rf"|(?:plugins?|extensions?)\s+(?:install|add)\s+{_HUB}){_THERE}{_END}(?P<at>[@#][^\s\"'`)]+)?"
)
_USES = re.compile(rf"^\s*(?:-\s*)?uses:\s*[\"']?{_THERE}(?:/[^@\s\"']*)?(?P<at>@[^\s\"'#]+)")
_HOOK = re.compile(rf"^\s*(?:-\s*)?repo:\s*[\"']?{_HUB}{_THERE}{_END}")
# In a package.json, where the package comes from: that installs nothing.
_ABOUT = re.compile(r"\"(?:url|repository|homepage|bugs)\"\s*:\s*\"$")
_QUICK = re.compile(rb"github|uses:|(?:marketplace|skills\S*)\s+add")
_SAID = re.compile(_QUICK.pattern.decode())
_COMMIT = re.compile(r"(?<![0-9a-f])[0-9a-f]{40}(?![0-9a-f])")
_OF_GITHUB = {"actions", "github"}
_PATIENCE = 90  # seconds that GitHub can make it wait
_FILES = "codeload.github.com"  # the server of its downloads
_MANY = 200  # names in one question to its API, which gives up after 10 seconds
_TOO_MUCH = "it was asked too much"
_VERSION = r"(?:v?\d.*-\d+-g)?[\da-f]{7,40}"  # at the end of the name of a download
_LONGEST = 2_000  # characters of a line: a longer one is data
_NEXT = 3  # lines where the commit of a hook, of a clone or of a table can be
# Where a line that starts with # is a comment, and not a title.
_COMMENTS = {".yml", ".yaml", ".sh", ".bash", ".zsh", ".toml", ".cfg", ".txt", ".in", ".py", ""}
# Accounts that only show where the real one goes: your-org, <user>, username.
_SHOWN = re.compile(
    r"your.*|my-?(?:org|user|name|account|company|team|github).*|.*user-?name|(?:git)?-?user"
    r"|org(?:ani[sz]ation)?|owner|example.*|foo|bar|baz|some(?:one|body)|contributor|you|me|name"
    r"|account|octocat|path|repo|project|company|namespace|login|git-?name|fork|xxx+",
    re.IGNORECASE,
)


class TooMany(Unanswered):
    """It was asked too much. It would not answer about anything else either."""


class GitHub(Registry):
    """What GitHub says about each account and each repository.

    Its pages stop answering a connection that asks about some tens of them. So it asks first the
    server of its downloads, which names the account that a repository is in today, and looks only
    at the pages of what is not where it was. With a token, its API answers about many at once.
    """

    at_once = 4

    def __init__(self) -> None:
        super().__init__()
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
                or self._page(f"/{owner}")[0] != 404
            ),
        )
        return found

    @property
    def tired(self) -> bool:
        """Whether it stopped answering because it was asked too much."""
        return _TOO_MUCH in self._over.values()

    def ask_api(self, token: str, names: Iterable[str]) -> None:
        """Ask about many accounts (``acme``) or repositories (``acme/tool``) in few questions.

        It keeps what the API says. The pages are asked about the rest, or about all of them when
        the token is not good.
        """
        every = list(names)
        for start in range(0, len(every), _MANY):
            some = every[start : start + _MANY]
            said = _api(token, "{" + " ".join(map(_question, range(len(some)), some)) + "}")
            data, errors = said.get("data"), said.get("errors") or []
            if not isinstance(data, dict) or not all(e.get("path") for e in errors):
                return
            # Not found is an answer. That the token cannot see it, for example, is not.
            unsure = {e["path"][0] for e in errors if e.get("type") != "NOT_FOUND"}
            for i, name in enumerate(some):
                if (key := f"a{i}") in data and key not in unsure:
                    if "/" in name:
                        self._known[name] = data[key]["name"] if data[key] else ""
                    else:
                        self._known[f"{name} @"] = bool(data[key])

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


def _question(number: int, name: str) -> str:
    owner, _, repo = name.partition("/")
    if repo:
        about = f"repository(owner: {json.dumps(owner)}, name: {json.dumps(repo)})"
        return f"a{number}: {about} {{ name: nameWithOwner }}"
    return f"a{number}: repositoryOwner(login: {json.dumps(owner)}) {{ name: login }}"


def _api(token: str, query: str) -> dict[str, Any]:
    way = _connect("api.github.com")
    headers = {"User-Agent": "depquiet", "Authorization": f"Bearer {token}"}
    try:
        way.request("POST", "/graphql", json.dumps({"query": query}).encode(), headers)
        answer = way.getresponse()
        said = json.loads(answer.read()) if answer.status == 200 else {}
        return said if isinstance(said, dict) else {}
    except (OSError, http.client.HTTPException, ValueError):
        return {}
    finally:
        way.close()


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


@dataclass
class Found:
    nobodys: list[Nobodys] = field(default_factory=list)
    moved: dict[str, str] = field(default_factory=dict)  # both accounts are there: old -> new
    lost: list[str] = field(default_factory=list)  # the account is there, the repository is not
    unknown: list[str] = field(default_factory=list)  # GitHub did not answer
    asked: int = 0


def used(text: str, path: Path) -> Iterator[tuple[str, int]]:
    """Each repository that a file takes code from without saying which commit, and its line."""
    lines = text.splitlines()
    workflow = path.suffix in (".yml", ".yaml")
    kinds = (*_KINDS, _AGENT) + ((_USES,) if workflow else ())
    kinds += (_HOOK,) if path.name.startswith(".pre-commit-config") else ()
    kinds += (_TABLE,) if path.suffix == ".toml" else ()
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
                owner, repo = m["owner"], m["repo"].rstrip(".")  # the end of a sentence
                if _ABOUT.search(line, 0, m.start()):
                    continue
                if repo and not _COMMIT.search(near["at"]) and not _is_shown(owner, repo):
                    yield f"{owner}/{repo}", number


def _is_shown(owner: str, repo: str) -> bool:
    return bool(_SHOWN.fullmatch(owner) or _SHOWN.fullmatch(repo))


def in_project(project: Path, exclude: Sequence[str] = ()) -> dict[str, list[str]]:
    """owner/repository -> the places that take code from it, without the tests."""
    found: dict[str, list[str]] = defaultdict(list)
    spelled: dict[str, str] = {}
    for path in sorted(_source_files(project, _WRITTEN, also=_IMAGE)):
        rel = path.relative_to(project)
        if (path.suffix == "" and not _BARE.match(path.name)) or _PAST.match(path.name):
            continue
        place = rel.as_posix()
        if is_test_path(rel) or any(fnmatch(place, pattern) for pattern in exclude):
            continue
        try:
            data = path.read_bytes()
        except OSError:
            continue
        if len(data) > _LARGEST or not _QUICK.search(data):
            continue
        for name, line in used(data.decode("utf-8", "replace"), path):
            places = found[spelled.setdefault(name.lower(), name)]
            if f"{place}:{line}" not in places:
                places.append(f"{place}:{line}")
    return dict(found)


def find(project: Path, exclude: Sequence[str] = (), accepted: Iterable[str] = ()) -> Found:
    """Ask GitHub about each address, and about the account when it leads somewhere else."""
    own, _, itself = repository(project).lower().partition("/")
    fine = {name.lower() for name in accepted}
    wanted = {
        name: places
        for name, places in in_project(project, exclude).items()
        if name.lower() not in fine and _owner(name) not in (own, *_OF_GITHUB)
    }
    hub, out = GitHub(), Found(asked=len(wanted))
    hub.many(hub.where, ((name,) for name in wanted))
    apart: dict[str, str] = {}
    for name in sorted(wanted, key=str.lower):
        with suppress(Unanswered):
            if _owner(now := hub.where(name)) != _owner(name):
                apart[name] = now
    hub.many(hub.there, ((name.partition("/")[0],) for name in apart))
    for name, now in apart.items():
        # A guide for contributors clones the fork of each one: github.com/ada/this-project.
        if not now and name.lower().partition("/")[2] == itself:
            continue
        with suppress(Unanswered):
            if not hub.there(name.partition("/")[0]):
                out.nobodys.append(Nobodys(name, tuple(wanted[name]), now))
            elif now:
                out.moved[name] = now
            else:
                out.lost.append(name)
    out.unknown = hub.unanswered
    return out


def _owner(name: str) -> str:
    return name.lower().partition("/")[0]
