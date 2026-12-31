"""The domains that a project takes code from, or talks to, when nobody has them.

A program changes its domain, or its company closes, and nobody renews the old one. The scripts that
download from it only fail, until somebody registers it for a few dollars. Then they work again,
with whatever that person puts there. A domain with a typo is the same from the first day.

It looks at two kinds of places:

1. The ones that take code: ``curl https://get.acme.example | sh``, a download of a program, the
   index of pip, the registry of npm, a repository of Debian, Helm or Maven, a ``<script>``, and the
   address where a program looks for its updates. An address with a sha256 next to it is safe.
2. The other addresses that are in the code of the program. Whoever registers that domain gets what
   the program sends there, such as the key of its user, and answers in its place.

Who has a domain is in its registry, which answers in a common way: RDAP. "Not found" means that
nobody has it. A domain that expired is there for some weeks more, and its owner can still get it
back. The registries of some countries have no such service, and the report says it.

A domain of the first kind that somebody has is asked about too. When it was registered after the
project had the address, it is not the one that was there: somebody took it, or its owner let it go
and took it back.

3. The names of Go modules that are a domain of their own, in a ``go.mod``. Go asks that domain
   where the code is (see ``gomodules``). A domain that was registered after the release that the
   project uses is not the one that the release came from.

It opens no page of any of them.
"""

from __future__ import annotations

import json
import re
import socket
from collections import defaultdict
from collections.abc import Iterable, Iterator, Sequence
from contextlib import suppress
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta
from fnmatch import fnmatch
from pathlib import Path
from typing import Any

from depquiet import gomodules, incode
from depquiet.filters.reachability import _source_files
from depquiet.installcommands import _BARE, _FOR_TESTS, _IMAGE, _LARGEST, _WRITTEN, is_left_out
from depquiet.pypi import Registry, Unanswered, _fetch
from depquiet.taken import History

_IANA = "https://data.iana.org/rdap/dns.json"  # the service of each registry
_ID = "https://rdap.identitydigital.services/rdap/"
# Countries that are not in that list, and whose service answers. Each one was asked about a domain
# that is there and about one that is not, in December 2026.
_COUNTRIES = {
    **dict.fromkeys(("ag", "bz", "gi", "io", "lc", "me", "mn", "sh", "vc"), _ID),
    **{"ch": "https://rdap.nic.ch/", "li": "https://rdap.nic.li/", "so": "https://rdap.nic.so/"},
    **{"co": "https://rdap.registry.co/co/", "de": "https://rdap.denic.de/"},
    **{"us": "https://rdap.nic.us/", "ws": "https://rdap.website.ws/"},
}
_CONTROL = "pypi.org"  # when DNS does not know it, DNS does not work here
_NOT_THERE = {
    *(getattr(socket, name) for name in ("EAI_NONAME", "EAI_NODATA") if hasattr(socket, name)),
    *(11001, 11004),  # of Windows
}
_UNKNOWN = {getattr(socket, "EAI_NONAME", 11001), 11001}  # and not only without an address
_LATER = timedelta(days=1)
# Registries that changed their system, and wrote the day of the change as the one of the domains
# that they had already. That day says nothing about a domain.
_ALL_NEW = {
    "ai": {date(2017, 12, 15), date(2017, 12, 16)},
    "ml": {date(2023, 7, 17)},
}
# Registries that write a new day when a domain goes from one organisation to another: feide.no, of
# the universities of Norway, has one of the year of a merger, and is much older.
_MOVED = frozenset({"no"})
_COPIES = 20  # files that have the same address
_LONGEST = 2_000  # characters of a line: a longer one is data
_ABOVE = 6  # lines above an address that say what it is

_HOST = r"(?P<host>(?:[a-z\d](?:[a-z\d-]{0,61}[a-z\d])?\.)+[a-z][a-z\d-]{0,22}[a-z])"
_ADDRESS = re.compile(
    rf"\bhttps?://(?:[^\s/@\"'<>`]{{1,80}}@)?{_HOST}(?::\d+)?(?P<at>[/?#][^\s\"'`<>)\]|]*)?"
    r"(?=[\s\"'`<>)\]|,;&\\]|$)",
    re.IGNORECASE,
)
_QUICK = re.compile(rb"https?://", re.IGNORECASE)
# What is in the line before the address.
_SAVES = re.compile(r"\b(?i:wget|aria2c|DownloadFile|DownloadString)\b[^|;&]*$|^\s*ADD\s[^|]*$")
_ASKS = re.compile(r"\b(?:curl|iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b[^|;&]*$", re.I)
_TO_FILE = re.compile(r"\s(?:-[a-zA-Z]*[oO]|--output|--remote-name|-OutFile)\b|(?<![-=\d&])>\s*\S")
_RUNS = re.compile(
    r"\|\s*(?:sudo\s+(?:-\S+\s+)*)?(?:env\s+)?(?:\w+=\S*\s+)*(?:/\S+/)?"
    r"(?:(?:(?:ba|z|da|k)?sh|iex|Invoke-Expression|tar|apt-key|gpg)\b"
    # python3, and not python3 -m json.tool
    r"|(?:python[\d.]*|node|perl|ruby|php)(?=\s*(?:-(?=[\s\"'`]|$)|$|[;&|)\"'`\\])))"
    r"|\biex\b|\b(?:ba|z|da)?sh\s+-c\b|(?:\b(?:ba|z|da)?sh|\bsource|\beval)\s+[\"']?[<$]\(",
    re.IGNORECASE,
)
_INDEX = re.compile(
    r"(?:(?:^|\s)(?:--(?:extra-)?index-url|--find-links|--registry|--add-repo|--repository"
    r"|--source)[\s=]+[\"']?"
    r"|\b(?:extra-)?index-url\s*=\s*|\bfind-links\s*=\s*|(?:^|[\s:])registry\s*=\s*[\"']?"
    r"|\bnpmRegistryServer:\s*[\"']?"
    r"|\bhelm\s+repo\s+add\s+(?:-\S+\s+)*\S+\s+[\"']?"
    r"|\bdeb(?:-src)?\s+(?:\[[^\]\n]*\]\s+)?|\bbaseurl\s*=\s*"
    r"|\bmaven\s*(?:\{\s*(?:url\s*[=(]?\s*)?(?:uri\()?|\(\s*(?:url\s*=\s*)?)[\"'])$",
    re.IGNORECASE,
)
_SHORT = re.compile(r"(?:^|\s)-[fi][\s=]+[\"']?$")  # of pip and uv, and the manifest of kubectl
_WITH_SHORT = re.compile(r"\b(?:pip[\d.]*|uv|kubectl)\s", re.IGNORECASE)
_URL_KEY = re.compile(r"(?:^|[\s{])url\s*=?\s*(?:uri\()?[\"']?$|<url>\s*$", re.IGNORECASE)
_INDEXES = re.compile(  # and what says, some lines above, that a url is one
    r"\[\[?tool\.(?:uv\.index|poetry\.source|pdm\.source)|\bmaven\s*\{|<(?:plugin)?repository>",
    re.IGNORECASE,
)
_SCRIPT = re.compile(
    r"<script\b[^>]*\bsrc\s*=\s*\\?[\"']$|\bimportScripts\(\s*[\"'`]$|\bimport\s*\(\s*[\"'`]$"
    r"|^\s*(?:import\s*|(?:import|export)\b[^\"'`]*\bfrom\s*)[\"']$",
    re.IGNORECASE,
)
_OLD_BROWSER = re.compile(r"<!--\[if\b", re.IGNORECASE)  # only Internet Explorer reads it
_PROGRAM = re.compile(
    r"\.(?:sh|bash|ps1|bat|exe|msix?|deb|rpm|jar|whl|appimage|dmg|pkg|run|vsix|apk|xpi|crx|wasm|dll"
    r"|so|dylib|gem|nupkg|flatpakref|pyz|phar)(?:[?#]|$)",
    re.IGNORECASE,
)
_NEWS = re.compile(  # the address where a program looks for its updates
    r"appcast[\w-]*\.xml|\blatest[\w-]*\.(?:ya?ml|json)(?:[?#]|$)", re.IGNORECASE
)
_UPDATE = re.compile(
    r"\b\w*(?:auto_?update|update_?(?:r|url|feed|server)|appcast)\w*\W{1,6}$", re.I
)
_QUOTED = re.compile(r"(?:^|[^\\\w])[bfru]{0,2}[\"'`]$", re.IGNORECASE)
# Where an address in the code is something to read, or a name that nothing asks for.
_TO_READ = re.compile(
    r"home_?page|licen[cs]e|author|documentation|\bdocs?(?:\b|_|url|link|site|page)|\bhref|\blinks?\b"
    r"|open(?:link|url|external)|(?:page|site|help|source)_?url|website|careers|xmlns|namespace|schema|\$id\b|\bsee\b"
    r"|issue|privacy|terms|blog|support|contact|image|icon|logo|avatar|badge|origin|referer"
    r"|user-?agent|example|e\.g\.|placeholder|such as|>>>|\bassert|expect\(|\btitle\b|\bdesc",
    re.IGNORECASE,
)
_IN_A_LIST = re.compile(
    r"[\"']url[\"']\s*:\s*[bfru]?[\"']$", re.IGNORECASE
)  # of pages, or of tests
_MADE_UP = re.compile(r"(?:^|[._-])(?:dummy|fake|samples?|examples?|demo|seed)[._-]", re.IGNORECASE)
_NAME_ONLY = re.compile(r"/(?:ns|schemas?|xmlns|xsd|definitions?|spec)\b|\.xsd\b|#", re.IGNORECASE)
_CODE = {
    *incode.PROGRAMS,
    *(".py", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts", ".vue", ".svelte"),
}
_FILES = {*_WRITTEN, *incode.PROGRAMS, ".html", ".htm", ".gradle", ".kts", ".conf", ".xml", ".iss"}
_BY_NAME = {".conf": {"pip.conf"}, ".xml": {"pom.xml"}}
_SETTINGS = {".npmrc", ".yarnrc"}
_HASH = {".html", ".htm", ".md", ".mdx", ".rst", ".js", ".ts", ".css"}  # there, # is no comment
# In some countries a name has three words: acme.co.uk.
_SECOND = re.compile(r"(?:co|com|net|org|gov|gob|gouv|edu|ac|sch|go|ne|or|nom|id|web|mil)", re.I)
# There only a university, a school or a government gets a name, and it is not the registry of the
# country that keeps the list: the one of .uk answers "not found" about cam.ac.uk.
_CLOSED = re.compile(r"(?:ac|edu|gov|gob|gouv|go|govt|mil|sch|nhs|police)\.[a-z]{2}", re.I)
# Nobody has to look at these.
_KNOWN = {
    *("amazonaws.com", "anaconda.com", "anaconda.org", "apache.org", "apple.com", "astral.sh"),
    *("azure.com", "azureedge.net", "bootstrapcdn.com", "bun.sh", "cloudflare.com", "conda.io"),
    *("crates.io", "debian.org", "deno.land", "docker.com", "docker.io", "fedoraproject.org"),
    *("getcomposer.org", "github.com", "github.io", "githubusercontent.com", "gitlab.com"),
    *(
        "gnu.org",
        "go.dev",
        "golang.org",
        "google.com",
        "googleapis.com",
        "gradle.org",
        "gstatic.com",
    ),
    *("helm.sh", "huggingface.co", "jitpack.io", "jquery.com", "jsdelivr.net", "k8s.io"),
    *("kernel.org", "maven.org", "microsoft.com", "mozilla.org", "nodejs.org", "nodesource.com"),
    *("npmjs.com", "npmjs.org", "nvidia.com", "openai.com", "pypa.io", "pypi.org", "python.org"),
    *("pythonhosted.org", "pytorch.org", "readthedocs.io", "rubygems.org", "rust-lang.org"),
    *("rustup.rs", "sourceforge.net", "ubuntu.com", "unpkg.com", "w3.org", "yarnpkg.com"),
    *("example.com", "example.net", "example.org"),
}
# Domains that only show where the real one goes: my-server.com, your-company.com, api.acme.dev.
_SHOWN = re.compile(
    r"your.*|.*-your-.*|my|my-.*|my_.*|my(?:app|api|blog|company|corp|domain|host|org|proxy|registry"
    r"|repo|server|service|shop|site|store|team|web|website)\w*|.*example.*|sample.*|.*-sample"
    r"|test|test-.*|.*-test|tests?\d*|testing.*|demo|demo-.*|.*-demo|foo|foo-?bar.*|foo-.*|bar|baz"
    r"|qux|acme|acme-.*|contoso|fabrikam|some|some-.*|some(?:api|company|domain|host|server|site|thing|url|where|location).*"
    r"|other|other-.*|another|another-.*|custom|custom-.*|dummy.*|fake.*|.*placeholder.*|invalid|local|localhost"
    r"|domain|domain-?name|(?:the|this|old|new|a)-.*|company|corp|internal.*|intranet|evil.*"
    r"|attacker.*|malicious.*|bad|bad-.*|unsafe.*|target|victim.*|xxx+|abc|xyz|host|hostname|server"
    r"|site|website|proxy|registry|mirror|cdn|url|link|name|org|random.*|unknown.*|nonexist.*"
    r"|.*does-?not-?exist.*|not-?a-?.*|private-.*|.*-server|.*-endpoint|.*-host|.*-domain|[a-z]",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class Domain:
    """What a registry says about a domain."""

    free: bool = False
    late: bool = False  # it expired, and its owner can only get it back for some days
    expired: date | None = None
    since: datetime | None = None


@dataclass(frozen=True)
class Nobodys:
    """A domain that the project uses and that nobody has, or that is about to be free."""

    name: str
    where: tuple[str, ...]
    runs: bool  # the project takes code from it
    late: bool = False  # it expired, and its owner can still get it back
    expired: date | None = None  # when, if the registry says it

    def to_dict(self) -> dict[str, Any]:
        day = self.expired.isoformat() if self.expired else None
        return {
            **{"name": self.name, "where": list(self.where), "takes_code": self.runs},
            **{"state": "expired" if self.late else "nobody", "expired": day},
        }


@dataclass(frozen=True)
class Later:
    """A domain that the project took code from before somebody registered it."""

    name: str
    where: tuple[str, ...]
    since: datetime

    def to_dict(self) -> dict[str, Any]:
        day = self.since.date().isoformat()
        return {"name": self.name, "where": list(self.where), "registered": day}


@dataclass(frozen=True)
class OfModules:
    """The domain of some Go modules of the project, which is not of who made them any more."""

    name: str
    modules: tuple[gomodules.Module, ...]
    who: Domain
    made: date | None = None  # the release that the project uses, when it is older than the domain

    def to_dict(self) -> dict[str, Any]:
        """``state`` is "nobody", "expired" or "registered later"."""
        ended = self.who.expired if self.who.late else None
        since = self.who.since if self.made else None
        return {
            "name": self.name,
            "modules": [
                {"module": m.path, "release": m.version, "where": m.where} for m in self.modules
            ],
            "state": "registered later" if self.made else "expired" if self.who.late else "nobody",
            "expired": ended.isoformat() if ended else None,
            "registered": since.date().isoformat() if since else None,
            "release_made": self.made.isoformat() if self.made else None,
        }


@dataclass
class Found:
    nobodys: list[Nobodys] = field(default_factory=list)
    later: list[Later] = field(default_factory=list)
    of_modules: list[OfModules] = field(default_factory=list)
    doubt: list[str] = field(default_factory=list)  # DNS has no such domain, and its registry
    #                                                 does not say whether somebody has it
    unknown: list[str] = field(default_factory=list)  # there was no answer about these
    undated: list[str] = field(default_factory=list)  # git did not answer about these
    not_told: list[str] = field(default_factory=list)  # nor the mirror of Go about these modules
    asked: int = 0
    modules: int = 0  # the Go modules that have a domain of their own

    @property
    def modules_are_fine(self) -> bool:
        """Whether there was an answer about all of them, and nothing to say."""
        return bool(self.modules) and not any(
            (self.of_modules, self.unknown, self.not_told, self.doubt)
        )


class Registries(Registry):
    """What the registries say about each domain, and DNS about each host."""

    at_once = 6

    def about(self, name: str) -> Domain | None:
        """None when its registry has no public service, or when there is no such registry."""
        found: Domain | None = self._ask(name, lambda: _domain(name, self.services()))
        return found

    def known(self, host: str) -> bool:
        """Whether DNS knows the host."""
        found: bool = self._ask(f"{host} A", lambda: _lookup(host))
        return found

    def absent(self, name: str) -> bool:
        """Whether DNS says that there is no such domain."""
        found: bool = self._ask(f"{name} NS", lambda: _absent(name))
        return found

    def services(self) -> dict[str, str]:
        found: dict[str, str] = self._ask("* services", _services)
        return found

    def made(self, module: gomodules.Module) -> datetime | None:
        """When a release of a Go module was made."""
        key = f"{module.path} {module.version}"
        found: datetime | None = self._ask(key, lambda: gomodules.made(module))
        return found


def _services() -> dict[str, str]:
    """The address of the service of each registry, for the end of a domain."""
    data = _fetch(_IANA)
    found = dict(_COUNTRIES)
    for ends, addresses in json.loads(data or b"{}")["services"]:
        for address in addresses:
            if address.startswith("https://"):
                found.update(dict.fromkeys(map(str.lower, ends), address.rstrip("/") + "/"))
                break
    return found


def _domain(name: str, services: dict[str, str]) -> Domain | None:
    if (end := name.rpartition(".")[2]) not in services:
        return None
    closed = _CLOSED.fullmatch(name.partition(".")[2])
    try:
        data = _fetch(f"{services[end]}domain/{name}", "application/rdap+json")
    except Unanswered:
        if closed:
            return None
        raise
    if data is None:
        return None if closed else Domain(free=True)
    said = json.loads(data)
    states = {str(state).lower().replace(" ", "") for state in said.get("status") or ()}
    days = {}
    for event in said.get("events") or ():
        with suppress(ValueError):  # a day that nobody can read
            day = datetime.fromisoformat(event["eventDate"])
            days[event["eventAction"]] = day if day.tzinfo else day.replace(tzinfo=UTC)
    late = bool(states & {"redemptionperiod", "pendingdelete"}) and "pendingrestore" not in states
    ended = days.get("expiration")
    # "reregistration" is not looked at: .gov, .ms, .ly and .ml write it when the owner renews. A
    # domain that somebody lost and another person took has a new "registration".
    since = days.get("registration")
    if since and (end in _MOVED or since.astimezone(UTC).date() in _ALL_NEW.get(end, ())):
        since = None
    return Domain(late=late, expired=ended.date() if ended else None, since=since)


def _lookup(host: str) -> bool:
    """Whether DNS knows a host. It asks for its address and opens nothing there."""
    try:
        socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    except socket.gaierror as e:
        if e.errno in _NOT_THERE:
            return False
        raise Unanswered(str(e)) from e
    except (OSError, UnicodeError) as e:
        raise Unanswered(str(e)) from e
    return True


def _absent(name: str) -> bool:
    """Whether DNS says that there is no such domain, and not only that it has no address."""
    try:
        socket.getaddrinfo(name, 443, type=socket.SOCK_STREAM)
    except socket.gaierror as e:
        if e.errno in _UNKNOWN:
            return True
        if e.errno in _NOT_THERE:
            return False
        raise Unanswered(str(e)) from e
    except (OSError, UnicodeError) as e:
        raise Unanswered(str(e)) from e
    return False


def registered(host: str) -> str:
    """The part of a host that somebody registers: acme.dev for get.acme.dev."""
    words = host.lower().split(".")
    three = len(words) > 2 and len(words[-1]) == 2 and _SECOND.fullmatch(words[-2])
    return ".".join(words[-3 if three else -2 :])


def _is_shown(host: str) -> bool:
    words = host.lower().split(".")
    if any(word.startswith(("your", "example")) for word in words):
        return True
    return bool(_SHOWN.fullmatch(registered(host).partition(".")[0]))


def used(text: str, path: Path) -> Iterator[tuple[str, int, bool]]:
    """Each host of a file, its line, and whether the project takes code from there."""
    lines = text.splitlines()
    comments = path.suffix not in _HASH and path.suffix not in _CODE - {".py"}
    for number, line in enumerate(lines, 1):
        if "://" not in line or len(line) > _LONGEST:
            continue
        if comments and line.lstrip().startswith("#"):
            continue
        for m in _ADDRESS.finditer(line):
            if _is_shown(m["host"]):
                continue
            if _takes_code(lines, number, line, m, path):
                yield m["host"].lower(), number, True
            elif path.suffix in _CODE and not _MADE_UP.search(path.name) and _talks(line, m):
                yield m["host"].lower(), number, False


def _takes_code(lines: Sequence[str], number: int, line: str, m: re.Match[str], path: Path) -> bool:
    before, at = line[: m.start()], m["at"] or ""
    if path.suffix in _CODE and incode._REMARK.match(line):
        return False
    above = lines[max(number - 1 - _ABOVE, 0) : number - 1]
    if _SCRIPT.search(before):
        safe = "integrity=" in line[m.end() :].partition(">")[0]
        return not safe and not any(map(_OLD_BROWSER.search, (*above, before)))
    if _INDEX.search(before):
        return True
    if _SHORT.search(before) and not _ASKS.search(before):
        listed = path.name.startswith("requirements") or before.lstrip()[:1] == "-"
        return listed or any(map(_WITH_SHORT.search, (*above, before)))
    if _URL_KEY.search(before) and any(map(_INDEXES.search, above)):
        return True
    runs = _RUNS.search(line)
    fetched = _SAVES.search(before) or (_ASKS.search(before) and (runs or _TO_FILE.search(line)))
    news = path.suffix in _CODE | {".json", ".yml", ".yaml", ".toml"} and (
        _NEWS.search(at) or _UPDATE.search(before)
    )
    if not (fetched or _PROGRAM.search(at) or news):
        return False
    return bool(runs) or not incode.has_hash(lines, number, incode.SHA256)


def _talks(line: str, m: re.Match[str]) -> bool:
    """Whether a program asks that address, and does not only show it to somebody."""
    if incode._REMARK.match(line) or not _QUOTED.search(line, 0, m.start()):
        return False
    return not (
        _TO_READ.search(line, 0, m.start())
        or _IN_A_LIST.search(line, 0, m.start())
        or _NAME_ONLY.search(m["at"] or "")
        or incode._SEEN.search(m["at"] or "")
    )


def _files(project: Path, exclude: Sequence[str]) -> Iterator[tuple[str, Path]]:
    for path in sorted(_source_files(project, _FILES, also=_IMAGE)):
        rel = path.relative_to(project)
        if path.suffix == "" and not (_BARE.match(path.name) or path.name in _SETTINGS):
            continue
        if path.name not in _BY_NAME.get(path.suffix, {path.name}) or is_left_out(rel):
            continue
        if path.suffix in _CODE and _FOR_TESTS.search(path.name):
            continue
        place = rel.as_posix()
        if not incode.is_test(rel) and not any(fnmatch(place, one) for one in exclude):
            yield place, path


def in_project(project: Path, exclude: Sequence[str] = ()) -> dict[str, dict[str, bool]]:
    """host -> the places that use it, and whether each one takes code from there."""
    found: dict[str, dict[str, bool]] = defaultdict(dict)
    for place, path in _files(project, exclude):
        try:
            data = path.read_bytes()
        except OSError:
            continue
        if len(data) > _LARGEST or not _QUICK.search(data):
            continue
        text = incode.without_tests(data.decode("utf-8", "replace"), path)
        for host, line, runs in used(text, path):
            found[host].setdefault(f"{place}:{line}", runs)
    return dict(found)


def find(
    project: Path,
    exclude: Sequence[str] = (),
    accepted: Iterable[str] = (),
    history: History | None = None,
) -> Found:
    """Ask who has each domain. It is DNS that says which ones of the second kind to ask about."""
    fine = {*_KNOWN, *(name.lower() for name in accepted)}
    code: dict[str, dict[str, None]] = defaultdict(dict)
    talks: dict[str, dict[str, None]] = defaultdict(dict)
    hosts: dict[str, set[str]] = defaultdict(set)
    modules: dict[str, list[gomodules.Module]] = defaultdict(list)
    for module in gomodules.in_project(project, exclude):
        name = registered(module.host)
        if not {name, module.host, module.path.lower()} & fine and not _is_shown(module.host):
            modules[name].append(module)
            hosts[name].add(module.host)
    for host, places in in_project(project, exclude).items():
        name = registered(host)
        if name in fine or host in fine:
            continue
        for place, runs in places.items():
            (code if runs else talks)[name][place] = None
            hosts[name].add(host)
    known = {module.path for some in modules.values() for module in some}
    out = Found(asked=len(hosts), modules=len(known))
    if not hosts:
        return out
    who = Registries()
    who.many(who.known, ((host,) for host in {_CONTROL}.union(*hosts.values())))
    works = _known(who, _CONTROL) is True
    # When DNS does not work here, their registries are asked about all of them.
    lost = {n for n, some in hosts.items() if works and all(_known(who, h) is False for h in some)}
    unsure = {
        n for n, some in hosts.items() if n not in lost and None in {_known(who, h) for h in some}
    }
    asked = sorted({*code, *modules, *lost, *unsure} if works else hosts)
    if asked:
        who.many(who.services, ((),))  # once, before the others need it
    who.many(who.about, ((name,) for name in asked))
    dated = {}
    for name in asked:
        try:
            said = who.about(name)
        except Unanswered:
            out.unknown.append(name)
            continue
        if said is None:
            if len(name.rpartition(".")[2]) == 2:  # the others are not for the internet
                out.doubt += [name] if name in lost and _is_absent(who, name) else []
                out.unknown += [name] if name in unsure or not works else []
            continue
        if said.free and not (free := _is_free(who, name, works)):
            # DNS knows the domain, so its registry does not tell about all that it has.
            out.unknown += [name] if free is None else []
            continue
        gone = said.free or said.late
        if gone and (where := tuple(code.get(name) or talks.get(name) or ())):
            out.nobodys.append(Nobodys(name, where, name in code, said.late, said.expired))
        elif name in code and said.since:
            dated[name] = said.since
        if gone and name in modules:
            out.of_modules.append(OfModules(name, tuple(modules[name]), said))
        elif name in modules and said.since and said.since > gomodules.SINCE:
            _older(who, name, modules[name], said, out)
    try:
        newer = list(_later(dated, code, history or History(project)))
    except TimeoutError:
        out.undated = sorted(dated)
    else:
        out.later = [Later(name, tuple(code[name]), dated[name]) for name in newer]
    out.not_told = sorted(set(out.not_told))
    return out


def _is_free(who: Registries, name: str, works: bool) -> bool | None:
    """Whether nobody has a domain that its registry does not find. None when it cannot be known.

    The registries of some countries only tell about a part of their domains, so DNS has to agree.
    Without DNS, only the others are sure: they have to answer about each domain that they have.
    """
    if not works:
        return True if len(name.rpartition(".")[2]) > 2 else None
    return _is_absent(who, name)


def _is_absent(who: Registries, name: str) -> bool | None:
    """Whether DNS says that there is no such domain, None when it did not answer."""
    with suppress(Unanswered):
        return who.absent(name)
    return None


def _older(
    who: Registries, name: str, modules: list[gomodules.Module], said: Domain, out: Found
) -> None:
    """The modules whose release was there before somebody registered their domain."""
    who.many(who.made, ((module,) for module in modules))
    older: dict[gomodules.Module, datetime] = {}
    for module in modules:
        try:
            made = who.made(module)
        except Unanswered:
            out.not_told.append(module.path)
            continue
        if made and said.since and made < said.since - _LATER:
            older[module] = made
    if older:
        out.of_modules.append(OfModules(name, tuple(older), said, max(older.values()).date()))


def _known(who: Registries, host: str) -> bool | None:
    """Whether DNS knows a host, None when it did not answer."""
    with suppress(Unanswered):
        return who.known(host)
    return None


def _later(
    dated: dict[str, datetime], code: dict[str, dict[str, None]], history: History
) -> Iterator[str]:
    """The domains that a file already had before somebody registered them."""
    if not dated or history.start is None:
        return
    with history.old_files() as old:
        for name, since in sorted(dated.items(), key=lambda one: one[1]):
            commit = history.commit(since - _LATER)
            files = dict.fromkeys(place.rpartition(":")[0] for place in code[name])
            has = re.compile(rb"//(?:[\w.-]+\.)?" + re.escape(name.encode()) + rb"(?![\w-]|\.\w)")
            if commit and any(has.search(old.read(commit, f)) for f in list(files)[:_COPIES]):
                yield name


# ------------------------------------------------------------------- the words

TAKES = (
    "Whoever registers one of these domains decides what everybody who uses the address installs "
    "or runs. If it was yours, register it again today. If it was of somebody else, take the "
    "address out, and tell them in private before you talk about it."
)
TALKS = (
    "Whoever registers one of these domains gets what your program sends there, such as the key of "
    "its user, and answers in its place. Look whether the address is right."
)


def what(one: Nobodys) -> str:
    """What is wrong with a domain, in one or two sentences."""
    end = one.name.rpartition(".")[2]
    if not one.late:
        return f"The registry of .{end} says that nobody has it."
    text = f"It expired{f' on {_day(one.expired)}' if one.expired else ''}, and nobody renewed it. "
    return f"{text}Its owner can still get it back for some days. Then anybody can register it."


OF_MODULES = (
    "The name of a Go module is an address, and Go asks it where the code is. What you use today "
    "is safe: the mirror of Go keeps it, and go.sum has its hash. The next release is not. Whoever "
    "has the domain can publish one, and `go get -u` and the bots that send updates take it "
    "without a warning. Look whether the authors have a new name for it, or write a `replace` "
    "with the repository where the code is. If you know whose the domain is, use --accept."
)


def of_modules(one: OfModules) -> str:
    """What is wrong with the domain of some modules."""
    if one.made is None or one.who.since is None:
        return what(Nobodys(one.name, (), True, one.who.late, one.who.expired))
    many = len(one.modules) > 1
    return (
        f"Somebody registered {one.name} on {_day(one.who.since.date())}, and the "
        f"{'releases' if many else 'release'} that you use {'are' if many else 'is'} older "
        f"({_day(one.made)}{' the last one' if many else ''}). It can be the same people, who let "
        "it go and took it back, and that cannot be seen from outside."
    )


def later(one: Later) -> str:
    return f"Somebody registered {one.name} on {_day(one.since.date())}, after your files had it."


def _day(when: date) -> str:
    return f"{when.day} {when:%B %Y}"
