"""What PyPI has under a name: its releases, what they ask for, or nothing.

It is asked once for each name, many at a time, over connections that stay open: a new one for each
question is many times slower. What it did not answer is ``Unanswered``, never "not there".
"""

from __future__ import annotations

import base64
import gzip
import http.client
import itertools
import json
import re
import ssl
import sys
import time
import urllib.parse
import urllib.request
from collections import defaultdict
from collections.abc import Callable, Iterable, Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import suppress
from dataclasses import dataclass
from datetime import date
from functools import cache
from typing import Any

from depquiet import inside
from depquiet.fixplan import _CLAUSE, _satisfies
from depquiet.unusedcap import _python2_only

# Somebody has it, nobody has it, somebody has it without a release, or PyPI holds it back.
THERE, NOBODY, EMPTY, QUARANTINED, UNKNOWN = "there", "nobody", "empty", "quarantined", "unknown"
NOTHING = (NOBODY, EMPTY, QUARANTINED)  # there is nothing to install under that name today
PYTHONS = tuple(f"3.{n}" for n in range(10, 16))
_AT_ONCE = 16


class Unanswered(Exception):
    """PyPI did not answer: nothing can be said about that name."""


class TooLong(Exception):
    """The answer is longer than what was asked for."""


@dataclass(frozen=True)
class Release:
    """What one release declares."""

    asks: tuple[str, ...]
    extras: tuple[str, ...]
    silent: bool = False  # only source code: PyPI does not know what it asks for


@dataclass(frozen=True)
class Project:
    """A package: the releases that a Python of today can install, and what the newest declares."""

    newest: str
    release: Release
    days: dict[str, date | None]
    pages: frozenset[str] = frozenset()  # the addresses that it gives, in small letters
    accounts: frozenset[str] = frozenset()  # who has it on PyPI
    organization: str = ""  # PyPI looks at each of these before it approves it
    people: frozenset[str] = frozenset()  # its authors and their addresses, in small letters
    summary: str = ""
    first: date | None = None  # the day of its first release
    earliest: date | None = None  # PyPI does not tell when the ones that were removed came out
    releases: int = 0
    small: tuple[str, str] = ("", "")  # its newest file, when it never had a large one: name, url


# ------------------------------------------------------------------- the questions

_idle: dict[str, list[http.client.HTTPSConnection]] = defaultdict(list)


@cache
def _trust() -> ssl.SSLContext:
    return ssl.create_default_context()


def _connect(host: str) -> http.client.HTTPSConnection:
    proxies = {} if urllib.request.proxy_bypass(host) else urllib.request.getproxies()
    proxy = urllib.parse.urlsplit(proxies.get("https", ""))
    if not proxy.hostname:
        return http.client.HTTPSConnection(host, timeout=30, context=_trust())
    way = http.client.HTTPSConnection(
        proxy.hostname, proxy.port or 80, timeout=30, context=_trust()
    )
    headers = {}
    if proxy.username:
        user = (
            f"{urllib.parse.unquote(proxy.username)}:{urllib.parse.unquote(proxy.password or '')}"
        )
        headers["Proxy-Authorization"] = f"Basic {base64.b64encode(user.encode()).decode()}"
    way.set_tunnel(host, 443, headers)
    return way


def _fetch(
    url: str, accept: str = "application/json", method: str = "GET", most: int = 0
) -> bytes | None:
    """The answer, None for "not found". Anything else is no answer.

    ``most`` is how many bytes to read, packed as they come, before it is ``TooLong``.
    """
    where = urllib.parse.urlsplit(url)
    host, failure = where.hostname or "", ""
    headers = {"User-Agent": "depquiet", "Accept": accept, "Accept-Encoding": "gzip"}
    for wait in (0, 0, 2, 5):
        time.sleep(wait)
        # The first time with a connection that was open, which the other side may have closed.
        open_one = _idle[host].pop() if _idle[host] and not failure else _connect(host)
        try:
            open_one.request(method, where.path, headers=headers)
            answer = open_one.getresponse()
            data = answer.read(most + 1) if most else answer.read()
        except (OSError, http.client.HTTPException) as e:
            open_one.close()
            failure = str(e) or type(e).__name__
            continue
        if most and len(data) > most:
            open_one.close()
            raise TooLong
        _idle[host].append(open_one)
        if answer.status == 404:
            return None
        if answer.status == 200:
            packed = data and answer.headers.get("Content-Encoding") == "gzip"
            return gzip.decompress(data) if packed else data
        failure = f"it answered {answer.status}"
        if answer.status not in (429, 500, 502, 503, 504):
            break
    raise Unanswered(failure)


class Registry:
    """What a registry says about each name, asked only once."""

    at_once = _AT_ONCE

    def __init__(self) -> None:
        self._known: dict[str, Any] = {}

    def state(self, name: str) -> str:
        """Whether somebody has the name."""
        raise NotImplementedError

    def _taken(self, similar: Iterable[str]) -> str:
        """The first of these names that somebody has. The project does not ask for them."""
        others, names = type(self)(), list(dict.fromkeys(similar))
        others.many(others.state, ((name,) for name in names))
        return next((n for n in names if others.state(n) in (THERE, EMPTY, QUARANTINED)), "")

    def _ask(self, key: str, read: Callable[[], Any]) -> Any:
        if key not in self._known:
            try:
                self._known[key] = read()
            except (Unanswered, ValueError, KeyError, TypeError, AttributeError) as e:
                self._known[key] = Unanswered(str(e))
        if isinstance(self._known[key], Unanswered):
            raise self._known[key]
        return self._known[key]

    def many(self, ask: Callable[..., Any], questions: Iterable[tuple[Any, ...]]) -> None:
        """Ask many things at the same time. The answers are kept."""

        def one(question: tuple[Any, ...]) -> None:
            with suppress(Unanswered):
                ask(*question)

        with ThreadPoolExecutor(self.at_once) as pool:
            list(pool.map(one, dict.fromkeys(questions)))

    @property
    def names(self) -> int:
        """How many names it was asked about."""
        return len({key.partition(" ")[0] for key in self._known})

    @property
    def unanswered(self) -> list[str]:
        """What it did not answer about."""
        lost = (
            key.partition(" ")[0] for key, v in self._known.items() if isinstance(v, Unanswered)
        )
        return sorted(set(lost))


def hyphens(name: str) -> Iterator[str]:
    """The same letters with the hyphen in another place, or without it: acmetool, ac-metool."""
    plain = re.sub(r"[-_.]", "", name)
    yield plain
    yield from (f"{plain[:i]}-{plain[i:]}" for i in range(1, len(plain)))


def _lookalikes(name: str) -> Iterator[str]:
    """For PyPI, l, i and 1 are the same letter, and o and 0 too."""
    same = [next((s for s in ("li1", "o0") if letter in s), letter) for letter in name]
    if sum(len(s) > 1 for s in same) > 4:  # too many together: one at a time
        for i, letters in enumerate(same):
            yield from (f"{name[:i]}{x}{name[i + 1 :]}" for x in letters if len(letters) > 1)
    else:
        yield from map("".join, itertools.product(*same))


class PyPI(Registry):
    """What PyPI says about each name."""

    def project(self, name: str) -> Project | None:
        """The package of that name, None when there is nothing to install."""
        found: Project | None = self._ask(name, lambda: _project(name))
        return found

    def known(self, name: str) -> Project | None:
        """The same, and None too when it did not answer."""
        with suppress(Unanswered):
            return self.project(name)
        return None

    def small(self, name: str) -> bytes | None:
        """The newest file of a package that never had a large one."""
        project = self.project(name)
        if project is None or not project.small[0]:
            return None
        found: bytes = self._ask(f"{name} #", lambda: _file(project.small[1]))
        return found

    def bare(self, name: str) -> inside.Bare | None:
        """What is in a package when it is almost nothing. Its file is read in memory."""
        data, project = self.small(name), self.known(name)
        if data is None or project is None:
            return None
        found: inside.Bare | None = self._ask(
            f"{name} =", lambda: inside.bare(project.small[0], data)
        )
        return found

    def release(self, name: str, version: str) -> Release:
        project = self.project(name)
        if project is not None and version == project.newest:
            return project.release
        found: Release = self._ask(f"{name} {version}", lambda: _release(name, version))
        return found

    def state(self, name: str) -> str:
        """Whether somebody has the name, and whether it can be installed."""
        try:
            known = isinstance(self._known.get(name), Project)
            if known or self._ask(f"{name} !", lambda: _is_there(name)):
                return THERE
            state: str = self._ask(f"{name} ?", lambda: _state(name))
        except Unanswered:
            return UNKNOWN
        return state

    def refuses(self, name: str) -> str:
        """Why PyPI gives this name to nobody, when that can be known from outside."""
        if name.replace("-", "_") in sys.stdlib_module_names:
            return "a module of Python has that name"
        other = self._taken(n for n in (*hyphens(name), *_lookalikes(name)) if n != name)
        return f"{other} is too similar" if other else ""

    @property
    def silent(self) -> list[str]:
        """The packages whose newest release does not say what it asks for."""
        found = ((n, p) for n, p in self._known.items() if isinstance(p, Project))
        return sorted(n for n, p in found if p.release.silent)


def _fits(upload: dict[str, Any]) -> bool:
    """Whether pip can take this file, with one of the Pythons of today."""
    name, needs = str(upload.get("filename")), str(upload.get("requires_python") or "")
    clauses = [c for part in needs.split(",") if (c := _CLAUSE.match(part))]
    if upload.get("yanked") or not any(
        all(_satisfies(f"{python}.0", c[1], c[2]) for c in clauses) for python in PYTHONS
    ):
        return False
    if not name.endswith(".whl"):
        return name.endswith((".tar.gz", ".zip", ".tar.bz2"))
    tags = name.removesuffix(".whl").split("-")
    pythons = set(tags[-3].split(".")) if len(tags) >= 5 else set()
    if "abi3" in tags[-2]:
        return True
    return bool(pythons & {"py3", *(f"cp{p.replace('.', '')}" for p in PYTHONS)})


def _json(path: str, accept: str = "application/json") -> Any:
    raw = _fetch(f"https://pypi.org/{path}", accept)
    return None if raw is None else json.loads(raw)


def _declared(data: dict[str, Any]) -> Release:
    """PyPI keeps what the first file of a release says, and a source file often says nothing."""
    info, asks = data["info"], data["info"].get("requires_dist")
    if asks is not None:
        return Release(tuple(asks), tuple(info.get("provides_extra") or ()))
    wheels = [u for u in data.get("urls") or () if str(u.get("filename")).endswith(".whl")]
    wheels.sort(key=lambda u: _python2_only(u["filename"]))
    raw = _fetch(f"{wheels[0]['url']}.metadata", "*/*") if wheels else None
    if raw is None:
        return Release((), (), silent=True)
    head = [line.partition(":") for line in raw.decode("utf-8", "replace").splitlines()]
    return Release(
        tuple(value.strip() for key, _, value in head if key == "Requires-Dist"),
        tuple(value.strip() for key, _, value in head if key == "Provides-Extra"),
    )


def _project(name: str) -> Project | None:
    data = _json(f"pypi/{name}/json")
    if data is None:
        return None
    info, days, first = data["info"], {}, []
    releases = {v: uploads for v, uploads in (data.get("releases") or {}).items() if uploads}
    for version, uploads in releases.items():
        day = min(str(upload.get("upload_time") or "")[:10] for upload in uploads)
        first += [day] if day else []
        if any(_fits(upload) for upload in uploads):
            days[version] = date.fromisoformat(day) if day else None
    pages = (info.get("home_page"), *(info.get("project_urls") or {}).values())
    addresses = frozenset(str(page).lower() for page in pages if page)
    has = data.get("ownership") or {}
    group = has.get("organization") or ""
    group = str(group.get("name") or "") if isinstance(group, dict) else str(group)
    users = (str(role.get("user") or "") for role in has.get("roles") or ())
    return Project(
        str(info["version"]),
        _declared(data),
        days,
        addresses,
        accounts=frozenset(user for user in users if user),
        organization=group,
        people=_people(info),
        summary=str(info.get("summary") or "").strip(),
        first=date.fromisoformat(min(first)) if first else None,
        releases=len(releases),
        small=_small(data.get("urls") or [], releases.values()),
    )


def _people(info: dict[str, Any]) -> frozenset[str]:
    """The names and the addresses in "Ada <ada@acme.example>, Bob"."""
    keys = ("author", "author_email", "maintainer", "maintainer_email")
    said = ",".join(str(info.get(key) or "") for key in keys).lower()
    return frozenset(one for part in re.split(r"[<>,;]", said) if (one := part.strip(' "')))


def _small(
    newest: list[dict[str, Any]], releases: Iterable[list[dict[str, Any]]]
) -> tuple[str, str]:
    """The file that pip takes, when no release of the package ever had a large one."""
    if any(
        int(upload.get("size") or inside.LARGE) >= inside.LARGE for r in releases for upload in r
    ):
        return "", ""
    ends = (".whl", ".tar.gz", ".zip")
    files = [u for u in newest if str(u.get("filename")).endswith(ends)]
    files.sort(key=lambda u: (not _fits(u), not u["filename"].endswith(".whl")))
    return (files[0]["filename"], files[0]["url"]) if files else ("", "")


def _file(url: str) -> bytes:
    data = _fetch(url, "*/*")
    if data is None:
        raise Unanswered(f"{url} is not there")
    return data


def _release(name: str, version: str) -> Release:
    data = _json(f"pypi/{name}/{version}/json")
    if data is None:
        raise Unanswered(f"{name} {version} is not there")
    return _declared(data)


def _is_there(name: str) -> bool:
    url = f"https://pypi.org/pypi/{name}/json"
    return _fetch(url, "application/json", method="HEAD") is not None


def _state(name: str) -> str:
    """A name without anything to install: nobody has it, or PyPI holds it back, or it is empty."""
    data = _json(f"simple/{name}/", "application/vnd.pypi.simple.v1+json")
    if data is None:
        return NOBODY
    if (data.get("project-status") or {}).get("status") == "quarantined":
        return QUARANTINED
    return THERE if data.get("files") else EMPTY
