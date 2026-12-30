"""The modules of a ``go.mod`` that have a domain of their own, and how old their release is.

The name of a Go module is an address. ``go.acme.dev/print`` is not on GitHub for ``go``: it asks
``go.acme.dev`` where the code is. When nobody renews that domain, nothing breaks, because the
mirror of Go keeps the releases that somebody asked for before. So nobody notices. And whoever
registers the domain next says where the code of the next release is.

``go.sum`` has the hash of the release that the project uses, so that one is safe. It has nothing
about the next one, and ``go get -u`` and the bots that send updates take it.

Only the release that the project uses counts. Many projects moved to a domain of their own when
they had releases already, and those releases keep the name that they had, without the domain.
"""

from __future__ import annotations

import json
import os
import re
import sys
from collections.abc import Iterator, Mapping, Sequence
from contextlib import suppress
from dataclasses import dataclass
from datetime import UTC, datetime
from fnmatch import fnmatch
from pathlib import Path

from depquiet import incode
from depquiet.filters.reachability import _source_files
from depquiet.installcommands import is_left_out
from depquiet.pypi import Unanswered, _fetch

_MIRROR = "https://proxy.golang.org/"
# What go gets from there by default, since Go 1.13. A domain that was registered before is from
# when people gave their modules a domain, and their old releases are older than it.
SINCE = datetime(2019, 9, 1, tzinfo=UTC)
# Where many people have their code: the domain is not of the module.
_OF_MANY = re.compile(
    r"(?:github\.com|gitlab\.com|bitbucket\.org|codeberg\.org|gitee\.com|git\.sr\.ht|gopkg\.in"
    r"|(?:.+\.)?golang\.org|(?:.+\.)?googlesource\.com|k8s\.io|sigs\.k8s\.io|cloud\.google\.com)/"
)
_PATH = r"\"?(?P<{0}>[a-z\d][a-z\d-]*(?:\.[a-z\d][a-z\d-]*)+(?:/[^\s\"]*)?)\"?"
_NEEDS = re.compile(rf"(?:require\s+)?{_PATH.format('path')}\s+(?P<version>v\d\S*)\s*(?://.*)?")
_INSTEAD = re.compile(
    r"(?:replace\s+)?\"?(?P<old>[^\s\"]+)\"?(?:\s+(?P<only>v\d\S*))?\s+=>\s+"
    r"\"?(?P<new>[^\s\"]+)\"?(?:\s+(?P<version>v\d\S*))?\s*(?://.*)?"
)
_OPENS = re.compile(r"(\w+)\s*\(\s*(?://.*)?")
_OF_A_COMMIT = re.compile(r"[-.](\d{8})(\d{6})-[\da-f]{12}(?:\+incompatible)?$")


@dataclass(frozen=True)
class Module:
    path: str
    version: str
    where: str = ""

    @property
    def host(self) -> str:
        return self.path.partition("/")[0].lower()


def needs(text: str) -> Iterator[tuple[str, str, int]]:
    """Each module that go takes for this ``go.mod``, its release and its line."""
    found: dict[str, tuple[str, int]] = {}
    instead: dict[tuple[str, str], tuple[str, str, int]] = {}
    block = ""
    for number, line in enumerate(text.splitlines(), 1):
        words = line.strip()
        if block and words.startswith(")"):
            block = ""
            continue
        if m := _OPENS.fullmatch(words):
            block = m[1]
            continue
        kind = block or words.partition(" ")[0]
        if kind == "require" and (m := _NEEDS.fullmatch(words)):
            found[m["path"]] = m["version"], number
        elif kind == "replace" and (m := _INSTEAD.fullmatch(words)):
            instead[m["old"], m["only"] or ""] = m["new"], m["version"] or "", number
    for path, (version, number) in found.items():
        new = instead.get((path, version)) or instead.get((path, ""))
        if new is None:
            yield path, version, number
        elif _NEEDS.fullmatch(f"{new[0]} {new[1]}"):  # without a release, it is a folder
            yield new


def _settings() -> dict[str, str]:
    """What ``go env -w`` wrote, and over it what the environment says."""
    if sys.platform == "win32":
        base = Path(os.environ.get("APPDATA") or "~/AppData/Roaming")
    elif sys.platform == "darwin":
        base = Path("~/Library/Application Support")
    else:
        base = Path(os.environ.get("XDG_CONFIG_HOME") or "~/.config")
    said = {}
    with suppress(OSError, RuntimeError):  # RuntimeError: nobody knows the home
        file = Path(os.environ.get("GOENV") or base.expanduser() / "go" / "env")
        lines = file.read_text("utf-8", "replace").splitlines()
        said = {key: value for key, _, value in (line.partition("=") for line in lines)}
    return said | {key: value for key, value in os.environ.items() if value}


def _private(said: Mapping[str, str]) -> list[str]:
    """The modules that this computer says are private, which nobody outside has to hear about."""
    lists = (said.get(name) or "" for name in ("GOPRIVATE", "GONOPROXY", "GONOSUMDB"))
    return [one.strip() for names in lists for one in names.split(",") if one.strip()]


def _is_private(path: str, private: Sequence[str]) -> bool:
    """Go matches the start of the path, word by word: ``*.acme.dev/tools``."""
    words = path.split("/")
    return any(fnmatch("/".join(words[: one.count("/") + 1]), one) for one in private)


def in_project(project: Path, exclude: Sequence[str] = ()) -> Iterator[Module]:
    """The modules with a domain of their own that the ``go.mod`` files of a project ask for."""
    private = _private(_settings())
    for file in sorted(_source_files(project, {".mod"})):
        rel = file.relative_to(project)
        place = rel.as_posix()
        if file.name != "go.mod" or is_left_out(rel) or incode.is_test(rel):
            continue
        if any(fnmatch(place, one) for one in exclude):
            continue
        try:
            text = file.read_text("utf-8", "replace")
        except OSError:
            continue
        for path, version, number in needs(text):
            if not _OF_MANY.match(f"{path}/") and not _is_private(path, private):
                yield Module(path, version, f"{place}:{number}")


def made(module: Module) -> datetime | None:
    """When its release was made. The name of some says it. The mirror of Go says the others."""
    if m := _OF_A_COMMIT.search(module.version):
        text = f"{m[1]}T{m[2]}"
    else:
        mirrors = _settings().get("GOPROXY") or _MIRROR
        if "proxy.golang.org" not in mirrors:
            raise Unanswered("GOPROXY does not have the mirror of Go")
        at = "/@v/".join(re.sub(r"[A-Z]", _small, one) for one in (module.path, module.version))
        try:
            data = _fetch(f"{_MIRROR}{at}.info")
        except Unanswered as e:
            if "410" not in str(e):  # it says so of the modules that it cannot get
                raise
            data = None
        text = json.loads(data)["Time"] if data else ""
    try:
        day = datetime.fromisoformat(text)
    except ValueError:
        return None
    day = day if day.tzinfo else day.replace(tzinfo=UTC)
    return day if day.year > 1970 else None  # some releases have no day


def _small(letter: re.Match[str]) -> str:
    """The mirror writes a capital letter as ! and the small one."""
    return f"!{letter[0].lower()}"
