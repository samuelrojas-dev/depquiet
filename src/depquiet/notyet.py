"""The packages that a project makes, that are for PyPI or npm, and that are not there yet.

The code of a new package is public before its first release, often for months. Whoever reads the
repository can take the name in the meantime, and then the next release of the project sends people
to a package of somebody else. Setting up the release does not keep the name: a pending publisher of
PyPI does not, and npm wants the package to be there first.

A repository is full of packages that nobody will publish (examples, fixtures, applications), and
most of them do not say so. That is why this only looks at a project that has other packages on that
registry, and at the ones that

- say that they come from this repository, or how to publish them (``publishConfig``);
- on PyPI, also have classifiers, which are only for the page of a package there;
- or that a package of the project that is there already asks for.
"""

from __future__ import annotations

import re
import tomllib
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from depquiet.dependabot_check import repository

_SHOWN = re.compile(
    r"(?:^|[/_.-])(?:docs?|examples?|samples?|demos?|templates?|fixtures?|baselines?|goldens?"
    r"|snapshots?|playgrounds?|sandbox(?:es)?)(?:__)?/",
    re.IGNORECASE,
)
_NPM = re.compile(r"https?://registry\.(?:npmjs\.org|yarnpkg\.com)")


@dataclass(frozen=True)
class Made:
    """A package of the project that looks like one for a registry."""

    where: str
    pages: frozenset[str]  # the addresses that it gives, in small letters
    sure: bool = False  # it says how to publish it


def here(path: Path) -> Callable[[Iterable[str]], bool]:
    """Tells whether one of the pages of a package is the repository of this folder."""
    name = repository(path).lower()
    ends = re.compile(rf"github\.com[/:]{re.escape(name)}(?:\.git)?(?:[/#?]|$)")
    return lambda pages: bool(name) and any(ends.search(page) for page in pages)


def for_npm(rel: str, package: dict[str, Any], pages: frozenset[str]) -> Made | None:
    """What a package.json says, None when it is not for npm."""
    publish, engines = package.get("publishConfig"), package.get("engines")
    publish = publish if isinstance(publish, dict) else {}
    if package.get("private") or not package.get("version") or _SHOWN.search(rel):
        return None
    if isinstance(engines, dict) and "vscode" in engines:  # for the marketplace of the editor
        return None
    if (registry := publish.get("registry")) and not _NPM.match(str(registry)):
        return None
    return Made(rel, pages, sure=bool(publish))


def for_pypi(rel: str, path: Path) -> Made | None:
    """What a pyproject.toml says, None when it is not for PyPI."""
    data = tomllib.loads(path.read_text(encoding="utf-8"))

    def table(*keys: str) -> dict[str, Any]:
        found: Any = data
        for key in keys:
            found = found.get(key) if isinstance(found, dict) else None
        return found if isinstance(found, dict) else {}

    project, poetry = table("project"), table("tool", "poetry")
    listed = project.get("classifiers") or poetry.get("classifiers")
    classifiers = [str(c) for c in listed] if isinstance(listed, list) else []
    if not classifiers or any(c.startswith("Private ::") for c in classifiers):
        return None
    if "build-system" not in data or _SHOWN.search(rel):
        return None
    if table("tool", "uv").get("package") is False or poetry.get("package-mode") is False:
        return None
    if (path.parent.parent / "__init__.py").is_file():  # a part of another package
        return None
    pages = [*table("project", "urls").values(), *table("tool", "poetry", "urls").values()]
    pages += [poetry.get("repository"), poetry.get("homepage")]
    return Made(rel, frozenset(str(page).lower() for page in pages if page))
