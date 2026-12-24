"""PHP applications whose advisories name something their lockfile does not hold.

A lockfile lists what a project installs, and an advisory names a package. For many PHP
applications the two never meet, so a scanner that matches names reports nothing:

- The application is installed under another name. A Magento shop locks
  ``magento/product-community-edition``; its advisories name ``magento/community-edition``,
  the repository it is developed in. Both have the same version numbers.
- The project is the application. ``composer.lock`` lists what Moodle depends on, never
  Moodle itself. Its version is in one of its own files, or in the release tag of a clone.

``data/applications.json`` holds both lists, built and checked by
``corrections/applications.py``; see docs/applications.md.
"""

from __future__ import annotations

import json
import re
import subprocess
from dataclasses import dataclass
from functools import cache
from importlib.resources import files
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from depquiet.models import Vulnerability

_LARGEST = 400_000  # bytes; the longest version file, Dolibarr's, is a tenth of it


@dataclass(frozen=True)
class Application:
    """One application and the release of it this project has."""

    product: str
    version: str
    # What an alert shows: the locked package, or the name the advisories use.
    package: str
    named: tuple[str, ...]
    # Where the version was read, when the project is the application.
    file: str = ""
    # What to know before acting on an alert, and before trusting that there is none.
    note: str = ""
    coverage: str = ""
    # What the locked package is to the one the advisories name.
    relation: str = "the same release under another name"

    @property
    def title(self) -> str:
        return f"{self.product} {self.version}"

    @property
    def released(self) -> bool:
        """Whether an advisory's range says something about this version: not of ``dev-main``."""
        return bool(version_of(self.version))

    def to_dict(self, alerts: int) -> dict[str, Any]:
        return {
            "application": self.product,
            "version": self.version,
            "package": self.package,
            "advisory_names": list(self.named),
            "file": self.file,
            "checked": self.released,
            "alerts": alerts,
        }


@cache
def load() -> dict[str, Any]:
    raw = (files("depquiet") / "data" / "applications.json").read_text("utf-8")
    data: dict[str, Any] = json.loads(raw)
    return data


def among(packages: list[tuple[str, str, str]]) -> list[Application]:
    """The applications these locked packages install, under the name the lockfile uses."""
    rows = {row["package"]: row for row in load()["installed"]}
    return [
        _application(row, version, package=name)
        for name, version, ecosystem in packages
        if ecosystem == "Packagist" and (row := rows.get(name.lower()))
    ]


def _application(
    row: dict[str, Any], version: str, *, package: str = "", file: str = ""
) -> Application:
    named, product = tuple(row["named"]), row["product"]
    # Kimai's advisories use its old name and its new one: show the one it has now.
    shown = package or (product if product in named else named[0])
    more = {key: row[key] for key in ("note", "coverage", "relation") if key in row}
    return Application(product, version, shown, named, file, **more)


def _read(path: Path) -> str:
    try:
        if not path.is_file() or path.stat().st_size > _LARGEST:
            return ""
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def version_in(row: dict[str, Any], text: str) -> str:
    """The version ``text`` states, or "" when it is not this application's file."""
    if row.get("has", "") not in text:
        return ""
    found = re.search(row["version"], text)
    return ".".join(filter(None, found.groups())) if found else ""


def at(project: Path) -> list[Application]:
    """The application ``project`` is, when it says which release: with the tag of a clone of
    its repository, or in the file it writes its version in."""
    if (row := _cloned(project)) and (
        version := version_of(_git(project, "describe", "--tags", "--exact-match"))
    ):
        return [_application(row, version, file="its release tag")]
    out: list[Application] = []
    for row in load()["itself"]:
        if "beside" in row:
            name, wanted = row["beside"]
            if wanted not in _read(project / name):
                continue
        for name in row["files"]:
            if version := version_in(row, _read(project / name)):
                out.append(_application(row, version, file=name))
                break
    return out


def version_of(tag: str) -> str:
    """The version a release tag names, as Packagist reads it: ``v2.3.0``, ``release-2.27.0``."""
    version = re.sub(r"^(?:release-)?v?", "", tag.strip(), flags=re.IGNORECASE)
    return version if re.fullmatch(r"\d+(?:\.\d+)*(?:[-.]?[A-Za-z]+[-.]?\d*)?", version) else ""


def _cloned(project: Path) -> dict[str, Any] | None:
    """The row of the application whose repository ``project`` is a clone of."""
    if not (project / ".git").exists():
        return None
    url = _git(project, "remote", "get-url", "origin").lower()
    match = re.search(r"github\.com[/:]([\w.-]+/[\w.-]+?)(?:\.git)?/?$", url)
    if not match:
        return None
    for row in load()["itself"]:
        if match[1] == row["repo"].lower():
            return {**row, "note": ""}  # what to know about its version file
    named = load()["cloned"].get(match[1])
    return {"product": match[1], "named": named} if named else None


def _git(project: Path, *args: str) -> str:
    try:
        run = subprocess.run(
            ["git", "-C", str(project), *args], capture_output=True, text=True, timeout=20
        )
    except (OSError, subprocess.TimeoutExpired, UnicodeDecodeError):
        return ""
    return run.stdout.strip() if run.returncode == 0 else ""


def unread(project: Path) -> str:
    """A line for a clone of a known application whose release cannot be told, or ""."""
    if at(project) or not (row := _cloned(project)):
        return ""
    return (
        f"This is a clone of {row['product']}, and its commit has no release tag, so depquiet "
        "cannot tell which release it is. The application itself was not checked: its advisories "
        f"name {' and '.join(row['named'])}, which no lockfile lists."
    )


def not_in_report(apps: list[Application]) -> list[str]:
    """What another scanner's report may leave out, when that is what depquiet was given."""
    return [
        f"{app.title}: its advisories name {' or '.join(app.named)}, and "
        + (
            f"no lockfile lists the application itself (version read in {app.file})."
            if app.file
            else f"your lockfile has {app.package}, {app.relation}."
        )
        + " The report you gave depquiet may leave them out: run depquiet without --stdin to check."
        for app in apps
    ]


def distinct(apps: list[Application]) -> list[Application]:
    """Each application once. A Composer project can both lock Mautic and hold its files, and
    an Adobe Commerce shop can lock Magento Open Source too."""
    seen: dict[tuple[str, ...], Application] = {}
    for app in apps:
        seen.setdefault(app.named, app)
    return list(seen.values())


def why(vuln: Vulnerability) -> str:
    """Why other scanners do not report this alert, for its evidence."""
    if vuln.package not in {row["package"] for row in load()["installed"]}:
        return (
            f"This alert is about {vuln.application} itself. A lockfile lists what the project "
            "depends on, not the project, so a scanner that reads lockfiles does not report it."
        )
    return (
        f"The advisory names {vuln.advisory_name}. The lockfile holds {vuln.application} as "
        f"{vuln.package}, with the same version numbers: looked up by that name in GitHub's or "
        "OSV.dev's data, this alert does not appear."
    )


def lines(apps: list[Application], alerts: dict[str, int]) -> list[str]:
    """What the report says about each application: ``alerts`` counts them by its title."""
    out = []
    for app in apps:
        n = alerts.get(app.title, 0)
        count, them = ("1 alert", "it") if n == 1 else (f"{n} alerts", "them")
        itself = f"{app.title} itself (version read in {app.file})"
        named = " or ".join(app.named)
        if not app.released:
            text = f"{app.title}: not checked, this version is not a release of {named}."
        elif not n:
            # Not "no known vulnerabilities": GitHub has no MediaWiki advisory since 2023.
            text = (
                f"{itself if app.file else app.title}: no advisory that names {named} covers this "
                "release."
            )
        elif app.file:
            text = (
                f"{itself}: {count}. A lockfile lists what the application depends on, not the "
                f"application, so a scanner that reads lockfiles misses {them}."
            )
        else:
            text = (
                f"{app.title}: {count} under the name its advisories use, {named}. Your lockfile "
                f"has {app.package}, {app.relation}, so a scanner that looks that one up in "
                f"GitHub's or OSV.dev's data misses {them}."
            )
        out.append(" ".join(filter(None, (text, app.note if n else "", app.coverage))))
    return out
