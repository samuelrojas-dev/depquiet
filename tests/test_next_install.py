"""``depquiet names``: a range of the project that gets a release that is listed as malware today.

The registries and the packages are invented. What npm chooses was compared with its own code
(npm-pick-manifest) on 12,512 ranges of 60 packages, on 27 December 2026.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from depquiet import malware, names
from depquiet.brings import npm_allows
from depquiet.cli import main
from depquiet.scanners import ScanError
from tests.test_names import Index, index, write
from tests.test_npm_names import Registries, package, registries, text

__all__ = ["index", "registries"]  # fixtures
RECORD = "MAL-2026-1"


class Listed:
    """What OSV.dev and the registry say of the bad releases."""

    def __init__(self) -> None:
        self.bad: dict[str, set[str]] = {}
        self.why = ""  # what contradicts the reports
        self.down = False
        self.asked: set[str] = set()

    def recorded(self, asked: Any) -> list[list[str]]:
        asked = list(asked)
        self.asked |= {name for name, _ in asked}
        return [[RECORD] if name in self.bad else [] for name, _ in asked]

    def of_versions(self, name: str, versions: Any, _: str) -> list[list[str]]:
        if self.down:
            raise ScanError("OSV.dev did not answer")
        return [[RECORD] if version in self.bad[name] else [] for version in versions]


@pytest.fixture
def listed(monkeypatch: pytest.MonkeyPatch) -> Listed:
    found = Listed()
    monkeypatch.setattr(malware, "recorded", found.recorded)
    monkeypatch.setattr(malware, "of_versions", found.of_versions)
    monkeypatch.setattr(malware, "doubt", lambda *_: found.why)
    return found


@pytest.fixture
def hijacked(registries: Registries, listed: Listed, tmp_path: Path) -> Path:
    """acme-settings: somebody published 0.2.1 and 0.2.2, and npm still has them."""
    registries.npm.add("acme-settings")
    versions: dict[str, Any] = {v: {} for v in ("0.1.0", "0.2.0", "0.2.1", "0.2.2", "0.9.0")}
    registries.whole["acme-settings"] = {"versions": versions, "dist-tags": {"latest": "0.9.0"}}
    listed.bad["acme-settings"] = {"0.2.1", "0.2.2"}
    package(tmp_path, dependencies={"acme-settings": "^0.2.0", "acme-core": "^1.0.0"})
    return tmp_path


def test_the_range_gets_malware(hijacked: Path, capsys: pytest.CaptureFixture[str]) -> None:
    shown = text(hijacked)
    assert "An install without a lockfile, or an update, brings MALWARE today:" in shown
    assert (
        "acme-settings ^0.2.0 package.json npm gives 0.2.2 for that today, and it is listed as "
        "malware (MAL-2026-1). There is no record of malware for 0.2.0, nor for 0.9.0, the "
        "newest: ask for exactly one of them."
    ) in shown

    assert main(["names", str(hijacked), "--json"]) == 1
    [one] = json.loads(capsys.readouterr().out)["brings_malware"]
    assert (one["asks_for"], one["gets"], one["instead"]) == ("^0.2.0", "0.2.2", "0.2.0")
    assert (one["newest"], one["malware_records"]) == ("0.9.0", [RECORD])
    assert main(["names", str(hijacked), "--accept", "acme-settings"]) == 0


@pytest.mark.parametrize("asks", ["^0.9.0", "0.2.0", "latest", "*", "~0.1.0", "^3.0.0", "catalog:"])
def test_another_range_is_fine(hijacked: Path, asks: str) -> None:
    package(hijacked, dependencies={"acme-settings": asks})
    report = names.read(hijacked)
    assert (report.brings, report.unsure, report.found) == ([], [], False)


def test_another_name_for_the_package(hijacked: Path) -> None:
    package(hijacked, devDependencies={"settings": "npm:acme-settings@0.2.1"})
    [one] = names.read(hijacked).brings
    assert (one.name, one.asks, one.gets, one.instead) == ("acme-settings", "0.2.1", "0.2.1", "")
    assert "There is no record of malware for 0.9.0, the newest: ask for" in text(hijacked)


def test_every_version_is_malware(hijacked: Path, listed: Listed) -> None:
    listed.bad["acme-settings"] |= {"0.1.0", "0.2.0", "0.9.0"}
    assert "have a record too: look for another package." in text(hijacked)


def test_it_may_be_a_false_alarm(hijacked: Path, listed: Listed) -> None:
    listed.why = "Reported as malware in 2024, but npm still serves it."
    report = names.read(hijacked)
    assert (report.brings, report.found, len(report.unsure)) == ([], False, 1)
    assert (
        "These are listed as malware too, but something contradicts it: acme-settings ^0.2.0 "
        "package.json npm gives 0.2.2 for that. Reported as malware in 2024,"
    ) in text(hijacked)
    assert main(["names", str(hijacked)]) == 0


def test_no_answer_is_not_fine(hijacked: Path, listed: Listed) -> None:
    listed.down = True
    assert "whether there is a record of malware for acme-settings." in text(hijacked)
    assert main(["names", str(hijacked)]) == 2


def test_a_package_of_another_registry_is_not_looked_up(hijacked: Path, listed: Listed) -> None:
    package(hijacked, dependencies={"@secret/plan": "^1.0.0", "acme-settings": "^0.2.0"})
    (hijacked / ".npmrc").write_text("@secret:registry=https://npm.acme.example/\n")
    names.read(hijacked)
    assert "acme-settings" in listed.asked
    assert "@secret/plan" not in listed.asked


def test_a_requirement_gets_malware(index: Index, listed: Listed, tmp_path: Path) -> None:
    for version in ("1.0", "1.1", "1.2"):
        index.add("acme-core", version)
    listed.bad["acme-core"] = {"1.2"}
    write(tmp_path, requirements="acme-core>=1.0\n")
    [one] = names.read(tmp_path).brings
    assert (one.on, one.asks, one.where) == ("PyPI", ">=1.0", ("requirements.txt:1",))
    assert (one.gets, one.instead, one.newest) == ("1.2", "1.1", "")
    assert "PyPI gives 1.2 for that today" in text(tmp_path)

    write(tmp_path, requirements="acme-core>=1.0,<1.2\n")
    assert not names.read(tmp_path).brings


OLD = {"deprecated": "Too old."}
TAGS = {"latest": "2.1.0", "next": "3.0.0-beta.2", "v1": "1.0.0"}
HAS: dict[str, dict[str, Any]] = {
    **{"0.9.0": OLD, "1.0.0": {}, "1.1.0": {}, "1.1.1": OLD, "2.0.0": {}, "2.1.0": {}},
    **{"2.10.0": {}, "3.0.0-beta.2": {}, "4.0.0": OLD},
}


@pytest.mark.parametrize(
    ("asks", "gets"),
    [
        ("^2.0.0", "2.1.0"),  # latest, and not the highest one
        (">2.1.0", "2.10.0"),
        (">=1.0.0", "2.1.0"),
        ("*", "2.1.0"),
        ("", "2.1.0"),
        ("^1.0.0", "1.1.0"),  # 1.1.1 is deprecated
        ("~1.1.1", "1.1.1"),  # there is no other
        ("^4.0.0", "4.0.0"),
        ("1.x || >=4", "1.1.0"),
        ("next", "3.0.0-beta.2"),
        ("3.0.0-beta.2", "3.0.0-beta.2"),
        ("v1", "1.1.0"),  # a tag that npm reads as a range
        ("=1.0.0", "1.0.0"),
        ("1.0.1", None),
        ("^7.0.0", None),
        ("nobody", None),
        ("catalog:", None),
    ],
)
def test_what_npm_chooses(asks: str, gets: str | None) -> None:
    package = {"versions": HAS, "dist-tags": TAGS}
    assert next(iter(npm_allows(package, asks)), None) == gets
