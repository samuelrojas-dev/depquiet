"""Who has the names of a scope without the scope, on an invented npm."""

from __future__ import annotations

import json
from typing import Any

import pytest

from depquiet import malware, npmnames, pypi, shortnames
from depquiet.cli import main
from depquiet.scanners import ScanError
from tests.test_npm_names import Registries, registries
from tests.test_npm_taken_names import RECORD, listed, publish, take_away
from tests.test_taken_names import BEFORE, LONG_AGO, SINCE, TODAY, day

__all__ = ["listed", "registries"]


def said(scope: str = "@acme", *accept: str) -> str:
    return " ".join(" ".join(shortnames.lines(shortnames.read(scope, accept))).split())


@pytest.fixture
def acme(registries: Registries) -> Registries:
    """acme has three packages, and nobody has their names without the scope."""
    registries.packages["acme"] = ["@acme/tool", "@acme/core", "@acme/kit"]
    for name in registries.packages["acme"]:
        publish(registries, name, BEFORE, "ada", repository="https://github.com/acme/app")
    registries.has["@acme/kit"]["bin"] = {"acme-run": "cli.js", "kit": "cli.js"}
    registries.npm.discard("acme-core")
    return registries


def test_nobody_has_them(acme: Registries, capsys: pytest.CaptureFixture[str]) -> None:
    report = shortnames.read("acme")
    assert (report.packages, report.free) == (3, ["acme-run", "core", "kit", "tool"])
    assert main(["names", "--scope", "@acme"]) == 0
    shown = " ".join(capsys.readouterr().out.split())
    assert "4 names that nobody has, and that anybody could take." in shown
    assert "acme-run" not in shown  # the log of a CI can be public
    assert "Nobody took a name of @acme after its package was there." in shown
    assert "Looked at 4 names of 3 packages of @acme." in shown
    assert main(["names", "--scope", "@acme", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["nobody_has"] == report.free


def test_somebody_took_one_after_the_package(
    acme: Registries, listed: set[tuple[str, str]], capsys: pytest.CaptureFixture[str]
) -> None:
    publish(acme, "tool", SINCE, description="Bills.", scripts={"postinstall": "node x.js"})
    [found] = shortnames.read("@acme").taken
    assert (found.name, found.package, found.program) == ("tool", "@acme/tool", False)
    assert (str(found.ours), str(found.first), found.acts) == (BEFORE, SINCE, True)
    assert (
        f'tool @acme/tool Somebody has it since {day(SINCE)} (acme-bot). It says: "Bills." It runs '
        "something when it is installed." in said()
    )
    listed.add(("tool", "npm"))
    assert f"There is a record of malware with that name ({RECORD})." in said()
    assert main(["names", "--scope", "@acme", "--json"]) == 1
    [taken] = json.loads(capsys.readouterr().out)["taken_by_somebody"]
    assert (taken["package_since"], taken["taken_since"]) == (BEFORE, SINCE)
    assert main(["names", "--scope", "@acme", "--accept", "tool"]) == 0


def test_somebody_took_a_program(acme: Registries) -> None:
    publish(acme, "acme-run", SINCE, scripts={"test": "node --test"}, description="Bills " * 20)
    [found] = shortnames.read("@acme").taken
    assert (found.program, found.acts) == (True, False)
    assert "These are names of @acme, and somebody took them, without the scope, after" in said()
    assert f"acme-run a program of @acme/kit Somebody has it since {day(SINCE)}" in said()
    assert f'It says: "{"Bills " * 16}Bill..."' in said()


@pytest.mark.parametrize(
    ("says", "where"),
    [
        ({"when": LONG_AGO}, "older"),
        ({"when": BEFORE}, "older"),  # the same day
        ({"when": SINCE, "who": "ada"}, "own"),
        ({"when": SINCE, "repository": "acme/tool"}, "own"),
    ],
)
def test_a_name_that_is_fine(acme: Registries, says: dict[str, Any], where: str) -> None:
    publish(acme, "tool", **says)
    report = shortnames.read("@acme")
    assert (report.taken, getattr(report, where)) == ([], ["tool"])


def test_whoever_has_the_scope_has_the_name_too(acme: Registries) -> None:
    acme.packages["acme"].append("tool")
    publish(acme, "tool", SINCE)
    report = shortnames.read("@acme")
    assert (report.packages, report.own, report.taken) == (3, ["tool"], [])
    assert "Yours: tool." in said()


def test_names_that_were_malware(
    acme: Registries, listed: set[tuple[str, str]], capsys: pytest.CaptureFixture[str]
) -> None:
    take_away(acme, "tool", came=SINCE, gone=str(TODAY))
    take_away(acme, "kit", came=SINCE, gone=str(TODAY))
    listed |= {("tool", "npm"), ("core", "npm")}
    report = shortnames.read("@acme")
    assert [s.name for s in report.pulled] == ["core", "tool"]
    assert (report.kept, report.free) == (["kit"], ["acme-run"])
    shown = said()
    assert "These are names of @acme without the scope, and they were malware:" in shown
    assert (
        f"tool @acme/tool It is listed as malware ({RECORD}). Its first release was of {day(SINCE)}"
        f", and npm has the name since {day(str(TODAY))}." in shown
    )
    assert "Today there is nothing to install under that name." in shown
    assert "npm keeps these names, and what it installs is empty: kit." in shown
    assert main(["names", "--scope", "@acme", "--json"]) == 1
    assert len(json.loads(capsys.readouterr().out)["were_malware"]) == 2
    assert main(["names", "--scope", "@acme", "--accept", "core", "--accept", "tool"]) == 0


def test_a_package_with_a_very_long_history(
    acme: Registries, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Everybody knows the other one, and the one of the scope is read whole."""
    publish(acme, "tool", SINCE)
    fetch = acme.fetch

    def long(url: str, accept: str = "", method: str = "GET", most: int = 0) -> bytes | None:
        if url.endswith("/tool") and "@" not in url and most:
            raise pypi.TooLong
        return fetch(url, accept, method, most)

    monkeypatch.setattr(npmnames, "_fetch", long)
    assert shortnames.read("@acme").older == ["tool"]


def test_what_cannot_be_checked(
    acme: Registries, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    acme.down = {"tool"}
    assert main(["names", "--scope", "@acme"]) == 2
    assert "NOT CHECKED, because npm did not answer: tool." in capsys.readouterr().out
    acme.down = set()

    def down(_: object) -> list[list[str]]:
        raise ScanError("it answered 503")

    monkeypatch.setattr(malware, "recorded", down)
    assert main(["names", "--scope", "@acme"]) == 2
    assert "because OSV.dev did not answer" in " ".join(capsys.readouterr().out.split())


@pytest.mark.parametrize(
    ("scope", "why"),
    [("@nobody", "nobody has @nobody on npm"), ("@a b", "is not a scope of npm")],
)
def test_a_scope_that_is_not_there(
    acme: Registries, scope: str, why: str, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["names", "--scope", scope]) == 2
    assert why in capsys.readouterr().err


def test_a_scope_without_packages(acme: Registries) -> None:
    acme.packages["empty"] = []
    assert "@empty has no public packages." in said("@empty/")
