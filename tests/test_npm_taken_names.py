"""Names of npm that a project had first, and names that npm took away, on an invented npm."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from depquiet import malware, names, npmnames, pypi
from depquiet.cli import main
from depquiet.scanners import ScanError
from tests.test_npm_names import Registries, registries, text
from tests.test_taken_names import BEFORE, LONG_AGO, SINCE, TODAY, commit, day

__all__ = ["registries"]

GUIDE = "First:\n\n    npm install acme-tool\n"
RECORD = "MAL-2026-1"
APP = json.dumps(
    {"name": "acme-app", "description": "Bills for the whole of Acme", "author": "Ada"}
)


def used(when: str) -> dict[str, str]:
    """How npm writes down the day of a release."""
    moment = datetime.fromisoformat(f"{when}T12:00").replace(tzinfo=UTC)
    return {"tmp": f"tmp/acme_1.0.0_{int(moment.timestamp() * 1000)}_0.25"}


def publish(
    npm: Registries, name: str, when: str, who: str = "acme-bot", **says: Any
) -> dict[str, str]:
    """Put a package there with one release, and give the days of its releases."""
    npm.npm.add(name)
    npm.has[name] = {"_npmOperationalInternal": used(when), "maintainers": [{"name": who}], **says}
    days = {"created": f"{when}T12:00Z", "modified": f"{TODAY}T12:00Z", "1.0.0": f"{when}T12:00Z"}
    npm.whole[name] = {"time": days, "maintainers": [{"name": who}]}
    return days


def take_away(npm: Registries, name: str, came: str, gone: str) -> None:
    """npm puts its empty package in the place of one that was malware."""
    npm.npm.add(name)
    npm.has[name] = {"version": "0.0.1-security", "maintainers": []}
    days = {"created": gone, "110.0.0": came, "0.0.0-stage": gone, "0.0.1-security": gone}
    npm.whole[name] = {
        "time": {key: f"{when}T12:00Z" for key, when in days.items()},
        "versions": {"0.0.1-security": {}},
    }


@pytest.fixture
def listed(monkeypatch: pytest.MonkeyPatch) -> set[tuple[str, str]]:
    """The names with a record of malware."""
    found: set[tuple[str, str]] = set()
    monkeypatch.setattr(
        malware, "recorded", lambda asked: [[RECORD] if name in found else [] for name in asked]
    )
    return found


@pytest.fixture
def guide(registries: Registries, tmp_path: Path) -> Path:
    """A guide that asks for acme-tool since long before somebody took the name."""
    publish(
        registries, "acme-app", LONG_AGO, "ada", repository="git+https://github.com/acme/app.git"
    )
    publish(registries, "acme-tool", SINCE)
    commit(tmp_path, LONG_AGO, **{"package_json": APP})
    return commit(tmp_path, BEFORE, docs__start_md=GUIDE)


# ------------------------------------------------------------------- somebody took them


def test_somebody_took_the_name_after_the_guide(
    guide: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    [found] = names.read(guide).taken
    assert (found.name, found.on, found.where) == ("acme-tool", "npm", ("docs/start.md:3",))
    assert (str(found.asked), str(found.first), found.accounts) == (BEFORE, SINCE, ("acme-bot",))
    shown = text(guide)
    assert "Your files had these names before npm did, and somebody has them there now:" in shown
    assert f"Its first release on npm is of {day(SINCE)}, and it belongs to acme-bot." in shown
    assert "write to npm in private" in shown

    assert main(["names", str(guide), "--json"]) == 1
    [late] = json.loads(capsys.readouterr().out)["taken_by_somebody"]
    assert (late["on_npm_since"], late["asked_since"]) == (SINCE, BEFORE)
    assert "on_pypi_since" not in late
    assert main(["names", str(guide), "--accept", "acme-tool"]) == 0


@pytest.mark.parametrize(
    "says",
    [
        {"who": "ada"},  # who has acme-app has it too
        {"repository": {"url": "git+ssh://git@github.com/Acme/tool.git"}},
        {"repository": "acme/tool"},
        {"homepage": "https://github.com/acme/tool#readme"},
        {"author": {"name": "Ada", "email": "x@acme.example"}},
        {"author": "Ada <x@acme.example> (https://acme.example)"},
        {"description": "Bills for the whole of Acme"},
        {"when": LONG_AGO},
    ],
)
def test_a_name_that_is_fine(registries: Registries, guide: Path, says: dict[str, Any]) -> None:
    publish(registries, "acme-tool", **{"when": SINCE, **says})
    assert not names.read(guide).taken


TOOL = "First:\n\n    npx -y @acme-dev/tool review\n"


def test_somebody_made_the_scope_after_the_guide(registries: Registries, tmp_path: Path) -> None:
    """A project that tells agents to run its own program, before it publishes it."""
    commit(tmp_path, LONG_AGO, tool__package_json='{"name": "@acme-dev/tool"}')
    commit(tmp_path, BEFORE, SKILL_md=TOOL)
    publish(registries, "@acme-dev/tool", SINCE)
    registries.packages = {"acme-dev": ["@acme-dev/tool"]}
    [found] = names.read(tmp_path).taken
    assert (found.name, found.makes, found.where) == ("@acme-dev/tool", True, ("SKILL.md:3",))
    assert f"since {day(BEFORE)}. Its first release on npm is of {day(SINCE)}" in text(tmp_path)
    assert main(["names", str(tmp_path), "--accept", "@acme-dev/tool"]) == 0


@pytest.mark.parametrize(
    ("others", "taken"),
    [
        ({}, True),
        ({"other": SINCE}, True),
        ({"other": LONG_AGO}, False),  # somebody had the scope already
        ({f"other-{n}": SINCE for n in range(6)}, False),  # it is not for one name
    ],
)
def test_who_had_the_scope(
    registries: Registries, tmp_path: Path, others: dict[str, str], taken: bool
) -> None:
    commit(tmp_path, BEFORE, SKILL_md=TOOL)
    publish(registries, "@acme-dev/tool", SINCE)
    for name, when in others.items():
        publish(registries, f"@acme-dev/{name}", when)
    registries.packages = {"acme-dev": ["@acme-dev/tool", *(f"@acme-dev/{n}" for n in others)]}
    assert bool(names.read(tmp_path).taken) is taken


def test_npm_does_not_say_whose_the_scope_is(
    registries: Registries, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    commit(tmp_path, BEFORE, SKILL_md=TOOL)
    publish(registries, "@acme-dev/tool", SINCE)

    def fetch(url: str, accept: str = "", method: str = "GET", most: int = 0) -> bytes | None:
        if "/-/org/" in url:
            raise pypi.Unanswered("it answered 503")
        return registries.fetch(url, accept, method, most)

    monkeypatch.setattr(npmnames, "_fetch", fetch)
    report = names.read(tmp_path)
    assert (report.taken, report.complete) == ([], False)


def test_a_dependency_with_a_scope_is_not_asked_about(
    registries: Registries, tmp_path: Path
) -> None:
    """Whoever installs the project got it from npm that day, so somebody had it."""
    package = json.dumps({"name": "acme-app", "dependencies": {"@acme-dev/tool": "^1"}})
    commit(tmp_path, BEFORE, package_json=package)
    publish(registries, "@acme-dev/tool", SINCE)
    registries.packages = {"acme-dev": ["@acme-dev/tool"]}
    assert not names.read(tmp_path).taken


def test_only_what_is_new_is_asked_about(registries: Registries, guide: Path) -> None:
    publish(registries, "acme-tool", "2020-01-02")
    assert not names.read(guide).taken
    assert "https://registry.npmjs.org/acme-tool" not in registries.asked


def test_a_package_that_somebody_had_before_the_guide(registries: Registries, guide: Path) -> None:
    """Its first releases were removed, so nobody can tell whether it is the same people."""
    publish(registries, "acme-tool", SINCE)["0.9.0"] = f"{LONG_AGO}T12:00Z"
    assert not names.read(guide).taken


def test_a_package_with_a_very_long_answer(
    guide: Path, registries: Registries, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fetch(url: str, accept: str = "", method: str = "GET", most: int = 0) -> bytes | None:
        if most:
            raise pypi.TooLong
        return registries.fetch(url, accept, method)

    monkeypatch.setattr(npmnames, "_fetch", fetch)
    report = names.read(guide)
    assert (report.taken, report.unknown) == ([], [])


def test_the_name_of_what_npm_create_runs(registries: Registries, tmp_path: Path) -> None:
    publish(registries, "create-acme-app", SINCE)
    commit(tmp_path, BEFORE, README_md="Start with `npm create acme-app`.\n")
    [found] = names.read(tmp_path).taken
    assert (found.name, str(found.asked)) == ("create-acme-app", BEFORE)


def test_a_program_of_another_package_that_somebody_took(
    registries: Registries, tmp_path: Path
) -> None:
    publish(registries, "acme-tools", "2020-01-02", bin={"acme-run": "cli.js"})
    publish(registries, "acme-run", SINCE)
    wants = json.dumps({"devDependencies": {"acme-tools": "^1.0.0"}})
    commit(tmp_path, BEFORE, package_json=wants, AGENTS_md="Run `npx acme-run guide`.\n")
    [found] = names.read(tmp_path).taken
    assert "It is a program of acme-tools." in found.why
    assert "Write npx --package=acme-tools acme-run." in text(tmp_path)


def test_somebody_took_it_with_malware(guide: Path, listed: set[tuple[str, str]]) -> None:
    listed.add(("acme-tool", "npm"))
    assert names.read(guide).taken[0].records == (RECORD,)
    assert f"There is a record of malware with that name ({RECORD})." in text(guide)


# ------------------------------------------------------------------- npm took them away


def test_a_guide_that_asks_for_what_was_malware(
    registries: Registries,
    guide: Path,
    listed: set[tuple[str, str]],
    capsys: pytest.CaptureFixture[str],
) -> None:
    take_away(registries, "acme-tool", came=SINCE, gone=str(TODAY))
    listed.add(("acme-tool", "npm"))
    [found] = names.read(guide).pulled
    assert (found.name, found.where, found.versions) == (
        *("acme-tool", ("docs/start.md:3",)),
        ("110.0.0",),
    )
    assert [str(d) for d in (found.asked, found.came, found.gone)] == [BEFORE, SINCE, str(TODAY)]
    shown, today = text(guide), day(str(TODAY))
    assert "npm took these packages away, and your files still ask for them:" in shown
    assert (
        f"It is listed as malware ({RECORD}). Its first release was of {day(SINCE)}, and npm has "
        f"the name since {today}. Your files ask for it since {day(BEFORE)}: from {day(SINCE)} to "
        f"{today}, whoever did what they say got what somebody had put there." in shown
    )
    assert main(["names", str(guide), "--json"]) == 1
    [gone] = json.loads(capsys.readouterr().out)["removed_as_malware"]
    assert (gone["published"], gone["removed"], gone["asked_since"]) == (SINCE, str(TODAY), BEFORE)
    assert main(["names", str(guide), "--accept", "acme-tool"]) == 0


def test_a_guide_that_is_newer_than_the_malware(
    registries: Registries, tmp_path: Path, listed: set[tuple[str, str]]
) -> None:
    take_away(registries, "acme-tool", came="2024-01-02", gone="2024-01-05")
    listed.add(("acme-tool", "npm"))
    commit(tmp_path, BEFORE, docs__start_md=GUIDE)
    assert f"Your files ask for it since {day(BEFORE)}. npm keeps" in text(tmp_path)


def test_names_that_npm_keeps_for_another_reason(
    registries: Registries, tmp_path: Path, listed: set[tuple[str, str]]
) -> None:
    take_away(registries, "acme-tool", came=LONG_AGO, gone=BEFORE)
    take_away(registries, "fs", came=LONG_AGO, gone=BEFORE)
    listed.add(("fs", "npm"))  # it is part of Node.js
    commit(tmp_path, BEFORE, package_json="{}", docs__start_md="    npm install fs acme-tool\n")
    report = names.read(tmp_path)
    assert (report.pulled, report.kept, report.found) == ([], ["acme-tool", "fs"], False)
    assert "npm keeps these names, and what it installs is empty: acme-tool, fs." in text(tmp_path)


def test_a_program_of_a_dependency_whose_name_was_malware(
    registries: Registries, tmp_path: Path, listed: set[tuple[str, str]]
) -> None:
    publish(registries, "acme-tools", LONG_AGO, bin={"acme-run": "cli.js"})
    take_away(registries, "acme-run", came=BEFORE, gone=SINCE)
    listed.add(("acme-run", "npm"))
    wants = json.dumps({"devDependencies": {"acme-tools": "^1.0.0"}})
    commit(tmp_path, BEFORE, package_json=wants, AGENTS_md="Run `npx acme-run guide`.\n")
    report = names.read(tmp_path)
    assert (report.found, report.kept) == (False, [])


def test_a_package_with_the_version_that_npm_uses(registries: Registries, guide: Path) -> None:
    days = publish(registries, "acme-tool", SINCE, version="0.0.1-security")
    days["0.0.1-security"] = days.pop("1.0.0")
    registries.whole["acme-tool"]["versions"] = {"0.0.1-security": {}}
    assert [t.name for t in names.read(guide).taken] == ["acme-tool"]


def test_a_name_that_nobody_has_and_that_was_malware(
    registries: Registries, tmp_path: Path, listed: set[tuple[str, str]]
) -> None:
    listed |= {("acme-mcp", "npm"), ("acme-lib", "PyPI")}
    (tmp_path / "a.md").write_text("    npx acme-mcp\n    pip install acme-lib\n")
    shown = text(tmp_path)
    for on in ("npm", "PyPI"):
        assert (
            f"Nobody has that name on {on}. It was there once, and it is listed as malware "
            f"({RECORD})." in shown
        )


def test_osv_does_not_answer(
    registries: Registries,
    guide: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    def down(_: object) -> list[list[str]]:
        raise ScanError("it answered 503")

    monkeypatch.setattr(malware, "recorded", down)
    take_away(registries, "acme-tool", came=SINCE, gone=str(TODAY))
    assert main(["names", str(guide)]) == 2
    shown = " ".join(capsys.readouterr().out.split())
    assert "OSV.dev did not answer: whether there is a record of malware for acme-tool." in shown


# ------------------------------------------------------------------- examples of names


def test_somebody_took_the_name_of_an_example(
    registries: Registries, tmp_path: Path, listed: set[tuple[str, str]]
) -> None:
    said = "    npm install acme-config-example\n    npm install my-acme-plugin acme-core\n"
    commit(tmp_path, BEFORE, package_json="{}", docs__start_md=said)
    report = names.read(tmp_path)
    assert (report.found, report.says) == (False, [])  # nobody has them, and that is fine

    publish(registries, "acme-config-example", SINCE)
    take_away(registries, "my-acme-plugin", came=SINCE, gone=str(TODAY))
    listed.add(("my-acme-plugin", "npm"))
    report = names.read(tmp_path)
    assert [(t.name, t.where) for t in report.taken] == [
        ("acme-config-example", ("docs/start.md:1",))
    ]
    assert [(p.name, p.where) for p in report.pulled] == [("my-acme-plugin", ("docs/start.md:2",))]
    accepted = names.read(tmp_path, accept=["acme-config-example", "my-acme-plugin"])
    assert not accepted.found


def test_a_project_with_packages_of_a_scope(registries: Registries, tmp_path: Path) -> None:
    registries.packages["acme"] = ["@acme/tool", "@acme/core"]
    registries.packages["ada"] = ["@ada/other"]
    commit(
        tmp_path,
        BEFORE,
        package_json='{"name": "@ada/tool"}',  # the project does not publish it
        a__package_json='{"name": "@acme/tool"}',
        b__package_json='{"name": "@acme/core"}',
        c__package_json='{"name": "@aaa-inside/web", "private": true}',  # nobody has that scope
    )
    assert names.read(tmp_path).scopes == ["@acme"]
    assert "without the scope: depquiet names --scope @acme" in text(tmp_path)
