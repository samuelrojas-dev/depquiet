"""Names that a project asked for before anybody had them on PyPI, on an invented PyPI."""

from __future__ import annotations

import json
import os
import subprocess
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from depquiet import names, taken
from depquiet.cli import main
from tests.test_names import Index, at_github, index, text, write

__all__ = ["index"]

TODAY = datetime.now(UTC).date()
LONG_AGO, BEFORE, SINCE = (str(TODAY - timedelta(days=days)) for days in (300, 200, 20))


def day(when: str) -> str:
    found = datetime.fromisoformat(when)
    return f"{found.day} {found:%B %Y}"


def commit(root: Path, when: str, **files: str) -> Path:
    """Write some files and commit them on that day."""
    write(root, **files)
    if not (root / ".git").exists():
        at_github(root)
    env = {
        **os.environ,
        "GIT_AUTHOR_DATE": f"{when}T09:00Z",
        "GIT_COMMITTER_DATE": f"{when}T09:00Z",
    }
    who = ["-c", "user.name=Ada", "-c", "user.email=ada@acme.example", "-c", "commit.gpgsign=false"]
    subprocess.run(["git", "-C", str(root), "add", "-A"], check=True)
    message = ["commit", "-q", "--allow-empty", "-m", "docs"]
    subprocess.run(["git", "-C", str(root), *who, *message], check=True, env=env)
    return root


APP = '[project]\nname = "acme-app"\ndescription = "Bills for the whole of Acme"\n'
APP += 'authors = [{name = "Ada", email = "ada@acme.example"}]\n'
GUIDE = "First:\n\n    pip install acme-tool\n"


@pytest.fixture
def guide(index: Index, tmp_path: Path) -> Path:
    """A guide that asks for acme-tool since long before somebody took the name."""
    index.add("acme-app", page="https://github.com/acme/app", day=LONG_AGO)
    index.add("acme-tool", who="acme-bot", day=SINCE, page="")
    index.add("acme-core", day=LONG_AGO)
    commit(tmp_path, LONG_AGO, pyproject=APP + 'dependencies = ["acme-core"]\n')
    return commit(tmp_path, BEFORE, docs__start_md=GUIDE)


def test_somebody_took_the_name_after_the_guide(
    guide: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    commit(guide, str(TODAY), docs__start_md=GUIDE.replace("First", "Before you start"))
    [found] = names.read(guide).taken
    assert (found.name, found.where) == ("acme-tool", ("docs/start.md:3",))
    assert (str(found.asked), str(found.first)) == (BEFORE, SINCE)
    assert (found.accounts, found.page, found.makes) == (("acme-bot",), "", False)
    shown = text(guide)
    assert "Your files had these names before PyPI did, and somebody has them there now:" in shown
    assert f"Your files ask for it since {day(BEFORE)}. Its first release" in shown
    assert f"on PyPI is of {day(SINCE)}, and it belongs to acme-bot. It has no link to" in shown

    assert main(["names", str(guide), "--json"]) == 1
    listed = json.loads(capsys.readouterr().out)
    assert listed["taken_by_somebody"] == [
        {
            **{"name": "acme-tool", "where": ["docs/start.md:3"], "asked_since": BEFORE},
            **{"on_pypi_since": SINCE, "accounts": ["acme-bot"], "page": "", "made_here": False},
            **{"almost_empty": False, "why": "", "malware_records": []},
        }
    ]
    assert listed["same_account"] == []
    assert (listed["history_is_cut"], listed["history_not_read"]) == (False, [])
    assert main(["names", str(guide), "--accept", "Acme_Tool"]) == 0


@pytest.mark.parametrize(
    "held",
    [
        {"who": "acme-inc acme-bot"},  # who has acme-app has it too
        {"organization": "Acme"},
        {"page": "https://github.com/Acme/tool"},  # another repository of the same owner
        {"author": "Bob, Ada <x@acme.example>"},
        {"author_email": '"A." <ada@acme.example>'},
        {"summary": "Bills for the whole of Acme"},
        {"day": str(TODAY - timedelta(days=400))},
        {
            "day": str(datetime.fromisoformat(BEFORE).date() + timedelta(days=1))
        },  # published at once
    ],
)
def test_a_name_that_is_fine(index: Index, guide: Path, held: dict[str, Any]) -> None:
    index.packages.pop("acme-tool")
    index.add("acme-tool", **{"who": "acme-bot", "day": SINCE, "page": "", **held})
    for key in {"author", "author_email", "summary"} & set(held):
        index.packages["acme-tool"]["info"][key] = held[key]
    assert not names.read(guide).taken


def test_a_guide_whose_commit_has_an_old_date(index: Index, guide: Path) -> None:
    """Somebody brought an old commit, and it kept its date. The package was there before."""
    index.packages.pop("acme-tool")
    index.add("acme-tool", who="acme-bot", day=BEFORE, page="")
    index.add("acme-kit", who="acme-bot", day=SINCE, page="")
    commit(guide, str(TODAY - timedelta(days=10)), docs__a_md="")
    commit(guide, str(TODAY - timedelta(days=250)), docs__b_md="pip install acme-kit")
    assert not names.read(guide).taken  # nobody knows when that commit came
    commit(guide, str(TODAY - timedelta(days=5)), docs__a_md="First")
    assert not names.read(guide).taken
    index.packages["acme-kit"]["releases"].clear()
    index.add("acme-kit", who="acme-bot", day=str(TODAY - timedelta(days=2)), page="")
    [found] = names.read(guide).taken
    assert (found.name, found.asked) == ("acme-kit", TODAY - timedelta(days=5))


YEARS_AGO, LAST_YEAR = (str(TODAY - timedelta(days=days)) for days in (1200, 500))
WHEELS = "acme-fonts\nacme-print\nacme-speech\n"


@pytest.fixture
def wheels(index: Index, tmp_path: Path) -> Path:
    """Three names that are on a server of Acme, and that acme-bot took on PyPI last year."""
    index.add("acme-app", page="https://github.com/acme/app", day=YEARS_AGO)
    index.hold("acme-fonts", day=LAST_YEAR, page="")
    index.hold("acme-print", day=LAST_YEAR, page="")
    index.hold("acme-speech", day=str(TODAY - timedelta(days=498)), page="")
    commit(tmp_path, YEARS_AGO, pyproject=APP)
    later = str(TODAY - timedelta(days=1100))
    return commit(tmp_path, later, requirements=WHEELS)


def test_one_account_took_several_names_more_than_a_year_ago(
    wheels: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    report = names.read(wheels)
    assert not report.bare  # each name is only in one part of the report
    assert [(t.name, t.hollow) for t in report.taken] == [(n, True) for n in WHEELS.split()]
    shown = " ".join(text(wheels).split())
    asked, first = day(str(TODAY - timedelta(days=1100))), day(LAST_YEAR)
    assert f"since {asked}. Its first release on PyPI is of {first}, and it belongs to" in shown
    assert "It has no link to you. There is almost nothing inside." in shown
    last = day(str(TODAY - timedelta(days=498)))
    assert (
        "3 of these names belong to one account on PyPI, acme-bot: acme-fonts, acme-print, "
        f"acme-speech. It published them from {first} to {last}. Look at that account first."
    ) in shown

    assert main(["names", str(wheels), "--json"]) == 1
    listed = json.loads(capsys.readouterr().out)
    assert listed["same_account"] == [
        {
            **{"account": "acme-bot", "on": "PyPI", "names": WHEELS.split()},
            **{"first_day": LAST_YEAR, "last_day": str(TODAY - timedelta(days=498))},
        }
    ]
    assert [one["almost_empty"] for one in listed["taken_by_somebody"]] == [True] * 3


def test_two_names_of_one_account_can_be_a_coincidence(index: Index, wheels: Path) -> None:
    index.hold("acme-speech", who="acme-other", day=LAST_YEAR, page="")
    report = names.read(wheels)
    assert (len(report.taken), report.holders) == (3, [])


def test_a_package_of_last_year_with_something_inside(index: Index, wheels: Path) -> None:
    index.hold("acme-speech", code="x = 1\n" * 40, day=LAST_YEAR, page="")
    report = names.read(wheels)
    assert [t.name for t in report.taken] == ["acme-fonts", "acme-print"]


def test_a_package_of_last_year_that_only_brings_others(index: Index, wheels: Path) -> None:
    index.hold("acme-print", brings="zorbly>=2", day=LAST_YEAR, page="")
    index.hold("acme-speech", brings="speech-kit", day=LAST_YEAR, page="")  # another name of it
    report = names.read(wheels)
    assert [(t.name, t.hollow) for t in report.taken] == [
        ("acme-fonts", True),
        ("acme-print", True),
    ]
    assert not report.bare


def test_a_package_of_last_year_that_brings_the_one_of_the_project(
    index: Index, wheels: Path
) -> None:
    index.add("quimbo", day=YEARS_AGO)
    index.hold("acme-print", brings="quimbo", day=LAST_YEAR, page="")
    commit(wheels, str(TODAY), quimbo__pyproject_toml=APP.replace("acme-app", "quimbo"))
    assert [t.name for t in names.read(wheels).taken] == ["acme-fonts", "acme-speech"]


def test_a_package_that_brings_others_says_little_alone(index: Index, tmp_path: Path) -> None:
    index.hold("acme-print", brings="zorbly", day=LAST_YEAR)
    commit(tmp_path, str(TODAY), a_md="pip install acme-print\n")
    report = names.read(tmp_path)
    assert (report.taken, report.bare) == ([], [])


def test_a_package_that_comes_out_every_night(index: Index, guide: Path) -> None:
    for number in range(100):  # and the ones of last year are not there any more
        index.add("acme-tool", f"2.{number}", who="acme-bot", day=SINCE, page="")
    assert not names.read(guide).taken


def test_an_author_with_the_name_of_something_else(index: Index, guide: Path) -> None:
    index.packages["acme-tool"]["info"]["author"] = "Acme"  # "acme-app" is not that name
    assert [t.name for t in names.read(guide).taken] == ["acme-tool"]


def test_the_guide_was_moved_when_somebody_had_the_name(index: Index, guide: Path) -> None:
    (guide / "docs" / "start.md").rename(guide / "guide.md")
    commit(guide, str(TODAY))
    [found] = names.read(guide).taken
    assert (found.where, str(found.asked)) == (("guide.md:3",), BEFORE)


def test_the_name_came_to_the_guide_when_somebody_had_it(index: Index, tmp_path: Path) -> None:
    index.add("acme-tool", day=SINCE)
    commit(tmp_path, LONG_AGO, a_md="acme-tool is what we want to make.\n")
    commit(tmp_path, str(TODAY), a_md="acme-tool is here: `pip install acme-tool`.\n")
    assert not names.read(tmp_path).taken


def test_a_package_that_the_project_makes(index: Index, tmp_path: Path) -> None:
    index.add("acme-app", who="acme-bot", day=SINCE, page="https://acme-app.example")
    commit(tmp_path, BEFORE, pyproject=APP, README_md="pip install acme_app\n")
    [found] = names.read(tmp_path).taken
    assert (found.name, found.page, found.makes) == ("acme-app", "https://acme-app.example", True)
    shown = text(tmp_path)
    assert "It says that it comes from https://acme-app.example. Your project makes" in shown


@pytest.mark.parametrize(
    "files",
    [
        {"requirements": "acme-core\nacme.tool>=1\n"},
        {"pyproject": APP + 'dependencies = [\n  "acme_tool>=1",\n]\n'},
        {"README_md": "Run `uvx acme-tool` first.\n"},
        {"_mcp_json": '{"mcpServers": {"a": {\n"command": "uvx",\n"args": ["acme-tool"]\n}}}'},
    ],
)
def test_every_file_that_asks_for_a_package(
    index: Index, tmp_path: Path, files: dict[str, str]
) -> None:
    index.add("acme-core", day=LONG_AGO)
    index.add("acme-tool", day=SINCE)
    if "_mcp_json" in files:
        files = {"docs__mcp_json": files["_mcp_json"]}
    commit(tmp_path, BEFORE, **files)
    assert [(t.name, str(t.asked)) for t in names.read(tmp_path).taken] == [("acme-tool", BEFORE)]


def test_an_almost_empty_package_is_only_in_one_list(index: Index, tmp_path: Path) -> None:
    index.hold("acme-tool", day=SINCE)
    commit(tmp_path, BEFORE, a_md="pip install acme-tool\n")
    report = names.read(tmp_path)
    assert ([t.name for t in report.taken], report.bare) == (["acme-tool"], [])


def test_a_clone_without_its_history(index: Index, guide: Path, tmp_path: Path) -> None:
    commit(guide, str(TODAY), b_md="More.\n")
    cut = tmp_path.with_name(f"{tmp_path.name}-cut")
    subprocess.run(["git", "clone", "-q", "--depth=1", guide.as_uri(), str(cut)], check=True)
    report = names.read(cut)
    assert (report.taken, report.short) == ([], True)
    assert "This clone does not have the whole history" in text(cut)


def test_git_that_does_not_answer(
    index: Index,
    guide: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    ask = taken.History._git
    monkeypatch.setattr(
        taken.History, "_git", lambda git, *args: None if "-G" in args else ask(git, *args)
    )
    assert main(["names", str(guide)]) == 2
    shown = " ".join(capsys.readouterr().out.split())
    assert (
        "NOT CHECKED, because git did not answer: since when your files ask for acme-tool." in shown
    )


def test_a_folder_that_is_not_a_repository(index: Index, tmp_path: Path) -> None:
    index.add("acme-tool", day=SINCE)
    write(tmp_path, requirements="acme-tool\n")
    report = names.read(tmp_path)
    assert (report.taken, report.short, report.complete) == ([], False, True)
