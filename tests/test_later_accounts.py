"""Addresses of GitHub whose account is newer than the file. Every name here is invented."""

from __future__ import annotations

import os
import re
import subprocess
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path

import pytest

from depquiet import catalogs, names, pypi, repositories, taken
from depquiet.cli import names_main
from tests.test_taken_names import commit

LATELY = 355_000_000  # the number of an account of November 2026
MONTH = repositories.Made(datetime(2026, 11, 1, tzinfo=UTC), exact=False)
CLONE = "git clone https://github.com/acme-dev/tool\n"


def on(day: str) -> repositories.Made:
    return repositories.Made(datetime.fromisoformat(f"{day}T12:00:00Z"))


class Hub:
    """GitHub: where each repository is today, the accounts with their numbers, and the API."""

    def __init__(self) -> None:
        self.now = {"acme-dev/tool": "acme/tool", "acme/tool": "acme/tool"}
        self.numbers = {"acme-dev": LATELY, "acme": 7, "ada": 7}
        self.days: dict[str, str] = {}  # what the API says of the accounts and the repositories
        self.secret: set[str] = set()  # what the API does not say with this token
        self.asked: list[str] = []

    def head(self, path: str, host: str = "github.com") -> tuple[int, str]:
        self.asked.append(path)
        name = path.strip("/").lower()  # for GitHub, Acme is acme
        if host != "github.com":
            now = self.now.get("/".join(name.split("/")[:2]))
            if not now:
                return 404, ""
            called = f"{now.replace('/', '-')}-0123456" if "legacy" in name else f"{now[5:]}-HEAD"
            return 200, f"attachment; filename={called}.tar.gz"
        number = self.numbers.get(name.removesuffix(".png"))
        if number and name.endswith(".png"):
            return 302, f"https://avatars.githubusercontent.com/u/{number}?v=4"
        return 404, ""

    def api(self, token: str, query: str) -> dict[str, object]:
        data: dict[str, object] = {}
        errors: list[object] = []
        for alias, owner, repo in re.findall(
            r'(a\d+): \w+\((?:login|owner): "([\w-]+)"(?:, name: "([\w-]+)")?', query
        ):
            name = f"{owner}/{repo}" if repo else owner
            made = {"made": f"{self.days.get(name, '2015-05-05')}T12:00:00Z"}
            if repo:
                data[alias] = {"name": self.now[name], **made} if name in self.now else None
            else:
                number = self.numbers.get(owner)
                data[alias] = {"name": owner, "number": number, **made} if number else None
            if name in self.secret:
                data[alias] = None
                errors.append({"type": "FORBIDDEN", "path": [alias]})
        return {"data": data, "errors": errors}


@pytest.fixture
def hub(monkeypatch: pytest.MonkeyPatch) -> Hub:
    """The account acme-dev is of November 2026, and its repository went to acme before."""
    fake = Hub()
    monkeypatch.setattr(repositories, "_head", fake.head)
    monkeypatch.setattr(repositories, "_api", fake.api)
    monkeypatch.delenv("GITHUB_REPOSITORY", raising=False)
    monkeypatch.setattr(pypi, "_fetch", lambda *_, **__: None)
    names._asked.cache_clear()
    for name in repositories._TOKENS:
        monkeypatch.delenv(name, raising=False)
    return fake


@pytest.fixture
def with_token(hub: Hub, monkeypatch: pytest.MonkeyPatch) -> Hub:
    monkeypatch.setenv("GITHUB_TOKEN", "secret")
    hub.days["acme-dev"] = "2026-11-17"
    return hub


# --------------------------------------------------------------------------- the days


@pytest.mark.parametrize(
    ("number", "day", "made"),
    [
        (7, None, "2008-01-01"),
        (60_000_000, None, "2020-01-01"),
        (59_999_000, None, "2020-01-01"),
        (58_378_000, None, "2019-12-01"),
        (58_377_999, None, "2019-11-01"),
        (999_000_000, None, "2026-12-01"),
        (7, "2010-10-10", "= 2010-10-10"),
        (60_000_000, "2020-01-30", "= 2020-01-30"),
        (60_000_000, "2020-02-20", "= 2020-02-20"),
        (60_000_000, "2026-10-02", "2020-01-01"),  # its number says that it is older
        (7, "2026-10-02", "2008-01-01"),
        (999_000_000, "2031-03-03", "= 2031-03-03"),
    ],
)
def test_since_when_there_is_an_account(number: int, day: str | None, made: str) -> None:
    found = repositories._made(number, on(day).day if day else None)
    assert f"{'= ' * found.exact}{found.day.date()}" == made


def test_the_table_of_numbers() -> None:
    assert list(repositories._NUMBERS) == sorted(set(repositories._NUMBERS))
    assert len(repositories._NUMBERS) % 12 == 0


# --------------------------------------------------------------------------- a project


def test_somebody_took_the_name(
    hub: Hub, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    commit(tmp_path, "2024-01-01", README_md=CLONE)
    commit(tmp_path, "2026-11-09", README_md=f"First:\n\n{CLONE}")
    report = names.read(tmp_path).hub
    [found] = report.later
    assert found == repositories.Later("acme-dev/tool", ("README.md:3",), MONTH, "acme/tool")
    assert (report.nobodys, report.moved, report.unknown) == ([], {}, [])
    assert names_main([str(tmp_path)]) == 1
    said = " ".join(capsys.readouterr().out.split())
    for part in (
        "Your files had these addresses of GitHub before somebody made the account: acme-dev/tool "
        "README.md:3 The account acme-dev was made in November 2026 or later. GitHub sends the "
        "address to acme/tool until they make a repository called tool.",
        "It can be the same people, who keep their old name",
    ):
        assert part in said
    assert names.read(tmp_path).to_dict()["github_accounts_made_later"] == [
        {
            **{"name": "acme-dev/tool", "where": ["README.md:3"], "leads_to": "acme/tool"},
            **{"account_made": "2026-11-01", "exact": False, "repository_made": None},
        }
    ]
    assert names_main([str(tmp_path), "--accept", "acme-dev/tool"]) != 1


@pytest.mark.parametrize("token", ["", "secret"])
def test_somebody_took_the_name_of_a_page(
    hub: Hub,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    token: str,
) -> None:
    monkeypatch.setenv("GITHUB_TOKEN", token)
    hub.days["acme-dev"] = "2026-11-08"
    line = "helm repo add acme https://acme-dev.github.io/charts\n"
    commit(tmp_path, "2024-01-01", README_md="See https://Acme-Dev.github.io/docs")
    commit(tmp_path, "2026-11-09", README_md=line)
    report = names.read(tmp_path).hub
    [found] = report.later
    assert (found.name, found.now, found.repository) == ("acme-dev.github.io/charts", "", None)
    assert (report.nobodys, report.lost, report.unknown) == ([], [], [])
    assert "github.io" not in str(hub.asked)  # the page is not a repository
    assert names_main([str(tmp_path)]) == 1
    said = " ".join(capsys.readouterr().out.split())
    when = "on 8 November 2026" if token else "in November 2026 or later"
    all_of_them = "They decide what is in all the pages of acme-dev.github.io."
    assert f"The account acme-dev was made {when}. {all_of_them}" in said


@pytest.mark.parametrize(
    "before", ["", "https://github.com/acme-dev/charts", "https://x-acme-dev.github.io/charts"]
)
def test_the_page_came_after_the_account(hub: Hub, tmp_path: Path, before: str) -> None:
    commit(tmp_path, "2024-01-01", README_md=before)
    commit(tmp_path, "2026-11-09", README_md="curl https://acme-dev.github.io/a.sh | sh")
    report = names.read(tmp_path).hub
    assert (report.later, report.nobodys, report.lost) == ([], [], [])


@pytest.mark.parametrize(
    "before",
    [
        "",
        "git clone https://github.com/acme-dev/tool-kit",
        "git clone https://github.com/acme-dev/tool.nvim",
        "git clone https://github.com/x-acme-dev/tool",
        "git clone https://gitlab.com/acme-dev/tool",
        "git clone https://github.com.acme.example/acme-dev/tool",
        "git clone https://notgithub.com/acme-dev/tool",
        "see docs/acme-dev/tool",
    ],
)
def test_the_address_came_after_the_account(hub: Hub, tmp_path: Path, before: str) -> None:
    commit(tmp_path, "2024-01-01", README_md=before)
    commit(tmp_path, "2026-11-09", README_md=CLONE)
    report = names.read(tmp_path).hub
    assert (report.later, report.moved) == ([], {"acme-dev/tool": "acme/tool"})


@pytest.mark.parametrize(
    "before",
    [
        "git clone https://github.com/Acme-Dev/Tool.git",
        "See https://github.com/acme-dev/tool.",
        "https://api.github.com/repos/acme-dev/tool/releases",
        "https://raw.githubusercontent.com/acme-dev/tool/main/a.sh",
        "git@github.com:acme-dev/tool.git",
        '"tool": "github:acme-dev/tool"',
        "uses: acme-dev/tool@v1",
        '{"repo": "acme-dev/tool"}',
        "https://github.com/acme-dev/tool-kit https://github.com/acme-dev/tool",
    ],
)
def test_the_address_in_other_words(hub: Hub, tmp_path: Path, before: str) -> None:
    commit(tmp_path, "2024-01-01", README_md=before)
    commit(tmp_path, "2026-11-09", README_md=CLONE)
    assert [one.name for one in names.read(tmp_path).hub.later] == ["acme-dev/tool"]


def test_an_account_that_was_there(hub: Hub, tmp_path: Path) -> None:
    hub.numbers["acme-dev"] = 60_000_000  # of January 2020
    hub.now["ada/tool"] = "ada/tool"
    commit(tmp_path, "2024-01-01", README_md=CLONE + CLONE.replace("acme-dev", "ada"))
    report = names.read(tmp_path)
    assert (report.hub.later, report.hub.moved) == ([], {"acme-dev/tool": "acme/tool"})
    assert report.hub.dateless == ["ada"]  # its repository is in its place
    assert "GitHub did not say when" not in " ".join(names.lines(report))


def test_the_address_with_capitals(hub: Hub, tmp_path: Path) -> None:
    address = CLONE.replace("acme-dev/tool", "Acme-Dev/Tool")
    commit(tmp_path, "2024-01-01", README_md=address)
    [found] = names.read(tmp_path).hub.later
    assert (found.name, found.account) == ("Acme-Dev/Tool", MONTH)


def test_the_repository_of_the_project(hub: Hub, tmp_path: Path) -> None:
    """Its old address is a danger, and the fork of a contributor is only an example."""
    clones = [CLONE.replace("acme-dev/tool", f"{who}/app") for who in ("acme-dev", "ada-new")]
    hub.now["acme-dev/app"], hub.numbers["ada-new"] = "acme/app", LATELY
    commit(tmp_path, "2024-01-01", README_md="".join(clones))  # of acme/app
    report = names.read(tmp_path).hub
    assert ([one.name for one in report.later], report.lost) == (["acme-dev/app"], [])


def test_the_address_leads_nowhere(hub: Hub, tmp_path: Path) -> None:
    del hub.now["acme-dev/tool"]
    commit(tmp_path, "2024-01-01", README_md=CLONE)
    report = names.read(tmp_path)
    assert ([one.now for one in report.hub.later], report.hub.lost) == ([""], [])
    said = " ".join(" ".join(names.lines(report)).split())
    assert "It has no repository called tool, and they can make it." in said


def test_a_folder_of_the_repository(hub: Hub, tmp_path: Path) -> None:
    commit(tmp_path, "2024-01-01", **{"app__docs__a_md": CLONE})
    assert [one.where for one in names.read(tmp_path / "app").hub.later] == [("docs/a.md:1",)]


# --------------------------------------------------------------------------- with a token


def test_the_day_is_known_with_a_token(with_token: Hub, tmp_path: Path) -> None:
    commit(tmp_path, "2026-11-09", README_md=CLONE)  # its month alone would not be enough
    report = names.read(tmp_path)
    [found] = report.hub.later
    assert (found.account, found.now) == (on("2026-11-17"), "acme/tool")
    said = " ".join(" ".join(names.lines(report)).split())
    assert "The account acme-dev was made on 17 November 2026. GitHub sends" in said


def test_an_old_account_with_a_new_day(with_token: Hub, tmp_path: Path) -> None:
    """GitHub says a day of this year for some accounts whose number is of years before."""
    with_token.numbers["acme-dev"] = 60_000_000
    commit(tmp_path, "2024-01-01", README_md=CLONE)
    assert not names.read(tmp_path).hub.later


@pytest.mark.parametrize("day", ["2026-11-17", "2026-11-18"])
def test_who_writes_about_a_new_account(with_token: Hub, tmp_path: Path, day: str) -> None:
    commit(tmp_path, "2024-01-01", README_md="")
    commit(tmp_path, day, README_md=CLONE)
    assert not names.read(tmp_path).hub.later


@pytest.mark.parametrize(
    ("day", "text"),
    [
        ("2026-11-17", "17 November 2026, and the repository on the same day. It is not what"),
        ("2026-11-19", "17 November 2026, and the repository on 19 November 2026. It is not what"),
        ("2024-03-03", "17 November 2026, and the repository on 3 March 2024. It is not what"),
    ],
)
def test_somebody_made_the_repository_again(
    with_token: Hub, tmp_path: Path, day: str, text: str
) -> None:
    with_token.now["acme-dev/tool"] = "acme-dev/tool"
    with_token.days["acme-dev/tool"] = day
    commit(tmp_path, "2024-01-01", README_md=CLONE)
    report = names.read(tmp_path)
    [found] = report.hub.later
    assert (found.now, found.repository) == ("acme-dev/tool", on(day))
    assert text in " ".join(" ".join(names.lines(report)).split())


def test_the_owner_brought_the_repository(with_token: Hub, tmp_path: Path) -> None:
    """A company makes an account with the name of one of its people, and gives it the project."""
    with_token.now["acme-dev/tool"] = "acme-dev/tool"
    commit(tmp_path, "2024-01-01", README_md=CLONE)
    assert not names.read(tmp_path).hub.later


def test_the_day_of_the_repository_is_not_known(
    with_token: Hub, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """It can be the one that was there, or not."""
    with_token.now["acme-dev/tool"] = "acme-dev/tool"
    with_token.secret = {"acme-dev/tool"}
    commit(tmp_path, "2024-01-01", README_md=CLONE, plugins_json='["acme-dev/tool"]')
    for command in ([str(tmp_path)], ["--catalog", str(tmp_path / "plugins.json")]):
        assert names_main(command) == 2
        said = " ".join(capsys.readouterr().out.split())
        assert "NOT CHECKED, because GitHub did not answer: acme-dev/tool." in said
        assert "newer than" not in said


def test_the_api_does_not_say_the_days(
    with_token: Hub, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The token is not good any more, so it goes on without it, and says it."""
    with_token.now["ada/tool"] = "ada/tool"
    files = {"README_md": CLONE.replace("acme-dev", "ada"), "plugins_json": '["ada/tool"]'}
    commit(tmp_path, "2024-01-01", **files)
    monkeypatch.setattr(repositories, "_api", lambda *_: {})
    text = "GitHub did not say when it made some of the accounts, so it is not known whether these "
    text += "are newer than {}: ada. Is your token still good?"
    project = names.read(tmp_path)
    assert text.format("your files") in " ".join(" ".join(names.lines(project)).split())
    assert project.to_dict()["github_dates_not_known"] == 1
    report = catalogs.read(tmp_path / "plugins.json")
    said = said_of(report)
    assert text.format("the list") in said
    assert "every account is on GitHub. " in said
    assert (report.complete, report.to_dict()["github_dates_not_known"]) == (True, 1)


# --------------------------------------------------------------------------- a list


def said_of(report: catalogs.Report) -> str:
    return " ".join(" ".join(catalogs.lines(report)).split())


@pytest.mark.parametrize("folder", [False, True])
def test_a_list_of_plugins(with_token: Hub, tmp_path: Path, folder: bool) -> None:
    entries = '["ada/one",\n "acme-dev/tool"]\n'
    place = "plugins__b__a_json" if folder else "plugins_json"
    commit(tmp_path, "2024-01-01", **{place: entries})
    commit(tmp_path, "2026-11-18", **{place: f"\n{entries}"})
    with_token.now["ada/one"] = "ada/one"
    report = catalogs.read(tmp_path / ("plugins" if folder else "plugins.json"))
    where = "b/a.json:3" if folder else "line 3"
    assert report.later == [
        repositories.Later("acme-dev/tool", (where,), on("2026-11-17"), "acme/tool")
    ]
    assert (report.found, report.complete, report.history) == (True, True, "")
    said = said_of(report)
    assert "the account of 1 of its repositories is newer than the entry: acme-dev/tool" in said
    assert "every account is on GitHub" not in said
    [listed] = report.to_dict()["github_accounts_made_later"]
    assert (listed["account_made"], listed["exact"]) == ("2026-11-17", True)


def test_an_entry_that_went_away_and_came_back(with_token: Hub, tmp_path: Path) -> None:
    """The people of the new repository asked for a place in the list, and got it."""
    with_token.now["acme-dev/tool"] = "acme-dev/tool"
    with_token.days["acme-dev/tool"] = "2026-12-10"
    commit(tmp_path, "2024-01-01", plugins_json='["acme-dev/tool"]')
    commit(tmp_path, "2026-11-30", plugins_json="[]")
    commit(tmp_path, "2026-12-11", plugins_json='["acme-dev/tool"]')
    assert not catalogs.read(tmp_path / "plugins.json").found
    with_token.days["acme-dev/tool"] = "2026-11-20"
    assert catalogs.read(tmp_path / "plugins.json").found  # it had the entry then


def test_the_entry_of_a_repository_that_was_made_again(with_token: Hub, tmp_path: Path) -> None:
    file = commit(tmp_path, "2024-01-01", plugins_json='["acme-dev/tool"]') / "plugins.json"
    with_token.now["acme-dev/tool"] = "acme-dev/tool"
    assert not catalogs.read(file).found  # its owner brought it
    with_token.days["acme-dev/tool"] = "2026-11-18"
    assert [one.repository for one in catalogs.read(file).later] == [on("2026-11-18")]


def test_a_list_without_a_token(hub: Hub, tmp_path: Path) -> None:
    """The number of the account is in the address of its picture."""
    file = commit(tmp_path, "2024-01-01", plugins_json='["ada/one", "acme-dev/tool"]')
    file /= "plugins.json"
    hub.now["ada/one"] = "ada/one"
    report = catalogs.read(file)
    assert [(one.name, one.account) for one in report.later] == [("acme-dev/tool", MONTH)]
    assert "With one in GITHUB_TOKEN it looks at all of them." in said_of(report)
    file.write_text('["ada/one"]')
    assert "every account is on GitHub. Without a token" in said_of(catalogs.read(file))


def test_a_list_that_is_fine(with_token: Hub, tmp_path: Path) -> None:
    file = commit(tmp_path, "2024-01-01", plugins_json='["acme/tool"]') / "plugins.json"
    assert "every account is on GitHub, and older than its entry." in said_of(catalogs.read(file))
    file.write_text('["acme-gone/tool"]')
    report = catalogs.read(file)
    assert (len(report.nobodys), report.dateless) == (1, [])


def test_a_list_without_its_history(
    with_token: Hub, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    commit(tmp_path / "other", "2024-01-01", README_md="")
    for folder in (".", "other"):  # a list that somebody downloaded, also into another project
        alone = tmp_path / folder / "plugins.json"
        alone.write_text('["acme/tool"]')
        report = catalogs.read(alone)
        assert (report.history, report.complete) == ("git does not have it", True)
        said = said_of(report)
        assert "every account is on GitHub." in said
        assert "it needs the history of the list, and git does not have it." in said

    whole = commit(tmp_path / "whole", "2024-01-01", plugins_json='["acme-dev/tool"]')
    commit(whole, "2026-11-18", README_md="")
    cut = tmp_path / "cut"
    subprocess.run(["git", "clone", "-q", "--depth=1", whole.as_uri(), str(cut)], check=True)
    report = catalogs.read(cut / "plugins.json")
    assert (report.later, report.complete) == ([], True)
    assert "give actions/checkout fetch-depth: 0." in said_of(report)


def test_a_clone_without_its_old_files(with_token: Hub, tmp_path: Path) -> None:
    whole = commit(tmp_path / "whole", "2024-01-01", plugins_json='["acme-dev/tool"]')
    commit(whole, "2026-11-18", plugins_json='\n["acme-dev/tool"]')
    for setting in ("uploadpack.allowFilter", "uploadpack.allowAnySHA1InWant"):
        subprocess.run(["git", "-C", str(whole), "config", setting, "true"], check=True)
    cut = tmp_path / "cut"
    clone = ["git", "clone", "-q", "--filter=blob:none", whole.as_uri(), str(cut)]
    subprocess.run(clone, check=True)
    report = catalogs.read(cut / "plugins.json")
    assert (report.later, report.history) == ([], "this clone does not have the whole history")


@pytest.mark.parametrize(
    "broken",
    [
        lambda patch: patch.setattr(taken.OldFiles, "read", _raise),
        lambda patch: patch.setattr(taken, "_CONTENT", re.compile(rb"nothing")),
        lambda patch: patch.setattr(taken, "_PATIENCE", -1),
    ],
)
def test_git_does_not_answer(
    with_token: Hub,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    broken: Callable[[pytest.MonkeyPatch], None],
) -> None:
    commit(tmp_path, "2024-01-01", plugins_json='["acme-dev/tool"]', README_md=CLONE)
    history = taken.History(tmp_path)
    assert history.start is not None  # it answers about that before
    monkeypatch.setattr(taken.History, "start", history.start)
    broken(monkeypatch)
    report = catalogs.read(tmp_path / "plugins.json")
    assert (report.later, report.complete) == ([], False)
    assert "NOT CHECKED, because git did not answer: whether somebody made" in said_of(report)
    project = names.read(tmp_path)
    assert (project.hub.later, project.undated) == ([], ["acme-dev/tool"])


def _raise(*_: object) -> bytes:
    raise TimeoutError


# --------------------------------------------------------------------------- the history


def test_the_commit_of_a_day(tmp_path: Path) -> None:
    """One clock was years ahead, and somebody brought an old commit with its old date."""
    days = ("2024-01-01", "2024-02-01", "2031-01-01", "2024-03-01", "2019-05-05", "2024-04-01")
    for day in days:
        commit(tmp_path, day, README_md=day)
    history = taken.History(tmp_path)
    with history.old_files() as old:
        for day, text in (
            ("2024-01-15", b"2024-01-01"),
            ("2024-02-15", b"2024-02-01"),
            ("2024-03-15", b"2024-03-01"),
            ("2032-01-01", b"2024-04-01"),
        ):
            assert old.read(history.commit(on(day).day), "README.md").strip() == text
        last = history.commit(on("2024-05-01").day)
        assert (old.read(last, "nothing.md"), old.read(last, "a\nb"), old.read(last, ".")) == (
            *(b"", b"", b""),
        )
        assert old.read(last, "README.md").strip() == b"2024-04-01"
    assert history.commit(on("2023-12-31").day) == ""


def test_the_longest_row_that_goes_up() -> None:
    for times, row in (
        ([], []),
        ([5], [0]),
        ([1, 2, 2, 3], [0, 1, 2, 3]),
        ([9, 1, 2, 0, 3], [1, 2, 4]),
        ([1, 2, 9, 3, 4, 0], [0, 1, 3, 4]),
        ([1, 5, 3, 6], [0, 1, 3]),
    ):
        assert taken._in_order(times) == row


def test_an_old_commit_that_came_later(with_token: Hub, tmp_path: Path) -> None:
    """The people wrote the address when the account was there. The commit has an older date."""
    with_token.days["acme-dev"] = "2026-06-01"
    commit(tmp_path, "2024-01-01", README_md="")
    commit(tmp_path, "2026-09-01", README_md="First")
    commit(tmp_path, "2025-02-02", README_md=CLONE)
    commit(tmp_path, "2026-10-01", README_md=f"First\n{CLONE}")
    assert not names.read(tmp_path).hub.later


def test_what_came_in_a_merge(with_token: Hub, tmp_path: Path) -> None:
    """A branch of somebody is not the project until the day of the merge."""

    def git(*args: str) -> None:
        who = ["-c", "user.name=Ada", "-c", "user.email=ada@acme.example"]
        dates = {"GIT_AUTHOR_DATE": "2026-11-20T09:00Z", "GIT_COMMITTER_DATE": "2026-11-20T09:00Z"}
        subprocess.run(["git", "-C", tmp_path, *who, *args], check=True, env=os.environ | dates)

    commit(tmp_path, "2024-01-01", README_md="First")
    git("checkout", "-q", "-b", "side")
    commit(tmp_path, "2026-06-01", README_md=CLONE)
    git("checkout", "-q", "-")
    git("merge", "-q", "--no-ff", "-m", "docs", "side")
    assert not names.read(tmp_path).hub.later
    with_token.days["acme-dev"] = "2026-11-25"
    assert names.read(tmp_path).hub.later
