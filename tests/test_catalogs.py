"""Lists of repositories with an account that nobody has. Every name here is invented."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from depquiet import catalogs, pypi, repositories
from depquiet.cli import names_main
from depquiet.scanners import ScanError


class Hub:
    def __init__(self) -> None:
        self.there = {"acme", "ada"}
        self.moved = {"acme-dev/tool": "acme/tool"}
        self.down: set[str] = set()
        self.failure: Exception = pypi.Unanswered("it answered 503")
        self.asked: list[str] = []  # the pages
        self.files: dict[str, str] = {}  # the downloads: a repository and where it is today
        self.numbers: dict[str, int] = {}  # of the accounts that are not old

    def head(self, path: str, host: str = "github.com") -> tuple[int, str]:
        name = path.strip("/").lower()  # for GitHub, Acme is acme
        if host != "github.com":
            now = self.files.get(name.removesuffix("/legacy.tar.gz/head"))
            return (200, f"attachment; filename={now}-0123456.tar.gz") if now else (404, "")
        self.asked.append(name := name.removesuffix(".png"))
        if name in self.down or "*" in self.down:
            raise self.failure
        if name in self.moved:
            return 301, f"https://github.com/{self.moved[name]}"
        if path.endswith(".png") and name in self.there:
            return 302, f"https://avatars.githubusercontent.com/u/{self.numbers.get(name, 7)}?v=4"
        return (200 if name in self.moved.values() else 404), ""


@pytest.fixture
def hub(monkeypatch: pytest.MonkeyPatch) -> Hub:
    fake = Hub()
    monkeypatch.setattr(repositories, "_head", fake.head)
    for name in repositories._TOKENS:
        monkeypatch.delenv(name, raising=False)
    return fake


@pytest.mark.parametrize(
    ("text", "is_json"),
    [
        ('{"files": ["https://github.com/acme-dev/tool"]}', True),
        ('{"url": "https://github.com/acme-dev/tool.git", "name": "x"}', True),
        ('{"UrlDownload": "https://github.com/acme-dev/tool/releases/download/v1/a.zip"}', True),
        ('{"manifest": "https://raw.githubusercontent.com/acme-dev/tool/main/a.json"}', True),
        ("https://www.github.com/acme-dev/tool", False),
        ("www.github.com/acme-dev/tool", False),
        ('{"picture": "https://raw.githubusercontent.com/wiki/acme-dev/tool/a.png"}', True),
        ('{"id": "tool", "repo": "acme-dev/tool", "branch": "a/b"}', True),
        ('[\n  "acme-dev/tool",\n  "https://example.com/a/b"\n]', True),
        ('["acme-dev/tool"]', True),
        ("https://github.com/acme-dev/tool.git|Contributed|Tool\n", False),
        ("repository = https://github.com/acme-dev/tool.git\n", False),
        ("[submodule]\n\turl = git@github.com:acme-dev/tool.git\n", False),
        ("| [Tool](https://github.com/acme-dev/tool) | https://github.com/sponsors/ada |", False),
        ("[Tool](https://github.com/acme-dev/tool), [news](https://github.com/c/tools)", False),
        ("github.com/acme-dev/tool", False),
    ],
)
def test_the_repositories_of_a_list(text: str, is_json: bool) -> None:
    assert [name for name, _ in catalogs.listed(text, is_json)] == ["acme-dev/tool"]


@pytest.mark.parametrize(
    ("text", "is_json"),
    [
        ('"main": "dist/index.js"', True),
        ('"repo": "acme-dev/tool"', False),
        ('{"tags": ["acme-dev/tool"]}', True),
        ('["acme-dev/tool", 3]', True),
        ('["acme-dev/tool"', True),
        ("https://github.com/your-username/tool", False),
        ("https://github.com/user-attachments/assets", False),
        ("https://notgithub.com/acme-dev/tool", False),
        ("https://docs.github.com/acme-dev/tool", False),
        ("https://github.com/acme-dev", False),
    ],
)
def test_what_is_not_a_repository(text: str, is_json: bool) -> None:
    assert list(catalogs.listed(text, is_json)) == []


def test_the_lines(tmp_path: Path) -> None:
    text = '[\n {"repo": "ada/one"},\n {"url": "https://github.com/acme/two"},\n\n {"repo": "a/b"}]'
    assert list(catalogs.listed(text, is_json=True)) == [
        ("ada/one", 2),
        ("acme/two", 3),
        ("a/b", 5),
    ]


def test_it_asks_about_accounts(hub: Hub, tmp_path: Path) -> None:
    file = tmp_path / "plugins.json"
    names = ["acme/a", "acme/b", "Acme/c", "acme-dev/tool", "acme-gone/x", "ada/y"]
    file.write_text(json.dumps(names, indent=1))
    report = catalogs.read(file)
    assert (report.repositories, report.accounts) == (6, 4)
    assert report.nobodys == [
        repositories.Nobodys("acme-dev/tool", ("line 5",), "acme/tool"),
        repositories.Nobodys("acme-gone/x", ("line 6",), ""),
    ]
    # Each account once, and the repositories only of the two that are not there.
    assert sorted(hub.asked) == [
        *("acme", "acme-dev", "acme-dev/tool", "acme-gone", "acme-gone/x", "acme/tool", "ada"),
    ]


def test_an_account_with_a_repository_in_its_place(hub: Hub, tmp_path: Path) -> None:
    """No page is asked about it: they stop answering after some tens of questions."""
    file = tmp_path / "plugins.json"
    file.write_text('["ada/gone", "ada/old", "Ada/Tool", "acme-dev/tool", "acme/a-b"]')
    hub.files = {
        "ada/old": "acme-old",
        "ada/tool": "ada-tool",
        "acme-dev/tool": "acme-tool",
        "acme/a-b": "acme-a-b",
    }
    report = catalogs.read(file)
    assert [n.name for n in report.nobodys] == ["acme-dev/tool"]
    assert sorted(hub.asked) == ["acme-dev", "acme-dev/tool", "acme/tool"]
    # Three of its repositories went away: then the page says it.
    file.write_text('["ada/a", "ada/b", "ada/c", "ada/tool"]')
    hub.asked = []
    assert not catalogs.read(file).found
    assert hub.asked == ["ada"]


def test_a_big_list(
    hub: Hub, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """With a token, few questions to the API. Without it, it does not wait for each account."""
    file = tmp_path / "plugins.json"
    names = [*(f"acme-{i}/tool" for i in range(1200)), "acme-dev/tool"]
    file.write_text(json.dumps(names, indent=1))
    told: list[str] = []
    hub.down, hub.failure = {"*"}, repositories.TooMany("it answered 429")
    report = catalogs.read(file, tell=told.append)
    assert (len(report.unknown), len(hub.asked) < 10) == (1201, True)
    assert told == ["Asking GitHub about 1201 accounts", "500 of 1201", "1000 of 1201"]
    said = " ".join(" ".join(catalogs.lines(report)).split())
    assert "NOT CHECKED" in said
    assert "GitHub answers only some questions of each connection. With a token of yours" in said

    asked: list[str] = []

    def api(token: str, query: str) -> dict[str, object]:
        asked.append(token)
        alias = re.compile(r'(a\d+): \w+\((?:login|owner): "([\w-]+)"(, name)?')
        return {
            "data": {
                a: None if (owner == "acme-dev") != bool(repo) else {"name": "acme/tool"}
                for a, owner, repo in alias.findall(query)
            }
        }

    monkeypatch.setattr(repositories, "_api", api)
    monkeypatch.setenv("GITHUB_TOKEN", "secret")
    hub.asked, told[:] = [], []
    report = catalogs.read(file, tell=told.append)
    assert report.nobodys == [
        repositories.Nobodys("acme-dev/tool", ("line 1202",), "acme/tool"),
    ]
    assert (report.unknown, report.asked_too_much, hub.asked) == ([], False, [])
    assert asked == ["secret"] * 8  # 200 accounts in each one, and then where the lost one is
    assert told[0] == "Asking GitHub about 1201 accounts, with your token"
    assert "secret" not in json.dumps(report.to_dict()) + " ".join(catalogs.lines(report))


def test_a_folder(hub: Hub, tmp_path: Path) -> None:
    for place, name in (("a/one.toml", "acme/a"), ("two", "acme-dev/tool"), (".git/x", "ada-x/y")):
        (tmp_path / place).parent.mkdir(exist_ok=True)
        (tmp_path / place).write_text(f"\nrepository = https://github.com/{name}.git\n")
    report = catalogs.read(tmp_path)
    assert report.repositories == 2
    assert [(n.name, n.where) for n in report.nobodys] == [("acme-dev/tool", ("two:2",))]


@pytest.mark.parametrize("name", ["plugins", "plugins.json", "plugins.jsonc"])
def test_a_list_whose_file_has_no_ending(hub: Hub, tmp_path: Path, name: str) -> None:
    file = tmp_path / name
    file.write_text('\n[\n  "acme/tool",\n  "acme-dev/tool"\n]\n')
    assert [n.name for n in catalogs.read(file).nobodys] == ["acme-dev/tool"]


def test_a_text_that_begins_like_json(hub: Hub, tmp_path: Path) -> None:
    file = tmp_path / "list.md"
    file.write_text('[{"repo": "acme-dev/tool"}]\n\nhttps://github.com/acme/tool\n')
    assert (catalogs.read(file).repositories, catalogs.read(file).found) == (1, False)


def test_what_is_accepted(hub: Hub, tmp_path: Path) -> None:
    file = tmp_path / "list.txt"
    file.write_text("https://github.com/acme/a\nhttps://github.com/acme-dev/tool\n")
    report = catalogs.read(file, accept=["Acme-dev/Tool"])
    assert (report.found, report.repositories) == (False, 1)


def test_github_does_not_answer(hub: Hub, tmp_path: Path) -> None:
    file = tmp_path / "list.txt"
    file.write_text("".join(f"https://github.com/{x}/a\n" for x in ("acme", "ada", "acme-gone")))
    hub.down = {"ada"}
    report = catalogs.read(file)
    assert (report.unknown, report.complete, len(report.nobodys)) == (["ada"], False, 1)
    assert not report.asked_too_much


def test_no_answer_about_where_it_leads(hub: Hub, tmp_path: Path) -> None:
    file = tmp_path / "list.txt"
    file.write_text("https://github.com/acme/a\nhttps://github.com/acme-dev/tool\n")
    hub.down = {"acme-dev/tool"}
    report = catalogs.read(file)
    assert [(n.name, n.now) for n in report.nobodys] == [("acme-dev/tool", None)]
    assert "GitHub did not say where it leads" in " ".join(catalogs.lines(report))


def test_the_command(hub: Hub, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    file = tmp_path / "plugins.json"
    file.write_text('["acme/a", "acme-dev/tool", "acme-gone/x"]')
    assert names_main(["--catalog", str(file)]) == 1
    said = " ".join(capsys.readouterr().out.split())
    for part in (
        "the account of 2 of its repositories is not on GitHub: acme-dev/tool line 1",
        "GitHub sends it to acme/tool today.",
        "acme-gone/x line 1 There is no such repository either.",
        "3 repositories, and asked GitHub about 3 accounts.",
    ):
        assert part in said
    assert names_main(["--catalog", str(file), "--json"]) == 1
    found = json.loads(capsys.readouterr().out)
    assert found["github_accounts_not_there"][0] == {
        "name": "acme-dev/tool",
        "where": ["line 1"],
        "leads_to": "acme/tool",
    }
    file.write_text('["acme/a"]')
    assert names_main(["--catalog", str(file)]) == 0
    said = " ".join(capsys.readouterr().out.split())
    assert "every account is on GitHub" in said
    assert "1 repository, and asked GitHub about 1 account." in said
    hub.down = {"acme"}
    assert names_main(["--catalog", str(file)]) == 2
    assert "NOT CHECKED" in capsys.readouterr().out


@pytest.mark.parametrize("more", [["--scope", "@acme"], ["--installed"], []])
def test_what_cannot_be_asked(
    hub: Hub, tmp_path: Path, more: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    file = tmp_path / "plugins.json"
    file.write_text("[]")
    assert names_main(["--catalog", str(file), *more]) == 2
    assert "depquiet names: " in capsys.readouterr().err


def test_a_file_that_is_not_there(tmp_path: Path) -> None:
    with pytest.raises(ScanError, match="cannot be read"):
        catalogs.read(tmp_path / "no.json")
