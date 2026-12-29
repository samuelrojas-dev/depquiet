"""``depquiet names --fix``, with an invented GitHub: acme-dev changed its name to acme."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from depquiet import catalogs, newaddress
from depquiet.cli import names_main
from depquiet.repositories import Later, Made, Nobodys
from tests.test_repositories import Hub, hub

__all__ = ["hub"]

TOOL = Nobodys("acme-dev/tool", ("README.md:1",), "acme/tool")


def fixed(root: Path, *found: Nobodys | Later) -> tuple[str, newaddress.Written]:
    written = newaddress.in_project(root, found)
    return (root / "README.md").read_text("utf-8"), written


# ------------------------------------------------------------------- the files of a project


def test_the_command(hub: Hub, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    guide = tmp_path / "README.md"
    guide.write_text("git clone https://github.com/acme-dev/tool.git\nThanks to acme-dev/tool.\n")
    assert names_main([str(tmp_path)]) == 1
    assert "depquiet names --fix writes the new address" in capsys.readouterr().out
    assert names_main([str(tmp_path), "--fix"]) == 0
    shown = " ".join(capsys.readouterr().out.split())
    assert "GitHub sends it to acme/tool today, until somebody registers acme-dev." in shown
    assert "Wrote the new address of 1 repository in README.md." in shown
    assert "Left for you" not in shown
    assert "depquiet names --fix writes" not in shown
    after = "git clone https://github.com/acme/tool.git\nThanks to acme-dev/tool.\n"
    assert guide.read_text() == after  # and nothing in the lines that take no code

    assert names_main([str(tmp_path), "--fix"]) == 0
    assert "No file was changed" in capsys.readouterr().out
    assert guide.read_text() == after


def test_what_is_left_is_not_safe(
    hub: Hub, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    text = (
        "git clone https://github.com/acme-gone/tool\ngit clone https://github.com/acme-dev/tool\n"
    )
    (tmp_path / "README.md").write_text(text)
    assert names_main([str(tmp_path), "--fix", "--json"]) == 1
    listed = json.loads(capsys.readouterr().out)
    assert [a["name"] for a in listed["github_accounts_not_there"]] == [
        "acme-dev/tool",
        "acme-gone/tool",
    ]
    assert (listed["fix"]["written"], listed["fix"]["files"]) == (
        {"acme-dev/tool": "acme/tool"},
        ["README.md"],
    )
    [left] = listed["fix"]["left"]
    assert (left["name"], left["where"]) == ("acme-gone/tool", ["README.md:1"])
    assert (tmp_path / "README.md").read_text() == text.replace("acme-dev", "acme")


def test_without_the_option_nothing_is_written(hub: Hub, tmp_path: Path) -> None:
    text = "git clone https://github.com/acme-dev/tool\n"
    (tmp_path / "README.md").write_text(text)
    assert names_main([str(tmp_path)]) == 1
    assert (tmp_path / "README.md").read_text() == text


@pytest.mark.parametrize("more", [["--scope", "@acme"], ["--installed"]])
def test_where_there_is_nothing_to_write(
    more: list[str], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert names_main([str(tmp_path), "--fix", *more]) == 2
    assert "--fix writes in the files of the project" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("line", "after"),
    [
        ("npx skills add acme-dev/tool", "npx skills add acme/tool"),
        ("- uses: acme-dev/tool/setup@v1", "- uses: acme/tool/setup@v1"),
        ("pip install git+https://github.com/Acme-Dev/Tool@v1", None),
        ("git clone git@github.com:acme-dev/tool.git", "git clone git@github.com:acme/tool.git"),
        ("get acme-dev/tool and acme-dev/tool.", "get acme/tool and acme/tool."),
        (
            "get acme-dev/tool-kit acme-dev/tool acme-dev/tool.js",
            "get acme-dev/tool-kit acme/tool acme-dev/tool.js",
        ),
        ("get my-acme-dev/tool acme-dev/tool", "get my-acme-dev/tool acme/tool"),
        ("get acme-dev/tool.gitlab acme-dev/tool", "get acme-dev/tool.gitlab acme/tool"),
    ],
)
def test_only_that_address(tmp_path: Path, line: str, after: str | None) -> None:
    (tmp_path / "README.md").write_text(line)
    text, written = fixed(tmp_path, TOOL)
    assert text == (after or "pip install git+https://github.com/acme/tool@v1")
    assert (written.new, written.left) == ({"acme-dev/tool": "acme/tool"}, [])


def test_a_tap_of_homebrew(tmp_path: Path) -> None:
    (tmp_path / "README.md").write_text("brew tap acme-dev/tools\n")
    tap = Nobodys("acme-dev/homebrew-tools", ("README.md:1",), "acme/homebrew-tools")
    assert fixed(tmp_path, tap)[0] == "brew tap acme/tools\n"


@pytest.mark.parametrize("end", ["\n", "\r\n"])
def test_the_rest_of_the_file_does_not_change(tmp_path: Path, end: str) -> None:
    lines = ["\ufeffÁ  ", "git clone https://github.com/acme-dev/tool", "", "é acme-dev/tool"]
    (tmp_path / "README.md").write_bytes(end.join(lines).encode())
    newaddress.in_project(tmp_path, [Nobodys("acme-dev/tool", ("README.md:2",), "acme/tool")])
    lines[1] = "git clone https://github.com/acme/tool"
    assert (tmp_path / "README.md").read_bytes() == end.join(lines).encode()


def test_an_account_that_is_newer(tmp_path: Path) -> None:
    (tmp_path / "README.md").write_text("npx skills add acme-dev/tool\n")
    made = Made(datetime.now(UTC))
    text, written = fixed(tmp_path, Later("acme-dev/tool", ("README.md:1",), made, "acme/tool"))
    assert (text, written.done) == ("npx skills add acme/tool\n", {"acme-dev/tool"})


@pytest.mark.parametrize(
    ("now", "why"),
    [
        ("", "It leads nowhere."),
        (None, "GitHub did not say where it leads."),
        ("ACME-dev/tool", "Somebody has a repository there."),
        ("acme/tool\nevil: yes", "It leads nowhere."),
        ("acme/tool?a=$(b)", "It leads nowhere."),
    ],
)
def test_what_has_no_new_address(tmp_path: Path, now: str | None, why: str) -> None:
    line = "npx skills add acme-dev/tool\n"
    (tmp_path / "README.md").write_text(line)
    text, written = fixed(tmp_path, Nobodys("acme-dev/tool", ("README.md:1",), now))
    assert (text, written.new, written.files, written.done) == (line, {}, [], set())
    [left] = written.left
    assert left.why.startswith(why)


def test_an_address_in_parts(tmp_path: Path) -> None:
    text = "owner: acme-dev\nrepo: tool\nnpx skills add acme-dev/tool\n"
    (tmp_path / "README.md").write_text(text)
    places = ("README.md:1", "README.md:3", "README.md:9")
    after, written = fixed(tmp_path, Nobodys("acme-dev/tool", places, "acme/tool"))
    assert after == text.replace("acme-dev/tool", "acme/tool")
    [left] = written.left
    assert (left.where, left.why) == (
        ("README.md:1", "README.md:9"),
        "It is not written in one piece there. Write acme/tool by hand.",
    )
    assert (written.new, written.done) == ({"acme-dev/tool": "acme/tool"}, set())


def test_a_file_that_cannot_be_written(tmp_path: Path) -> None:
    (tmp_path / "real.md").write_text("npx skills add acme-dev/tool\n")
    (tmp_path / "README.md").symlink_to(tmp_path / "real.md")
    (tmp_path / "old.md").write_bytes(b"npx skills add acme-dev/tool \xe9\n")
    places = ("README.md:1", "old.md:1", "gone.md:1")
    text, written = fixed(tmp_path, Nobodys("acme-dev/tool", places, "acme/tool"))
    assert text == "npx skills add acme-dev/tool\n"
    assert (tmp_path / "old.md").read_bytes().endswith(b"\xe9\n")
    [left] = written.left
    assert sorted(left.where) == sorted(places)
    assert left.why == "This file cannot be written. Write acme/tool by hand."


# ------------------------------------------------------------------- a list


LIST = """[
  {"name": "a", "url": "https://www.github.com/Acme-Dev/tool/", "doc": "https://github.com/acme-dev/tool/tree/main/docs"},
  {"name": "b", "repo": "acme-dev/tool", "by": "acme-dev/tool"},
  {"name": "c", "url": "https://github.com/acme-gone/x.git", "web": "https://acme-dev.github.io/tool"},
  {"name": "d", "url": "https://github.com/acme/other"},
  {"name": "e", "url": "https://github.com/acme-old2/other.git"}
]
"""


def test_a_list(hub: Hub, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    hub.moved |= {"Acme-Dev/tool": "acme/tool", "acme-old2/other": "Acme/Other"}
    hub.repositories.add("Acme/Other")
    file = tmp_path / "plugins.json"
    file.write_text('["acme-gone/x"]')
    assert names_main(["--catalog", str(file)]) == 1
    assert "--fix" not in capsys.readouterr().out  # there is no new address
    file.write_text(LIST)
    assert names_main(["--catalog", str(file)]) == 1
    assert "names --catalog PATH --fix writes the new address" in capsys.readouterr().out
    assert names_main(["--catalog", str(file), "--fix"]) == 1
    after = (
        LIST.replace("Acme-Dev/tool/", "acme/tool/")
        .replace("com/acme-dev/tool", "com/acme/tool")
        .replace('"repo": "acme-dev/tool"', '"repo": "acme/tool"')
        .replace("acme-old2/other", "Acme/Other")
    )
    assert file.read_text() == after
    shown = " ".join(capsys.readouterr().out.split())
    for part in (
        "Wrote the new address of 2 repositories in plugins.json.",
        "Left for you: acme-gone/x line 4 It leads nowhere.",
        "The list had Acme/Other already, in line 5. One of the two is enough.",
        "acme-dev.github.io line 4 This page is of the old account",
    ):
        assert part in shown

    file.write_text(after.replace("acme-gone/x", "acme/x"))
    assert names_main(["--catalog", str(file), "--fix", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["fix"] == {
        **{"written": {}, "files": [], "left": [], "look_also": []}
    }


def test_two_files_of_a_list(hub: Hub, tmp_path: Path) -> None:
    for name, owner in (("a.txt", "acme-dev"), ("b.txt", "acme")):
        (tmp_path / name).write_text(f"https://github.com/{owner}/tool\n")
    [twice] = catalogs.fix(catalogs.read(tmp_path)).also
    assert (twice.name, twice.where) == ("acme-dev/tool", ("a.txt:1",))
    assert twice.why == "The list had acme/tool already, in b.txt:1. One of the two is enough."


@pytest.mark.parametrize("between", ["", "  },\n  {\n"])
@pytest.mark.parametrize("owners", [("acme", "acme-dev"), ("acme-dev", "acme")])
def test_two_addresses_of_one_entry(
    hub: Hub, tmp_path: Path, between: str, owners: tuple[str, str]
) -> None:
    """Somebody corrected only one of them. When they are in two entries, one is enough."""
    text = f'[\n  {{\n    "page": "https://github.com/{owners[0]}/tool",\n'
    text += between + f'    "files": ["https://github.com/{owners[1]}/tool"]\n  }}\n]\n'
    for name in ("a.json", "b.json"):
        (tmp_path / name).write_text(text)
    for path in (tmp_path / "a.json", tmp_path):
        written = catalogs.fix(catalogs.read(path))
        assert (list(written.new), written.left) == (["acme-dev/tool"], [])
        assert bool(written.also) is bool(between)
        (tmp_path / "a.json").write_text(text)


def test_a_list_where_nothing_is_left(hub: Hub, tmp_path: Path) -> None:
    (tmp_path / "plugins.txt").write_text("https://github.com/acme-dev/tool\n")
    assert names_main(["--catalog", str(tmp_path / "plugins.txt"), "--fix"]) == 0
    assert (tmp_path / "plugins.txt").read_text() == "https://github.com/acme/tool\n"


def test_a_folder_of_lists(hub: Hub, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / "a.json").write_text('["acme-dev/tool", "acme/tool"]')
    (tmp_path / "b.txt").write_bytes(b"https://github.com/acme-dev/tool \xe9")
    assert names_main(["--catalog", str(tmp_path), "--fix"]) == 1
    assert (tmp_path / "a.json").read_text() == '["acme/tool", "acme/tool"]'
    shown = " ".join(capsys.readouterr().out.split())
    assert "acme-dev/tool b.txt:1 This file cannot be written. Write acme/tool by hand." in shown
    assert "already, in a.json:1." in shown
