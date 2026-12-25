"""The code of real releases, taken from GitHub without their number. OSV.dev knows the answers.

Needs the network: .github/workflows/fork-check.yml runs it every week on Linux, macOS and Windows.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from depquiet import elsewhere, forkread
from depquiet.elsewhere import Elsewhere
from depquiet.fixevidence import Commit
from depquiet.forkcheck import parse_diff
from depquiet.forkread import GitHub, Unreadable
from depquiet.parsers.osv import osv_ids, osv_records

pytestmark = [pytest.mark.live, pytest.mark.fork_code, pytest.mark.elsewhere_lookups]


def _commit(package: str, ecosystem: str, lockfile: str, address: str, commit: str) -> Elsewhere:
    return Elsewhere(package, ecosystem, lockfile, f"git, {address} at {commit}")


NET = "v0.0.0-20231010000000-b225e7ca6dde"


@pytest.mark.parametrize(
    ("one", "version"),
    [
        (
            Elsewhere(
                "golang.org/x/net",
                "Go",
                "go.mod",
                f"the fork github.com/golang/net {NET}",
                fork="github.com/golang/net",
                built=NET,
                near="0.17.0",
            ),
            "0.17.0",
        ),
        (
            _commit("jinja2", "PyPI", "Pipfile.lock", "github.com/pallets/jinja", "d9de4bb215fd"),
            "3.1.3",
        ),
        (
            _commit("rack", "RubyGems", "Gemfile.lock", "github.com/rack/rack", "1741c580d71c"),
            "2.2.3",
        ),
        (
            _commit("minimist", "npm", "x", "github.com/minimistjs/minimist", "aeb3e27dae04"),
            "1.2.5",
        ),
    ],
    ids=lambda value: value if isinstance(value, str) else value.package,
)
def test_the_code_says_what_the_number_says(
    one: Elsewhere, version: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GOMODCACHE", str(tmp_path / "empty"))
    web = GitHub()
    found = elsewhere.unnumbered(
        [one], read_code=lambda asked: forkread.read_code(asked, tmp_path, web)
    )
    applies = set(osv_ids([(one.package, version, one.ecosystem)])[0])
    records = [elsewhere.names(r) for r in osv_records(one.package, one.ecosystem)]

    def is_right(advisory: str) -> bool:
        """Whether OSV.dev gives it for the number, under any of its names."""
        return any(ids & applies for ids in records if advisory in ids)

    alerts = [vuln.cve for vuln in found.alerts]
    clear = [advisory for item in found.clear for advisory, _ in item.readings]
    assert [advisory for advisory in alerts if not is_right(advisory)] == []
    assert [advisory for advisory in clear if is_right(advisory)] == []
    left = sum(len(item.advisories) for item in found.not_checked)
    assert len(alerts) + len(clear) > left


def test_the_web_page_and_git_give_the_same_diff() -> None:
    commit = Commit("golang", "net", "b225e7ca6dde1ef5a5ae5ce922861bda011cfabd")
    try:
        page = (forkread.fetch(f"{commit.url}.diff") or b"").decode()
    except Unreadable as error:
        pytest.skip(f"this network does not show it: {error}")
    assert page.startswith("diff --git")
    assert parse_diff(page) == parse_diff(forkread._git_diff(commit))
