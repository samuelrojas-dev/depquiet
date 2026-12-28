"""What the real GitHub answers about addresses that everybody knows.

Needs the network: .github/workflows/fork-check.yml runs it every week on Linux, macOS and Windows.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from depquiet import catalogs, repositories
from depquiet.pypi import Unanswered
from tests.test_taken_names import commit

pytestmark = pytest.mark.live

NOBODY = "depquiet-test-nobody-has-this-name"  # nothing takes code from it


def test_where_the_addresses_lead(tmp_path: Path) -> None:
    addresses = ("ambv/black", "psf/black", "PSF/Black", "psf/not-a-repository", f"{NOBODY}/tool")
    text = "".join(f"git clone https://github.com/{address}\n" for address in addresses)
    (tmp_path / "README.md").write_text(text)
    found = repositories.find(tmp_path)
    assert found.unknown == []
    assert [(n.name, n.now) for n in found.nobodys] == [(f"{NOBODY}/tool", "")]
    assert found.moved == {"ambv/black": "psf/black"}  # Black went from its author to the PSF
    assert found.lost == ["psf/not-a-repository"]


LIST = f'["ambv/black", "psf/requests", "zeit/next.js", "{NOBODY}/tool"]'


def test_a_list(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for name in repositories._TOKENS:
        monkeypatch.delenv(name, raising=False)
    file = tmp_path / "plugins.json"
    file.write_text(LIST)
    report = catalogs.read(file)
    assert (report.repositories, report.accounts, report.unknown) == (4, 4, [])
    assert [(n.name, n.now) for n in report.nobodys] == [(f"{NOBODY}/tool", "")]


@pytest.mark.skipif(not os.environ.get("GITHUB_TOKEN"), reason="it needs a token")
def test_a_list_with_a_token(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The API alone says the same, and where a repository that changed its account is."""

    def head(path: str, host: str = "github.com") -> tuple[int, str]:
        raise Unanswered("only the API is asked here")

    monkeypatch.setattr(repositories, "_head", head)
    file = tmp_path / "plugins.json"
    file.write_text(LIST)
    report = catalogs.read(file)
    assert (report.accounts, report.unknown) == (4, [])
    assert [(n.name, n.now) for n in report.nobodys] == [(f"{NOBODY}/tool", "")]
    hub = repositories.GitHub()
    hub.ask_api(os.environ["GITHUB_TOKEN"], ["ambv/black", "psf/requests", "psf/not-a-repository"])
    assert (hub.where("ambv/black"), hub.where("psf/requests")) == ("psf/black", "psf/requests")
    assert hub.where("psf/not-a-repository") == ""


@pytest.mark.parametrize("token", ["", os.environ.get("GITHUB_TOKEN", "")], ids=["alone", "token"])
def test_an_account_that_is_newer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, token: str
) -> None:
    """ZEIT is Vercel now, and the account with the old name is of January 2020."""
    for name in repositories._TOKENS:
        monkeypatch.delenv(name, raising=False)
    if token:
        monkeypatch.setenv("GITHUB_TOKEN", token)
    names = '["zeit/next.js", "psf/requests", "ambv/black"]'
    file = commit(tmp_path, "2019-06-01", plugins_json=names) / "plugins.json"
    report = catalogs.read(file)
    assert (report.nobodys, report.unknown, report.history) == ([], [], "")
    [found] = report.later
    assert (found.name, found.now, found.repository) == ("zeit/next.js", "vercel/next.js", None)
    assert (str(found.account.day.date()), found.account.exact) == (
        ("2020-01-30", True) if token else ("2020-01-01", False)
    )
    commit(tmp_path, "2021-06-01", plugins_json="[]")
    commit(tmp_path, "2021-06-02", plugins_json=names)
    assert catalogs.read(file).found  # it was there before, also if somebody took it out
