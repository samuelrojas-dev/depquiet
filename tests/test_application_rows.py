"""corrections/applications.py: the rows of ``applications.json`` against real releases."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "corrections"))

import applications as rows

MOODLE = {
    "product": "Moodle",
    "named": ["moodle/moodle"],
    "files": ["version.php", "public/version.php"],
    "version": r"\$release\s*=\s*'(\d+(?:\.\d+)+)\+?\s*\(Build:",
    "repo": "moodle/moodle",
    "tags": "v{}",
}


def _tags(monkeypatch: pytest.MonkeyPatch, *names: str) -> None:
    refs = [["0" * 40, f"refs/tags/{name}"] for name in names]
    monkeypatch.setattr(rows, "_remote", lambda *_a, **_k: refs)


def _files(monkeypatch: pytest.MonkeyPatch, files: dict[str, str]) -> None:
    base = "https://raw.githubusercontent.com/moodle/moodle/"
    known = {base + path: text.encode() for path, text in files.items()}
    monkeypatch.setattr(rows, "_fetch", known.get)


@pytest.mark.parametrize(
    ("pattern", "names", "newest"),
    [
        ("v{}", ["v4.10.0", "v4.9.0", "v5.0.0-rc1", "4.11.0", "v4.2"], ["4.10.0", "4.9.0", "4.2"]),
        (
            "RELEASE_{_}",
            ["RELEASE_5_2_1", "RELEASE_4_9_11", "RELEASE_5_3_0RC1"],
            ["5.2.1", "4.9.11"],
        ),
        # Joomla's repository also has the tags of the older Joomla Platform.
        ("{3}", ["13.1", "12.3", "6.2.2", "5.4.1"], ["6.2.2", "5.4.1"]),
    ],
)
def test_the_newest_final_releases(pattern: str, names: list[str], newest: list[str]) -> None:
    assert list(rows.newest_tags(names, pattern).values()) == newest


def test_a_file_that_moved_is_reported(monkeypatch: pytest.MonkeyPatch) -> None:
    _tags(monkeypatch, "v5.2.0", "v5.1.1", "v5.1.0")
    _files(monkeypatch, {})
    assert rows.check_file(MOODLE) == [
        "Moodle 5.2.0: the version file says nothing",
        "Moodle 5.1.1: the version file says nothing",
        "Moodle 5.1.0: the version file says nothing",
    ]


def test_one_slip_of_the_application_is_not_a_wrong_row(monkeypatch: pytest.MonkeyPatch) -> None:
    _tags(monkeypatch, "v5.2.0", "v5.1.1", "v5.1.0")
    text = "$release = '{} (Build: 20260101)';"
    files = {
        "v5.2.0/public/version.php": text.format("5.2"),  # the same release as 5.2.0
        "v5.1.1/public/version.php": text.format("5.1"),
        "v5.1.0/version.php": text.format("5.1.0"),
    }
    _files(monkeypatch, files)
    assert rows.check_file(MOODLE) == []
    assert rows.history(MOODLE) == (2, ["5.1.1 says 5.1"], 0)


def test_no_release_tag_is_a_problem(monkeypatch: pytest.MonkeyPatch) -> None:
    _tags(monkeypatch, "nightly")
    assert "no release tag like v{}" in rows.check_file(MOODLE)[0]


def test_two_names_must_have_the_same_releases(monkeypatch: pytest.MonkeyPatch) -> None:
    row = {"product": "Mautic", "package": "mautic/core-lib", "named": ["mautic/core"]}
    releases = {
        "mautic/core": ["7.0.0", "6.0.1", "6.0.0", "5.2.0"],
        "mautic/core-lib": ["7.1.0", "7.0.0", "6.0.1", "6.0.0", "5.2.0", "5.2.0-rc1"],
    }
    monkeypatch.setattr(rows, "packagist", lambda n: [{"version": v} for v in releases[n]])
    # 7.1.0 came out minutes ago under one name: newer than all the others.
    assert rows.check_pair(row) == []
    releases["mautic/core-lib"].append("3.9.9")
    assert "1 of 7 releases" in rows.check_pair(row)[0]


def test_packagists_minified_releases() -> None:
    minified = [
        {"version": "2.0.0", "type": "project", "source": {"url": "https://github.com/a/B.git"}},
        {"version": "1.0.0"},
        {"version": "0.9.0", "type": "__unset"},
    ]
    releases = rows.expand(minified)
    assert [r.get("type") for r in releases] == ["project", "project", None]
    assert rows.is_application(releases) and not rows.is_application([])
    assert rows.repository(releases) == "a/b" and rows.repository([]) == ""


def test_an_old_address_counts_only_if_it_still_leads_there(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    heads = {"kimai/kimai": "aaa", "kevinpapst/kimai2": "aaa", "mautic/mautic": "bbb"}
    monkeypatch.setattr(
        rows, "_remote", lambda repo, ref="": [[heads[repo], ref]] if repo in heads else []
    )
    projects = {
        "kevinpapst/kimai2": "kimai/kimai",
        "mautic/core": "mautic/mautic",
        "shopware/production": "shopware/template",
        "mojo42/jirafeau": "",
    }
    assert rows.cloned(projects) == {
        "kevinpapst/kimai2": ["kevinpapst/kimai2"],
        "kimai/kimai": ["kevinpapst/kimai2"],
        "mautic/mautic": ["mautic/core"],
    }


def test_the_study_counts_each_advisory_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def advisory(name: str, severity: str, *packages: str, **more: Any) -> None:
        folder = tmp_path / "advisories" / "github-reviewed" / "2026" / "01" / name
        folder.mkdir(parents=True)
        affected = [{"package": {"ecosystem": "Packagist", "name": p}} for p in packages]
        record = {"id": name, "affected": affected, "database_specific": {"severity": severity}}
        (folder / f"{name}.json").write_text(json.dumps({**record, **more}), encoding="utf-8")

    advisory("GHSA-1", "CRITICAL", "magento/community-edition", "Magento/Community-Edition")
    advisory("GHSA-2", "HIGH", "moodle/moodle")
    advisory("GHSA-3", "HIGH", "kevinpapst/kimai2")
    advisory("GHSA-4", "LOW", "unknown/app")
    advisory("GHSA-5", "HIGH", "a/library", "moodle/moodle")
    advisory("GHSA-6", "HIGH", "moodle/moodle", withdrawn="2026-01-02T00:00:00Z")
    monkeypatch.setattr(
        rows, "packagist", lambda n: [{"type": "library" if n == "a/library" else "project"}]
    )
    data = {
        "installed": [{"named": ["magento/community-edition"]}],
        "itself": [{"named": ["moodle/moodle"]}],
        "cloned": {"kimai/kimai": ["kevinpapst/kimai2"]},
    }
    rows.study(tmp_path, data, write=False)
    assert capsys.readouterr().out.splitlines() == [
        "Reviewed advisories on Packagist packages: 5, naming 5 packages",
        "Naming only applications (4): 4 (80.0%), 1 critical, 2 high",
        "  found by the locked name: 1 (20.0%), 1 critical, 0 high",
        "  found by the version file: 1 (20.0%), 0 critical, 1 high",
        "  found by the tag of a clone: 1 (20.0%), 0 critical, 1 high",
        "  not found: 1 (20.0%), 0 critical, 0 high",
    ]


def test_saving_changes_nothing_else(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    before = rows.DATA.read_text(encoding="utf-8")
    monkeypatch.setattr(rows, "DATA", tmp_path / "applications.json")
    rows.save(json.loads(before))
    assert rows.DATA.read_text(encoding="utf-8") == before
