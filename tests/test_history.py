"""``depquiet history`` against small git repositories, with OSV.dev faked."""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path
from typing import Any

import pytest

from depquiet import history, malware
from depquiet.cli import main
from depquiet.models import Severity, Vulnerability
from depquiet.parsers import osv

BAD = ("axios", "1.14.1", "npm")
DAY = "2026-03-31T{}:00Z"


class Repo:
    def __init__(self, path: Path) -> None:
        self.path = path
        path.mkdir(parents=True, exist_ok=True)
        self.git("init", "-q", "-b", "main")

    def git(self, *args: str, when: str = "") -> str:
        env = {**os.environ, "GIT_AUTHOR_DATE": when, "GIT_COMMITTER_DATE": when}
        done = subprocess.run(
            ["git", "-c", "user.name=a", "-c", "user.email=a@example.com", "-c",
             "commit.gpgsign=false", "-c", "core.autocrlf=false", *args],
            cwd=self.path, env=env if when else None, capture_output=True, text=True, check=True,
        )  # fmt: skip
        return done.stdout

    def commit(self, when: str, **files: str | None) -> None:
        """Write the files (``web__package_lock_json`` is ``web/package-lock.json``)."""
        for name, text in files.items():
            path = self.path / _path(name)
            if text is None:
                path.unlink()
                continue
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8", newline="\n")
        self.git("add", "-A")
        self.git("commit", "-q", "--allow-empty", "-m", "x", when=when)


def _path(name: str) -> str:
    folder, _, file = name.rpartition("__")
    names = {"lock": "package-lock.json", "manifest": "package.json", "bun": "bun.lock"}
    return "/".join(part for part in (folder.replace("__", "/"), names.get(file, file)) if part)


def _lock(version: str, *, dev: bool = False, host: str = "registry.npmjs.org") -> str:
    entry = {"version": version, "resolved": f"https://{host}/axios/-/axios-{version}.tgz"}
    return json.dumps(
        {
            "lockfileVersion": 3,
            "packages": {"": {}, "node_modules/axios": entry | ({"dev": True} if dev else {})},
        }
    )


def _alert(package: tuple[str, str, str], **more: Any) -> Vulnerability:
    name, version, ecosystem = package
    title = f"Malicious code in {name} ({ecosystem})"
    return Vulnerability("MAL-2026-2307", name, version, Severity.CRITICAL, title=title, **more)


@pytest.fixture
def repo(tmp_path: Path) -> Repo:
    return Repo(tmp_path / "project")


@pytest.fixture(autouse=True)
def known(monkeypatch: pytest.MonkeyPatch) -> dict[tuple[str, str, str], Vulnerability]:
    """The releases OSV.dev has as malware."""
    records = {BAD: _alert(BAD)}
    monkeypatch.setattr(
        history, "_known_malware", lambda asked: {p: records[p] for p in asked if p in records}
    )
    page = {"versions": {"0.0.1-security": {}, "1.14.0": {}}}  # a real package
    monkeypatch.setattr(malware, "_ask", lambda _url, _body=None: page)
    return records


def _run(repo: Repo, capsys: pytest.CaptureFixture[str], *args: str) -> tuple[int, str]:
    code = main(["history", str(repo.path), *args])
    captured = capsys.readouterr()
    return code, captured.out + captured.err


def test_a_release_that_came_and_went_is_found(repo, capsys) -> None:
    """What no scanner of today's lockfile can see."""
    repo.commit(DAY.format("00:10"), web__lock=_lock("1.14.0"))
    repo.commit(DAY.format("01:16"), web__lock=_lock("1.14.1", dev=True))
    repo.commit(DAY.format("10:45"), web__lock=_lock("1.14.2"))
    [stay] = history.read(repo.path).stays
    assert (stay.package, stay.version, stay.path) == ("axios", "1.14.1", "web/package-lock.json")
    assert (stay.since.when, stay.lasted) == ("2026-03-31 01:16 UTC", "9 hours")
    assert stay.until and stay.until.when == "2026-03-31 10:45 UTC"
    assert stay.development is True
    code, text = _run(repo, capsys)
    assert code == 1
    assert "MALWARE was in your dependency files: 1 release" in text
    assert "axios 1.14.1 (npm, development)  MAL-2026-2307" in text
    assert "web/package-lock.json: 9 hours, from 2026-03-31 01:16 UTC" in text


def test_a_release_that_is_still_there_is_said(repo, capsys) -> None:
    repo.commit(DAY.format("01:16"), lock=_lock("1.14.1"))
    code, text = _run(repo, capsys)
    assert code == 1
    assert "package-lock.json: since 2026-03-31 01:16 UTC" in text
    assert "still there" in text


def test_a_deleted_lockfile_ends_the_stay(repo) -> None:
    repo.commit(DAY.format("01:00"), lock=_lock("1.14.1"))
    repo.commit(DAY.format("01:01"), lock=None)
    assert [s.lasted for s in history.read(repo.path).stays] == ["1 minute"]


def test_a_clean_history_says_what_it_read_and_what_it_cannot_see(repo, capsys) -> None:
    repo.commit(DAY.format("01:00"), lock=_lock("1.14.0"))
    repo.commit(DAY.format("02:00"), lock=_lock("1.14.2"))
    code, text = _run(repo, capsys)
    assert code == 0
    assert "2 versions of 1 file, 2026-03-31 to 2026-03-31" in text
    assert "None of the 2 releases they ever named is known malware" in text
    assert "an install without a lockfile" in text


def _pull_request(repo: Repo) -> None:
    """Malware that a pull request had for an hour, and lost before it was merged."""
    repo.commit(DAY.format("00:10"), lock=_lock("1.14.0"))
    repo.git("checkout", "-q", "-b", "update")
    repo.commit(DAY.format("01:00"), lock=_lock("1.14.1"))
    repo.commit(DAY.format("02:00"), lock=_lock("1.14.2"))
    repo.git("checkout", "-q", "main")
    repo.git("merge", "-q", "--no-ff", "-m", "merge", "update", when=DAY.format("03:00"))


def test_a_pull_requests_own_commits_are_read_too(repo, capsys) -> None:
    """CI installed them, though the branch never had them."""
    _pull_request(repo)
    [stay] = history.read(repo.path).stays
    assert (stay.on_branch, stay.lasted) == (False, "1 hour")
    code, text = _run(repo, capsys)
    assert code == 1
    assert "in commits a pull request changed before it was merged: 1 release" in text
    assert _run(repo, capsys, "--branch-only")[0] == 0


def test_a_merge_counts_from_when_it_was_merged(repo) -> None:
    repo.commit(DAY.format("00:10"), lock=_lock("1.14.0"))
    repo.git("checkout", "-q", "-b", "update")
    repo.commit(DAY.format("01:00"), lock=_lock("1.14.1"))
    repo.git("checkout", "-q", "main")
    repo.git("merge", "-q", "--no-ff", "-m", "merge", "update", when=DAY.format("03:00"))
    [stay] = history.read(repo.path).stays
    assert (stay.on_branch, stay.since.when) == (True, "2026-03-31 03:00 UTC")


def test_a_branch_that_still_has_it_is_named(repo, capsys) -> None:
    repo.commit(DAY.format("00:10"), lock=_lock("1.14.0"))
    repo.git("checkout", "-q", "-b", "old-experiment")
    repo.commit(DAY.format("01:00"), lock=_lock("1.14.1"))
    repo.git("checkout", "-q", "main")
    assert history.read(repo.path).branches == [
        ("old-experiment", "axios", "1.14.1", "package-lock.json")
    ]
    assert "Branches that still have it: old-experiment (axios 1.14.1)" in _run(repo, capsys)[1]


def test_since_starts_with_the_lockfiles_of_that_day(repo) -> None:
    """What was locked when the period began was installed in it."""
    repo.commit("2026-01-01T00:00:00Z", lock=_lock("1.14.1"), old__lock=_lock("1.14.1"))
    repo.commit("2026-01-02T00:00:00Z", old__lock=_lock("1.14.2"))
    repo.commit("2026-06-01T00:00:00Z", lock=_lock("1.14.2"))
    found = history.read(repo.path, since="2026-03-01").stays
    assert [s.path for s in found] == ["package-lock.json"]
    assert found[0].until and found[0].until.when == "2026-06-01 00:00 UTC"
    assert history.read(repo.path, since="2026-07-01").stays == []


BUN = """{
  "lockfileVersion": 1,
  "packages": {
    "axios": ["axios@1.14.1", "", {}, "sha512-x"],
  }
}
"""
YARN = """axios@^1.14.0:
  version "1.14.1"
  resolved "https://registry.yarnpkg.com/axios/-/axios-1.14.1.tgz"
"""


@pytest.mark.parametrize(
    ("name", "text", "development"),
    [
        ("manifest", '{"dependencies": {"axios": "^1.14.1"}}', False),
        ("manifest", '{"devDependencies": {"http": "npm:axios@1.14.1"}}', None),
        ("bun", BUN, None),
        ("npm-shrinkwrap.json", _lock("1.14.1"), False),
        ("yarn.lock", YARN, None),
    ],
)
def test_every_file_that_names_releases_is_read(repo, name, text, development) -> None:
    repo.commit(DAY.format("01:00"), **{name: text})
    [stay] = history.read(repo.path).stays
    assert (stay.version, stay.development) == ("1.14.1", development)


@pytest.mark.parametrize("name", ["requirements-dev.txt", "requirements__base.txt"])
def test_requirement_files_are_read(repo, known, name) -> None:
    package = ("pymilvus", "3.0.6", "PyPI")
    known[package] = _alert(package)
    repo.commit(DAY.format("01:00"), **{name: "pymilvus==3.0.6\n"})
    assert [(s.package, s.path) for s in history.read(repo.path).stays] == [
        ("pymilvus", _path(name))
    ]


@pytest.mark.parametrize(
    ("name", "text"),
    [
        ("manifest", '{"dependencies": {"axios": ">=1.14.1"}}'),  # any later release
        ("node_modules__x__lock", _lock("1.14.1")),  # no install reads it
    ],
)
def test_what_does_not_say_which_release_is_left_out(repo, name, text) -> None:
    repo.commit(DAY.format("01:00"), **{name: text})
    assert history.read(repo.path).stays == []


@pytest.mark.parametrize("locked", [False, True])
def test_the_repositorys_own_package_is_not_npms(repo, locked) -> None:
    """Strapi's workspaces ask for its own vitest-config, a name that is malware on npm."""
    files = {"tools__axios__manifest": '{"name": "axios", "version": "1.14.1"}'}
    files["web__manifest"] = '{"devDependencies": {"axios": "1.14.1"}}'
    if locked:  # the lockfile says that it does come from npm, as Nx's has nx
        files["lock"] = _lock("1.14.1")
    repo.commit(DAY.format("01:00"), **files)
    paths = [s.path for s in history.read(repo.path).stays]
    assert paths == (["package-lock.json"] if locked else [])


def test_many_files_with_one_release_are_counted(repo, capsys) -> None:
    repo.commit(DAY.format("01:00"), **{f"app{n}__lock": _lock("1.14.1") for n in range(9)})
    text = _run(repo, capsys)[1]
    assert text.count("still there") == 6
    assert "and 3 more (--json has them all)" in text


def test_a_shallow_clone_never_reads_as_clean(repo, tmp_path, capsys) -> None:
    repo.commit(DAY.format("01:00"), lock=_lock("1.14.1"))
    repo.commit(DAY.format("02:00"), lock=_lock("1.14.2"))
    clone = tmp_path / "clone"
    repo.git("clone", "-q", "--depth", "1", repo.path.as_uri(), str(clone))
    assert main(["history", str(clone)]) == 2
    assert "This clone is shallow" in capsys.readouterr().out


def test_a_partial_clone_fetches_the_old_lockfiles(repo, tmp_path) -> None:
    repo.commit(DAY.format("01:00"), lock=_lock("1.14.1"))
    repo.commit(DAY.format("02:00"), lock=_lock("1.14.2"))
    repo.git("config", "uploadpack.allowFilter", "true")
    repo.git("config", "uploadpack.allowAnySHA1InWant", "true")
    clone = tmp_path / "clone"
    repo.git("clone", "-q", "--bare", "--filter=blob:none", repo.path.as_uri(), str(clone))
    assert [s.version for s in history.read(clone).stays] == ["1.14.1"]


def test_what_cannot_be_read_is_said(repo, capsys) -> None:
    repo.commit(DAY.format("01:00"), lock="<<<<<<< HEAD")
    repo.commit(DAY.format("02:00"), lock=_lock("1.14.2"))
    text = _run(repo, capsys)[1]
    assert "Could not read 1 version: package-lock.json (" in text


@pytest.mark.parametrize("empty", [True, False])
def test_nothing_to_read_is_not_clean(repo, capsys, empty) -> None:
    if not empty:
        repo.commit(DAY.format("01:00"), readme="hello")
    code, text = _run(repo, capsys)
    assert code == 2
    assert "No lockfile or package.json" in text


def test_a_folder_without_git_is_an_error(tmp_path, monkeypatch, capsys) -> None:
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", str(tmp_path.parent))
    assert main(["history", str(tmp_path)]) == 2
    assert "is not in a git repository" in capsys.readouterr().err


def test_json_has_the_dates_and_commits(repo, capsys) -> None:
    repo.commit(DAY.format("01:00"), lock=_lock("1.14.1"))
    repo.commit(DAY.format("02:00"), lock=_lock("1.14.2"))
    report = json.loads(_run(repo, capsys, "--json")[1])
    [found] = report["malware"]
    first, last = repo.git("log", "--reverse", "--format=%H").split()
    assert found["since"] == {"commit": first, "time": "2026-03-31T01:00:00+00:00"}
    assert found["until"] == {"commit": last, "time": "2026-03-31T02:00:00+00:00"}
    assert (report["versions"], report["releases"], report["shallow"]) == (2, 2, False)


# --- reports that something else contradicts -------------------------------------------------


def test_a_doubted_report_is_shown_apart_and_does_not_fail(repo, known, capsys) -> None:
    known[BAD] = _alert(BAD, malware_doubt="npm still serves it 141 days later.")
    repo.commit(DAY.format("01:00"), lock=_lock("1.14.1"))
    code, text = _run(repo, capsys)
    assert code == 0
    assert "MALWARE" not in text
    assert "Reported as malware, but maybe not: 1 release" in text
    assert "npm still serves it 141 days later." in text
    assert "None of the other 0 releases" in text


@pytest.mark.parametrize(("host", "code"), [("npm.acme.example", 0), ("registry.npmjs.org", 1)])
def test_a_private_package_with_the_name_of_malware(repo, known, capsys, host, code) -> None:
    known[BAD] = _alert(BAD, malware=True, every_release=True)
    repo.commit(DAY.format("01:00"), lock=_lock("1.14.1", host=host))
    found, text = _run(repo, capsys)
    assert found == code
    assert ("your lockfile takes it from npm.acme.example" in " ".join(text.split())) == (code == 0)


@pytest.mark.parametrize(
    ("path", "every", "npm", "code"),
    [
        ("tests__fixtures__update__lock", True, "1.14.0", 0),  # Yarn's tests lock a "dep-b"
        ("pkg-tests-fixtures__app__lock", True, "1.14.0", 0),
        ("tests__fixtures__update__lock", False, "0.0.1-security", 0),  # npm has nothing else
        ("tests__fixtures__update__lock", False, None, 0),
        ("tests__e2e__lock", True, None, 1),  # a project that a test installs
        ("tests__fixtures__update__lock", False, "1.14.0", 1),  # hijacked: a real package
    ],
)
def test_a_name_that_a_test_made_up(
    repo, known, monkeypatch, capsys, path, every, npm, code
) -> None:
    page = {"versions": {npm: {}}} if npm else None
    monkeypatch.setattr(malware, "_ask", lambda _url, _body=None: page)
    known[BAD] = _alert(BAD, malware=True, every_release=every)
    repo.commit(DAY.format("01:00"), **{path: _lock("1.14.1")})
    found, text = _run(repo, capsys)
    assert found == code
    assert ("which probably made the name up" in " ".join(text.split())) == (code == 0)


# --- asking OSV.dev --------------------------------------------------------------------------


def test_only_packages_that_ever_had_malware_are_asked_by_release(monkeypatch) -> None:
    monkeypatch.undo()
    monkeypatch.setattr(malware, "question", lambda _alerts: None)
    clean = ("react", "19.0.0", "npm")
    asked: list[Any] = []

    def ids(packages: list, timeout: int = 60) -> list[list[str]]:
        return [["MAL-2026-2307"] if name == "axios" else ["GHSA-x"] for name, _, _ in packages]

    def batch(packages: list, timeout: int = 30, prefix: str = "") -> dict[str, Any]:
        asked.extend(packages)
        record = {
            "id": "MAL-2026-2307",
            "summary": "Malicious code in axios (npm)",
            "affected": [{"package": {"name": "axios"}, "versions": ["1.14.1"]}],
        }
        return {"results": [{"vulns": [record] if p == BAD else []} for p in packages]}

    monkeypatch.setattr(osv, "osv_ids", ids)
    monkeypatch.setattr(osv, "query_osv_batch", batch)
    good = ("axios", "1.14.0", "npm")
    assert list(history._known_malware([BAD, good, clean])) == [BAD]
    assert asked == [BAD, good]
