"""The code of a package from git or a fork is read, and a scan says what it shows."""

from __future__ import annotations

import http.client
import io
import json
import subprocess
import threading
import time
import urllib.error
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from depquiet import (
    elsewhere,
    engine,
    fixevidence,
    forkread,
    mcp_server,
    orgscan,
    rangecheck,
    rangecheck_locks,
)
from depquiet.cli import main
from depquiet.elsewhere import Elsewhere
from depquiet.explain import explain_triage, find_cve_in_json
from depquiet.fixevidence import Commit
from depquiet.forkcheck import Release, blob, parse_diff
from depquiet.forkread import GitHub, NoAnswer, Unreadable, by_the_end, code_of
from depquiet.html_report import render_html
from depquiet.kev import KevCatalog, KevEntry, apply_kev
from depquiet.models import FixReading, Verdict
from depquiet.parsers import osv
from depquiet.scanners import ScanError, run_pip_audit
from depquiet.summary import render_summary
from tests.fake_github import (
    AFTER,
    BEFORE,
    FIX,
    LATER,
    LIB,
    OTHER,
    PATH,
    FakeGitHub,
    advisory,
    diff_of,
    sha,
)

pytestmark = pytest.mark.fork_code


@pytest.fixture
def github(monkeypatch: pytest.MonkeyPatch) -> FakeGitHub:
    """``o/lib``: 1.0.0 and 1.1.0 have the bug, 1.1.1 and 1.2.0 have the fix."""
    fake = FakeGitHub()
    for tag, text in (("v1.0.0", BEFORE), ("v1.1.0", BEFORE), ("v1.1.1", AFTER), ("v1.2.0", LATER)):
        fake.release("o/lib", tag, {PATH: text})
    fake.diffs[f"{FIX}.diff"] = diff_of({PATH: (BEFORE, AFTER)})
    monkeypatch.setattr(forkread, "GitHub", fake.web)
    monkeypatch.setattr(forkread, "_git_diff", lambda commit: "")
    return fake


# ----------------------------------------------------------------------- the network


def test_a_request_that_fails_is_not_a_file_that_is_missing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    waits: list[float] = []
    answers: list[Any] = []

    def urlopen(request: Any, timeout: int) -> Any:
        answer = answers.pop(0)
        if isinstance(answer, int):
            none = http.client.HTTPMessage()
            raise urllib.error.HTTPError(request.full_url, answer, "", none, None)
        if isinstance(answer, Exception):
            raise answer
        return io.BytesIO(answer)

    monkeypatch.setattr("urllib.request.urlopen", urlopen)
    monkeypatch.setattr("time.sleep", waits.append)
    for given, got in (
        ([b"text"], b"text"),
        ([404], None),
        ([429, OSError("reset"), b"text"], b"text"),
        ([500, 500, 500], Unreadable),
        ([403], Unreadable),
        ([429, 429, 429], NoAnswer),
        ([OSError("timed out")] * 3, NoAnswer),
    ):
        answers[:] = given
        if got in (Unreadable, NoAnswer):
            with pytest.raises(Unreadable) as raised:
                forkread.fetch("https://x/y")
            assert raised.type is got
        else:
            assert forkread.fetch("https://x/y") == got
        assert answers == []
    assert waits == [1, 3] * 4
    monkeypatch.setattr(forkread, "MAX_FILE", 3)
    answers[:] = [b"text"]
    with pytest.raises(Unreadable):
        forkread.fetch("https://x/y")


def test_nobody_waits_twice_for_a_host_that_does_not_answer() -> None:
    asked: list[str] = []

    def get(url: str, *_: Any) -> bytes | None:
        asked.append(url)
        if url.startswith("https://raw.githubusercontent.com/"):
            raise NoAnswer("timed out")
        return b"0000"

    web = GitHub(get)
    for path in ("a.py", "b.py"):
        with pytest.raises(Unreadable):
            web.tree("o/lib", "v1")(path)
    assert len(asked) == 1
    assert web.silent == {"raw.githubusercontent.com": "timed out"}
    assert web.tags("o/lib", "") == {}  # another host is asked as before
    assert len(asked) == 2


def test_an_annotated_tag_has_a_commit_of_its_own() -> None:
    line = f"{'1' * 40} refs/tags/v1.0.0 peeled:{'2' * 40}\n"
    answer = forkread._packet(line) + b"0000"
    assert forkread.tags("o/lib", lambda *_: answer) == {"v1.0.0": "2" * 40}
    with pytest.raises(Unreadable):
        forkread.tags("o/lib", lambda *_: b"<html>")


def test_each_thing_is_asked_once_by_all_the_threads_together(github: FakeGitHub) -> None:
    calls: list[str] = []

    def slow(url: str, *more: Any) -> bytes | None:
        calls.append(url)
        time.sleep(0.05)
        return github.get(url, *more)

    web = GitHub(slow)
    found: list[Any] = []
    threads = [
        threading.Thread(target=lambda: found.append(web.tree("o/lib", "v1.1.0")(PATH)))
        for _ in range(5)
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=10)
    assert found == [BEFORE.encode()] * 5
    assert len(calls) == 1
    # A failure is not asked again either: a scan has hundreds of questions for one server.
    github.refused = ("o/lib",)
    for _ in range(2):
        with pytest.raises(Unreadable):
            web.tags("o/lib", "v")
    assert len(calls) == 2


def test_what_shows_a_fix_is_kept_on_disk(github: FakeGitHub) -> None:
    record = advisory()
    first = github.web().fixes(record, LIB, "Go")
    assert (first.url, first.files.paths, len(first.lines)) == (FIX, (PATH,), 1)
    github.asked.clear()
    assert github.web().fixes(record, LIB, "Go") == first
    assert github.asked == []
    # Until the advisory changes, or the copy is not readable.
    [kept] = forkread.CACHE_DIR.iterdir()
    kept.write_text('{"lines": [{}]', encoding="utf-8")
    assert github.web().fixes(record, LIB, "Go") == first
    github.asked.clear()
    assert github.web().fixes({**record, "modified": "2026-07-01"}, LIB, "Go") == first
    assert github.asked
    # What was not found today may be there tomorrow.
    nothing = advisory(links=(), package="example.org/lib")
    assert not github.web().fixes(nothing, "example.org/lib", "Go")
    assert not any("example.org" in file.name for file in forkread.CACHE_DIR.iterdir())


# ----------------------------------------------------------------------------- git


@pytest.fixture
def repository(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Callable[..., str]:
    """A real one, which git reads instead of github.com/o/lib. Each commit gets a tag."""
    root = tmp_path / "remote" / "o" / "lib"
    root.mkdir(parents=True)

    def git(*args: str) -> str:
        who = ("-c", "user.name=x", "-c", "user.email=x@example.org", "-c", "commit.gpgsign=false")
        command = ["git", *who, *args]
        done = subprocess.run(command, cwd=root, check=True, capture_output=True, text=True)
        return done.stdout.strip()

    git("init", "-q")
    git("config", "core.autocrlf", "false")  # on Windows git changes the ends of the lines
    git("config", "uploadpack.allowFilter", "true")
    git("config", "uploadpack.allowAnySHA1InWant", "true")
    settings = {
        f"url.{(tmp_path / 'remote').as_uri()}/.insteadOf": "https://github.com/",
        "protocol.file.allow": "always",
        # What somebody likes to see must not change what is read.
        "color.ui": "always",
        "diff.external": "echo",
        "diff.mnemonicPrefix": "true",
        "diff.noprefix": "true",
        "diff.renames": "false",
        "log.showSignature": "true",
    }
    monkeypatch.setenv("GIT_CONFIG_COUNT", str(len(settings)))
    for i, (key, value) in enumerate(settings.items()):
        monkeypatch.setenv(f"GIT_CONFIG_KEY_{i}", key)
        monkeypatch.setenv(f"GIT_CONFIG_VALUE_{i}", value)

    def commit(message: str, files: dict[str, str | None]) -> str:
        for path, text in files.items():
            (root / path).parent.mkdir(parents=True, exist_ok=True)
            if text is None:
                (root / path).unlink()
            else:
                (root / path).write_text(text, encoding="utf-8", newline="")
        git("add", "-A")
        git("commit", "-q", "-m", message)
        git("tag", f"t{git('rev-list', '--count', 'HEAD')}")
        return git("rev-parse", "HEAD")

    return commit


def _refused(url: str, *_: Any) -> None:
    raise Unreadable(url)


def test_git_gives_the_diff_and_the_log_where_the_web_page_does_not(
    repository: Callable[..., str],
) -> None:
    first = repository("Start", {PATH: BEFORE, "README.md": "one"})
    fix = repository("Check the size (#12)\n\nMore.", {PATH: AFTER, "README.md": "two"})
    last = repository("Docs", {"README.md": "three"})
    web = GitHub(_refused)
    [changed] = parse_diff(web.diff(Commit("o", "lib", fix)))
    assert (changed.path, len(changed.removed), len(changed.added)) == (PATH, 2, 4)
    assert web.diff(Commit("o", "lib", last)) == ""  # nothing that runs
    log = web.log("o/lib", Release("1", first, "t1"), Release("3", last, "t3"))
    assert [(one, text.partition("\n")[0]) for one, text in log] == [
        (last, "Docs"),
        (fix, "Check the size (#12)"),
    ]
    assert web.log("o/lib", Release("9", first, "no-such-tag"), Release("3", last, "t3")) == []


def test_git_sees_a_file_that_the_fix_also_moves(repository: Callable[..., str]) -> None:
    repository("Start", {PATH: LATER, "ñ.py": BEFORE})
    moved = LATER.replace("str(parts)", "repr(parts)")
    fix = repository("Move it", {PATH: None, "lib/b.py": moved, "ñ.py": AFTER})
    one, other = parse_diff(GitHub(_refused).diff(Commit("o", "lib", fix)))
    assert (one.path, one.before) == ("lib/b.py", PATH)
    assert (one.removed, one.added) == (["return str(parts)"], ["return repr(parts)"])
    assert (other.path, len(other.added)) == ("ñ.py", 4)


COMMIT_FILES = {PATH: AFTER, "yarn.lock": "# yarn lockfile v1\n"}


@pytest.mark.parametrize(
    ("ask", "answer"),
    [
        (lambda fix: len(parse_diff(forkread._git_diff(fix))), 1),
        (lambda fix: bool(GitHub(_refused).ids("o/lib", [PATH], [fix.sha])), True),
        (lambda fix: len(fixevidence._git_files("https://github.com/o/lib", fix.sha) or ""), 2),
        (lambda fix: (rangecheck._git_diff(fix) or "").count("+++ "), 2),
        (lambda fix: rangecheck_locks._is_merge(fix), False),
        (lambda _: orgscan._git_lockfiles("o/lib"), {"yarn.lock": "# yarn lockfile v1\n"}),
    ],
    ids=["diff", "ids", "fix evidence", "range check", "is it a merge", "organization"],
)
def test_a_git_hook_does_not_lend_its_repository(
    ask: Callable[[Commit], object],
    answer: object,
    repository: Callable[..., str],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """In a linked worktree a hook runs with GIT_DIR, and git obeys it in any folder. There, up to
    0.117.0, a scan with --range-check or --fix-evidence left the main repository as bare."""
    repository("Start", {PATH: BEFORE})
    fix = Commit("o", "lib", repository("Check the size", COMMIT_FILES))
    mine = tmp_path / "mine"
    subprocess.run(["git", "init", "-q", str(mine)], check=True)
    linked = mine / ".git" / "worktrees" / "linked"
    linked.mkdir(parents=True)
    for name, text in (("commondir", "../.."), ("HEAD", "ref: refs/heads/x"), ("gitdir", "x")):
        (linked / name).write_text(f"{text}\n", encoding="utf-8")
    files = {p: p.read_bytes() for p in mine.rglob("*") if p.is_file()}
    monkeypatch.setenv("GIT_DIR", str(linked))
    monkeypatch.setenv("GIT_INDEX_FILE", str(linked / "index"))
    monkeypatch.setattr(rangecheck_locks, "_get_json", lambda _: None)
    assert ask(fix) == answer
    assert {p: p.read_bytes() for p in mine.rglob("*") if p.is_file()} == files


def test_git_is_not_asked_for_a_part_of_an_id(monkeypatch: pytest.MonkeyPatch) -> None:
    asked: list[str] = []
    monkeypatch.setattr(forkread, "Clone", asked.append)
    assert GitHub(_refused).diff(Commit("o", "lib", "abc1234")) == ""
    assert asked == []


def test_git_names_the_files_of_each_release(repository: Callable[..., str]) -> None:
    """Without the files themselves: a repository with a missing remote could not give them."""
    first = repository(
        "Start", {PATH: BEFORE, "ñ and b.py": "x\r\n", "same.py": "1", "c/d.py": "2"}
    )
    second = repository("More", {PATH: AFTER, "ñ and b.py": None, "new.py": "3"})
    web = GitHub(_refused)
    paths = [PATH, "ñ and b.py", "same.py", "new.py", "c"]
    ids = web.ids("o/lib", paths, [first, second])
    text = {path: [ids[commit, path] for commit in (first, second)] for path in paths}
    assert text == {
        PATH: [blob(BEFORE.encode()), blob(AFTER.encode())],
        "ñ and b.py": [blob(b"x\r\n"), ""],
        "same.py": [blob(b"1")] * 2,
        "new.py": ["", blob(b"3")],
        "c": ["", ""],  # a folder is no file
    }
    both = (Release("1", first, "t1"), Release("2", second, "t2"))
    assert sorted(web.changed("o/lib", *both)) == [PATH, "new.py", "ñ and b.py"]
    # A file that is known to be missing is not asked for, and nothing is made up for a commit
    # that is not there.
    assert web.tree("O/Lib", first)("new.py") is None
    assert web.ids("o/lib", [PATH], ["f" * 40]) == {}
    assert web.ids("o/other", [PATH], [first]) == {}
    assert web.changed("o/other", *both) == []


def test_git_gets_each_list_once_and_a_failure_is_not_an_answer(
    repository: Callable[..., str], monkeypatch: pytest.MonkeyPatch
) -> None:
    first = repository("Start", {PATH: BEFORE, "b.py": "1"})
    run, commands, broken = forkread.Clone.__call__, [], []

    def seen(self: Any, *args: str, stdin: str = "") -> str:
        commands.append(args[0])
        if args[0] in broken:
            raise subprocess.CalledProcessError(1, "git")
        return run(self, *args, stdin=stdin)

    monkeypatch.setattr(forkread.Clone, "__call__", seen)
    web = GitHub(_refused)
    for path in (PATH, "b.py", PATH):
        assert web.ids("o/lib", [path], [first])[first, path]
    assert commands.count("fetch") == 1
    broken.append("rev-parse")
    assert web.ids("o/lib", ["c.py"], [first]) == {}


def test_without_git_there_are_no_lists(monkeypatch: pytest.MonkeyPatch) -> None:
    def missing(*_: Any, **__: Any) -> None:
        raise FileNotFoundError("git")

    monkeypatch.setattr("subprocess.run", missing)
    web = GitHub(_refused)
    release = Release("1", sha("1"), "t1")
    assert web.ids("o/lib", [PATH], [sha("1")]) == {}
    assert web.changed("o/lib", release, release) == []
    assert web.log("o/lib", release, release) == []
    assert web.diff(Commit("o", "lib", sha("1"))) == ""


def test_the_same_text_is_downloaded_once(github: FakeGitHub) -> None:
    web = github.web()
    commits = [sha("v1.0.0"), sha("v1.1.0")]
    web._ids.update({("o/lib", c, PATH): blob(BEFORE.encode()) for c in commits})
    assert [web.tree("o/lib", c)(PATH) for c in commits] == [BEFORE.encode()] * 2
    assert len(github.asked) == 1


# ---------------------------------------------------------------- the project's own copy


def test_a_part_of_a_repository_is_found_by_the_end_of_its_paths() -> None:
    files = {"Process.php": b"process", "Pipes/Unix.php": b"unix"}
    asked: list[str] = []
    read = by_the_end(lambda path: asked.append(path) or files.get(path))
    assert read("src/Component/Process/Process.php") == b"process"
    asked.clear()
    assert read("src/Component/Process/Pipes/Unix.php") == b"unix"
    assert asked == ["Pipes/Unix.php"]  # it knows by now where the package starts
    assert read("src/Component/Process/Other.php") is None


def _fork(module: str, version: str) -> Elsewhere:
    return Elsewhere(
        LIB, "Go", "go.mod", f"the fork {module} {version}", fork=module, built=version
    )


def _git(where: str) -> Elsewhere:
    return Elsewhere("lib", "PyPI", "requirements.txt", where)


@pytest.mark.parametrize(
    ("one", "tree"),
    [
        (_fork("github.com/me/lib", "v1.1.0-me.1"), "me/lib/v1.1.0-me.1"),
        (_fork("github.com/me/lib/v2", "v2.0.0+incompatible"), "me/lib/v2.0.0"),
        (_fork("github.com/me/all/lib/v2", "v2.0.1"), "me/all/lib/v2.0.1"),
        (_fork("github.com/me/lib", "v0.0.0-20230904120000-0123456789ab"), "me/lib/0123456789ab"),
        (_git("git, github.com/me/lib at 0123456789ab"), "me/lib/0123456789ab"),
        (_git("git, github.com/me/lib at some/branch"), "me/lib/some/branch"),
        (_git("git, github.com/me/lib"), "me/lib/HEAD"),
        (_git("git, gitlab.com/me/lib at 0123456789ab"), None),
        (_git("the file lib-1.0.tar.gz"), None),
        (_fork("example.org/me/lib", "v1.0.0"), None),
    ],
)
def test_where_the_code_is(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, one: Elsewhere, tree: str | None
) -> None:
    monkeypatch.setenv("GOMODCACHE", str(tmp_path))
    github = FakeGitHub()
    code = code_of(one, tmp_path, GitHub(github.get))
    if code is None:
        assert tree is None
    else:
        code[1]("a.py")
        assert github.asked == [f"https://raw.githubusercontent.com/{tree}/a.py"]


def test_the_code_on_this_computer(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """A folder in go.mod, and the copy that Go keeps of a fork that GitHub does not show."""
    github = FakeGitHub()
    (tmp_path / "third_party" / "lib").mkdir(parents=True)
    (tmp_path / "third_party" / "lib" / "a.go").write_text("package lib", encoding="utf-8")
    (tmp_path / "secret").write_text("secret", encoding="utf-8")
    local = Elsewhere(LIB, "Go", "go.mod", "the folder ./third_party/lib", fork=".")
    code = code_of(local, tmp_path, GitHub(github.get))
    assert code is not None
    assert code[1]("sub/lib/a.go") == b"package lib"
    assert code[1]("../../secret") is None

    monkeypatch.setenv("GOPATH", str(tmp_path / "go"))
    monkeypatch.delenv("GOMODCACHE", raising=False)
    kept = tmp_path / "go" / "pkg" / "mod" / "github.com" / "!me" / "lib@v1.0.0"
    kept.mkdir(parents=True)
    (kept / "a.go").write_text("package kept", encoding="utf-8")
    code = code_of(_fork("github.com/Me/lib", "v1.0.0"), tmp_path, GitHub(github.get))
    assert code is not None
    assert (code[0], code[1]("a.go"), github.asked) == ("lib", b"package kept", [])
    monkeypatch.setattr(forkread, "MAX_FILE", 3)
    with pytest.raises(Unreadable):
        code[1]("a.go")


# ------------------------------------------------------------------------- the scan

COMMIT = "0123456789ab"
FORK = f"the fork github.com/me/lib v0.0.0-20250101000000-{COMMIT}"
GO_MOD = f"""module example.org/app

go 1.22

require github.com/o/lib v1.1.0

replace github.com/o/lib => github.com/me/lib v0.0.0-20250101000000-{COMMIT}
"""
GEMFILE = f"""GIT
  remote: https://github.com/me/lib.git
  revision: {COMMIT}{"0" * 28}
  specs:
    lib (1.1.0)

GEM
  remote: https://rubygems.org/
  specs:

DEPENDENCIES
  lib!
"""
# Somebody added a line to each: they are the files of no release.
MY_BEFORE, MY_AFTER = "import os\n" + BEFORE, "import os\n" + AFTER


@pytest.fixture
def advisories(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, Any]]:
    """OSV.dev's records, all about one package."""
    known: list[dict[str, Any]] = []

    def batch(asked: list[tuple[str, str, str]], *_: Any) -> dict[str, Any]:
        named = {r["affected"][0]["package"]["name"]: known for r in known}
        return {"results": [{"vulns": named.get(name, [])} for name, _, _ in asked]}

    monkeypatch.setattr(osv, "query_osv_batch", batch)
    monkeypatch.setattr(osv, "osv_ids", lambda asked: [[r["id"] for r in known] for _ in asked])
    monkeypatch.setattr(osv, "osv_records", lambda *_: known)
    monkeypatch.setattr(forkread, "osv_records", lambda *_: known)
    monkeypatch.setattr("depquiet.rangecheck_locks.LockSources.released", lambda *_: None)
    return known


def scanned(project: Path, capsys: pytest.CaptureFixture[str], *more: str) -> dict[str, Any]:
    capsys.readouterr()
    code = main(["--path", str(project), "--json", *more])
    return {**json.loads(capsys.readouterr().out), "exit": code}


def printed(project: Path, capsys: pytest.CaptureFixture[str]) -> str:
    capsys.readouterr()
    main(["--path", str(project)])
    return " ".join(capsys.readouterr().out.split())


@pytest.fixture
def go_project(tmp_path: Path, github: FakeGitHub, advisories: list) -> Callable[[str], Path]:
    """A project that builds the fork me/lib, with the text given as its lib/a.py."""
    project = tmp_path / "project"
    project.mkdir()
    (project / "go.mod").write_text(GO_MOD, encoding="utf-8")
    sums = f"github.com/me/lib v0.0.0-20250101000000-{COMMIT} h1:x=\n"
    (project / "go.sum").write_text(sums, encoding="utf-8")
    code = 'package main\n\nimport "github.com/o/lib"\n\nfunc main() { lib.Parse() }\n'
    (project / "main.go").write_text(code, encoding="utf-8")
    advisories.append(advisory())

    def build(text: str) -> Path:
        github.trees["me/lib"] = {COMMIT: {PATH: text}}
        return project

    return build


@pytest.mark.elsewhere_lookups
@pytest.mark.parametrize(
    ("text", "same_as", "removed", "words"),
    [
        (BEFORE, "1.1.0", [0, 0], "lib/a.py is still as in 1.1.0"),
        (MY_BEFORE, "", [2, 2], "2 of 2 lines that 6669780 removes are still in lib/a.py"),
    ],
)
def test_a_fork_that_lacks_a_fix_gets_an_ordinary_alert(
    go_project: Callable[[str], Path],
    capsys: pytest.CaptureFixture[str],
    text: str,
    same_as: str,
    removed: list[int],
    words: str,
) -> None:
    project = go_project(text)
    data = scanned(project, capsys)
    [one] = data["results"]
    assert (one["cve"], one["verdict"], data["exit"]) == ("CVE-2026-1", "action", 1)
    assert (one["fix_version"], one["locked_from"], one["by_code"]) == ("1.1.1", FORK, True)
    about = one["assessment"]["observations"][0]
    assert about == f"depquiet compared the code of {LIB} with the fix of CVE-2026-1."
    assert one["fix_reading"] == {
        "verdict": "lacks",
        "fix": FIX,
        "files": [PATH],
        "same_as": same_as,
        "removed_lines_found": removed,
        "added_lines_found": [0, 4 if removed[1] else 0],
    }
    assert (data["not_checked"], data["checked_in_code"], data["partial"]) == ([], [], False)
    counts = {"locked": 1, "with_alerts": 1, "without_alerts": 0, "not_checked": 0}
    assert data["packages"] == counts
    # A report that is made from the saved scan says the same.
    found = find_cve_in_json(data, "CVE-2026-1")
    assert found is not None
    [signal] = [s for s in explain_triage(found).signals if s.name == "Fix in the code"]
    assert (signal.value, signal.effect) == ("lacks", "escalated")
    assert signal.detail.endswith(FIX)

    report = printed(project, capsys)
    assert f"from {FORK}: update it there" in report
    assert f"its code lacks the fix: {words}" in report
    result = engine.scan(project)
    summary, page = render_summary(result), render_html(result)
    assert f"`{LIB}` is taken from {FORK}.\n" in summary
    assert f"- CVE-2026-1: its code lacks the fix: {words}" in summary
    assert f"from {FORK}: its code lacks the fix: {words}" in page


@pytest.mark.elsewhere_lookups
def test_a_fork_that_has_the_fix_gets_no_alert(
    go_project: Callable[[str], Path], capsys: pytest.CaptureFixture[str]
) -> None:
    """It is named, so that anybody can look, and is not counted as noise taken away."""
    project = go_project(MY_AFTER)
    data = scanned(project, capsys)
    assert (data["results"], data["not_checked"], data["exit"]) == ([], [], 0)
    assert (data["partial"], data["packages"]["without_alerts"]) == (False, 1)
    [one] = data["checked_in_code"]
    assert (one["package"], one["ecosystem"], one["lockfile"]) == (LIB, "Go", "go.mod")
    [read] = one["advisories"]
    assert (read["id"], read["verdict"], read["fix"]) == ("GHSA-aaaa-bbbb-cccc", "has", FIX)
    assert (read["removed_lines_found"], read["added_lines_found"]) == ([0, 2], [4, 4])

    report = printed(project, capsys)
    assert "No vulnerabilities found in 1 locked package." in report
    assert "CHECKED IN THE CODE: 1 package" in report
    assert f"{FORK} does not have the bug of 1 advisory: GHSA-aaaa-bbbb-cccc" in report

    result = engine.scan(project)
    summary, page = render_summary(result), render_html(result)
    assert "Checked in the code: 1 package with no release to compare" in summary
    assert "[GHSA-aaaa-bbbb-cccc](https://github.com/advisories/GHSA-aaaa-bbbb-cccc)" in summary
    assert "its code has the fix: 4 of 4 lines that 6669780 adds are in lib/a.py" in page
    assert f'<a href="{FIX}">the fix</a>' in page

    answer = mcp_server.triage_alerts(str(project))
    assert answer["checked_in_code"] == data["checked_in_code"]


@pytest.mark.elsewhere_lookups
def test_a_scan_of_two_ecosystems_says_it_too(
    go_project: Callable[[str], Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    project = go_project(AFTER)
    (project / "package.json").write_text("{}", encoding="utf-8")
    (project / "package-lock.json").write_text('{"packages": {}}', encoding="utf-8")
    monkeypatch.setattr(engine, "run_npm_audit", lambda _: {"vulnerabilities": {}})
    result = engine.scan(project)
    assert result.package_manager == "npm+osv"
    assert [one.package for one in result.checked_in_code] == [LIB]


@pytest.mark.elsewhere_lookups
def test_the_release_to_update_to_is_the_one_of_its_own_line(
    go_project: Callable[[str], Path], advisories: list, capsys: pytest.CaptureFixture[str]
) -> None:
    """go.mod asks for 1.1.0, and the advisory has a fix for 0.9 too."""
    line = ({"introduced": "0"}, {"fixed": "0.9.9"}, {"introduced": "1.0.0"}, {"fixed": "1.1.1"})
    advisories[:] = [advisory(*line)]
    [one] = scanned(go_project(BEFORE), capsys)["results"]
    assert one["fix_version"] == "1.1.1"


@pytest.mark.elsewhere_lookups
def test_a_fork_that_seems_to_lack_a_fix_is_for_review(
    go_project: Callable[[str], Path], github: FakeGitHub, capsys: pytest.CaptureFixture[str]
) -> None:
    """The fix only adds lines: without them, the code around them is all there is to see."""
    guard = "    if not parts[0].isdigit():\n        raise ValueError(text)\n    size ="
    guarded = BEFORE.replace("    size =", guard)
    for tag in ("v1.1.1", "v1.2.0"):
        github.release("o/lib", tag, {PATH: guarded})
    github.diffs[f"{FIX}.diff"] = diff_of({PATH: (BEFORE, guarded)})
    project = go_project(MY_BEFORE)
    data = scanned(project, capsys)
    [one] = data["results"]
    assert (one["verdict"], data["exit"]) == ("review", 0)
    expected = "its code seems to lack the fix: 0 of 2 lines that 6669780 adds are in lib/a.py"
    assert expected in printed(project, capsys)
    assert f"- CVE-2026-1: {expected}" in render_summary(engine.scan(project))


@pytest.mark.elsewhere_lookups
def test_what_the_code_does_not_tell_stays_unchecked(
    go_project: Callable[[str], Path],
    github: FakeGitHub,
    advisories: list,
    capsys: pytest.CaptureFixture[str],
) -> None:
    data = scanned(go_project(OTHER), capsys)
    assert [n["advisories"] for n in data["not_checked"]] == [["GHSA-aaaa-bbbb-cccc"]]
    assert (data["results"], data["checked_in_code"], data["partial"]) == ([], [], True)
    # Next to an alert, what is left are the others.
    unfixed = advisory({"introduced": "0"}, links=())
    advisories.append({**unfixed, "id": "GHSA-dddd-eeee-ffff", "aliases": []})
    data = scanned(go_project(BEFORE), capsys)
    assert [r["cve"] for r in data["results"]] == ["CVE-2026-1"]
    [left] = data["not_checked"]
    assert left["advisories"] == ["GHSA-dddd-eeee-ffff"]
    assert "It may lack the fix of 1 more advisory:" in left["why"]
    # When GitHub does not answer, nothing is known.
    github.down = ("raw.githubusercontent.com/me/lib",)
    data = scanned(go_project(BEFORE), capsys)
    assert (len(data["not_checked"][0]["advisories"]), data["results"]) == (2, [])
    why = "raw.githubusercontent.com did not answer (timed out), so not all the code from git was"
    assert why in printed(go_project(BEFORE), capsys)


@pytest.fixture
def gem_project(tmp_path: Path, github: FakeGitHub, advisories: list) -> Callable[[str], Path]:
    """A project with lib 1.1.0 from a fork: every scanner reports it by its number."""
    project = tmp_path / "project"
    project.mkdir()
    (project / "Gemfile.lock").write_text(GEMFILE, encoding="utf-8")
    (project / "Gemfile").write_text('gem "lib"\n', encoding="utf-8")
    (project / "app.rb").write_text('require "lib"\n', encoding="utf-8")
    advisories.append(advisory(package="lib", ecosystem="RubyGems"))

    def lock(text: str) -> Path:
        github.trees["me/lib"] = {COMMIT: {PATH: text}}
        return project

    return lock


@pytest.mark.parametrize(
    ("text", "verdict", "reasons", "seen"),
    [
        (
            LATER,
            "filtered",
            ["fixed_in_code"],
            "its code does not have the bug: lib/a.py is as in 1.2.0",
        ),
        (MY_AFTER, "filtered", ["fixed_in_code"], "its code has the fix: 4 of 4 lines"),
        (BEFORE, "action", [], "its code lacks the fix: lib/a.py is still as in 1.1.0"),
        (OTHER, "review", [], "A fork can have the fix and keep the old number"),
    ],
)
def test_the_code_decides_about_an_alert_of_a_fork(
    gem_project: Callable[[str], Path],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    text: str,
    verdict: str,
    reasons: list[str],
    seen: str,
) -> None:
    monkeypatch.setattr(elsewhere, "is_fork", lambda _: True)
    data = scanned(gem_project(text), capsys)
    [one] = data["results"]
    assert (one["verdict"], one["reasons"]) == (verdict, reasons)
    [about, *_] = one["evidence"]["observations"]
    assert seen in about
    assert ("so look for it there" in about) == (verdict == "review")
    assert ("by_code" in one, one["version"]) == (False, "1.1.0")

    result = engine.scan(gem_project(text))
    said = result.results[0].vuln.fix_reading
    shown = said.text if said else "a fork, which may have the fix"
    assert f"from git, github.com/me/lib at {COMMIT}: {shown}</td>" in render_html(result)
    summary = render_summary(result)
    assert ("A fork may have the fix" in summary) == (verdict == "review")
    assert ("What its code shows" in summary) == (verdict == "action")


def test_each_alert_gets_the_answer_of_its_own_advisory(
    gem_project: Callable[[str], Path], advisories: list
) -> None:
    other = advisory(package="lib", ecosystem="RubyGems", links=("https://example.org",))
    more = {"id": "GHSA-new", "aliases": ["CVE-2026-2"], "published": "2026-12-01T00:00:00Z"}
    advisories.append({**other, **more})
    found = {r.vuln.cve: r.verdict.value for r in engine.scan(gem_project(AFTER)).results}
    assert found == {"CVE-2026-1": "filtered", "CVE-2026-2": "action"}


def test_when_osv_dev_does_not_give_the_advisory_the_alert_stays(
    gem_project: Callable[[str], Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    project = gem_project(AFTER)
    assert [r.verdict.value for r in engine.scan(project).results] == ["filtered"]

    def down(*_: Any) -> None:
        raise ScanError("OSV.dev did not answer")

    monkeypatch.setattr(forkread, "osv_records", down)
    [one] = engine.scan(project).results
    assert (one.verdict.value, one.vuln.fix_reading) == ("action", None)


def test_a_known_exploited_bug_that_the_code_has_fixed_is_for_review(
    gem_project: Callable[[str], Path],
) -> None:
    """Not ACTION, as there is nothing to update; and not hidden, in case the code is misread."""
    entry = KevEntry("CVE-2026-1", "O", "Lib", "x", "2026-01-01", "2026-01-22", "Update", False)
    for text, verdict in ((AFTER, "review"), (BEFORE, "action")):
        result = engine.scan(gem_project(text))
        apply_kev(result, KevCatalog({"CVE-2026-1": entry}))
        assert [r.verdict.value for r in result.results] == [verdict]
    # A policy of the project's own can ask for more, and that stays.
    result = engine.scan(gem_project(AFTER))
    result.results[0].verdict = Verdict.ACTION
    apply_kev(result, KevCatalog({"CVE-2026-1": entry}))
    assert result.results[0].verdict == Verdict.ACTION


@pytest.fixture
def python_project(tmp_path: Path, github: FakeGitHub, advisories: list) -> Callable[[str], Path]:
    """A project whose requirements.txt gives a commit of a fork, and no number."""
    project = tmp_path / "project"
    project.mkdir()
    line = f"lib @ git+https://github.com/me/lib@{COMMIT}\n"
    (project / "requirements.txt").write_text(line, encoding="utf-8")
    (project / "app.py").write_text("import lib\n", encoding="utf-8")
    advisories.append(advisory(package="lib", ecosystem="PyPI"))

    def require(text: str) -> Path:
        github.trees["me/lib"] = {COMMIT: {PATH: text}}
        return project

    return require


@pytest.mark.elsewhere_lookups
def test_a_commit_in_a_requirements_file_is_read_without_pip_audit(
    python_project: Callable[[str], Path],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Up to 0.117.0 a file with nothing else was "nothing scanned"."""
    monkeypatch.setattr(run_pip_audit.__module__ + ".shutil.which", lambda _: None)
    monkeypatch.setattr(elsewhere, "is_fork", lambda _: True)
    [one] = scanned(python_project(BEFORE), capsys)["results"]
    seen = (one["verdict"], one["version"], one["manifest"], one["by_code"])
    assert seen == ("action", COMMIT, "requirements.txt", True)
    assert "from_fork" not in one  # that is about a number, and it has none


def test_the_number_that_pip_gives_a_commit_does_not_hide_where_it_is_from(
    python_project: Callable[[str], Path],
    github: FakeGitHub,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    bug = {"id": "PYSEC-2026-1", "aliases": ["CVE-2026-1"], "fix_versions": ["1.1.1"]}
    report = {
        "dependencies": [{"name": "lib", "version": "1.1.0", "vulns": [bug]}],
        "depquiet_resolved": True,
    }
    monkeypatch.setattr(engine, "run_pip_audit", lambda _: report)
    project = python_project(AFTER)
    [one] = scanned(project, capsys)["results"]
    assert (one["verdict"], one["reasons"]) == ("filtered", ["fixed_in_code"])
    assert one["locked_from"] == f"git, github.com/me/lib at {COMMIT}"
    # Offline, nobody is asked.
    github.asked.clear()
    [one] = scanned(project, capsys, "--offline")["results"]
    assert (one["verdict"], github.asked) == ("action", [])


def test_the_worst_advisories_are_read_first(
    github: FakeGitHub, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    github.trees["me/lib"] = {COMMIT: {PATH: BEFORE}}
    low = {**advisory(), "id": "GHSA-low", "database_specific": {"severity": "LOW"}}
    unknown = {**advisory(), "id": "GHSA-unknown", "database_specific": {}}
    one = _fork("github.com/me/lib", f"v0.0.0-20250101000000-{COMMIT}")
    asked = [(one, record) for record in (unknown, low, advisory())]
    assert len(forkread.read_code(asked, tmp_path, github.web())) == 3
    monkeypatch.setattr(forkread, "MAX_QUESTIONS", 1)
    [first] = forkread.read_code(asked, tmp_path, github.web())
    assert first == (one, "GHSA-aaaa-bbbb-cccc")
    assert forkread.read_code([], tmp_path, github.web()) == {}


@pytest.mark.parametrize("git", [True, False])
def test_a_php_package_is_a_part_of_the_repository_that_fixes_it(
    github: FakeGitHub, tmp_path: Path, git: bool
) -> None:
    """symfony/process has no copy of symfony/symfony's paths: Process.php is at its root."""
    github.git = git
    path = "src/Component/Process/Process.php"
    for tag, text in (("v1.1.0", BEFORE), ("v1.1.1", AFTER)):
        github.release("symfony/symfony", tag, {path: text})
    url = f"https://github.com/symfony/symfony/commit/{sha('fix')}"
    github.diffs[f"{url}.diff"] = diff_of({path: (BEFORE, AFTER)})
    github.trees["symfony/process"] = {COMMIT: {"Process.php": BEFORE}}
    where = f"git, github.com/symfony/process at {COMMIT}"
    one = Elsewhere("symfony/process", "Packagist", "composer.lock", where, branch="dev-main")
    record = advisory(package="symfony/process", ecosystem="Packagist", links=(url,))
    [reading] = forkread.read_code([(one, record)], tmp_path, github.web()).values()
    assert (reading.verdict, reading.same_as) == ("lacks", "1.1.0" if git else "")


# ----------------------------------------------------------------------- the words

ONE, SIX = "1 of 1 line that 6669780", "6 of 6 lines that 6669780"
TWO, THREE = "0.go and 1 more file", "0.go and 2 more files"


@pytest.mark.parametrize(
    ("reading", "text"),
    [
        (("has", 1, "1.2.0"), "does not have the bug: 0.go is as in 1.2.0"),
        (("has", 2, ""), f"does not have the bug: {TWO} are as in releases without it"),
        (("lacks", 1, "1.1.0"), "lacks the fix: 0.go is still as in 1.1.0"),
        (("lacks", 2, "1.1.0"), f"lacks the fix: {TWO} are still as in 1.1.0"),
        (
            ("seems to lack", 3, ""),
            f"seems to lack the fix: {THREE} are still as in releases without it",
        ),
        (("has", 3, "", (0, 0), (1, 1)), f"has the fix: {ONE} adds is in {THREE}"),
        (
            ("has", 1, "", (0, 2), (6, 6)),
            f"has the fix: {SIX} adds are in 0.go, and 0 of the 2 that it removes",
        ),
        (("lacks", 2, "", (6, 6), (0, 0)), f"lacks the fix: {SIX} removes are still in {TWO}"),
        (
            ("lacks", 1, "", (1, 1), (0, 3)),
            f"lacks the fix: {ONE} removes is still in 0.go, and 0 of the 3 that it adds",
        ),
        (
            ("seems to lack", 1, "", (0, 0), (0, 3)),
            "seems to lack the fix: 0 of 3 lines that 6669780 adds are in 0.go",
        ),
    ],
)
def test_the_evidence_in_words(reading: tuple[Any, ...], text: str) -> None:
    verdict, files, *more = reading
    found = FixReading(verdict, FIX, tuple(f"{i}.go" for i in range(files)), *more)
    assert found.text == f"its code {text}"
    assert FixReading.from_dict(json.loads(json.dumps(found.to_dict()))) == found


def test_a_saved_reading_that_is_not_one() -> None:
    assert FixReading.from_dict(None) is None
    for raw in ("has", {}, {"verdict": "has", "removed_lines_found": [1]}):
        with pytest.raises(ValueError, match="fix reading"):
            FixReading.from_dict(raw)
