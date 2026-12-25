"""Code from git is compared with an advisory's fix: it has it, it lacks it, or nobody can tell.

"Has the fix" hides an alert, so most of these tests are about when it must not be said.
"""

from __future__ import annotations

from typing import Any

import pytest

from depquiet import forkcheck, forkread
from depquiet.forkcheck import (
    HAS,
    LACKS,
    SEEMS,
    UNKNOWN,
    Change,
    Files,
    Fix,
    Fixes,
    Release,
    boundaries,
    by_files,
    by_lines,
    compare,
    find_fixes,
    judge,
    parse_diff,
    releases,
    tell_apart,
)
from depquiet.forkread import GitHub, Unreadable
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


@pytest.fixture
def github(monkeypatch: pytest.MonkeyPatch) -> FakeGitHub:
    """``o/lib``: 1.0.0 and 1.1.0 have the bug, 1.1.1 and 1.2.0 have the fix."""
    fake = FakeGitHub()
    for tag, text in (("v1.0.0", BEFORE), ("v1.1.0", BEFORE), ("v1.1.1", AFTER), ("v1.2.0", LATER)):
        fake.release("o/lib", tag, {PATH: text})
    fake.diffs[f"{FIX}.diff"] = diff_of({PATH: (BEFORE, AFTER)})
    monkeypatch.setattr(forkread, "_git_diff", lambda commit: "")
    return fake


def said(
    github: FakeGitHub, code: str | dict[str, str] | None, record: dict[str, Any] | None = None
) -> forkcheck.Reading:
    """The answer about a copy of lib/a.py, or of several files."""
    files = {PATH: code} if isinstance(code, str) else code or {}
    record = record or advisory()
    web = github.web()
    fixes = find_fixes(record, record["affected"][0]["package"]["name"], "Go", web)
    here = {path: text.encode() for path, text in files.items()}
    return judge(fixes, here.get, web)


# ----------------------------------------------------------------- by the files of the fix


@pytest.mark.parametrize(
    ("code", "verdict", "same_as"),
    [
        (BEFORE, LACKS, "1.1.0"),
        (AFTER, HAS, "1.1.1"),
        (LATER, HAS, "1.2.0"),
        (None, UNKNOWN, ""),
    ],
)
def test_the_file_of_a_release_says_it_all(
    github: FakeGitHub, code: str | None, verdict: str, same_as: str
) -> None:
    found = said(github, code)
    assert (found.verdict, found.same_as) == (verdict, same_as)
    assert found.fix == (FIX if verdict != UNKNOWN else "")


def test_a_file_that_releases_with_and_without_the_bug_share_says_nothing(
    github: FakeGitHub,
) -> None:
    """The bug came with 1.1.0, in another file. So 1.0.0 has the same lib/a.py, and no bug."""
    record = advisory({"introduced": "1.1.0"}, {"fixed": "1.1.1"})
    assert said(github, BEFORE, record).verdict == UNKNOWN
    assert said(github, AFTER, record).verdict == HAS


def _two_files(github: FakeGitHub) -> None:
    """The fix changes b.py too, and 1.2.0 changes only that one."""
    fixes = {PATH: (BEFORE, AFTER), "lib/b.py": ("old = check(1, 2)\n", "new = check(3, 4)\n")}
    github.diffs[f"{FIX}.diff"] = diff_of(fixes)
    for tag, which in (("v1.0.0", 0), ("v1.1.0", 0), ("v1.1.1", 1), ("v1.2.0", 1)):
        github.release("o/lib", tag, {path: texts[which] for path, texts in fixes.items()})
    github.trees["o/lib"][sha("v1.0.0")]["lib/b.py"] = "older = check(0, 0)\n"
    github.trees["o/lib"][sha("v1.2.0")]["lib/b.py"] = "new = check(3, 4)\nmore = check(5, 6)\n"


@pytest.mark.parametrize(
    ("a", "b", "verdict", "same_as"),
    [
        (BEFORE, "old = check(1, 2)\n", LACKS, "1.1.0"),
        # Between two releases, each file can be the one of another release.
        (BEFORE, "older = check(0, 0)\n", LACKS, "1.0.0"),
        (LATER, "new = check(3, 4)\nmore = check(5, 6)\n", HAS, ""),
        # Half of the fix is not the fix.
        (AFTER, "old = check(1, 2)\n", UNKNOWN, ""),
        (BEFORE, "new = check(3, 4)\n", UNKNOWN, ""),
    ],
)
def test_all_the_files_of_a_fix_count(
    github: FakeGitHub, a: str, b: str, verdict: str, same_as: str
) -> None:
    _two_files(github)
    found = said(github, {PATH: a, "lib/b.py": b})
    assert (found.verdict, found.same_as) == (verdict, same_as)


def test_a_file_that_a_branch_did_not_have_to_change_does_not_count_for_the_fix() -> None:
    """On the main branch the fix changed both. 0.9.1 needed only a.py, and kept the old b.py."""
    files = Files(
        ("a.py", "b.py"),
        {"1.0.0": (_id("a0"), _id("b0")), "0.9.0": (_id("a9"), _id("b0"))},
        {"1.1.0": (_id("a1"), _id("b1")), "0.9.1": (_id("a91"), _id("b0"))},
    )
    fixes = Fixes(files=files, url=FIX)

    def said_of(a: str, b: str) -> str:
        here = {"a.py": a.encode(), "b.py": b.encode()}
        return by_files(fixes, here.get, GitHub()).verdict

    assert said_of("a91", "b0") == HAS  # it is 0.9.1
    assert said_of("a1", "b0") == UNKNOWN  # only half of the fix of the main branch
    assert said_of("a0", "b0") == LACKS


def _id(text: str) -> str:
    return forkcheck.blob(text.encode())


def test_a_file_that_is_the_same_in_all_the_releases_is_left_out(github: FakeGitHub) -> None:
    """The commit touched it and a later one undid that, so the fork's own copy does not matter."""
    _two_files(github)
    for tree in github.trees["o/lib"].values():
        tree["lib/b.py"] = "same = everywhere(1)\n"
    found = said(github, {PATH: BEFORE, "lib/b.py": OTHER})
    assert (found.verdict, found.files, found.same_as) == (LACKS, (PATH,), "1.1.0")


def test_a_file_that_the_fix_renames(github: FakeGitHub) -> None:
    diff = github.diffs[f"{FIX}.diff"]
    github.diffs[f"{FIX}.diff"] = diff.replace(f"+++ b/{PATH}", "+++ b/lib/new.py")
    for tag, text in (("v1.1.1", AFTER), ("v1.2.0", LATER)):
        github.release("o/lib", tag, {"lib/new.py": text})
    found = said(github, BEFORE)
    assert (found.verdict, found.same_as) == (LACKS, "1.1.0")
    found = said(github, {"lib/new.py": AFTER})
    assert (found.verdict, found.same_as) == (HAS, "1.1.1")


def test_a_release_can_be_left_out_of_all_that_is_known(github: FakeGitHub) -> None:
    """The measurement asks about it as if it were a fork."""
    found = find_fixes(advisory(), LIB, "Go", github.web(), without="1.2.0")
    assert (set(found.files.affected), set(found.files.clean)) == ({"1.0.0", "1.1.0"}, {"1.1.1"})
    assert not find_fixes(advisory(), LIB, "Go", github.web(), without="1.1.1")


def test_a_file_that_the_fix_creates_is_missing_before_it(github: FakeGitHub) -> None:
    made = "def check(size):\n    return size < MAX_SIZE\n"
    for tag in ("v1.1.1", "v1.2.0"):
        github.release("o/lib", tag, {"lib/new.py": made, "lib/c.py": "x = 1\n"})
    github.diffs[f"{FIX}.diff"] = diff_of({"lib/new.py": ("", made)})
    assert said(github, {"lib/new.py": made}).verdict == HAS
    # Nothing of the package is where it should be: this may be another repository.
    assert said(github, {}).verdict == UNKNOWN


# ----------------------------------------------------------------- by the lines of the fix


@pytest.mark.parametrize("git", [True, False])
@pytest.mark.parametrize(
    ("code", "verdict"),
    [
        # Whoever copies a fix can indent it in another way, or change what is around it.
        ("import os\n" + AFTER.replace("    ", "\t"), HAS),
        (BEFORE.replace("def parse", "def parse_it"), LACKS),
        # Half of a fix is no fix, and a rewrite says nothing.
        (AFTER.replace("    return parts[1 : size + 1]", "    return parts[1:size]"), UNKNOWN),
        (OTHER, UNKNOWN),
        ("", UNKNOWN),
    ],
)
def test_the_lines_say_it_when_somebody_changed_the_file(
    github: FakeGitHub, git: bool, code: str, verdict: str
) -> None:
    github.git = git
    found = said(github, code)
    assert (found.verdict, found.same_as) == (verdict, "")


def _change(old: int = 0, new: int = 0, beside: int = 0, path: str = "a.py", **more: Any) -> Change:
    def lines(what: str, n: int) -> frozenset[str]:
        return frozenset(f"{what} = something(long, {i})" for i in range(n))

    before = more.get("before", path)
    return Change(path, before, lines("old", old), lines("new", new), lines("beside", beside))


@pytest.mark.parametrize(
    ("change", "found", "verdict"),
    [
        (_change(old=4, new=10), {"new": 10}, HAS),
        (_change(old=10, new=10), {"new": 8, "old": 1}, HAS),
        (_change(old=10, new=10), {"new": 7}, UNKNOWN),
        (_change(old=10, new=10), {"new": 10, "old": 2}, UNKNOWN),
        (_change(old=10, new=10), {"old": 5, "new": 1}, LACKS),
        (_change(old=10, new=10), {"old": 5, "new": 2}, UNKNOWN),
        (_change(old=10, new=10), {"old": 4}, SEEMS),
        (_change(old=10, new=10), {"old": 1}, UNKNOWN),
        # A fix that only adds lines leaves nothing old to find, except what is next to them.
        (_change(new=5, beside=4), {"beside": 4}, SEEMS),
        (_change(new=5, beside=4), {"beside": 3}, UNKNOWN),
        (_change(new=5, beside=2), {"beside": 2}, UNKNOWN),
        # One that only removes them cannot be told from code that never had them.
        (_change(old=3), {}, UNKNOWN),
        (_change(old=3), {"old": 3}, LACKS),
    ],
)
def test_how_many_lines_are_enough(change: Change, found: dict[str, int], verdict: str) -> None:
    code = [line for what, n in found.items() for line in sorted(getattr(change, what))[:n]]
    assert compare([change], lambda _: "\n".join(["x", *code]).encode()).verdict == verdict


@pytest.mark.parametrize(
    ("line", "verdict"), [("return False", UNKNOWN), ("return is_valid(token, now)", HAS)]
)
def test_one_short_line_says_nothing(line: str, verdict: str) -> None:
    change = Change("a.py", "a.py", frozenset(), frozenset({line}), frozenset())
    assert compare([change], lambda _: line.encode()).verdict == verdict
    change = Change("a.py", "a.py", frozenset({line}), frozenset({"x = other(1, 2)"}), frozenset())
    old = compare([change], lambda _: line.encode()).verdict
    assert old == (SEEMS if verdict == UNKNOWN else LACKS)


def test_a_file_that_is_not_there_is_not_a_fix() -> None:
    changes = [_change(old=4, new=10), _change(old=1, path="gone.py")]
    code = "\n".join(changes[0].new).encode()
    reading = compare(changes, lambda path: code if path == "a.py" else None)
    assert (reading.verdict, reading.absent) == (UNKNOWN, 1)
    # Unless the fix itself is what creates it: then its lines are missing.
    changes = [_change(old=4, new=1), _change(new=2, path="new.py", before="")]
    code = "\n".join(changes[0].old).encode()
    reading = compare(changes, lambda path: code if path == "a.py" else None)
    assert (reading.verdict, reading.new) == (LACKS, (0, 3))


def test_a_renamed_file_is_read_under_its_old_name() -> None:
    change = _change(old=4, new=4, path="new/a.py", before="old/a.py")
    code = "\n".join(change.old).encode()
    assert compare([change], {"old/a.py": code}.get).verdict == LACKS


def test_all_the_parts_of_a_fix_are_needed_and_one_branch_is_enough() -> None:
    one, two = _change(old=4, new=4, path="a.py"), _change(old=4, new=4, path="b.py")
    fixed, open_ = "\n".join(one.new).encode(), "\n".join(one.old).encode()
    half = {"a.py": fixed, "b.py": open_}.get

    def fix(before: str, after: str, change: Change) -> Fix:
        return Fix(FIX, "lib", before, after, (change,))

    parts = (fix("1.0", "1.1", one), fix("1.0", "1.1", two))
    assert by_lines(parts, {"a.py": fixed, "b.py": fixed}.get).verdict == HAS
    assert by_lines(parts, half).verdict == UNKNOWN
    branches = (fix("1.0", "1.1", one), fix("2.0", "2.1", two))
    assert by_lines(branches, {"a.py": fixed, "b.py": b"x"}.get).verdict == HAS
    assert by_lines(branches, half).verdict == UNKNOWN  # one says yes and the other says no
    assert by_lines(branches, {"a.py": b"x", "b.py": open_}.get).verdict == LACKS


def test_lines_that_get_a_known_release_wrong_are_not_believed(github: FakeGitHub) -> None:
    """The advisory says that 1.3.0 has the bug too, and its code has every line of the fix. So
    those lines are not all of it. They still show that a release without them lacks it."""
    github.git = False
    github.release("o/lib", "v1.3.0", {PATH: LATER})
    github.release("o/lib", "v1.3.1", {PATH: LATER + "# and more\n"})
    record = advisory(
        {"introduced": "0"}, {"fixed": "1.1.1"}, {"introduced": "1.3.0"}, {"fixed": "1.3.1"}
    )
    assert said(github, AFTER, record).verdict == UNKNOWN
    assert said(github, BEFORE, record).verdict == LACKS
    # And the other way: 1.4.0 has the fix, in other words.
    github.release("o/lib", "v1.4.0", {PATH: BEFORE})
    assert said(github, BEFORE).verdict == UNKNOWN
    assert said(github, AFTER).verdict == HAS


# ------------------------------------------------------------- when no commit is linked


@pytest.fixture
def unlinked(github: FakeGitHub) -> dict[str, Any]:
    """An advisory that names no commit. 1.1.1 changed five files, and one of them is the fix."""
    old = {
        PATH: BEFORE,
        "lib/b.py": "x = one(1, 2, 3)\n",
        "lib/c.py": "import os\nunused = True\n",
        "lib/about.py": '__version__ = "1.1.0"\n',
        "go.mod": "module o/lib\n",
        "a.md": "1",
    }
    new = {
        PATH: AFTER,
        "lib/b.py": "x = two(4, 5, 6)\n",
        "lib/c.py": "import os\n",
        "lib/about.py": '__version__ = "1.1.1"\n',
        "go.mod": "require x v2.0.0\n",
        "a.md": "2",
    }
    for tag, files in (("v1.0.0", old), ("v1.1.0", old), ("v1.1.1", new), ("v1.2.0", new)):
        github.release("o/lib", tag, files)
    github.trees["o/lib"].update(old=old, new=new)
    return advisory(links=())


@pytest.mark.parametrize(
    ("base", "changes", "verdict"),
    [
        ("old", {}, LACKS),
        ("new", {}, HAS),
        ("new", {PATH: "import os\n" + AFTER}, HAS),
        # Its own go.mod has none of the new lines: it is as good as the old one.
        ("old", {"go.mod": "module me/lib\n"}, LACKS),
        # That is not enough to say that the fix is there, or that it is not.
        ("new", {"go.mod": "module me/lib\n"}, UNKNOWN),
        # The number of a release is no fix, wherever it is.
        ("new", {"lib/about.py": '__version__ = "9.9.9"\n'}, HAS),
        ("old", {"lib/about.py": '__version__ = "9.9.9"\n'}, LACKS),
        # A file that only loses lines cannot be told from one that never had them.
        ("new", {"lib/c.py": "import os\nimport me\n"}, UNKNOWN),
        ("old", {"lib/c.py": "import os\nimport me\n"}, UNKNOWN),
        # In code, that is not as sure: the fix may be there in other words.
        ("old", {PATH: "import os\n" + BEFORE}, SEEMS),
        ("old", {PATH: AFTER}, UNKNOWN),
        ("old", {PATH: "import os\n" + AFTER}, UNKNOWN),
        ("new", {PATH: AFTER.replace("too short", "short")}, UNKNOWN),
        ("new", {"lib/b.py": OTHER}, UNKNOWN),
        ("new", {PATH: AFTER + BEFORE}, UNKNOWN),
    ],
)
def test_everything_that_a_release_changed_has_to_agree(
    github: FakeGitHub, unlinked: dict[str, Any], base: str, changes: dict[str, str], verdict: str
) -> None:
    found = said(github, {**github.trees["o/lib"][base], **changes}, unlinked)
    assert found.verdict == verdict
    if verdict != UNKNOWN:
        assert found.fix == "https://github.com/o/lib/compare/v1.1.0...v1.1.1"


@pytest.mark.parametrize(
    ("mine", "verdict"),
    [
        ({"version": "9.9.9", "left": "2.0.0"}, HAS),
        # Not 2.0.0. But 3.0.0 would have the fix too, and lines cannot compare numbers.
        ({"version": "9.9.9", "left": "1.0.0"}, UNKNOWN),
        ({"version": "9.9.9", "left": "3.0.0"}, UNKNOWN),
        ({"version": "1.1.0", "left": "1.0.0"}, LACKS),
    ],
)
def test_a_manifest_never_shows_on_its_own_that_a_fix_is_missing(
    github: FakeGitHub, mine: dict[str, str], verdict: str
) -> None:
    """The fix is a newer release of another package."""

    def manifest(version: str, left: str) -> dict[str, str]:
        text = f'{{\n  "version": "{version}",\n  "dependencies": {{"left": "{left}"}}\n}}\n'
        return {"package.json": text}

    old, new = ("1.1.0", "1.0.0"), ("1.1.1", "2.0.0")
    for version, left in (("1.0.0", "1.0.0"), old, new, ("1.2.0", "2.0.0")):
        github.release("o/lib", f"v{version}", manifest(version, left))
    assert said(github, manifest(**mine), advisory(links=())).verdict == verdict


def test_the_number_of_a_release_alone_says_nothing(github: FakeGitHub) -> None:
    for version in ("1.0.0", "1.1.0", "1.1.1", "1.2.0"):
        github.release("o/lib", f"v{version}", {PATH: f'VERSION = "{version}"\n'})
    assert said(github, 'VERSION = "9.9.9"\n', advisory(links=())).verdict == UNKNOWN


def test_two_branches_have_to_agree_about_a_file_of_the_forks_own(github: FakeGitHub) -> None:
    fixes = Fixes(
        files=Files((PATH,), {"1.1.0": (_id(BEFORE),)}, {"1.1.1": (_id(AFTER),)}),
        between=tuple(
            ("o/lib", *(Release(tag[1:], tag, tag) for tag in pair))
            for pair in (("v1.1.0", "v1.1.1"), ("v1.2.0", "v1.2.1"))
        ),
    )
    mine = {PATH: f"import os\n{LATER}".encode()}.get
    github.release("o/lib", "v1.2.1", {PATH: LATER + "import os\n"})
    assert by_files(fixes, mine, github.web()).verdict == HAS
    github.release("o/lib", "v1.2.1", {PATH: LATER + "and = something(else)\n"})
    assert by_files(fixes, mine, github.web()).verdict == UNKNOWN


def test_too_much_changed(
    github: FakeGitHub, unlinked: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(forkcheck, "MAX_CHANGED", 2)
    assert said(github, github.trees["o/lib"]["old"], unlinked).verdict == UNKNOWN


@pytest.mark.parametrize(
    ("package", "ecosystem", "links", "found"),
    [
        (LIB, "Go", (), [("o", "lib")]),
        (f"{LIB}/sub/v2", "Go", (), [("o", "lib")]),
        ("golang.org/x/net", "Go", (), [("golang", "net")]),
        ("example.org/lib", "Go", (), []),
        ("lib", "npm", ("https://github.com/o/lib",), [("o", "lib")]),
        ("lib", "npm", ("https://github.com/o/lib/security/advisories/GHSA-1",), [("o", "lib")]),
        ("lib", "npm", ("https://github.com/someone/proof-of-concept/blob/main/x",), []),
        ("a/lib", "Packagist", ("https://github.com/x/other",), []),
    ],
)
def test_the_repository_of_a_package(
    package: str, ecosystem: str, links: tuple[str, ...], found: list[tuple[str, str]]
) -> None:
    record = advisory(links=links, package=package, ecosystem=ecosystem)
    assert forkcheck._repositories(record, package, ecosystem) == found


# ------------------------------------------------------------------------ the commit


def test_a_commit_that_does_not_tell_the_releases_apart_is_not_a_fix(github: FakeGitHub) -> None:
    """The one that brought the bug, a test, and one that is hardly what the release changed."""
    github.git = False
    more = "".join(f"line_{i} = something(else, {i})\n" for i in range(7))
    for changes in (
        {PATH: (OTHER, BEFORE)},
        {"tests/a.py": (BEFORE, AFTER)},
        {PATH: (BEFORE, AFTER + more)},
        {},
    ):
        github.diffs[f"{FIX}.diff"] = diff_of(changes)
        found = find_fixes(advisory(), LIB, "Go", github.web())
        assert not found and found == Fixes()


@pytest.mark.parametrize(("files", "used"), [(25, True), (26, False)])
def test_a_commit_of_many_files_is_not_compared(github: FakeGitHub, files: int, used: bool) -> None:
    names = [f"lib/{i}.py" for i in range(files)]
    for tag, text in (("v1.1.0", BEFORE), ("v1.1.1", AFTER)):
        github.release("o/lib", tag, dict.fromkeys(names, text))
    github.diffs[f"{FIX}.diff"] = diff_of(dict.fromkeys(names, (BEFORE, AFTER)))
    assert bool(find_fixes(advisory(), LIB, "Go", github.web()).lines) is used


def test_a_commit_of_another_project_is_not_used(github: FakeGitHub) -> None:
    github.git = False
    link = FIX.replace("o/lib", "someone/app")
    assert not find_fixes(advisory(links=(link,)), LIB, "Go", github.web())
    assert not any("someone" in url for url in github.asked)


def test_a_go_fix_without_a_release_is_a_commit(github: FakeGitHub) -> None:
    fixed = f"0.0.0-20260601000000-{sha('fix')[:12]}"
    record = advisory({"introduced": "0"}, {"fixed": fixed})
    github.tags.clear()
    github.trees["o/lib"][sha("fix")] = {PATH: AFTER}
    assert said(github, BEFORE, record).verdict == LACKS
    assert said(github, AFTER, record).verdict == HAS


@pytest.mark.parametrize(
    ("package", "link", "message", "found"),
    [
        (LIB, "https://github.com/o/lib/pull/12", "Check the size (#12)\n\nIt was wrong.", True),
        (LIB, "https://github.com/o/lib/pull/12", "Merge pull request #12 from me/fix", True),
        (LIB, "https://github.com/o/lib/pull/12", "Check the size (#123)", False),
        (LIB, "https://github.com/o/lib/pull/12", "Undo\n\nThis reverts that (#12)", False),
        (LIB, "https://github.com/a/b/pull/12", "Check the size (#12)", False),
        ("golang.org/x/lib", "https://go.dev/cl/77", "x\n\nOn: https://go/c/lib/+/77\n", True),
        ("golang.org/x/lib", "https://go.dev/cl/77", "x\n\nOn: https://go/c/lib/+/778\n", False),
        (LIB, "https://go.dev/cl/77", "x\n\nOn: https://go/c/lib/+/77\n", False),
    ],
)
def test_a_pull_request_leads_to_its_commit(
    github: FakeGitHub, package: str, link: str, message: str, found: bool
) -> None:
    github.git = False
    owner = "golang" if package.startswith("golang") else "o"
    for table in (github.trees, github.tags):
        table[f"{owner}/lib"] = table["o/lib"]
    url = f"https://github.com/{owner}/lib/commit/{sha('fix')}"
    github.diffs[f"{url}.diff"] = github.diffs[f"{FIX}.diff"]
    log = [(sha("other"), "Something else (#1)"), (sha("fix"), message)]
    github.logs[f"{owner}/lib", "v1.1.0", "v1.1.1"] = log
    fixes = find_fixes(advisory(links=(link,), package=package), package, "Go", github.web())
    assert [fix.url for fix in fixes.lines] == ([url] if found else [])


def test_only_what_a_package_runs_counts() -> None:
    kept = [PATH, "src/contest.go", "docsearch.js", "Makefile", "src/latest/x.py"]
    left = [
        "tests/test_a.py", "lib/a_test.go", "src/a.spec.ts", "conftest.py", "ATest.php",
        "docs/a.py", "README.md", "CHANGELOG", "go.mod", "go.sum", "package.json",
        "yarn.lock", ".github/workflows/x.yml", "examples/a.py", "web/node_modules/x/a.js",
    ]  # fmt: skip
    diff = diff_of(dict.fromkeys(kept + left, (BEFORE, AFTER)))
    assert [f.path for f in parse_diff(diff)] == kept


def test_the_lines_of_a_diff() -> None:
    diff = """\
diff --git a/q.sql b/q.sql
index 1..2 100644
--- a/q.sql
+++ b/q.sql
@@ -1,3 +1,3 @@ SELECT
 select name
--- the old comment
+++ the new comment
 from users
@@ -9 +9,2 @@
 where id = 1
+  and   active
\\ No newline at end of file
diff --git a/old.py b/new.py
similarity index 90%
rename from old.py
rename to new.py
--- a/old.py
+++ b/new.py
@@ -1 +1 @@
-first line
+other line
diff --git a/made.py b/made.py
new file mode 100644
--- /dev/null
+++ b/made.py
@@ -0,0 +1 @@
+made here
diff --git a/gone.py b/gone.py
deleted file mode 100644
--- a/gone.py
+++ /dev/null
@@ -1 +0,0 @@
-gone now
"""
    sql, renamed, made, gone = parse_diff(diff)
    assert (sql.removed, sql.added) == (
        ["-- the old comment"],
        ["++ the new comment", "and active"],
    )
    assert sql.beside == ["where id = 1"]  # and not the lines next to a replaced one
    assert (renamed.before, renamed.path, renamed.deleted) == ("old.py", "new.py", False)
    assert (made.before, made.path, made.added) == ("", "made.py", ["made here"])
    assert (gone.path, gone.deleted, gone.removed) == ("gone.py", True, ["gone now"])


def test_only_the_lines_that_tell_two_releases_apart_are_used() -> None:
    """The commit also moved a line, and touched one that is too short to say anything."""
    before = "first = here()\nsecond = there()\nold = one(1)\n}\n"
    after = "second = there()\nfirst = here()\nold = two(2)\n"
    files = parse_diff(diff_of({"a.py": (before, after)}))
    old, new = {"a.py": before.encode()}, {"a.py": after.encode()}
    [change], share = tell_apart(files, old.get, new.get)
    assert (change.old, change.new, share) == ({"old = one(1)"}, {"old = two(2)"}, 1.0)
    # A release that has the new line already is not told from the fixed one by it, and neither
    # is the old line when the fixed release has it in another place.
    assert tell_apart(files, new.get, new.get) == ([], 0.0)
    still = {"a.py": b"old = one(1)\nold = two(2)\n"}
    [change], _ = tell_apart(files, old.get, still.get)
    assert (change.old, change.new) == (set(), {"old = two(2)"})
    # And the commit's own parent is what it was without its changes.
    [change], _ = tell_apart(files, None, {"a.py": after.encode()}.get)
    assert (change.old, change.new) == ({"old = one(1)"}, {"old = two(2)"})


# --------------------------------------------------------------------- the releases


@pytest.mark.parametrize(
    ("package", "ecosystem", "tags", "found"),
    [
        (LIB, "Go", ["v1.10.0", "v1.9.0", "v2.0.0-rc.1", "x"], ["1.9.0", "1.10.0", "2.0.0-rc.1"]),
        # Each major of a Go module, and each module inside a repository, has tags of its own.
        (f"{LIB}/v2", "Go", ["v1.0.0", "v2.1.0", "v20.0.0"], ["2.1.0"]),
        (f"{LIB}/sdk/Go/v2", "Go", ["v2.0.0", "sdk/Go/v2.3.0", "sdk/Go/v1.0.0"], ["2.3.0"]),
        (
            "lib-util",
            "crates.io",
            ["lib-1.0.0", "lib-util-0.7.9", "lib-util-v0.8.0"],
            ["0.7.9", "0.8.0"],
        ),
        ("lib-core", "PyPI", ["lib-core==0.3.1", "lib==0.2.0", "v9.0.0"], ["0.3.1"]),
        ("@o/lib", "npm", ["@o/lib@1.2.3", "@o/other@9.9.9"], ["1.2.3"]),
        ("a_b", "RubyGems", ["a-b-1.0.0", "a_b/v1.1.0"], ["1.0.0", "1.1.0"]),
        ("lib", "PyPI", ["REL_1_2_3", "release-1.3.0", "docs-9.9.9"], ["1.2.3", "1.3.0"]),
    ],
)
def test_the_releases_of_a_package_among_the_tags(
    package: str, ecosystem: str, tags: list[str], found: list[str]
) -> None:
    fake = FakeGitHub()
    for tag in tags:
        fake.release("o/lib", tag, {})
    lists = releases(package, ecosystem, "o/lib", GitHub(fake.get).tags)
    assert [r.version for r in lists[0]] == found
    assert all(r.ref == sha(r.tag) for r in lists[0])


@pytest.mark.parametrize(
    ("events", "pairs"),
    [
        ([{"introduced": "0"}, {"fixed": "1.2.0"}], [("1.1.0", "1.2.0")]),
        ([{"introduced": "0"}, {"last_affected": "1.1.0"}], [("1.1.0", "1.2.0")]),
        ([{"introduced": "0"}, {"fixed": "1.1.5"}], [("1.1.0", "1.2.0")]),  # it has no tag
        ([{"introduced": "0"}, {"fixed": "2.0.0-rc.1"}], [("1.2.0", "2.0.0-rc.1")]),
        ([{"introduced": "0"}, {"fixed": "1.3.0"}], [("1.2.0", "2.0.0")]),  # not its candidate
        ([{"introduced": "0"}, {"fixed": "1.0.0"}], []),  # nothing before it
        ([{"introduced": "1.1.5"}, {"fixed": "1.1.9"}], []),  # nothing in it
        ([{"introduced": "0"}, {"fixed": "9.0.0"}], []),  # nothing after it
        ([{"introduced": "0"}], []),
        (
            [{"introduced": "0"}, {"fixed": "1.1.0"}, {"introduced": "1.2.0"}, {"fixed": "2.0.0"}],
            [("1.0.0", "1.1.0"), ("1.2.0", "2.0.0")],
        ),
    ],
)
def test_the_last_affected_release_and_the_first_fixed_one(
    events: list[dict[str, str]], pairs: list[tuple[str, str]]
) -> None:
    known = [Release(v, "", "") for v in ("1.0.0", "1.1.0", "1.2.0", "2.0.0-rc.1", "2.0.0")]
    found = boundaries([{"ranges": [{"events": events}]}], "Go", known)
    assert [(a.version, b.version) for a, b in found] == pairs


def test_the_releases_that_an_advisory_judges() -> None:
    entries = advisory({"introduced": "1.0.0"}, {"fixed": "1.2.0"})["affected"]
    versions = ("0.9.0", "1.0.0", "1.1.0", "1.2.0-rc.1", "1.2.0", "1.3.0", "2.0.0")
    known = [Release(v, "", "") for v in versions]
    affected, clean = forkcheck.judged(entries, "Go", known)
    assert [r.version for r in affected] == ["1.0.0", "1.1.0"]
    # 2.0.0 is no release of a Go module without /v2 in its name.
    assert [r.version for r in clean] == ["0.9.0", "1.2.0", "1.3.0"]
    assert [r.version for r in forkcheck.judged(entries, "npm", known)[1]][-1] == "2.0.0"


def test_many_releases_are_thinned_out_and_the_needed_ones_stay() -> None:
    known = [Release(f"1.{i}.0", str(i), "") for i in range(100)]
    picked = forkcheck._spread(known, 5, [known[33]])
    assert [r.ref for r in picked] == ["0", "25", "33", "50", "74", "99"]
    assert forkcheck._spread(known[:3], 5) == known[:3]
    assert forkcheck._spread([], 5) == []


def test_what_cannot_be_read_is_not_guessed(github: FakeGitHub) -> None:
    github.down = ("raw.githubusercontent.com/o/lib",)
    with pytest.raises(Unreadable):
        find_fixes(advisory(), LIB, "Go", github.web())
