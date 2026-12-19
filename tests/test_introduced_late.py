"""corrections/introduced_late.py: advisories whose range starts too late.

The cases are the ones checked by hand on December 18, 2026, with trimmed diffs and sources.
"""

from __future__ import annotations

import sys
from datetime import UTC, datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "corrections"))

import introduced_late as il

# The ReDoS fix behind GHSA-ww39-953v-wcq6 (glob-parent 5.1.2), trimmed and padded with the
# hoisted lines of 4.0.0 that the fix also rewrote.
GLOB_PARENT_DIFF = """diff --git a/index.js b/index.js
--- a/index.js
+++ b/index.js
@@ -6,9 +6,9 @@ var isWin32 = require('os').platform() === 'win32';
-var enclosure = /[\\{\\[].*[\\/]*.*[\\}\\]]$/;
+var enclosure = /[\\{\\[].*[\\}\\]]$/;
-  if (isWin32 && str.indexOf(slash) < 0) { str = str.replace(backslash, slash); }
+  if (options.flipBackslashes && isWin32 && str.indexOf(slash) < 0) {
-  // remove path parts that are globby; keeps going until none is left in the string
-  do { str = pathPosixDirname(str); } while (isGlob(str) || globby.test(str));
+  do {
+    str = pathPosixDirname(str);
+  } while (isGlob(str) || globby.test(str));
diff --git a/test/index.test.js b/test/index.test.js
--- a/test/index.test.js
+++ b/test/index.test.js
@@ -1 +1,2 @@
-  assert.equal(gp('path/{to,from}/*.js'), 'path/a/b/c/d/e/f/g/h/i/j/k/l/m');
"""


def test_removed_lines_keep_old_code_and_drop_tests_comments_and_short_lines() -> None:
    lines = il.removed_lines(GLOB_PARENT_DIFF)
    assert "varenclosure=/[\\{\\[].*[\\/]*.*[\\}\\]]$/;" in lines
    assert "do{str=pathPosixDirname(str);}while(isGlob(str)||globby.test(str));" in lines
    assert not any("assert.equal" in line for line in lines)  # a test file
    assert not any("removepathparts" in line for line in lines)  # a comment
    # Added lines are not the vulnerable code.
    assert "varenclosure=/[\\{\\[].*[\\}\\]]$/;" not in lines


def test_prereleases_are_recognized_in_every_ecosystem() -> None:
    for version in ("4.0.0-rc.1", "1.6.0rc1", "8.1.0.beta1", "v1.2.0-alpha", "1.0.0.post1"):
        assert il.is_prerelease(version), version
    for version in ("4.0.0", "v1.2.3", "2023.12.8", "0.88.0"):
        assert not il.is_prerelease(version), version


def test_affected_reads_every_kind_of_range() -> None:
    entry = {
        "ranges": [
            {"events": [{"introduced": "1.3.0"}, {"fixed": "1.3.1"}]},
            {"events": [{"introduced": "1.4.0"}, {"last_affected": "1.4.2"}]},
        ]
    }
    assert il.affected("1.3.0", entry, "crates.io")
    assert il.affected("1.4.2", entry, "crates.io")
    assert not il.affected("1.3.1", entry, "crates.io")
    assert not il.affected("1.2.0", entry, "crates.io")


def _advisory(introduced: str, fixed: str, commits: int = 1) -> dict:
    refs = [
        {"url": f"https://github.com/gulpjs/glob-parent/commit/{str(i) * 40}"}
        for i in range(commits)
    ]
    return {
        "id": "GHSA-ww39-953v-wcq6",
        "published": "2021-06-07T00:00:00Z",
        "summary": "glob-parent ReDoS",
        "database_specific": {"severity": "HIGH"},
        "references": refs,
        "affected": [
            {
                "package": {"ecosystem": "npm", "name": "glob-parent"},
                "ranges": [{"events": [{"introduced": introduced}, {"fixed": fixed}]}],
            }
        ],
    }


WHEN = datetime(2020, 1, 1, tzinfo=UTC)
RELEASES = {v: (WHEN, f"src/{v}") for v in ("3.0.1", "3.1.0", "4.0.0-rc.1", "4.0.0", "5.1.1")}
# 3.1.0 runs the same code inline; 3.0.1 has none of it.
OLD_CODE = "var enclosure = /[\\{\\[].*[\\/]*.*[\\}\\]]$/;\n"
OLD_CODE += "if (isWin32 && str.indexOf(slash) < 0) { str = str.replace(backslash, slash); }\n"
OLD_CODE += "do { str = pathPosixDirname(str); } while (isGlob(str) || globby.test(str));\n"
SOURCES = {"src/3.0.1": "do {str = path.dirname(str)} while (isglob(str));"}


def _source(url: str) -> str | None:
    return SOURCES.get(url, OLD_CODE)


def _run(advisory: dict, releases: dict = RELEASES) -> list[dict]:
    return il.check(
        advisory,
        diff_of=lambda owner, repo, sha: (GLOB_PARENT_DIFF, WHEN),
        releases_of=lambda ecosystem, name: releases,
        source_of=_source,
    )


def test_an_older_release_with_the_removed_code_is_a_candidate() -> None:
    rows = _run(_advisory("4.0.0", "5.1.2"))
    assert len(rows) == 1
    row = rows[0]
    # The release candidate of 4.0.0 is skipped: the older release is the last stable one.
    assert row["older_release"] == "3.1.0"
    assert row["lines_in_older"] == 1.0
    assert row["earliest_with_lines"] == "3.1.0"
    assert row["fix_commit"] == ["https://github.com/gulpjs/glob-parent/commit/" + "0" * 40]


def test_a_range_that_starts_at_zero_or_already_covers_the_older_release_is_skipped() -> None:
    assert _run(_advisory("0", "5.1.2")) == []
    covered = _advisory("4.0.0", "5.1.2")
    covered["affected"][0]["ranges"].append(
        {"events": [{"introduced": "3.1.0"}, {"fixed": "3.2.0"}]}
    )
    assert _run(covered) == []


def test_an_older_release_covered_by_another_entry_of_the_same_package_is_skipped() -> None:
    # Vaadin's GHSA-25pm-c39m-65gr lists each release line as its own entry.
    advisory = _advisory("4.0.0", "5.1.2")
    advisory["affected"].append(
        {
            "package": {"ecosystem": "npm", "name": "glob-parent"},
            "ranges": [{"events": [{"introduced": "3.1.0"}, {"last_affected": "3.1.0"}]}],
        }
    )
    assert _run(advisory) == []


def test_a_fixed_release_of_an_older_line_is_not_left_out() -> None:
    # Mongoose's GHSA-8332-j7wj-wjw4: 8.x fixed in 8.24.7, a new range from 9.0.0.
    advisory = _advisory("4.0.0", "5.1.2")
    advisory["affected"][0]["ranges"].append(
        {"events": [{"introduced": "3.0.0"}, {"fixed": "3.0.1"}]}
    )
    assert _run(advisory) == []


def test_an_older_release_without_the_code_is_not_a_candidate() -> None:
    releases = {v: RELEASES[v] for v in ("3.0.1", "4.0.0", "5.1.1")}
    assert _run(_advisory("4.0.0", "5.1.2"), releases) == []


def test_too_many_commits_or_none_are_not_read() -> None:
    assert _run(_advisory("4.0.0", "5.1.2", commits=0)) == []
    assert _run(_advisory("4.0.0", "5.1.2", commits=7)) == []


def test_an_unreadable_older_release_is_not_a_candidate() -> None:
    rows = il.check(
        _advisory("4.0.0", "5.1.2"),
        diff_of=lambda owner, repo, sha: (GLOB_PARENT_DIFF, WHEN),
        releases_of=lambda ecosystem, name: RELEASES,
        source_of=lambda url: None,
    )
    assert rows == []
