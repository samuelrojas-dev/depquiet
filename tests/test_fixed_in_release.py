"""corrections/fixed_in_release.py: advisories whose fixed release lacks the fix.

The cases are the ones checked by hand on December 16 and 17, 2026, with their real dates,
versions and (trimmed) diffs.
"""

from __future__ import annotations

import io
import json
import sys
import tarfile
import zipfile
from datetime import UTC, datetime
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "corrections"))

import fixed_in_release as fir


def _day(text: str) -> datetime:
    return datetime.fromisoformat(text + "T12:00:00+00:00")


# The allocator fix behind GHSA-84m3-f99p-cqx5 (ExecuTorch), trimmed.
EXECUTORCH_DIFF = """diff --git a/core/hierarchical_allocator.h b/core/hierarchical_allocator.h
--- a/core/hierarchical_allocator.h
+++ b/core/hierarchical_allocator.h
@@ -60,6 +60,15 @@ class HierarchicalAllocator final {
       size_t size_bytes) {
+    // Check for integer overflow in offset_bytes + size_bytes.
+    ET_CHECK_OR_RETURN_ERROR(
+        size_bytes <= SIZE_MAX - offset_bytes,
+        InvalidArgument,
+        "Integer overflow in offset_bytes (%" ET_PRIsize_t
+        ") + size_bytes (%" ET_PRIsize_t ")",
+        offset_bytes,
+        size_bytes);
+
     ET_CHECK_OR_RETURN_ERROR(
         memory_id < buffers_.size(),
diff --git a/core/test/allocator_test.cpp b/core/test/allocator_test.cpp
--- a/core/test/allocator_test.cpp
+++ b/core/test/allocator_test.cpp
@@ -1,2 +1,3 @@
+TEST_F(HierarchicalAllocatorTest, OverflowIsRejectedAtTheBoundary) {
"""


def test_added_lines_keep_new_code_and_drop_tests_comments_and_context() -> None:
    lines = fir.added_lines(EXECUTORCH_DIFF)
    assert "size_bytes<=SIZE_MAX-offset_bytes," in lines
    assert '"Integeroverflowinoffset_bytes(%"ET_PRIsize_t' in lines
    # The macro call also opens the existing check below it: it would match any release.
    assert "ET_CHECK_OR_RETURN_ERROR(" not in lines
    assert not any("Checkforintegeroverflow" in line for line in lines)
    assert not any("TEST_F" in line for line in lines)
    assert "offset_bytes," not in lines  # too short to tell releases apart


def test_fraction_ignores_whitespace() -> None:
    lines = fir.added_lines(EXECUTORCH_DIFF)
    fixed = "    ET_CHECK_OR_RETURN_ERROR(\n size_bytes   <= SIZE_MAX - offset_bytes,\n"
    fixed += '"Integer overflow in offset_bytes (%" ET_PRIsize_t'
    fixed += '") + size_bytes (%" ET_PRIsize_t ")",'
    assert fir.fraction(lines, fixed) == 1.0
    assert fir.fraction(lines, "nothing here") == 0.0
    assert fir.fraction([], "anything") == 0.0


def test_a_fix_committed_after_the_release_is_found_by_date() -> None:
    # GHSA-93jc-vqqc-vvvh: signalk-server "fixed in 2.9.0" (August 2024), fix from December 2025.
    kinds = fir.judge("2.9.0", _day("2025-12-27"), _day("2024-08-23"), None, None)
    assert kinds == ["after_release"]


def test_a_fix_missing_from_a_release_on_the_newest_line_is_missing() -> None:
    # GHSA-84m3-f99p-cqx5: executorch 0.7.0 was the newest release, and lacks the fix.
    kinds = fir.judge("0.7.0", _day("2025-07-24"), _day("2025-08-12"), 0.0, "1.1.0", True)
    assert kinds == ["missing_in_fixed"]


def test_a_fix_missing_from_an_older_line_may_be_a_backport() -> None:
    # GHSA-j5f8-grm9-p9fc: axios 0.32.0 came out when 1.x was the newest line, and has the
    # fix rewritten for the 0.x code.
    kinds = fir.judge("0.32.0", _day("2026-04-22"), _day("2026-05-04"), 0.0, "1.16.0", False)
    assert kinds == ["backport_possible"]


def test_a_release_that_has_the_fix_is_not_a_finding() -> None:
    assert fir.judge("31.0.1", _day("2026-07-01"), _day("2026-07-01"), 0.9, None) == []
    # A commit a day after its release is usually the merge of what was released.
    assert fir.judge("0.3.6", _day("2026-06-21"), _day("2026-06-20"), None, None) == []


def test_release_lines() -> None:
    assert fir._line("0.7.0") == ("0", "7")
    assert fir._line("1.1.0") == ("1",)
    assert fir._line("2.19.0-beta.5") == ("2",)


def test_first_with_finds_the_earliest_release_with_the_fix() -> None:
    has = {"0.8.0": 0.0, "1.0.0": 0.0, "1.0.1": 0.1, "1.1.0": 1.0, "1.2.0": 0.9}
    read: list[str] = []

    def share_in(version: str) -> float:
        read.append(version)
        return has[version]

    assert fir.first_with(list(has), share_in) == "1.1.0"
    assert len(read) < len(has)  # binary search, not every release
    assert fir.first_with(["0.8.0", "1.0.0"], share_in) is None


def test_releases_read_pypi_and_npm_with_their_dates() -> None:
    pypi = {
        "releases": {
            "0.7.0": [
                {
                    "filename": "executorch-0.7.0.tar.gz",
                    "url": "https://files/executorch-0.7.0.tar.gz",
                    "size": 10,
                    "upload_time_iso_8601": "2025-08-12T10:00:00Z",
                },
                {
                    "filename": "executorch-0.7.0-cp310-manylinux.whl",
                    "url": "https://files/executorch-0.7.0.whl",
                    "size": 10,
                    "upload_time_iso_8601": "2025-08-12T10:00:00Z",
                },
            ],
            "0.0.1": [],
        }
    }
    npm = {
        "time": {"2.9.0": "2024-08-23T09:00:00.000Z"},
        "versions": {"2.9.0": {"dist": {"tarball": "https://registry/s-2.9.0.tgz"}}},
    }
    pages = {
        "https://pypi.org/pypi/executorch/json": json.dumps(pypi).encode(),
        "https://registry.npmjs.org/signalk-server": json.dumps(npm).encode(),
    }
    got = fir.releases("PyPI", "executorch", pages.get)
    assert got is not None and list(got) == ["0.7.0"]
    assert got["0.7.0"][1].endswith(".whl")  # the wheel, not the sdist
    assert got["0.7.0"][0] == datetime(2025, 8, 12, 10, tzinfo=UTC)
    npm_got = fir.releases("npm", "signalk-server", pages.get)
    assert npm_got is not None and npm_got["2.9.0"][1].endswith("s-2.9.0.tgz")
    assert fir.releases("PyPI", "missing", pages.get) is None


def test_artifact_source_reads_wheels_and_tarballs() -> None:
    wheel = io.BytesIO()
    with zipfile.ZipFile(wheel, "w") as zf:
        zf.writestr("pkg/core.py", "def fixed():\n    return check_the_boundary_first()\n")
        zf.writestr("pkg/data.bin", "\x00not source")
    tgz = io.BytesIO()
    with tarfile.open(fileobj=tgz, mode="w:gz") as tf:
        body = b"module.exports = validateVersionStringBeforeInstall"
        info = tarfile.TarInfo("package/dist/modules.js")
        info.size = len(body)
        tf.addfile(info, io.BytesIO(body))
    pages = {"https://f/a.whl": wheel.getvalue(), "https://f/a.tgz": tgz.getvalue()}
    whl = fir.artifact_source("https://f/a.whl", pages.get)
    assert whl is not None and "check_the_boundary_first" in whl and "not source" not in whl
    js = fir.artifact_source("https://f/a.tgz", pages.get)
    assert js is not None and "validateVersionStringBeforeInstall" in js
    assert fir.artifact_source("https://f/missing.whl", pages.get) is None


def test_candidates_need_one_fix_commit_and_one_fixed_version() -> None:
    sha = "0830af8207240df8d7f35b984cdf8bc35d74fa73"
    commit = f"https://github.com/pytorch/executorch/commit/{sha}"
    advisory = {
        "id": "GHSA-84m3-f99p-cqx5",
        "references": [{"url": commit}, {"url": "https://github.com/pytorch/executorch"}],
        "affected": [
            {
                "package": {"ecosystem": "PyPI", "name": "executorch"},
                "ranges": [{"events": [{"introduced": "0"}, {"fixed": "0.7.0"}]}],
            },
            {
                "package": {"ecosystem": "Maven", "name": "org.pytorch:executorch-android"},
                "ranges": [{"events": [{"introduced": "0"}, {"fixed": "0.7.0"}]}],
            },
        ],
    }
    got = list(fir.candidates(advisory))
    assert got == [
        (
            "pytorch",
            "executorch",
            sha,
            "PyPI",
            "executorch",
            {"fixed": "0.7.0"},
        )
    ]
    two = {**advisory, "references": [{"url": commit}, {"url": commit.replace("0830", "0831")}]}
    assert list(fir.candidates(two)) == []


def test_the_checked_list_is_well_formed() -> None:
    checked = json.loads(fir.CHECKED.read_text())["checked"]
    for key, outcome in checked.items():
        ghsa, _package, kind = key.split(" ")
        assert ghsa.startswith("GHSA-") and kind in (*fir.STRONG, "backport_possible")
        assert outcome.strip()


def test_large_diffs_are_sampled_or_skipped() -> None:
    def diff(n: int) -> str:
        body = "".join(f"+    value_{i} = compute_a_long_enough_line({i})\n" for i in range(n))
        return "diff --git a/m.py b/m.py\n--- a/m.py\n+++ b/m.py\n" + body

    assert len(fir.added_lines(diff(100))) == fir.MAX_LINES
    assert fir.added_lines(diff(fir.MAX_ADDED + 1)) == []


def test_a_commit_that_fixes_another_range_does_not_flag_the_earlier_one() -> None:
    # GHSA-pj7x-6wpf-pgvp (Payload): Postgres fixed in 3.73.0 (January), SQLite in 3.90.0
    # (September); the cited commit is the September one.
    advisory = {
        "affected": [
            {
                "package": {"ecosystem": "npm", "name": "@payloadcms/db-sqlite"},
                "ranges": [{"events": [{"introduced": "3.0.0"}, {"fixed": "3.90.0"}]}],
            },
            {
                "package": {"ecosystem": "npm", "name": "@payloadcms/db-postgres"},
                "ranges": [{"events": [{"introduced": "3.0.0"}, {"fixed": "3.73.0"}]}],
            },
        ]
    }
    postgres = {"3.73.0": (_day("2026-01-23"), "u")}
    sqlite = {"3.90.0": (_day("2026-09-18"), "u")}

    def other(eco: str, name: str) -> dict[str, tuple[datetime, str]]:
        return sqlite if name.endswith("sqlite") else postgres

    args = (advisory, "npm", "@payloadcms/db-postgres", "3.73.0", _day("2026-09-17"), postgres)
    assert fir._commit_is_another_ranges(*args, fetch_releases=other)
    # With no later fixed version, the commit is this range's own fix.
    alone = {"affected": advisory["affected"][1:]}
    args = (alone, "npm", "@payloadcms/db-postgres", "3.73.0", _day("2026-09-17"), postgres)
    assert not fir._commit_is_another_ranges(*args, fetch_releases=other)


def test_a_docs_only_commit_is_not_taken_as_the_fix() -> None:
    # GHSA-5648-rgj9-v224 cites a commit that only adds a CHANGELOG line.
    changelog = "diff --git a/CHANGELOG.md b/CHANGELOG.md\n+- fix GHSA-5648-rgj9-v224\n"
    assert not fir.touches_source(changelog)
    assert not fir.touches_source("diff --git a/test/api_test.py b/test/api_test.py\n")
    assert fir.touches_source(EXECUTORCH_DIFF)


def test_advisories_with_a_recorded_correction_are_not_reported_again(tmp_path):
    path = tmp_path / "corrections.json"
    path.write_text(json.dumps({"checked": "x", "corrections": [{"id": "GHSA-aaaa"}]}))
    assert fir.already_sent(path) == {"GHSA-aaaa"}
    # the real file: scim-patch and Streamlit were corrected before this tool existed
    assert {"GHSA-9m6g-wc8r-q59c", "GHSA-vqwp-45wm-r9r5"} <= fir.already_sent()


@pytest.mark.parametrize(
    ("subject", "expected"),
    [
        ("Merge branch 'master' into daniellok-db/fix-huntr", True),
        ("Merge remote-tracking branch 'origin/main' into fix", True),
        ('Merge "OSSA-2025-001: Disallow unsafe image file:// paths"', False),
        ("Merge pull request #18236 from Budibase/fix/ssrf-rest", False),
        ("fix GHSA-r44w-v6gf-x3p6 security advisory", False),
    ],
)
def test_a_merge_of_the_main_branch_into_a_feature_branch_is_not_the_fix(subject, expected):
    assert fir.updates_from_mainline(subject) is expected
