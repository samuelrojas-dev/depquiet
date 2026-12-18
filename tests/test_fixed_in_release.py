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


def test_go_modules_are_tried_from_the_package_path_up():
    assert fir.go_modules("github.com/juju/utils/v4/cert") == [
        "github.com/juju/utils/v4/cert",
        "github.com/juju/utils/v4",
        "github.com/juju/utils",
    ]
    assert fir.go_modules("k8s.io/kubernetes/pkg/kubelet")[-1] == "k8s.io/kubernetes"


def test_go_releases_come_from_the_module_the_proxy_knows():
    base = "https://proxy.golang.org/github.com/!foo/bar/v2/@v"
    pages = {
        f"{base}/list": b"v2.0.0\nv2.1.0\n",
        f"{base}/v2.1.0.info": b'{"Version":"v2.1.0","Time":"2025-03-04T00:00:00Z"}',
    }
    rel = fir.releases("Go", "github.com/Foo/bar/v2/pkg/x", pages.get)
    assert rel is not None and sorted(rel) == ["2.0.0", "2.1.0"]
    assert rel["2.1.0"] == (datetime(2025, 3, 4, tzinfo=UTC), f"{base}/v2.1.0.zip")


def test_crate_and_gem_releases():
    crates = {
        "https://crates.io/api/v1/crates/foo/versions?per_page=100": json.dumps(
            {
                "versions": [
                    {"num": "1.0.1", "created_at": "2025-05-01T00:00:00Z", "crate_size": 10},
                    {"num": "1.0.0", "created_at": "2025-04-01T00:00:00Z", "yanked": True},
                ],
                "meta": {"next_page": None},
            }
        ).encode()
    }
    assert fir.releases("crates.io", "foo", crates.get) == {
        "1.0.1": (
            datetime(2025, 5, 1, tzinfo=UTC),
            "https://static.crates.io/crates/foo/foo-1.0.1.crate",
        )
    }
    gems = {
        "https://rubygems.org/api/v1/versions/rack.json": json.dumps(
            [
                {"number": "3.1.0", "created_at": "2025-06-01T00:00:00.000Z", "platform": "ruby"},
                {"number": "3.1.0", "created_at": "2025-06-01T00:00:00.000Z", "platform": "java"},
            ]
        ).encode()
    }
    assert fir.releases("RubyGems", "rack", gems.get) == {
        "3.1.0": (
            datetime(2025, 6, 1, tzinfo=UTC),
            "https://rubygems.org/downloads/rack-3.1.0.gem",
        )
    }


def _tar(files: dict[str, bytes], gz: bool = False) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz" if gz else "w") as tf:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def test_a_gem_is_read_through_its_inner_data_archive():
    inner = _tar({"lib/rack/utils.rb": b"def escape_html(s) = s"}, gz=True)
    gem = _tar({"metadata.gz": b"", "data.tar.gz": inner})
    src = fir.artifact_source(
        "https://rubygems.org/downloads/rack-3.1.0.gem",
        {"https://rubygems.org/downloads/rack-3.1.0.gem": gem}.get,
    )
    assert src == "def escape_html(s) = s"


def test_a_go_module_zip_leaves_out_test_files():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("m@v1.0.0/cert/cert.go", "func Load() {}")
        zf.writestr("m@v1.0.0/cert/cert_test.go", "func TestLoad() {}")
    url = "https://proxy.golang.org/m/@v/v1.0.0.zip"
    assert fir.artifact_source(url, {url: buf.getvalue()}.get) == "func Load() {}"


def test_newest_line_reads_only_the_first_release_of_each_higher_line():
    t = lambda d: (datetime(2025, 1, d, tzinfo=UTC), "u")  # noqa: E731
    rel = {"1.0.0": t(1), "1.0.1": t(10), "2.0.0": t(5), "2.0.1": t(6), "3.0.0": t(20)}
    assert fir.newest_line(rel, "npm", "1.0.1") is False  # 2.0.0 was out before 1.0.1
    assert fir.newest_line(rel, "npm", "2.0.1") is True  # 3.0.0 came later


def test_go_release_times_are_read_only_when_asked():
    base = "https://proxy.golang.org/example.com/m/@v"
    asked: list[str] = []

    def fetch(url: str) -> bytes | None:
        asked.append(url)
        if url == f"{base}/list":
            return b"v1.0.0\nv1.1.0\n"
        return b'{"Time":"2025-02-03T00:00:00Z"}' if url.endswith("v1.1.0.info") else None

    rel = fir.releases("Go", "example.com/m", fetch)
    assert rel is not None and "1.0.0" in rel and set(rel) == {"1.0.0", "1.1.0"}
    assert asked == [f"{base}/list"]
    assert rel["1.1.0"] == (datetime(2025, 2, 3, tzinfo=UTC), f"{base}/v1.1.0.zip")
    assert rel.get("1.0.0") is None


def _adv(commits: int) -> dict:
    refs = [{"url": f"https://github.com/o/r/commit/{str(i) * 40}"} for i in range(commits)]
    return {
        "id": "GHSA-x",
        "references": refs,
        "affected": [
            {
                "package": {"ecosystem": "PyPI", "name": "p"},
                "ranges": [{"events": [{"introduced": "0"}, {"fixed": "1.0"}]}],
            }
        ],
    }


def test_multi_candidates_take_two_to_six_commits():
    assert list(fir.multi_candidates(_adv(1))) == []
    assert list(fir.multi_candidates(_adv(7))) == []
    ((commits, eco, name, fixed),) = fir.multi_candidates(_adv(3))
    assert len(commits) == 3 and (eco, name, fixed) == ("PyPI", "p", "1.0")


def test_check_many_reports_only_what_every_commit_reports(monkeypatch):
    def row(kind):
        return {"kind": kind, "fix_commit": "x", "fix_committed": "2026-01-02"}

    answers = {
        "0" * 40: [row("after_release"), row("missing_in_fixed")],
        "1" * 40: [row("missing_in_fixed")],
        "2" * 40: [],
    }
    monkeypatch.setattr(
        fir, "check_one", lambda adv, o, r, sha, *a: [dict(x) for x in answers[sha]]
    )
    two = [("o", "r", "0" * 40), ("o", "r", "1" * 40)]
    rows = fir.check_many({}, two, "PyPI", "p", "1.0")
    assert [r["kind"] for r in rows] == ["missing_in_fixed"]
    assert rows[0]["fix_commit"] == [f"https://github.com/o/r/commit/{c}" for _, _, c in two]
    # one commit that is in the release (or cannot be judged) clears the entry
    assert fir.check_many({}, [*two, ("o", "r", "2" * 40)], "PyPI", "p", "1.0") == []
