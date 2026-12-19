"""corrections/introduced_late_tag.py: ranges that start too late, read from git tags."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "corrections"))

import introduced_late_tag as ilt


def test_release_tags_keep_this_packages_plain_versions() -> None:
    tags = [
        "v2.9.0",
        "v2.10.0",
        "v2.10.0-RC1",
        "jackson-core-2.10.0",
        "jackson-databind-2.10.0",
        "docs",
    ]
    got = ilt.release_tags(tags, "com.fasterxml.jackson.core:jackson-core", "Maven")
    # When several tags fit a version, the one naming the package wins.
    assert got == {"2.9.0": "v2.9.0", "2.10.0": "jackson-core-2.10.0"}


# A fix commit that removes the vulnerable lines from Foo.java.
DIFF = """diff --git a/src/main/java/Foo.java b/src/main/java/Foo.java
--- a/src/main/java/Foo.java
+++ b/src/main/java/Foo.java
@@ -1,3 +1,3 @@
-    String path = base + File.separator + entry.getName();
-    Files.copy(stream, Paths.get(path), StandardCopyOption.REPLACE_EXISTING);
-    log.debug("extracted entry {} into {}", entry.getName(), base);
+    Path path = safeResolve(base, entry.getName());
+    Files.copy(stream, path, StandardCopyOption.REPLACE_EXISTING);
+    log.debug("extracted entry {} into {}", entry.getName(), path);
"""
OLD = """    String path = base + File.separator + entry.getName();
    Files.copy(stream, Paths.get(path), StandardCopyOption.REPLACE_EXISTING);
    log.debug("extracted entry {} into {}", entry.getName(), base);
"""


class FakeRepo:
    url = "https://github.com/example/foo"

    def __init__(self, files: dict[str, str]):
        self.files = files  # tag -> Foo.java

    def tags(self) -> list[str]:
        return ["v1.0.0", "v1.1.0", "v2.0.0", "v2.0.1"]

    def fetch(self, *refs: str) -> bool:
        return True

    def git(self, *args: str, timeout: int = 900) -> subprocess.CompletedProcess[str]:
        if args[0] == "diff":
            return subprocess.CompletedProcess(args, 0, DIFF, "")
        if args[0] == "log":
            return subprocess.CompletedProcess(args, 0, "Fix path traversal\n", "")
        if args[0] == "show":
            tag = args[1].split(":")[0].removeprefix("refs/tags/")
            text = self.files.get(tag)
            return subprocess.CompletedProcess(args, 0 if text else 128, text or "", "")
        raise AssertionError(args)


ADVISORY = {"id": "GHSA-test", "published": "2026-01-01T00:00:00Z", "summary": "s"}
RANGES = {"ranges": [{"events": [{"introduced": "2.0.0"}, {"fixed": "2.0.1"}]}], "versions": []}


def _check(files: dict[str, str], ranges: dict = RANGES) -> list[dict]:
    return ilt.check(
        ADVISORY, FakeRepo(files), "a" * 40, "Maven", "com.example:foo", "2.0.0", ranges
    )  # type: ignore[arg-type]


def test_an_older_tag_with_the_removed_lines_is_a_strong_candidate() -> None:
    (row,) = _check({"v1.1.0": OLD, "v2.0.0": OLD})
    assert (row["older_tag"], row["lines_in_older"], row["strong"]) == ("v1.1.0", 1.0, True)


def test_an_older_tag_without_them_is_not_a_candidate() -> None:
    assert _check({"v1.1.0": "class Foo {}\n", "v2.0.0": OLD}) == []


def test_an_older_tag_another_range_covers_is_skipped() -> None:
    ranges = {
        "ranges": RANGES["ranges"] + [{"events": [{"introduced": "1.0.0"}, {"fixed": "1.1.1"}]}],
        "versions": [],
    }
    assert _check({"v1.1.0": OLD, "v2.0.0": OLD}, ranges) == []
