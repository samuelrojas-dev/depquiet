"""corrections/fixed_in_tag.py: which tag a fixed version was cut from, and what it changed."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "corrections"))

import fixed_in_tag as fit


@pytest.mark.parametrize(
    ("fixed", "tags", "package", "expected"),
    [
        ("1.2.3", ["v1.2.2", "v1.2.3", "v1.2.30"], "g:a", "v1.2.3"),
        ("1.2.3", ["1.2.3", "1.2.3-rc1"], "vendor/pkg", "1.2.3"),
        (
            "2.15.0",
            ["jackson-core-2.15.0", "jackson-databind-2.15.0"],
            "c.f:jackson-core",
            "jackson-core-2.15.0",
        ),
        ("4.1.0", ["release/4.1.0"], "Some.Package", "release/4.1.0"),
        ("1.0", ["v1.0", "x-1.0", "y-1.0"], "g:z", "v1.0"),
        ("1.0", ["x-1.0", "y-1.0"], "g:z", None),
        ("1.2.3", ["v11.2.3", "1.2.33"], "g:a", None),
    ],
)
def test_the_tag_of_a_fixed_version(fixed, tags, package, expected):
    assert fit.tag_for(fixed, tags, package) == expected


def test_changed_files_keeps_shipped_source_only():
    diff = "\n".join(
        [
            "diff --git a/src/main/java/A.java b/src/main/java/A.java",
            "diff --git a/src/test/java/ATest.java b/src/test/java/ATest.java",
            "diff --git a/lib/Http/Kernel.php b/lib/Http/Kernel.php",
            "diff --git a/docs/index.md b/docs/index.md",
            "diff --git a/src/Lib/Parser.cs b/src/Lib/Parser.cs",
        ]
    )
    assert fit.changed_files(diff) == [
        "src/main/java/A.java",
        "lib/Http/Kernel.php",
        "src/Lib/Parser.cs",
    ]


def test_the_checked_list_is_well_formed():
    import json

    checked = json.loads(fit.CHECKED.read_text())["checked"]
    for key, outcome in checked.items():
        assert key.startswith("GHSA-") and " " in key and outcome.strip()
