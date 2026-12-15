"""Go advisories that name a module path their range's major was never published under."""

from __future__ import annotations

import importlib.util
import re
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from depquiet import corrections
from depquiet.rangecheck_locks import vkey

ROOT = Path(__file__).resolve().parents[1]


def _builder() -> Any:
    spec = importlib.util.spec_from_file_location(
        "module_paths_builder", ROOT / "corrections" / "module_paths.py"
    )
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _row(**over: Any) -> dict[str, Any]:
    row = {
        "id": "GHSA-aaaa-bbbb-cccc",
        "aliases": ["CVE-2026-0001"],
        "severity": "HIGH",
        "summary": "Path traversal",
        "published": "2026-01-02",
        "named": "github.com/acme/tool",
        "module": "github.com/acme/tool/v3",
        "major": 3,
        "names": ["github.com/acme/tool"],
        "alias_names": ["github.com/acme/tool"],
        "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "3.4.1"}]}],
    }
    return row | over


def test_shipped_rows_name_a_bare_path_and_a_major_module() -> None:
    rows = corrections.load_module_paths()
    assert rows
    for row in rows:
        assert not re.search(r"/v\d+(/|$)", row["named"]), row["id"]
        assert re.search(r"/v\d+$", row["module"]), row["id"]
        assert row["releases_in_range"] >= 1


def test_a_major_module_release_inside_the_range_is_reported() -> None:
    row = {
        "id": "GHSA-aaaa-bbbb-cccc",
        "severity": "HIGH",
        "named": "github.com/acme/tool",
        "module": "github.com/acme/tool/v3",
        "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "3.4.1"}]}],
        "go_vulndb": ["GO-2026-0001"],
    }
    with (
        patch.object(corrections, "load_module_paths", return_value=(row,)),
        patch.object(corrections, "load", return_value=()),
    ):
        found = corrections.check(
            [
                ("github.com/acme/tool/v3", "v3.4.0", "Go"),
                ("github.com/acme/tool/v3", "v3.4.1", "Go"),  # fixed
                ("github.com/acme/tool", "v1.0.0", "Go"),  # the named path: GitHub has it
                ("github.com/acme/tool/v3", "3.4.0", "npm"),  # another ecosystem
            ]
        )
    assert [(c.package, c.version, c.kind) for c in found] == [
        ("github.com/acme/tool/v3", "3.4.0", "module_path")
    ]
    only = found[0]
    assert only.upgrade_to == "3.4.1"
    assert only.to_dict()["named"] == "github.com/acme/tool"
    line = only.line()
    assert "names github.com/acme/tool, but this major is published only as" in line
    assert "GO-2026-0001" in line and "Dependabot, do not" in line
    text = "\n".join(corrections.correction_lines(found))
    assert "wrong module path for a release you lock (1)" in text
    assert "Advisory ranges that leave out" not in text


def test_without_a_go_vulndb_id_it_says_no_database_names_the_module() -> None:
    assert "Neither GitHub's advisory nor the Go vulnerability database" in (
        corrections._module_path_note({"module": "x/v2", "go_vulndb": []})
    )


@pytest.mark.parametrize(
    ("low", "high"),
    [("3.0.0-beta4", "3.0.0-rc3"), ("1.0.0-M2", "1.0.0-M19"), ("2.0.0-alpha", "2.0.0-beta")],
)
def test_pre_releases_sort_by_label_before_number(low: str, high: str) -> None:
    assert vkey(low) < vkey(high)  # type: ignore[operator]


def test_majors_ignore_pseudo_versions_and_major_one() -> None:
    b = _builder()
    entry = {
        "ranges": [
            {"events": [{"introduced": "0"}, {"fixed": "0.0.0-20260713141742-763625a20721"}]},
            {"events": [{"introduced": "1.2.0"}, {"fixed": "2.0.3"}]},
            {"events": [{"introduced": "4.0.0"}, {"last_affected": "4.1.0"}]},
        ]
    }
    assert b._majors(entry) == {2, 4}


def test_verify_keeps_an_installable_major_module() -> None:
    b = _builder()
    lists = {"github.com/acme/tool": ["v1.0.0"], "github.com/acme/tool/v3": ["v3.4.0", "v3.4.1"]}
    with (
        patch.object(b, "_versions", side_effect=lambda m: lists.get(m, [])),
        patch.object(b, "_declared", side_effect=lambda m, v: m),
    ):
        kept = b.verify(_row())
    assert kept is not None
    assert kept["module"] == "github.com/acme/tool/v3"
    assert (kept["releases_in_range"], kept["newest_in_range"]) == (1, "v3.4.0")


@pytest.mark.parametrize(
    ("lists", "declared", "over"),
    [
        # Tags of the major exist, but go.mod still declares the bare path (OpenBao 2.0 to 2.6).
        ({"github.com/acme/tool/v3": ["v3.4.0"]}, "github.com/acme/tool", {}),
        # The named path itself has the major, as +incompatible: the advisory is right.
        (
            {
                "github.com/acme/tool": ["v3.0.0+incompatible"],
                "github.com/acme/tool/v3": ["v3.4.0"],
            },
            "github.com/acme/tool/v3",
            {},
        ),
        # Another advisory with a shared alias already names the major module.
        (
            {"github.com/acme/tool/v3": ["v3.4.0"]},
            "github.com/acme/tool/v3",
            {"alias_names": ["github.com/acme/tool", "github.com/acme/tool/v3"]},
        ),
        # No release of the major inside the range.
        ({"github.com/acme/tool/v3": ["v3.4.1", "v3.5.0"]}, "github.com/acme/tool/v3", {}),
    ],
)
def test_verify_leaves_out_what_is_right_or_not_installable(
    lists: dict[str, list[str]], declared: str, over: dict[str, Any]
) -> None:
    b = _builder()
    with (
        patch.object(b, "_versions", side_effect=lambda m: lists.get(m, [])),
        patch.object(b, "_declared", side_effect=lambda m, v: declared),
    ):
        assert b.verify(_row(**over)) is None


def test_verify_follows_the_path_go_mod_declares() -> None:
    b = _builder()
    lists = {"github.com/acme/tool/v3": ["v3.4.0"], "acme.dev/tool/v3": ["v3.3.0", "v3.4.0"]}
    with (
        patch.object(b, "_versions", side_effect=lambda m: lists.get(m, [])),
        patch.object(b, "_declared", side_effect=lambda m, v: "acme.dev/tool/v3"),
    ):
        kept = b.verify(_row())
    assert kept is not None and kept["module"] == "acme.dev/tool/v3"
    assert kept["releases_in_range"] == 2
    with (
        patch.object(b, "_versions", side_effect=lambda m: lists.get(m, [])),
        patch.object(b, "_declared", side_effect=lambda m, v: "acme.dev/tool/v3"),
    ):
        named = _row(alias_names=["github.com/acme/tool", "acme.dev/tool/v3"])
        assert b.verify(named) is None  # the advisory already names the declared path
