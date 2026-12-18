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
        "bound": "",
    }
    return row | over


def test_shipped_rows_are_well_formed() -> None:
    rows = corrections.load_module_paths()
    kinds = {r["kind"] for r in rows}
    assert kinds == {"module_path", "package_path"}
    for row in rows:
        assert row["releases_in_range"] >= 1
        if row["kind"] == "module_path":
            assert not re.search(r"/v\d+(/|$)", row["named"]), row["id"]
            assert re.search(r"/v\d+$", row["module"]), row["id"]
        else:  # a package inside the module it maps to, never a command
            assert row["named"].startswith(row["module"] + "/"), row["id"]
            assert not re.search(r"/cmd(/|$)", row["named"]), row["id"]


def test_a_package_path_advisory_reaches_its_module() -> None:
    row = {
        "id": "GHSA-aaaa-bbbb-cccc",
        "severity": "HIGH",
        "kind": "package_path",
        "named": "golang.org/x/net/html",
        "module": "golang.org/x/net",
        "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "0.33.0"}]}],
        "go_vulndb": ["GO-2024-3333"],
    }
    with (
        patch.object(corrections, "load_module_paths", return_value=(row,)),
        patch.object(corrections, "load", return_value=()),
    ):
        found = corrections.check(
            [("golang.org/x/net", "v0.32.0", "Go"), ("golang.org/x/net", "v0.33.0", "Go")]
        )
    assert [(c.version, c.kind) for c in found] == [("0.32.0", "package_path")]
    assert "a package inside golang.org/x/net, not the module a lockfile holds" in found[0].line()


def test_package_module_finds_the_module_a_package_belongs_to() -> None:
    b = _builder()
    lists = {"golang.org/x/net": ["v0.32.0", "v0.33.0"]}
    with (
        patch.object(b, "_versions", side_effect=lambda m: lists.get(m, [])),
        patch.object(b, "_get", return_value=None),
    ):
        assert b.package_module("golang.org/x/net/html") == "golang.org/x/net"
        assert b.package_module("golang.org/x/net") == ""  # a module itself
        assert b.package_module("github.com/acme/app/v2") == ""  # a major path, not a package
        # A command is a package main: nothing imports it, so its module is not named.
        assert b.package_module("golang.org/x/net/cmd/tool") == ""
    with (
        patch.object(b, "_versions", side_effect=lambda m: lists.get(m, [])),
        patch.object(b, "_get", return_value='{"Version": "v0.0.0-2026"}'),
    ):
        # A module nested in its repository, with no tags of its own (mattermost/server/v8).
        assert b.package_module("golang.org/x/net/html") == ""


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


def test_a_sent_correction_is_named_in_the_line() -> None:
    found = corrections.Correction(
        id="GHSA-aaaa-bbbb-cccc",
        ecosystem="Go",
        package="github.com/acme/tool/v3",
        version="3.4.0",
        severity="HIGH",
        note="",
        upgrade_to="3.4.1",
        correction="https://github.com/github/advisory-database/pull/1",
        confirmed_by_maintainer=False,
        kind="module_path",
        named="github.com/acme/tool",
    )
    assert found.line().endswith(
        "Correction proposed to GitHub: https://github.com/github/advisory-database/pull/1."
    )
    confirmed = corrections.Correction(**(found.to_dict() | {"confirmed_by_maintainer": True}))
    assert confirmed.line().endswith("/pull/1, confirmed by the package's maintainer.")
    sent = [r for r in corrections.load_module_paths() if r.get("correction")]
    assert {r["id"] for r in sent} >= {"GHSA-vpjc-4jcv-jc29", "GHSA-fgwp-pwqq-g3w4"}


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


def test_verify_leaves_out_a_path_whose_go_mod_declares_another() -> None:
    # github.com/lxc/lxd now serves Incus, a fork: an LXD advisory says nothing about it.
    b = _builder()
    lists = {"github.com/acme/tool/v3": ["v3.4.0"], "acme.dev/tool/v3": ["v3.4.0"]}
    with (
        patch.object(b, "_versions", side_effect=lambda m: lists.get(m, [])),
        patch.object(b, "_declared", side_effect=lambda m, v: "acme.dev/tool/v3"),
    ):
        assert b.verify(_row()) is None


def test_verify_skips_releases_the_proxy_cannot_serve() -> None:
    # The proxy lists releases whose go.mod it cannot fetch; the newest one that loads decides.
    b = _builder()
    lists = {"github.com/acme/tool/v3": ["v3.3.0", "v3.4.0"]}
    mods = {"v3.4.0": "", "v3.3.0": "github.com/acme/tool/v3"}
    with (
        patch.object(b, "_versions", side_effect=lambda m: lists.get(m, [])),
        patch.object(b, "_declared", side_effect=lambda m, v: mods[v]),
    ):
        assert b.verify(_row()) is not None
    with (
        patch.object(b, "_versions", side_effect=lambda m: lists.get(m, [])),
        patch.object(b, "_declared", side_effect=lambda m, v: ""),
    ):
        assert b.verify(_row()) is None  # none loads: not installable from the proxy


def test_github_bound_limits_the_range() -> None:
    # antrea: "introduced 2.5.0" with no fix, but GitHub's bound "< 2.5.2" ends it.
    b = _builder()
    ranges = [{"type": "SEMVER", "events": [{"introduced": "2.5.0"}]}]
    lists = {"github.com/acme/tool/v2": ["v2.5.0", "v2.5.1", "v2.5.2", "v2.6.0"]}
    with patch.object(b, "_versions", side_effect=lambda m: lists.get(m, [])):
        assert b._inside("github.com/acme/tool/v2", 2, ranges, "< 2.5.2") == ["v2.5.0", "v2.5.1"]
    row = {
        "id": "GHSA-aaaa-bbbb-cccc",
        "severity": "HIGH",
        "named": "github.com/acme/tool",
        "module": "github.com/acme/tool/v2",
        "ranges": ranges,
        "bound": "< 2.5.2",
        "go_vulndb": [],
    }
    with (
        patch.object(corrections, "load_module_paths", return_value=(row,)),
        patch.object(corrections, "load", return_value=()),
    ):
        found = corrections.check(
            [("github.com/acme/tool/v2", v, "Go") for v in ("v2.5.1", "v2.5.2")]
        )
    assert [c.version for c in found] == ["2.5.1"]


@pytest.mark.parametrize(
    ("bound", "majors"),
    [("< 2.4.5", {2}), ("< 3.0.0", set()), ("<= 6.0.3", {6})],
)
def test_majors_read_github_bound(bound: str, majors: set[int]) -> None:
    b = _builder()
    entry = {
        "ranges": [{"events": [{"introduced": "1.11.0"}]}],
        "database_specific": {"last_known_affected_version_range": bound},
    }
    assert b._majors(entry) == majors


def _package_correction() -> corrections.Correction:
    return corrections.Correction(
        id="GHSA-aaaa-bbbb-cccc",
        ecosystem="Go",
        package="golang.org/x/net",
        version="0.32.0",
        severity="HIGH",
        note="",
        upgrade_to="0.33.0",
        correction="",
        confirmed_by_maintainer=False,
        kind="package_path",
        named="golang.org/x/net/html",
    )


@pytest.mark.parametrize(
    ("source", "imported", "says"),
    [
        (
            'package main\n\nimport (\n\t"fmt"\n\t"golang.org/x/net/html"\n)\n',
            "yes",
            "Your code imports golang.org/x/net/html.",
        ),
        (
            'package main\n\nimport "golang.org/x/net/http2"\n// "golang.org/x/net/html"\n',
            "no",
            "No .go file here imports golang.org/x/net/html; a dependency still may.",
        ),
    ],
)
def test_package_path_says_whether_the_project_imports_the_package(
    tmp_path: Path, source: str, imported: str, says: str
) -> None:
    (tmp_path / "main.go").write_text(source, encoding="utf-8")
    other = corrections.Correction(
        **(_package_correction().to_dict() | {"kind": "module_path", "named": "x"})
    )
    found = corrections.with_go_imports([_package_correction(), other], tmp_path)
    assert found[0].imported == imported
    assert says in found[0].line()
    assert found[1].imported == ""  # only package path corrections are annotated


def test_without_go_source_nothing_is_said(tmp_path: Path) -> None:
    (tmp_path / "go.mod").write_text("module x\n", encoding="utf-8")
    found = corrections.with_go_imports([_package_correction()], tmp_path)
    assert found[0].imported == ""
    assert "imports" not in found[0].line().split("lockfile.")[-1].split("Upgrade")[0]
