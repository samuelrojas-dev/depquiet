"""Locked releases past an advisory range that names no fix, checked offline."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from depquiet import open_ranges

ROOT = Path(__file__).resolve().parents[1]


def _row(
    package: str = "aim",
    last: str = "3.25.0",
    ranges: list[dict[str, Any]] | None = None,
    severity: str = "CRITICAL",
    ecosystem: str = "PyPI",
    id_: str = "GHSA-aaaa-bbbb-cccc",
    near: tuple[str, ...] = ("3.25.1", "3.29.1", "9.0.0", "3.0.14", "2.8.3.post1"),
) -> dict[str, Any]:
    events = [{"introduced": "0"}, {"last_affected": last}]
    return {
        "id": id_,
        "severity": severity,
        "summary": "Aim Web API vulnerable to Remote Code Execution",
        "published": "2024-04-10",
        "ecosystem": ecosystem,
        "package": package,
        "last_affected": last,
        "first_release_after": "3.25.1",
        "near": list(near),
        "affected": [
            {
                "package": {"ecosystem": ecosystem, "name": package},
                "ranges": ranges or [{"type": "ECOSYSTEM", "events": events}],
            }
        ],
    }


@pytest.fixture
def rows(monkeypatch: pytest.MonkeyPatch):
    def use(*data: dict[str, Any]) -> None:
        open_ranges.load.cache_clear()
        open_ranges._index.cache_clear()
        monkeypatch.setattr(open_ranges, "load", lambda: tuple(data))

    yield use
    open_ranges._index.cache_clear()


def test_a_release_past_the_range_is_listed_and_one_inside_is_not(rows) -> None:
    rows(_row())
    assert [o.version for o in open_ranges.check([("aim", "3.29.1", "PyPI")])] == ["3.29.1"]
    # Inside the range every scanner already reports it.
    assert open_ranges.check([("aim", "3.25.0", "PyPI"), ("aim", "3.1.0", "PyPI")]) == []
    # A version that does not parse is never listed.
    assert open_ranges.check([("aim", "main", "PyPI")]) == []


def test_a_release_far_past_the_range_is_counted_not_listed(rows) -> None:
    rows(_row(near=("3.25.1",)))
    found = open_ranges.check([("aim", "3.29.1", "PyPI")])
    assert [o.near for o in found] == [False]
    assert open_ranges.open_range_lines(found) == [
        "1 locked release is more than a year past an advisory range that names no fix; "
        "the fix is likely in, so they are not listed (--json lists them)."
    ]


def test_another_range_of_the_advisory_that_covers_it_wins(rows) -> None:
    # async-http-client: 2.x ends at last_affected 2.16.1, 3.x is fixed in 3.0.14.
    ranges = [
        {"type": "ECOSYSTEM", "events": [{"introduced": "3.0.0"}, {"fixed": "3.0.14"}]},
        {"type": "ECOSYSTEM", "events": [{"introduced": "2.1.0"}, {"last_affected": "2.16.1"}]},
    ]
    name = "org.asynchttpclient:async-http-client"
    rows(_row(package=name, last="2.16.1", ranges=ranges, ecosystem="Maven"))
    # The 2.x range is an old branch: 3.x names its fix, so nothing above 2.16.1 is listed.
    assert open_ranges.check([(name, "3.0.5", "Maven")]) == []
    assert open_ranges.check([(name, "3.0.14", "Maven")]) == []


def test_names_match_the_way_the_ecosystem_does(rows) -> None:
    rows(_row(package="Flash_Attn", last="2.8.3"))
    found = open_ranges.check([("flash-attn", "2.8.3.post1", "PyPI")])
    assert [o.id for o in found] == ["GHSA-aaaa-bbbb-cccc"]
    assert open_ranges.check([("flash-attn", "2.8.3.post1", "npm")]) == []


def test_most_severe_first_and_the_text_is_capped(rows) -> None:
    rows(
        *(_row(package=f"p{i}", severity="LOW", id_=f"GHSA-low{i}") for i in range(11)),
        _row(package="zz", severity="CRITICAL", id_="GHSA-crit"),
    )
    pins = [*((f"p{i}", "9.0.0", "PyPI") for i in range(11)), ("zz", "9.0.0", "PyPI")]
    found = open_ranges.check(pins)
    assert found[0].id == "GHSA-crit"
    lines = open_ranges.open_range_lines(found)
    assert "range ended (12)" in lines[0] and "nothing shows the fix is in" in lines[0]
    assert "zz 9.0.0: GHSA-crit (critical) ends at 3.25.0 and names no fix." in lines[1]
    assert lines[-1] == "   ... and 2 more (--json lists them all)."
    assert open_ranges.open_range_lines([]) == []


def _run(tmp_path: Path, *extra: str) -> int:
    from depquiet.cli import main
    from depquiet.config import Config
    from depquiet.models import ScanResult

    result = ScanResult(
        project_path=str(tmp_path), package_manager="uv", total_dependencies=1, results=[]
    )
    with (
        patch("depquiet.cli.scan", return_value=result),
        patch("depquiet.cli.load_config", return_value=Config()),
        patch("depquiet.cli.load_policy", return_value=None),
        patch("depquiet.cli.load_ignore", return_value=None),
    ):
        return main(["--path", str(tmp_path), "--offline", *extra])


def test_scan_lists_open_ranges_only_when_asked(tmp_path, capsys, rows) -> None:
    rows(_row())
    (tmp_path / "requirements.txt").write_text("aim==3.29.1\n")
    _run(tmp_path, "--json")
    assert "open_ranges" not in json.loads(capsys.readouterr().out)
    _run(tmp_path, "--open-ranges")
    out = capsys.readouterr().out
    assert "you lock a release from the year after their range ended (1)" in out
    assert "aim 3.29.1: GHSA-aaaa-bbbb-cccc (critical) ends at 3.25.0" in out
    _run(tmp_path, "--open-ranges", "--json")
    data = json.loads(capsys.readouterr().out)
    assert data["open_ranges"][0]["first_release_after"] == "3.25.1"


def test_org_report_lists_open_ranges_and_never_fails_on_them(rows) -> None:
    from depquiet import orgscan

    rows(_row())

    def fetch(url: str) -> str:
        return "aim==3.29.1\n" if url.endswith("/requirements.txt") else ""

    assert orgscan.check_repository("acme/app", fetch_text=fetch).open_ranges == []
    result = orgscan.check_repository("acme/app", fetch_text=fetch, open_ranges=True)
    assert [o.id for o in result.open_ranges] == ["GHSA-aaaa-bbbb-cccc"]
    assert result.open_range_paths == ["requirements.txt"]
    text = "\n".join(orgscan.report_lines("acme", [result], 90))
    assert "acme/app: aim 3.29.1 (GHSA-aaaa-bbbb-cccc, CRITICAL) ends at 3.25.0." in text
    assert result.to_dict()["open_ranges"][0]["package"] == "aim"
    # Unchecked: --fail-on-findings counts corrections only.
    assert not result.corrections


def test_shipped_list_is_well_formed() -> None:
    rows = open_ranges.load()
    assert rows, "data/open_ranges.json is empty: run python corrections/open_ranges.py"
    for row in rows:
        assert row["id"].startswith("GHSA-") and row["last_affected"] and row["affected"]
        assert open_ranges.vkey(row["last_affected"]) is not None
    checked = json.loads((ROOT / "corrections" / "open_ranges_checked.json").read_text("utf-8"))
    skipped = (
        set(checked["fixed_in_next_release"]) | set(checked["corrected"]) | set(checked["no_gap"])
    )
    assert not skipped & {row["id"] for row in rows}


def test_builder_keeps_open_ranges_and_drops_covered_ones(tmp_path, monkeypatch) -> None:
    spec = importlib.util.spec_from_file_location(
        "open_ranges_build", ROOT / "corrections" / "open_ranges.py"
    )
    assert spec and spec.loader
    builder = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(builder)

    def advisory(id_: str, ranges: list[dict[str, Any]]) -> dict[str, Any]:
        return {
            "id": id_,
            "summary": "s",
            "published": "2024-01-01T00:00:00Z",
            "database_specific": {"severity": "HIGH"},
            "affected": [{"package": {"ecosystem": "PyPI", "name": "pkg"}, "ranges": ranges}],
        }

    open_r = [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"last_affected": "1.0"}]}]
    two = [
        *open_r,
        {"type": "ECOSYSTEM", "events": [{"introduced": "1.1"}, {"fixed": "9.0"}]},
    ]
    for id_, ranges in (("GHSA-open-0000-0000", open_r), ("GHSA-two0-0000-0000", two)):
        folder = tmp_path / id_
        folder.mkdir()
        (folder / f"{id_}.json").write_text(json.dumps(advisory(id_, ranges)))
    monkeypatch.setattr(builder, "CHECKED", tmp_path / "none.json")
    monkeypatch.setattr(
        builder,
        "releases",
        lambda eco, name: {
            "0.9": "",
            "1.0": "",
            "1.1": "2024-02-01",
            "1.2rc1": "",
            "1.3": "2024-06-01",
            "2.0": "2025-09-01",
        },
    )
    data = builder.build(tmp_path, workers=1)
    kept = {r["id"]: r for r in data["open_ranges"]}
    # The second advisory's fixed range covers 1.1: no open range.
    assert set(kept) == {"GHSA-open-0000-0000"}
    assert kept["GHSA-open-0000-0000"]["first_release_after"] == "1.1"
    # The pre-release is not counted; 2.0 came out more than a year after 1.1.
    assert kept["GHSA-open-0000-0000"]["releases_after"] == 3
    assert kept["GHSA-open-0000-0000"]["near"] == ["1.1", "1.3"]
