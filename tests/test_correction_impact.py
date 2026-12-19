"""corrections/impact.py: downloads of the releases open corrections add."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "corrections"))

import impact

# glob-parent's GHSA-ww39-953v-wcq6: GitHub starts at 4.0.0, the correction at 3.1.0.
RECORD = {
    "id": "GHSA-ww39-953v-wcq6",
    "correction": "https://github.com/github/advisory-database/pull/12916",
    "severity": "HIGH",
    "status": "open",
    "affected": [{"package": {"ecosystem": "npm", "name": "glob-parent"}}],
}


class _Hit:
    id = "GHSA-ww39-953v-wcq6"


def _only_3_1_0(packages):
    # What depquiet.corrections.check reports for this correction (it does not depend on
    # whether the correction is still open in the shipped data).
    return [_Hit()] if next(iter(packages))[1] == "3.1.0" else []


def test_only_the_releases_the_correction_adds_are_counted(monkeypatch) -> None:
    def fake_get(url: str):
        if url.startswith("https://registry.npmjs.org/"):
            return {"versions": {v: {} for v in ("3.0.1", "3.1.0", "4.0.0", "5.1.2")}}
        if url.startswith("https://api.npmjs.org/versions/"):
            return {"downloads": {"3.0.1": 7, "3.1.0": 1000, "4.0.0": 50, "5.1.2": 9}}
        raise AssertionError(url)

    monkeypatch.setattr(impact, "get", fake_get)
    monkeypatch.setattr(impact.dc, "check", _only_3_1_0)
    (row,) = impact.impact([RECORD])
    # 3.1.0 is added; 4.0.0 GitHub already covers; 3.0.1 and 5.1.2 are not affected.
    assert (row["releases_added"], row["downloads"], row["period"]) == (1, 1000, "last week")
    assert row["added"] == {"3.1.0": 1000}


def test_merged_corrections_are_skipped(monkeypatch) -> None:
    monkeypatch.setattr(impact, "get", lambda url: (_ for _ in ()).throw(AssertionError(url)))
    assert impact.impact([{**RECORD, "status": "merged"}]) == []


def test_without_per_version_counts_only_releases_are_counted(monkeypatch) -> None:
    def fake_get(url: str):
        if url.startswith("https://registry.npmjs.org/"):
            return {"versions": {"3.1.0": {}, "4.0.0": {}}}
        raise OSError("blocked")

    monkeypatch.setattr(impact, "get", fake_get)
    monkeypatch.setattr(impact.dc, "check", _only_3_1_0)
    (row,) = impact.impact([RECORD])
    assert (row["releases_added"], row["downloads"]) == (1, None)
