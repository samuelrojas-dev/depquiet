"""corrections/major_gap.py: npm ranges that start at a new major with nothing below."""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "corrections"))

import major_gap


def _write(root: Path, ghsa: str, *starts: str) -> None:
    ranges = [{"type": "SEMVER", "events": [{"introduced": s}, {"fixed": "9.9.9"}]} for s in starts]
    adv = {
        "id": ghsa,
        "published": "2026-01-01T00:00:00Z",
        "affected": [{"package": {"ecosystem": "npm", "name": "tar"}, "ranges": ranges}],
    }
    d = root / "advisories" / "github-reviewed" / "2026" / "01" / ghsa
    d.mkdir(parents=True)
    (d / f"{ghsa}.json").write_text(json.dumps(adv))


def test_only_ranges_starting_at_a_major_with_nothing_below_are_listed(tmp_path: Path) -> None:
    _write(tmp_path, "GHSA-aaaa-aaaa-aaaa", "7.0.0")  # listed: nothing below 7.0.0
    _write(tmp_path, "GHSA-bbbb-bbbb-bbbb", "7.0.0", "6.2.0")  # 6.x already listed
    _write(tmp_path, "GHSA-cccc-cccc-cccc", "7.5.0")  # not a major start
    _write(tmp_path, "GHSA-dddd-dddd-dddd", "0")  # starts at 0
    got = [(a["id"], name, major) for a, name, major in major_gap.gaps(tmp_path)]
    assert got == [("GHSA-aaaa-aaaa-aaaa", "tar", 7)]
