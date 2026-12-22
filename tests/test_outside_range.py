"""GitHub's OSV export loses the end of a range that names no fix ("< 6.0.0", no patched version).

OSV.dev then flags every later release. backpack/crud 7.1.29 was "ACTION REQUIRED" for an
advisory fixed in 7.0.35.
"""

from __future__ import annotations

from depquiet.corrections import github_end
from depquiet.engine import scan
from depquiet.models import FilterReason, Verdict
from depquiet.parsers import osv
from depquiet.rangecheck_locks import covered


def row(*events: dict[str, str], end: str = "", eco: str = "Packagist") -> dict[str, object]:
    entry: dict[str, object] = {
        "package": {"ecosystem": eco, "name": "backpack/crud"},
        "ranges": [{"type": "ECOSYSTEM", "events": list(events)}],
    }
    return entry | (
        {"database_specific": {"last_known_affected_version_range": end}} if end else {}
    )


OPEN = row({"introduced": "5.0.0"}, end="< 6.0.0")
SEVEN = row({"introduced": "7.0.0"}, {"fixed": "7.0.35"})


def record(*rows: dict[str, object], id: str = "GHSA-8xjm-wqrp-2f25") -> dict[str, object]:
    severity = {"severity": "HIGH"}
    return {"id": id, "aliases": ["CVE-1"], "affected": list(rows), "database_specific": severity}


def test_the_lost_end_is_found():
    both = record(OPEN, SEVEN)
    assert github_end(both, "backpack/crud", "7.1.29") == "< 6.0.0"
    assert github_end(both, "Backpack/CRUD", "7.1.29") == "< 6.0.0"  # Packagist ignores case


def test_a_version_github_does_flag_is_never_left_out():
    both = record(OPEN, SEVEN)
    assert github_end(both, "backpack/crud", "5.4.0") == ""
    assert github_end(both, "backpack/crud", "7.0.34") == ""  # past one row's end, inside the other


def test_an_open_range_without_an_end_stays_open():
    assert github_end(record(row({"introduced": "5.0.0"})), "backpack/crud", "7.1.29") == ""


def test_an_end_that_cannot_be_read_leaves_nothing_out():
    odd = record(row({"introduced": "5.0.0"}, end="~> 6"))
    assert github_end(odd, "backpack/crud", "7.1.29") == ""


def parsed(*versions: str, records: list[dict[str, object]]):
    packages = [("backpack/crud", v, "Packagist") for v in versions]
    return osv.parse_osv_response({"results": [{"vulns": records} for _ in versions]}, packages)


def test_another_record_of_the_same_cve_that_flags_the_version_wins():
    other = record(row({"introduced": "0"}), id="GO-1")
    for order in ([record(OPEN), other], [other, record(OPEN)]):
        (vuln,) = parsed("7.1.29", records=order)
        assert vuln.outside_range == ""


def test_an_affected_second_copy_is_not_hidden_by_a_clean_first_one():
    for versions in (("7.1.29", "5.4.0"), ("5.4.0", "7.1.29")):
        (vuln,) = parsed(*versions, records=[record(OPEN, SEVEN)])
        assert (vuln.version, vuln.outside_range) == ("5.4.0", "")


def test_the_scan_filters_it_and_says_why(tmp_path, monkeypatch):
    lock = '{"packages":[{"name":"backpack/crud","version":"%s"}],"packages-dev":[]}'
    (tmp_path / "composer.json").write_text('{"require":{"backpack/crud":"*"}}', encoding="utf-8")
    monkeypatch.setattr(
        osv, "query_osv_batch", lambda *_a, **_k: {"results": [{"vulns": [record(OPEN, SEVEN)]}]}
    )
    monkeypatch.setattr("depquiet.engine.EpssFilter.lookup", lambda *_: None)
    monkeypatch.setattr("depquiet.engine.resolve_cve_aliases", lambda *_: 0)

    (tmp_path / "composer.lock").write_text(lock % "7.1.29", encoding="utf-8")
    (found,) = scan(tmp_path).results
    assert found.verdict is Verdict.FILTERED
    assert found.reasons == [FilterReason.OUTSIDE_RANGE]
    assert "< 6.0.0" in found.evidence.observations[0]

    (tmp_path / "composer.lock").write_text(lock % "5.4.0", encoding="utf-8")
    (found,) = scan(tmp_path).results
    assert FilterReason.OUTSIDE_RANGE not in found.reasons


def test_a_limit_ends_a_range_without_naming_a_fix():
    """OSV's own event for "affected below 4.0.0, no patched version"."""
    rows = [row({"introduced": "3.0.0"}, {"limit": "4.0.0"}, eco="npm")]
    assert [v for v in ("2.9.9", "3.0.0", "3.21.11", "4.0.0", "4.7.1") if covered(rows, v)] == [
        "3.0.0",
        "3.21.11",
    ]


def test_several_limits_no_limit_and_an_unreadable_one():
    start = {"introduced": "1.0.0"}
    assert covered([row(start, {"limit": "2.0.0"}, {"limit": "4.0.0"}, eco="npm")], "3.0.0")
    assert not covered([row(start, {"limit": "2.0.0"}, {"limit": "4.0.0"}, eco="npm")], "4.0.0")
    assert covered([row(start, {"limit": "*"}, eco="npm")], "99.0.0")
    assert covered([row(start, {"limit": "what"}, eco="npm")], "99.0.0")  # never hides
