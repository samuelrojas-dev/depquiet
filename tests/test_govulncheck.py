"""govulncheck JSON streams: real output from golang.org/x/vuln's golden tests."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from depquiet.cli import _read_stdin_report
from depquiet.engine import scan
from depquiet.models import FilterReason, Verdict
from depquiet.parsers.govulncheck import GovulncheckParser, wrap_messages

DATA = Path(__file__).parent / "data" / "govulncheck"


def _report(name: str) -> dict:
    return _read_stdin_report((DATA / f"{name}.json").read_text())


def _triage(report: dict, tmp_path: Path) -> dict[str, object]:
    result = scan(tmp_path, audit_json=report, skip_epss=True)
    assert result.package_manager == "govulncheck"
    return {r.vuln.cve: r for r in result.results}


@pytest.mark.parametrize(
    "name", ["source_call", "source_package", "source_module", "binary_call", "source_stdlib"]
)
def test_stdin_reads_the_message_stream_as_one_report(name: str) -> None:
    report = _report(name)
    assert isinstance(report["govulncheck"], list)
    assert "config" in report["govulncheck"][0]


def test_symbol_scan_matches_govulncheck_own_verdict(tmp_path: Path) -> None:
    # govulncheck's text output for the same run: GO-2021-0265 and GO-2021-0054
    # affect the code (symbol results), GO-2021-0113 is a package result and
    # GO-2020-0015 a module result.
    found = _triage(_report("source_call"), tmp_path)
    assert set(found) == {"GO-2021-0265", "GO-2021-0054", "GO-2021-0113", "GO-2020-0015"}
    called = found["GO-2021-0265"]
    assert called.verdict == Verdict.ACTION
    assert called.evidence.analysis == "govulncheck"
    assert (
        "golang.org/vuln.main (vuln.go:14) -> github.com/tidwall/gjson.Result.Get"
        in (called.evidence.observations[0])
    )
    not_called = found["GO-2021-0113"]
    assert not_called.verdict == Verdict.REVIEW
    assert not_called.reasons == []
    assert "found no call" in not_called.evidence.observations[0]
    not_imported = found["GO-2020-0015"]
    assert not_imported.verdict == Verdict.FILTERED
    assert not_imported.reasons == [FilterReason.UNREACHABLE]


def test_package_scan_never_claims_no_call(tmp_path: Path) -> None:
    found = _triage(_report("source_package"), tmp_path)
    imported = found["GO-2021-0113"]
    assert imported.verdict == Verdict.ACTION
    assert "calls were not checked" in imported.evidence.observations[0]


def test_module_scan_never_claims_no_import(tmp_path: Path) -> None:
    found = _triage(_report("source_module"), tmp_path)
    assert found
    for result in found.values():
        assert FilterReason.UNREACHABLE not in result.reasons
        assert "imports were not checked" in result.evidence.observations[0]


def test_a_report_without_a_scan_level_is_read_as_package_level(tmp_path: Path) -> None:
    report = _report("source_call")
    del report["govulncheck"][0]["config"]["scan_level"]
    found = _triage(report, tmp_path)
    assert found["GO-2021-0113"].verdict == Verdict.ACTION
    assert found["GO-2020-0015"].reasons == [FilterReason.UNREACHABLE]


def test_binary_scan_speaks_of_the_binary(tmp_path: Path) -> None:
    found = _triage(_report("binary_call"), tmp_path)
    assert found["GO-2021-0265"].verdict == Verdict.ACTION
    assert "in the binary" in found["GO-2021-0265"].evidence.observations[0]
    assert "binary contains" in found["GO-2021-0113"].evidence.observations[0]


def test_stdlib_fix_is_a_go_release() -> None:
    (vuln,) = GovulncheckParser.parse(_report("source_stdlib"), Path("."))
    assert vuln.package == "stdlib"
    assert vuln.fix_version == "v1.18.6"
    assert "The fix is Go 1.18.6 or later." in vuln.reported_reach_note
    assert vuln.cve_id.startswith("CVE-")


def test_severity_is_marked_unknown() -> None:
    vulns = GovulncheckParser.parse(_report("source_call"), Path("."))
    assert vulns and not any(v.severity_known for v in vulns)


def test_vulnerable_symbols_come_from_the_advisory() -> None:
    vulns = GovulncheckParser.parse(_report("source_call"), Path("."))
    gjson = next(v for v in vulns if v.cve == "GO-2021-0265")
    assert "github.com/tidwall/gjson.Result.Get" in gjson.vulnerable_functions


def test_other_object_streams_are_not_taken_for_govulncheck() -> None:
    assert wrap_messages([{"matches": []}, {"matches": []}]) is None
    assert wrap_messages([{"progress": {"message": "x"}}]) is None
    with pytest.raises(json.JSONDecodeError):
        _read_stdin_report('{"a": 1}\n{"b": 2}\n')


def test_a_lone_config_message_is_an_empty_report(tmp_path: Path) -> None:
    report = _read_stdin_report('{"config": {"protocol_version": "v1.0.0"}}')
    assert report == {"govulncheck": [{"config": {"protocol_version": "v1.0.0"}}]}
    result = scan(tmp_path, audit_json=report, skip_epss=True)
    assert result.results == []


def test_a_required_module_nothing_imports_is_filtered_even_when_declared(
    tmp_path: Path,
) -> None:
    # A direct requirement no Python-style "declared but unused" rule may keep:
    # Go links statically and loads no package by name.
    (tmp_path / "go.mod").write_text(
        "module golang.org/vuln\n\ngo 1.18\n\nrequire golang.org/x/text v0.3.0\n"
    )
    (tmp_path / "go.sum").write_text(
        "golang.org/x/text v0.3.0 h1:g61tztE5qeGQ89tm6NTjjM9VPIm088od1l6aSorWRWg=\n"
    )
    found = _triage(_report("source_call"), tmp_path)
    assert found["GO-2020-0015"].dependency_type == "direct"
    assert found["GO-2020-0015"].reasons == [FilterReason.UNREACHABLE]


def test_the_report_footer_says_govulncheck_decided(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from depquiet.output import print_scan_result

    print_scan_result(scan(tmp_path, audit_json=_report("source_call"), skip_epss=True))
    out = capsys.readouterr().out
    assert "govulncheck's analysis of your Go build" in out
    assert "not from whether your code calls" not in out
