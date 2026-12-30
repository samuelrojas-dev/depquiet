"""The release that depquiet names has to clear the alerts it is named for."""

from __future__ import annotations

import contextlib
import json
from pathlib import Path

import pytest

from depquiet import clears
from depquiet.clears import best, choose, fill
from depquiet.cli import main
from depquiet.dashboard import _packages
from depquiet.engine import scan
from depquiet.fix import apply_fixes
from depquiet.fixcheck import fix_targets
from depquiet.models import ScanResult, TriageResult, Verdict, Vulnerability
from depquiet.output import _print_by_package
from depquiet.parsers.grype import GrypeParser
from depquiet.parsers.osv import parse_osv_response
from depquiet.parsers.snyk import SnykParser
from depquiet.parsers.trivy import TrivyParser
from depquiet.scanners import ScanError


def advisory(number: int, *ranges: tuple[str, str], name="acme-db", ecosystem="npm", **more):
    return {
        "id": f"GHSA-{number:04}-0000-0000",
        "aliases": [f"CVE-2026-{number:05}"],
        "summary": f"Bug {number}",
        "database_specific": {"severity": "HIGH"},
        "affected": [
            {
                "package": {"ecosystem": ecosystem, "name": name},
                "ranges": [
                    {
                        "type": "SEMVER",
                        "events": [{"introduced": low}, *([{"fixed": high}] if high else [])],
                    }
                ],
            }
            for low, high in ranges
        ],
        **more,
    }


# 1.0.0 is in both. The first is fixed in 2.3.3, which is still inside a range of the second.
OLD = advisory(1, ("0", "2.3.3"))
LINES = advisory(2, ("0", "2.2.28"), ("2.3.0", "2.3.9"), ("2.4.0", "2.4.4"))


def left(number: int) -> str:
    return f"CVE-2026-{number:05}"


@pytest.mark.parametrize(
    ("records", "start", "expected"),
    [
        ([OLD], "2.3.3", ("2.3.3", [])),
        ([OLD, LINES], "2.3.3", ("2.3.9", [])),
        # An advisory without a fix stays whatever the release: it moves nothing, and it is said.
        ([OLD, advisory(3, ("0", ""))], "2.3.3", ("2.3.3", [left(3)])),
        ([OLD, LINES, advisory(3, ("0", ""))], "2.3.3", ("2.3.9", [left(3)])),
        # One that is newer than the installed release: 2.3.9 would bring it.
        ([OLD, LINES, advisory(4, ("2.3.5", "2.4.4"))], "2.3.3", ("2.4.4", [])),
        # 2.2.28 is out of it too, and it is a step back.
        ([LINES], "2.3.3", ("2.3.9", [])),
        # A release candidate only when nothing else does as well.
        (
            [advisory(5, ("0", "3.0.0-rc.1")), advisory(6, ("0", "2.0.0"), ("3.1.0", "3.1.1"))],
            "2.3.3",
            ("3.1.1", []),
        ),
        ([advisory(5, ("0", "3.0.0-rc.1"))], "2.3.3", ("3.0.0-rc.1", [])),
        # A project that is on one already can take the next.
        (
            [advisory(5, ("0", "3.0.0-rc.2"), ("4.0.0", "4.0.1"))],
            "3.0.0-rc.1",
            ("3.0.0-rc.2", []),
        ),
        ([{**LINES, "withdrawn": "2026-01-01T00:00:00Z"}], "2.3.3", ("2.3.3", [])),
        # Another package of the same advisory, and another registry.
        ([advisory(2, ("0", "9.0.0"), name="acme-ui")], "2.3.3", ("2.3.3", [])),
        ([advisory(2, ("0", "9.0.0"), ecosystem="PyPI")], "2.3.3", ("2.3.3", [])),
    ],
)
def test_the_lowest_release_out_of_every_advisory(records, start, expected):
    assert choose(records, "acme-db", "npm", start) == expected


def test_an_advisory_and_its_twin_are_one():
    twin = {**advisory(3, ("0", "")), "id": "PYSEC-2026-3"}
    assert choose([advisory(3, ("0", "")), twin], "acme-db", "npm", "2.3.3")[1] == [left(3)]
    alone = {**advisory(3, ("0", "")), "aliases": []}
    assert choose([alone], "acme-db", "npm", "2.3.3")[1] == ["GHSA-0003-0000-0000"]


def test_the_end_that_github_gives_counts():
    # GitHub's export writes "below 2.0.0, no patched release" as an open range and a bound.
    ended = advisory(3, ("0", ""))
    ended["affected"][0]["database_specific"] = {"last_known_affected_version_range": "< 2.0.0"}
    assert choose([ended], "acme-db", "npm", "2.3.3") == ("2.3.3", [])


def test_a_commit_is_not_a_release():
    commits = advisory(2, ("0", "2.3.9"))
    commits["affected"][0]["ranges"].append(
        {"type": "GIT", "events": [{"introduced": "0"}, {"fixed": "9f" * 20}]}
    )
    assert choose([commits], "acme-db", "npm", "2.3.3")[0] == "2.3.9"
    commits["affected"][0]["ranges"][0]["events"][1] = {"last_affected": "2.5.0"}
    assert choose([commits], "acme-db", "npm", "2.3.3") == ("2.3.3", [left(2)])


def test_what_the_scan_filtered_asks_for_no_upgrade():
    assert choose([OLD, LINES], "acme-db", "npm", "2.3.3", [left(2)]) == ("2.3.3", [])


def triaged(*records, verdict=Verdict.ACTION, version="1.0.0", ecosystem="npm", name="acme-db"):
    answer = {"results": [{"vulns": list(records)}]}
    found = parse_osv_response(answer, [(name, version, ecosystem)])
    return [TriageResult(vuln=v, verdict=verdict) for v in found]


class Web:
    """OSV.dev: what it was asked, and the advisories it has."""

    def __init__(self, *records: dict) -> None:
        self.records = list(records)
        self.asked: list[tuple[str, str, str]] = []
        self.read: list[tuple[str, str]] = []

    def ids(self, packages):
        self.asked += packages
        return [
            [r["id"] for r in self.records if choose([r], n, e, v) != (v, [])]
            for n, v, e in packages
        ]

    def all(self, name, ecosystem):
        self.read.append((name, ecosystem))
        return self.records


def told(results) -> list[tuple[str, list[str]]]:
    return [(r.vuln.upgrade_to, r.vuln.upgrade_leaves) for r in results]


def test_every_alert_of_the_package_says_the_same_release():
    rows, web = triaged(OLD, LINES), Web(OLD, LINES)
    assert [r.vuln.fix_version for r in rows] == ["2.3.3", "2.2.28"]
    fill(rows, "osv", web.ids, web.all)
    assert told(rows) == [("2.3.9", [])] * 2
    assert web.asked == [("acme-db", "2.3.3", "npm")]
    assert [r.vuln.fix_label for r in rows] == ["2.3.9"] * 2


def test_the_advisories_are_read_only_when_the_release_has_some():
    rows, web = triaged(OLD), Web(OLD)
    fill(rows, "osv", web.ids, web.all)
    assert told(rows) == [("2.3.3", [])]
    assert web.read == []


def test_the_alerts_to_act_on_decide():
    # The one that needs 9.0.0 is filtered: no reason to go that far.
    far = advisory(6, ("0", "9.0.0"))
    rows = [*triaged(OLD), *triaged(far, verdict=Verdict.FILTERED)]
    web = Web(OLD, far)
    fill(rows, "osv", web.ids, web.all)
    assert told(rows) == [("2.3.3", [])] * 2
    assert web.read == []
    rows = [*triaged(OLD, verdict=Verdict.REVIEW), *triaged(far, verdict=Verdict.FILTERED)]
    fill(rows, "osv", web.ids, web.all)
    assert told(rows) == [("2.3.3", [])] * 2
    rows = triaged(far, verdict=Verdict.FILTERED)
    fill(rows, "osv", web.ids, web.all)
    assert told(rows) == [("", [])]
    rows = [*triaged(far, verdict=Verdict.REVIEW), *triaged(OLD)]
    fill(rows, "osv", Web().ids, web.all)
    assert told(rows) == [("2.3.3", [])] * 2


def test_a_filtered_alert_is_known_by_any_of_its_ids():
    rows = [*triaged(OLD), *triaged(LINES, verdict=Verdict.FILTERED)]
    rows[1].vuln.advisory_ids = []  # as uv audit and npm audit give it
    newer = advisory(4, ("2.3.3", "2.3.5"))
    web = Web(OLD, LINES, newer)
    fill(rows, "osv", web.ids, web.all)
    assert told(rows) == [("2.3.5", [])] * 2


def test_two_registries_are_asked_apart():
    gem = advisory(1, ("0", "5.0.0"), ecosystem="RubyGems")
    rows, web = [*triaged(OLD), *triaged(gem, ecosystem="RubyGems")], Web()
    fill(rows, "osv", web.ids, web.all)
    assert sorted(web.asked) == [("acme-db", "2.3.3", "npm"), ("acme-db", "5.0.0", "RubyGems")]


def test_the_scanner_says_the_registry_when_the_alert_does_not():
    def rows():
        alert = Vulnerability(cve="CVE-2026-00001", package="acme", version="1", severity=1)
        alert.fix_version = "2"
        return [TriageResult(vuln=alert, verdict=Verdict.ACTION)]

    for manager, asked in (("uv", [("acme", "2", "PyPI")]), ("pnpm", [("acme", "2", "npm")])):
        web = Web()
        fill(rows(), manager, web.ids, web.all)
        assert web.asked == asked
    web = Web()
    fill(rows(), "trivy", web.ids, web.all)
    assert web.asked == []


@pytest.mark.parametrize(
    "change", [{"application": "Acme 1"}, {"malware": True}, {"locked_from": "git"}]
)
def test_an_alert_that_no_release_of_the_package_fixes_is_not_asked(change):
    rows, web = triaged(OLD), Web(OLD, LINES)
    for name, value in change.items():
        setattr(rows[0].vuln, name, value)
    fill(rows, "osv", web.ids, web.all)
    assert (web.asked, told(rows)) == ([], [("", [])])


def test_npms_own_answer_is_kept():
    rows, web = triaged(OLD, LINES), Web(OLD, LINES)
    rows[0].vuln.fix_package = "acme-app"
    fill(rows, "npm", web.ids, web.all)
    assert web.asked == []
    assert best(rows) == ("acme-app", "2.3.3", [])
    assert rows[0].vuln.fix_label == "acme-app@2.3.3"


def test_the_report_names_it_and_says_what_stays(capsys):
    never = advisory(3, ("0", ""))
    newer = advisory(7, ("2.0.0", ""))
    rows, web = triaged(OLD, LINES, never), Web(OLD, LINES, never, newer)
    fill(rows, "osv", web.ids, web.all)
    _print_by_package(rows)
    line = capsys.readouterr().out.splitlines()[0]
    # The one without a fix is among the alerts; the other is only in the newer releases.
    assert "FIX: update to 2.3.9 (1 list no fixed release) (2.3.9 still has CVE-2026-00007)" in line
    assert rows[2].vuln.fix_label == ""


def test_an_alert_that_stays_keeps_its_own_fixed_release():
    alert = triaged(OLD)[0].vuln
    alert.upgrade_to, alert.upgrade_leaves = "2.3.9", [alert.cve]
    assert alert.fix_label == "2.3.3"


def test_the_dashboard_has_it():
    rows, web = triaged(OLD, LINES), Web(OLD, LINES)
    fill(rows, "osv", web.ids, web.all)
    result = ScanResult(project_path=".", package_manager="osv", total_dependencies=1, results=rows)
    assert _packages(result)["acme-db"].fix_version == "2.3.9"


def test_the_same_name_in_two_registries_is_fixed_twice(tmp_path: Path):
    gem = advisory(1, ("0", "5.0.0"), ecosystem="RubyGems")
    rows, web = [*triaged(OLD), *triaged(gem, ecosystem="RubyGems")], Web()
    fill(rows, "osv", web.ids, web.all)
    result = ScanResult(
        project_path=str(tmp_path), package_manager="osv", total_dependencies=2, results=rows
    )
    assert [f.to_version for f in apply_fixes(result, tmp_path, dry_run=True).manual] == [
        "2.3.3",
        "5.0.0",
    ]


def test_the_plan_and_the_fix_take_that_release(tmp_path: Path):
    old, lines = (
        advisory(1, ("0", "2.3.3"), ecosystem="PyPI"),
        advisory(2, ("0", "2.2.28"), ("2.3.0", "2.3.9"), ecosystem="PyPI"),
    )
    rows, web = triaged(old, lines, ecosystem="PyPI"), Web(old, lines)
    fill(rows, "pip", web.ids, web.all)
    result = ScanResult(
        project_path=str(tmp_path), package_manager="pip", total_dependencies=1, results=rows
    )
    assert fix_targets(result) == {"acme-db": "2.3.9"}
    assert {f.to_version for f in apply_fixes(result, tmp_path, dry_run=True).manual} == {"2.3.9"}


@pytest.fixture
def project(tmp_path: Path, monkeypatch) -> Path:
    (tmp_path / "Gemfile.lock").write_text(
        "GEM\n  remote: https://rubygems.org/\n  specs:\n    acme-db (1.0.0)\n", encoding="utf-8"
    )
    old = advisory(1, ("0", "2.3.3"), ecosystem="RubyGems")
    lines = advisory(2, ("0", "2.2.28"), ("2.3.0", "2.3.9"), ecosystem="RubyGems")
    monkeypatch.setattr(
        "depquiet.parsers.osv.query_osv_batch",
        lambda packages, *_, **__: {"results": [{"vulns": [old, lines]} for _ in packages]},
    )
    monkeypatch.setattr("depquiet.filters.epss.EpssFilter.lookup", lambda *_: None)
    web = Web(old, lines)
    monkeypatch.setattr(clears, "ids", web.ids)
    monkeypatch.setattr(clears, "records", web.all)
    return tmp_path


def test_the_json_has_both(project, monkeypatch, capsys):
    never = advisory(3, ("2.0.0", ""), ecosystem="RubyGems")
    web = Web(never)
    monkeypatch.setattr(clears, "ids", web.ids)
    monkeypatch.setattr(clears, "records", web.all)
    with contextlib.suppress(SystemExit):
        main(["--path", str(project), "--json"])
    rows = json.loads(capsys.readouterr().out)["results"]
    assert {(r["upgrade_to"], *r["upgrade_leaves"]) for r in rows} == {("2.3.3", left(3))}


def test_a_scan_asks_and_one_without_network_does_not(project, monkeypatch):
    assert {r.vuln.upgrade_to for r in scan(project).results} == {"2.3.9"}
    audit = {
        "dependencies": [
            {
                "name": "acme-db",
                "version": "1.0.0",
                "vulns": [{"id": left(1), "fix_versions": ["2.3.3"], "description": "Bug"}],
            }
        ]
    }
    offline = scan(project, audit_json=audit, skip_epss=True)
    assert [(r.vuln.fix_version, r.vuln.upgrade_to) for r in offline.results] == [("2.3.3", "")]

    def down(*_):
        raise ScanError("could not query OSV.dev")

    monkeypatch.setattr(clears, "ids", down)
    assert [r.vuln.fix_label for r in scan(project).results] == ["2.3.3", "2.2.28"]


def test_other_scanners_list_a_release_for_each_line(tmp_path: Path):
    trivy = {
        "Results": [
            {
                "Class": "lang-pkgs",
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": "CVE-2026-00002",
                        "PkgName": "acme-db",
                        "InstalledVersion": "2.3.0",
                        "FixedVersion": "2.2.28, 2.3.9, 2.4.4",
                        "Severity": "HIGH",
                    }
                ],
            }
        ]
    }
    assert TrivyParser.parse(trivy, tmp_path)[0].fix_version == "2.3.9"
    trivy["Results"][0]["Vulnerabilities"][0]["FixedVersion"] = ""
    assert TrivyParser.parse(trivy, tmp_path)[0].fix_version == ""
    grype = {
        "matches": [
            {
                "vulnerability": {
                    "id": "CVE-2026-00002",
                    "severity": "High",
                    "fix": {"versions": ["2.2.28", "2.3.9"], "state": "fixed"},
                },
                "artifact": {"name": "acme-db", "version": "2.3.0", "type": "npm"},
            }
        ]
    }
    assert GrypeParser.parse(grype, tmp_path)[0].fix_version == "2.3.9"
    snyk = {
        "vulnerabilities": [
            {
                "id": "SNYK-JS-ACMEDB-1",
                "packageName": "acme-db",
                "version": "2.3.0",
                "severity": "high",
                "fixedIn": ["2.2.28", "2.3.9"],
            }
        ]
    }
    assert SnykParser.parse(snyk, tmp_path)[0].fix_version == "2.3.9"
