"""One name can be a package in two registries, and one advisory can be about both."""

from __future__ import annotations

import contextlib
import json
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

import pytest

from depquiet import malware
from depquiet.cli import _alerts_of, main
from depquiet.corrections import Correction, github_end, without_alerts
from depquiet.elsewhere import Elsewhere, _may_lack
from depquiet.models import ScanResult, Severity, TriageResult, Verdict, Vulnerability
from depquiet.output import _print_by_package
from depquiet.parsers.osv import OsvScanner, parse_osv_response

GHSA, CVE = "GHSA-2222-3333-4444", "CVE-2026-11111"


def entry(ecosystem: str, name: str, introduced: str, fixed: str = "", **more) -> dict:
    events = [{"introduced": introduced}, *([{"fixed": fixed}] if fixed else [])]
    return {
        "package": {"ecosystem": ecosystem, "name": name},
        "ranges": [{"type": "ECOSYSTEM", "events": events}],
        **more,
    }


# npm's first, as GitHub writes some of them: 0.5.0 is inside both ranges.
RECORD = {
    "id": GHSA,
    "aliases": [CVE],
    "summary": "acme-client follows redirects with the key",
    "database_specific": {"severity": "HIGH"},
    "affected": [
        entry("npm", "acme-client", "0", "0.5.19"),
        entry("PyPI", "acme-client", "0", "0.7.31"),
    ],
}


def alerts(*packages: tuple[str, str, str], record: dict = RECORD) -> list[Vulnerability]:
    return parse_osv_response({"results": [{"vulns": [record]} for _ in packages]}, list(packages))


def test_each_registry_has_its_own_fixed_release():
    both = alerts(("acme-client", "0.5.0", "PyPI"), ("acme-client", "0.5.0", "npm"))
    assert [(v.ecosystem, v.fix_version) for v in both] == [("PyPI", "0.7.31"), ("npm", "0.5.19")]


@pytest.mark.parametrize("name", ["acme_client", "Acme.Client", "acme-client"])
def test_the_name_as_a_requirements_file_writes_it(name):
    assert alerts((name, "0.5.0", "PyPI"))[0].fix_version == "0.7.31"


def test_the_fixed_release_of_another_registry_is_no_fix():
    # OSV.dev can answer with yesterday's record, which does not name the gem yet.
    assert alerts(("acme-client", "0.5.0", "RubyGems"))[0].fix_version == ""


def test_the_end_that_github_gives_is_the_one_of_the_same_registry():
    bound = {"database_specific": {"last_known_affected_version_range": "< 0.4.0"}}
    record = {"affected": [entry("npm", "acme", "0", **bound), entry("PyPI", "acme", "0")]}
    assert github_end(record, "acme", "0.5.0", "npm") == "< 0.4.0"
    assert github_end(record, "acme", "0.5.0", "PyPI") == ""
    other = {"affected": [entry("npm", "acme", "0"), entry("PyPI", "acme", "0", **bound)]}
    assert github_end(other, "acme", "0.5.0", "PyPI") == "< 0.4.0"


def test_an_alert_past_the_end_of_its_own_registry_says_so():
    bound = {"database_specific": {"last_known_affected_version_range": "< 0.4.0"}}
    record = {
        **RECORD,
        "affected": [entry("npm", "acme", "0", **bound), entry("PyPI", "acme", "0")],
    }
    both = alerts(("acme", "0.5.0", "npm"), ("acme", "0.5.0", "PyPI"), record=record)
    assert [v.outside_range for v in both] == ["< 0.4.0", ""]


def test_every_release_is_malware_only_in_its_registry():
    record = {
        "id": "MAL-2026-11111",
        "summary": "Malicious code in acme-tool",
        "affected": [
            entry("npm", "acme-tool", "0"),
            {**entry("PyPI", "acme-tool", "0"), "ranges": [], "versions": ["1.0.0"]},
        ],
    }
    both = alerts(("acme-tool", "1.0.0", "npm"), ("acme_tool", "1.0.0", "PyPI"), record=record)
    assert [(v.malware, v.every_release) for v in both] == [(True, True), (True, False)]
    record["affected"][1] = entry("PyPI", "acme-tool", "0")
    assert alerts(("acme_tool", "1.0.0", "PyPI"), record=record)[0].every_release


def test_malware_of_pypi_is_not_a_repository_with_that_name(tmp_path: Path):
    lock = '[[package]]\nname = "acme-tool"\nversion = "1.0.0"\nsource = {{ {} }}\n'
    record = {
        "id": "MAL-2026-11111",
        "summary": "Malicious code in acme-tool",
        "affected": [entry("PyPI", "acme-tool", "0")],
    }

    def answer(packages, *_, **__):
        return {"results": [{"vulns": [record]} for _ in packages]}

    def found(source: str) -> int:
        (tmp_path / "uv.lock").write_text("version = 1\n" + lock.format(source), encoding="utf-8")
        with patch("depquiet.parsers.osv.query_osv_batch", side_effect=answer):
            return len(OsvScanner.scan_checked(tmp_path))

    assert found('registry = "https://pypi.org/simple"') == 1
    assert found(f'git = "https://github.com/acme/tool?rev=main#{"a" * 40}"') == 0


def test_malware_in_one_registry_says_nothing_of_the_other():
    record = {"affected": [entry("npm", "acme", "0"), {**entry("PyPI", "acme", "0"), "ranges": []}]}
    assert malware.every_release(record, "acme", "npm")
    assert not malware.every_release(record, "acme", "PyPI")


def test_a_branch_is_compared_with_the_range_of_its_registry():
    branch = Elsewhere("acme", "PyPI", "uv.lock", "git at 1", line="2", branch="2.x")
    record = {"affected": [entry("npm", "acme", "2.0", "3.0"), entry("PyPI", "acme", "5.0", "6.0")]}
    assert not _may_lack(branch, record, None)
    assert _may_lack(replace(branch, ecosystem="npm"), record, None)


def test_each_alert_says_the_lockfile_that_has_it(tmp_path: Path):
    (tmp_path / "Cargo.lock").write_text(
        '[[package]]\nname = "acme"\nversion = "1.0.0"\n'
        'source = "registry+https://github.com/rust-lang/crates.io-index"\n',
        encoding="utf-8",
    )
    (tmp_path / "Gemfile.lock").write_text(
        "GEM\n  remote: https://rubygems.org/\n  specs:\n    acme (1.0.0)\n", encoding="utf-8"
    )
    record = {
        **RECORD,
        "affected": [entry("crates.io", "acme", "0", "2.0.0"), entry("RubyGems", "acme", "0", "3")],
    }

    def answer(packages, *_, **__):
        return {"results": [{"vulns": [record]} for _ in packages]}

    with patch("depquiet.parsers.osv.query_osv_batch", side_effect=answer):
        found = OsvScanner.scan_checked(tmp_path)
    assert sorted((v.ecosystem, v.manifest, v.fix_version) for v in found) == [
        ("RubyGems", "Gemfile.lock", "3"),
        ("crates.io", "Cargo.lock", "2.0.0"),
    ]


def triaged(vuln: Vulnerability) -> TriageResult:
    return TriageResult(vuln=vuln, verdict=Verdict.ACTION)


def test_the_report_has_a_line_for_each_registry(capsys):
    other = replace(alerts(("acme-client", "0.5.0", "npm"))[0], package="zorbly")
    both = alerts(("acme-client", "0.5.0", "PyPI"), ("acme-client", "0.5.0", "npm"))
    _print_by_package([triaged(v) for v in [*both, other]])
    out = capsys.readouterr().out
    assert "acme-client (PyPI)  1 alert  FIX: update to 0.7.31" in out
    assert "acme-client (npm)  1 alert  FIX: update to 0.5.19" in out
    assert "zorbly  1 alert" in out  # one registry: nothing to tell apart


def test_a_plan_leaves_out_the_same_name_of_another_registry():
    both = alerts(("acme-client", "0.5.0", "PyPI"), ("acme-client", "0.5.0", "npm"))
    result = ScanResult(
        project_path=".",
        package_manager="osv",
        total_dependencies=2,
        results=[triaged(v) for v in both],
    )
    assert [r.vuln.ecosystem for r in _alerts_of(result, "uv").results] == ["PyPI"]
    assert [r.vuln.ecosystem for r in _alerts_of(result, "npm").results] == ["npm"]
    unsaid = replace(result, results=[triaged(replace(v, ecosystem="")) for v in both])
    assert _alerts_of(unsaid, "uv") is unsaid


def said(**change) -> Correction:
    base = {
        "id": GHSA,
        "ecosystem": "PyPI",
        "package": "acme-wheel",
        "version": "1.0.0",
        "severity": "HIGH",
        "note": "",
        "upgrade_to": "1.0.1",
        "correction": "",
        "confirmed_by_maintainer": False,
        "kind": "unnamed_package",
        "named": "acme-client",
    }
    return Correction(**{**base, **change})


LOCKED = [("acme_wheel", "1.0.0", "PyPI")]
ALERT = alerts(("acme_wheel", "1.0.0", "PyPI"))[0]
UNSAID = replace(ALERT, ecosystem="", advisory_ids=[], cve=GHSA)


@pytest.mark.parametrize(
    ("correction", "alert", "locked", "stays"),
    [
        (said(), ALERT, LOCKED, False),
        (said(id="GHSA-9999-9999-9999"), ALERT, LOCKED, True),
        (said(package="acme"), ALERT, LOCKED, True),
        # The advisory names the package now, whatever the release of the alert.
        (said(version="1.1.0"), ALERT, LOCKED, False),
        # A range that leaves out this release can still have another one.
        (said(version="1.1.0", kind="range", named=""), ALERT, LOCKED, True),
        (said(version="1.1.0", named=""), ALERT, LOCKED, True),
        (said(kind="range", named=""), ALERT, LOCKED, False),
        (said(kind="range", named=""), replace(ALERT, version="v1.0.0"), LOCKED, False),
        # The gem of that name is another package.
        (said(ecosystem="RubyGems", package="acme_wheel"), ALERT, LOCKED, True),
        # npm audit, pip-audit and uv audit say which tool found it, and not the registry.
        (said(), replace(UNSAID, package_manager="uv"), LOCKED, False),
        (said(), replace(UNSAID, package_manager="npm"), LOCKED, True),
        # Another tool's report says neither. With the name in two registries, it is not known.
        (said(), UNSAID, LOCKED, False),
        (said(), UNSAID, [*LOCKED, ("acme-wheel", "3.0", "npm")], False),
        (said(package="acme_wheel"), UNSAID, [*LOCKED, ("Acme_Wheel", "3.0", "npm")], True),
    ],
)
def test_a_notice_ends_when_an_alert_says_the_same(correction, alert, locked, stays):
    assert without_alerts([correction], [alert], locked) == ([correction] if stays else [])


def test_the_scan_does_not_say_that_your_scanner_misses_what_it_just_reported(tmp_path, capsys):
    # marimo-base is in the list depquiet ships. GitHub names it one day, and OSV.dev that night.
    (tmp_path / "poetry.lock").write_text(
        '[[package]]\nname = "marimo-base"\nversion = "0.22.5"\n', encoding="utf-8"
    )
    (tmp_path / "pyproject.toml").write_text(
        '[tool.poetry]\nname = "app"\nversion = "1"\n'
        '[tool.poetry.dependencies]\nmarimo-base = "0.22.5"\n',
        encoding="utf-8",
    )

    def scan(vulns: list[dict]) -> tuple[str, dict]:
        def answer(packages, *_, **__):
            return {"results": [{"vulns": vulns} for _ in packages]}

        with patch("depquiet.parsers.osv.query_osv_batch", side_effect=answer):
            given = ["--path", str(tmp_path)]
            with contextlib.suppress(SystemExit):
                main(given)
            text = capsys.readouterr().out
            with contextlib.suppress(SystemExit):
                main([*given, "--json"])
            return text, json.loads(capsys.readouterr().out)

    text, report = scan([])
    assert "your scanner does not report it (1)" in text
    assert [c["package"] for c in report["advisory_corrections"]] == ["marimo-base"]
    now = {
        **RECORD,
        "id": "GHSA-2679-6mx9-h9xc",
        "aliases": ["CVE-2026-39987"],
        "affected": [entry("PyPI", "marimo-base", "0", "0.23.0")],
    }
    text, report = scan([now])
    assert "marimo-base  1 alert  FIX: update to 0.23.0" in text
    assert "does not report" not in text
    assert report["advisory_corrections"] == []
    assert [(r["ecosystem"], r["severity"]) for r in report["results"]] == [
        ("PyPI", Severity.HIGH.value)
    ]
