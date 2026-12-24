"""A project with npm and Python dependencies is scanned for both in one run, and so are its
composer.lock, Gemfile.lock, go.sum and the others no native scanner reads.

Half of the public projects measured for 0.33 (saleor, open-webui, redash,
pretix, gradio, jupyterhub...) declare both. Until 0.35 a default run scanned
the first ecosystem found and only named the other in a note, so a clean npm
report said nothing about the Python side. Until 0.115 it did not even name the
others: next to a package-lock.json, a Gemfile.lock with 39 alerts was "No
vulnerabilities found".
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

import depquiet.engine as engine
import depquiet.parsers.osv as osv
from depquiet.cli import _alerts_of, _plan_hint, _still_open, main
from depquiet.engine import scan
from depquiet.finding_identity import report_contexts, report_for_scan
from depquiet.fix import apply_fixes
from depquiet.fixplan import FixPlan, PlanItem
from depquiet.html_report import render_html
from depquiet.models import FilterReason, Severity, Verdict, Vulnerability
from depquiet.output import print_scan_result
from depquiet.sarif import _build_locations
from depquiet.scanners import ScanError
from depquiet.summary import render_summary
from depquiet.vex import build_vex


def _json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data), encoding="utf-8")


def _project(tmp_path: Path) -> Path:
    _json(
        tmp_path / "package.json",
        {"dependencies": {"web-lib": "1"}, "devDependencies": {"bundler": "1"}},
    )
    _json(
        tmp_path / "package-lock.json",
        {
            "lockfileVersion": 3,
            "packages": {
                "": {"dependencies": {"web-lib": "1"}, "devDependencies": {"bundler": "1"}},
                "node_modules/web-lib": {"version": "1.0.0"},
                "node_modules/bundler": {"version": "1.0.0", "dev": True},
            },
        },
    )
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "svc"\ndependencies = ["api-lib"]\n'
        '[dependency-groups]\ndev = ["linter"]\n',
        encoding="utf-8",
    )
    (tmp_path / "web.js").write_text("require('web-lib')\n", encoding="utf-8")
    (tmp_path / "svc.py").write_text("import api_lib\n", encoding="utf-8")
    return tmp_path


def _vuln(package: str, cve: str) -> Vulnerability:
    return Vulnerability(
        cve=cve,
        package=package,
        version="1.0.0",
        severity=Severity.HIGH,
        title="Synthetic",
        fix_version="2.0.0",
        is_direct=True,
    )


REPORTS = {
    "npm": [_vuln("web-lib", "GHSA-web"), _vuln("bundler", "GHSA-bundler")],
    "pip": [_vuln("api-lib", "PYSEC-api"), _vuln("linter", "PYSEC-linter")],
}


@pytest.fixture
def scanners(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    seen: list[str] = []

    def fake(pm: str, project: Path, *, offline: bool, own: list[str] | None = None, **_: object):
        seen.append(pm)
        if isinstance(REPORTS.get(pm), ScanError):
            raise REPORTS[pm]  # type: ignore[misc]
        return [_vuln(v.package, v.cve) for v in REPORTS.get(pm, [])], pm, "", True

    monkeypatch.setattr(engine, "_run_scanner", fake)
    return seen


def test_both_ecosystems_are_scanned_and_triaged_on_their_own_graph(
    tmp_path: Path, scanners: list[str]
) -> None:
    result = scan(_project(tmp_path), skip_epss=True)
    assert scanners == ["npm", "pip"]
    assert result.scanned and result.package_manager == "npm+pip"
    assert result.note == ""
    verdicts = {r.vuln.package: (r.vuln.package_manager, r.verdict) for r in result.results}
    assert verdicts == {
        "web-lib": ("npm", Verdict.ACTION),
        "bundler": ("npm", Verdict.FILTERED),
        "api-lib": ("pip", Verdict.ACTION),
        "linter": ("pip", Verdict.FILTERED),
    }
    linter = next(r for r in result.results if r.vuln.package == "linter")
    assert FilterReason.DEV_DEPENDENCY in linter.reasons


def test_finding_identities_match_a_single_ecosystem_scan(
    tmp_path: Path, scanners: list[str]
) -> None:
    """A baseline made with ``--scanner pip`` still matches the merged report."""
    project = _project(tmp_path)
    merged = report_for_scan(scan(project, skip_epss=True))
    alone = report_for_scan(scan(project, skip_epss=True, scanner="pip"))
    merged_ids = {c.context_id for c, _ in report_contexts(merged, project_id="p")}
    alone_ids = {c.context_id for c, _ in report_contexts(alone, project_id="p")}
    assert alone_ids and alone_ids <= merged_ids


def test_one_ecosystem_failing_is_named_and_the_other_is_kept(
    tmp_path: Path, scanners: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setitem(REPORTS, "pip", ScanError("pip-audit is not installed."))
    result = scan(_project(tmp_path), skip_epss=True)
    assert result.scanned and result.package_manager == "npm"
    assert result.note.startswith("Python dependencies were not scanned:")
    assert "pip-audit is not installed" in result.note
    assert {r.vuln.package for r in result.results} == {"web-lib", "bundler"}


def test_nothing_scanned_when_every_ecosystem_fails(
    tmp_path: Path, scanners: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setitem(REPORTS, "npm", ScanError("npm is not installed."))
    monkeypatch.setitem(REPORTS, "pip", ScanError("pip-audit is not installed."))
    result = scan(_project(tmp_path), skip_epss=True)
    assert not result.scanned
    assert "npm dependencies were not scanned" in result.note
    assert "Python dependencies were not scanned" in result.note


def test_single_ecosystem_project_is_unchanged(tmp_path: Path, scanners: list[str]) -> None:
    project = _project(tmp_path)
    (project / "pyproject.toml").unlink()
    result = scan(project, skip_epss=True)
    assert scanners == ["npm"]
    assert result.package_manager == "npm"
    assert all(r.vuln.package_manager == "" for r in result.results)


def test_pnpm_and_python(tmp_path: Path, scanners: list[str], monkeypatch) -> None:
    project = _project(tmp_path)
    (project / "package-lock.json").unlink()
    (project / "pnpm-lock.yaml").write_text("lockfileVersion: '9.0'\n", encoding="utf-8")
    monkeypatch.setitem(REPORTS, "pnpm", REPORTS["npm"])
    result = scan(project, skip_epss=True)
    assert scanners == ["pnpm", "pip"]
    assert result.package_manager == "pnpm+pip"


def test_fix_uses_each_findings_package_manager(tmp_path: Path, scanners: list[str]) -> None:
    result = scan(_project(tmp_path), skip_epss=True)
    report = apply_fixes(result, tmp_path, dry_run=True)
    commands = {f.package: f.message for f in report.fixed}
    assert "npm install web-lib@2.0.0" in commands["web-lib"]
    # The Python finding is never pip-installed into depquiet's environment.
    assert "api-lib" not in commands
    assert [f.package for f in report.manual] == ["api-lib"]


def test_json_report_names_each_findings_package_manager(
    tmp_path: Path, scanners: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    from depquiet.cli import _print_json
    from depquiet.finding_identity import report_contexts

    _print_json(scan(_project(tmp_path), skip_epss=True))
    report = json.loads(capsys.readouterr().out)
    assert report["package_manager"] == "npm+pip"
    assert {row["package"]: row["package_manager"] for row in report["results"]} == {
        "web-lib": "npm",
        "bundler": "npm",
        "api-lib": "pip",
        "linter": "pip",
    }
    # Baselines and diffs read this JSON back.
    assert len(report_contexts(report, project_id="p")) == 4


# ------------------------------------------------ lockfiles no native scanner reads

GEMFILE = (
    "GEM\n  remote: https://rubygems.org/\n  specs:\n    rack (2.2.3)\n\nDEPENDENCIES\n  rack\n"
)
CARGO = (
    'version = 3\n\n[[package]]\nname = "svc"\nversion = "0.1.0"\ndependencies = ["bundler"]\n\n'
    '[[package]]\nname = "bundler"\nversion = "0.1.42"\n'
    'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
)
LOCKFILES = {
    "composer.lock": ('{"packages": [{"name": "a/b", "version": "v1.0.0"}]}', "a/b", "1.0.0"),
    "Gemfile.lock": (GEMFILE, "rack", "2.2.3"),
    "Cargo.lock": (CARGO, "bundler", "0.1.42"),
    "go.sum": ("golang.org/x/net v0.7.0 h1:x=\n", "golang.org/x/net", "0.7.0"),
}


def _record(name: str, ecosystem: str, *also: str) -> dict[str, Any]:
    return {
        "id": f"GHSA-{name}",
        "aliases": [f"CVE-{name}"],
        "summary": "Synthetic",
        "database_specific": {"severity": "HIGH"},
        "affected": [
            {
                "package": {"name": n, "ecosystem": ecosystem},
                "ranges": [
                    {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "9.0.0"}]}
                ],
            }
            for n in (name, *also)
        ],
    }


@pytest.fixture
def asked(monkeypatch: pytest.MonkeyPatch) -> list[tuple[str, str, str]]:
    """What OSV.dev was asked; it has one advisory for each package that is not npm's or PyPI's."""
    seen: list[tuple[str, str, str]] = []

    def query(packages: list[tuple[str, str, str]]) -> dict[str, Any]:
        seen.extend(packages)
        return {"results": [{"vulns": [_record(n, eco)]} for n, _, eco in packages]}

    monkeypatch.setattr(osv, "query_osv_batch", query)
    monkeypatch.setattr(engine, "resolve_cve_aliases", lambda _vulns: 0)
    monkeypatch.setattr(engine.EpssFilter, "lookup", lambda *_a: None)
    return seen


def _npm_and(tmp_path: Path, lockfile: str) -> Path:
    project = _project(tmp_path)
    (project / "pyproject.toml").unlink()
    (project / "svc.py").unlink()
    (project / lockfile).write_text(LOCKFILES[lockfile][0], encoding="utf-8")
    return project


@pytest.mark.parametrize("lockfile", LOCKFILES)
def test_next_to_npm_every_other_lockfile_is_scanned(
    tmp_path: Path, scanners: list[str], asked: list[tuple[str, str, str]], lockfile: str
) -> None:
    result = scan(_npm_and(tmp_path, lockfile))
    _, name, version = LOCKFILES[lockfile]
    assert result.scanned and result.package_manager == "npm+osv" and result.note == ""
    # npm audit read package-lock.json: OSV.dev is asked about the other lockfile only.
    assert asked[-1][:2] == (name, version)
    assert not {n for n, _, _ in asked} - {name, "svc"}  # svc: the crate itself, in Cargo.lock
    found = {(r.vuln.package_manager, r.vuln.package) for r in result.results}
    assert found - {("osv", "svc")} == {("npm", "web-lib"), ("npm", "bundler"), ("osv", name)}


def test_npm_python_and_php(
    tmp_path: Path, scanners: list[str], asked: list[tuple[str, str, str]]
) -> None:
    project = _project(tmp_path)
    (project / "composer.lock").write_text(LOCKFILES["composer.lock"][0], encoding="utf-8")
    result = scan(project)
    assert result.package_manager == "npm+pip+osv" and len(result.results) == 5
    # The product keeps the name earlier VEX documents gave it.
    assert build_vex(result).statements[0].product_id.startswith("pkg:npm+pip/")


def test_a_crate_is_not_the_npm_package_of_that_name(
    tmp_path: Path, scanners: list[str], asked: list[tuple[str, str, str]]
) -> None:
    """``bundler`` is a development dependency from npm and a crate the service is built on."""
    result = scan(_npm_and(tmp_path, "Cargo.lock"))
    by = {r.vuln.package_manager: r for r in result.results if r.vuln.package == "bundler"}
    assert FilterReason.DEV_DEPENDENCY in by["npm"].reasons
    assert by["osv"].reasons == [] and by["osv"].verdict != Verdict.FILTERED


def test_each_alert_points_to_its_own_file(
    tmp_path: Path, scanners: list[str], asked: list[tuple[str, str, str]]
) -> None:
    result = scan(_npm_and(tmp_path, "Gemfile.lock"))
    where = {}
    for r in result.results:
        place = _build_locations(r, str(tmp_path), r.vuln.package_manager)[0]
        where[r.vuln.package] = place["physicalLocation"]["artifactLocation"]["uri"]
    assert where == {"web-lib": "web.js", "bundler": "package.json", "rack": "Gemfile.lock"}


def test_a_yarn_lockfile_next_to_python(
    tmp_path: Path, scanners: list[str], asked: list[tuple[str, str, str]]
) -> None:
    """A Django site with its front end in Yarn: ``npm audit`` cannot read yarn.lock, and next
    to Python nothing else did, without a word."""
    project = _project(tmp_path)
    (project / "package-lock.json").unlink()
    (project / "yarn.lock").write_text(
        '# yarn lockfile v1\n\n\nweb-lib@1:\n  version "1.0.0"\n\nbundler@1:\n  version "1.0.0"\n',
        encoding="utf-8",
    )
    result = scan(project)
    assert result.package_manager == "pip+osv"
    by = {r.vuln.package: r for r in result.results}
    assert set(by) == {"api-lib", "linter", "web-lib", "bundler"}
    # package.json still says which of them only builds the site.
    assert by["web-lib"].verdict == Verdict.ACTION
    assert FilterReason.DEV_DEPENDENCY in by["bundler"].reasons
    assert by["web-lib"].vuln.manifest == "yarn.lock"
    alone = scan(project, scanner="uv", skip_epss=True)
    assert alone.partial
    assert alone.note == "yarn.lock was not scanned: leave out --scanner to scan everything."


@pytest.mark.parametrize(("scanner", "label"), [("uv", "Python"), ("npm", "npm")])
def test_a_chosen_scanner_never_calls_the_project_clean(
    tmp_path: Path, scanners: list[str], monkeypatch: pytest.MonkeyPatch, scanner: str, label: str
) -> None:
    monkeypatch.setitem(REPORTS, scanner, [])
    result = scan(_project(tmp_path), scanner=scanner, skip_epss=True)
    assert result.partial and result.note.startswith(f"Only {label} dependencies were scanned.")


def test_offline_names_what_was_left_out(
    tmp_path: Path, scanners: list[str], asked: list[tuple[str, str, str]]
) -> None:
    result = scan(_npm_and(tmp_path, "Gemfile.lock"), skip_epss=True)
    assert result.scanned and result.package_manager == "npm" and asked == []
    assert result.note == (
        "Gemfile.lock was not scanned: that needs OSV.dev, and --offline is set."
    )


def test_a_chosen_scanner_names_what_it_leaves_out(
    tmp_path: Path, scanners: list[str], asked: list[tuple[str, str, str]]
) -> None:
    project = _npm_and(tmp_path, "Gemfile.lock")
    (project / "Cargo.lock").write_text(CARGO, encoding="utf-8")
    result = scan(project, scanner="npm")
    assert result.package_manager == "npm" and asked == []
    assert result.note == (
        "Cargo.lock and Gemfile.lock were not scanned: leave out --scanner to scan everything."
    )


def test_a_failed_lookup_keeps_npms_alerts_and_says_so(
    tmp_path: Path,
    scanners: list[str],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    def down(_packages: Any) -> Any:
        raise OSError("unreachable")

    monkeypatch.setattr(osv, "query_osv_batch", down)
    monkeypatch.setattr(engine, "resolve_cve_aliases", lambda _vulns: 0)
    monkeypatch.setattr(engine.EpssFilter, "lookup", lambda *_a: None)
    result = scan(_npm_and(tmp_path, "Gemfile.lock"))
    assert result.scanned and len(result.results) == 2
    assert result.note == "Gemfile.lock was not scanned: could not reach OSV.dev (unreachable)."
    # With no npm alert either, no report calls the project clean.
    result.results = []
    assert result.partial and "All clear" not in render_summary(result)
    assert result.note in render_summary(result) and result.note in render_html(result)
    assert "All clear" not in render_html(result)
    print_scan_result(result)
    assert "No vulnerabilities found" not in capsys.readouterr().out


def test_without_pip_audit_each_lockfile_is_still_read_once(
    tmp_path: Path, asked: list[tuple[str, str, str]], monkeypatch: pytest.MonkeyPatch
) -> None:
    """LibreNMS has npm, Python and PHP. With pip-audit missing, OSV.dev is asked about the
    Python lockfile: it was asked about all of them, and npm's alerts came twice."""

    def missing(_project: Path) -> Any:
        raise ScanError("pip-audit is not installed.")

    monkeypatch.setattr(engine, "run_npm_audit", lambda _project: {"vulnerabilities": {}})
    monkeypatch.setattr(engine, "run_pip_audit", missing)
    monkeypatch.setattr(engine.shutil, "which", lambda _name: None)
    project = _project(tmp_path)
    (project / "poetry.lock").write_text(
        '[[package]]\nname = "api-lib"\nversion = "1.0.0"\n', encoding="utf-8"
    )
    (project / "composer.lock").write_text(LOCKFILES["composer.lock"][0], encoding="utf-8")
    (project / "LibreNMS" / "Util").mkdir(parents=True)
    (project / "LibreNMS" / "Util" / "Version.php").write_text("const VERSION = '24.1.0'")
    result = scan(project)
    found = sorted((r.vuln.package_manager, r.vuln.package) for r in result.results)
    assert found == [("osv", "a/b"), ("osv", "librenms/librenms"), ("pip", "api-lib")]
    assert len(asked) == len(set(asked)) == 3
    assert "Scanned lockfiles with OSV.dev instead" in result.note and not result.partial
    # With no Python lockfile there is nothing to ask OSV.dev, and the report says so. It used
    # to read package-lock.json and say that Python was scanned.
    (project / "poetry.lock").unlink()
    result = scan(project)
    assert result.note.startswith("Python dependencies were not scanned: pip-audit:")
    assert result.partial and "pip" not in result.package_manager
    (project / "requirements.txt").write_text("redis>=4.0\n", encoding="utf-8")
    assert "requirements.txt gives no exact version" in scan(project).note
    # What each part has to say is kept.
    (project / "requirements.txt").write_text("redis==4.0\n", encoding="utf-8")
    (project / "composer.lock").unlink()
    note = scan(project).note
    assert note.count("There is no composer.lock") == 1
    assert "Scanned lockfiles with OSV.dev instead." in note


def test_npm_findings_keep_their_identity(
    tmp_path: Path, scanners: list[str], asked: list[tuple[str, str, str]]
) -> None:
    """A baseline saved before 0.115 still matches the npm alerts."""
    project = _npm_and(tmp_path, "Gemfile.lock")
    merged = report_for_scan(scan(project))
    (project / "Gemfile.lock").unlink()
    alone = report_for_scan(scan(project))
    merged_ids = {c.context_id for c, _ in report_contexts(merged, project_id="p")}
    alone_ids = {c.context_id for c, _ in report_contexts(alone, project_id="p")}
    assert len(alone_ids) == 2 and alone_ids < merged_ids


def test_a_plan_takes_only_the_alerts_of_its_lockfile(
    tmp_path: Path, scanners: list[str], asked: list[tuple[str, str, str]]
) -> None:
    project = _npm_and(tmp_path, "Cargo.lock")
    result = scan(project)
    assert {r.vuln.package_manager for r in _alerts_of(result, "npm").results} == {"npm"}
    for r in result.results:
        r.verdict = Verdict.ACTION
    fixed = [PlanItem("bundler", "1.0.0", "2.0.0", included=True)]
    left = _still_open(result, FixPlan("verified", tool="npm", items=fixed))
    # npm's bundler is fixed; the crate of that name is not.
    assert {(r.vuln.package_manager, r.vuln.package) for r in left} == {
        ("npm", "web-lib"),
        ("osv", "bundler"),
        ("osv", "svc"),
    }
    assert "--fix-plan" in _plan_hint(result, project)
    result.results = [r for r in result.results if r.vuln.package_manager == "osv"]
    assert _plan_hint(result, project) == ""


def test_fix_never_runs_npm_for_a_gem(
    tmp_path: Path,
    asked: list[tuple[str, str, str]],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    (tmp_path / "Gemfile.lock").write_text(GEMFILE, encoding="utf-8")
    ran: list[Any] = []
    monkeypatch.setattr("depquiet.fix.subprocess.run", lambda *a, **_k: ran.append(a))
    assert main(["--path", str(tmp_path), "--fix", "--no-corrections"]) == 1
    assert ran == []
    out = capsys.readouterr()
    assert "npm install" not in out.out + out.err
    assert "rack 2.2.3: require rack>=9.0.0" in out.err
