"""bun.lock, as Bun 1.4.4 writes it: JSON with a comma after the last item."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

import depquiet.engine as engine
from depquiet import bunlock, malware
from depquiet.cli import main
from depquiet.depgraph import DependencyGraph
from depquiet.elsewhere import read as from_elsewhere
from depquiet.engine import scan
from depquiet.models import Severity, Verdict, Vulnerability
from depquiet.parsers.osv import OsvScanner, other_lockfiles, parse_lockfiles
from depquiet.scanners import ScanError

SHA = "98e8ff1f4a1c5f1a0f7c5e6f7d1b2c3d4e5f6a7b"
LOCK = """{
  "lockfileVersion": 1,
  "configVersion": 1,
  "workspaces": {
    "": {
      "name": "app",
      "dependencies": {
        "@acme/web": "workspace:*",
        "my-parts": "npm:parts@1.0.0",
        "sheets": "https://cdn.example.com/sheets-0.20.3/sheets-0.20.3.tgz",
        "tools": "github:acme/tools",
      },
      "devDependencies": {
        "linter": "^1.0.0",
      },
    },
    "packages/web": {
      "name": "@acme/web",
      "version": "1.0.0",
      "dependencies": { "server": "^4.0.0", },
      "devDependencies": { "only-tests": "^1.0.0", "parts": "3.0.0", },
    },
  },
  "packages": {
    "@acme/web": ["@acme/web@workspace:packages/web"],

    "linter": ["linter@1.2.0", "", { "dependencies": { "shared": "^1.0.0", "deep": "1" }, "bin": "cli.js" }, "sha512-,]}=="],

    "deep": ["deep@1.0.0", "", {}, "sha512-aa=="],

    "local-thing": ["local-thing@file:vendor/local", { "dependencies": { "deep": "1" } }],

    "my-parts": ["parts@1.0.0", "", {}, "sha512-aa=="],

    "only-tests": ["only-tests@1.0.0", "", {}, "sha512-aa=="],

    "packed": ["packed@./vendor/packed-1.2.3.tgz", {}, "sha512-aa=="],

    "server": ["server@4.1.0", "https://npm.acme.example/", { "dependencies": { "shared": "^1.0.0" }, "peerDependencies": { "peer": "*" }, "optionalPeers": ["peer"] }, "sha512-aa=="],

    "shared": ["shared@1.0.0", "", {}, "sha512-aa=="],

    "sheets": ["sheets@https://robot:hunter2@cdn.example.com/sheets-0.20.3/sheets-0.20.3.tgz", {}],

    "tools": ["tools@github:acme/tools#98e8ff1", {}, "acme-tools-98e8ff1"],

    "wheel": ["wheel@git+https://github.com/acme/wheel.git#98e8ff1f4a1c5f1a0f7c5e6f7d1b2c3d4e5f6a7b", {}, "98e8ff1"],

    "@acme/web/parts": ["parts@3.0.0", "", {}, "sha512-aa=="],
  }
}
"""  # noqa: E501


def project(root: Path, text: str = LOCK) -> Path:
    (root / "bun.lock").write_text(text, encoding="utf-8")
    manifest = bunlock.parse(text).workspaces[""]
    (root / "package.json").write_text(
        json.dumps({**manifest, "workspaces": {"packages": ["packages/*"], "catalog": {}}})
    )
    web = root / "packages" / "web"
    web.mkdir(parents=True)
    (web / "package.json").write_text(json.dumps(bunlock.parse(text).workspaces["packages/web"]))
    return root


def test_the_releases_of_a_registry(tmp_path: Path) -> None:
    assert sorted(parse_lockfiles(project(tmp_path), released=True)) == [
        ("deep", "1.0.0", "npm"),
        ("linter", "1.2.0", "npm"),
        ("only-tests", "1.0.0", "npm"),
        ("parts", "1.0.0", "npm"),  # its real name, and not the alias
        ("parts", "3.0.0", "npm"),
        ("server", "4.1.0", "npm"),
        ("shared", "1.0.0", "npm"),
    ]


def test_what_comes_from_elsewhere(tmp_path: Path) -> None:
    found = from_elsewhere(project(tmp_path))
    assert [(e.package, e.version, e.source) for e in found] == [
        ("packed", "1.2.3", "the file ./vendor/packed-1.2.3.tgz"),
        ("sheets", "0.20.3", "cdn.example.com/sheets-0.20.3/sheets-0.20.3.tgz"),
        ("tools", "", "git, github.com/acme/tools at 98e8ff1"),
        ("wheel", "", f"git, github.com/acme/wheel at {SHA[:12]}"),
    ]
    assert "hunter2" not in repr(found)


def test_who_brings_each_package(tmp_path: Path) -> None:
    graph = DependencyGraph.from_project(project(tmp_path))
    assert graph.coverage_complete, graph.coverage_observations
    assert graph.direct_ancestors("shared") == {"linter", "server", "@acme/web"}
    assert "my-parts" in graph.direct_ancestors("parts")  # an alias leads to the real one


def alert(package: str, version: str) -> Vulnerability:
    return Vulnerability(
        *(f"GHSA-{package}", package, version, Severity.HIGH, "Synthetic"),
        fix_version="9.0.0",
        is_direct=False,
    )


@pytest.fixture
def alerts(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake(pm: str, project: Path, **_: object):
        assert pm == "osv"  # neither npm nor pnpm can read it
        found = [alert(name, version) for name, version, _ in parse_lockfiles(project)]
        return found, pm, "", True

    monkeypatch.setattr(engine, "_run_scanner", fake)
    monkeypatch.setattr(engine, "resolve_cve_aliases", lambda vulns: 0)
    monkeypatch.setattr(engine.EpssFilter, "lookup", lambda self, cves: None)


def test_only_what_is_for_development_is_left_out(tmp_path: Path, alerts: None) -> None:
    result = scan(project(tmp_path))
    assert result.scanned
    left_out = {r.vuln.package for r in result.results if r.verdict is Verdict.FILTERED}
    # "shared" is also of the server, and "parts" of the application.
    assert left_out == {"linter", "deep", "only-tests"}


def test_the_fixes_of_a_bun_project(
    tmp_path: Path, alerts: None, capsys: pytest.CaptureFixture[str]
) -> None:
    before = {p: p.read_bytes() for p in project(tmp_path).rglob("*") if p.is_file()}
    assert main([str(tmp_path), "--fix"]) == 1
    said = capsys.readouterr().err
    assert "to fix by hand" in said and "`bun audit fix --dry-run` shows" in said
    main([str(tmp_path), "--fix-plan"])
    said = capsys.readouterr()
    assert "`bun audit fix --dry-run` shows" in said.out + said.err
    assert before == {p: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()}


def test_next_to_the_lockfile_of_npm_it_is_not_read_twice(tmp_path: Path) -> None:
    project(tmp_path)
    assert other_lockfiles(tmp_path, {"npm"}) == []
    assert other_lockfiles(tmp_path, {"python"}) == ["bun.lock"]


def test_a_package_of_a_private_registry() -> None:
    assert malware.registries("bun.lock", LOCK) == {"server": "npm.acme.example"}


@pytest.mark.parametrize(
    "text",
    [
        "",
        "[]",
        '{"lockfileVersion": 99, "workspaces": {}, "packages": {}}',
        '{"workspaces": {}, "packages": {}}',
        '{"lockfileVersion": 1, "workspaces": [], "packages": {"a": ["a@1.0.0", "", {}]}}',
        '{"lockfileVersion": 1, "workspaces": {"": 1}, "packages": {}}',
        '{"lockfileVersion": 1, "packages": {"a": ["a@1.0.0", "", {}], "b": {"version": "1"}}}',
        '{"lockfileVersion": 1, "packages": {"a": ["a", "", {}]}}',
    ],
)
def test_a_file_that_it_cannot_read_is_not_clean(tmp_path: Path, text: str) -> None:
    (tmp_path / "bun.lock").write_text(text)
    with pytest.raises(ScanError, match=r"could not read bun\.lock"):
        OsvScanner.scan_checked(tmp_path)


def test_a_comma_inside_a_text_stays() -> None:
    lock = bunlock.parse(
        '{"lockfileVersion": 1, "workspaces": {"": {"name": "a,}", "x": "\\\\",},},}'
    )
    assert lock.workspaces == {"": {"name": "a,}", "x": "\\"}}
