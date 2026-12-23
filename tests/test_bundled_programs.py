"""Packages that install a program whose advisories name it in another registry only.

npm's ``deno`` installs the Deno runtime, but Deno's advisories name only the ``deno`` crate:
``npm audit`` found nothing in 2.5.0, a release with 16 known vulnerabilities.
"""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
from pathlib import Path
from types import ModuleType

import pytest

from depquiet.cli import main
from depquiet.corrections import (
    check,
    correction_lines,
    load_bundled_programs,
    normalize,
    program_covered,
)
from depquiet.orgscan import RepoResult, report_lines

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(scope="module")
def builder() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "bundled_programs_builder", ROOT / "corrections" / "bundled_programs.py"
    )
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def ids(name: str, version: str, ecosystem: str = "npm") -> set[str]:
    return {c.id for c in check([(name, version, ecosystem)]) if c.kind == "bundled_program"}


@pytest.mark.parametrize(
    ("name", "version", "ecosystem", "advisory", "reported"),
    [
        ("deno", "2.5.0", "npm", "GHSA-5379-f5hf-w38v", True),
        ("deno", "2.6.0", "npm", "GHSA-5379-f5hf-w38v", False),  # the fixed release
        ("deno", "2.5.0", "PyPI", "GHSA-5379-f5hf-w38v", True),
        ("Deno", "2.5.0", "PyPI", "GHSA-5379-f5hf-w38v", True),
        ("deno", "0.0.2", "PyPI", "GHSA-5379-f5hf-w38v", False),  # holds Deno 2.3.5
        ("deno", "0.1.1", "npm", "GHSA-5379-f5hf-w38v", False),  # someone else's old project
        ("mise", "3.0.0", "npm", "GHSA-g74g-rg72-j2p3", False),  # the same
        ("@jdxcode/mise", "2026.3.9", "npm", "GHSA-fjj5-v948-whjj", True),
        ("@microsoft/kiota", "1.29.0", "npm", "GHSA-hq9q-27g5-qwpj", True),
        ("@microsoft/kiota", "1.29.2", "npm", "GHSA-hq9q-27g5-qwpj", False),  # backported fix
        ("@microsoft/kiota", "1.32.5", "npm", "GHSA-hq9q-27g5-qwpj", False),
        # Its two names disagree on the end of the range, and its text says 0.8.5.
        ("pinchtab", "0.8.5", "npm", "GHSA-w5pc-m664-r62v", True),
        ("pinchtab", "0.15.2", "npm", "GHSA-w5pc-m664-r62v", False),
        # The advisory names github.com/dagu-org/dagu/v2.
        ("dagu", "1.22.10", "npm", "GHSA-5m6c-38r8-5w76", False),
        ("@dagucloud/dagu", "2.10.7", "npm", "GHSA-5m6c-38r8-5w76", True),
    ],
)
def test_only_releases_that_install_the_vulnerable_program(
    name, version, ecosystem, advisory, reported
):
    assert (advisory in ids(name, version, ecosystem)) is reported


def test_the_crate_itself_is_left_to_the_scanners():
    assert ids("deno", "2.5.0", "crates.io") == set()


def test_every_row_is_complete():
    rows = load_bundled_programs()
    keys = [(p["package"]["ecosystem"], p["package"]["name"]) for p in rows]
    assert len(set(keys)) == len(keys) == 17
    for (ecosystem, name), row in zip(keys, rows, strict=True):
        assert name == normalize(ecosystem, name)
        assert len(set(row["releases"])) == len(row["releases"])
        hit = set()
        for advisory in row["advisories"]:
            assert advisory["severity"] in {"CRITICAL", "HIGH", "MODERATE", "LOW"}
            assert all(e["package"]["ecosystem"] != ecosystem for e in advisory["affected"])
            covered = {v for v in row["releases"] if program_covered(advisory["affected"], v)}
            assert covered, advisory["id"]
            hit |= covered
        assert hit == set(row["releases"])


def test_the_summary_names_the_release_to_move_to():
    lines = correction_lines(check([("deno", "2.5.0", "npm")]))
    assert "(1): the advisories name the program in another registry only" in lines[0]
    assert lines[1].startswith("   deno 2.5.0 (npm) installs Deno 2.5.0: 16 known")
    assert lines[1].endswith("Upgrade to 2.8.1.")
    assert "GHSA-5379-f5hf-w38v (critical) names deno (crates.io): " in lines[2]
    assert lines[-1] == "      and 11 more (--json lists them all)."
    assert ids("deno", "2.8.1") == set()


def test_an_upgrade_is_a_release_the_package_has():
    # The advisory's fix is 1.29.1, which exists on NuGet and was never published to npm.
    found = {c.id: c for c in check([("@microsoft/kiota", "1.29.0", "npm")])}
    assert found["GHSA-hq9q-27g5-qwpj"].upgrade_to == "1.29.2"


def test_no_upgrade_is_invented():
    lines = correction_lines(check([("dagu", "1.22.10", "npm")]))
    assert lines[1].endswith("The advisories do not name a fixed release for all of them.")


def test_a_scan_reports_it(tmp_path, monkeypatch, capsys):
    lock = {
        "name": "app",
        "lockfileVersion": 3,
        "packages": {"": {"name": "app"}, "node_modules/deno": {"version": "2.5.0"}},
    }
    (tmp_path / "package-lock.json").write_text(json.dumps(lock), encoding="utf-8")
    monkeypatch.setattr("sys.stdin", io.StringIO('{"vulnerabilities": {}, "metadata": {}}'))
    with contextlib.suppress(SystemExit):
        main(["--path", str(tmp_path), "--offline", "--stdin", "--json"])
    rows = json.loads(capsys.readouterr().out)["advisory_corrections"]
    assert len(rows) == 16
    assert {r["kind"] for r in rows} == {"bundled_program"}
    assert {(r["program"], r["named"]) for r in rows} == {("Deno", "deno (crates.io)")}


def test_a_scan_with_only_these_is_not_called_clean(tmp_path, monkeypatch, capsys):
    lock = {"lockfileVersion": 3, "packages": {"node_modules/deno": {"version": "2.5.0"}}}
    (tmp_path / "package-lock.json").write_text(json.dumps(lock), encoding="utf-8")
    summary = tmp_path / "summary.md"
    for extra in ([], ["--no-corrections"]):
        monkeypatch.setattr("sys.stdin", io.StringIO('{"vulnerabilities": {}, "metadata": {}}'))
        args = ["--path", str(tmp_path), "--offline", "--stdin", "--summary", str(summary)]
        with contextlib.suppress(SystemExit):
            main([*args, *extra])
        out, text = capsys.readouterr().out, summary.read_text(encoding="utf-8")
        assert ("No vulnerabilities found" in out) == bool(extra)
        assert ("The scanner reports nothing, but it misses 16, below." in out) != bool(extra)
        assert ("All clear" in text) == bool(extra)
        assert ("advisories/GHSA-5379-f5hf-w38v" in text) != bool(extra)


def test_the_org_report_says_what_the_advisory_names():
    found = check([("deno", "2.5.0", "npm")])
    result = RepoResult(repository="acme/app", lockfiles=1)
    result.corrections, result.correction_paths = found, ["package-lock.json"] * len(found)
    text = "\n".join(report_lines("acme", [result], 90))
    # One line for the program, not one for each of its 16 advisories.
    assert text.count("acme/app: deno 2.5.0 (npm) installs Deno 2.5.0: 16 known vuln") == 1
    assert text.count("deno 2.5.0") == 1
    assert "Upgrade to 2.8.1. The advisories name only deno (crates.io)." in text


def test_the_builder_wants_the_same_release_of_the_program(builder, monkeypatch):
    monkeypatch.setattr(builder, "npm_releases", lambda _: {"1.0.0": {}, "1.1.0": {}})
    monkeypatch.setattr(builder, "tags", lambda _: {"v1.1.0"})
    monkeypatch.setattr(builder, "_texts", lambda _: ['{"kiotaVersion": "1.1.0"}'])
    platform, tag = {"platform": "@acme/tool-linux-x64"}, {"tag": "acme/tool"}
    text = {"text": r'"kiotaVersion":\s*"{version}"'}
    assert builder.installs("npm", "tool", "1.0.0", platform)
    assert not builder.installs("npm", "tool", "2.0.0", platform)
    assert [builder.installs("npm", "tool", v, tag) for v in ("1.0.0", "1.1.0")] == [False, True]
    assert [builder.installs("npm", "tool", v, text) for v in ("1.0.0", "1.1.0")] == [False, True]
    assert not builder.installs("npm", "tool", "1.1.0", {**tag, "since": "1.2.0"})


def test_the_builder_moves_to_a_published_release(builder):
    releases = ["1.29.0", "1.30.0", "1.29.2", "1.29.3-preview.1"]
    assert builder.first_fixed("1.29.2", releases, "npm") == "1.29.2"
    assert builder.first_fixed("1.29.1", releases, "npm") == "1.29.2"
    assert builder.first_fixed("2.0.0", releases, "npm") == ""


def test_the_builder_leaves_out_an_advisory_that_names_the_package(builder, monkeypatch):
    def advisory(i: str, *packages: tuple[str, str], aliases: tuple[str, ...] = ()) -> dict:
        rng = [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "2.0.0"}]}]
        return {
            "id": i,
            "aliases": list(aliases),
            "summary": "x",
            "database_specific": {"severity": "HIGH"},
            "affected": [
                {"package": {"ecosystem": e, "name": n}, "ranges": rng} for e, n in packages
            ],
        }

    monkeypatch.setattr(builder, "npm_releases", lambda _: {"1.0.0": {}, "2.0.0": {}})
    monkeypatch.setattr(builder, "on_osv", lambda *_: {"GHSA-4"})
    monkeypatch.setattr(builder, "installs", lambda *_: True)
    crate, npm = ("crates.io", "tool"), ("npm", "tool")
    row = builder.rows_for(
        "npm",
        "tool",
        "Tool",
        ["crates.io:tool"],
        {},
        [
            advisory("GHSA-1", crate),
            advisory("GHSA-2", crate, npm),
            advisory("GHSA-3", crate, aliases=("CVE-1",)),
            advisory("GHSA-5", npm, aliases=("CVE-1",)),
            advisory("GHSA-4", crate),
            advisory("GHSA-6", ("crates.io", "other")),
        ],
    )
    assert [a["id"] for a in row["advisories"]] == ["GHSA-1"]
    assert row["releases"] == ["1.0.0"]
