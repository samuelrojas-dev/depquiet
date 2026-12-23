"""The Node.js that npm's ``node``, PyPI's ``nodejs-wheel-binaries`` or ``playwright`` carry.

``npm audit`` found nothing in a project locking ``node`` 22.10.0, a release with 72 known
vulnerabilities, one of them used in real attacks.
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
from depquiet.corrections import Correction, check, correction_lines, load_node_runtime
from depquiet.orgscan import RepoResult, report_lines
from depquiet.parsers.osv import PNPM_RUNTIME, parse_lockfiles, parse_runtimes
from depquiet.rangecheck_locks import version_key

ROOT = Path(__file__).resolve().parent.parent
BROTLI = "CVE-2026-111497"  # Node2Shell, used in real attacks
JSON_PARSE = "CVE-2026-143945"  # the one advisory that names npm's node


@pytest.fixture(scope="module")
def builder() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "node_runtime_builder", ROOT / "corrections" / "node_runtime.py"
    )
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def found(name: str, version: str, ecosystem: str = "npm") -> list[Correction]:
    return [c for c in check([(name, version, ecosystem)]) if c.kind == "node_runtime"]


@pytest.mark.parametrize(
    ("name", "version", "ecosystem", "bug", "reported"),
    [
        ("node", "22.10.0", "npm", BROTLI, True),
        ("node", "22.23.4", "npm", BROTLI, False),  # the fixed release
        ("node", "20.20.2", "npm", BROTLI, True),  # the last of a line that gets no fix
        ("node", "10.15.3", "npm", BROTLI, False),  # Node.js had no Brotli yet
        ("node-linux-x64", "24.22.0", "npm", BROTLI, True),
        ("nodejs-wheel-binaries", "24.19.0", "PyPI", BROTLI, True),
        ("nodejs_wheel_binaries", "24.19.0", "PyPI", BROTLI, True),
        ("playwright", "1.64.0", "PyPI", BROTLI, True),
        ("playwright", "1.64.1", "PyPI", BROTLI, False),
        ("playwright", "1.64.0", "npm", BROTLI, False),  # runs on the Node.js you have
        # npm audit reports this one for npm's node, so only the other packages need it.
        ("node", "26.12.1", "npm", JSON_PARSE, False),
        ("node-linux-x64", "26.12.1", "npm", JSON_PARSE, True),
        ("node", "26.12.1", PNPM_RUNTIME, JSON_PARSE, True),
        ("node", "24.22.1", "npm", JSON_PARSE, False),  # only Node.js 26 has that V8
        # Published in November, and missing from Node.js's own index.json for weeks.
        ("node", "24.22.1", "npm", "CVE-2026-123864", True),
        ("node", "24.24.0", "npm", "CVE-2026-123864", False),
    ],
)
def test_a_release_has_what_its_node_has(name, version, ecosystem, bug, reported):
    assert (bug in {c.id for c in found(name, version, ecosystem)}) is reported


def test_the_exploited_one_comes_first_with_a_release_that_fixes_them_all():
    lines = correction_lines(found("node", "22.10.0"))
    assert lines[1].startswith("   node 22.10.0 (npm) carries Node.js 22.10.0: 72 known vuln")
    assert lines[1].endswith(", 1 used in real attacks. Upgrade to 22.24.0.")
    assert lines[2].startswith(f"      {BROTLI} (high, used in real attacks): ")
    assert lines[-1] == "      and 67 more (--json lists them all)."
    assert found("node", "22.24.0") == []


def test_an_unsupported_line_is_never_the_way_out():
    # Nothing is listed for the last releases of Node.js 8, because nobody looks at it anymore.
    assert found("node", "8.17.0") == []
    assert {c.upgrade_to for c in found("node", "8.15.0")} == {"22.24.0"}


def test_it_says_so_when_no_release_has_the_fix():
    [line] = [
        x
        for x in correction_lines(found("nodejs-wheel-binaries", "24.19.0", "PyPI"))
        if "carries" in x
    ]
    assert "Upgrade" not in line
    assert "No release of nodejs-wheel-binaries carries a fixed Node.js as of 20" in line


def test_only_what_playwright_reaches_is_listed():
    lines = correction_lines(found("playwright", "1.64.0", "PyPI"))
    assert (
        "carries Node.js 24.21.0: its code reaches this vulnerability. Playwright dec" in lines[1]
    )
    assert lines[1].endswith("Upgrade to 1.64.1.")
    assert "known vuln" not in lines[1]  # it has more, which Playwright's code does not reach
    assert len(lines) == 3


def test_the_number_of_the_package_is_not_always_the_node_inside():
    assert {c.program for c in found("nodejs-wheel-binaries", "24.17.0", "PyPI")} == {
        "Node.js 24.19.0"
    }


def test_a_bug_of_one_system_is_left_out_of_the_packages_for_the_others():
    windows = "CVE-2025-27210"
    notes = {
        name: [c.note for c in found(name, "22.10.0") if c.id == windows]
        for name in ("node", "node-win-x64", "node-linux-x64")
    }
    assert "(only on win32)" in notes["node"][0]
    assert notes["node-win-x64"] and not notes["node-linux-x64"]


LOCK = """lockfileVersion: '9.0'

importers:

  .:
    dependencies:
      node:
        specifier: runtime:22.10.0
        version: runtime:22.10.0

packages:

  left-pad@1.3.0:
    resolution: {integrity: sha512-a}

  node@runtime:22.10.0:
    resolution: {integrity: sha256-b}
    hasBin: true

snapshots:

  left-pad@1.3.0: {}

  node@runtime:22.10.0: {}
"""


def test_the_runtime_pnpm_locks_is_not_taken_for_an_npm_package(tmp_path: Path):
    (tmp_path / "pnpm-lock.yaml").write_text(LOCK, encoding="utf-8")
    assert parse_lockfiles(tmp_path) == [("left-pad", "1.3.0", "npm")]
    assert parse_runtimes(tmp_path) == [("node", "22.10.0", PNPM_RUNTIME)]
    assert parse_runtimes(tmp_path / "missing") == []
    assert len(found("node", "22.10.0", PNPM_RUNTIME)) == 72


def test_a_scan_shows_it_and_never_says_all_clear(tmp_path: Path, monkeypatch, capsys):
    (tmp_path / "pnpm-lock.yaml").write_text(LOCK, encoding="utf-8")
    summary = tmp_path / "summary.md"
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps({"vulnerabilities": {}})))
    with contextlib.suppress(SystemExit):
        main(["--path", str(tmp_path), "--offline", "--stdin", "--summary", str(summary)])
    out, text = capsys.readouterr().out, summary.read_text(encoding="utf-8")
    assert "node 22.10.0 (pnpm runtime) carries Node.js 22.10.0" in out
    assert "All clear" not in text
    assert f"[{BROTLI}](https://www.cve.org/CVERecord?id={BROTLI})" in text
    assert "high, used in real attacks" in text
    assert "And 62 more in node 22.10.0" in text  # ten rows are enough


def test_the_org_report_has_one_line_for_it():
    mine = found("node", "22.10.0")
    result = RepoResult(repository="acme/app", lockfiles=1)
    result.corrections, result.correction_paths = mine, ["package-lock.json"] * len(mine)
    text = "\n".join(report_lines("acme", [result], 90))
    assert text.count("acme/app: node 22.10.0 (npm) carries Node.js 22.10.0: 72 known") == 1
    assert text.count("node 22.10.0") == 1


def test_the_shipped_list_holds_together():
    data = load_node_runtime()
    assert data["supported"] == sorted(data["supported"], key=int)
    for bug in data["vulnerabilities"]:
        assert bug["summary"] and bug["lines"]
        for low, high in bug["lines"].values():
            keys = [version_key(v, "npm") for v in (low, high) if v]
            assert None not in keys and keys == sorted(keys)
    for row in data["packages"]:
        # What a scan tells people to move to must have nothing left to report.
        for version in row["clean"]:
            assert version not in row["releases"]


@pytest.mark.parametrize(
    ("version", "wanted", "ok"),
    [
        ("22.10.0", "22.x || 24.x", True),
        ("23.1.0", "22.x || 24.x", False),
        ("0.12.7", "0.10.x || 0.12.x", True),
        ("22.23.4", "^22.23.4 || ^24.22.1", True),
        ("22.23.3", "^22.23.4 || ^24.22.1", False),
        ("24.0.0", "^22.23.4", False),  # a caret stays in its major
        ("0.12.17", "^0.10.48", False),  # and below 1.0, in its minor
        ("6.1.0", ">=6.0.0 <6.2.0 || 5.x", True),
        ("6.2.0", ">=6.0.0 <6.2.0 || 5.x", False),
        ("10.9.0", ">= 10.9.0", True),
        ("10.3.0", "<= 10", True),
        ("11.0.0", "<= 10", False),
        ("22.10.0", "", False),
    ],
)
def test_the_ranges_node_writes(builder, version, wanted, ok):
    assert builder.satisfies(version, wanted) is ok


def test_the_first_release_after_the_affected_ones_is_the_fix(builder):
    releases = ["22.9.0", "22.10.0", "22.12.0", "23.0.0", "23.1.0", "24.0.0"]
    assert builder.intervals({"22.10.0", "23.0.0", "23.1.0"}, releases) == {
        "22": ["22.10.0", "22.12.0"],
        "23": ["", ""],  # the whole line, and no fix
    }
    with pytest.raises(RuntimeError, match="two pieces"):
        builder.intervals({"22.9.0", "22.12.0"}, releases)


def test_the_brotli_bug_is_told_from_its_fix(builder):
    bug = "  if (max_block_type <= 1) {\n    return BROTLI_FALSE;\n  }"
    fix = "  if (max_block_type <= 1) {\n    return BROTLI_DECODER_ERROR_FORMAT_BLOCK_SWITCH;\n  }"
    assert builder.VULNERABLE.search(bug) and not builder.VULNERABLE.search(fix)
