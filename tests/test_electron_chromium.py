"""Chromium bugs used in real attacks, in the Electron release a project locks."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
from types import ModuleType

import pytest

from depquiet.corrections import Correction, check, correction_lines, load_electron_chromium
from depquiet.engine import scan
from depquiet.models import FilterReason

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(scope="module")
def builder() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "electron_chromium_builder", ROOT / "corrections" / "electron_chromium.py"
    )
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def found(version: str) -> list[Correction]:
    return [c for c in check([("electron", version, "npm")]) if c.kind == "chromium"]


@pytest.mark.parametrize(
    ("version", "bug", "reported"),
    [
        ("45.7.0", "CVE-2026-125350", True),
        ("45.8.0", "CVE-2026-125350", False),
        ("44.11.1", "CVE-2026-125350", False),  # each line has its own fixed release
        ("41.10.7", "CVE-2026-111497", True),  # the last release of a line without the Brotli fix
        ("42.0.0", "CVE-2026-111497", False),  # built from a Chromium that has it
        ("22.3.23", "CVE-2023-4863", False),  # GHSA-j7hp-h8jx-5ppr names electron 22
        ("23.3.13", "CVE-2023-4863", True),  # and leaves 23, which never got the fix, out
        ("7.3.3", "CVE-2020-6418", False),  # no evidence that far back
    ],
)
def test_a_release_line_and_its_fix(version, bug, reported):
    assert (bug in {c.id for c in found(version)}) is reported


def test_the_way_out_is_a_line_that_still_gets_fixes():
    # 28.3.1 has the fixes for what is listed for 28, and none for what came after it ended.
    line = correction_lines(found("28.0.0"))[0]
    assert "28.3.1" not in line
    assert line.endswith("Upgrade to 43.8.8: Electron 28 gets no more fixes.")
    assert found("43.8.8") == []
    assert correction_lines(found("45.7.0"))[0].endswith(
        "no advisory names electron. Upgrade to 45.8.0."
    )


def test_every_bug_is_an_exploited_one_with_a_line():
    for bug in load_electron_chromium():
        assert bug["exploited"] and bug["fixed"] and bug["summary"]


def _reasons(project: Path, script: str) -> list[FilterReason]:
    """Why an Electron alert is filtered in a project whose only code is ``script``."""
    package = {"name": "x", "version": "1.0.0", "devDependencies": {"electron": "28.0.0"}}
    electron = {"version": "28.0.0", "dev": True}
    lock = {"lockfileVersion": 3, "packages": {"": package, "node_modules/electron": electron}}
    source = project / script
    source.parent.mkdir(parents=True)
    source.write_text("const { app } = require('electron');\napp.whenReady();\n", "utf-8")
    (project / "package.json").write_text(json.dumps(package), encoding="utf-8")
    (project / "package-lock.json").write_text(json.dumps(lock), encoding="utf-8")
    advisory = {
        "source": 1,
        "name": "electron",
        "title": "An Electron bug",
        "url": "https://github.com/advisories/GHSA-2p8c-gr87-2676",
        "severity": "high",
        "range": "<29.0.0",
    }
    audit = {
        "vulnerabilities": {
            "electron": {
                "name": "electron",
                "severity": "high",
                "isDirect": True,
                "via": [advisory],
                "range": "<29.0.0",
                "nodes": ["node_modules/electron"],
                "fixAvailable": True,
            }
        }
    }
    [result] = scan(project, audit_json=audit, skip_epss=True).results
    return list(result.reasons)


def test_an_apps_own_electron_is_not_a_development_dependency(tmp_path: Path):
    # Electron's guide puts it in devDependencies, and the packager ships it all the same.
    assert FilterReason.DEV_DEPENDENCY not in _reasons(tmp_path / "app", "main.js")
    assert FilterReason.DEV_DEPENDENCY in _reasons(tmp_path / "lib", "test/run.test.js")


def test_a_line_counts_only_with_proof_that_it_had_the_bug(builder):
    releases = ["30.0.0", "30.0.1", "30.1.0", "31.0.0", "31.0.1", "32.0.0"]
    chromium = {
        "30.0.0": "124.0.1.1",
        "30.0.1": "124.0.1.1",
        "30.1.0": "124.0.1.1",
        "31.0.0": "126.0.1.1",
        "31.0.1": "126.0.9.1",
        "32.0.0": "128.0.1.1",
    }
    patched = {v: set() for v in releases} | {"30.1.0": {"CVE-1"}}
    assert builder.first_fixed("CVE-1", "126.0.5.0", releases, chromium, patched) == {
        "30": "30.1.0",  # Electron added the patch
        "31": "31.0.1",  # the same Chrome milestone, before and after
    }  # 32 always had the fix
