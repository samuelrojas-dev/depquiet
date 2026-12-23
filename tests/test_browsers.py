"""Bugs used in real attacks, in the browser a locked Playwright or Puppeteer installs."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
from types import ModuleType

import pytest

from depquiet.corrections import (
    Correction,
    check,
    correction_lines,
    load_browsers,
    without_test_browsers,
)

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(scope="module")
def builder() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "browsers_builder", ROOT / "corrections" / "browsers.py"
    )
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def found(name: str, version: str, ecosystem: str = "PyPI") -> list[Correction]:
    return [c for c in check([(name, version, ecosystem)]) if c.kind == "browser"]


@pytest.mark.parametrize(
    ("name", "version", "ecosystem", "bug", "reported"),
    [
        ("playwright", "1.44.0", "PyPI", "CVE-2024-4947", True),  # 125.0.6422.26, fixed in .60
        ("playwright", "1.44.0", "PyPI", "CVE-2025-2783", False),  # no proof that far back
        ("playwright", "1.44.0", "PyPI", "CVE-2024-4671", False),  # Chromium 125 has that fix
        ("playwright", "1.64.1", "PyPI", "CVE-2026-125350", True),
        ("playwright", "1.65.0", "PyPI", "CVE-2026-125350", False),
        ("playwright-core", "1.44.0", "npm", "CVE-2024-5274", True),
        ("playwright-core", "1.44.0", "PyPI", "CVE-2024-5274", False),  # another registry
        ("puppeteer", "22.0.0", "npm", "CVE-2024-4947", True),
        ("playwright", "1.21.0", "PyPI", "CVE-2022-0609", False),  # names no version
    ],
)
def test_the_browser_of_a_release(name, version, ecosystem, bug, reported):
    assert (bug in {c.id for c in found(name, version, ecosystem)}) is reported


def test_what_the_report_says():
    [first, *bugs] = correction_lines(found("playwright", "1.44.0"))
    assert first == (
        "playwright 1.44.0 (PyPI) installs Chromium 125.0.6422.26, which has 4 bugs used in real "
        "attacks, and starts it without its sandbox. No advisory for playwright says so. It "
        "matters if it opens pages you do not control. Upgrade to 1.65.0."
    )
    assert len(bugs) == 4
    assert "CVE-2024-4947 (on CISA's list of exploited bugs since 2024-05-20): " in bugs[-1]
    # Puppeteer keeps the sandbox on.
    assert "sandbox" not in correction_lines(found("puppeteer", "22.0.0", "npm"))[0]


def test_the_way_out_has_every_fix():
    # A release in between can look clean only because there is no proof for its browser.
    for row in load_browsers()["packages"]:
        ecosystem, name = row["package"]["ecosystem"], row["package"]["name"]
        for version in row["releases"]:
            for c in found(name, version, ecosystem):
                assert not c.upgrade_to or found(name, c.upgrade_to, ecosystem) == []


def _lock(project: Path, *, dev: bool) -> None:
    entry = {"version": "22.0.0", **({"dev": True} if dev else {})}
    lock = {"lockfileVersion": 3, "packages": {"": {}, "node_modules/puppeteer": entry}}
    (project / "package-lock.json").write_text(json.dumps(lock), encoding="utf-8")


def _kept(project: Path, name: str, version: str, ecosystem: str, *others: str) -> bool:
    pins = [(name, version, ecosystem), *((o, "1.0.0", ecosystem) for o in others)]
    return bool(without_test_browsers(found(name, version, ecosystem), project, pins))


@pytest.mark.parametrize(
    ("path", "kept"),
    [("agent.py", True), ("tests/test_page.py", False), ("e2e/login.py", False), (None, True)],
)
def test_a_python_project_that_only_tests_itself(tmp_path: Path, path, kept):
    if path:
        (tmp_path / path).parent.mkdir(exist_ok=True)
        (tmp_path / path).write_text("from playwright.sync_api import Page\n", encoding="utf-8")
    assert _kept(tmp_path, "playwright", "1.44.0", "PyPI") is kept


def test_the_pytest_plugin_says_what_it_is_for(tmp_path: Path):
    assert not _kept(tmp_path, "playwright", "1.44.0", "PyPI", "pytest-playwright")
    # Unless the project's own code uses it too.
    (tmp_path / "scrape.py").write_text("import playwright.async_api\n", encoding="utf-8")
    assert _kept(tmp_path, "playwright", "1.44.0", "PyPI", "pytest-playwright")


@pytest.mark.parametrize("dev", [True, False])
def test_the_npm_lockfile_marks_development_dependencies(tmp_path: Path, dev):
    _lock(tmp_path, dev=dev)
    (tmp_path / "shot.mjs").write_text("import puppeteer from 'puppeteer';\n", encoding="utf-8")
    assert _kept(tmp_path, "puppeteer", "22.0.0", "npm") is not dev


@pytest.mark.parametrize(
    ("section", "kept"), [("devDependencies", False), ("dependencies", True), ("other", True)]
)
def test_without_that_lockfile_the_manifest_says(tmp_path: Path, section, kept):
    manifest = {section: {"@playwright/test": "1.44.0"}}
    (tmp_path / "package.json").write_text(json.dumps(manifest), encoding="utf-8")
    assert _kept(tmp_path, "playwright-core", "1.44.0", "npm") is kept


def test_other_corrections_are_never_dropped(tmp_path: Path):
    others = check([("electron", "28.0.0", "npm")])
    mine = [*others, *found("playwright", "1.44.0")]
    pins = [("pytest-playwright", "0.5.0", "PyPI")]
    assert others and without_test_browsers(mine, tmp_path, pins) == others


def test_a_bug_starts_at_the_oldest_browser_proved_to_have_it(builder):
    chromium = {"28.0.0": "120.0.1.1", "28.1.0": "120.0.2.1", "30.0.0": "124.0.1.1"}
    bug = {"id": "CVE-1", "summary": "x", "severity": "HIGH", "exploited": "2024-05-20"}
    bug |= {"chrome": "125.0.6422.60", "fixed": {"28": "28.1.0", "30": None}}
    [row] = builder.windows([bug], chromium)
    assert (row["since"], row["chrome"]) == (120, "125.0.6422.60")
    assert "fixed" not in row
    # The first release of a line had the patch: nothing before it proves the bug.
    assert builder.windows([{**bug, "fixed": {"28": "28.0.0"}}], chromium) == []


def test_the_version_a_package_asks_for(builder):
    listed = [{"name": "firefox", "browserVersion": "1"}, {"name": "chromium", "revision": "9"}]
    assert builder.from_browsers_json(json.dumps({"browsers": listed}).encode()) == ""
    listed[1]["browserVersion"] = "125.0.6422.26"
    assert builder.from_browsers_json(json.dumps({"browsers": listed}).encode()) == "125.0.6422.26"
    source = "PUPPETEER_REVISIONS = Object.freeze({\n    chrome: '121.0.6167.85',\n"
    assert builder.from_revisions(source) == "121.0.6167.85"
