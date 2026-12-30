"""Shared test setup."""

from __future__ import annotations

import pytest

from depquiet import elsewhere


@pytest.fixture(autouse=True)
def _no_cve_alias_lookups(request, monkeypatch):
    """Scans in tests must not query OSV.dev for CVE aliases or write its cache.

    Tests of the lookup itself opt in with ``@pytest.mark.cve_alias_lookups``
    and fake the HTTP layer.
    """
    if request.node.get_closest_marker("cve_alias_lookups") is None:
        monkeypatch.setattr("depquiet.engine.resolve_cve_aliases", lambda vulns, **_: 0)


@pytest.fixture(autouse=True)
def _no_malware_lookups(monkeypatch):
    """``depquiet names`` in tests must not ask OSV.dev about malware."""
    monkeypatch.setattr("depquiet.malware.recorded", lambda names: [[] for _ in names])


@pytest.fixture(autouse=True)
def _no_github_lookups(request, monkeypatch):
    """``depquiet names`` in tests must not ask GitHub: there, every repository is fine."""
    if request.node.get_closest_marker("live") is None:
        monkeypatch.setattr("depquiet.repositories._head", lambda path, host="": (200, ""))


@pytest.fixture(autouse=True)
def _no_domain_lookups(request, monkeypatch):
    """``depquiet names`` in tests must not ask about domains: there, somebody has every one."""
    if request.node.get_closest_marker("live") is None:
        monkeypatch.setattr("depquiet.domains._lookup", lambda host: True)
        monkeypatch.setattr("depquiet.domains._absent", lambda name: False)
        monkeypatch.setattr("depquiet.domains._fetch", lambda *a: b'{"services": []}')
        monkeypatch.setattr("depquiet.gomodules._fetch", lambda *a: None)
        monkeypatch.setattr("depquiet.gomodules._settings", dict)


@pytest.fixture(autouse=True)
def _no_pip_audit_lookups(request, monkeypatch):
    """Fix plans in tests must not look up the advisories of candidate releases.

    Neither with pip-audit nor on PyPI. Tests of those opt in with
    ``@pytest.mark.advisory_lookups`` and fake it.
    """
    if request.node.get_closest_marker("advisory_lookups") is None:
        monkeypatch.setattr("depquiet.fixplan._advisories", lambda *a, **k: {})
        monkeypatch.setattr("depquiet.fixplan._release_advisories", lambda *a, **k: {})


@pytest.fixture(autouse=True)
def _no_pypi_python_lookups(request, monkeypatch):
    """Fix plans in tests must not ask PyPI about releases.

    Neither which Python a release needs nor what a blocker's newest release
    requires. Tests of those opt in with ``@pytest.mark.python_lookups`` and fake it.
    """
    if request.node.get_closest_marker("python_lookups") is None:
        monkeypatch.setattr("depquiet.fixplan._release_pythons", lambda *a, **k: {})
        monkeypatch.setattr("depquiet.fixplan._newest_requirements", lambda *a, **k: {})


@pytest.fixture(autouse=True)
def _no_wheel_downloads(monkeypatch, tmp_path):
    """Nothing in the tests downloads a wheel from PyPI or reads the user's verdict cache.

    So a blocked fix never gets the unused-cap sentence unless a test fakes the wheel.
    """
    monkeypatch.setattr("depquiet.unusedcap._download_wheel", lambda *a, **k: None)
    monkeypatch.setattr("depquiet.unusedcap.CACHE", tmp_path / "unused-caps.json")
    monkeypatch.setattr("depquiet.unusedcap.MODULES", tmp_path / "package-modules.json")


@pytest.fixture(autouse=True)
def _no_epss_lookups(request, monkeypatch):
    """Scans in tests must not ask FIRST.org for EPSS scores.

    Tests of the lookup itself opt in with ``@pytest.mark.epss_lookups`` and fake the HTTP layer.
    """
    if request.node.get_closest_marker("epss_lookups") is None:
        monkeypatch.setattr(
            "depquiet.filters.epss.EpssFilter._fetch_batch", lambda self, cves: None
        )


@pytest.fixture(autouse=True)
def _no_malware_lookups(request, monkeypatch):
    """Scans in tests must not ask OSV.dev whether the locked releases are malware.

    Tests of that opt in with ``@pytest.mark.malware_lookups`` and fake OSV.dev.
    """
    if request.node.get_closest_marker("malware_lookups") is None:
        monkeypatch.setattr("depquiet.malware.unreported", lambda *a, **k: [])
        monkeypatch.setattr("depquiet.malware.question", lambda vulns: None)


@pytest.fixture(autouse=True)
def _no_elsewhere_lookups(request, monkeypatch):
    """Scans in tests must not ask OSV.dev, or a registry, about what comes from git or a fork.

    Tests of that opt in with ``@pytest.mark.elsewhere_lookups`` and fake the answers.
    """
    if request.node.get_closest_marker("elsewhere_lookups") is None:
        monkeypatch.setattr("depquiet.elsewhere.unnumbered", lambda *a, **k: elsewhere.Unnumbered())
        monkeypatch.setattr("depquiet.elsewhere.is_fork", lambda *a, **k: False)
        monkeypatch.setattr("depquiet.elsewhere.name_them", lambda found, *a, **k: found)


@pytest.fixture(autouse=True)
def _no_code_reading(request, monkeypatch, tmp_path):
    """Scans in tests must not read code on GitHub, or the user's cache of fixes.

    Tests of that opt in with ``@pytest.mark.fork_code`` and fake GitHub.
    """
    monkeypatch.setattr("depquiet.forkread.CACHE_DIR", tmp_path / "fixes")
    if request.node.get_closest_marker("fork_code") is None:
        monkeypatch.setattr("depquiet.forkread.read_code", lambda *a, **k: {})
        monkeypatch.setattr("depquiet.forkread.read_alerts", lambda *a, **k: None)


@pytest.fixture(autouse=True)
def _no_clearing_release_lookups(request, monkeypatch):
    """The scan asks OSV.dev about the release it is going to name: only its own tests do."""
    if "live" not in request.keywords:
        monkeypatch.setattr("depquiet.clears.ids", lambda packages: [[] for _ in packages])
