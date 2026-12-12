"""With pip-audit missing and OSV.dev unreachable, Python projects are looked up on PyPI.

A proxy that allows package registries only (common in companies) blocked
OSV.dev, and ``pip install depquiet`` alone does not bring pip-audit, so such a
project was "not scanned". PyPI serves the same advisory data pip-audit reads.
"""

from __future__ import annotations

import io
import json
import urllib.error
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from depquiet.engine import scan
from depquiet.output import print_scan_result
from depquiet.scanners import ScanError, _pypi_vulns, run_pypi_advisories

UV_LOCK = """version = 1
[[package]]
name = "app"
version = "0.1.0"
source = { virtual = "." }

[[package]]
name = "django"
version = "4.2.0"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "torch"
version = "2.0.0+cpu"
source = { registry = "https://download.pytorch.org/whl/cpu" }
"""

DJANGO = [
    {
        "id": "PYSEC-2023-1",
        "aliases": ["CVE-2023-1", "GHSA-aaaa-bbbb-cccc"],
        "fixed_in": ["4.2.1"],
        "details": "SQL injection in QuerySet.",
    },
    {
        "id": "GHSA-aaaa-bbbb-cccc",
        "aliases": ["CVE-2023-1", "PYSEC-2023-1"],
        "fixed_in": ["4.2.1"],
        "details": "Same advisory, other id.",
    },
    {"id": "PYSEC-2023-2", "aliases": [], "fixed_in": ["4.2.3"], "withdrawn": "2023-06-01"},
]


def _project(tmp: Path) -> Path:
    (tmp / "pyproject.toml").write_text('[project]\nname = "app"\ndependencies = ["django"]\n')
    (tmp / "uv.lock").write_text(UV_LOCK)
    (tmp / "app.py").write_text("import django\n")
    return tmp


def _fake_pypi(name: str, version: str, timeout: int = 30) -> list[dict[str, Any]] | None:
    return {"django": DJANGO}.get(name)


class TestRunner:
    def test_report_has_pip_audit_shape_and_drops_withdrawn(self, tmp_path: Path) -> None:
        with patch("depquiet.scanners._pypi_vulns", side_effect=_fake_pypi):
            report = run_pypi_advisories(_project(tmp_path))
        (django,) = report["dependencies"]
        assert (django["name"], django["version"]) == ("django", "4.2.0")
        assert [v["id"] for v in django["vulns"]] == ["PYSEC-2023-1", "GHSA-aaaa-bbbb-cccc"]
        assert django["vulns"][0]["fix_versions"] == ["4.2.1"]
        assert report["depquiet_notes"] == ["Not on PyPI, so not audited: torch==2.0.0+cpu."]

    def test_one_failed_lookup_fails_the_whole_report(self, tmp_path: Path) -> None:
        def flaky(name: str, version: str, timeout: int = 30) -> list[dict[str, Any]] | None:
            if name == "torch":
                raise ScanError("could not reach PyPI (timed out).")
            return []

        with (
            patch("depquiet.scanners._pypi_vulns", side_effect=flaky),
            pytest.raises(ScanError, match="could not reach PyPI"),
        ):
            run_pypi_advisories(_project(tmp_path))

    def test_lookup_404_means_not_on_pypi_other_errors_raise(self) -> None:
        def http(code: int) -> urllib.error.HTTPError:
            return urllib.error.HTTPError("u", code, "x", {}, io.BytesIO())  # type: ignore[arg-type]

        with patch("depquiet.scanners.urllib.request.urlopen", side_effect=http(404)):
            assert _pypi_vulns("private-pkg", "1.0") is None
        with (
            patch("depquiet.scanners.urllib.request.urlopen", side_effect=http(503)),
            pytest.raises(ScanError, match="PyPI answered 503"),
        ):
            _pypi_vulns("django", "4.2.0")

    def test_lookup_reads_the_vulnerabilities_field(self) -> None:
        body = io.BytesIO(json.dumps({"info": {}, "vulnerabilities": DJANGO}).encode())
        with patch("depquiet.scanners.urllib.request.urlopen", return_value=body):
            assert _pypi_vulns("django", "4.2.0") == DJANGO

    def test_no_pins_is_an_error(self, tmp_path: Path) -> None:
        with pytest.raises(ScanError, match=r"needs a uv\.lock"):
            run_pypi_advisories(tmp_path)


class TestEngine:
    def test_used_after_pip_audit_uv_and_osv_all_fail(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        _project(tmp_path)
        with (
            patch("depquiet.scanners.shutil.which", return_value=None),
            patch("depquiet.engine.shutil.which", return_value=None),
            patch("depquiet.engine.OsvScanner.scan_checked", side_effect=ScanError("blocked")),
            patch("depquiet.scanners._pypi_vulns", side_effect=_fake_pypi),
            patch("depquiet.engine.EpssFilter.lookup"),
        ):
            result = scan(tmp_path, skip_epss=False)
        assert result.scanned is True
        assert (result.package_manager, result.source) == ("pip", "pypi")
        # The two ids of one advisory are one alert.
        assert [r.vuln.cve for r in result.results] == ["PYSEC-2023-1"]
        assert "OSV.dev fallback failed too: blocked" in result.note
        assert "PyPI's advisory data instead" in result.note
        assert "torch==2.0.0+cpu" in result.note
        print_scan_result(result)
        header = next(line for line in capsys.readouterr().out.splitlines() if " scan — " in line)
        assert "via PyPI's advisory data" in header
        assert "pip-audit" not in header

    def test_pypi_failure_still_reports_not_scanned(self, tmp_path: Path) -> None:
        _project(tmp_path)
        with (
            patch("depquiet.scanners.shutil.which", return_value=None),
            patch("depquiet.engine.shutil.which", return_value=None),
            patch("depquiet.engine.OsvScanner.scan_checked", side_effect=ScanError("blocked")),
            patch("depquiet.scanners._pypi_vulns", side_effect=ScanError("could not reach PyPI.")),
        ):
            result = scan(tmp_path, skip_epss=False)
        assert result.scanned is False
        assert "PyPI lookup failed too: could not reach PyPI." in result.note

    def test_npm_projects_never_go_to_pypi(self, tmp_path: Path) -> None:
        (tmp_path / "package-lock.json").write_text('{"packages": {}}')
        with (
            patch("depquiet.scanners.shutil.which", return_value=None),
            patch("depquiet.engine.OsvScanner.scan_checked", side_effect=ScanError("blocked")),
            patch("depquiet.scanners._pypi_vulns") as lookup,
        ):
            result = scan(tmp_path, skip_epss=False)
        assert result.scanned is False
        lookup.assert_not_called()


def test_scanner_warnings_do_not_crowd_out_the_error() -> None:
    from depquiet.scanners import _tail

    stderr = (
        "warning: The `UV_NATIVE_TLS` environment variable is deprecated and will be removed.\n"
        "error: Request failed after 3 retries\n"
    )
    assert _tail(stderr) == "error: Request failed after 3 retries"
    assert _tail("warning: only this") == "warning: only this"
