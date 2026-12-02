"""A blocker that caps a fix without importing the package: the fix belongs upstream.

Real case (2026-12-02): cleanlab-tlm 1.1.39 requires semver<3.0.0 and no file
in its wheel imports semver. langflow stayed on semver 2.13.0 (CVE-2026-140095),
and an override would have broken its Mend scan (langflow #16749). Dropping the
requirement in cleanlab-tlm was the fix (cleanlab-tlm #137).
"""

from __future__ import annotations

import importlib.util
import io
import json
import zipfile
from pathlib import Path

import pytest

import depquiet.fixplan as fp
import depquiet.unusedcap as uc
from depquiet.dashboard import dashboard_markdown
from depquiet.fixcheck import FixCheck
from depquiet.fixplan import build_fix_plan
from depquiet.models import ScanResult, Severity, TriageResult, Verdict, Vulnerability

METADATA = "Metadata-Version: 2.1\nName: lib\nRequires-Dist: semver<3.0.0,>=2.13.0\n"


def wheel(files: dict[str, str | bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("lib-1.0.dist-info/METADATA", METADATA)
        archive.writestr("lib-1.0.dist-info/RECORD", "lib/__init__.py,,\n")
        for name, data in files.items():
            archive.writestr(name, data)
    return buffer.getvalue()


@pytest.mark.parametrize(
    ("source", "uses"),
    [
        ("import pandas\n", False),
        ('"""Versions follow semver, see semver.org."""\n# semver is not used\n', False),
        ("from .semver import parse\n", False),  # its own module
        ("import semver\n", True),
        ("import semver.version as v\n", True),
        ("from semver import Version\n", True),
        ('import importlib\nm = importlib.import_module("semver")\n', True),
        ('cmd = [sys.executable, "-mvirtualenv", path]\n', True),
        ("def broken(:\n    semver\n", None),
    ],
)
def test_python_sources(source, uses) -> None:
    modules = {"virtualenv"} if "virtualenv" in source else {"semver"}
    assert uc.read_wheel(wheel({"lib/__init__.py": source}), modules) is uses


def test_the_name_outside_python_files_is_unknown() -> None:
    clean = {"lib/__init__.py": "import pandas\n"}
    compiled = {**clean, "lib/_speedups.so": b"\x7fELF semver\x00"}
    assert uc.read_wheel(wheel(compiled), {"semver"}) is None
    assert uc.read_wheel(wheel({**clean, "lib/hook-tmpl": "semver\n"}), {"semver"}) is None
    entry_points = {**clean, "lib-1.0.dist-info/entry_points.txt": "[x]\na = semver:main\n"}
    assert uc.read_wheel(wheel(entry_points), {"semver"}) is None


def test_a_wheel_without_python_sources_or_readable_zip_is_unknown() -> None:
    assert uc.read_wheel(wheel({"lib/_core.so": b"\x7fELF"}), {"semver"}) is None
    assert uc.read_wheel(b"not a zip", {"semver"}) is None
    assert uc.read_wheel(wheel({"lib/__init__.py": "x = 1\n"}), set()) is None


def test_verdicts_are_cached_and_unknown_is_not(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(uc, "CACHE", tmp_path / "cache.json")
    downloads = []

    def download(dist: str, version: str) -> bytes | None:
        downloads.append(dist)
        return wheel({"lib/__init__.py": "import pandas\n"}) if dist == "lib" else None

    monkeypatch.setattr(uc, "_download_wheel", download)
    monkeypatch.setattr(uc, "_package_modules", lambda package: {"semver"})
    assert uc.imports_package("lib", "1.0", "semver") is False
    assert uc.imports_package("lib", "1.0", "semver") is False
    assert uc.imports_package("gone", "1.0", "semver") is None
    assert uc.imports_package("gone", "1.0", "semver") is None
    assert downloads == ["lib", "gone", "gone"]
    assert json.loads((tmp_path / "cache.json").read_text()) == {"lib==1.0->semver": False}


def test_the_download_prefers_a_pure_python_wheel(monkeypatch) -> None:
    # conftest replaces _download_wheel in the module; load a fresh copy to test the real one.
    spec = importlib.util.spec_from_file_location("unusedcap_fresh", uc.__file__)
    assert spec and spec.loader
    fresh = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(fresh)
    payload = {
        "urls": [
            {"filename": "lib-1.0.tar.gz", "url": "https://files/sdist", "size": 10},
            {"filename": "lib-1.0-cp312-cp312-linux_x86_64.whl", "url": "https://f/so", "size": 1},
            {"filename": "lib-1.0-py3-none-any.whl", "url": "https://files/any", "size": 10},
        ]
    }
    asked = []

    def urlopen(url, timeout):
        asked.append(url)
        if url.endswith("/json"):
            return io.BytesIO(json.dumps(payload).encode())
        return io.BytesIO(b"WHEEL")

    monkeypatch.setattr("urllib.request.urlopen", urlopen)
    assert fresh._download_wheel("Lib", "1.0") == b"WHEEL"
    assert asked == ["https://pypi.org/pypi/lib/1.0/json", "https://files/any"]
    payload["urls"] = [{"filename": "big-1.0-py3-none-any.whl", "url": "u", "size": 10**9}]
    assert fresh._download_wheel("big", "1.0") is None


def _result() -> ScanResult:
    vuln = Vulnerability(
        "GHSA-3qgw-g8j9-rcg4", "semver", "2.13.0", Severity.HIGH, fix_version="3.1.3"
    )
    return ScanResult(".", "pip", 1, [TriageResult(vuln, Verdict.ACTION)])


def _project(tmp_path: Path) -> Path:
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "demo"\nversion = "0.1.0"\nrequires-python = ">=3.11"\n'
        'dependencies = ["cleanlab-tlm>=1.1"]\n',
        encoding="utf-8",
    )
    (tmp_path / "uv.lock").write_text(
        'version = 1\nrequires-python = ">=3.11"\n\n'
        '[[package]]\nname = "demo"\nversion = "0.1.0"\nsource = { virtual = "." }\n\n'
        '[[package]]\nname = "cleanlab-tlm"\nversion = "1.1.39"\n\n'
        '[[package]]\nname = "semver"\nversion = "2.13.0"\n',
        encoding="utf-8",
    )
    return tmp_path


def test_a_cap_that_guards_nothing_says_where_the_fix_belongs(tmp_path, monkeypatch) -> None:
    def run(root: Path, executable: str, specs: list[str], timeout: int):
        return 1, "", "No solution found: cleanlab-tlm==1.1.39 depends on semver<3.0.0\n"

    monkeypatch.setattr(fp.shutil, "which", lambda name: "/usr/bin/uv")
    monkeypatch.setattr(fp, "_run_lock", run)
    monkeypatch.setattr(
        fp,
        "_newest_requirements",
        lambda blockers, package: {"cleanlab-tlm": ("1.1.39", ["semver<3.0.0,>=2.13.0"])},
    )
    asked = []

    def unused(releases: dict[str, str], package: str) -> list[str]:
        asked.append((releases, package))
        return ["cleanlab-tlm"]

    monkeypatch.setattr(fp, "_unused_caps", unused)
    checks = {
        "semver": FixCheck(
            "blocked", "semver", "3.1.3", reason="dependency", also_upgrade=["cleanlab-tlm"]
        )
    }
    plan = build_fix_plan(_result(), _project(tmp_path), checks)
    semver = next(i for i in plan.items if i.package == "semver")

    assert asked == [({"cleanlab-tlm": "1.1.39"}, "semver")]
    assert semver.blocked_by == ["cleanlab-tlm"]
    assert semver.unused_caps == ["cleanlab-tlm"]
    assert semver.why.endswith(
        "No file in the cleanlab-tlm 1.1.39 wheel imports semver, so the cap is not there for "
        "its own code: the fix belongs upstream, in loosening or dropping it. An override in this "
        "project works too, but anything that installs without uv's overrides (pip, for one) "
        "then finds a conflict."
    )
    assert plan.to_dict()["left_out"][0]["unused_caps"] == ["cleanlab-tlm"]
    body = dashboard_markdown(_result(), plan, pr_line="")
    assert (
        "Its newest wheel never imports `semver`: the change to ask `cleanlab-tlm` for is "
        "loosening or dropping that requirement." in body
    )


def test_only_a_definite_no_counts(monkeypatch) -> None:
    verdicts = {"a": False, "b": True, "c": None}
    monkeypatch.setattr(
        "depquiet.unusedcap.imports_package", lambda dist, version, package: verdicts[dist]
    )
    assert fp._unused_caps({"a": "1", "b": "1", "c": "1"}, "semver") == ["a"]
    assert fp._unused_caps({}, "semver") == []


def test_module_names_come_from_the_capped_packages_wheel() -> None:
    """protobuf is imported as google.protobuf: the name alone would say "never imports"."""
    protobuf = wheel({"google/protobuf/__init__.py": "", "google/protobuf/message.py": ""})
    assert uc.wheel_modules(protobuf) == {"google.protobuf"}
    yaml = wheel({"yaml/__init__.py": "", "_yaml/__init__.py": "", "six.py": ""})
    assert uc.wheel_modules(yaml) == {"yaml", "_yaml", "six"}
    assert uc.wheel_modules(b"not a zip") is None

    def reads(source: str) -> bool | None:
        return uc.read_wheel(wheel({"lib/__init__.py": source}), {"google.protobuf", "protobuf"})

    assert reads("from google.protobuf import message\n") is True
    assert reads("from google import protobuf\n") is True
    assert reads("import google.cloud.storage\n") is False


def test_a_capped_package_without_readable_modules_is_unknown(monkeypatch) -> None:
    monkeypatch.setattr(uc, "_download_wheel", lambda dist, version: wheel({"lib/a.py": "x=1\n"}))
    monkeypatch.setattr(uc, "_package_modules", lambda package: None)
    assert uc.imports_package("lib", "1.0", "protobuf") is None


def test_the_python3_wheel_is_read_before_a_python2_only_one(monkeypatch) -> None:
    """cos-python-sdk-v5 1.9.46: the py2 wheel caps certifi, the py3 wheel does not."""
    spec = importlib.util.spec_from_file_location("unusedcap_py3", uc.__file__)
    assert spec and spec.loader
    fresh = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(fresh)
    payload = {
        "urls": [
            {"filename": "cos-1.9.46-py2-none-any.whl", "url": "https://f/py2", "size": 1},
            {"filename": "cos-1.9.46-py3-none-any.whl", "url": "https://f/py3", "size": 2},
        ]
    }
    metadata = {
        "https://f/py2.metadata": "Requires-Dist: certifi<=2021.10.8\nRequires-Dist: six\n",
        "https://f/py3.metadata": "Requires-Dist: requests>=2.8\nRequires-Dist: six\n",
    }

    def urlopen(url, timeout):
        if url.endswith("/json"):
            return io.BytesIO(json.dumps(payload).encode())
        return io.BytesIO(metadata[url].encode())

    monkeypatch.setattr("urllib.request.urlopen", urlopen)
    assert fresh.wheel_requirements("cos", "1.9.46") == ["requests>=2.8", "six"]
    assert fresh._python2_only("x-1-py2-none-any.whl")
    assert not fresh._python2_only("x-1-py2.py3-none-any.whl")
    assert not fresh._python2_only("x-1-cp312-cp312-manylinux_2_28_x86_64.whl")
