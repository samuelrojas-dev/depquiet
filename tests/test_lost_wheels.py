"""A fix whose release drops a wheel the locked one has is left out.

Real case (usestrix/strix, 2026-11-28): the plan widened ``cryptography<49`` to
take 50.0.0. uv resolved it, but 50.0.0 has arm64-only macOS wheels where 48.0.1
had universal2 ones, so the project's Intel macOS build would have to compile it.
The comment above the cap in pyproject.toml said exactly that.
"""

from __future__ import annotations

import io
from pathlib import Path

import pytest

import depquiet.fixplan as fp
from depquiet.fixcheck import FixCheck
from depquiet.fixplan import build_fix_plan, wheel_platforms
from depquiet.models import ScanResult, Severity, TriageResult, Verdict, Vulnerability

PYPI = "https://files.pythonhosted.org/packages/xx"


def _package(name: str, version: str, wheels: list[str], sdist: bool = True) -> str:
    rows = "".join(f'    {{ url = "{PYPI}/{w}", hash = "sha256:0" }},\n' for w in wheels)
    text = f'[[package]]\nname = "{name}"\nversion = "{version}"\n'
    text += 'source = { registry = "https://pypi.org/simple" }\n'
    if sdist:
        text += f'sdist = {{ url = "{PYPI}/{name}-{version}.tar.gz", hash = "sha256:0" }}\n'
    return text + (f"wheels = [\n{rows}]\n" if wheels else "") + "\n"


def _crypto(version: str, mac: str) -> str:
    return _package(
        "cryptography",
        version,
        [
            f"cryptography-{version}-cp311-abi3-macosx_{mac}.whl",
            f"cryptography-{version}-cp311-abi3-manylinux_2_28_x86_64.whl",
            f"cryptography-{version}-cp311-abi3-manylinux_2_28_aarch64.whl",
            f"cryptography-{version}-cp311-abi3-win_amd64.whl",
        ],
    )


def _pillow(version: str) -> str:
    return _package(
        "pillow",
        version,
        [
            f"pillow-{version}-cp311-cp311-macosx_10_10_x86_64.whl",
            f"pillow-{version}-cp311-cp311-macosx_11_0_arm64.whl",
            f"pillow-{version}-cp311-cp311-manylinux_2_28_x86_64.whl",
            f"pillow-{version}-cp311-cp311-win_amd64.whl",
        ],
    )


HEAD = (
    'version = 1\nrevision = 3\nrequires-python = ">=3.11"\n\n'
    '[[package]]\nname = "demo"\nversion = "0.1.0"\nsource = { virtual = "." }\n\n'
)


def _project(tmp_path: Path) -> Path:
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "demo"\nversion = "0.1.0"\nrequires-python = ">=3.11"\n'
        'dependencies = ["pillow>=12", "cryptography>=48.0.1,<51"]\n',
        encoding="utf-8",
    )
    lock = HEAD + _crypto("48.0.1", "10_9_universal2") + _pillow("12.3.0")
    (tmp_path / "uv.lock").write_text(lock, encoding="utf-8")
    return tmp_path


def _result() -> ScanResult:
    def r(package: str, version: str, fix: str) -> TriageResult:
        vuln = Vulnerability(f"GHSA-{package}", package, version, Severity.HIGH, fix_version=fix)
        return TriageResult(vuln, Verdict.ACTION)

    return ScanResult(
        ".", "pip", 3, [r("cryptography", "48.0.1", "50.0.0"), r("pillow", "12.3.0", "13.0.0")]
    )


def _checks() -> dict[str, FixCheck]:
    return {
        "cryptography": FixCheck("resolves", "cryptography", "50.0.0"),
        "pillow": FixCheck("resolves", "pillow", "13.0.0"),
    }


@pytest.fixture
def uv(monkeypatch):
    """A fake uv that writes the lock the specs ask for, as uv would."""
    calls: list[list[str]] = []

    def run(root: Path, executable: str, specs: list[str], timeout: int):
        calls.append(list(specs))
        wanted = dict(s.split("==") for s in specs if "==" in s)
        crypto = wanted.get("cryptography", "48.0.1")
        mac = "11_0_arm64" if crypto == "50.0.0" else "10_9_universal2"
        lock = HEAD + _crypto(crypto, mac) + _pillow(wanted.get("pillow", "12.3.0"))
        (root / "uv.lock").write_text(lock, encoding="utf-8")
        updates = [f"Updated {n} v0 -> v{v}" for n, v in wanted.items()]
        return 0, "", "\n".join(updates) + "\n"

    monkeypatch.setattr(fp.shutil, "which", lambda name: "/usr/bin/uv")
    monkeypatch.setattr(fp, "_run_lock", run)
    monkeypatch.setattr(fp, "_write_lock", run)
    return calls


def test_a_fix_that_drops_the_intel_mac_wheel_is_left_out(tmp_path, uv) -> None:
    plan = build_fix_plan(_result(), _project(tmp_path), _checks())
    assert [i.package for i in plan.included] == ["pillow"]
    crypto = plan.left_out[0]
    assert crypto.package == "cryptography" and crypto.no_wheel_for == ["macOS Intel"]
    assert crypto.why == (
        "cryptography 50.0.0 has no wheel for macOS Intel, which 48.0.1 has: installing it "
        "there means building it from source. Left out; add it yourself if the project does "
        "not install there."
    )
    assert plan.status == "partial"
    assert plan.command == "uv lock --upgrade-package pillow==13.0.0"
    assert plan.to_dict()["left_out"][0]["no_wheel_for"] == ["macOS Intel"]
    out = io.StringIO()
    fp.print_fix_plan(plan, out)
    assert "✗ cryptography → 50.0.0: cryptography 50.0.0 has no wheel for macOS Intel" in (
        out.getvalue()
    )


def test_fixes_that_keep_their_wheels_cost_no_change(tmp_path, uv) -> None:
    checks = {"pillow": FixCheck("resolves", "pillow", "13.0.0")}
    result = _result()
    result.results = [r for r in result.results if r.vuln.package == "pillow"]
    plan = build_fix_plan(result, _project(tmp_path), checks)
    assert plan.status == "verified" and [i.package for i in plan.included] == ["pillow"]


def test_pure_python_fixes_run_no_extra_lock(tmp_path, monkeypatch) -> None:
    project = tmp_path
    (project / "pyproject.toml").write_text(
        '[project]\nname = "demo"\nversion = "0.1.0"\ndependencies = ["idna"]\n', encoding="utf-8"
    )
    lock = HEAD + _package("idna", "3.6", ["idna-3.6-py3-none-any.whl"])
    (project / "uv.lock").write_text(lock, encoding="utf-8")
    calls: list[list[str]] = []
    monkeypatch.setattr(fp.shutil, "which", lambda name: "/usr/bin/uv")
    monkeypatch.setattr(fp, "_run_lock", lambda r, e, specs, t: calls.append(specs) or (0, "", ""))
    monkeypatch.setattr(
        fp, "_write_lock", lambda r, e, specs, t: calls.append(specs) or (0, "", "")
    )
    vuln = Vulnerability("GHSA-idna", "idna", "3.6", Severity.HIGH, fix_version="3.15")
    result = ScanResult(".", "pip", 1, [TriageResult(vuln, Verdict.ACTION)])
    plan = build_fix_plan(result, project, {"idna": FixCheck("resolves", "idna", "3.15")})
    assert plan.status == "verified" and len(calls) == 1


@pytest.mark.parametrize(
    ("filename", "platforms"),
    [
        (
            "cryptography-48.0.1-cp311-abi3-macosx_10_9_universal2.whl",
            {"macOS Intel", "macOS Apple silicon"},
        ),
        ("cryptography-50.0.0-cp311-abi3-macosx_11_0_arm64.whl", {"macOS Apple silicon"}),
        ("pillow-12.3.0-cp311-cp311-macosx_10_10_x86_64.whl", {"macOS Intel"}),
        (
            "numpy-2.0.0-cp311-cp311-manylinux_2_17_x86_64.manylinux2014_x86_64.whl",
            {"Linux x86_64"},
        ),
        ("x-1.0-cp311-cp311-manylinux2014_aarch64.whl", {"Linux ARM64"}),
        ("x-1.0-cp311-cp311-linux_x86_64.whl", {"Linux x86_64"}),
        ("x-1.0-cp311-cp311-musllinux_1_2_x86_64.whl", {"musl Linux x86_64"}),
        ("x-1.0-cp311-cp311-win_amd64.whl", {"Windows x64"}),
        ("x-1.0-cp311-cp311-win32.whl", {"Windows 32-bit"}),
        ("x-1.0-py3-none-any.whl", None),
    ],
)
def test_wheel_platforms(filename, platforms) -> None:
    assert wheel_platforms(f"{PYPI}/{filename}") == platforms


def test_losing_only_a_minor_platform_keeps_the_fix() -> None:
    old = {("x", "1.0"): ({"Linux x86_64", "Windows x64", "Windows 32-bit"}, True)}
    new = {("x", "2.0"): ({"Linux x86_64", "Windows x64"}, True)}
    assert fp._lost_platforms(old, new, fp.PlanItem("x", "2.0", "1.0")) == ([], True)
