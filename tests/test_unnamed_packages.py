"""Packages that hold an advisory's vulnerable code without being named in it."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import re
import tarfile
from pathlib import Path
from types import ModuleType
from unittest.mock import patch

import pytest

from depquiet.cli import main
from depquiet.corrections import Correction, check, correction_lines, load_unnamed_packages

ROOT = Path(__file__).resolve().parent.parent
GATEWAY = "org.springframework.cloud:spring-cloud-gateway-server"


@pytest.fixture(scope="module")
def builder() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "unnamed_packages_builder", ROOT / "corrections" / "unnamed_packages.py"
    )
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def found(name: str, version: str, ecosystem: str = "Maven") -> list[Correction]:
    return [c for c in check([(name, version, ecosystem)]) if c.kind == "unnamed_package"]


@pytest.mark.parametrize(
    ("name", "version", "ecosystem", "upgrade"),
    [
        (GATEWAY, "3.1.0", "Maven", "3.1.1"),
        (GATEWAY, "3.0.6", "Maven", "3.0.7"),  # each line has its own fixed release
        (GATEWAY, "3.1.1", "Maven", None),
        ("org.apache.activemq:activemq-all", "5.18.2", "Maven", "5.18.3"),
        ("org.apache.activemq:activemq-all", "5.18.3", "Maven", None),
        ("org.apache.spark:spark-core_2.11", "2.4.8", "Maven", ""),  # no release has the fix
        ("org.apache.tomcat:tomcat-coyote", "8.0.53", "Maven", "8.5.51"),
        ("org.apache.rocketmq:rocketmq-broker", "4.9.4", "Maven", "4.9.6"),
        ("rolldown-vite", "7.3.1", "npm", ""),
        ("marimo-base", "0.22.5", "PyPI", "0.23.0"),
        ("Marimo_Base", "0.22.5", "PyPI", "0.23.0"),
        ("marimo-base", "0.23.0", "PyPI", None),
        ("langflow-base", "0.8.4", "PyPI", "0.9.0"),
        # The exploited Brotli decoder, compiled into packages in three registries.
        ("pyarrow", "0.13.0", "PyPI", None),  # Brotli 0.6.0, older than the bug
        ("pyarrow", "26.0.0", "PyPI", "26.0.1"),
        ("pyarrow", "26.0.1", "PyPI", None),
        ("PyMuPDF", "1.27.2.3", "PyPI", "1.28.0"),
        ("PyMuPDF", "2.0", "PyPI", None),  # says Brotli 1.2.0, with the fix applied
        ("curl_cffi", "0.5.10", "PyPI", "0.17.0"),  # in another library than later releases
        ("pycurl", "7.45.4", "PyPI", None),  # the one release in between without Brotli
        ("pycurl", "7.45.7", "PyPI", "7.49.0"),
        ("brotli", "0.9.0", "RubyGems", "0.9.1"),
        ("brotli", "0.9.1", "RubyGems", None),
        ("com.aayushatharva.brotli4j:brotli4j", "1.23.0", "Maven", "1.24.0"),
    ],
)
def test_a_release_with_the_code_and_the_next_one_without(name, version, ecosystem, upgrade):
    mine = found(name, version, ecosystem)
    assert ([mine[0].upgrade_to] if mine else [None]) == [upgrade]


def test_the_line_says_which_package_the_advisory_names():
    lines = correction_lines(found(GATEWAY, "3.1.0"))
    assert lines[0].startswith("Used in real attacks, and your scanner does not report it (1): ")
    assert (
        "GHSA-3gx9-37ww-9qw6 (critical) names org.springframework.cloud:spring-cloud-gateway, "
        "not this package, which has the vulnerable code." in lines[1]
    )
    assert "is the parent POM of the project: it holds no code" in lines[1]
    assert lines[1].endswith(" Upgrade to 3.1.1.")


def test_a_package_named_for_other_releases_is_not_called_unnamed():
    # The advisory names the broker from 5.0.0 on, and another package for RocketMQ 4.
    line = correction_lines(found("org.apache.rocketmq:rocketmq-broker", "4.9.4"))[1]
    assert "covers other releases of this package, but this one has the vulnerable code" in line
    assert found("org.apache.rocketmq:rocketmq-broker", "5.1.0") == []  # GitHub reports it


@pytest.mark.parametrize("piped", [False, True])
def test_an_sbom_is_checked_too(tmp_path: Path, capsys, monkeypatch, piped):
    sbom = tmp_path / "bom.json"
    component = {
        "type": "library",
        "name": GATEWAY.split(":")[1],
        "group": GATEWAY.split(":")[0],
        "version": "3.1.0",
        "purl": f"pkg:maven/{GATEWAY.replace(':', '/')}@3.1.0",
    }
    sbom.write_text(
        json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.5", "components": [component]}),
        encoding="utf-8",
    )
    # OSV.dev knows nothing about it, and there is no lockfile to read it from.
    with (
        patch("depquiet.parsers.osv.query_osv_batch", return_value={"results": [{}]}),
        contextlib.suppress(SystemExit),
    ):
        monkeypatch.setattr("sys.stdin", io.StringIO(sbom.read_text(encoding="utf-8")))
        given = ["--stdin"] if piped else ["--from-sbom", str(sbom)]
        main(["--path", str(tmp_path), *given])
    out = capsys.readouterr().out
    assert "GHSA-3gx9-37ww-9qw6" in out
    assert "No vulnerabilities found" not in out


def test_the_shipped_list_holds_together():
    for rows in load_unnamed_packages().values():
        for row in rows:
            assert row["named"] or row["other_releases"]
            assert row["note"] and row["releases"]
            assert not set(row["releases"]) & set(row["fixed"])


SPEC = {"file": r"/Marshaller\.class$", "code": "createThrowable", "fix": "OpenWireUtil"}


@pytest.mark.parametrize(
    ("files", "removed", "verdict"),
    [
        ([b"createThrowable"], "", True),
        ([b"createThrowable OpenWireUtil"], "", False),
        ([b"createThrowable", b"OpenWireUtil"], "", False),
        ([b"something else"], "", False),
        ([], "", None),  # the file may have moved: that proves nothing
        ([], "The fix removed the class.", False),
    ],
)
def test_the_code_of_a_release(builder, monkeypatch, files, removed, verdict):
    monkeypatch.setattr(builder, "contents", lambda *_: files)
    spec = {**SPEC, **({"removed": removed} if removed else {})}
    assert builder.has_code("https://example.test/x.jar", spec) is verdict


def test_each_line_is_read_up_to_its_fix(builder, monkeypatch):
    releases = ["1.0.0", "1.0.1", "1.0.2", "1.0.3", "1.1.0", "1.1.1", "2.0.0-RC1", "2.0.0", "2.0.1"]
    code = {"1.0.0": True, "1.0.1": True, "1.0.2": False, "1.1.0": True, "1.1.1": None}
    monkeypatch.setattr(builder, "releases", lambda *_: {v: v for v in releases})
    monkeypatch.setattr(builder, "has_code", lambda url, _: code.get(url, False))
    read: list[str] = []
    seen: dict[str, bool | None] = {}
    verdicts = builder.read({}, "Maven", "g:a", [], seen, lambda: read.append(list(seen)[-1]))
    assert [v for v, bad in verdicts.items() if bad] == ["1.0.0", "1.0.1", "1.1.0"]
    assert "1.0.3" not in read  # after the fix of its line
    assert "2.0.0-RC1" not in read
    # What the advisory covers already is not read.
    skip = [
        {
            "package": {"ecosystem": "Maven", "name": "g:a"},
            "ranges": [{"events": [{"introduced": "1.0.0"}, {"fixed": "1.1.0"}]}],
        }
    ]
    assert "1.0.0" not in builder.read({}, "Maven", "g:a", skip, {}, lambda: None)


def test_one_release_without_the_file_does_not_end_a_line(builder, monkeypatch):
    # pycurl 7.45.4 has no Brotli, and 7.45.5 has the vulnerable one again.
    code = {"1.0.0": False, "1.0.1": True, "1.0.2": None, "1.0.3": True, "1.0.4": None}
    monkeypatch.setattr(builder, "releases", lambda *_: {v: v for v in [*code, "1.0.5", "1.0.6"]})
    monkeypatch.setattr(builder, "has_code", lambda url, _: code.get(url))
    verdicts = builder.read({}, "PyPI", "a", [], {}, lambda: None)
    assert [v for v, bad in verdicts.items() if bad] == ["1.0.1", "1.0.3"]
    assert "1.0.6" not in verdicts  # two in a row without it do


def test_the_code_can_be_in_other_packages(builder, monkeypatch):
    # brotli4j installs its decoder from native-*, renamed at 1.3.0.
    listed = {"g:old": {"0.9.0": "old-0.9", "1.2.0": "old-1.2"}, "g:new": {"1.3.0": "new-1.3"}}
    monkeypatch.setattr(builder, "releases", lambda eco, name, *_: listed[name])
    asked = []
    monkeypatch.setattr(builder, "has_code", lambda url, _: asked.append(url) or True)
    spec = {"holds": "g:old g:new", "since": "1.0.0"}
    assert list(builder.read(spec, "Maven", "g:a", [], {}, lambda: None)) == ["1.2.0", "1.3.0"]
    assert asked == ["old-1.2", "new-1.3"]


def test_the_wheel_that_has_the_code_is_read(builder, monkeypatch):
    files = [
        {"filename": "a-1.0-cp313-win_amd64.whl", "size": 1, "url": "windows"},
        {"filename": "a-1.0-cp313-manylinux_2_28_x86_64.whl", "size": 9, "url": "linux"},
    ]
    listed = json.dumps({"releases": {"1.0": files, "1.1": files[:1]}}).encode()
    monkeypatch.setattr(builder, "fetch", lambda *_: (listed, {}))
    assert builder.releases("PyPI", "a", "jar") == {"1.0": "windows", "1.1": "windows"}
    assert builder.releases("PyPI", "a", "jar", "manylinux.*x86_64") == {"1.0": "linux"}


def test_a_gem_is_an_archive_inside_an_archive(builder, monkeypatch):
    def tar(name: str, data: bytes, mode: str) -> bytes:
        out = io.BytesIO()
        with tarfile.open(fileobj=out, mode=mode) as t:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            t.addfile(info, io.BytesIO(data))
        return out.getvalue()

    gem = tar("data.tar.gz", tar("vendor/brotli/c/dec/decode.c", b"old code", "w:gz"), "w")
    monkeypatch.setattr(builder, "fetch", lambda *_: (gem, {}))
    wanted = re.compile(r"/dec/decode\.c$")
    assert builder.contents("https://example.test/brotli-0.8.0.gem", wanted) == [b"old code"]


def test_a_jar_is_read_from_its_end(builder, monkeypatch):
    import zipfile

    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as z:
        z.writestr("big.bin", bytes(300_000))
        z.writestr("org/x/Marshaller.class", b"createThrowable")
    data = archive.getvalue()
    asked: list[str] = []

    def fetch(url: str, part: str = "") -> tuple[bytes, dict[str, str]]:
        asked.append(part)
        start, _, end = part.removeprefix("bytes=").partition("-")
        if start:
            return data[int(start) : int(end) + 1], {}
        return data[-int(end) :], {"Content-Range": f"bytes x-y/{len(data)}"}

    monkeypatch.setattr(builder, "fetch", fetch)
    monkeypatch.setattr(builder, "TAIL", 1000)
    url = f"{builder.MAVEN}/g/a/1/a-1.jar"
    assert builder.contents(url, re.compile(SPEC["file"])) == [b"createThrowable"]
    assert asked == ["bytes=-1000"]
