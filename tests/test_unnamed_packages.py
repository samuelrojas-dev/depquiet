"""Packages that hold an advisory's vulnerable code without being named in it."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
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
        patch("depquiet.engine.query_osv_batch", return_value={"results": [{}]}),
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
    import re

    url = f"{builder.MAVEN}/g/a/1/a-1.jar"
    assert builder.contents(url, re.compile(SPEC["file"])) == [b"createThrowable"]
    assert asked == ["bytes=-1000"]
