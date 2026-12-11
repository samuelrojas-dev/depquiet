"""The shipped advisory corrections and the offline check against lockfiles."""

from __future__ import annotations

import importlib.util
import io
import json
import zipfile
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

import pytest

from depquiet import corrections as corr

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location(
    "corrections_build", ROOT / "corrections" / "build.py"
)
assert _spec and _spec.loader
build = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(build)


def test_shipped_data_is_what_build_writes() -> None:
    data = json.loads((ROOT / "corrections" / "corrections.json").read_text("utf-8"))
    for path, content in build.build(data).items():
        stale = f"{path} is stale: run python corrections/build.py"
        if path.suffix == ".zip":
            # Compare members: zlib's compressed bytes differ between platforms.
            assert _members(path.read_bytes()) == _members(content), stale
            continue
        # A Windows checkout may turn the JSON files' newlines into CRLF.
        assert path.read_bytes().replace(b"\r\n", b"\n") == content, stale


def _members(raw: bytes) -> dict[str, bytes]:
    with zipfile.ZipFile(io.BytesIO(raw)) as zf:
        return {name: zf.read(name) for name in zf.namelist()}


def test_every_open_correction_covers_a_release_github_leaves_out() -> None:
    """A correction that changes nothing GitHub matches would never be reported."""
    for record in corr.load():
        if record["status"] != "open":
            continue
        proposed = json.dumps(record["affected"], sort_keys=True)
        assert proposed != json.dumps(record["upstream_affected"], sort_keys=True), record["id"]
        assert record["note"].endswith("."), record["id"]
        assert record["correction"].startswith(
            "https://github.com/github/advisory-database/pull/"
        ), record["id"]


@pytest.mark.parametrize(
    ("pin", "advisory", "upgrade"),
    [
        (("transformers", "5.13.1", "PyPI"), "GHSA-x9r9-c232-4q39", "5.17.0"),
        (("Langchain_Core", "0.3.83", "PyPI"), "GHSA-926x-3r5x-gfhw", "0.3.84"),
        (("pimcore/pimcore", "v10.4.0", "Packagist"), "GHSA-3w96-p6vh-c298", "10.5.17"),
        (("github.com/hashicorp/consul", "v1.10.0", "Go"), "GHSA-ccw8-7688-vqx4", "1.10.2"),
        (("moodle/moodle", "3.10.8", "Packagist"), "GHSA-93pj-4p65-qmr9", "3.10.9"),
        (("org.glassfish:jakarta.el", "4.0.1", "Maven"), "GHSA-v6w3-2prq-h95f", "4.0.2"),
        (
            ("org.apache.dolphinscheduler:dolphinscheduler-master", "3.2.0", "Maven"),
            "GHSA-v7hg-77v9-2445",
            "3.2.1",
        ),
    ],
)
def test_a_left_out_release_is_reported_with_its_upgrade(pin, advisory, upgrade) -> None:
    found = {c.id: c for c in corr.check([pin])}
    assert advisory in found
    assert found[advisory].upgrade_to == upgrade
    assert found[advisory].version == pin[1].removeprefix("v")


@pytest.mark.parametrize(
    "pin",
    [
        ("transformers", "5.17.0", "PyPI"),  # has the fix
        ("transformers", "5.8.1", "PyPI"),  # GitHub already flags it
        ("langchain-core", "0.3.82", "PyPI"),  # inside GitHub's "< 0.3.83"
        ("vllm", "0.19.0", "PyPI"),
        ("transformers", "not-a-version", "PyPI"),
        ("transformers", "5.13.1", "npm"),  # same name, other ecosystem
        ("org.glassfish:jakarta.el", "4.0.2", "Maven"),  # has the fix
        ("org.glassfish:jakarta.el", "3.0.3", "Maven"),  # GitHub already flags it
    ],
)
def test_releases_github_flags_or_that_have_the_fix_are_not_reported(pin) -> None:
    assert corr.check([pin]) == []


def test_merged_corrections_are_skipped() -> None:
    merged = [r for r in corr.load() if r["status"] == "merged"]
    assert merged, "the shipped data has merged corrections"
    # wasmtime 41.0.0 is in the merged correction, and GitHub now covers it too.
    assert corr.check([("wasmtime", "41.0.0", "crates.io")]) == []


def test_last_known_bound_is_what_dependabot_matches() -> None:
    entry = {
        "package": {"ecosystem": "PyPI", "name": "x"},
        "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.0.1"}]}],
        "last_known_affected_version_range": "< 2.0.0",
    }
    assert corr.github_covers([entry], "1.9.9")
    assert not corr.github_covers([entry], "2.0.0")
    entry["last_known_affected_version_range"] = ">= 1.0, <= 2.0.0"
    assert corr.github_covers([entry], "2.0.0")
    assert not corr.github_covers([entry], "0.9.0")


def test_lines_name_the_correction_and_the_maintainer() -> None:
    found = corr.check([("github.com/hashicorp/consul", "1.10.0", "Go")])
    lines = corr.correction_lines(found)
    assert lines[0].startswith("Advisory ranges that leave out a release you lock (1)")
    assert "github.com/hashicorp/consul 1.10.0: GHSA-ccw8-7688-vqx4" in lines[1]
    assert "Upgrade to 1.10.2." in lines[1]
    assert "confirmed by the package's maintainer" not in lines[1]
    # Built from shipped data, a confirmed correction would leave this test when it merges.
    confirmed = corr.correction_lines([replace(found[0], confirmed_by_maintainer=True)])
    assert "confirmed by the package's maintainer" in confirmed[1]
    assert corr.correction_lines([]) == []


def test_a_merged_correction_is_not_reported() -> None:
    # GitHub merged the reply-from correction on December 9, so scanners flag 10.0.0 now.
    assert corr.check([("@fastify/reply-from", "10.0.0", "npm")]) == []
    # Merged December 10, after skipper's maintainer confirmed it.
    assert corr.check([("github.com/zalando/skipper", "0.27.30", "Go")]) == []


def _run(tmp_path: Path, *extra: str) -> int:
    from depquiet.cli import main
    from depquiet.config import Config
    from depquiet.models import ScanResult

    result = ScanResult(
        project_path=str(tmp_path), package_manager="uv", total_dependencies=1, results=[]
    )
    with (
        patch("depquiet.cli.scan", return_value=result),
        patch("depquiet.cli.load_config", return_value=Config()),
        patch("depquiet.cli.load_policy", return_value=None),
        patch("depquiet.cli.load_ignore", return_value=None),
    ):
        return main(["--path", str(tmp_path), "--offline", *extra])


UV_LOCK = """version = 1
requires-python = ">=3.11"

[[package]]
name = "transformers"
version = "5.13.1"
source = { registry = "https://pypi.org/simple" }
"""


def test_scan_reports_corrections_offline_in_text_and_json(tmp_path, capsys) -> None:
    (tmp_path / "uv.lock").write_text(UV_LOCK)
    _run(tmp_path)
    out = capsys.readouterr().out
    assert "Advisory ranges that leave out a release you lock (1)" in out
    assert "transformers 5.13.1: GHSA-x9r9-c232-4q39 (high)" in out
    _run(tmp_path, "--json")
    data = json.loads(capsys.readouterr().out)
    assert data["advisory_corrections"][0]["upgrade_to"] == "5.17.0"
    _run(tmp_path, "--no-corrections", "--json")
    assert "advisory_corrections" not in json.loads(capsys.readouterr().out)


def test_gradle_lockfile_pins_are_checked(tmp_path) -> None:
    from depquiet.parsers.osv import parse_lockfiles

    (tmp_path / "gradle.lockfile").write_text(
        "# This is a Gradle generated file for dependency locking.\n"
        "org.opencms:opencms-core:11.0.0=compileClasspath,runtimeClasspath\n"
        "org.glassfish:jakarta.el:4.0.2=runtimeClasspath\n"
        "empty=annotationProcessor\n"
    )
    pins = parse_lockfiles(tmp_path)
    assert sorted(pins) == [
        ("org.glassfish:jakarta.el", "4.0.2", "Maven"),
        ("org.opencms:opencms-core", "11.0.0", "Maven"),
    ]
    assert [(c.id, c.upgrade_to) for c in corr.check(pins)] == [("GHSA-c8j6-gqq8-4prj", "11.0.1")]


def test_merged_and_closed_records_are_withdrawn_in_the_osv_feed() -> None:
    import json
    from pathlib import Path

    osv = Path(__file__).resolve().parent.parent / "corrections" / "osv"
    data = json.loads((osv.parent / "corrections.json").read_text())
    for c in data["corrections"]:
        record = json.loads((osv / f"DEPQUIET-{c['id']}.json").read_text())
        if c["status"] == "open":
            assert "withdrawn" not in record, c["id"]
        else:
            # A scanner reading the feed must not alert on a merged or wrong correction.
            assert record["withdrawn"].startswith(c.get("merged") or c["closed"]), c["id"]
