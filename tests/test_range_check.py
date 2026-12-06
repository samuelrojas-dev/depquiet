"""Installed releases an advisory's range leaves out, that still have the code its fix removes.

Real case (December 3, 2026): GHSA-x9r9-c232-4q39 ends at transformers 5.8.1
with no patched release; its fix (commit cbc1651) shipped in 5.17.0, and 5.9.0
to 5.16.1 still have every line it removes. Every scanner calls them clean.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

import depquiet.rangecheck as rc
from depquiet.fixevidence import _dists

SHA = "cbc1651a032b923da7f4b44b3d0e6f68e6ba6b55"

OLD = """\
def load_custom_generate(path, **kwargs):
    # Fetches the generate.py file from the model repo.
    try:
        module = get_cached_module_file(path, module_file="custom_generate/generate.py", **kwargs)
    except OSError:
        raise OSError("no custom generate")
    check_python_requirements(path, requirements_file="custom_generate/requirements.txt", **kwargs)
    return module
"""

NEW = """\
def load_custom_generate(path, **kwargs):
    custom_generate_file = "custom_generate/generate.py"
    if not has_file(path, custom_generate_file, **kwargs):
        raise OSError("no custom generate")
    module = get_cached_module_file(path, module_file=custom_generate_file, **kwargs)
    check_python_requirements(path, requirements_file="custom_generate/requirements.txt", **kwargs)
    return module
"""

DIFF = """diff --git a/src/transformers/generation/utils.py b/src/transformers/generation/utils.py
index 8ce2edf..39ff89a 100644
--- a/src/transformers/generation/utils.py
+++ b/src/transformers/generation/utils.py
@@ -1,7 +1,6 @@
-    # Fetches the generate.py file from the model repo.
-    try:
-        module = get_cached_module_file(path, module_file="custom_generate/generate.py", **kwargs)
-    except OSError:
+    custom_generate_file = "custom_generate/generate.py"
+    if not has_file(path, custom_generate_file, **kwargs):
+    module = get_cached_module_file(path, module_file=custom_generate_file, **kwargs)
diff --git a/tests/generation/test_utils.py b/tests/generation/test_utils.py
--- a/tests/generation/test_utils.py
+++ b/tests/generation/test_utils.py
@@ -1 +1 @@
-    assert load_custom_generate("x") is not None  # old
+    assert load_custom_generate("x") is None  # new
"""

ADVISORY = {
    "id": "GHSA-x9r9-c232-4q39",
    "aliases": ["CVE-2026-0001"],
    "summary": "Transformers downloads custom generation code before trust consent",
    "modified": "2026-09-30T23:40:28Z",
    "database_specific": {"severity": "HIGH"},
    "affected": [
        {
            "package": {"ecosystem": "PyPI", "name": "transformers"},
            "ranges": [
                {
                    "type": "ECOSYSTEM",
                    "events": [{"introduced": "4.49.0"}, {"last_affected": "5.8.1"}],
                }
            ],
        }
    ],
    "references": [
        {"type": "WEB", "url": f"https://github.com/huggingface/transformers/commit/{SHA}"}
    ],
}


def site(tmp_path: Path, version: str, source: str) -> Path:
    root = tmp_path / version
    package = root / "transformers" / "generation"
    package.mkdir(parents=True, exist_ok=True)
    (package / "utils.py").write_text(source, encoding="utf-8")
    info = root / f"transformers-{version}.dist-info"
    info.mkdir(exist_ok=True)
    (info / "METADATA").write_text(
        f"Metadata-Version: 2.1\nName: transformers\nVersion: {version}\n"
    )
    (info / "RECORD").write_text("transformers/generation/utils.py,,\n")
    _dists.cache_clear()
    return root


def sources(tmp_path: Path, records: list[dict], diff: str = DIFF) -> rc.Sources:
    asked: list[str] = []

    def post(url: str, body: dict) -> dict:
        asked.append(body["package"]["name"])
        return {"vulns": records}

    return rc.Sources(
        tmp_path / "cache", post=post, get_text=lambda url: diff, git_diff=lambda commit: None
    )


def test_a_release_after_the_range_that_still_has_the_old_code_is_reported(tmp_path) -> None:
    found = rc.check_sites([site(tmp_path, "5.12.0", OLD)], sources(tmp_path, [ADVISORY]))
    assert len(found) == 1
    missed = found[0]
    assert (missed.advisory, missed.package, missed.version) == (
        "GHSA-x9r9-c232-4q39",
        "transformers",
        "5.12.0",
    )
    assert missed.removed == (3, 3)  # "try:" is too short to count
    assert missed.added == (0, 3)
    assert missed.files == ["transformers/generation/utils.py"]
    assert missed.range == "affected from 4.49.0 to 5.8.1, no patched release named"
    assert missed.line() == (
        "transformers 5.12.0: GHSA-x9r9-c232-4q39 (affected from 4.49.0 to 5.8.1, no patched "
        "release named) leaves it out, but transformers/generation/utils.py still has 3 of the "
        "3 lines its fix removes and 0 of the 3 it adds "
        f"(https://github.com/huggingface/transformers/commit/{SHA})."
    )
    data = json.loads(json.dumps(missed.to_dict()))
    assert data["removed_lines_found"] == [3, 3]
    # What was read, so the result can be checked again once the range changes.
    assert data["advisory_modified"] == "2026-09-30T23:40:28Z"


def test_a_release_with_the_fix_is_not_reported(tmp_path) -> None:
    """5.17.0 has the fix; so would a release that got it as a backport."""
    assert rc.check_sites([site(tmp_path, "5.17.0", NEW)], sources(tmp_path, [ADVISORY])) == []


def test_a_release_the_range_covers_is_left_to_the_scanners(tmp_path) -> None:
    assert rc.check_sites([site(tmp_path, "5.8.1", OLD)], sources(tmp_path, [ADVISORY])) == []


def _patched(published: str | None) -> dict:
    record = json.loads(json.dumps(ADVISORY))
    record["affected"][0]["ranges"][0]["events"] = [{"introduced": "4.49.0"}, {"fixed": "5.9.0"}]
    if published:
        record["published"] = published + "T00:00:00Z"
    return record


def _released(tmp_path: Path, day: str, record: dict) -> rc.Sources:
    def get_text(url: str) -> str:
        if url.startswith("https://pypi.org/"):
            return json.dumps({"urls": [{"upload_time_iso_8601": day + "T10:00:00Z"}]})
        return DIFF

    return rc.Sources(tmp_path / day, post=lambda url, body: {"vulns": [record]}, get_text=get_text)


@pytest.mark.parametrize(
    ("published", "released", "reported"),
    [
        # LightRAG 1.3.9 (GHSA-v9w6-9hq9-33ch): out before the advisory, still vulnerable.
        ("2026-09-01", "2026-06-12", True),
        # Out after the advisory: the fix was known, the release is left alone.
        ("2026-09-01", "2026-09-02", False),
        # No publication date: nothing to compare.
        (None, "2026-06-12", False),
    ],
)
def test_a_named_patched_release_is_checked_for_releases_older_than_the_advisory(
    tmp_path, published, released, reported
) -> None:
    source = _released(tmp_path, released, _patched(published))
    found = rc.check_sites([site(tmp_path, "5.12.0", OLD)], source)
    assert bool(found) is reported
    if reported:
        assert found[0].range == (
            "the advisory names 5.9.0 as patched; 5.12.0 came out on 2026-06-12, before the "
            "advisory was published on 2026-09-01"
        )


def test_a_named_patched_release_with_the_fix_is_clean(tmp_path) -> None:
    source = _released(tmp_path, "2026-06-12", _patched("2026-09-01"))
    assert rc.check_sites([site(tmp_path, "5.12.0", NEW)], source) == []


def test_a_fix_that_only_adds_lines_proves_nothing(tmp_path) -> None:
    """litellm's CVE-2024-6825 commit only adds a check: nothing shows the old code is there."""
    only_adds = "\n".join(
        line
        for line in DIFF.splitlines()
        if not (line.startswith("-") and not line.startswith("---"))
    )
    assert (
        rc.check_sites([site(tmp_path, "5.12.0", OLD)], sources(tmp_path, [ADVISORY], only_adds))
        == []
    )


def test_a_fix_in_tests_only_or_in_files_not_installed_says_nothing(tmp_path) -> None:
    tests_only = DIFF[DIFF.index("diff --git a/tests") :]
    assert (
        rc.check_sites(
            [site(tmp_path, "5.12.0", OLD)], sources(tmp_path / "one", [ADVISORY], tests_only)
        )
        == []
    )
    elsewhere = DIFF.replace("transformers/generation/utils.py", "transformers/other.py")
    assert (
        rc.check_sites(
            [site(tmp_path, "5.12.0", OLD)], sources(tmp_path / "two", [ADVISORY], elsewhere)
        )
        == []
    )


def test_withdrawn_and_other_packages_records_are_skipped(tmp_path) -> None:
    withdrawn = {**ADVISORY, "withdrawn": "2026-10-01T00:00:00Z"}
    other = json.loads(json.dumps(ADVISORY))
    other["affected"][0]["package"]["name"] = "tokenizers"
    assert (
        rc.check_sites([site(tmp_path, "5.12.0", OLD)], sources(tmp_path, [withdrawn, other])) == []
    )


@pytest.mark.parametrize(
    ("version", "covered"),
    [("4.48.9", False), ("4.49.0", True), ("5.8.1", True), ("5.8.2", False), ("5.10.0+cpu", False)],
)
def test_range_bounds(version, covered) -> None:
    assert rc.covered(ADVISORY["affected"], version) is covered


def test_advisories_are_cached_and_paged(tmp_path) -> None:
    pages = [{"vulns": [{"id": "A"}], "next_page_token": "t"}, {"vulns": [{"id": "B"}]}]
    bodies: list[dict] = []

    def post(url: str, body: dict) -> dict:
        bodies.append(body)
        return pages[len(bodies) - 1]

    source = rc.Sources(tmp_path, post=post)
    assert [r["id"] for r in source.advisories("Transformers") or []] == ["A", "B"]
    assert [r["id"] for r in source.advisories("transformers") or []] == ["A", "B"]
    assert len(bodies) == 2 and bodies[1]["page_token"] == "t"
    assert rc.Sources(tmp_path / "other", post=lambda url, body: None).advisories("x") is None


def test_the_diff_falls_back_to_git_and_is_cached(tmp_path) -> None:
    from depquiet.fixevidence import Commit

    commit = Commit("huggingface", "transformers", SHA)
    calls: list[str] = []
    source = rc.Sources(
        tmp_path,
        get_text=lambda url: "<html>rate limited</html>",
        git_diff=lambda c: calls.append(c.sha) or DIFF,
    )
    assert source.diff(commit) == DIFF
    assert source.diff(commit) == DIFF
    assert calls == [SHA]


# ------------------------------------------------------------------ the CLI


def _run_cli(tmp_path: Path, *extra: str, manager: str = "uv", found: list | None = None) -> int:
    from unittest.mock import patch

    from depquiet.cli import main
    from depquiet.config import Config
    from depquiet.models import ScanResult

    result = ScanResult(
        project_path=str(tmp_path), package_manager=manager, total_dependencies=3, results=[]
    )
    with (
        patch("depquiet.cli.scan", return_value=result),
        patch("depquiet.cli.load_config", return_value=Config()),
        patch("depquiet.cli.load_policy", return_value=None),
        patch("depquiet.cli.load_ignore", return_value=None),
        patch("depquiet.cli.collect_range_check", return_value=found or []),
    ):
        return main(["--path", str(tmp_path), "--offline", *extra])


MISSED = rc.Missed(
    advisory="GHSA-x9r9-c232-4q39",
    package="transformers",
    version="5.12.0",
    summary="Transformers downloads custom generation code before trust consent",
    severity="high",
    range="affected from 4.49.0 to 5.8.1, no patched release named",
    commit=f"https://github.com/huggingface/transformers/commit/{SHA}",
    files=["transformers/generation/utils.py"],
    removed=(6, 6),
    added=(1, 10),
)


def test_cli_reports_missed_releases_in_text_and_json(tmp_path, capsys, monkeypatch) -> None:
    monkeypatch.setattr("depquiet.cli._offline_blocks_fix_evidence", lambda merged: False)
    _run_cli(tmp_path, "--range-check", found=[MISSED])
    out = capsys.readouterr().out
    assert "🔍 Range check: 1 installed or locked release(s) that an advisory's range" in out
    assert "   🔴 transformers 5.12.0: GHSA-x9r9-c232-4q39 (affected from 4.49.0 to 5.8.1" in out
    _run_cli(tmp_path, "--range-check", "--json", found=[MISSED])
    data = json.loads(capsys.readouterr().out)
    assert data["range_check"][0]["advisory"] == "GHSA-x9r9-c232-4q39"
    assert data["range_check"][0]["removed_lines_found"] == [6, 6]


def test_cli_range_check_needs_network_and_python(tmp_path, capsys, monkeypatch) -> None:
    _run_cli(tmp_path, "--range-check", found=[MISSED])
    assert "--range-check needs network access; skipped (--offline)" in capsys.readouterr().err
    monkeypatch.setattr("depquiet.cli._offline_blocks_fix_evidence", lambda merged: False)
    _run_cli(tmp_path, "--range-check", manager="npm", found=[MISSED])
    captured = capsys.readouterr()
    assert "--range-check reads Python environments, Cargo.lock, go.mod" in captured.err
    assert "Range check" not in captured.out


def test_one_advisory_under_two_ids_is_reported_once(tmp_path) -> None:
    """paperless-ngx's lock (December 3, 2026): GHSA-x9r9-c232-4q39 and PYSEC-2026-4174."""
    pysec = {
        **json.loads(json.dumps(ADVISORY)),
        "id": "PYSEC-2026-4174",
        "aliases": ["GHSA-x9r9-c232-4q39"],
    }
    pysec.pop("database_specific")
    found = rc.check_sites([site(tmp_path, "5.13.1", OLD)], sources(tmp_path, [pysec, ADVISORY]))
    assert [(m.advisory, m.severity) for m in found] == [("GHSA-x9r9-c232-4q39", "high")]


def test_a_lockfile_that_cannot_be_read_is_not_a_clean_result(tmp_path, capsys) -> None:
    (tmp_path / "uv.lock").write_text("[[package]\nname = ", encoding="utf-8")
    assert rc.collect(tmp_path, sources=sources(tmp_path, [ADVISORY])) is None
    assert "could not read uv.lock" in capsys.readouterr().err


def test_no_venv_and_no_lockfile_is_not_a_clean_result(tmp_path, capsys) -> None:
    """Never the running Python's packages: they are depquiet's, not the project's."""
    (tmp_path / "pyproject.toml").write_text('[project]\nname = "x"\n', encoding="utf-8")
    assert rc.collect(tmp_path, sources=sources(tmp_path, [ADVISORY])) is None
    assert "no .venv and no Python lockfile" in capsys.readouterr().err


def wheel(source: str) -> bytes:
    import io
    import zipfile

    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("transformers/generation/utils.py", source)
        archive.writestr("transformers-x.dist-info/RECORD", "")
    return buffer.getvalue()


def pypi_sources(
    tmp_path: Path, wheels: dict[str, str], yanked: tuple[str, ...] = ()
) -> rc.Sources:
    """OSV, GitHub and PyPI answered from memory: ``wheels`` maps a release to its code."""
    files = {
        v: [
            {
                "filename": f"transformers-{v}-py3-none-any.whl",
                "url": f"https://files.example/{v}.whl",
                "size": 100,
                "yanked": v in yanked,
            }
        ]
        for v in wheels
    }

    def get_text(url: str) -> str | None:
        if url == "https://pypi.org/pypi/transformers/json":
            return json.dumps({"releases": files})
        return DIFF

    def get_bytes(url: str) -> bytes | None:
        version = url.rsplit("/", 1)[-1].removesuffix(".whl")
        return wheel(wheels[version]) if version in wheels else None

    return rc.Sources(
        tmp_path / "cache",
        post=lambda url, body: {"vulns": [ADVISORY]},
        get_text=get_text,
        git_diff=lambda commit: None,
        get_bytes=get_bytes,
    )


def test_the_first_stable_release_whose_wheel_has_the_fix_is_named(tmp_path) -> None:
    """transformers' fix shipped in 5.17.0; a release candidate before it is never named."""
    src = pypi_sources(
        tmp_path,
        {
            "5.12.0": OLD,
            "5.13.0": OLD,
            "5.16.1": OLD,
            "5.17.0rc1": NEW,
            "5.17.0": NEW,
            "5.18.0": NEW,
            "5.19.0": NEW,
        },
        yanked=("5.19.0",),
    )
    found = rc.check_sites([site(tmp_path, "5.12.0", OLD)], src)
    assert [m.upgrade_to for m in found] == ["5.17.0"]
    assert found[0].line().endswith("5.17.0 has the fix.")
    assert found[0].to_dict()["upgrade_to"] == "5.17.0"


def test_no_release_is_named_when_the_newest_wheel_lacks_the_fix(tmp_path) -> None:
    src = pypi_sources(tmp_path, {"5.12.0": OLD, "5.13.0": NEW, "5.14.0": OLD})
    found = rc.check_sites([site(tmp_path, "5.12.0", OLD)], src)
    assert [(m.version, m.upgrade_to) for m in found] == [("5.12.0", "")]


def test_a_locked_release_is_read_from_its_wheel_without_installing(tmp_path) -> None:
    """zulip and mitmproxy could not be synced (python-ldap needs a system library):
    the pinned releases are read from PyPI's wheels instead."""
    project = tmp_path / "project"
    project.mkdir()
    (project / "requirements.txt").write_text(
        "transformers==5.12.0\nrequests==2.32.0\n", encoding="utf-8"
    )
    src = pypi_sources(tmp_path, {"5.12.0": OLD, "5.16.1": OLD, "5.17.0": NEW})
    found = rc.collect(project, sources=src)
    assert [(m.package, m.version, m.upgrade_to) for m in found or []] == [
        ("transformers", "5.12.0", "5.17.0")
    ]
    assert found[0].files == ["transformers/generation/utils.py"]


def test_a_locked_release_with_the_fix_in_its_wheel_is_clean(tmp_path) -> None:
    project = tmp_path / "project"
    project.mkdir()
    (project / "requirements.txt").write_text("transformers==5.17.0\n", encoding="utf-8")
    src = pypi_sources(tmp_path, {"5.17.0": NEW})
    assert rc.collect(project, sources=src) == []


def test_a_locked_release_without_a_wheel_is_named_not_called_clean(tmp_path, capsys) -> None:
    project = tmp_path / "project"
    project.mkdir()
    (project / "requirements.txt").write_text("transformers==5.12.0\n", encoding="utf-8")
    src = pypi_sources(tmp_path, {"5.17.0": NEW})  # 5.12.0 has no wheel here
    assert rc.collect(project, sources=src) == []
    err = capsys.readouterr().err
    assert "could not read the wheel of 1 locked release(s)" in err
    assert "transformers 5.12.0" in err


def test_unpinned_requirements_are_not_a_clean_result(tmp_path, capsys) -> None:
    (tmp_path / "requirements.txt").write_text("transformers>=5\n", encoding="utf-8")
    assert rc.collect(tmp_path, sources=sources(tmp_path, [ADVISORY])) is None
    assert "no pinned Python release" in capsys.readouterr().err


def test_a_record_another_record_of_it_covers_is_not_reported(tmp_path) -> None:
    """zulip, December 5, 2026: PYSEC-2026-4304 ends at twisted 25.5.0, but its alias
    GHSA-8pqf-f4m5-798g ends at 26.4.0, and PyPI lists the GHSA for 26.4.0: scanners
    report it, so it is not a release they call clean."""
    pysec = {
        **ADVISORY,
        "id": "PYSEC-2026-0001",
        "aliases": ["GHSA-aaaa-bbbb-cccc"],
    }
    ghsa = {
        **ADVISORY,
        "id": "GHSA-aaaa-bbbb-cccc",
        "aliases": ["CVE-2026-0002"],
        "affected": [
            {
                "package": {"ecosystem": "PyPI", "name": "transformers"},
                "ranges": [
                    {
                        "type": "ECOSYSTEM",
                        "events": [{"introduced": "0"}, {"last_affected": "5.12.0"}],
                    }
                ],
            }
        ],
    }
    found = rc.check_sites([site(tmp_path, "5.12.0", OLD)], sources(tmp_path, [ghsa, pysec]))
    assert found == []
    # The same PYSEC record alone is reported: nothing else covers the release.
    alone = rc.check_sites([site(tmp_path, "5.12.0", OLD)], sources(tmp_path / "b", [pysec]))
    assert [m.advisory for m in alone] == ["PYSEC-2026-0001"]


def big_wheel_sources(
    tmp_path: Path, source: str, *, ranges: bool = True
) -> tuple[rc.Sources, list[tuple[int, int]]]:
    """PyPI with one wheel too large to download whole: only range requests answer."""
    import io
    import random
    import zipfile

    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("transformers/generation/utils.py", source)
        for i in range(300):  # the rest of a large wheel, never needed
            archive.writestr(f"transformers/models/m{i}.py", random.Random(i).randbytes(4000).hex())
    data = buffer.getvalue()
    asked: list[tuple[int, int]] = []
    url = "https://files.example/transformers-5.12.0-cp312-manylinux.whl"
    meta = {"filename": url.rsplit("/", 1)[1], "url": url, "size": len(data)}

    def get_text(u: str) -> str | None:
        if u == "https://pypi.org/pypi/transformers/json":
            return json.dumps({"releases": {"5.12.0": [meta]}})
        return DIFF

    def get_range(u: str, start: int, end: int) -> bytes | None:
        asked.append((start, end))
        return data[start : end + 1] if ranges else None

    def get_bytes(u: str) -> bytes | None:
        raise AssertionError("a wheel over MAX_WHEEL is never downloaded whole")

    src = rc.Sources(
        tmp_path / "cache",
        post=lambda u, body: {"vulns": [ADVISORY]},
        get_text=get_text,
        git_diff=lambda commit: None,
        get_bytes=get_bytes,
        get_range=get_range,
    )
    return src, asked


def test_a_large_wheel_is_read_by_ranges_fetching_only_what_the_fix_changes(
    tmp_path, monkeypatch
) -> None:
    """torch's wheels are 75 MB and up: its zip index and the changed files are enough."""
    monkeypatch.setattr(rc, "MAX_WHEEL", 1)
    monkeypatch.setattr(rc, "RANGE_BLOCK", 4096)
    project = tmp_path / "project"
    project.mkdir()
    (project / "requirements.txt").write_text("transformers==5.12.0\n", encoding="utf-8")
    src, asked = big_wheel_sources(tmp_path, OLD)
    found = rc.collect(project, sources=src)
    assert [(m.package, m.version) for m in found or []] == [("transformers", "5.12.0")]
    size = json.loads(src.get_text("https://pypi.org/pypi/transformers/json") or "")["releases"][
        "5.12.0"
    ][0]["size"]
    fetched = sum(end - start + 1 for start, end in asked)
    assert 0 < fetched < size / 2


def test_a_large_wheel_whose_server_refuses_ranges_is_named_not_called_clean(
    tmp_path, monkeypatch, capsys
) -> None:
    monkeypatch.setattr(rc, "MAX_WHEEL", 1)
    project = tmp_path / "project"
    project.mkdir()
    (project / "requirements.txt").write_text("transformers==5.12.0\n", encoding="utf-8")
    src, _ = big_wheel_sources(tmp_path, OLD, ranges=False)
    assert rc.collect(project, sources=src) == []
    assert "could not read the wheel of 1 locked release(s)" in capsys.readouterr().err


def test_a_github_record_a_pysec_record_covers_is_reported_naming_it(tmp_path) -> None:
    pysec = {
        **ADVISORY,
        "id": "PYSEC-2026-0001",
        "aliases": ["GHSA-x9r9-c232-4q39"],
        "affected": [
            {
                "package": {"ecosystem": "PyPI", "name": "transformers"},
                "ranges": [
                    {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "5.17.0"}]}
                ],
            }
        ],
    }
    found = rc.check_sites([site(tmp_path, "5.12.0", OLD)], sources(tmp_path, [ADVISORY, pysec]))
    assert [(m.advisory, m.covered_by) for m in found] == [
        ("GHSA-x9r9-c232-4q39", ["PYSEC-2026-0001"])
    ]


def test_a_local_build_is_read_from_its_release_wheel(tmp_path) -> None:
    """torch 2.10.0+cpu is not on PyPI; its Python files are those of 2.10.0."""
    project = tmp_path / "project"
    project.mkdir()
    (project / "requirements.txt").write_text("transformers==5.12.0+cpu\n", encoding="utf-8")
    src = pypi_sources(tmp_path, {"5.12.0": OLD, "5.17.0": NEW})
    found = rc.collect(project, sources=src)
    assert [(m.version, m.upgrade_to) for m in found or []] == [("5.12.0+cpu", "5.17.0")]
