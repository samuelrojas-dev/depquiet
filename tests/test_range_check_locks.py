"""The range check for Cargo.lock, go.mod and composer.lock, offline.

Modeled on cases found on GitHub's reviewed advisories (December 4, 2026):
kyverno GHSA-f9g8-6ppc-pqq4 says fixed in 1.17.0 though the fix shipped in
1.17.2, and wasmtime GHSA-243v-98vx-264h names 41.0.4 as patched in its text
but no range covers 41.0.0 to 41.0.3.
"""

from __future__ import annotations

import io
import json
import tarfile
from pathlib import Path
from typing import Any

import pytest

import depquiet.rangecheck_locks as rl
from depquiet.fixevidence import Commit
from depquiet.rangecheck import Sources

SHA = "301dc7162cca51def19131019af1187f45901c0a"
OTHER = "2cfceabaa6ff0af65b312dcb9bcbe84691b9d507"

OLD = """\
pub fn append(&mut self, name: HeaderName, value: HeaderValue) {
    self.map.append(name, value);
    self.count_fields_without_any_limit();
    tracing::debug!("appended a header field");
}
"""

NEW = """\
pub fn append(&mut self, name: HeaderName, value: HeaderValue) -> Result<(), Trap> {
    if self.map.len() >= MAX_FIELDS_ALLOWED_HERE {
        return Err(Trap::new("too many header fields were added"));
    }
    self.map.try_append(name, value).map_err(Trap::from_capacity)?;
    tracing::debug!("appended a header field");
    Ok(())
}
"""

DIFF = """\
diff --git a/crates/wasmtime/src/fields.rs b/crates/wasmtime/src/fields.rs
--- a/crates/wasmtime/src/fields.rs
+++ b/crates/wasmtime/src/fields.rs
@@ -1,5 +1,8 @@
-pub fn append(&mut self, name: HeaderName, value: HeaderValue) {
-    self.map.append(name, value);
-    self.count_fields_without_any_limit();
+pub fn append(&mut self, name: HeaderName, value: HeaderValue) -> Result<(), Trap> {
+    if self.map.len() >= MAX_FIELDS_ALLOWED_HERE {
+        return Err(Trap::new("too many header fields were added"));
+    }
+    self.map.try_append(name, value).map_err(Trap::from_capacity)?;
     tracing::debug!("appended a header field");
+    Ok(())
 }
"""


def advisory(
    ecosystem: str,
    name: str,
    events: list[dict[str, str]],
    sha: str = SHA,
    repo: str = "bytecodealliance/wasmtime",
) -> dict[str, Any]:
    return {
        "id": "GHSA-243v-98vx-264h",
        "aliases": ["CVE-2026-27195"],
        "summary": "Wasmtime can panic when adding excessive fields",
        "published": "2026-02-24T00:00:00Z",
        "modified": "2026-03-02T00:00:00Z",
        "database_specific": {"severity": "MODERATE"},
        "affected": [
            {
                "package": {"ecosystem": ecosystem, "name": name},
                "ranges": [{"type": "ECOSYSTEM", "events": events}],
            }
        ],
        "references": [{"url": f"https://github.com/{repo}/commit/{sha}"}],
    }


WASMTIME = advisory("crates.io", "wasmtime", [{"introduced": "37.0.0"}, {"fixed": "40.0.4"}])


def crate(files: dict[str, str], path_in_vcs: str | None = "crates/wasmtime") -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        entries = dict(files)
        if path_in_vcs is not None:
            entries[".cargo_vcs_info.json"] = json.dumps({"path_in_vcs": path_in_vcs})
        for name, text in entries.items():
            data = text.encode()
            info = tarfile.TarInfo(f"wasmtime-x/{name}")
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


class Fake:
    """OSV, crates.io, GitHub and git, answered from dictionaries."""

    def __init__(
        self,
        records: list[dict[str, Any]],
        diffs: dict[str, str],
        json_answers: dict[str, Any],
        bytes_answers: dict[str, bytes],
        merges: frozenset[str] = frozenset(),
    ) -> None:
        self.records, self.diffs = records, diffs
        self.json_answers, self.bytes_answers, self.merges = json_answers, bytes_answers, merges

    def sources(self, tmp: Path) -> rl.LockSources:
        def post(url: str, body: dict[str, Any]) -> Any:
            p = body["package"]
            return {
                "vulns": [
                    r
                    for r in self.records
                    if any(
                        (a["package"]["ecosystem"], a["package"]["name"])
                        == (p["ecosystem"], p["name"])
                        for a in r["affected"]
                    )
                ]
            }

        def get_text(url: str) -> str | None:
            return next((d for sha, d in self.diffs.items() if sha in url), None)

        return rl.LockSources(
            Sources(cache_dir=tmp / "cache", post=post, get_text=get_text, git_diff=lambda c: None),
            get_json=self.json_answers.get,
            get_bytes=self.bytes_answers.get,
            is_merge=lambda c: c.sha in self.merges,
        )


def crates_answers(installed: str, newest: str, newest_text: str) -> tuple[dict, dict]:
    return (
        {
            f"https://crates.io/api/v1/crates/wasmtime/{installed}": {
                "version": {"created_at": "2026-02-04T00:00:00Z"}
            },
            "https://crates.io/api/v1/crates/wasmtime": {"crate": {"max_stable_version": newest}},
        },
        {
            f"https://static.crates.io/crates/wasmtime/wasmtime-{installed}.crate": crate(
                {"src/fields.rs": OLD}
            ),
            f"https://static.crates.io/crates/wasmtime/wasmtime-{newest}.crate": crate(
                {"src/fields.rs": newest_text}
            ),
        },
    )


def write_cargo_lock(path: Path, version: str) -> Path:
    (path / "Cargo.lock").write_text(
        'version = 3\n\n[[package]]\nname = "demo"\nversion = "0.1.0"\n\n'
        f'[[package]]\nname = "wasmtime"\nversion = "{version}"\n'
        'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
    )
    return path


# ------------------------------------------------------------------- versions


def test_semver_order_puts_a_hotfix_prerelease_before_its_release() -> None:
    """nornicdb GHSA-2hp7-65r3-wv54 names 1.0.42-hotfix: 1.0.42 then counts as patched."""
    assert rl.vkey("1.0.42-hotfix") < rl.vkey("1.0.42") < rl.vkey("1.0.43")  # type: ignore[operator]
    assert rl.vkey("0.1.0-pre.1") < rl.vkey("0.1.0")  # type: ignore[operator]
    assert rl.vkey("4.4.0-p1") > rl.vkey("4.4.0")  # type: ignore[operator]
    assert rl.vkey("0.0.0-20250204093451-1f4db20199b8") is None
    advisory_range = [{"ranges": [{"events": [{"introduced": "0"}, {"fixed": "1.0.42-hotfix"}]}]}]
    assert not rl.covered(advisory_range, "1.0.42")


def test_range_text_names_why_a_release_is_left_out() -> None:
    open_ended = [{"ranges": [{"events": [{"introduced": "0"}, {"last_affected": "0.13.3"}]}]}]
    assert rl.range_text(open_ended, "0.14.1", None, "2026-03-05") == (
        "affected up to 0.13.3, no patched release named"
    )
    fixed = [{"ranges": [{"events": [{"introduced": "0"}, {"fixed": "1.17.0"}]}]}]
    assert "names 1.17.0 as patched; 1.17.1 came out on 2026-02-19" in str(
        rl.range_text(fixed, "1.17.1", "2026-02-19", "2026-04-16")
    )
    # Released after the advisory: the fix was known, nothing to say.
    assert rl.range_text(fixed, "1.17.1", "2026-05-01", "2026-04-16") is None
    assert rl.range_text(fixed, "1.17.1", None, "2026-04-16") is None


# ------------------------------------------------------------------- lockfiles


def test_lockfiles_give_registry_packages_with_their_versions(tmp_path: Path) -> None:
    (tmp_path / "Cargo.lock").write_text(
        'version = 3\n\n[[package]]\nname = "local"\nversion = "0.1.0"\n\n'
        '[[package]]\nname = "ammonia"\nversion = "4.1.1"\n'
        'source = "registry+https://github.com/rust-lang/crates.io-index"\n\n'
        '[[package]]\nname = "forked"\nversion = "1.0.0"\n'
        'source = "git+https://github.com/x/forked#abc"\n'
    )
    (tmp_path / "go.mod").write_text(
        "module demo\n\ngo 1.24\n\nrequire github.com/gravitl/netmaker v1.5.0\n\nrequire (\n"
        "\tgithub.com/kyverno/kyverno v1.17.1 // indirect\n"
        "\tgolang.org/x/net v0.0.0-20250204093451-1f4db20199b8\n)\n"
    )
    (tmp_path / "composer.lock").write_text(
        json.dumps(
            {
                "packages": [{"name": "pimcore/pimcore", "version": "v12.3.9"}],
                "packages-dev": [{"name": "nukeviet/nukeviet", "version": "4.5.07"}],
            }
        )
    )
    assert rl.locked(tmp_path) == [
        ("Go", "github.com/gravitl/netmaker", "1.5.0"),
        ("Go", "github.com/kyverno/kyverno", "1.17.1"),
        ("Packagist", "nukeviet/nukeviet", "4.5.07"),
        ("Packagist", "pimcore/pimcore", "12.3.9"),
        ("crates.io", "ammonia", "4.1.1"),
    ]


def test_packagist_metadata_is_unminified() -> None:
    entries = [
        {"version": "2026.1.6", "time": "2026-06-25", "source": {"reference": "aaa"}},
        {"version": "2026.1.5", "source": {"reference": "bbb"}},
        {"version": "12.3.9", "time": "__unset"},
    ]
    out = rl._unminify(entries)
    assert out[1]["time"] == "2026-06-25" and out[1]["source"] == {"reference": "bbb"}
    assert "time" not in out[2] and out[2]["source"] == {"reference": "bbb"}


@pytest.mark.parametrize(
    ("ecosystem", "package", "repo", "same"),
    [
        ("Go", "github.com/kyverno/kyverno", "kyverno/kyverno", True),
        ("Go", "github.com/coder/coder/v2", "coder/coder", True),
        ("Go", "google.golang.org/grpc", "grpc/grpc-go", True),
        ("Go", "gogs.io/gogs", "gogs/gogs", True),
        ("Go", "github.com/CosmWasm/wasmvm", "CosmWasm/cosmwasm", False),
        ("Go", "cosmossdk.io/x/tx", "cosmos/cosmos-sdk", False),
        ("Packagist", "symfony/yaml", "symfony/symfony", True),
        ("Packagist", "manogi/nova-tiptap", "marshmallow-packages/nova-tiptap", True),
        ("Packagist", "drupal/core", "acme/other", False),
    ],
)
def test_a_fix_in_another_repository_is_not_compared(ecosystem, package, repo, same) -> None:
    owner, name = repo.split("/")
    assert rl.same_project(ecosystem, package, Commit(owner, name, SHA)) is same


# ------------------------------------------------------------------- checking


def test_a_locked_crate_without_the_fix_is_reported(tmp_path: Path) -> None:
    json_answers, bytes_answers = crates_answers("41.0.3", "41.0.4", NEW)
    src = Fake([WASMTIME], {SHA: DIFF}, json_answers, bytes_answers).sources(tmp_path)
    found = rl.collect(write_cargo_lock(tmp_path, "41.0.3"), src=src)
    assert [(m.package, m.version, m.removed, m.added) for m in found] == [
        ("wasmtime", "41.0.3", (3, 3), (0, 4))
    ]
    assert found[0].lockfile == "Cargo.lock"
    assert found[0].files == ["crates/wasmtime/src/fields.rs"]
    assert "names 40.0.4 as patched; 41.0.3 came out on 2026-02-04" in found[0].range
    data = found[0].to_dict()
    assert data["advisory_published"] == "2026-02-24T00:00:00Z"
    assert data["advisory_modified"] == "2026-03-02T00:00:00Z"
    # No release list in this fake: the newest release, which the control read, is named.
    assert data["upgrade_to"] == "41.0.4"
    assert found[0].line().endswith("41.0.4 has the fix.")


def test_the_first_stable_release_with_the_fix_is_named(tmp_path: Path) -> None:
    """katello's main-line fix first shipped in 4.21.0.rc1: suggest a stable release."""
    json_answers, bytes_answers = crates_answers("41.0.3", "43.0.0", NEW)
    json_answers["https://crates.io/api/v1/crates/wasmtime"]["versions"] = [
        {"num": v, "yanked": v == "41.0.6"}
        for v in [
            "40.0.0",
            "41.0.3",
            "41.0.4",
            "41.0.5-rc.1",
            "41.0.5",
            "41.0.6",
            "42.0.0",
            "43.0.0",
        ]
    ]
    crates = "https://static.crates.io/crates/wasmtime/wasmtime-"
    for version, text in [("41.0.5-rc.1", NEW), ("41.0.5", NEW), ("41.0.6", NEW), ("42.0.0", NEW)]:
        bytes_answers[f"{crates}{version}.crate"] = crate({"src/fields.rs": text})
    # 41.0.4 is not downloadable: it counts as lacking the fix, so nothing older is named.
    src = Fake([WASMTIME], {SHA: DIFF}, json_answers, bytes_answers).sources(tmp_path)
    found = rl.collect(write_cargo_lock(tmp_path, "41.0.3"), src=src)
    assert [m.upgrade_to for m in found] == ["41.0.5"]


def test_a_release_that_lacks_the_fix_is_never_named(tmp_path: Path) -> None:
    json_answers, bytes_answers = crates_answers("41.0.3", "43.0.0", NEW)
    json_answers["https://crates.io/api/v1/crates/wasmtime"]["versions"] = [
        {"num": v} for v in ["41.0.3", "41.0.4", "42.0.0", "43.0.0"]
    ]
    crates = "https://static.crates.io/crates/wasmtime/wasmtime-"
    bytes_answers[f"{crates}41.0.4.crate"] = crate({"src/fields.rs": OLD})
    bytes_answers[f"{crates}42.0.0.crate"] = crate({"src/fields.rs": OLD})
    src = Fake([WASMTIME], {SHA: DIFF}, json_answers, bytes_answers).sources(tmp_path)
    found = rl.collect(write_cargo_lock(tmp_path, "41.0.3"), src=src)
    assert [m.upgrade_to for m in found] == ["43.0.0"]


def test_no_report_without_a_control_release_that_has_the_fix(tmp_path: Path) -> None:
    """If the newest release lacks the commit's lines too, they tell nothing apart."""
    json_answers, bytes_answers = crates_answers("41.0.3", "41.0.4", OLD)
    src = Fake([WASMTIME], {SHA: DIFF}, json_answers, bytes_answers).sources(tmp_path)
    assert rl.collect(write_cargo_lock(tmp_path, "41.0.3"), src=src) == []


def test_a_merge_commit_is_not_compared(tmp_path: Path) -> None:
    """Symfony's GHSA-2v3c-qxhr-7vpv links three merges; their diff is a whole branch."""
    json_answers, bytes_answers = crates_answers("41.0.3", "41.0.4", NEW)
    fake = Fake([WASMTIME], {SHA: DIFF}, json_answers, bytes_answers, merges=frozenset({SHA}))
    assert rl.collect(write_cargo_lock(tmp_path, "41.0.3"), src=fake.sources(tmp_path)) == []


def test_a_release_with_the_fix_is_not_reported(tmp_path: Path) -> None:
    json_answers, bytes_answers = crates_answers("41.0.3", "42.0.0", NEW)
    bytes_answers["https://static.crates.io/crates/wasmtime/wasmtime-41.0.3.crate"] = crate(
        {"src/fields.rs": NEW}
    )
    src = Fake([WASMTIME], {SHA: DIFF}, json_answers, bytes_answers).sources(tmp_path)
    assert rl.collect(write_cargo_lock(tmp_path, "41.0.3"), src=src) == []


def test_a_crate_without_vcs_info_is_not_guessed(tmp_path: Path) -> None:
    """Without path_in_vcs, a workspace's src/lib.rs could be another crate's."""
    json_answers, bytes_answers = crates_answers("41.0.3", "41.0.4", NEW)
    bytes_answers["https://static.crates.io/crates/wasmtime/wasmtime-41.0.3.crate"] = crate(
        {"src/fields.rs": OLD}, path_in_vcs=None
    )
    src = Fake([WASMTIME], {SHA: DIFF}, json_answers, bytes_answers).sources(tmp_path)
    assert rl.collect(write_cargo_lock(tmp_path, "41.0.3"), src=src) == []


def test_a_go_module_is_read_at_its_tag(tmp_path: Path) -> None:
    """kyverno GHSA-f9g8-6ppc-pqq4: says fixed in 1.17.0, the fix is in 1.17.2."""
    record = advisory(
        "Go",
        "github.com/kyverno/kyverno",
        [{"introduced": "0"}, {"fixed": "1.17.0"}],
        sha=OTHER,
        repo="kyverno/kyverno",
    )
    record["published"] = "2026-04-16T00:00:00Z"
    diff = DIFF.replace("crates/wasmtime/src/fields.rs", "pkg/engine/apicall/executor.go")
    raw = "https://raw.githubusercontent.com/kyverno/kyverno"
    fake = Fake(
        [record],
        {OTHER: diff},
        {
            "https://proxy.golang.org/github.com/kyverno/kyverno/@v/v1.17.1.info": {
                "Time": "2026-02-19T00:00:00Z"
            },
            "https://proxy.golang.org/github.com/kyverno/kyverno/@latest": {"Version": "v1.20.0"},
        },
        {
            f"{raw}/v1.17.1/pkg/engine/apicall/executor.go": OLD.encode(),
            f"{raw}/v1.20.0/pkg/engine/apicall/executor.go": NEW.encode(),
        },
    )
    (tmp_path / "go.mod").write_text("module demo\n\nrequire github.com/kyverno/kyverno v1.17.1\n")
    found = rl.collect(tmp_path, src=fake.sources(tmp_path))
    assert [(m.package, m.version) for m in found] == [("github.com/kyverno/kyverno", "1.17.1")]
    assert found[0].files == ["pkg/engine/apicall/executor.go"]


def test_a_composer_package_is_read_at_its_recorded_commit(tmp_path: Path) -> None:
    """nukeviet GHSA-64rr-pp78-62ww: ends at 4.4.01, its text says fixed in 4.5.08."""
    record = advisory(
        "Packagist",
        "nukeviet/nukeviet",
        [{"introduced": "0"}, {"last_affected": "4.4.01"}],
        sha=OTHER,
        repo="nukeviet/nukeviet",
    )
    diff = DIFF.replace("crates/wasmtime/src/fields.rs", "includes/core/Request.php")
    raw = "https://raw.githubusercontent.com/nukeviet/nukeviet"
    fake = Fake(
        [record],
        {OTHER: diff},
        {
            "https://repo.packagist.org/p2/nukeviet/nukeviet.json": {
                "packages": {
                    "nukeviet/nukeviet": [
                        {
                            "version": "4.5.08",
                            "time": "2026-05-07",
                            "source": {"reference": "c" * 40},
                        },
                        {
                            "version": "4.5.07",
                            "time": "2025-10-19",
                            "source": {"reference": "d" * 40},
                        },
                    ]
                }
            }
        },
        {
            f"{raw}/{'d' * 40}/includes/core/Request.php": OLD.encode(),
            f"{raw}/{'c' * 40}/includes/core/Request.php": NEW.encode(),
        },
    )
    (tmp_path / "composer.lock").write_text(
        json.dumps({"packages": [{"name": "nukeviet/nukeviet", "version": "4.5.07"}]})
    )
    found = rl.collect(tmp_path, src=fake.sources(tmp_path))
    assert [(m.version, m.range) for m in found] == [
        ("4.5.07", "affected up to 4.4.01, no patched release named")
    ]


# ------------------------------------------------------------------- the CLI


def test_cli_range_check_reads_lockfiles_without_python(tmp_path, capsys, monkeypatch) -> None:
    from unittest.mock import patch

    from depquiet.cli import main
    from depquiet.config import Config
    from depquiet.models import ScanResult
    from depquiet.rangecheck import Missed

    write_cargo_lock(tmp_path, "41.0.3")
    missed = Missed(
        advisory="GHSA-243v-98vx-264h",
        package="wasmtime",
        version="41.0.3",
        summary="",
        severity="moderate",
        range="the advisory names 40.0.4 as patched",
        commit="c",
        files=["crates/wasmtime/src/fields.rs"],
        removed=(3, 3),
        added=(0, 4),
    )
    monkeypatch.setattr("depquiet.cli._offline_blocks_fix_evidence", lambda merged: False)
    result = ScanResult(
        project_path=str(tmp_path), package_manager="cargo", total_dependencies=1, results=[]
    )
    with (
        patch("depquiet.cli.scan", return_value=result),
        patch("depquiet.cli.load_config", return_value=Config()),
        patch("depquiet.cli.load_policy", return_value=None),
        patch("depquiet.cli.load_ignore", return_value=None),
        patch("depquiet.cli.collect_lock_range_check", return_value=[missed]) as locks,
        patch("depquiet.cli.collect_range_check") as python,
    ):
        main(
            [
                "--path",
                str(tmp_path),
                "--offline",
                "--range-check",
                "--sarif",
                str(tmp_path / "out.sarif"),
            ]
        )
    out = capsys.readouterr().out
    assert "🔴 wasmtime 41.0.3: GHSA-243v-98vx-264h" in out
    locks.assert_called_once()
    python.assert_not_called()
    sarif = json.loads((tmp_path / "out.sarif").read_text(encoding="utf-8"))
    assert [r["ruleId"] for r in sarif["runs"][0]["results"]] == ["GHSA-243v-98vx-264h"]


def test_the_job_summary_shows_range_check_findings(tmp_path: Path) -> None:
    from depquiet.models import ScanResult
    from depquiet.rangecheck import Missed
    from depquiet.summary import write_summary

    result = ScanResult(
        project_path=str(tmp_path), package_manager="cargo", total_dependencies=1, results=[]
    )
    missed = Missed(
        advisory="GHSA-243v-98vx-264h",
        package="wasmtime",
        version="41.0.3",
        summary="",
        severity="moderate",
        range="the advisory names 40.0.4 as patched | 41 left out",
        commit="https://github.com/bytecodealliance/wasmtime/commit/301dc71",
        files=["crates/wasmtime/src/fields.rs"],
        removed=(7, 8),
        added=(3, 110),
        lockfile="Cargo.lock",
        upgrade_to="41.0.4",
    )
    out = tmp_path / "summary.md"
    write_summary(result, out, [missed])
    text = out.read_text(encoding="utf-8")
    assert "### 🔍 Range check: 1 release(s) scanners report clean" in text
    assert "| wasmtime | 41.0.3 | [GHSA-243v-98vx-264h]" in text
    assert "7 of 8 removed, 3 of 110 added | 41.0.4 |" in text
    assert "patched \\| 41 left out" in text  # a pipe cannot break the table
    write_summary(result, out, [])
    assert "No installed or locked release outside" in out.read_text(encoding="utf-8")
    write_summary(result, out)
    assert "Range check" not in out.read_text(encoding="utf-8")


def test_merge_check_asks_github_then_git_with_the_real_path(monkeypatch) -> None:
    """A fixed Linux PATH found no git on Windows, and every commit was then skipped."""
    commit = Commit("symfony", "symfony", "116287c3b5bc057e7a0420d2e52d384e14ea9417")
    monkeypatch.setattr(rl, "_get_json", lambda url: {"parents": [{"sha": "a"}, {"sha": "b"}]})
    assert rl._is_merge(commit) is True
    monkeypatch.setattr(rl, "_get_json", lambda url: {"parents": [{"sha": "a"}]})
    assert rl._is_merge(commit) is False

    seen: list[dict[str, str]] = []

    def run(args, **kwargs):  # type: ignore[no-untyped-def]
        seen.append(kwargs["env"])
        out = "tree t\nparent a\nparent b\n" if "cat-file" in args else ""
        return rl.subprocess.CompletedProcess(args, 0, stdout=out, stderr="")

    monkeypatch.setattr(rl, "_get_json", lambda url: None)  # API rate limit reached
    monkeypatch.setattr(rl.subprocess, "run", run)
    monkeypatch.setenv("PATH", r"C:\Program Files\Git\cmd")
    assert rl._is_merge(commit) is True
    assert all(env["PATH"] == r"C:\Program Files\Git\cmd" for env in seen)


# ------------------------------------------------------------------- Ruby


def test_gemfile_lock_gives_gem_server_gems_without_platforms(tmp_path: Path) -> None:
    (tmp_path / "Gemfile.lock").write_text(
        "GIT\n  remote: https://github.com/acme/forked.git\n  specs:\n    forked (0.3.0)\n\n"
        "GEM\n  remote: https://rubygems.org/\n  specs:\n"
        "    katello (4.20.0)\n      rails (~> 7.0)\n"
        "    nokogiri (1.16.2-x86_64-linux)\n    rails (7.1.3.rc1)\n\n"
        "PLATFORMS\n  x86_64-linux\n"
    )
    assert rl.locked(tmp_path) == [
        ("RubyGems", "katello", "4.20.0"),
        ("RubyGems", "nokogiri", "1.16.2"),
        ("RubyGems", "rails", "7.1.3.rc1"),
    ]
    assert rl.vkey("7.1.3.rc1") < rl.vkey("7.1.3")  # type: ignore[operator]


def test_a_gem_is_read_at_its_tag_with_or_without_v(tmp_path: Path) -> None:
    """katello GHSA-fwj4-6wgp-mpxm: one range, before 4.19.1 (a backport); 4.20.0
    came out before the fix and lacks it."""
    record = advisory(
        "RubyGems",
        "katello",
        [{"introduced": "0"}, {"fixed": "4.19.1"}],
        sha=OTHER,
        repo="Katello/katello",
    )
    record["published"] = "2026-03-17T00:00:00Z"
    path = "app/controllers/katello/api/v2/host_bootc_images_controller.rb"
    diff = DIFF.replace("crates/wasmtime/src/fields.rs", path)
    raw = "https://raw.githubusercontent.com/Katello/katello"
    fake = Fake(
        [record],
        {OTHER: diff},
        {
            "https://rubygems.org/api/v1/versions/katello.json": [
                {"number": "5.1.0.rc1", "prerelease": True, "created_at": "2026-11-20T00:00:00Z"},
                {"number": "5.0.1", "prerelease": False, "created_at": "2026-10-05T00:00:00Z"},
                {"number": "4.20.0", "prerelease": False, "created_at": "2026-03-11T00:00:00Z"},
            ]
        },
        {  # Katello tags releases without a "v"
            f"{raw}/4.20.0/{path}": OLD.encode(),
            f"{raw}/5.0.1/{path}": NEW.encode(),
        },
    )
    (tmp_path / "Gemfile.lock").write_text(
        "GEM\n  remote: https://rubygems.org/\n  specs:\n    katello (4.20.0)\n"
    )
    found = rl.collect(tmp_path, src=fake.sources(tmp_path))
    assert [(m.package, m.version, m.files) for m in found] == [("katello", "4.20.0", [path])]
    assert "4.20.0 came out on 2026-03-11" in found[0].range


# ------------------------------------------------------------------- SARIF


def test_range_check_findings_become_code_scanning_alerts(tmp_path: Path) -> None:
    """Every scanner reports these releases clean; without SARIF, code scanning never shows them."""
    from depquiet.models import ScanResult
    from depquiet.rangecheck import Missed
    from depquiet.sarif import to_sarif

    (tmp_path / "uv.lock").write_text("")
    lock = Missed(
        advisory="GHSA-f9g8-6ppc-pqq4",
        package="github.com/kyverno/kyverno",
        version="1.17.1",
        summary="ServiceAccount token leaked",
        severity="high",
        range="the advisory names 1.17.0 as patched",
        commit="c",
        files=["pkg/x.go"],
        removed=(3, 3),
        added=(0, 6),
        lockfile="go.mod",
    )
    python = Missed(
        advisory="GHSA-x9r9-c232-4q39",
        package="transformers",
        version="5.12.0",
        summary="",
        severity="moderate",
        range="affected up to 5.8.1",
        commit="c",
        files=["transformers/generation/utils.py"],
        removed=(6, 6),
        added=(1, 10),
    )
    result = ScanResult(
        project_path=str(tmp_path), package_manager="uv", total_dependencies=2, results=[]
    )
    run = to_sarif(result, [lock, python])["runs"][0]
    by_rule = {r["ruleId"]: r for r in run["results"]}
    assert set(by_rule) == {"GHSA-f9g8-6ppc-pqq4", "GHSA-x9r9-c232-4q39"}
    kyverno = by_rule["GHSA-f9g8-6ppc-pqq4"]
    assert kyverno["level"] == "error"
    uri = kyverno["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    assert uri.endswith("go.mod")
    assert kyverno["properties"]["range_check"] is True
    assert "Scanners report this release clean." in kyverno["message"]["text"]
    transformers = by_rule["GHSA-x9r9-c232-4q39"]
    assert transformers["level"] == "warning"
    loc = transformers["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    assert loc.endswith("uv.lock")
    assert [r["id"] for r in run["tool"]["driver"]["rules"]] == [
        "GHSA-f9g8-6ppc-pqq4",
        "GHSA-x9r9-c232-4q39",
    ]


def test_a_github_record_another_record_covers_is_reported_naming_it(tmp_path: Path) -> None:
    """December 5, 2026: RUSTSEC-2026-0021 covers wasmtime 41.0.3, GHSA-243v-98vx-264h
    does not. cargo-audit reports it; Dependabot, which reads GitHub's record, does not."""
    rustsec = {
        **advisory("crates.io", "wasmtime", [{"introduced": "37.0.0"}, {"fixed": "41.0.4"}]),
        "id": "RUSTSEC-2026-0001",
        "aliases": ["GHSA-243v-98vx-264h"],
    }
    json_answers, bytes_answers = crates_answers("41.0.3", "41.0.4", NEW)
    src = Fake([WASMTIME, rustsec], {SHA: DIFF}, json_answers, bytes_answers).sources(tmp_path)
    found = rl.collect(write_cargo_lock(tmp_path, "41.0.3"), src=src)
    assert [(m.advisory, m.covered_by) for m in found] == [
        ("GHSA-243v-98vx-264h", ["RUSTSEC-2026-0001"])
    ]
    assert (
        found[0]
        .line()
        .endswith(
            "RUSTSEC-2026-0001 does cover it: tools that read only GitHub's advisories "
            "(Dependabot) miss it."
        )
    )


def npm_tarball(files: dict[str, str]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        for name, text in files.items():
            data = text.encode()
            info = tarfile.TarInfo(f"package/{name}")
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def npm_answers(texts: dict[str, str], latest: str, directory: str) -> tuple[dict, dict]:
    """The registry document and tarballs of an npm package published from a folder of a
    monorepo (``repository.directory``), as @angular/core is from packages/core."""
    repo = {"type": "git", "url": "git+https://github.com/bytecodealliance/wasmtime.git"}
    tarball = "https://registry.npmjs.org/wasi-fields/-/wasi-fields-{}.tgz"
    doc = {
        "name": "wasi-fields",
        "repository": repo,
        "dist-tags": {"latest": latest},
        "time": {v: "2026-02-04T00:00:00.000Z" for v in texts},
        "versions": {
            v: {
                "dist": {"tarball": tarball.format(v)},
                "repository": {**repo, "directory": directory},
            }
            for v in texts
        },
    }
    return (
        {"https://registry.npmjs.org/wasi-fields": doc},
        {tarball.format(v): npm_tarball({"src/fields.rs": t}) for v, t in texts.items()},
    )


def write_package_lock(path: Path, version: str) -> Path:
    lock = {
        "name": "app",
        "lockfileVersion": 3,
        "packages": {
            "": {"name": "app"},
            "node_modules/wasi-fields": {
                "version": version,
                "resolved": f"https://registry.npmjs.org/wasi-fields/-/wasi-fields-{version}.tgz",
            },
            "node_modules/local-thing": {"resolved": "packages/local", "link": True},
        },
    }
    (path / "package-lock.json").write_text(json.dumps(lock), encoding="utf-8")
    return path


def test_a_missed_npm_release_is_read_from_its_registry_tarball(tmp_path: Path) -> None:
    record = advisory("npm", "wasi-fields", [{"introduced": "0"}, {"last_affected": "1.2.0"}])
    json_answers, bytes_answers = npm_answers(
        {"1.2.0": OLD, "1.3.0": OLD, "1.4.0": NEW, "1.5.0": NEW}, "1.5.0", "crates/wasmtime"
    )
    src = Fake([record], {SHA: DIFF}, json_answers, bytes_answers).sources(tmp_path)
    found = rl.collect(write_package_lock(tmp_path, "1.3.0"), src=src)
    assert [(m.package, m.version, m.upgrade_to, m.lockfile) for m in found] == [
        ("wasi-fields", "1.3.0", "1.4.0", "package-lock.json")
    ]


def test_an_npm_package_whose_tarball_ships_built_code_is_not_reported(tmp_path: Path) -> None:
    """@angular/core publishes compiled bundles, not packages/core/src: no files to compare,
    so nothing is said either way."""
    record = advisory("npm", "wasi-fields", [{"introduced": "0"}, {"last_affected": "1.2.0"}])
    json_answers, bytes_answers = npm_answers({"1.3.0": OLD, "1.5.0": NEW}, "1.5.0", "other")
    src = Fake([record], {SHA: DIFF}, json_answers, bytes_answers).sources(tmp_path)
    assert rl.collect(write_package_lock(tmp_path, "1.3.0"), src=src) == []


def test_an_npm_fix_from_another_repository_is_not_compared(tmp_path: Path) -> None:
    record = advisory(
        "npm", "wasi-fields", [{"introduced": "0"}, {"last_affected": "1.2.0"}], repo="a/b"
    )
    json_answers, bytes_answers = npm_answers(
        {"1.3.0": OLD, "1.5.0": NEW}, "1.5.0", "crates/wasmtime"
    )
    src = Fake([record], {SHA: DIFF}, json_answers, bytes_answers).sources(tmp_path)
    assert rl.collect(write_package_lock(tmp_path, "1.3.0"), src=src) == []
