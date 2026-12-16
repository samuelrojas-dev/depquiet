"""depquiet org: what scanners miss across an organization's repositories."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any
from unittest.mock import patch

import pytest

from depquiet import orgscan
from depquiet.cli import main
from depquiet.fixevidence import HTTP_STATUS

NOW = datetime(2026, 12, 12, tzinfo=UTC)

UV_LOCK_AFFECTED = """version = 1
revision = 3

[[package]]
name = "app"
version = "0.1.0"
source = { virtual = "." }

[[package]]
name = "transformers"
version = "5.14.1"
source = { registry = "https://pypi.org/simple" }
"""
UV_LOCK_FIXED = UV_LOCK_AFFECTED.replace('"5.14.1"', '"5.17.0"')
PIP_ONLY = """version: 2
updates:
  - package-ecosystem: "pip"
    directory: "/"
    schedule:
      interval: weekly
"""
PIP_GROUPED = (
    PIP_ONLY
    + """    groups:
      python-deps:
        patterns: ["*"]
"""
)


def _repo(name: str, pushed: str = "2026-12-01T00:00:00Z", **extra: Any) -> dict[str, Any]:
    return {"full_name": name, "pushed_at": pushed, "fork": False, "archived": False, **extra}


def _files(table: dict[str, dict[str, str | None]]):
    """fetch_text over {repo: {path: text}}; a missing path is a 404 ("")."""

    def fetch_text(url: str) -> str | None:
        for repo, files in table.items():
            prefix = f"https://raw.githubusercontent.com/{repo}/HEAD/"
            if url.startswith(prefix):
                return files.get(url[len(prefix) :], "")
        return ""

    return fetch_text


class TestListing:
    def test_active_non_fork_non_archived_only(self) -> None:
        answer = [
            _repo("acme/app"),
            _repo("acme/fork", fork=True),
            _repo("acme/old", archived=True),
            _repo("acme/stale", pushed="2025-01-01T00:00:00Z"),
        ]
        repos = orgscan.list_repositories(
            "acme", days=90, fetch=lambda url, h: answer, token="", now=NOW
        )
        assert repos == ["acme/app"]

    def test_a_user_is_listed_when_the_owner_is_not_an_organization(self) -> None:
        urls: list[str] = []

        def fetch(url: str, headers: dict[str, str]) -> Any:
            urls.append(url)
            return {HTTP_STATUS: 404} if "/orgs/" in url else [_repo("someone/tool")]

        assert orgscan.list_repositories("someone", days=90, fetch=fetch, token="", now=NOW) == [
            "someone/tool"
        ]
        assert "/users/someone/repos" in urls[-1]

    def test_falls_back_to_search_when_listing_is_refused(self) -> None:
        def fetch(url: str, headers: dict[str, str]) -> Any:
            if "/search/" in url:
                return {"items": [_repo("acme/app")]}
            return {HTTP_STATUS: 403}

        assert orgscan.list_repositories("acme", days=90, fetch=fetch, token="", now=NOW) == [
            "acme/app"
        ]

    def test_an_unreachable_api_is_an_error_not_an_empty_org(self) -> None:
        with pytest.raises(orgscan.OrgScanError, match="unreachable"):
            orgscan.list_repositories("acme", days=90, fetch=lambda u, h: None, token="", now=NOW)


class TestRepository:
    def test_a_release_the_advisory_leaves_out_is_reported(self) -> None:
        fetch_text = _files({"acme/app": {"uv.lock": UV_LOCK_AFFECTED}})
        result = orgscan.check_repository("acme/app", fetch_text=fetch_text)
        assert result.lockfiles == ["uv.lock"]
        assert [(c.package, c.version, c.upgrade_to) for c in result.corrections] == [
            ("transformers", "5.14.1", "5.17.0")
        ]
        assert not result.problem

    def test_the_fixed_release_is_clean(self) -> None:
        fetch_text = _files({"acme/app": {"uv.lock": UV_LOCK_FIXED}})
        assert orgscan.check_repository("acme/app", fetch_text=fetch_text).corrections == []

    @pytest.mark.parametrize(
        ("files", "uncovered"),
        [
            ({"uv.lock": UV_LOCK_FIXED, ".github/dependabot.yml": PIP_GROUPED}, True),
            # Ungrouped "pip" updates do change uv.lock: not flagged.
            ({"uv.lock": UV_LOCK_FIXED, ".github/dependabot.yml": PIP_ONLY}, False),
            (
                {
                    "uv.lock": UV_LOCK_FIXED,
                    ".github/dependabot.yml": PIP_GROUPED.replace('"pip"', '"uv"'),
                },
                False,
            ),
            ({"requirements.txt": "django==5.2.9\n", ".github/dependabot.yml": PIP_ONLY}, False),
        ],
    )
    def test_uv_lock_left_to_grouped_pip_updates(
        self, files: dict[str, str], uncovered: bool
    ) -> None:
        result = orgscan.check_repository("acme/app", fetch_text=_files({"acme/app": files}))
        assert result.uv_lock_uncovered is uncovered

    def test_a_file_that_cannot_be_fetched_is_reported_not_clean(self) -> None:
        result = orgscan.check_repository(
            "acme/app", fetch_text=_files({"acme/app": {"uv.lock": None}})
        )
        assert result.unreadable == ["uv.lock: could not fetch it"]
        assert result.corrections == []

    def test_a_broken_lockfile_does_not_hide_the_others(self) -> None:
        # aws-lambda-web-adapter (December 2026): a package-lock.json with a missing comma.
        files = {"package-lock.json": '{"a": 1 "b": 2}', "uv.lock": UV_LOCK_AFFECTED}
        result = orgscan.check_repository("acme/app", fetch_text=_files({"acme/app": files}))
        assert result.lockfiles == ["uv.lock"]
        assert [c.package for c in result.corrections] == ["transformers"]
        assert len(result.unreadable) == 1
        assert result.unreadable[0].startswith("package-lock.json: ")
        text = "\n".join(orgscan.report_lines("acme", [result], 90))
        assert "Lockfiles that could not be read (1):" in text

    def test_a_symlinked_root_lockfile_is_read_where_it_points(self) -> None:
        # canonical/k8s-operator: uv.lock -> charms/worker/k8s/uv.lock
        files = {
            "uv.lock": "charms/worker/k8s/uv.lock",
            "charms/worker/k8s/uv.lock": UV_LOCK_AFFECTED,
        }
        result = orgscan.check_repository("acme/app", fetch_text=_files({"acme/app": files}))
        assert [c.version for c in result.corrections] == ["5.14.1"]
        assert result.unreadable == []

    @pytest.mark.parametrize(
        ("name", "text", "target"),
        [
            ("ts/pnpm-lock.yaml", "../pnpm-lock.yaml", "pnpm-lock.yaml"),
            ("uv.lock", "charms/worker/k8s/uv.lock", "charms/worker/k8s/uv.lock"),
            ("uv.lock", "../../uv.lock", None),
            ("uv.lock", UV_LOCK_AFFECTED, None),
        ],
    )
    def test_symlink_targets(self, name: str, text: str, target: str | None) -> None:
        assert orgscan._symlink_target(name, text) == target


def test_report_names_findings_and_what_was_not_checked() -> None:
    affected = orgscan.check_repository(
        "acme/app", fetch_text=_files({"acme/app": {"uv.lock": UV_LOCK_AFFECTED}})
    )
    uncovered = orgscan.RepoResult("acme/lib", lockfiles=["uv.lock"], uv_lock_uncovered=True)
    failed = orgscan.RepoResult("acme/broken", problem="could not fetch uv.lock")
    text = "\n".join(orgscan.report_lines("acme", [affected, uncovered, failed], 90))
    assert "acme/app: transformers 5.14.1 (GHSA-x9r9-c232-4q39" in text
    assert "Upgrade to 5.17.0." in text
    assert "  acme/lib" in text
    assert "acme/broken (could not fetch uv.lock)" in text


def test_cli_json_and_fail_on_findings(capsys: pytest.CaptureFixture[str]) -> None:
    results = [
        orgscan.check_repository(
            "acme/app", fetch_text=_files({"acme/app": {"uv.lock": UV_LOCK_AFFECTED}})
        )
    ]
    with patch("depquiet.orgscan.scan", return_value=results):
        assert main(["org", "acme", "--json"]) == 0
        report = json.loads(capsys.readouterr().out)
        assert report["repositories"][0]["corrections"][0]["package"] == "transformers"
        assert main(["org", "acme", "--fail-on-findings"]) == 1


def test_cli_listing_failure_exits_2(capsys: pytest.CaptureFixture[str]) -> None:
    with patch("depquiet.orgscan.scan", side_effect=orgscan.OrgScanError("GitHub answered 403")):
        assert main(["org", "acme"]) == 2
    assert "GitHub answered 403" in capsys.readouterr().err


class TestDeep:
    def test_lockfiles_in_subfolders_but_not_fixtures_or_vendored(self) -> None:
        paths = [
            "README.md",
            "uv.lock",
            "services/api/uv.lock",
            "web/package-lock.json",
            "tests/fixtures/uv.lock",
            "frontend/node_modules/x/package-lock.json",
            "third_party/lib/Cargo.lock",
            "docs/requirements.txt",
        ]
        assert orgscan.lockfile_paths(paths) == [
            "uv.lock",
            "docs/requirements.txt",
            "web/package-lock.json",
            "services/api/uv.lock",
        ]

    def test_a_finding_in_a_subfolder_names_its_lockfile(self) -> None:
        fetch_text = _files({"acme/mono": {"services/api/uv.lock": UV_LOCK_AFFECTED}})
        result = orgscan.check_repository(
            "acme/mono",
            fetch_text=fetch_text,
            deep=True,
            read_tree=lambda repo: {"services/api/uv.lock": UV_LOCK_AFFECTED},
        )
        assert result.lockfiles == ["services/api/uv.lock"]
        assert result.correction_paths == ["services/api/uv.lock"]
        text = "\n".join(orgscan.report_lines("acme", [result], 90, deep=True))
        assert "acme/mono (services/api/uv.lock): transformers 5.14.1" in text
        assert "Every lockfile outside test fixtures" in text

    def test_requirement_variants_but_not_development_files(self) -> None:
        paths = [
            "requirements/base.txt",
            "requirements/test.txt",
            "requirements-prod.txt",
            "requirements-dev.txt",
            "api/requirements_gpu.txt",
            "docs/notes.txt",
            "tests/requirements-ci.txt",
            "uv.lock",
            "web/deep/package-lock.json",
        ]
        # Lockfiles come first, so the cap never drops one for a requirement variant.
        assert orgscan.lockfile_paths(paths) == [
            "uv.lock",
            "web/deep/package-lock.json",
            "requirements-prod.txt",
            "api/requirements_gpu.txt",
            "requirements/base.txt",
        ]

    def test_a_finding_in_a_requirement_variant_names_its_file(self) -> None:
        files = {"requirements/base.txt": "transformers==5.14.1\nrequests>=2\n"}
        result = orgscan.check_repository(
            "acme/app", fetch_text=_files({}), deep=True, read_tree=lambda repo: files
        )
        assert result.lockfiles == ["requirements/base.txt"]
        assert result.correction_paths == ["requirements/base.txt"]
        assert [c.package for c in result.corrections] == ["transformers"]

    def test_a_repository_that_cannot_be_listed_is_not_checked(self) -> None:
        result = orgscan.check_repository(
            "acme/app", fetch_text=_files({}), deep=True, read_tree=lambda repo: None
        )
        assert result.problem == "could not read its files"


def test_paths_with_spaces_are_quoted() -> None:
    url = orgscan._raw_url("acme/app", "1. Fabric/Fabric App/package-lock.json")
    assert url.endswith("/acme/app/HEAD/1.%20Fabric/Fabric%20App/package-lock.json")


def test_one_failing_repository_does_not_stop_the_scan() -> None:
    def check(repo: str, **kwargs: Any) -> orgscan.RepoResult:
        if repo == "acme/bad":
            raise ValueError("boom")
        return orgscan.RepoResult(repo, lockfiles=["uv.lock"])

    with (
        patch("depquiet.orgscan.list_repositories", return_value=["acme/bad", "acme/good"]),
        patch("depquiet.orgscan.check_repository", side_effect=check),
    ):
        results = orgscan.scan("acme")
    assert [(r.repository, r.problem) for r in results] == [
        ("acme/bad", "failed: ValueError: boom"),
        ("acme/good", ""),
    ]


def test_a_rate_limited_file_is_fetched_again() -> None:
    import io
    import urllib.error

    calls: list[float] = []
    answers = [
        urllib.error.HTTPError("u", 429, "x", {"Retry-After": "3"}, io.BytesIO()),  # type: ignore[arg-type]
        io.BytesIO(b"lock contents"),
    ]

    def urlopen(request: Any, timeout: int) -> Any:
        answer = answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer

    with patch("depquiet.orgscan.urllib.request.urlopen", side_effect=urlopen):
        assert orgscan._raw_text("https://raw/x", sleep=calls.append) == "lock contents"
    assert calls == [3.0]


def test_an_empty_repository_has_no_files_not_a_failure(tmp_path) -> None:  # type: ignore[no-untyped-def]
    import subprocess

    def run(args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        code = 1 if "rev-parse" in args else 0  # cloned, but no commit
        return subprocess.CompletedProcess(args, code, "", "")

    with patch("depquiet.orgscan.subprocess.run", side_effect=run):
        assert orgscan._git_lockfiles("acme/empty") == {}


def test_deep_reads_lockfiles_from_the_clone_and_skips_symlinks() -> None:
    import subprocess

    tree = (
        "100644 blob aaa\tuv.lock\n"
        "120000 blob bbb\tts/uv.lock\n"
        "100644 blob ccc\ttests/fixtures/uv.lock\n"
        "100644 blob ddd\t.github/dependabot.yml\n"
    )
    blobs = {"aaa": UV_LOCK_AFFECTED.encode(), "ddd": PIP_ONLY.encode()}
    asked: list[str] = []

    def run(args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[Any]:
        if "ls-tree" in args:
            return subprocess.CompletedProcess(args, 0, tree, "")
        if "cat-file" in args:
            asked.extend(kwargs["input"].decode().split())
            body = b"".join(
                f"{oid} blob {len(blobs[oid])}\n".encode() + blobs[oid] + b"\n" for oid in asked
            )
            return subprocess.CompletedProcess(args, 0, body, b"")
        return subprocess.CompletedProcess(args, 0, "", "")

    with patch("depquiet.orgscan.subprocess.run", side_effect=run):
        files = orgscan._git_lockfiles("acme/app")
    assert asked == ["aaa", "ddd"]
    assert files == {"uv.lock": UV_LOCK_AFFECTED, ".github/dependabot.yml": PIP_ONLY}
    result = orgscan.check_repository("acme/app", deep=True, read_tree=lambda repo: files)
    assert [c.version for c in result.corrections] == ["5.14.1"]
    # PIP_ONLY has no groups, and ungrouped "pip" updates do change uv.lock.
    assert result.uv_lock_uncovered is False


@pytest.mark.parametrize("prefetch_fails", [False, True])
def test_deep_fetches_the_lockfiles_in_one_request_first(prefetch_fails: bool) -> None:
    import subprocess

    tree = "100644 blob aaa\tuv.lock\n100644 blob bbb\tweb/package-lock.json\n"
    blobs = {"aaa": UV_LOCK_AFFECTED.encode(), "bbb": b'{"packages": {}}'}
    calls: list[list[str]] = []

    def run(args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[Any]:
        calls.append(args)
        if "ls-tree" in args:
            return subprocess.CompletedProcess(args, 0, tree, "")
        if "fetch" in args:
            return subprocess.CompletedProcess(args, 128 if prefetch_fails else 0, "", "")
        if "cat-file" in args:
            asked = kwargs["input"].decode().split()
            body = b"".join(
                f"{oid} blob {len(blobs[oid])}\n".encode() + blobs[oid] + b"\n" for oid in asked
            )
            return subprocess.CompletedProcess(args, 0, body, b"")
        return subprocess.CompletedProcess(args, 0, "", "")

    with patch("depquiet.orgscan.subprocess.run", side_effect=run):
        files = orgscan._git_lockfiles("acme/app")
    fetches = [c for c in calls if "fetch" in c]
    assert len(fetches) == 1 and fetches[0][-2:] == ["aaa", "bbb"]
    assert calls.index(fetches[0]) < next(i for i, c in enumerate(calls) if "cat-file" in c)
    assert set(files) == {"uv.lock", "web/package-lock.json"}


def test_a_correction_with_no_fixed_release_names_no_upgrade() -> None:
    from depquiet.corrections import check

    found = check([("github.com/charmbracelet/wish", "v1.4.8", "Go")])
    assert [c.id for c in found] == ["GHSA-xjvp-7243-rg9h"]
    result = orgscan.RepoResult(
        "acme/ssh", lockfiles=["go.sum"], corrections=found, correction_paths=["go.sum"]
    )
    text = "\n".join(orgscan.report_lines("acme", [result], 90))
    assert "github.com/charmbracelet/wish 1.4.8 (GHSA-xjvp-7243-rg9h, CRITICAL)" in text
    assert "Upgrade to" not in text
