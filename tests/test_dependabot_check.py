"""--dependabot-check: what Dependabot is already doing about the fixable alerts."""

from datetime import UTC, datetime
from pathlib import Path

import pytest

from depquiet import dependabot_check as dc
from depquiet.fixevidence import HTTP_STATUS

NOW = datetime(2026, 12, 11, tzinfo=UTC)

WEEKLY_UV = """version: 2
updates:
  - package-ecosystem: uv  # Python
    directory: /
    schedule:
      interval: weekly
      day: monday
  - package-ecosystem: npm
    directory: /docs
    schedule:
      interval: daily
"""


def _project(tmp_path: Path, config: str | None = WEEKLY_UV) -> Path:
    if config is not None:
        (tmp_path / ".github").mkdir()
        (tmp_path / ".github" / "dependabot.yml").write_text(config)
    return tmp_path


def _api(items):
    seen = []

    def fetch(url, headers):
        seen.append((url, headers))
        return {"items": items}

    return fetch, seen


@pytest.fixture(autouse=True)
def _repo(monkeypatch):
    monkeypatch.setenv("GITHUB_REPOSITORY", "acme/app")


def test_config_reads_each_ecosystem_and_its_interval(tmp_path):
    assert dc.config(_project(tmp_path)) == {"uv": "weekly", "npm": "daily"}
    assert dc.config(tmp_path / "none") == {}


def test_stalled_like_pr_agent(tmp_path):
    # Weekly grouped updates, merged until Nov 9, nothing since, while filelock has a fix.
    items = [
        {
            "number": 4832,
            "state": "closed",
            "created_at": "2026-11-09T07:00:00Z",
            "title": "chore(deps): bump the python-minor-and-patch group",
            "body": "urllib3",
        }
    ]
    fetch, seen = _api(items)
    status = dc.check(_project(tmp_path), "uv", ["filelock"], fetch=fetch, token="t", now=NOW)
    assert status.configured == {"uv": "weekly"}  # npm is not this project's
    assert status.uncovered == ["filelock"] and status.covered == {}
    assert status.last_pr == "2026-11-09" and status.stalled
    assert all("author:app/dependabot" in url for url, _ in seen)
    assert {url.split("head:")[1].split("&")[0] for url, _ in seen} == {
        "dependabot/pip",
        "dependabot/uv",
    }
    assert seen[0][1]["Authorization"] == "Bearer t"
    assert "looks stalled" in "\n".join(status.lines())


@pytest.mark.parametrize(("opened", "paused"), [("2026-05-01", True), ("2026-10-01", False)])
def test_an_old_open_pull_request_points_at_githubs_90_day_pause(tmp_path, opened, paused):
    # Stalled since May. An open pull request older than 90 days explains it; a newer one does not.
    items = [
        {"number": 7, "state": "open", "created_at": f"{opened}T00:00:00Z", "title": "bump x"},
        {"number": 5, "state": "closed", "created_at": "2026-04-01T00:00:00Z", "title": "bump y"},
    ]
    fetch, _ = _api(items)
    status = dc.check(_project(tmp_path), "uv", ["filelock"], fetch=fetch, token="", now=NOW)
    assert status.stalled and status.oldest_open == opened
    assert status.paused is paused and status.to_dict()["likely_paused"] is paused
    assert ("90 days" in "\n".join(status.lines())) is paused


def test_open_pull_request_covers_its_package_only(tmp_path):
    items = [
        {
            "number": 2685,
            "state": "open",
            "created_at": "2026-12-06T00:00:00Z",
            "title": "fix(deps): bump filelock from 4.2.4 to 4.3.0",
            "body": "",
        },
        {
            "number": 2100,
            "state": "closed",
            "created_at": "2026-10-01T00:00:00Z",
            "title": "bump tornado from 6.5 to 6.6",
            "body": "",
        },
    ]
    fetch, _ = _api(items)
    status = dc.check(
        _project(tmp_path), "uv", ["filelock", "tornado", "file"], fetch=fetch, token="", now=NOW
    )
    assert status.covered == {"filelock": [2685]}
    # A closed pull request covers nothing; "file" is not "filelock".
    assert status.uncovered == ["file", "tornado"]
    assert not status.stalled  # its newest pull request is five days old


def test_names_match_across_separators(tmp_path):
    items = [
        {
            "number": 7,
            "state": "open",
            "created_at": "2026-12-10",
            "title": "Bump python_dotenv from 1.0 to 1.2",
            "body": None,
        }
    ]
    fetch, _ = _api(items)
    status = dc.check(_project(tmp_path), "uv", ["python-dotenv"], fetch=fetch, token="", now=NOW)
    assert status.covered == {"python-dotenv": [7]}


def test_not_configured_is_said_and_never_called_stalled(tmp_path):
    fetch, _ = _api([])
    status = dc.check(_project(tmp_path, None), "uv", ["filelock"], fetch=fetch, token="", now=NOW)
    assert status.configured == {} and not status.stalled
    text = "\n".join(status.lines())
    assert "No Dependabot version updates" in text and "cannot see" in text


def test_configured_but_never_opened_a_pull_request_is_stalled(tmp_path):
    fetch, _ = _api([])
    status = dc.check(_project(tmp_path), "uv", ["filelock"], fetch=fetch, token="", now=NOW)
    assert status.last_pr == "" and status.stalled


def test_nothing_fixable_is_never_stalled(tmp_path):
    fetch, _ = _api(
        [{"number": 1, "state": "closed", "created_at": "2025-01-01", "title": "x", "body": ""}]
    )
    assert not dc.check(_project(tmp_path), "uv", [], fetch=fetch, token="", now=NOW).stalled


def test_api_refusal_is_reported_not_guessed(tmp_path):
    status = dc.check(
        _project(tmp_path),
        "uv",
        ["filelock"],
        fetch=lambda url, headers: {HTTP_STATUS: 403},
        token="",
        now=NOW,
    )
    assert status.problem == "GitHub answered 403" and not status.stalled
    assert status.uncovered == ["filelock"]
    assert "Could not read" in "\n".join(status.lines())


def test_repository_from_the_git_remote(tmp_path, monkeypatch):
    import subprocess

    monkeypatch.delenv("GITHUB_REPOSITORY")
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    subprocess.run(
        ["git", "-C", str(tmp_path), "remote", "add", "origin", "git@github.com:acme/app.git"],
        check=True,
    )
    assert dc.repository(tmp_path) == "acme/app"


def test_a_uv_project_scanned_by_pip_audit_still_matches_the_uv_ecosystem(tmp_path):
    # PR-Agent: pip-audit read its uv.lock, so the scan says "pip"; Dependabot is set for uv.
    fetch, _ = _api([])
    status = dc.check(_project(tmp_path), "pip", ["filelock"], fetch=fetch, token="", now=NOW)
    assert status.configured == {"uv": "weekly"}


def test_newest_python_pull_request_decides_not_actions_or_docs(tmp_path):
    # PR-Agent: Dependabot still opens Actions and docs (npm) pull requests every week; only
    # the uv ones stopped. Each ecosystem is asked for by its branch, dependabot/<eco>/.
    def fetch(url, headers):
        if "head:dependabot/uv" in url:
            return {
                "items": [
                    {
                        "number": 4832,
                        "state": "closed",
                        "title": "group",
                        "body": "",
                        "created_at": "2026-11-09T00:00:00Z",
                    }
                ]
            }
        return {"items": []}

    status = dc.check(_project(tmp_path), "uv", ["filelock"], fetch=fetch, token="", now=NOW)
    assert status.last_pr == "2026-11-09" and status.stalled


def test_the_job_summary_gets_a_dependabot_section(tmp_path):
    from depquiet.models import ScanResult
    from depquiet.summary import write_summary

    out = tmp_path / "summary.md"
    lines = ["Dependabot:", "   No open Dependabot pull request: filelock."]
    write_summary(ScanResult(".", "uv", 0, []), out, None, lines)
    text = out.read_text(encoding="utf-8")
    assert "### 🤖 Dependabot" in text and "- No open Dependabot pull request: filelock." in text


WEEKLY_PIP = WEEKLY_UV.replace("package-ecosystem: uv", 'package-ecosystem: "pip"')
GROUPED_PIP = WEEKLY_PIP.replace(
    "      day: monday\n",
    '      day: monday\n    groups:\n      python-deps:\n        patterns: ["*"]\n',
    1,
)


@pytest.mark.parametrize(
    ("config", "lockfile", "flagged"),
    [
        (GROUPED_PIP, "uv.lock", True),
        # Ungrouped "pip" updates do change uv.lock (superdesigndev/treg, microsoft/magentic-ui).
        (WEEKLY_PIP, "uv.lock", False),
        (WEEKLY_UV, "uv.lock", False),
        (GROUPED_PIP + WEEKLY_UV.split("updates:\n", 1)[1], "uv.lock", False),
        (GROUPED_PIP, "poetry.lock", False),
    ],
)
def test_grouped_pip_updates_skip_a_uv_lock(tmp_path, config, lockfile, flagged):
    # Real cases (December 2026): with "pip" and groups, EverOS's and an Azure-Samples
    # accelerator's grouped pull requests edited pyproject.toml only and left uv.lock as it
    # was; after EverOS switched to "uv" its grouped pull requests changed uv.lock. Without
    # groups, "pip" pull requests do change uv.lock, so those are not flagged.
    project = _project(tmp_path, config)
    (project / lockfile).write_text("")
    fetch, _ = _api([])
    status = dc.check(project, "uv", ["pyjwt"], fetch=fetch, token="", now=NOW)
    assert status.uv_lock_uncovered is flagged
    # Never also called "stalled": the grouped "pip" block already explains the silence.
    assert status.stalled is not flagged
    assert status.to_dict()["uv_lock_not_covered"] is flagged
    assert any('package-ecosystem "uv"' in line for line in status.lines()) is flagged


def test_security_updates_only_blocks_are_not_version_updates(tmp_path):
    # dbt-databricks (December 2026): "Python dependencies - security updates only", with
    # open-pull-requests-limit: 0. Neither stalled nor an uncovered uv.lock.
    config = GROUPED_PIP.replace(
        "interval: weekly", "interval: weekly\n    open-pull-requests-limit: 0", 1
    )
    project = _project(tmp_path, config)
    (project / "uv.lock").write_text("")
    assert "pip" not in dc.config(project)
    fetch, _ = _api([])
    status = dc.check(project, "uv", ["pyjwt"], fetch=fetch, token="", now=NOW)
    assert (status.configured, status.stalled, status.uv_lock_uncovered) == ({}, False, False)


def test_grouped_reads_the_groups_key_per_block(tmp_path):
    config = (
        GROUPED_PIP
        + """  - package-ecosystem: github-actions
    directory: /
    schedule:
      interval: weekly
"""
    )
    project = _project(tmp_path, config)
    assert dc.grouped(project) == {"pip"}
