"""depquiet init --github writes the workflow that opens the fix pull request."""

from __future__ import annotations

from pathlib import Path

import pytest

from depquiet.cli import main
from depquiet.workflow import WORKFLOW, detect_test_command, render_workflow


def _uv(tmp_path: Path, pyproject: str) -> Path:
    (tmp_path / "pyproject.toml").write_text(pyproject, encoding="utf-8")
    (tmp_path / "uv.lock").write_text("version = 1\n", encoding="utf-8")
    return tmp_path


PYTEST = (
    '[project]\nname = "app"\nversion = "0.1.0"\ndependencies = ["requests"]\n\n'
    '[dependency-groups]\ndev = ["pytest>=8", "mypy"]\n'
)


def test_pytest_with_a_tests_folder_is_the_command(tmp_path) -> None:
    project = _uv(tmp_path, PYTEST)
    (project / "tests").mkdir()
    (project / "tests" / "test_app.py").write_text("def test_ok(): pass\n", encoding="utf-8")
    assert detect_test_command(project) == "pytest -x -q"


def test_with_mypy_set_up_too_both_run_mypy_first(tmp_path) -> None:
    """mitmproxy: urwid 4 broke mypy and left its tests passing."""
    project = _uv(
        tmp_path, PYTEST + '\n[tool.pytest.ini_options]\n\n[tool.mypy]\nfiles = ["src"]\n'
    )
    assert detect_test_command(project) == "mypy && pytest -x -q"


def test_mypy_when_pytest_is_not_set_up(tmp_path) -> None:
    project = _uv(tmp_path, PYTEST + '\n[tool.mypy]\nfiles = ["src"]\n')
    assert detect_test_command(project) == "mypy"
    (project / "pyproject.toml").write_text(PYTEST + "\n[tool.mypy]\nstrict = true\n")
    assert detect_test_command(project) == "mypy ."


def test_a_tool_that_is_not_a_requirement_is_not_guessed(tmp_path) -> None:
    project = _uv(
        tmp_path, '[project]\nname = "app"\nversion = "0.1.0"\n\n[tool.pytest.ini_options]\n'
    )
    assert detect_test_command(project) is None


def test_no_command_outside_uv(tmp_path) -> None:
    (tmp_path / "pyproject.toml").write_text(PYTEST, encoding="utf-8")
    (tmp_path / "poetry.lock").write_text("", encoding="utf-8")
    (tmp_path / "conftest.py").write_text("", encoding="utf-8")
    assert detect_test_command(tmp_path) is None
    text, _ = render_workflow(tmp_path)
    assert 'fix-pr: "true"' in text and "fix-pr-test" not in text


def test_the_workflow_for_a_tested_uv_project(tmp_path) -> None:
    project = _uv(tmp_path, PYTEST + "\n[tool.pytest.ini_options]\n")
    text, notes = render_workflow(project)
    assert 'fix-pr-test: "pytest -x -q"' in text
    assert 'fix-pr: "true"' in text and 'dashboard: "true"' in text
    assert "uses: samuelrojas-dev/depquiet@v0" in text
    assert "fix-pr-test runs `pytest -x -q` against the plan" in notes[0]
    yaml = pytest.importorskip("yaml")
    workflow = yaml.safe_load(text)
    step = workflow["jobs"]["fix"]["steps"][1]
    assert step["with"]["fix-pr-test"] == "pytest -x -q"
    assert workflow["permissions"] == {
        "contents": "write",
        "pull-requests": "write",
        "issues": "write",
    }
    assert workflow[True]["schedule"][0]["cron"].endswith("6 * * 1")  # YAML 1.1 reads on: as True


def test_an_untested_uv_project_gets_the_line_to_fill_in(tmp_path) -> None:
    text, notes = render_workflow(_uv(tmp_path, '[project]\nname = "x"\nversion = "1"\n'))
    assert '# fix-pr-test: "pytest -x -q"' in text
    assert "No pytest or mypy setup found" in notes[0]


def test_a_project_without_a_lock_only_scans(tmp_path) -> None:
    (tmp_path / "requirements.txt").write_text("requests==2.31.0\n", encoding="utf-8")
    text, notes = render_workflow(tmp_path)
    assert "fix-pr:" not in text and 'dashboard: "true"' in text
    assert "opens no fix pull request" in notes[0]


def test_the_command_writes_it_and_says_what_is_next(tmp_path, capsys) -> None:
    project = _uv(tmp_path, PYTEST + "\n[tool.pytest.ini_options]\n")
    assert main(["init", "--github", "--path", str(project)]) == 0
    out = capsys.readouterr().out
    assert (project / WORKFLOW).read_text(encoding="utf-8").startswith("# depquiet:")
    assert "Allow GitHub Actions to create and approve pull requests" in out
    assert main(["init", "--github", "--path", str(project)]) == 1
    assert "already exists. Use --force" in capsys.readouterr().out
    assert main(["init", "--github", "--path", str(project), "--force"]) == 0


def test_the_minute_is_stable_for_a_project(tmp_path) -> None:
    project = _uv(tmp_path, PYTEST)
    assert render_workflow(project)[0] == render_workflow(project)[0]
