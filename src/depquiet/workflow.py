"""``depquiet init --github``: the workflow that opens the fix pull request.

Adopting the Action meant copying YAML from the README, choosing inputs, and
finding the one repository setting that lets a workflow open pull requests.
This writes ``.github/workflows/depquiet.yml`` for the project in front of it:
the fix pull request and the dashboard every Monday, and, on a uv project with
pytest or mypy set up, ``fix-pr-test`` with that command, so a fix that breaks
the project stays out of the pull request.
"""

from __future__ import annotations

import re
import tomllib
import zlib
from pathlib import Path
from typing import Any

WORKFLOW = Path(".github") / "workflows" / "depquiet.yml"
LOCKS = ("uv.lock", "poetry.lock", "package-lock.json")


def _requirement_names(pyproject: dict[str, Any]) -> set[str]:
    """Every package the project names: dependencies, extras and dependency groups."""
    project = pyproject.get("project") or {}
    specs: list[str] = list(project.get("dependencies") or [])
    for extra in (project.get("optional-dependencies") or {}).values():
        specs += list(extra or [])
    for group in (pyproject.get("dependency-groups") or {}).values():
        specs += [s for s in group or [] if isinstance(s, str)]
    uv = (pyproject.get("tool") or {}).get("uv") or {}
    specs += list(uv.get("dev-dependencies") or [])
    names = set()
    for spec in specs:
        found = re.match(r"\s*([A-Za-z0-9][A-Za-z0-9._-]*)", str(spec))
        if found:
            names.add(re.sub(r"[-_.]+", "-", found.group(1)).lower())
    return names


def detect_test_command(project: Path) -> str | None:
    """The command ``fix-pr-test`` should run, or None when none is set up.

    Only on uv projects (``--test`` runs on uv), and only for a tool that is
    both a requirement and configured: mypy with its configuration, pytest with
    a test folder or its own configuration. With both, both run, mypy first:
    on mitmproxy, urwid 4 broke mypy (63 errors) and left the tests passing,
    so pytest alone would have let it through. The command runs inside the
    environment depquiet syncs from the planned lock.
    """
    if not (project / "uv.lock").is_file():
        return None
    try:
        pyproject = tomllib.loads((project / "pyproject.toml").read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError):
        return None
    names = _requirement_names(pyproject)
    tool = pyproject.get("tool") or {}
    tests_dir = any(
        (project / folder).is_dir() and any((project / folder).rglob("test_*.py"))
        for folder in ("tests", "test")
    )
    pytest_configured = (
        "pytest" in tool
        or any((project / f).is_file() for f in ("pytest.ini", "conftest.py"))
        or tests_dir
    )
    checks = []
    mypy = tool.get("mypy")
    if "mypy" in names and (isinstance(mypy, dict) or (project / "mypy.ini").is_file()):
        checks.append("mypy" if isinstance(mypy, dict) and mypy.get("files") else "mypy .")
    if "pytest" in names and pytest_configured:
        checks.append("pytest -x -q")
    return " && ".join(checks) or None


def render_workflow(project: Path) -> tuple[str, list[str]]:
    """The workflow file and the notes to print after writing it."""
    lock = next((name for name in LOCKS if (project / name).is_file()), None)
    test = detect_test_command(project)
    # Spread the weekly runs over the hour, the same minute for the same project.
    minute = zlib.crc32(project.resolve().name.encode()) % 60
    notes: list[str] = []
    lines = [
        "# depquiet: one pull request with the security fixes that resolve together,",
        "# and a dashboard issue with what is left and why.",
        "# Docs: https://github.com/samuelrojas-dev/depquiet/blob/main/docs/ci.md",
        "name: depquiet",
        "on:",
        "  schedule:",
        f'    - cron: "{minute} 6 * * 1"   # Mondays',
        "  workflow_dispatch:",
        "permissions:",
        "  contents: write",
        "  pull-requests: write",
        "  issues: write",
        "jobs:",
        "  fix:",
        "    runs-on: ubuntu-latest",
        "    steps:",
        "      - uses: actions/checkout@v4",
        "      - uses: samuelrojas-dev/depquiet@v0",
        "        with:",
    ]
    if lock:
        lines.append('          fix-pr: "true"')
    else:
        notes.append(
            "No uv.lock, poetry.lock or package-lock.json here: the workflow scans and keeps "
            "the dashboard, but opens no fix pull request."
        )
    lines += ['          dashboard: "true"', '          fail-on-action: "false"']
    if test:
        lines.append(f'          fix-pr-test: "{test}"   # a fix that breaks it stays out')
        notes.append(f"fix-pr-test runs `{test}` against the plan before the pull request.")
    elif lock == "uv.lock":
        lines.append('          # fix-pr-test: "pytest -x -q"   # a fix that breaks it stays out')
        notes.append(
            "No pytest or mypy setup found: set fix-pr-test in the workflow to the command "
            "that tests the project, and a fix that breaks it stays out of the pull request."
        )
    return "\n".join(lines) + "\n", notes


def write_workflow(project: Path, *, force: bool = False) -> int:
    """Write the workflow, print what to do next. Returns the exit code."""
    if not project.is_dir():
        print(f"Error: project directory not found: {project}")
        return 2
    dest = project / WORKFLOW
    if dest.exists() and not force:
        print(f"Error: {WORKFLOW} already exists. Use --force to overwrite.")
        return 1
    text, notes = render_workflow(project)
    try:
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(text, encoding="utf-8")
    except OSError as exc:
        print(f"Error: could not write {dest}: {exc}")
        return 1
    print(f"Wrote {WORKFLOW}")
    for note in notes:
        print(f"  {note}")
    print()
    print("Next:")
    print(
        '  1. On GitHub: Settings > Actions > General > Workflow permissions: check "Allow '
        'GitHub Actions to create and approve pull requests".'
    )
    print(f"  2. Commit and push {WORKFLOW}.")
    print("  3. Run it now from Actions > depquiet > Run workflow, or wait for Monday.")
    print(
        "  With the default token, GitHub does not run your CI on the fix pull request; pass "
        "a token in fix-pr-token for that."
    )
    return 0
