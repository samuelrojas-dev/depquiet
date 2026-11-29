"""--test: run the project's own command against the plan, leave out the fix that breaks it.

Real case (mitmproxy, 2026-11-28): the plan moved urwid from 3.0.3 to 4.0.7, uv
locked it, and CI failed mypy with 63 errors in the console. Keeping urwid at
3.0.3 made mypy pass; the other eight fixes were fine.
"""

from __future__ import annotations

import io
import json
from pathlib import Path

import pytest

import depquiet.cli as cli
import depquiet.fixplan as fp
from depquiet.fixcheck import FixCheck
from depquiet.fixplan import build_fix_plan
from depquiet.models import ScanResult, Severity, TriageResult, Verdict, Vulnerability
from depquiet.plantest import Run, bisect_fixes, duration

# ---------------------------------------------------------------- the search


def runner(breaks: set[int], *, before: bool = True, flaky: bool = False, unlockable=()):
    """A fake test run: fails when the subset holds a breaking fix."""
    calls: list[list[int]] = []

    def run(subset: list[int]) -> Run | None:
        calls.append(list(subset))
        if not subset:
            return Run(before, "" if before else "FAILED test_app.py::test_start")
        if set(subset) & set(unlockable):
            return None
        if flaky and len(calls) == 2:
            return Run(False, "1 failed")
        bad = set(subset) & breaks
        return Run(not bad, f"Found errors with fix {sorted(bad)}" if bad else "ok")

    return run, calls


def test_a_plan_that_passes_costs_two_runs() -> None:
    run, calls = runner(set())
    outcome = bisect_fixes(list(range(8)), run)
    assert outcome.result == "passed" and outcome.kept == list(range(8))
    assert calls == [[], list(range(8))]


def test_the_breaking_fix_is_found_and_the_rest_kept() -> None:
    run, calls = runner({5})
    outcome = bisect_fixes(list(range(8)), run)
    assert outcome.result == "excluded"
    assert [fix for fix, _ in outcome.breaking] == [5]
    assert outcome.kept == [0, 1, 2, 3, 4, 6, 7]
    assert "Found errors with fix [5]" in outcome.breaking[0][1].output
    assert calls[-1] == [0, 1, 2, 3, 4, 6, 7]  # the rest, run once more
    assert outcome.runs == len(calls) <= 8


def test_two_breaking_fixes_are_both_found() -> None:
    run, _ = runner({2, 6})
    outcome = bisect_fixes(list(range(8)), run)
    assert outcome.result == "excluded"
    assert [fix for fix, _ in outcome.breaking] == [2, 6]
    assert outcome.kept == [0, 1, 3, 4, 5, 7]


def test_when_every_fix_breaks_nothing_is_kept() -> None:
    run, _ = runner({0})
    outcome = bisect_fixes([0], run)
    assert outcome.result == "excluded" and outcome.kept == []


def test_a_command_that_fails_without_the_plan_judges_nothing() -> None:
    run, calls = runner({1}, before=False)
    outcome = bisect_fixes([0, 1, 2], run)
    assert outcome.result == "failed-before" and calls == [[]]
    assert outcome.before is not None and "FAILED" in outcome.before.output


def test_a_failure_that_does_not_come_back_blames_nobody() -> None:
    run, calls = runner(set(), flaky=True)
    outcome = bisect_fixes([0, 1, 2], run)
    assert outcome.result == "flaky" and outcome.breaking == []
    assert len(calls) == 3


def test_a_subset_that_cannot_be_locked_stops_the_search() -> None:
    run, _ = runner({3}, unlockable={1})
    outcome = bisect_fixes([0, 1, 2, 3], run)
    # The full plan holds 1 too: it cannot be set up, so nothing is blamed.
    assert outcome.result == "unresolved" and outcome.breaking == []


def test_the_search_has_a_budget() -> None:
    run, calls = runner({7})
    outcome = bisect_fixes(list(range(64)), run, max_runs=5)
    assert outcome.result == "unresolved" and "within 5 runs" in outcome.detail
    assert len(calls) == 5


@pytest.mark.parametrize(("seconds", "text"), [(48.2, "48s"), (185, "3m 05s")])
def test_duration(seconds, text) -> None:
    assert duration(seconds) == text


# ------------------------------------------------------------- in the plan

VERSIONS = {"idna": ("3.6", "3.15"), "pygments": ("2.19.2", "2.20.0"), "urwid": ("3.0.3", "4.0.7")}


def _lock(versions: dict[str, str]) -> str:
    text = 'version = 1\nrequires-python = ">=3.12"\n\n'
    text += '[[package]]\nname = "demo"\nversion = "0.1.0"\nsource = { virtual = "." }\n\n'
    for name, version in sorted(versions.items()):
        text += f'[[package]]\nname = "{name}"\nversion = "{version}"\n\n'
    return text


def _project(tmp_path: Path) -> Path:
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "demo"\nversion = "0.1.0"\nrequires-python = ">=3.12"\n'
        'dependencies = ["idna", "pygments", "urwid"]\n',
        encoding="utf-8",
    )
    (tmp_path / "uv.lock").write_text(
        _lock({n: old for n, (old, _) in VERSIONS.items()}), encoding="utf-8"
    )
    return tmp_path


def _result() -> ScanResult:
    found = [
        TriageResult(
            Vulnerability(f"CVE-{n}", n, old, Severity.HIGH, fix_version=new), Verdict.ACTION
        )
        for n, (old, new) in VERSIONS.items()
    ]
    return ScanResult(".", "pip", 3, found)


def _checks() -> dict[str, FixCheck]:
    return {n: FixCheck("resolves", n, new) for n, (_, new) in VERSIONS.items()}


MYPY_FAILS = (
    "mitmproxy/tools/console/flowlist.py:90: error: Cannot instantiate abstract class\n"
    "Found 63 errors in 15 files (checked 289 source files)"
)


@pytest.fixture
def uv(monkeypatch):
    """Fake uv: writes the lock the specs ask for. Fake tests: mypy fails on urwid 4."""
    tests: list[str] = []

    def lock(root: Path, executable: str, specs: list[str], timeout: int):
        wanted = dict(s.split("==") for s in specs if "==" in s)
        versions = {n: wanted.get(n, old) for n, (old, _) in VERSIONS.items()}
        (root / "uv.lock").write_text(_lock(versions), encoding="utf-8")
        return 0, "", "".join(f"Updated {n} v0 -> v{v}\n" for n, v in wanted.items())

    def run_tests(root: Path, executable: str, command: str, timeout: int) -> Run:
        text = (root / "uv.lock").read_text(encoding="utf-8")
        tests.append(text)
        broken = 'name = "urwid"\nversion = "4.0.7"' in text
        return Run(not broken, MYPY_FAILS if broken else "Success: no issues found", 1.0)

    monkeypatch.setattr(fp.shutil, "which", lambda name: "/usr/bin/uv")
    monkeypatch.setattr(fp, "_run_lock", lock)
    monkeypatch.setattr(fp, "_write_lock", lock)
    monkeypatch.setattr(fp, "_run_tests", run_tests)
    return tests


def test_the_fix_that_breaks_mypy_is_left_out(tmp_path, uv) -> None:
    project = _project(tmp_path)
    plan = build_fix_plan(_result(), project, _checks(), test_command="mypy")
    assert [i.package for i in plan.included] == ["idna", "pygments"]
    urwid = plan.left_out[0]
    assert urwid.package == "urwid"
    assert urwid.why == (
        "urwid 4.0.7 breaks your own command: `mypy` fails with it "
        "(mitmproxy/tools/console/flowlist.py:90: error: Cannot instantiate abstract class). "
        "Left out; the other fixes pass it."
    )
    assert "Cannot instantiate abstract class" in urwid.test_failure
    assert plan.status == "partial"
    assert plan.command == "uv lock --upgrade-package idna==3.15 --upgrade-package pygments==2.20.0"
    assert plan.tested is not None and plan.tested.result == "excluded"
    assert plan.tested.breaking == ["urwid 4.0.7"]
    assert plan.note == "Verified with uv's resolver and your own command (`mypy`)."
    data = plan.to_dict()
    assert data["tested"]["result"] == "excluded" and data["tested"]["breaking"] == ["urwid 4.0.7"]
    assert "Found 63 errors" in data["left_out"][0]["test_failure"]
    out = io.StringIO()
    fp.print_fix_plan(plan, out)
    text = out.getvalue()
    assert "🧪 Tested: `mypy` fails with urwid 4.0.7, so the plan leaves it out; it passes" in text
    assert "✗ urwid → 4.0.7: urwid 4.0.7 breaks your own command" in text
    assert (
        "Verified with uv's resolver: 2 of 3 fixes resolve together and pass your command." in text
    )
    # The project itself is never touched.
    assert '"urwid"\nversion = "3.0.3"' in (project / "uv.lock").read_text(encoding="utf-8")


def test_every_run_starts_from_the_project_lock(tmp_path, uv) -> None:
    build_fix_plan(_result(), _project(tmp_path), _checks(), test_command="mypy")
    assert 'name = "idna"\nversion = "3.6"' in uv[0]  # the first run: no plan at all
    assert 'name = "urwid"\nversion = "4.0.7"' in uv[1]  # then the whole plan


def test_a_plan_the_command_passes_says_so(tmp_path, uv, monkeypatch) -> None:
    monkeypatch.setattr(fp, "_run_tests", lambda *a: Run(True, "ok", 2.0))
    plan = build_fix_plan(_result(), _project(tmp_path), _checks(), test_command="pytest -x")
    assert plan.status == "verified" and plan.tested is not None
    assert plan.tested.summary().startswith("Tested: `pytest -x` passes with the plan (2 runs,")
    body = fp.fix_plan_markdown(plan, _result())
    assert "🧪 Tested: `pytest -x` passes with the plan" in body


def test_a_command_that_already_fails_changes_nothing(tmp_path, uv, monkeypatch) -> None:
    monkeypatch.setattr(fp, "_run_tests", lambda *a: Run(False, "E   ImportError: no module", 1))
    plan = build_fix_plan(_result(), _project(tmp_path), _checks(), test_command="pytest")
    assert len(plan.included) == 3 and plan.tested is not None
    assert plan.tested.result == "failed-before" and not plan.tested.confirms
    assert "ImportError" in plan.tested.output
    assert plan.note.startswith("Verified with uv's resolver only")
    out = io.StringIO()
    fp.print_fix_plan(plan, out)
    assert "🧪 Not tested: `pytest` already fails without any change" in out.getvalue()
    assert "      | E   ImportError: no module" in out.getvalue()


def test_without_test_no_command_runs(tmp_path, uv, monkeypatch) -> None:
    def boom(*a):
        raise AssertionError("no --test, no run")

    monkeypatch.setattr(fp, "_run_tests", boom)
    plan = build_fix_plan(_result(), _project(tmp_path), _checks())
    assert plan.tested is None and len(plan.included) == 3


def test_the_real_runner_syncs_then_runs(tmp_path, monkeypatch) -> None:
    calls: list[tuple[object, dict]] = []

    class Done:
        def __init__(self, code: int, out: str = "", err: str = "") -> None:
            self.returncode, self.stdout, self.stderr = code, out, err

    def fake(args, **kw):
        calls.append((args, kw))
        return Done(0, "2 passed\n") if kw.get("shell") else Done(0)

    monkeypatch.setattr(fp.subprocess, "run", fake)
    run = fp._run_tests(tmp_path, "/usr/bin/uv", "pytest -q", 60)
    assert run.passed and "2 passed" in run.output
    assert calls[0][0] == ["/usr/bin/uv", "sync", "--frozen"]
    assert calls[1][0] == "pytest -q" and calls[1][1]["shell"] is True
    env = calls[1][1]["env"]
    assert env["VIRTUAL_ENV"] == env["UV_PROJECT_ENVIRONMENT"] == str(tmp_path / ".venv")


def test_a_fix_that_cannot_install_fails_the_run(tmp_path, monkeypatch) -> None:
    class Done:
        returncode, stdout, stderr = 1, "", "error: Failed to build `cryptography==50.0.0`"

    monkeypatch.setattr(fp.subprocess, "run", lambda args, **kw: Done())
    run = fp._run_tests(tmp_path, "/usr/bin/uv", "pytest", 60)
    assert not run.passed and "Failed to build `cryptography==50.0.0`" in run.output


# ------------------------------------------------------------------- the CLI

AUDIT = {
    "dependencies": [
        {
            "name": "urwid",
            "version": "3.0.3",
            "vulns": [{"id": "CVE-2026-103022", "fix_versions": ["4.0.7"], "aliases": []}],
        }
    ]
}


def test_test_needs_a_plan(tmp_path, capsys) -> None:
    assert cli.main(["--path", str(tmp_path), "--offline", "--test", "pytest"]) == 2
    assert "--test needs --fix-plan or --fix" in capsys.readouterr().err


def test_fix_does_not_apply_a_plan_the_command_did_not_confirm(
    tmp_path, monkeypatch, capsys
) -> None:
    project = _project(tmp_path)
    plan = fp.FixPlan(
        "verified",
        items=[fp.PlanItem("urwid", "4.0.7", "3.0.3", included=True)],
        note="Verified with uv's resolver only.",
        tested=fp.PlanTest("pytest", "unresolved", runs=16, seconds=60, detail="budget"),
    )
    seen: dict[str, object] = {}
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(AUDIT)))
    monkeypatch.setattr(cli, "check_fixes", lambda *a, **k: ({}, ""))
    monkeypatch.setattr(cli, "build_fix_plan", lambda *a, **k: seen.update(k) or plan)
    monkeypatch.setattr(cli, "apply_fix_plan", lambda *a: pytest.fail("must not apply"))
    cli.main(["--path", str(project), "--stdin", "--scanner", "pip", "--fix", "--test", "pytest"])
    err = capsys.readouterr().err
    assert seen["test_command"] == "pytest" and seen["test_timeout"] == 1800
    assert "Not applied: your command did not confirm the plan" in err
    assert "Running:" not in err and "Then run:" in err


@pytest.mark.parametrize(
    ("output", "line"),
    [
        (
            "app.py:18: error: Cannot instantiate abstract class\nFound 1 error",
            "app.py:18: error: Cannot instantiate abstract class",
        ),
        (
            "....F\nFAILED tests/test_a.py::test_b - KeyError\n1 failed, 4 passed",
            "FAILED tests/test_a.py::test_b - KeyError",
        ),
        ("all good?\nexit 2", "exit 2"),
        ("", "no output"),
    ],
)
def test_the_line_that_says_what_broke(output, line) -> None:
    assert fp._last_line(output) == line


def test_no_pull_request_description_for_a_plan_that_will_not_be_applied(
    tmp_path, monkeypatch, capsys
) -> None:
    project = _project(tmp_path)
    report = tmp_path / "fix-pr.md"
    plan = fp.FixPlan(
        "verified",
        items=[fp.PlanItem("urwid", "4.0.7", "3.0.3", included=True)],
        note="Verified with uv's resolver only.",
        tested=fp.PlanTest("pytest", "flaky", runs=3, seconds=9),
    )
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(AUDIT)))
    monkeypatch.setattr(cli, "check_fixes", lambda *a, **k: ({}, ""))
    monkeypatch.setattr(cli, "build_fix_plan", lambda *a, **k: plan)
    monkeypatch.setattr(cli, "apply_fix_plan", lambda *a: pytest.fail("must not apply"))
    flags = ["--fix-plan", str(tmp_path / "plan.diff"), "--apply", "--test", "pytest"]
    cli.main(
        [
            "--path",
            str(project),
            "--stdin",
            "--scanner",
            "pip",
            *flags,
            "--fix-plan-report",
            str(report),
        ]
    )
    assert not report.exists()
    assert "🧪 Not conclusive: `pytest` failed with the plan" in capsys.readouterr().err


# -------------------------------------------------- a newer release that passes

NEWEST = {"idna": "3.15", "pygments": "2.20.0", "urwid": "4.2.5"}


@pytest.fixture
def uv_newer(monkeypatch, uv):
    """As ``uv``, but an unpinned --upgrade-package takes the newest release allowed."""

    def lock(root: Path, executable: str, specs: list[str], timeout: int):
        wanted = dict(s.split("==") for s in specs if "==" in s)
        wanted.update({s: NEWEST[s] for s in specs if "==" not in s and s in NEWEST})
        versions = {n: wanted.get(n, old) for n, (old, _) in VERSIONS.items()}
        (root / "uv.lock").write_text(_lock(versions), encoding="utf-8")
        return 0, "", ""

    monkeypatch.setattr(fp, "_run_lock", lock)
    monkeypatch.setattr(fp, "_write_lock", lock)


def test_a_newer_release_that_passes_replaces_the_breaking_fix(tmp_path, uv, uv_newer) -> None:
    """depquiet-green-pr-demo: urwid 4.0.7 broke mypy; 4.1 and later, allowed by urwid<5, pass."""
    plan = build_fix_plan(_result(), _project(tmp_path), _checks(), test_command="mypy")
    urwid = next(i for i in plan.included if i.package == "urwid")
    assert (urwid.version, urwid.tested_from) == ("4.2.5", "4.0.7")
    assert "Cannot instantiate abstract class" in urwid.test_failure
    assert plan.status == "verified" and "urwid==4.2.5" in plan.command
    assert plan.tested is not None and plan.tested.result == "passed"
    assert plan.tested.moved == ["urwid 4.0.7 → 4.2.5"] and plan.tested.breaking == []
    # Runs of the command only: before, plan, plan again, two probes, the rest, 4.2.5.
    assert plan.tested.runs == 7
    assert plan.to_dict()["included"][-1]["tested_from"] == "4.0.7"
    out = io.StringIO()
    fp.print_fix_plan(plan, out)
    assert (
        "(4.0.7, the advisory's fix, breaks your command; 4.2.5, the newest release your "
        "requirements allow, passes it)" in out.getvalue()
    )
    body = fp.fix_plan_markdown(plan, _result())
    assert "depquiet ran `mypy` on a copy with these versions" in body
    assert "let your tests decide" not in body


def test_a_newer_release_with_advisories_is_not_offered(
    tmp_path, uv, uv_newer, monkeypatch
) -> None:
    def advisories(pairs):
        bad = {("urwid", "4.2.5"): [{"id": "X", "fixed_in": ["4.3.0"]}]}
        return {p: bad[p] for p in pairs if p in bad}

    monkeypatch.setattr(fp, "_release_advisories", advisories)
    plan = build_fix_plan(_result(), _project(tmp_path), _checks(), test_command="mypy")
    assert [i.package for i in plan.left_out] == ["urwid"]


def test_when_the_newer_release_breaks_too_the_why_says_so(
    tmp_path, uv, uv_newer, monkeypatch
) -> None:
    def run_tests(root: Path, executable: str, command: str, timeout: int) -> Run:
        text = (root / "uv.lock").read_text(encoding="utf-8")
        broken = 'name = "urwid"\nversion = "4.' in text
        return Run(not broken, MYPY_FAILS if broken else "Success", 1.0)

    monkeypatch.setattr(fp, "_run_tests", run_tests)
    plan = build_fix_plan(_result(), _project(tmp_path), _checks(), test_command="mypy")
    urwid = plan.left_out[0]
    assert urwid.package == "urwid" and urwid.version == "4.0.7"
    assert "4.2.5, the newest release your requirements allow, fails it too. Left out" in urwid.why
    # The whole reason reaches the terminal and the pull request, not cut before "too".
    out = io.StringIO()
    fp.print_fix_plan(plan, out)
    assert "fails it too. Left out; the other fixes pass it." in out.getvalue()
    assert "fails it too. Left out; the other fixes pass it." in fp.fix_plan_markdown(
        plan, _result()
    )
