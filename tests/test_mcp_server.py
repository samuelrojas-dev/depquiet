"""depquiet as an MCP server: two read-only tools over the CLI's JSON.

The tool functions are plain Python and run without the MCP SDK; the server
itself is built only when ``mcp`` is installed (``depquiet[mcp]``).
"""

from __future__ import annotations

import io
import json
from pathlib import Path

import pytest

import depquiet.fixplan as fp
from depquiet import cli, mcp_server
from depquiet.mcp_server import plan_fixes, triage_alerts

AUDIT = {
    "dependencies": [
        {
            "name": "requests",
            "version": "2.31.0",
            "vulns": [{"id": "PYSEC-2026-1", "fix_versions": ["2.32.0"], "aliases": []}],
        }
    ]
}


def _project(tmp_path: Path) -> Path:
    (tmp_path / "requirements.txt").write_text("requests==2.31.0\n", encoding="utf-8")
    return tmp_path


def _stdin(monkeypatch, audit: dict = AUDIT, offline: bool = True) -> None:
    """Feed the scan a pip-audit report instead of running pip-audit."""
    real_main = cli.main
    extra = ["--offline"] if offline else []

    def main(argv):
        monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(audit)))
        return real_main(["--stdin", "--scanner", "pip", *extra, *argv])

    monkeypatch.setattr(cli, "main", main)


def test_triage_returns_trimmed_alerts(tmp_path, monkeypatch) -> None:
    _stdin(monkeypatch)
    out = triage_alerts(str(_project(tmp_path)))
    assert out["ok"] and out["total"] == 1 and out["counts"] == {"action": 1}
    [alert] = out["alerts"]
    assert alert["package"] == "requests" and alert["fix_version"] == "2.32.0"
    assert "decision_trace" not in alert and "evidence" not in alert
    assert "plan_fixes" in out["next"]


def test_malware_comes_before_any_fix(tmp_path, monkeypatch) -> None:
    vuln = {"id": "MAL-2026-22228", "fix_versions": [], "aliases": [], "description": ""}
    package = {"name": "pymilvus", "version": "3.0.6", "vulns": [vuln]}
    _stdin(monkeypatch, {"dependencies": [package]})
    out = triage_alerts(str(_project(tmp_path)))
    assert (out["counts"], out["alerts"][0]["malware"]) == ({"action": 1}, True)
    assert "treat every computer and CI job that installed it as compromised" in out["next"]
    assert "plan_fixes" not in out["next"]


def test_a_missing_folder_is_an_error(tmp_path) -> None:
    out = triage_alerts(str(tmp_path / "nope"))
    assert out == {
        "ok": False,
        "error": f"No such folder: {tmp_path / 'nope'}. Pass the absolute path of the project.",
    }


def test_plan_returns_the_plan_and_never_applies(tmp_path, monkeypatch) -> None:
    # --fix-plan needs the network, so not --offline; no alerts, so no lookups.
    _stdin(monkeypatch, {"dependencies": []}, offline=False)
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "x"\nversion = "1"\ndependencies = ["requests"]\n', encoding="utf-8"
    )
    (tmp_path / "uv.lock").write_text("version = 1\n", encoding="utf-8")
    plan = fp.FixPlan(
        "none",
        items=[fp.PlanItem("requests", "2.32.0", why="needs a newer Python")],
        note="n",
        python_floor=fp.PythonFloor("3.10", unblocked=["requests"], alerts=1),
    )
    seen: dict = {}
    monkeypatch.setattr(cli, "check_fixes", lambda *a, **k: ({}, ""))
    monkeypatch.setattr(cli, "build_fix_plan", lambda *a, **k: seen.update(k) or plan)
    before = (tmp_path / "pyproject.toml").read_text(encoding="utf-8")
    out = plan_fixes(str(tmp_path))
    assert out["ok"] and out["applied"] is False
    assert out["plan"]["status"] == "none" and out["diff"] is None
    assert "raise_python_floor=true" in out["hint"]
    assert seen["raise_python_floor"] is False and seen["include_filtered"] is False
    assert seen["test_command"] is None
    plan_fixes(str(tmp_path), raise_python_floor=True, include_filtered=True)
    assert seen["raise_python_floor"] is True and seen["include_filtered"] is True
    plan_fixes(str(tmp_path), test_command="pytest -x -q")
    assert seen["test_command"] == "pytest -x -q"
    assert (tmp_path / "pyproject.toml").read_text(encoding="utf-8") == before


def test_other_projects_get_the_plan_s_explanation(tmp_path, monkeypatch) -> None:
    _stdin(monkeypatch, {"dependencies": []}, offline=False)
    out = plan_fixes(str(_project(tmp_path)))
    assert out["ok"] and out["diff"] is None
    assert "uv.lock, a poetry.lock or a package-lock.json" in out["plan"]["note"]


def test_the_tools_never_write_to_stdout(tmp_path, monkeypatch, capsys) -> None:
    """On stdio, stdout is the MCP protocol channel."""
    _stdin(monkeypatch)
    triage_alerts(str(_project(tmp_path)))
    assert capsys.readouterr().out == ""


def test_server_needs_the_sdk_and_says_how_to_get_it(monkeypatch) -> None:
    def no_sdk():
        raise ImportError("no mcp")

    monkeypatch.setattr(mcp_server, "build_server", no_sdk)
    with pytest.raises(SystemExit, match=r"depquiet\[mcp\]"):
        mcp_server.main()


def test_server_registers_both_tools() -> None:
    tools = _listed_tools()
    assert set(tools) == {"triage_alerts", "plan_fixes"}
    assert tools["triage_alerts"].annotations.read_only_hint is True
    # Resolving can run build code: a client must not treat plan_fixes as read-only.
    plan = tools["plan_fixes"].annotations
    assert plan.read_only_hint is False and plan.destructive_hint is False


def test_agents_are_told_planning_runs_build_code() -> None:
    """End-to-end review (2026-11-27): the CLI said "trusted code only", the MCP tool did not."""
    pytest.importorskip("pydantic")  # mcp_tools needs it; it comes with depquiet[mcp]
    from depquiet.mcp_tools import PLAN_DESCRIPTION

    assert "use it only on code the user trusts" in PLAN_DESCRIPTION
    assert "only on code the user trusts" in mcp_server._INSTRUCTIONS


def _listed_tools() -> dict:
    pytest.importorskip("mcp")
    import asyncio

    server = mcp_server.build_server()
    return {t.name: t for t in asyncio.run(server.list_tools())}


def test_every_parameter_and_result_field_is_described() -> None:
    """Agents read these schemas to pick arguments and parse results (Glama's TDQS too)."""
    for tool in _listed_tools().values():
        params = tool.input_schema["properties"]
        assert params and all(p.get("description") for p in params.values()), tool.name
        out = tool.output_schema
        assert out and "ok" in out["required"] and out["properties"]["ok"].get("description")
        assert "Read-only" in tool.description and "network" in tool.description


def test_the_server_returns_results_that_match_the_output_schema(tmp_path, monkeypatch) -> None:
    pytest.importorskip("mcp")
    import asyncio

    _stdin(monkeypatch)
    server = mcp_server.build_server()
    result = asyncio.run(server.call_tool("triage_alerts", {"path": str(_project(tmp_path))}))
    structured = result.structured_content
    assert structured["ok"] and structured["alerts"][0]["package"] == "requests"
    missing = asyncio.run(server.call_tool("plan_fixes", {"path": str(tmp_path / "nope")}))
    structured = missing.structured_content
    assert structured["ok"] is False and "No such folder" in structured["error"]
