"""The fix-evidence benchmark summary: one advisory per package counts once."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "benchmarks" / "fix_evidence" / "summarize.py"
spec = importlib.util.spec_from_file_location("summarize", SCRIPT)
assert spec and spec.loader
summarize = importlib.util.module_from_spec(spec)
spec.loader.exec_module(summarize)


def entry(package: str, cve: str, verdict: str) -> dict:
    return {
        "package": package,
        "cve": cve,
        "version": "1.0",
        "verdict": "action",
        "fix_evidence": {"verdict": verdict, "detail": "", "files": []},
    }


def test_counts_each_advisory_once_and_prints_a_row(tmp_path: Path, capsys) -> None:
    report = {
        "results": [
            entry("urwid", "CVE-1", "not_loaded"),
            entry("urwid", "CVE-1", "not_loaded"),  # the same advisory reported twice
            entry("pyasn1", "CVE-2", "loaded"),
            {"package": "lodash", "cve": "GHSA-x", "verdict": "action"},  # npm: no evidence
        ]
    }
    path = tmp_path / "report.json"
    path.write_text(json.dumps(report))
    out = tmp_path / "summary.json"
    assert summarize.main([str(path), "--project", "demo", "--output", str(out)]) == 0
    assert capsys.readouterr().out.strip() == "| demo | 2 | 0 | 1 | 0 | 1 | 0 | 0 | 0 | 0 | 0 | 0 |"
    data = json.loads(out.read_text())
    assert data["alerts"] == 2 and data["verdicts"]["loaded"] == 1
    assert data["scan"]["results"] == 4
    assert data["rows"][0]["alert_verdict"] == "action"
    log = tmp_path / "results.log"
    summarize.main([str(path), "--project", "demo", "--log", str(log)])
    lines = log.read_text().splitlines()
    assert lines[0].startswith("scan: ")
    assert lines[1].startswith("not_loaded  urwid 1.0 CVE-1 []")
