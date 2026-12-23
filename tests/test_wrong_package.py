"""PyPI records that name the wrong package.

PYSEC-2022-43167 names ``selenium``, but the bug is in Selenium Server, a Java program: pip-audit
reported it for every selenium 3.x.
"""

from __future__ import annotations

import contextlib
import io
import json

import pytest

from depquiet.corrections import load_wrong_packages, normalize, wrong_package
from depquiet.engine import scan
from depquiet.models import FilterReason, Verdict
from depquiet.rangecheck_locks import covered


@pytest.mark.parametrize(
    ("ids", "name", "version", "row"),
    [
        (["PYSEC-2022-43167"], "selenium", "3.141.0", "PYSEC-2022-43167"),
        (["GHSA-x", "cve-2022-28108"], "Selenium", "3.141.0", "PYSEC-2022-43167"),
        (["CVE-2023-25693"], "apache_airflow", "2.10.5", "PYSEC-2023-314"),
        # apache-airflow 1.10 shipped the Sqoop hook itself.
        (["CVE-2023-25693"], "apache-airflow", "1.10.15", None),
        # The right package keeps its alert.
        (["CVE-2021-42343"], "distributed", "2021.9.1", None),
        # Another advisory for the same package keeps its alert.
        (["PYSEC-2023-206"], "selenium", "3.141.0", None),
        (["PYSEC-2022-43167"], "selenium", "", None),
        (["PYSEC-2022-43167"], "selenium", "unknown", None),
    ],
)
def test_only_the_wrong_package_and_its_versions_match(ids, name, version, row):
    found = wrong_package(ids, name, version)
    assert (found and found["id"]) == row


def test_every_row_is_complete():
    rows = load_wrong_packages()
    assert len({(r["id"], r["package"]["name"]) for r in rows}) == len(rows) == 14
    for row in rows:
        assert row["id"].startswith("PYSEC-")
        assert row["package"]["name"] == normalize("PyPI", row["package"]["name"])
        assert all(row[k] for k in ("aliases", "about", "right_package", "absent"))
        # A package on PyPI is its own control: the pattern must find the code there.
        assert ("(PyPI)" in row["right_package"]) == bool(row.get("control"))
        assert not covered([row], "99999")


def pip_audit(version: str) -> dict[str, object]:
    vulns = [
        {"id": i, "aliases": [c], "fix_versions": [f], "description": "x"}
        for i, c, f in (
            ("PYSEC-2022-43167", "CVE-2022-28108", "4.0.0"),
            ("PYSEC-2023-206", "CVE-2023-5590", "4.14.0"),
        )
    ]
    return {"dependencies": [{"name": "selenium", "version": version, "vulns": vulns}]}


def test_the_scan_filters_it_and_says_why(tmp_path, monkeypatch):
    (tmp_path / "requirements.txt").write_text("selenium==3.141.0\n", encoding="utf-8")
    (tmp_path / "app.py").write_text("import selenium\n", encoding="utf-8")
    monkeypatch.setattr("depquiet.engine.EpssFilter.lookup", lambda *_: None)
    monkeypatch.setattr("depquiet.engine.resolve_cve_aliases", lambda *_: 0)

    found = {r.vuln.cve: r for r in scan(tmp_path, audit_json=pip_audit("3.141.0")).results}
    wrong, real = found["PYSEC-2022-43167"], found["PYSEC-2023-206"]
    assert (wrong.verdict, wrong.reasons) == (Verdict.FILTERED, [FilterReason.WRONG_PACKAGE])
    assert "Selenium Server (Grid)" in wrong.evidence.observations[0]
    assert "org.seleniumhq.selenium:selenium-server" in wrong.evidence.observations[0]
    assert real.verdict is not Verdict.FILTERED
    assert real.vuln.wrong_package == ""


def test_the_json_report_and_explain_keep_it(tmp_path, monkeypatch, capsys):
    from depquiet.cli import main

    (tmp_path / "requirements.txt").write_text("selenium==3.141.0\n", encoding="utf-8")
    (tmp_path / "app.py").write_text("import selenium\n", encoding="utf-8")
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(pip_audit("3.141.0"))))
    monkeypatch.setattr("depquiet.engine.EpssFilter.lookup", lambda *_: None)
    monkeypatch.setattr("depquiet.engine.resolve_cve_aliases", lambda *_: 0)
    with contextlib.suppress(SystemExit):
        main(["--path", str(tmp_path), "--stdin", "--json"])
    saved = json.loads(capsys.readouterr().out)
    rows = {r["cve"]: r for r in saved["results"]}
    assert rows["PYSEC-2022-43167"]["wrong_package"] == "Selenium Server (Grid), a Java program"
    assert rows["PYSEC-2022-43167"]["reasons"] == ["wrong_package"]
    assert "wrong_package" not in rows["PYSEC-2023-206"]

    (tmp_path / "scan.json").write_text(json.dumps(saved), encoding="utf-8")
    with contextlib.suppress(SystemExit):
        main(["explain", "PYSEC-2022-43167", "--from-json", str(tmp_path / "scan.json")])
    assert "names selenium by mistake" in capsys.readouterr().out
