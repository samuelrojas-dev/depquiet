"""The Maven study's reading of a POM's <scm> block (benchmarks/range_check/ecosystems.py)."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

STUDY = Path(__file__).resolve().parents[1] / "benchmarks" / "range_check"


@pytest.fixture(scope="module")
def eco():
    sys.path.insert(0, str(STUDY))
    try:
        spec = importlib.util.spec_from_file_location(
            "range_check_ecosystems", STUDY / "ecosystems.py"
        )
        assert spec and spec.loader
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module
    finally:
        sys.path.remove(str(STUDY))


@pytest.mark.parametrize(
    ("scm", "repo"),
    [
        ("<url>https://github.com/apache/dolphinscheduler</url>", "apache/dolphinscheduler"),
        (
            "<connection>scm:git:git@github.com:eclipse-ee4j/el-ri.git</connection>",
            "eclipse-ee4j/el-ri",
        ),
        (
            "<connection>scm:git:https://gitbox.apache.org/repos/asf/linkis.git</connection>",
            "apache/linkis",
        ),
        (
            "<url>https://gitbox.apache.org/repos/asf?p=commons-text.git;a=summary</url>",
            "apache/commons-text",
        ),
        (
            "<connection>scm:git:http://git-wip-us.apache.org/repos/asf/struts.git</connection>",
            "apache/struts",
        ),
        ("<url>http://svn.apache.org/viewvc/commons/proper/text/trunk</url>", ""),
        ("", ""),
    ],
)
def test_scm_names_the_github_repository(eco, scm, repo) -> None:
    assert eco._scm_repository(scm) == repo
