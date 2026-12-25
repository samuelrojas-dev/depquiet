"""The page in site/: what it is built from, and what it finds in a text."""

from __future__ import annotations

import importlib.util
import json
import re
import shutil
import subprocess
from datetime import date
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

SITE = Path(__file__).resolve().parents[1] / "site"


@pytest.fixture(scope="module")
def build() -> ModuleType:
    spec = importlib.util.spec_from_file_location("site_build", SITE / "build.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def data(build: ModuleType) -> dict[str, Any]:
    found: dict[str, Any] = build.data()
    return found


def test_every_default_has_its_day(data: dict[str, Any]) -> None:
    assert data["packages"]["mem0ai"]["asks"][0] == ["Memory()", "gpt-5-mini"]
    assert data["models"]["gpt-5-mini"][0] == "2026-12-11"
    for name, package in data["packages"].items():
        assert package["asks"], name
        assert all(model in data["models"] for _, model in package["asks"]), name
    # Its name of a model is for something else: it counts tokens.
    assert "abstract-utilities" not in data["packages"]
    for others in (*data["brings"].values(), data["modules"].values()):
        assert set(others) <= set(data["packages"])


def test_the_page_asks_nobody_for_anything(build: ModuleType, data: dict[str, Any]) -> None:
    page = build.page(data)
    assert "default-src 'none'" in page
    assert not re.search(r"<script[^>]+src|<link[^>]+stylesheet|@import|url\((?!data:)", page)
    assert not re.search(r"\bfetch\(|XMLHttpRequest|WebSocket|sendBeacon|localStorage", page)
    assert not re.search(r"/\*[A-Z]+\*/|<!--[A-Z]+-->|ADDRESS", page)
    # The address of a package, "#mem0ai", must not be the one of a part of the page.
    assert not set(re.findall(r'\bid="([^"]+)"', page)) & set(data["packages"])
    # What a package says of itself cannot end the script that has it.
    bad = {**data, "packages": {"x": {"version": "</script><b>", "asks": []}}}
    assert "</script><b>" not in build.page(bad)


def test_the_calendar(build: ModuleType) -> None:
    text = build.calendar(date(2027, 1, 1))
    lines = text.split("\r\n")
    assert max(len(line.encode()) for line in lines) <= 75
    whole = text.replace("\r\n ", "").split("\r\n")
    assert whole[0] == "BEGIN:VCALENDAR" and whole[-2:] == ["END:VCALENDAR", ""]
    at = whole.index("DTSTART;VALUE=DATE:20270114")
    assert whole[at + 1].startswith("SUMMARY:OpenAI switches off gpt-4.1\\, gpt-4.1-2025-04-14")
    assert not any(line.startswith("DTSTART;VALUE=DATE:2026") for line in whole)


def test_reads_the_packages_again(build: ModuleType, monkeypatch: pytest.MonkeyPatch) -> None:
    head = ("package", "version", "model", "last_day", "in", "file", "line")
    old = [
        dict(zip(head, (f"p{i}", "1", "gpt-4o", "2027-01-14", "Agent", "p/a.py", "3"), strict=True))
        for i in range(12)
    ]
    tries: list[str] = []

    def read(url: str) -> str:
        version = "1" if url == "https://pypi.org/pypi/p3/json" else "2"
        return json.dumps({"info": {"version": version}})

    def one(name: str) -> tuple[bool, list[list[object]]]:
        tries.append(name)
        if name == "p1":
            raise OSError("no answer")
        if name == "p0":  # it is fixed
            return True, []
        return True, [[name, "2", "gpt-4.1", "2027-01-14", "Agent", "p/a.py", 5]]

    monkeypatch.setattr(build.survey, "read", read)
    monkeypatch.setattr(build.survey, "one", one)
    monkeypatch.setattr(build.time, "sleep", lambda _: None)
    rows, missed = build.read_again(old)
    assert missed == 1 and tries.count("p1") == 3
    assert [(r["package"], r["version"], r["model"]) for r in rows[:4]] == [
        ("p1", "1", "gpt-4o"),  # it could not be read
        ("p2", "2", "gpt-4.1"),
        ("p3", "1", "gpt-4o"),  # nothing new
        ("p4", "2", "gpt-4.1"),
    ]
    assert "p3" not in tries
    assert len(rows) == 11 and rows[1]["line"] == "5"

    def none(url: str) -> str:
        raise OSError("no answer")

    monkeypatch.setattr(build.survey, "read", none)
    with pytest.raises(SystemExit, match="12 of the 12"):
        build.read_again(old)


# A text, the packages that are found in it with their line (and what brings them), and the models.
TEXTS: dict[str, tuple[str, list[str], list[str]]] = {
    "requirements": (
        "langchain-openai==1.8.11\nrequests>=2\nmem0ai[graph]>=1 ; python_version>'3.9'\n# vanna\n"
        "smolagents @ git+https://github.com/x\n--hash=sha256:abc\nChromaDB \\",
        ["langchain-openai 1", "mem0ai 3", "smolagents 5", "chromadb 7"],
        [],
    ),
    "comes with another": ("llama_index", ["llama-index-llms-openai 1 llama-index"], []),
    "pyproject.toml": (
        '[project]\nname = "vanna"\ndependencies = [\n  "langchain-openai>=1,<2",\n]\n'
        '[project.optional-dependencies]\nvoice = ["pipecat-ai>=1", "livekit-plugins-openai"]\n',
        ["langchain-openai 4", "pipecat-ai 7", "livekit-plugins-openai 7"],
        [],
    ),
    "poetry": (
        '[tool.poetry.dependencies]\npython = "^3.11"\ncrewai-tools = "^1.0"',
        ["crewai-tools 3", "crewai 3 crewai-tools"],
        [],
    ),
    "uv.lock": ('[[package]]\nname = "langsmith"\nversion = "0.18.3"', ["langsmith 2"], []),
    "conda": (
        "dependencies:\n  - chromadb=1.5\n  - pip:\n    - keybert",
        ["chromadb 2", "keybert 4"],
        [],
    ),
    "commands": (
        "RUN pip install --no-cache-dir vanna 'weave>=0.5' && echo done\nuv add marimo",
        ["vanna 1", "weave 1", "marimo 2"],
        [],
    ),
    "code": (
        "from langchain_openai import ChatOpenAI\nimport os, mem0\n"
        "from google.adk.models.anthropic_llm import AnthropicLlm\n"
        "from livekit.plugins import openai\n"
        'llm = ChatOpenAI(model="gpt-4o-mini")\no1 = 3\nx = {"model": "o3"}\n'
        "MODEL=openai/gpt-4.1\n# gpt-4",
        ["langchain-openai 1", "mem0ai 2", "google-adk 3", "livekit-plugins-openai 4"],
        ["gpt-4o-mini 5", "o3 7", "gpt-4.1 8"],
    ),
    "words": (
        "We use vanna and weave in our harbor. Galileo was right. The agent is robyn.",
        [],
        [],
    ),
    "words of any program": ("constructor\n  constructor() {\n  toString", [], []),
    "package.json": ('{"dependencies": {"openai": "^4", "weave": "^1", "vanna": "1"}}', [], []),
}


@pytest.mark.skipif(not shutil.which("node"), reason="node is not installed")
def test_what_it_finds_in_a_text(data: dict[str, Any], tmp_path: Path) -> None:
    asked = tmp_path / "asked.json"
    asked.write_text(
        json.dumps({"data": data, "texts": {k: v[0] for k, v in TEXTS.items()}}), encoding="utf-8"
    )
    script = """
      const { look } = require(process.argv[1]);
      const { data, texts } = JSON.parse(require("fs").readFileSync(process.argv[2], "utf8"));
      const out = {};
      for (const [name, text] of Object.entries(texts)) {
        const { packages, models } = look(text, data);
        out[name] = [
          [...packages].map(([k, v]) => [k, v.line, v.by].filter(Boolean).join(" ")),
          [...models].map(([k, line]) => `${k} ${line}`),
        ];
      }
      console.log(JSON.stringify(out));
    """
    ran = subprocess.run(
        ["node", "-e", script, str(SITE / "page.js"), str(asked)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=60,
    )
    assert ran.returncode == 0, ran.stderr
    assert json.loads(ran.stdout) == {k: [v[1], v[2]] for k, v in TEXTS.items()}
