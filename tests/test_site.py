"""The page in site/: what it is built from, and what it finds in a text."""

from __future__ import annotations

import importlib.util
import itertools
import json
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
from packaging.version import Version

from depquiet import aimodels

SITE = Path(__file__).resolve().parents[1] / "site"


@pytest.fixture(scope="module")
def build() -> ModuleType:
    spec = importlib.util.spec_from_file_location("site_build", SITE / "build.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # its dataclass looks for it there
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def data(build: ModuleType) -> dict[str, Any]:
    found: dict[str, Any] = build.data()
    return found


def test_every_default_has_its_day(data: dict[str, Any]) -> None:
    mem0 = data["packages"]["mem0ai"]
    calls, asked = mem0["asks"][mem0["since"][-1][1][0]]
    assert "Memory()" in calls.split() and asked == "gpt-5-mini"
    assert data["models"]["gpt-5-mini"][0] == "2026-12-11"
    for name, package in data["packages"].items():
        assert all(model in data["models"] for _, model in package["asks"]), name
        numbers = [n for _, asks in package["since"] for n in asks]
        assert set(numbers) == set(range(len(package["asks"]))), name
        assert all(a[1] != b[1] for a, b in itertools.pairwise(package["since"])), name
    # Its name of a model is for something else: it counts tokens.
    assert "abstract-utilities" not in data["packages"]
    for others in (*data["brings"].values(), data["modules"].values()):
        assert set(others) <= set(data["packages"])


def test_the_names_that_people_write(build: ModuleType) -> None:
    assert build.called("mem0ai", ("LiteLLM", "OpenAILLM")) == "Memory() LiteLLM()"
    assert build.called("x", ("Agent", "DEFAULT_MODEL")) == "Agent()"
    assert build.called("x", ("DEFAULT_MODEL",)) == "DEFAULT_MODEL"
    assert build.called("x", ("Ab", "Cd", "e", "Fg", "...")) == "Ab() Cd() e() ..."
    assert build.called("x", ()) == ""


def test_the_page_asks_nobody_for_anything(build: ModuleType, data: dict[str, Any]) -> None:
    page = build.page(data)
    assert "default-src 'none'" in page
    own = re.sub(r'(type="application/json">).*?(</script>)', r"\1\2", page, flags=re.DOTALL)
    assert not re.search(r"<script[^>]+src|<link[^>]+stylesheet|@import|url\((?!data:)", own)
    assert not re.search(r"\bfetch\(|XMLHttpRequest|WebSocket|sendBeacon|localStorage", own)
    assert not re.search(r"/\*[A-Z]+\*/|<!--[A-Z]+-->|ADDRESS", page)
    # The address of a package, "#mem0ai", must not be the one of a part of the page.
    assert not set(re.findall(r'\bid="([^"]+)"', page)) & set(data["packages"])
    # What a package says of itself cannot end the script that has it.
    bad = {**data, "packages": {"x": {"version": "</script><b>", "asks": [], "since": []}}}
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
    asks = {"gpt-4o": (("Agent",), "p/a.py")}
    packages = {f"p{i}": build.Package("1", [("1", asks)]) for i in range(12)}
    tries: list[str] = []

    def read(url: str) -> str:
        version = "1" if url == "https://pypi.org/pypi/p3/json" else "2"
        return json.dumps({"info": {"version": version}, "urls": []})

    def choices(name: str, version: str, file: str) -> str:
        tries.append(name)
        if name == "p1":
            raise OSError("no answer")
        return name

    monkeypatch.setattr(build.survey, "read", read)
    monkeypatch.setattr(build.survey, "pick", lambda urls: "a file")
    monkeypatch.setattr(build.survey, "choices", choices)
    monkeypatch.setattr(build.history, "asks", lambda name: {} if name == "p0" else asks)
    monkeypatch.setattr(build.time, "sleep", lambda _: None)
    assert build.read_again(packages) == 1 and tries.count("p1") == 3
    assert packages["p0"].since == [("1", asks), ("2", {})]  # it is fixed
    assert packages["p1"] == build.Package("1", [("1", asks)])  # it could not be read
    assert packages["p2"] == build.Package("2", [("1", asks)])  # it asks for the same
    assert "p3" not in tries  # it has no new release

    def none(url: str) -> str:
        raise OSError("no answer")

    monkeypatch.setattr(build.survey, "read", none)
    with pytest.raises(SystemExit, match="12 of the 12"):
        build.read_again(packages)


@dataclass
class Choice:
    owner: str
    model: Any
    path: str = "p/a.py"


def model(name: str) -> Any:
    return aimodels.known()[name]


def test_the_release_of_each_change(build: ModuleType, monkeypatch: pytest.MonkeyPatch) -> None:
    history = build.history
    read: list[int] = []

    def choices(name: str, version: str, file: int) -> list[Choice]:
        read.append(file)
        if file == 9:
            raise ValueError("it is not a wheel")
        if file < 7 or file >= 90:
            return []
        return [Choice("Agent", model("gpt-4o" if file < 61 else "gpt-4.1-mini"))]

    releases = [(None, f"1.{i}", f"day {i}", i) for i in range(100)]
    monkeypatch.setattr(history, "final", lambda name: releases)
    monkeypatch.setattr(history, "choices", choices)
    newest, found = history.history("x")
    assert newest == "1.99"
    assert [(version, day, list(asks)) for version, day, asks in found] == [
        ("1.0", "day 0", []),
        ("1.7", "day 7", ["gpt-4o"]),
        ("1.61", "day 61", ["gpt-4.1-mini"]),
        ("1.90", "day 90", []),
    ]
    assert len(read) == len(set(read)) < 40


def test_the_places_of_a_model(build: ModuleType) -> None:
    gpt = model("gpt-4o")
    asks = build.history.asks
    assert asks([Choice("A", gpt), Choice("A.run", gpt), Choice("B.run", gpt)]) == {
        "gpt-4o": (("A", "B.run"), "p/a.py")
    }
    assert asks([Choice("_Own", gpt), Choice("A._ask", gpt)]) == {"gpt-4o": ((), "p/a.py")}
    many = [Choice(name, gpt) for name in "ABCDEF"]
    assert asks(many)["gpt-4o"][0] == ("A", "B", "C", "D", "...")


# A text, the packages that are found in it with their line (and the version, and what brings
# them), and the models.
TEXTS: dict[str, tuple[str, list[str], list[str]]] = {
    "requirements": (
        "langchain-openai==1.8.11\nrequests>=2\nmem0ai[graph]>=1 ; python_version>'3.9'\n"
        "# vanna\nsmolagents @ git+https://github.com/x\n--hash=sha256:abc\nChromaDB <1,>=0.4 \\",
        ["langchain-openai 1 at 1.8.11", "mem0ai 3", "smolagents 5", "chromadb 7 under 1"],
        [],
    ),
    "comes with another": (
        "llama_index",
        ["llama-index 1", "llama-index-llms-openai 1 llama-index"],
        [],
    ),
    "pip list": (
        "Package    Version\n---------- -------\nmem0ai     0.1.118\nmcp        1.2.0",
        ["mem0ai 3 at 0.1.118"],
        [],
    ),
    "uv tree": (
        "app v0.1.0\n├── vanna v2.0.2\n│   └── weave v0.5.1",
        ["vanna 2 at 2.0.2", "weave 3 at 0.5.1"],
        [],
    ),
    "pyproject.toml": (
        '[project]\nname = "vanna"\nversion = "1.0"\ndependencies = [\n'
        '  "langchain-openai~=1.4.2",\n]\n[project.optional-dependencies]\n'
        'voice = ["pipecat-ai==1.4.*", "livekit-plugins-openai"]\n',
        ["langchain-openai 5 under 1.5", "pipecat-ai 8 under 1.5", "livekit-plugins-openai 8"],
        [],
    ),
    "poetry": (
        '[tool.poetry.dependencies]\npython = "^3.11"\ncrewai-tools = "^1.0"\n'
        'mlflow = {version = "3.1.0", extras = ["genai"]}',
        ["crewai-tools 3 under 2", "mlflow 4 at 3.1.0"],
        [],
    ),
    "uv.lock": (
        '[[package]]\nname = "langsmith"\nversion = "0.18.3"\n\n[[package]]\nname = "mcp"\n'
        'version = "1.0"\n',
        ["langsmith 2 at 0.18.3"],
        [],
    ),
    "conda": (
        "dependencies:\n  - chromadb=1.5\n  - pip:\n    - keybert",
        ["chromadb 2 under 1.6", "keybert 4"],
        [],
    ),
    "commands": (
        "RUN pip install --no-cache-dir vanna==0.7.5 'weave>=0.5' && echo done\nuv add marimo",
        ["vanna 1 at 0.7.5", "weave 1", "marimo 2"],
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
    "code, and then what it needs": (
        "import mem0\nmem0ai==1.0.5\nmem0ai",
        ["mem0ai 2 at 1.0.5"],
        [],
    ),
    "words": (
        "We use vanna and weave in our harbor. Galileo was right. The agent is robyn.",
        [],
        [],
    ),
    "words of any program": ("constructor\n  constructor() {\n  toString", [], []),
    "package.json": ('{"dependencies": {"openai": "^4", "weave": "^1", "vanna": "1"}}', [], []),
}

node = pytest.mark.skipif(not shutil.which("node"), reason="node is not installed")


def in_node(tmp_path: Path, script: str, given: Any) -> Any:
    """What a script answers that has the functions of the page and ``given``."""
    file = tmp_path / "given.json"
    file.write_text(json.dumps(given), encoding="utf-8")
    start = """
      const page = require(process.argv[1]);
      const given = JSON.parse(require("fs").readFileSync(process.argv[2], "utf8"));
    """
    ran = subprocess.run(
        [
            "node",
            "-e",
            f"{start} console.log(JSON.stringify({script}));",
            str(SITE / "page.js"),
            file,
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=60,
    )
    assert ran.returncode == 0, ran.stderr
    return json.loads(ran.stdout)


@node
def test_what_it_finds_in_a_text(data: dict[str, Any], tmp_path: Path) -> None:
    script = """
      Object.fromEntries(Object.entries(given.texts).map(([name, text]) => {
        const { packages, models } = page.look(text, given.data);
        const said = ([k, { line, want, by }]) =>
          [k, line, want && Object.entries(want)[0].join(" "), by].filter(Boolean).join(" ");
        return [name, [[...packages].map(said), [...models].map(([k, line]) => `${k} ${line}`)]];
      }))
    """
    found = in_node(tmp_path, script, {"data": data, "texts": {k: v[0] for k, v in TEXTS.items()}})
    assert found == {k: [v[1], v[2]] for k, v in TEXTS.items()}


@node
def test_versions_in_the_order_of_python(tmp_path: Path) -> None:
    ends = ("", ".dev1", "a1", "b2", "rc1", "rc2", "rc1.dev3", ".post1", ".post2.dev1", "-1")
    versions = [n + end for n in ("0.9", "1", "1.0.1", "1.10", "1.2", "1!0.1") for end in ends]
    script = "given.map((a) => given.map((b) => Math.sign(page.compare(a, b))))"
    parsed = [Version(v) for v in versions]
    assert in_node(tmp_path, script, versions) == [
        [(a > b) - (a < b) for b in parsed] for a in parsed
    ]


@node
def test_which_state_a_version_has(tmp_path: Path) -> None:
    since = [["1.2.0", []], ["1.10", []], ["2.0", []]]
    wants = [{"at": "1.1"}, {"at": "1.2"}, {"at": "1.9.9"}, {"at": "1.10.0"}, {"under": "2"}, None]
    script = "given.wants.map((want) => page.state(given.since, want))"
    assert in_node(tmp_path, script, {"since": since, "wants": wants}) == [-1, 0, 0, 1, 1, 2]
