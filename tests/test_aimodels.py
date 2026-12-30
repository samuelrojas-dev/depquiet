"""``depquiet models`` against small projects with invented packages and a table of its own."""

from __future__ import annotations

import importlib.util
import json
from collections.abc import Iterator
from datetime import date
from importlib.resources import files
from pathlib import Path
from types import ModuleType

import pytest

from depquiet import aimodels
from depquiet.cli import main

TODAY = date(2026, 12, 25)
TABLE = {
    "checked": "2026-12-25",
    "makers": {
        "OpenAI": {
            "page": "https://example.com/openai",
            "off": [
                {"day": "2028-05-01", "models": ["gpt-6-far"]},
                {"day": "2027-01-14", "use": "gpt-6-luna", "models": ["gpt-4o", "gpt-4o-mini"]},
                {"day": "2026-12-25", "models": ["gpt-today"]},
                {"day": "2026-10-23", "use": "gpt-6-luna", "models": ["gpt-3.5-turbo", "o1"]},
            ],
        },
        "Anthropic": {
            "page": "https://example.com/anthropic",
            "off": [{"day": "2026-06-15", "models": ["claude-sonnet-4-20250514"]}],
        },
    },
}


@pytest.fixture(autouse=True)
def table(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    cached = (aimodels.known, aimodels._patterns, aimodels._stems)
    monkeypatch.setattr(aimodels, "_table", lambda: TABLE)
    monkeypatch.delenv("VIRTUAL_ENV", raising=False)
    monkeypatch.delenv("CONDA_PREFIX", raising=False)
    for function in cached:
        function.cache_clear()
    yield
    for function in cached:
        function.cache_clear()


def write(root: Path, **files: str) -> Path:
    """``app="..."`` writes app.py; ``config__settings_yaml`` is config/settings.yaml."""
    for name, text in files.items():
        path = root / name.replace("__", "/")
        path = path.with_name(path.name.replace("_yaml", ".yaml").replace("_json", ".json"))
        path = path if path.suffix else path.with_suffix(".py")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return root


def install(project: Path, name: str, version: str = "1.0", **modules: str) -> None:
    """Put a package in the project's .venv. ``pkg__core="..."`` is pkg/core.py."""
    site = project / ".venv" / "lib" / "python3.12" / "site-packages"
    records = []
    for module, text in modules.items():
        folder = module.removesuffix("___init")
        record = folder.replace("__", "/") + ("/__init__" if folder != module else "")
        path = site / f"{record}.py"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        records.append(f"{record}.py,,")
    info = site / f"{name.replace('-', '_')}-{version}.dist-info"
    info.mkdir(parents=True, exist_ok=True)
    (info / "METADATA").write_text(f"Name: {name}\nVersion: {version}\n", encoding="utf-8")
    (info / "RECORD").write_text("\n".join(records), encoding="utf-8")


def read(project: Path, **more: int) -> aimodels.Report:
    return aimodels.read(project, today=TODAY, **more)


def asks(report: aimodels.Report) -> list[tuple[str, str]]:
    return [(a.where, a.model.name) for a in report.asks]


def calls(report: aimodels.Report) -> list[tuple[str, str]]:
    return [(c.text, c.choice.model.name) for c in report.calls]


# ------------------------------------------------------------------ the project's own files


@pytest.mark.parametrize(
    "line",
    [
        'llm = Chat(model="gpt-4o")',
        'MODEL = "gpt-4o"',
        'model: str = "gpt-4o"',
        'settings = {"model": "gpt-4o"}',
        'model = os.getenv("OPENAI_MODEL", "gpt-4o")',
        'llm = init_chat_model("gpt-4o")',
        'answer = openai("gpt-4o")',
        'judge_llm = "openai/gpt-4o"',
        'agent = Agent(model="openai:gpt-4o")',
        'judge = Judge(model="openai:/gpt-4o")',
        # The model of each provider, for when nobody says another.
        '    "openai": "gpt-4o",',
        "    openai: 'gpt-4o',",
        "    'openai-compatible' => 'gpt-4o',",
        "    openai_compatible: `gpt-4o`,",
        '    "OpenAI" : "openai/gpt-4o",',
    ],
)
def test_a_line_that_chooses_a_model(tmp_path: Path, line: str) -> None:
    assert asks(read(write(tmp_path, app=f"x = 1\n{line}\n"))) == [("app.py:2", "gpt-4o")]


@pytest.mark.parametrize(
    "line",
    [
        'if model == "gpt-4o": pass',
        'if model != "gpt-4o": pass',
        'if model.startswith("gpt-4o"): pass',
        'PRICES = {"gpt-4o": 2.5}',
        '# model="gpt-4o"',
        'llm = None  # model="gpt-4o"',
        '// model: "gpt-4o"',
        'model = "azure/gpt-4o"',
        'model = "gpt-4o-of-mine"',
        'model = "my-gpt-4o"',
        'model = "gpt-6-luna"',
        # Which ones a provider has, the ones that are blocked, and a provider of another place.
        '    "openai": ["gpt-4o", "gpt-6-luna"],',
        'blocked = ["openai:gpt-4o"]',
        '    "azure-openai": "gpt-4o",',
        '    "my.openai": "gpt-4o",',
    ],
)
def test_a_line_that_does_not(tmp_path: Path, line: str) -> None:
    assert asks(read(write(tmp_path, app=line))) == []


def test_settings_count_and_tests_docs_and_lockfiles_do_not(tmp_path: Path) -> None:
    write(
        tmp_path,
        app='"""Use model="gpt-4o"."""\n\ndef f():\n    """model="gpt-4o" """\n',
        tests__test_app='model = "gpt-4o"',
        config_yaml="model: gpt-4o-mini\nother: gpt-6-luna\n",
        package_lock_json='{"model": "gpt-4o"}',
    )
    (tmp_path / "package_lock.json").rename(tmp_path / "package-lock.json")
    (tmp_path / ".env.example").write_text("OPENAI_MODEL=o1\n", encoding="utf-8")
    assert asks(read(tmp_path)) == [(".env.example:1", "o1"), ("config.yaml:1", "gpt-4o-mini")]


def test_files_can_be_left_out(tmp_path: Path) -> None:
    write(tmp_path, app='model = "o1"', docs__ranking_yaml="model: o1\n")
    report = aimodels.read(tmp_path, today=TODAY, exclude=["docs/*"])
    assert asks(report) == [("app.py:1", "o1")]


def test_what_goes_next_comes_first(tmp_path: Path) -> None:
    install(tmp_path, "chat-lib", chatlib___init='def chat(model="o1"): ...')
    write(tmp_path, more="import chatlib\n" + "\n" * 7 + "chatlib.chat()\nchatlib.chat()\n")
    assert [c.where for c in read(tmp_path).calls] == ["more.py:9", "more.py:10"]
    names = ("claude-sonnet-4-20250514", "o1", "gpt-4o")
    write(tmp_path, app="".join(f'model = "{name}"\n' for name in names))
    said = [line.split(",")[0].strip() for line in aimodels.lines(read(tmp_path)) if ", " in line]
    assert said[:3] == ["gpt-4o", "o1", "claude-sonnet-4-20250514"]


def test_lines_that_only_name_a_model_are_told_apart(tmp_path: Path) -> None:
    """ "Your files name no model that goes away" was said of a project with ``gpt-4o`` in it."""
    write(tmp_path, app='PRICES = {"o1": 9, "gpt-4o": 2.5}\nif model == "gpt-4o":\n    pass\n')
    report = read(tmp_path)
    assert report.mentions == 2
    assert [(a.where, a.model.name) for a in report.named] == [
        ("app.py:1", "o1"),
        ("app.py:1", "gpt-4o"),
        ("app.py:2", "gpt-4o"),
    ]
    assert not report.sure
    said = "\n".join(aimodels.lines(report))
    assert "I found no place that chooses a model that goes away before 25 March 2027." in said
    assert "2 lines name one that goes away, and I cannot tell whether your code asks" in said
    assert "      gpt-4o: app.py:1, app.py:2\n      o1: app.py:1\n" in said
    assert "name no model" not in said and "No model that" not in said
    assert report.to_dict()["named"][0] == {
        **{"where": "app.py:1", "model": "o1", "maker": "OpenAI"},
        **{"off": "2026-10-23", "use": "gpt-6-luna"},
    }


def test_one_that_goes_later_is_not_told(tmp_path: Path) -> None:
    write(tmp_path, app='PRICES = {"gpt-6-far": 2.5}\n')
    report = read(tmp_path)
    assert (report.mentions, report.named) == (1, [])
    assert "that goes away before" in (said := "\n".join(aimodels.lines(report)))
    assert "cannot tell" not in said


def test_settings_name_a_model_without_quotes(tmp_path: Path) -> None:
    write(tmp_path, models_yaml="allowed:\n  - gpt-4o\n  - azure/o1\n  - gpt-4o-of-mine\n")
    write(tmp_path, app="allowed = Allowed.gpt - 4\n# gpt-4o\nx = my_gpt_4o or gpt-4o\n")
    (tmp_path / ".env").write_text("ALLOWED=gpt-4o-mini\n", encoding="utf-8")
    assert [(a.where, a.model.name) for a in read(tmp_path).named] == [
        (".env:1", "gpt-4o-mini"),
        ("models.yaml:2", "gpt-4o"),
    ]


def test_a_long_list_is_short_unless_all_is_asked(tmp_path: Path) -> None:
    write(tmp_path, app='model = "gpt-4o"\n' + 'PRICES["o1"]\n' * 9)
    report = read(tmp_path)
    said = "\n".join(aimodels.lines(report))
    assert "9 other lines name one that goes away" in said
    assert "o1: app.py:2, app.py:3, app.py:4, app.py:5, 5 more (--all)" in said
    assert "app.py:10" in "\n".join(aimodels.lines(report, everything=True))
    many = {
        "checked": "2026-12-25",
        "makers": {
            "OpenAI": {
                "off": [{"day": "2027-01-14", "models": [f"gpt-4-{n}" for n in range(9)]}],
            }
        },
    }
    aimodels._table, table = lambda: many, aimodels._table
    try:
        for function in (aimodels.known, aimodels._patterns, aimodels._stems):
            function.cache_clear()
        write(tmp_path, app="".join(f'PRICES["gpt-4-{n}"]\n' for n in range(9)))
        assert "      and 1 more model (--all)" in aimodels.lines(read(tmp_path))
    finally:
        aimodels._table = table


def test_the_map_of_a_package_is_a_reminder(tmp_path: Path) -> None:
    install(tmp_path, "chat-lib", chatlib___init='MODELS = {"openai": "gpt-4o", "ollama": "x"}')
    write(tmp_path, app="import chatlib\n")
    found = read(tmp_path).falls_back
    assert [(f.package, f.choice.model.name, f.choice.line) for f in found] == [
        ("chat-lib", "gpt-4o", 1)
    ]


# ---------------------------------------------------------- calls that leave the choice

DEFAULTS = {
    "a parameter": 'class Chat:\n    def __init__(self, key=None, model="gpt-4o"): ...',
    "a parameter by name only": 'class Chat:\n    def __init__(self, *, model="gpt-4o"): ...',
    "a field": 'class Chat(BaseModel):\n    name: str = Field(default="gpt-4o", alias="model")',
    "a plain field": 'class Chat(BaseModel):\n    model: str = "gpt-4o"',
    "a constant": 'MODEL = "gpt-4o"\nclass Chat:\n    def __init__(self, model=MODEL): ...',
    "if it is None": (
        "class Chat:\n    def __init__(self, model=None):\n"
        '        if model is None:\n            model = "gpt-4o"\n'
    ),
    "or": 'class Chat:\n    def __init__(self, model=None):\n        self.m = model or "gpt-4o"',
    "if else": (
        "class Chat:\n    def __init__(self, model=None):\n"
        '        self.m = model if model else "gpt-4o"'
    ),
    "settings": (
        "class Chat:\n    def __init__(self, settings=None):\n"
        '        default_settings = Settings(model="gpt-4o")'
    ),
    "the parent class": (
        'class Base:\n    def __init__(self, model="gpt-4o"): ...\n\nclass Chat(Base):\n    x = 1'
    ),
}


@pytest.mark.parametrize("source", DEFAULTS.values(), ids=DEFAULTS.keys())
def test_a_call_that_leaves_the_choice_to_the_package(tmp_path: Path, source: str) -> None:
    install(
        tmp_path, "chat-lib", "2.1", chatlib___init="from .core import Chat", chatlib__core=source
    )
    write(tmp_path, app="from chatlib import Chat\n\nChat(temperature=0)\n")
    (call,) = read(tmp_path).calls
    assert (call.where, call.text) == ("app.py:3", "Chat(temperature=...)")
    assert (call.package, call.version, call.choice.model.name) == ("chat-lib", "2.1", "gpt-4o")
    assert call.choice.path == "chatlib/core.py"


@pytest.mark.parametrize(
    "call",
    [
        'Chat(model="gpt-6-luna")',
        "Chat(model_name=name)",
        'Chat(None, "gpt-6-luna")',
        "Chat(**options)",
        "Chat(*options)",
        'Chat(base_url="http://localhost")',
        "Chat(config=mine)",
        "Chat(client=mine)",
        "Other()",
    ],
)
def test_a_call_that_chooses_or_that_goes_elsewhere(tmp_path: Path, call: str) -> None:
    source = 'class Chat:\n    def __init__(self, key=None, model="gpt-4o"): ...'
    install(tmp_path, "chat-lib", chatlib___init=source)
    write(tmp_path, app=f"from chatlib import Chat, Other\n{call}\n")
    assert calls(read(tmp_path)) == []


@pytest.mark.parametrize(
    "source",
    [
        'class Chat(Base):\n    def __init__(self, model="gpt-6-luna"): ...',
        'class Chat(Base):\n    model: str = "gpt-6-luna"',
        "class Chat(Base):\n    def __init__(self, model): ...",
    ],
)
def test_a_class_with_its_own_choice_is_not_its_parent(tmp_path: Path, source: str) -> None:
    base = 'class Base:\n    def __init__(self, model="gpt-4o"): ...\n\n'
    install(tmp_path, "chat-lib", chatlib___init=base + source)
    write(tmp_path, app="from chatlib import Chat\nChat()\n")
    assert calls(read(tmp_path)) == []


@pytest.mark.parametrize(
    "source",
    [
        'class TokenCounter:\n    def __init__(self, model="gpt-4o"): ...\nTool = TokenCounter',
        'class AzureTool:\n    def __init__(self, model="gpt-4o"): ...',
        'class Tool(str, Enum):\n    MODEL = "gpt-4o"',
        'class Tool:\n    model: Literal["gpt-4o"] = "gpt-4o"',
        'def tool(**kwargs):\n    log(kwargs.get("model", "gpt-4o"))',
        'DEFAULT_MODEL = "gpt-4o"\n__all__ = ["DEFAULT_MODEL"]',
        'def tool(tokenizer_model="gpt-4o"): ...',
        'class CreateRequest:\n    model: str = "gpt-4o"',
        'def tool(model, default):\n    """\n  default="gpt-4o",\n"""\n    ask(model or default)',
        'def one():\n    default = "gpt-4o"\n\ndef two(model, default): ask(model or default)',
    ],
)
def test_a_name_that_nobody_calls(tmp_path: Path, source: str) -> None:
    install(tmp_path, "chat-lib", chatlib___init=source)
    write(tmp_path, app="import chatlib\n")
    report = read(tmp_path)
    assert (report.packages, report.calls, report.falls_back) == (1, [], [])


def test_the_default_can_be_a_constant_of_another_module(tmp_path: Path) -> None:
    install(
        tmp_path,
        "chat-lib",
        chatlib___init="from .chat import Chat",
        chatlib__names='NEWEST = "gpt-4o"\n',
        chatlib__shared="from chatlib.names import NEWEST\n",
        chatlib__chat=(
            "from .shared import NEWEST as BEST\n\n"
            "class Chat:\n    def __init__(self, model=BEST): ...\n"
        ),
    )
    write(tmp_path, app="import chatlib\nchatlib.Chat()\n")
    assert calls(read(tmp_path)) == [("chatlib.Chat()", "gpt-4o")]


def test_the_field_of_a_class_is_not_looked_for_in_other_modules(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """agno has ``id: str = "gpt-4o"`` in a class, and the word "id" in 600 files."""
    write(tmp_path, app="import pkg\n")
    others = {f"pkg__other{n}": "def get(id):\n    return id\n" for n in range(20)}
    model = 'class Chat:\n    id: str = "gpt-4o"\n    model: str = "gpt-4o"\n'
    install(tmp_path, "pkg", pkg___init="", pkg__chat=model, **others)
    parsed: list[str] = []
    parse = aimodels._parsed
    monkeypatch.setattr(aimodels, "_parsed", lambda text: (parsed.append(text), parse(text))[1])
    assert [f.choice.owner for f in read(tmp_path).falls_back] == ["Chat"]
    assert not [text for text in parsed if "def get" in text]


def test_a_method_of_an_object_that_the_file_makes(tmp_path: Path) -> None:
    source = 'class Client:\n    def chat(self, text, model="o1"): ...'
    install(tmp_path, "chat-lib", chatlib___init=source)
    write(
        tmp_path,
        app=(
            "from chatlib import Client\n\nclient = Client()\nclient.chat('hi')\n"
            "client.chat('hi', 'gpt-6-luna')\nother = Client()\nother = make()\nother.chat('hi')\n"
        ),
    )
    assert [(c.where, c.choice.model.name) for c in read(tmp_path).calls] == [("app.py:4", "o1")]


def test_packages_that_share_a_namespace_are_told_apart(tmp_path: Path) -> None:
    source = 'class Chat:\n    def __init__(self, model="{}"): ...'
    install(tmp_path, "suite-one", suite__one___init=source.format("o1"))
    install(tmp_path, "suite-two", suite__two___init=source.format("gpt-6-luna"))
    write(
        tmp_path,
        app="from suite.one import Chat\nChat()\n",
        more="from suite.two import Chat\nChat()\n",
    )
    assert [(c.where, c.package) for c in read(tmp_path).calls] == [("app.py:2", "suite-one")]


# ------------------------------------------------------------ packages that could ask for one


def test_what_the_code_loads_comes_first(tmp_path: Path) -> None:
    env = 'import os\nmodel = os.getenv("CHAT_MODEL", "{}")\n'
    install(
        tmp_path,
        "chat-lib",
        chatlib___init="from . import core\n\ndef later():\n    from . import extra\n",
        chatlib__core=env.format("gpt-4o"),
        chatlib__extra=env.format("o1"),
    )
    write(tmp_path, app="import chatlib\n")
    found = [(f.choice.model.name, f.loaded, f.choice.path) for f in read(tmp_path).falls_back]
    assert found == [("gpt-4o", True, "chatlib/core.py"), ("o1", False, "chatlib/extra.py")]


def test_the_places_of_a_model_are_one_line_and_a_sure_call_is_not_said_twice(
    tmp_path: Path,
) -> None:
    source = (
        'def chat(model="gpt-4o"): ...\n\ndef judge(model="gpt-4o"): ...\n\n'
        'def write(model="o1"): ...\n\ndef draw(model="o1"): ...\n'
    )
    install(tmp_path, "chat-lib", chatlib___init=source)
    write(tmp_path, app="import chatlib\nchatlib.chat()\n")
    report = read(tmp_path)
    assert calls(report) == [("chatlib.chat()", "gpt-4o")]
    assert [(f.choice.model.name, f.more) for f in report.falls_back] == [("o1", 1)]


def test_a_file_of_two_packages_is_told_once(tmp_path: Path) -> None:
    source = 'def get_default_model():\n    return "openai:/o1"\n'
    install(tmp_path, "chat-lib-light", chatlib___init=source)
    install(tmp_path, "chat-lib", chatlib___init=source)
    write(tmp_path, app="import chatlib\n")
    found = [(f.package, f.choice.owner, f.more) for f in read(tmp_path).falls_back]
    assert found == [("chat-lib", "get_default_model", 0)]


# ------------------------------------------------------------------ days, and the report


@pytest.mark.parametrize(
    ("within", "found"),
    [(0, ["o1", "gpt-today"]), (19, ["o1", "gpt-today"]), (20, ["o1", "gpt-today", "gpt-4o"])],
)
def test_how_far_ahead(tmp_path: Path, within: int, found: list[str]) -> None:
    names = ("o1", "gpt-today", "gpt-4o", "gpt-6-far")
    write(tmp_path, app="".join(f'model = "{name}"\n' for name in names))
    assert [a.model.name for a in read(tmp_path, within=within).asks] == found


@pytest.mark.parametrize(
    ("today", "said"),
    [
        (date(2026, 12, 25), "goes on 14 January 2027, in 20 days"),
        (date(2027, 1, 13), "goes on 14 January 2027, tomorrow"),
        (date(2027, 1, 14), "off since 14 January 2027"),
    ],
)
def test_the_day_in_words(today: date, said: str) -> None:
    assert aimodels.known()["gpt-4o"].when(today) == said


def test_the_report_never_prints_the_projects_code(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    install(tmp_path, "chat-lib", chatlib___init='def chat(key, model="o1"): ...')
    write(
        tmp_path,
        app='import chatlib\nchatlib.chat("sk-secret")\nx = {"model": "o1", "key": "sk-secret"}\n',
    )
    for more in ([], ["--json"], ["--all"]):
        assert main(["models", str(tmp_path), *more]) == 1
        out = capsys.readouterr().out
        assert "app.py:2" in out
        assert "app.py:3" in out
        assert "sk-secret" not in out


def test_the_report_for_people(tmp_path: Path) -> None:
    install(
        tmp_path,
        "chat-lib",
        "2.1",
        chatlib___init='def chat(model="o1"): ...\n\ndef judge(model="gpt-3.5-turbo"): ...',
        chatlib__more='def write(model="claude-sonnet-4-20250514"): ...',
    )
    write(tmp_path, app='import chatlib\nchatlib.chat()\nmodel = "gpt-4o"\n')
    report = read(tmp_path)
    assert list(aimodels.lines(report))[:-3] == [
        "Your code asks for models that go away:",
        "  gpt-4o, goes on 14 January 2027, in 20 days (OpenAI recommends gpt-6-luna)",
        "      app.py:3",
        "",
        "Your code chooses no model here, and the package asks for one that goes away:",
        "  app.py:2  chatlib.chat()",
        "      chat-lib 2.1 asks for o1, off since 23 October 2026",
        "      chatlib/__init__.py:1 (OpenAI recommends gpt-6-luna)",
        "",
        "Packages that use one when nobody chooses. Make sure that you do:",
        "  chat-lib 2.1  gpt-3.5-turbo, off since 23 October 2026",
        "      chatlib/__init__.py:3",
        "",
        "chat-lib has more, in modules that your code does not load at the start (--all).",
    ]
    everything = "\n".join(aimodels.lines(report, everything=True))
    assert "chatlib/more.py:1, which your code does not load at the start" in everything


def test_exit_codes(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    install(tmp_path, "chat-lib", chatlib___init='def chat(model="o1"): ...')
    write(tmp_path, app="import chatlib\n")
    assert main(["models", str(tmp_path)]) == 0  # it only could
    assert "Make sure that you do" in capsys.readouterr().out
    write(tmp_path, app="import chatlib\nchatlib.chat()\n")
    assert main(["models", str(tmp_path)]) == 1
    assert main(["models", str(tmp_path / "nothing")]) == 2
    assert main(["models", str(tmp_path), "--env", str(tmp_path / "nothing")]) == 2


def test_a_project_without_its_packages_says_so(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(aimodels, "site_dirs", lambda project: [])
    write(tmp_path / "app", app="import chatlib\nchatlib.chat()\n")
    assert main(["models", str(tmp_path / "app")]) == 0
    assert "If yours are elsewhere: --env DIR" in capsys.readouterr().out
    install(tmp_path / "elsewhere", "chat-lib", chatlib___init='def chat(model="o1"): ...')
    where = tmp_path / "elsewhere" / ".venv"
    assert main(["models", str(tmp_path / "app"), "--env", str(where)]) == 1
    monkeypatch.setenv("VIRTUAL_ENV", str(where))
    assert main(["models", str(tmp_path / "app")]) == 1


ASKS_FOR = {
    "requirements.txt": (
        "chatlib==1.2\nother-lib>=2\n",
        "uvx --with-requirements requirements.txt",
    ),
    "pyproject.toml": (
        '[project]\nname = "app"\ndependencies = ["chatlib", "other-lib; python_version>\'3\'"]\n'
        '[project.optional-dependencies]\npdf = ["pdf-lib"]\n'
        '[dependency-groups]\ndev = ["dev-lib"]\n',
        "uv run --with depquiet depquiet models",
    ),
}


@pytest.mark.parametrize("file", ASKS_FOR)
def test_packages_that_it_could_not_read_are_not_fine(
    file: str,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``uvx depquiet models`` in a project without .venv read depquiet's packages, and said 0."""
    install(tmp_path / "here", "other-lib", "2.0")
    here = aimodels.packages_in(tmp_path / "here" / ".venv")
    monkeypatch.setattr(aimodels, "site_dirs", lambda project: here)
    app = tmp_path / "app"
    app.mkdir()
    text, how = ASKS_FOR[file]
    (app / file).write_text(text)
    (app / "uv.lock").write_text("") if file == "pyproject.toml" else None
    assert main(["models", str(app)]) == 2
    said = capsys.readouterr().out
    assert "Your files name no model that goes away before" in said
    assert "NOT CHECKED, because they are not installed where I can see them: chatlib." in said
    assert f"To read them: {how}" in said
    assert main(["models", str(app), "--json"]) == 2
    assert json.loads(capsys.readouterr().out)["not_installed"] == ["chatlib"]
    (app / "app.py").write_text('ask(model="gpt-4o")\n')
    assert main(["models", str(app)]) == 1  # it did find one
    (app / "app.py").unlink()
    install(app, "other-lib", "2.0")  # an environment that somebody forgot to bring up to date
    assert main(["models", str(app)]) == 2
    assert "I can see them: chatlib." in capsys.readouterr().out
    install(app, "Chatlib", "1.2")
    aimodels._dists.cache_clear()
    assert main(["models", str(app)]) == 0
    assert "Read 2 installed packages. Nothing was run." in capsys.readouterr().out


def test_the_packages_of_an_example_are_of_the_example(tmp_path: Path) -> None:
    write(tmp_path, app="import json\n")
    (tmp_path / "examples").mkdir()
    (tmp_path / "examples" / "requirements.txt").write_text("chatlib\n")
    assert read(tmp_path).not_installed == []
    (tmp_path / "service").mkdir()
    (tmp_path / "service" / "requirements.txt").write_text("other-lib\n")
    assert read(tmp_path).not_installed == ["other-lib"]
    (tmp_path / "pyproject.toml").write_text('[project]\nname = "app"\n')
    assert read(tmp_path).not_installed == []  # the project says that it needs nothing


def test_a_project_without_python(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / "index.js").write_text("ask()\n")
    assert main(["models", str(tmp_path)]) == 0
    assert "There is no Python in this project, so no package was read." in capsys.readouterr().out


@pytest.fixture(scope="module")
def weekly() -> ModuleType:
    path = Path(__file__).resolve().parent.parent / "corrections" / "ai_models.py"
    spec = importlib.util.spec_from_file_location("ai_models_check", path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_days_in_the_makers_own_packages(weekly: ModuleType) -> None:
    text = """
    - "gpt-4.1", "gpt-4.1-mini-2025-04-14",
      "gpt-4o": Announced shutdown date: 2027-01-14. See
      https://example.com for details and recommended replacements.
    - "o1": Announced
      shutdown date: 2026-10-23.
    """
    days = {"gpt-4.1": "2027-01-14", "gpt-4.1-mini-2025-04-14": "2027-01-14"}
    assert weekly.openai_days(text) == days | {"gpt-4o": "2027-01-14", "o1": "2026-10-23"}
    listed = (
        'DEPRECATED_MODELS: Dict[str, str] = {\n    "claude-opus-4-5": "January 22nd, 2027",\n}'
    )
    assert weekly.anthropic_days(listed) == {"claude-opus-4-5": "2027-01-22"}
    assert weekly.behind({"o1": "2026-10-23"}, {"o1": "2026-10-23"}) == []
    assert weekly.behind({"o1": "2026-10-23"}, {"o1": "2026-11-01", "o9": "2027-01-01"}) == [
        "o1: 2026-11-01, and the table says 2026-10-23",
        "o9: 2027-01-01, and the table says nothing",
    ]


def test_the_table_that_ships() -> None:
    data = json.loads((files("depquiet") / "data" / "ai_models.json").read_text("utf-8"))
    assert date.fromisoformat(data["checked"]) >= date(2026, 12, 25)
    names: list[str] = []
    for maker in data["makers"].values():
        assert maker["page"].startswith("https://")
        for group in maker["off"]:
            assert date.fromisoformat(group["day"])
            names += group["models"]
    assert len(names) == len(set(names)) > 200
    uses = {g["use"] for m in data["makers"].values() for g in m["off"] if "use" in g}
    assert not uses & set(names), "a model that goes away is no advice"
