"""``depquiet models``: which AI models does this project ask for, and until when do they work?

A provider switches a model off on a date, and from that day on every call that asks for it fails.
Many tools look for those names in your code. This one also reads the packages you installed,
because they choose models too: ``ChatOpenAI()`` names none, and langchain-openai 1.8.11 asks for
``gpt-3.5-turbo``, which is off since 23 October 2026.

It reads files, runs nothing, and nothing leaves the computer. The dates are the ones that OpenAI,
Anthropic and Google publish for their own APIs (``data/ai_models.json``). The same model has other
dates on Azure, Bedrock and Vertex, so code that is only for those is left out.

Three answers, from the surest to the least sure:

1. ``asks``: your code chooses the model by its name.
2. ``calls``: your code calls a class or a function of a package and chooses no model, and this is
   the one that the package asks for.
3. ``falls_back``: a package uses it when nobody chooses. If you always choose one, it changes
   nothing. What your code loads comes first.
"""

from __future__ import annotations

import ast
import json
import os
import re
import textwrap
import warnings
from collections import defaultdict, deque
from collections.abc import Iterable, Iterator, Sequence, Set
from dataclasses import dataclass, field, replace
from datetime import date, timedelta
from fnmatch import fnmatch
from functools import cache
from importlib.resources import files
from pathlib import Path
from typing import Any

from depquiet.filters.reachability import _source_files, is_test_path
from depquiet.fixevidence import (
    Dist,
    Environment,
    _dists,
    _is_type_checking,
    _module_name,
    _prefixes,
    _resolve,
    _venv_sites,
    site_dirs,
)
from depquiet.pynames import pep503
from depquiet.pyrequirements import only_for, written
from depquiet.scanners import is_tooling_requirements

WITHIN = 90  # days ahead
SHOWN = 8  # places shown for each model, unless all are asked for

# ``openai/gpt-4o`` and ``openai:gpt-4o`` go to the maker itself. ``azure/gpt-4o`` does not.
_DIRECT = {
    *("openai", "openai-chat", "openai-responses", "openai_responses", "litellm", "anthropic"),
    *("google", "gemini", "google_genai", "google-genai", "google-gla", "google_ai", "googleai"),
    "models",
}
_ELSEWHERE = re.compile(r"azure|bedrock|vertex|foundry", re.IGNORECASE)
_ABOUT = re.compile(r"model|llm|engine|judge|embed|voice|tts|stt|transcri|image", re.IGNORECASE)
_CHOOSES = re.compile(r"model|llm|engine|deployment", re.IGNORECASE)
# With one of these the call may go to another address, or take its model from somewhere else.
_UNKNOWN = re.compile(
    r"base_?url|api_?base|endpoint|azure|client|^(?:[a-z]+ai_?)?(?:config|settings|options|profile)$",
    re.IGNORECASE,
)
# To count tokens or to look up a price a name is enough: nobody calls the model.
_COUNTS = re.compile(r" (?:tik|token|encod|count|pric|cost|usage)")
# To write down what a program did, or what a server can be asked, is not to ask.
_WATCHES = re.compile(r"instrumentation|telemetry|tracing", re.IGNORECASE)
_TYPES = re.compile(r"(?:Request|Response|Params|Event)$")
_PROVIDER = re.compile(
    r"(?:openai(?:[-_]compatible)?|anthropic|claude|google|gemini)", re.IGNORECASE
)
_READS = {"getenv", "get", "pop", "setdefault"}
_RECORDS = re.compile(r"kwargs|respon|request|attrib|payload|event|span|args|body", re.IGNORECASE)
_OPTIONS = {"add_argument", "add_option", "option", "Option", "argument", "Argument"}
_BUILDS = {"__init__", "__new__", "__post_init__", "model_post_init"}
_SKIPPED = re.compile(
    r"(?:^|/)(?:tests?|testing|docs?|examples?|samples?|benchmarks?|evals?|cookbooks?|tutorials?"
    r"|notebooks?|fixtures?|_?vendor(?:ed)?|demos?)/|(?:^|/)(?:test_[^/]*|[^/]*_test|conftest)\.py$",
    re.IGNORECASE,
)
_CLASS = re.compile(rb"^[ \t]*class\s+(\w+)\s*\(([^)]*)\)", re.MULTILINE)

_CODE = {
    *(".py", ".ipynb", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".vue", ".svelte"),
    *(".go", ".rb", ".java", ".kt", ".cs", ".php", ".rs", ".swift", ".scala", ".ex", ".exs"),
    *(".yaml", ".yml", ".toml", ".json", ".ini", ".cfg", ".sh", ".tf"),
}
_ENV = {"", ".local", ".example", ".sample", ".template", ".development", ".production"}
_SETTINGS = {".yaml", ".yml", ".toml", ".ini", ".cfg"}
_LOCKS = re.compile(r"(?:^|[.\-_])lock(?:[.\-_]|$)|^npm-shrinkwrap\.json$", re.IGNORECASE)
_COMMENT = re.compile(r"^\s*(?:#|//|\* |/\*|<!--).*|\s(?:#|//)\s.*")
_LARGEST = 3_000_000  # bytes of one file


# ------------------------------------------------------------------- the models


@dataclass(frozen=True)
class Model:
    """A model with a last day."""

    name: str
    maker: str
    day: date  # the first day without it
    use: str = ""  # what its maker recommends instead

    def when(self, today: date) -> str:
        """``off since 23 October 2026``, or ``goes on 14 January 2027, in 20 days``."""
        day, left = f"{self.day.day} {self.day:%B %Y}", (self.day - today).days
        if left <= 0:
            return f"off since {day}"
        return f"goes on {day}, " + ("tomorrow" if left == 1 else f"in {left} days")

    def order(self, today: date) -> tuple[bool, int, str]:
        """What goes next comes first, and then what went last: nobody misses an old one today."""
        left = (self.day - today).days
        return left <= 0, abs(left), self.name


@cache
def _table() -> dict[str, Any]:
    raw = (files("depquiet") / "data" / "ai_models.json").read_text("utf-8")
    data: dict[str, Any] = json.loads(raw)
    return data


@cache
def known() -> dict[str, Model]:
    """Every model with a last day, by name."""
    return {
        name: Model(name, maker, date.fromisoformat(group["day"]), group.get("use", ""))
        for maker, listed in _table()["makers"].items()
        for group in listed["off"]
        for name in group["models"]
    }


def find(value: object) -> Model | None:
    """The model a string names, if that model has a last day."""
    if not isinstance(value, str) or len(value) > 80:
        return None
    maker, mark, name = re.sub(":/?", "/", value, count=1).rpartition("/")  # mlflow: openai:/o1
    return None if mark and maker not in _DIRECT else known().get(name)


@cache
def _patterns() -> tuple[re.Pattern[str], re.Pattern[str], re.Pattern[str]]:
    """A quoted name, one without quotes in a settings file, and a name that is being chosen."""
    names = "|".join(re.escape(name) for name in sorted(known(), key=len, reverse=True))
    maker = "(?:(?:" + "|".join(sorted(_DIRECT)) + ")(?::/?|/))?"
    quoted = re.compile(rf"[\"'`]{maker}(?P<name>{names})[\"'`]")
    bare = re.compile(rf"(?<![\w.\-/:@]){maker}(?P<name>{names})(?![\w.\-/:@])")
    # model="gpt-4o", "model": "gpt-4o", model: gpt-4o, OPENAI_MODEL=gpt-4o, getenv("MODEL",
    # "gpt-4o"), openai("gpt-4o"), but not model == "gpt-4o" nor model.startswith("gpt-4o").
    # And {"openai": "gpt-4o"}: the model of each provider, for when nobody says another.
    chosen = re.compile(
        r"(?:\w*(?:model|llm|engine)[\w.\-]*[\\\"'\]]*\s*"
        r"(?::[ ]*[\w.\[\], |]{1,40}=(?!=)|:=?|=(?![=~])|=>|,|\?\?|\|\|)"
        r"|\w*(?:model|llm|engine)[\w\-]*\("
        r"|\b(?:openai|anthropic|google|gemini)(?:\.\w+)*\("
        rf"|(?<![\w.\-/])[\"'`]?{_PROVIDER.pattern}[\"'`]?\s*(?::(?=[\s\"'`])|=>))"
        rf"\s*[\\\"'`]*{maker}(?P<name>{names})(?![\w.\-/:@])",
        re.IGNORECASE,
    )
    return quoted, bare, chosen


@cache
def _stems() -> tuple[bytes, ...]:
    """What every name begins with, to leave most files out at once."""
    stems = {re.match(r"[a-z]+-|[a-z]\d", name)[0] for name in known()}  # type: ignore[index]
    return tuple(
        sorted(
            before + stem.encode()
            for stem in stems
            for before in ((b"",) if stem.endswith("-") else (b'"', b"'", b"/", b":"))
        )
    )


# --------------------------------------------------------- what a package chooses


@dataclass(frozen=True)
class Choice:
    """A place in a package that chooses a model when nobody else does."""

    model: Model
    line: int
    kind: str  # "argument" of a call, "field" of a class, "constant" or "other"
    owner: str  # the class or function to call; else the name of the constant, or where it is
    names: frozenset[str] = frozenset()  # the arguments that choose another
    place: int = -1  # the place of the argument, if it can go without a name
    text: str = ""
    module: str = ""
    path: str = ""


def _name(node: ast.AST | None) -> str:
    if isinstance(node, ast.Name):
        return node.id
    return node.attr if isinstance(node, ast.Attribute) else ""


def _parsed(text: str) -> ast.Module | None:
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            return ast.parse(text)
    except (SyntaxError, ValueError, RecursionError):
        return None


class _Reader:
    """Finds the choices in one module of a package."""

    def __init__(self, tree: ast.Module, text: str, constants: dict[str, str]) -> None:
        self.lines = text.splitlines()
        self.constants = constants
        self.found: list[Choice] = []
        self._block(tree.body, "", "", {})

    def _model(self, node: ast.AST | None) -> Model | None:
        if isinstance(node, ast.Constant):
            return find(node.value)
        return find(self.constants.get(_name(node))) if node is not None else None

    def _add(self, at: ast.expr | ast.stmt, choice: Choice) -> None:
        line = self.lines[at.lineno - 1].strip() if at.lineno <= len(self.lines) else ""
        self.found.append(replace(choice, line=at.lineno, text=line[:160]))

    def _block(
        self, body: Iterable[ast.stmt], cls: str, owner: str, params: dict[str, int]
    ) -> None:
        for statement in body:
            if isinstance(statement, ast.ClassDef):
                self._class(statement)
            elif isinstance(statement, ast.FunctionDef | ast.AsyncFunctionDef):
                self._function(statement, cls)
            else:
                inner: list[ast.stmt] = []
                for node in _within(statement, inner):
                    self._node(node, owner, params)
                self._block(inner, cls, owner, params)

    def _class(self, node: ast.ClassDef) -> None:
        fields: list[tuple[ast.expr, Choice]] = []
        for b in node.body:
            if not isinstance(b, ast.Assign | ast.AnnAssign) or b.value is None:
                continue
            names = {_name(b.targets[0] if isinstance(b, ast.Assign) else b.target)}
            given = [b.value]
            if isinstance(b.value, ast.Call):  # Field("gpt-4o", alias="model")
                words = {k.arg: k.value for k in b.value.keywords}
                given = [*b.value.args[:1], *([words["default"]] if "default" in words else [])]
                for alias in (words.get("alias"), words.get("validation_alias")):
                    if isinstance(alias, ast.Constant) and isinstance(alias.value, str):
                        names.add(alias.value)
            if not any(_ABOUT.search(name) for name in names):
                continue
            if isinstance(b, ast.AnnAssign) and _only(b.annotation):
                continue
            for value in given:
                if model := self._model(value):
                    choice = Choice(model, 0, "field", node.name, frozenset(names))
                    fields.append((value, choice))
        # A class with many of them is a list of names.
        if len(fields) < 4 and not any("enum" in _name(b).lower() for b in node.bases):
            for value, choice in fields:
                self._add(value, choice)
        rest = [b for b in node.body if not isinstance(b, ast.Assign | ast.AnnAssign)]
        self._block(rest, node.name, "", {})

    def _function(self, node: ast.FunctionDef | ast.AsyncFunctionDef, cls: str) -> None:
        a = node.args
        places = [*a.posonlyargs, *a.args]
        first = 1 if cls and places and places[0].arg in ("self", "cls", "mcs") else 0
        params = {p.arg: i - first for i, p in enumerate(places)}
        params |= {p.arg: -1 for p in a.kwonlyargs}
        owner = f"{cls}.{node.name}" if cls and node.name not in _BUILDS else cls or node.name
        last = places[len(places) - len(a.defaults) :]
        for p, default in [
            *zip(last, a.defaults, strict=True),
            *zip(a.kwonlyargs, a.kw_defaults, strict=True),
        ]:
            if default is not None and _ABOUT.search(p.arg) and (model := self._model(default)):
                names = frozenset({p.arg})
                self._add(default, Choice(model, 0, "argument", owner, names, params[p.arg]))
        self._block(node.body, cls, owner, params)

    def _unless(
        self,
        at: ast.expr | ast.stmt,
        asked: ast.expr,
        model: Model,
        owner: str,
        params: dict[str, int],
    ) -> None:
        """``model`` is used when ``asked``, what somebody could have chosen, is missing."""
        text = ast.unparse(asked)
        for n in ast.walk(asked):
            if isinstance(n, ast.Name) and n.id in params and _CHOOSES.search(n.id):
                # An environment variable chooses too, so the call alone does not tell.
                kind = "other" if "environ" in text or "getenv" in text else "argument"
                names = frozenset({n.id})
                self._add(at, Choice(model, 0, kind, owner, names, params[n.id]))
                return
        if _ABOUT.search(text) and not _RECORDS.search(text):
            self._add(at, Choice(model, 0, "other", owner))

    def _node(self, n: ast.AST, owner: str, params: dict[str, int]) -> None:
        if isinstance(n, ast.Assign | ast.AnnAssign):
            name = _name(n.targets[0] if isinstance(n, ast.Assign) else n.target)
            if not re.search(r"default|fallback", name, re.IGNORECASE):
                return
            if _ABOUT.search(name) and (model := self._model(n.value)):
                self._add(n, Choice(model, 0, "constant", name))
            elif isinstance(n.value, ast.Call) and owner:  # default_settings = Settings(model=...)
                for word in n.value.keywords:
                    if _CHOOSES.search(word.arg or "") and (model := self._model(word.value)):
                        self._add(word.value, Choice(model, 0, "argument", owner))
        elif isinstance(n, ast.If):  # if model is None: model = "gpt-4o"
            for b in n.body:
                if isinstance(b, ast.Assign) and (model := self._model(b.value)):
                    target = _name(b.targets[0])
                    if _ABOUT.search(target) and target in ast.unparse(n.test):
                        self._unless(b, n.test, model, owner, params)
        elif isinstance(n, ast.BoolOp) and isinstance(n.op, ast.Or):  # model or "gpt-4o"
            if model := self._model(n.values[-1]):
                rest = n.values[:-1]
                asked = rest[0] if len(rest) == 1 else ast.BoolOp(ast.Or(), rest)
                self._unless(n, asked, model, owner, params)
        elif isinstance(n, ast.IfExp):  # model if model else "gpt-4o"
            if model := self._model(n.orelse):
                self._unless(n, n.test, model, owner, params)
        elif isinstance(n, ast.Dict):
            for k, v in zip(n.keys, n.values, strict=True):
                key = str(k.value) if isinstance(k, ast.Constant) else ""
                if re.search(r"default_?-?(?:llm_?)?model", key, re.IGNORECASE) and (
                    model := self._model(v)
                ):
                    self._add(v, Choice(model, 0, "other", owner or key))
                elif _PROVIDER.fullmatch(key) and (model := self._model(v)):
                    # {"openai": "gpt-4o"}: the model of each provider, when nobody says another
                    self._add(v, Choice(model, 0, "other", owner or key))
        elif isinstance(n, ast.Return):  # def get_default_model(): return "gpt-4o"
            name = owner.rpartition(".")[2]
            if (
                "default" in name.lower()
                and _ABOUT.search(name)
                and (model := self._model(n.value))
            ):
                self._add(n, Choice(model, 0, "other", owner))
        elif isinstance(n, ast.Call):
            self._call(n, owner)

    def _call(self, n: ast.Call, owner: str) -> None:
        name = _name(n.func)
        if name in _READS and len(n.args) == 2 and (model := self._model(n.args[1])):
            source = ast.unparse(n.func.value) if isinstance(n.func, ast.Attribute) else ""
            if _ABOUT.search(ast.unparse(n.args[0])) and not _RECORDS.search(source):
                self._add(n, Choice(model, 0, "other", owner))
        elif name in _OPTIONS:
            for value in [*(k.value for k in n.keywords if k.arg == "default"), *n.args[:1]]:
                if model := self._model(value):
                    self._add(n, Choice(model, 0, "other", owner))


def _only(annotation: ast.expr) -> bool:
    """``Literal["gpt-4o"]``: the one value a field can have, not a choice."""
    text = ast.unparse(annotation)
    return "Literal[" in text and "," not in text


def _within(node: ast.AST, inner: list[ast.stmt]) -> Iterator[ast.AST]:
    """The nodes of a statement. What it defines goes to ``inner``, to be read by its own name."""
    todo = [node]
    while todo:
        n = todo.pop()
        yield n
        for child in ast.iter_child_nodes(n):
            if isinstance(child, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
                inner.append(child)
            else:
                todo.append(child)


def _beside(choice: Choice) -> bool:
    """Whether nobody calls the model there, or not at its maker."""
    named = [choice.owner, choice.path.rpartition("/")[2], *choice.names]
    # TokenCounter is " token counter", so that Account is not a count.
    words = "".join(f" {w}" for n in named for w in re.findall(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])", n))
    return bool(
        _COUNTS.search(words.lower())
        or _WATCHES.search(choice.path)
        or _TYPES.search(choice.owner)
        or _ELSEWHERE.search(f"{choice.path} {choice.owner} {choice.text}")
    )


class Package:
    """An installed package: where it chooses a model that has a last day."""

    def __init__(self, dist: Dist, claimed: set[Path]) -> None:
        self.dist, self.name, self.version = dist, dist.name, dist.version
        # mlflow and mlflow-skinny list the same files: they are read for the first one only.
        own = [r for r in dist.files if r.endswith(".py") and dist.site / r not in claimed]
        self.records = [r for r in own if not r.startswith("..") and not _SKIPPED.search(r)]
        claimed.update(dist.site / r for r in self.records)
        self.choices: list[Choice] = []
        self.callables: dict[str, list[Choice]] = defaultdict(list)  # by the name to call
        quoted = _patterns()[0]
        texts = {
            record: text
            for record, data in self._sources()
            if any(stem in data for stem in _stems())
            and quoted.search(text := data.decode("utf-8", "replace"))
        }
        if texts:
            self._read(texts)

    def _sources(self) -> Iterator[tuple[str, bytes]]:
        for record in self.records:
            try:
                data = (self.dist.site / record).read_bytes()
            except OSError:
                continue
            if len(data) <= _LARGEST:
                yield record, data

    def _read(self, texts: dict[str, str]) -> None:
        trees = {record: tree for record, text in texts.items() if (tree := _parsed(text))}
        named = set(trees)
        # module -> its constants with the name of a model
        held = {_module_name(record): _constants(tree) for record, tree in trees.items()}
        # Another module can take a constant of this one, but not the field of a class ("id").
        names = {name.encode() for tree in trees.values() for name in _named_in(tree.body)}
        if names:  # the modules that take their default from a constant of another one
            used = re.compile(rb"\b(?:" + b"|".join(sorted(names)) + rb")\b")
            for record, data in self._sources():
                if record not in texts and used.search(data):
                    texts[record] = data.decode("utf-8", "replace")
                    if tree := _parsed(texts[record]):
                        trees[record] = tree
            imports = {
                r: [n for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)]
                for r, tree in trees.items()
            }
            for _ in range(2):  # an __init__ often hands on the one of a module
                for record, found in imports.items():
                    module = _module_name(record)
                    taken = _taken(found, _package(record), held)
                    held[module] = {**taken, **held.get(module, {})}
        for record, tree in sorted(trees.items(), key=lambda x: x[0]):
            module = _module_name(record)
            if record not in named and not held.get(module):
                continue
            for choice in _Reader(tree, texts[record], held.get(module, {})).found:
                choice = replace(choice, module=module, path=record)
                if choice.kind == "constant" and not _used(choice.owner, texts.values()):
                    continue
                if not _beside(choice):
                    self.choices.append(choice)
                    if choice.kind in ("argument", "field"):
                        self.callables[choice.owner].append(choice)
        self._heirs()

    def _heirs(self) -> None:
        """A class asks for what its parent asks for, unless it says something else."""
        todo = sorted(n for n in self.callables if n.lstrip("_")[:1].isupper() and "." not in n)
        if not todo:
            return
        children: dict[str, list[tuple[str, str]]] = defaultdict(list)
        for record, data in self._sources():
            for name, bases in _CLASS.findall(data):
                for base in re.findall(rb"\w+", bases):
                    children[base.decode()].append((name.decode(), record))
        while todo:
            parent = todo.pop()
            for name, record in children.get(parent, []):
                if name in self.callables or _ELSEWHERE.search(name + record):
                    continue
                node = self._class(name, record)
                kept = [c for c in self.callables[parent] if node and not _says(node, c)]
                if kept:
                    self.callables[name] = kept
                    todo.append(name)

    def _class(self, name: str, record: str) -> ast.ClassDef | None:
        tree = _parsed((self.dist.site / record).read_text("utf-8", "replace"))
        nodes = ast.walk(tree) if tree else ()
        return next((n for n in nodes if isinstance(n, ast.ClassDef) and n.name == name), None)


def _constants(tree: ast.Module) -> dict[str, str]:
    """The names of a module, and of its classes, that hold the name of a model."""
    out = _named_in(tree.body)
    for node in tree.body:
        if isinstance(node, ast.ClassDef):
            out.update(_named_in(node.body))
    return out


def _named_in(body: list[ast.stmt]) -> dict[str, str]:
    out = {}
    for statement in body:
        if isinstance(statement, ast.Assign | ast.AnnAssign):
            value = statement.value
            if isinstance(value, ast.Constant) and find(value.value):
                name = _name(
                    statement.targets[0] if isinstance(statement, ast.Assign) else statement.target
                )
                if name:
                    out[name] = str(value.value)
    return out


def _used(constant: str, texts: Iterable[str]) -> bool:
    """Whether a package does more with a constant than to define it and to hand it on."""
    name = re.escape(constant)
    only = re.compile(
        rf"^\s*(?:(?:from|import)\b.*|{name}(?:\s+as\s+\w+)?,?|{name}\s*(?::[^=]+)?=.*)$|[\"']{name}[\"']"
    )
    word = re.compile(rf"\b{name}\b")
    return any(
        word.search(line) and not only.search(line.partition("#")[0].rstrip())
        for text in texts
        if constant in text
        for line in text.splitlines()
    )


def _says(node: ast.ClassDef, choice: Choice) -> bool:
    """Whether a class has its own way to choose, instead of its parent's."""
    for b in node.body:
        if isinstance(b, ast.FunctionDef) and b.name in _BUILDS and _CHOOSES.search(ast.unparse(b)):
            return True
        if isinstance(b, ast.Assign | ast.AnnAssign):
            target = b.targets[0] if isinstance(b, ast.Assign) else b.target
            if _name(target) in choice.names:
                return True
    return False


def _package(record: str) -> str:
    """The package that the relative imports of a file start from."""
    module = _module_name(record)
    return module if record.endswith("__init__.py") else module.rpartition(".")[0]


def _taken(
    imports: list[ast.ImportFrom], package: str, held: dict[str, dict[str, str]]
) -> dict[str, str]:
    """The constants that a module imports from others: its name for each, and the model."""
    out = {}
    for n in imports:
        names = held.get(_resolve(n.module, n.level, package) or "", {})
        out.update({a.asname or a.name: names[a.name] for a in n.names if a.name in names})
    return out


# ----------------------------------------------------------- what the project does


@dataclass(frozen=True)
class Ask:
    """The project chooses a model by its name."""

    where: str
    model: Model


@dataclass(frozen=True)
class Call:
    """The project calls a package and leaves the choice to it."""

    where: str
    text: str  # without the values: one of them can be a key
    package: str
    version: str
    choice: Choice


@dataclass(frozen=True)
class Fallback:
    """A package uses a model when nobody chooses."""

    package: str
    version: str
    choice: Choice
    more: int  # other places of the package that choose the same one
    loaded: bool  # whether the project's imports load that module


@dataclass
class Report:
    today: date
    until: date
    asks: list[Ask] = field(default_factory=list)
    calls: list[Call] = field(default_factory=list)
    falls_back: list[Fallback] = field(default_factory=list)
    mentions: int = 0  # lines that name a model and do not choose it
    named: list[Ask] = field(default_factory=list)  # the ones about a model that goes away
    packages: int = 0
    environment: list[str] = field(default_factory=list)
    own_environment: bool = True  # False: the packages of the Python that runs depquiet
    not_installed: list[str] = field(default_factory=list)  # asked for, and not in there
    how: str = ""  # a command that installs them somewhere and reads them
    python: bool = True  # False: the project has none

    @property
    def sure(self) -> bool:
        return bool(self.asks or self.calls)

    def to_dict(self) -> dict[str, Any]:
        def model(m: Model) -> dict[str, Any]:
            return {"model": m.name, "maker": m.maker, "off": m.day.isoformat(), "use": m.use}

        def source(c: Choice) -> dict[str, Any]:
            return {"file": c.path, "line": c.line, "in": c.owner, "code": c.text}

        return {
            "today": self.today.isoformat(),
            "until": self.until.isoformat(),
            "dates_checked": _table()["checked"],
            "asks": [{"where": a.where, **model(a.model)} for a in self.asks],
            "calls": [
                {
                    **{"where": c.where, "call": c.text},
                    **{"package": c.package, "version": c.version},
                    **model(c.choice.model),
                    "source": source(c.choice),
                }
                for c in self.calls
            ],
            "falls_back": [
                {
                    **{"package": f.package, "version": f.version},
                    **model(f.choice.model),
                    **{"source": source(f.choice), "more": f.more, "loaded": f.loaded},
                }
                for f in self.falls_back
            ],
            "mentions": self.mentions,
            "named": [{"where": a.where, **model(a.model)} for a in self.named],
            "packages_read": self.packages,
            "environment": self.environment,
            "own_environment": self.own_environment,
            "not_installed": self.not_installed,
        }


def _own_files(
    project: Path, exclude: Sequence[str], also: Set[str] = frozenset()
) -> Iterator[tuple[Path, str]]:
    """The code and the settings of the project, without its tests and lockfiles."""
    code = _CODE | also
    for path in sorted(_source_files(project, code | _ENV)):
        rel = path.relative_to(project)
        settings = path.name.startswith((".env", "Dockerfile"))
        if (path.suffix not in code and not settings) or _LOCKS.search(path.name):
            continue
        if is_test_path(rel) or any(fnmatch(rel.as_posix(), pattern) for pattern in exclude):
            continue
        try:
            data = path.read_bytes()
        except OSError:
            continue
        if len(data) <= _LARGEST:
            yield rel, data.decode("utf-8", "replace")


def _asks(rel: Path, text: str, until: date) -> tuple[list[Ask], list[Ask]]:
    """Where a file of the project chooses a model, and the other lines that name one."""
    quoted, bare, chosen = _patterns()
    if not any(stem.lstrip(b"\"'/:").decode() in text for stem in _stems()):
        return [], []
    hidden = _doc_lines(text) if rel.suffix == ".py" else set()
    named = bare if rel.suffix in _SETTINGS or rel.name.startswith(".env") else quoted
    asks: list[Ask] = []
    others: list[Ask] = []
    for number, line in enumerate(text.splitlines(), 1):
        if number in hidden or len(line) > 2000:
            continue
        line = _COMMENT.sub("", line)
        names = dict.fromkeys(m["name"] for m in chosen.finditer(line))
        models = [known()[name] for name in names if name in known()]
        for model in models:
            if model.day <= until:
                asks.append(Ask(f"{rel.as_posix()}:{number}", model))
        if not models:
            found = dict.fromkeys(m["name"] for m in named.finditer(line))
            others += [Ask(f"{rel.as_posix()}:{number}", known()[name]) for name in found]
    return asks, others


def _doc_lines(text: str) -> set[int]:
    """The lines of a Python file that are documentation."""
    lines: set[int] = set()
    tree = _parsed(text)
    for n in ast.walk(tree) if tree else ():
        if (
            isinstance(n, ast.Module | ast.ClassDef | ast.FunctionDef | ast.AsyncFunctionDef)
            and n.body
            and isinstance(n.body[0], ast.Expr)
            and isinstance(n.body[0].value, ast.Constant)
        ):
            doc = n.body[0]
            lines.update(range(doc.lineno, (doc.end_lineno or doc.lineno) + 1))
    return lines


def _calls(
    trees: dict[str, ast.Module], env: Environment, packages: list[Package], until: date
) -> list[Call]:
    """The calls that say nothing about the model, to packages that then choose one."""
    by_name: dict[str, list[tuple[Package, Choice]]] = defaultdict(list)
    for package in packages:
        for name, choices in package.callables.items():
            by_name[name] += [(package, c) for c in choices]
    out = []
    for rel, tree in trees.items():
        aliases = _aliases(tree)
        kinds = _kinds(tree, aliases)
        for n in ast.walk(tree):
            if not isinstance(n, ast.Call):
                continue
            origin, _, name = _dotted(n.func, aliases).rpartition(".")
            if isinstance(n.func, ast.Attribute) and (made := kinds.get(ast.unparse(n.func.value))):
                origin, _, name = made.rpartition(".")  # client = meilisearch.Client(...)
                name = f"{name}.{n.func.attr}"
            if not origin or name not in by_name:
                continue
            root = _root(env, origin)
            same = [(p, c) for p, c in by_name[name] if _root(env, c.module) == root]
            near = [(p, c) for p, c in same if f"{c.module}.".startswith(f"{origin}.")]
            for package, choice in (near or same)[:1]:
                if choice.model.day <= until and _leaves_it(n, choice):
                    given = [*("..." for _ in n.args), *(f"{k.arg}=..." for k in n.keywords)]
                    text = f"{ast.unparse(n.func)}({', '.join(given)})"
                    where = f"{rel}:{n.lineno}"
                    out.append(Call(where, text, package.name, package.version, choice))
    return out


def _kinds(tree: ast.Module, aliases: dict[str, str]) -> dict[str, str]:
    """What each name of a file holds, when it is made only once: ``client`` a ``pkg.Client``."""
    found: dict[str, set[str]] = defaultdict(set)
    for n in ast.walk(tree):
        if isinstance(n, ast.Assign | ast.AnnAssign) and n.value is not None:
            made = _dotted(n.value.func, aliases) if isinstance(n.value, ast.Call) else ""
            for target in n.targets if isinstance(n, ast.Assign) else [n.target]:
                if isinstance(target, ast.Name | ast.Attribute):
                    found[ast.unparse(target)].add(made)
        elif isinstance(n, ast.withitem) and isinstance(n.optional_vars, ast.Name):
            value = n.context_expr
            made = _dotted(value.func, aliases) if isinstance(value, ast.Call) else ""
            found[n.optional_vars.id].add(made)
    return {name: min(made) for name, made in found.items() if len(made) == 1 and "" not in made}


def _at(where: str) -> tuple[str, int]:
    """``app.py:12``, in an order where 4 comes before 12."""
    path, _, line = where.rpartition(":")
    return path, int(line)


def _aliases(tree: ast.Module) -> dict[str, str]:
    out: dict[str, str] = {}
    for n in ast.walk(tree):
        if isinstance(n, ast.Import):
            for a in n.names:
                top = a.name.split(".")[0]
                out[a.asname or top] = a.name if a.asname else top
        elif isinstance(n, ast.ImportFrom) and not n.level and n.module:
            for a in n.names:
                out[a.asname or a.name] = f"{n.module}.{a.name}"
    return out


def _dotted(node: ast.expr, aliases: dict[str, str]) -> str:
    """``openai.ChatOpenAI`` for a name that came from an import; else nothing."""
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if not isinstance(node, ast.Name) or node.id not in aliases:
        return ""
    return ".".join([aliases[node.id], *reversed(parts)])


def _root(env: Environment, module: str) -> str:
    """The first package of a dotted name that has code: ``llama_index.llms.openai``."""
    for prefix in _prefixes(module):
        found = env.find(prefix)
        if found is None or found.path is not None:
            return prefix
    return module


def _leaves_it(call: ast.Call, choice: Choice) -> bool:
    """Whether a call says nothing about the model, nor about where to ask for it."""
    if any(isinstance(a, ast.Starred) for a in call.args):
        return False
    if choice.kind == "field" and call.args:
        return False
    if 0 <= choice.place < len(call.args):
        return False
    return not any(
        k.arg is None or k.arg in choice.names or _CHOOSES.search(k.arg) or _UNKNOWN.search(k.arg)
        for k in call.keywords
    )


def _loaded(trees: Iterable[ast.Module], env: Environment, wanted: set[str]) -> set[str]:
    """Which of the ``wanted`` modules the project's imports load."""
    seen: set[str] = set()
    queue: deque[str] = deque()

    def add(name: str) -> None:
        for prefix in _prefixes(name):
            if prefix not in seen:
                if env.find(prefix) is None:
                    return
                seen.add(prefix)
                queue.append(prefix)

    for tree in trees:
        for n in ast.walk(tree):
            if isinstance(n, ast.Import | ast.ImportFrom):
                for name in _named(n, ""):
                    add(name)
    while queue and not wanted <= seen:
        module = env.find(queue.popleft())
        if module is None or module.path is None:
            continue
        try:
            loaded = _parsed(module.path.read_text("utf-8", "replace"))
        except OSError:
            continue
        for n in _at_import(loaded) if loaded else ():
            for name in _named(n, module.package_name):
                add(name)
    return seen & wanted


def _named(n: ast.Import | ast.ImportFrom, package: str) -> Iterator[str]:
    """The modules an import can load: for ``from a import b``, ``a`` and maybe ``a.b``."""
    if isinstance(n, ast.Import):
        yield from (a.name for a in n.names)
    elif base := _resolve(n.module, n.level, package):
        yield base
        yield from (f"{base}.{a.name}" for a in n.names if a.name != "*")


def _at_import(tree: ast.Module) -> Iterator[ast.Import | ast.ImportFrom]:
    """The imports that run when the module is imported."""
    todo: list[ast.AST] = list(tree.body)
    while todo:
        n = todo.pop()
        if isinstance(n, ast.Import | ast.ImportFrom):
            yield n
        elif isinstance(n, ast.If) and _is_type_checking(n.test):
            todo += n.orelse
        elif not isinstance(n, ast.FunctionDef | ast.AsyncFunctionDef | ast.expr):
            todo += ast.iter_child_nodes(n)


# ------------------------------------------------------------------- the report


def packages_in(environment: Path) -> list[Path]:
    """The folders of a virtual environment that hold its packages."""
    return _venv_sites(environment)


def _sites(project: Path, environment: Path | None) -> tuple[list[Path], bool]:
    """The folders with the installed packages, and whether they are the project's."""
    if environment is not None:
        return packages_in(environment), True
    if own := [s for name in (".venv", "venv", "env", ".env") for s in _venv_sites(project / name)]:
        return own, True
    for variable in ("VIRTUAL_ENV", "CONDA_PREFIX"):
        if (active := os.environ.get(variable)) and (found := _venv_sites(Path(active))):
            return found, True
    return site_dirs(project), False


_MANIFESTS = ("pyproject.toml", "setup.py", "setup.cfg", "requirements.txt")
_OF_ANOTHER = re.compile(r"(^|/)(examples?|samples?|demos?|docs?|templates?|benchmarks?)/")


def _asked(project: Path) -> tuple[set[str], str]:
    """The packages that a project needs to run, and a command that reads them."""
    all_of_it = written(project)
    needed = [
        w
        for w in all_of_it.wanted
        if w.name not in all_of_it.packages
        and ", " not in w.where  # an extra or a group
        and only_for(w.marker) == ""
        and not is_tooling_requirements(Path(w.where.partition(":")[0]))
    ]
    first = [w for w in needed if "/" not in w.where.removeprefix("requirements/")]
    if not any((project / name).is_file() for name in _MANIFESTS):  # a repository with many
        first = first or [w for w in needed if not _OF_ANOTHER.search(w.where)]
    files = sorted({w.where.partition(":")[0] for w in first})
    how = ""
    if (project / "uv.lock").is_file():
        how = "uv run --with depquiet depquiet models"
    elif (project / "poetry.lock").is_file():
        how = 'depquiet models --env "$(poetry env info --path)"'
    elif files and files[0].endswith(".txt"):
        how = f"uvx --with-requirements {files[0]} depquiet models"
    elif files == ["pyproject.toml"]:
        how = "uvx --with . depquiet models"
    return {w.name for w in first}, how


def read(
    project: Path,
    *,
    within: int = WITHIN,
    environment: Path | None = None,
    exclude: Sequence[str] = (),
    today: date | None = None,
) -> Report:
    """Read a project and the packages it installed."""
    today = today or date.today()
    report = Report(today, today + timedelta(days=within))
    trees: dict[str, ast.Module] = {}
    for rel, text in _own_files(project, exclude):
        asks, others = _asks(rel, text, report.until)
        report.asks += asks
        report.mentions += len({a.where for a in others})
        report.named += [a for a in others if a.model.day <= report.until]
        if rel.suffix == ".py" and (tree := _parsed(text)):
            trees[rel.as_posix()] = tree
    sites, report.own_environment = _sites(project, environment)
    asked, report.how = _asked(project)
    if not report.own_environment and not asked and not trees:
        sites, report.python = [], False  # what this computer has is of something else
    report.environment = [str(s) for s in sites]
    dists = sorted(
        (d for s in sites for d in _dists(s).values()), key=lambda d: (len(d.name), d.name)
    )
    report.packages = len(dists)
    report.not_installed = sorted(asked - {pep503(d.name) for d in dists})
    claimed: set[Path] = set()
    packages = [package for d in dists if (package := Package(d, claimed)).choices]
    env = Environment(sites)
    report.calls = _calls(trees, env, packages, report.until)
    report.calls.sort(key=lambda c: (c.choice.model.order(today), _at(c.where)))
    told = {(c.package, c.choice.model.name) for c in report.calls}
    groups: dict[tuple[str, str, str], list[Choice]] = defaultdict(list)
    for p in packages:
        for c in p.choices:
            if c.model.day <= report.until and (p.name, c.model.name) not in told:
                groups[p.name, p.version, c.model.name].append(c)
    loaded = _loaded(trees.values(), env, {c.module for listed in groups.values() for c in listed})
    for (name, version, _), listed in groups.items():
        first = min(
            listed,
            key=lambda c: (c.module not in loaded, c.kind in ("constant", "other"), c.path, c.line),
        )
        now = first.module in loaded
        report.falls_back.append(Fallback(name, version, first, len(listed) - 1, now))
    report.falls_back.sort(key=lambda f: (not f.loaded, f.choice.model.order(today), f.package))
    return report


_INDENT: dict[str, Any] = {
    **{"initial_indent": "      ", "subsequent_indent": "      "},
    **{"break_on_hyphens": False, "break_long_words": False},
}


def lines(report: Report, *, everything: bool = False) -> Iterator[str]:
    """The report, for people."""
    today, shown = report.today, 10_000 if everything else SHOWN

    def recommended(model: Model) -> str:
        return f" ({model.maker} recommends {model.use})" if model.use else ""

    if report.asks:
        yield "Your code asks for models that go away:"
        by_model: dict[Model, list[Ask]] = defaultdict(list)
        for a in report.asks:
            by_model[a.model].append(a)
        for model, places in sorted(by_model.items(), key=lambda x: x[0].order(today)):
            yield f"  {model.name}, {model.when(today)}{recommended(model)}"
            listed = [a.where for a in places[:shown]]
            if len(places) > shown:
                listed.append(f"{len(places) - shown} more (--all)")
            yield from textwrap.wrap(", ".join(listed), 100, **_INDENT)
        yield ""
    if report.calls:
        yield "Your code chooses no model here, and the package asks for one that goes away:"
        for call in report.calls:
            model, c = call.choice.model, call.choice
            yield f"  {call.where}  {call.text}"
            yield f"      {call.package} {call.version} asks for {model.name}, {model.when(today)}"
            yield f"      {c.path}:{c.line}{recommended(model)}"
        yield ""
    now = [f for f in report.falls_back if f.loaded or everything]
    if now:
        yield "Packages that use one when nobody chooses. Make sure that you do:"
        for f in now:
            model, c = f.choice.model, f.choice
            more = f" and {f.more} more place{'s' * (f.more > 1)}" if f.more else ""
            aside = "" if f.loaded else ", which your code does not load at the start"
            yield f"  {f.package} {f.version}  {model.name}, {model.when(today)}"
            yield f"      {c.path}:{c.line}{more}{aside}"
        yield ""
    day = f"{report.until.day} {report.until:%B %Y}"
    if not report.asks and not report.calls and not now:
        if report.named:
            yield f"I found no place that chooses a model that goes away before {day}."
        else:
            no = "Your files name no model" if report.not_installed else "No model"
            yield f"{no} that goes away before {day}."
        yield ""
    if report.named:
        count = len({a.where for a in report.named})
        rest_of = "other " if report.asks else ""
        yield (
            f"{count} {rest_of}line{'s name' if count > 1 else ' names'} one that goes away, and I "
            "cannot tell whether your code asks for it:"
        )
        by_name: dict[Model, list[str]] = defaultdict(list)
        for a in report.named:
            by_name[a.model].append(a.where)
        told_of = sorted(by_name.items(), key=lambda x: x[0].order(today))
        for model, wheres in told_of[:shown]:
            listed = wheres[: max(shown // 2, 1)]
            if len(wheres) > len(listed):
                listed.append(f"{len(wheres) - len(listed)} more (--all)")
            yield from textwrap.wrap(f"{model.name}: {', '.join(listed)}", 100, **_INDENT)
        if len(told_of) > shown:
            more_models = len(told_of) - shown
            yield f"      and {more_models} more model{'s' * (more_models > 1)} (--all)"
        yield ""
    rest = sorted({f.package for f in report.falls_back if not f.loaded}, key=str.lower)
    if rest and not everything:
        names = ", ".join(rest[:6]) + (f" and {len(rest) - 6} more" if len(rest) > 6 else "")
        yield from textwrap.wrap(
            f"{names} {'has' if len(rest) == 1 else 'have'} more, in modules that your code does "
            "not load at the start (--all).",
            100,
        )
    if report.not_installed:
        missing = report.not_installed
        names = ", ".join(missing[:5]) + (f" and {len(missing) - 5} more" * (len(missing) > 5))
        yield from textwrap.wrap(
            f"NOT CHECKED, because they are not installed where I can see them: {names}. A package "
            "chooses a model too, when your code does not.",
            100,
        )
        if report.how:
            yield f"To read them: {report.how}"
        yield "If you have them in another place: --env DIR."
        yield ""
    if report.own_environment:
        yield f"Read {report.packages} installed packages. Nothing was run."
    elif not report.python:
        yield "Read your files. There is no Python in this project, so no package was read."
    elif not report.not_installed:
        one = report.packages == 1
        yield "This project has no environment of its own here (.venv), so I read the"
        yield f"{report.packages} package{'s' * (not one)} of the Python that runs depquiet."
        yield "If yours are elsewhere: --env DIR."
    checked = date.fromisoformat(_table()["checked"])
    yield f"Dates: OpenAI, Anthropic and Google, {checked.day} {checked:%B %Y}, for their own APIs."
    yield "Azure, Bedrock and Vertex have others."
