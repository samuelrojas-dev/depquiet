"""Which functions a fix changes, and whether anything the project loads refers to them.

``fixevidence`` answers at the level of modules: the fix changes
``urllib3/response.py``, and the project's imports load it. Most loaded modules
are full of code nobody calls, so this goes one level down:

1. The fix's diff, from the commit and its first parent (GitHub's raw files),
   mapped to the functions that hold the changed lines. Every changed function
   counts, a superset of the vulnerable one: no model guesses which it is.
2. Those functions are looked up in the installed (vulnerable) version.
3. Inside the vulnerable package, every function that refers to a changed one
   by name joins the set, until nothing new joins: ``read`` calls ``_decode``.
4. The set is searched for in everything else that can run: the project's code
   and every other module its imports load, now or later. A reference by name
   anywhere (a call, an attribute, a string) counts.

It is conservative. Matching is by name, not type: any ``.read`` counts for
``HTTPResponse.read``. A changed ``__init__`` or other dunder stands for its
class. A change at module level runs at import. A changed function with a
decorator that may register it (``@app.route``), or a package or project that
looks attributes up by a computed name (``getattr(obj, name)``), makes the
answer "can't tell", never "not referenced".
"""

from __future__ import annotations

import ast
import difflib
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path

# Decorators that do not register the function anywhere: it still runs only
# when something calls it by name.
_PLAIN_DECORATORS = {
    "property",
    "staticmethod",
    "classmethod",
    "cached_property",
    "cache",
    "lru_cache",
    "wraps",
    "contextmanager",
    "asynccontextmanager",
    "abstractmethod",
    "overload",
    "override",
    "final",
    "deprecated",
    "setter",
    "getter",
    "deleter",
    "total_ordering",
    "dataclass",
    "runtime_checkable",
    "no_type_check",
}

Fetch = Callable[[str], str | None]  # raw file URL -> text


@dataclass
class SymbolEvidence:
    """verdict: referenced, not_referenced or unknown."""

    verdict: str
    detail: str
    changed: list[str] = field(default_factory=list)  # "urllib3.response.HTTPResponse._decode"
    callers: list[str] = field(default_factory=list)  # package functions that reach them
    where: str = ""  # first reference found outside the package

    def to_dict(self) -> dict[str, object]:
        return {
            "verdict": self.verdict,
            "detail": self.detail,
            "changed": self.changed,
            "callers": self.callers,
            "where": self.where,
        }


# ------------------------------------------------------------------ the diff


@dataclass
class _Def:
    qualname: str
    start: int  # first line, decorators included
    end: int
    kind: str  # "function" or "class"
    decorators: list[str] = field(default_factory=list)


def _defs(tree: ast.AST) -> list[_Def]:
    """Every function and class with its line span, innermost last."""
    out: list[_Def] = []

    def walk(body: Iterable[ast.stmt], prefix: str) -> None:
        for node in body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                name = f"{prefix}{node.name}"
                start = min([node.lineno, *(d.lineno for d in node.decorator_list)])
                kind = "class" if isinstance(node, ast.ClassDef) else "function"
                decorators = [_decorator_name(d) for d in node.decorator_list]
                out.append(_Def(name, start, node.end_lineno or node.lineno, kind, decorators))
                walk(node.body, f"{name}.")
            elif isinstance(node, (ast.If, ast.Try, ast.With, ast.For, ast.While)):
                # A def under ``if TYPE_CHECKING:`` or ``try:`` is still a module-level def.
                for block in ("body", "orelse", "finalbody", "handlers"):
                    for child in getattr(node, block, []) or []:
                        walk([child] if isinstance(child, ast.stmt) else child.body, prefix)

    walk(getattr(tree, "body", []), "")
    return out


def _decorator_name(node: ast.expr) -> str:
    while isinstance(node, ast.Call):
        node = node.func
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Name):
        return node.id
    return ""


def _enclosing(defs: list[_Def], line: int) -> _Def | None:
    inside = [d for d in defs if d.start <= line <= d.end]
    return max(inside, key=lambda d: d.start) if inside else None


def _trivial(line: str) -> bool:
    text = line.strip()
    return not text or text.startswith("#")


@dataclass
class Change:
    """What a fix changes in one module, read from the diff."""

    functions: set[str] = field(default_factory=set)  # qualnames in the vulnerable version
    classes: set[str] = field(default_factory=set)  # class bodies changed outside methods
    module_level: list[int] = field(default_factory=list)  # changed lines run at import
    unparsed: bool = False


def diff_change(old: str, new: str) -> Change:
    """The functions, class bodies and module-level code a fix changes.

    Lines are mapped in the version before the fix; lines the fix adds are
    mapped in the fixed version, and count only for code that existed before
    (a brand-new helper matters through the existing code that calls it).
    """
    change = Change()
    try:
        old_tree, new_tree = ast.parse(old), ast.parse(new)
    except (SyntaxError, ValueError):
        change.unparsed = True
        return change
    old_defs, new_defs = _defs(old_tree), _defs(new_tree)
    old_names = {d.qualname for d in old_defs}
    old_lines, new_lines = old.splitlines(), new.splitlines()
    old_imports = _import_lines(old_tree)
    new_imports = _import_lines(new_tree)

    def mark(defs: list[_Def], line: int, text: str, imports: set[int], existed: bool) -> None:
        if _trivial(text) or line in imports:
            return
        found = _enclosing(defs, line)
        if found is None:
            change.module_level.append(line)
        elif not existed and found.qualname not in old_names:
            # Inside a function the fix adds: what calls it changed too.
            outer = _outer_existing(defs, line, old_names)
            if outer is not None:
                _add(change, outer)
        elif found.kind == "function":
            change.functions.add(found.qualname)
        else:
            change.classes.add(found.qualname)

    matcher = difflib.SequenceMatcher(None, old_lines, new_lines, autojunk=False)
    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag == "equal":
            continue
        for i in range(i1, i2):
            mark(old_defs, i + 1, old_lines[i], old_imports, True)
        for j in range(j1, j2):
            mark(new_defs, j + 1, new_lines[j], new_imports, False)
    return change


def _outer_existing(defs: list[_Def], line: int, existed: set[str]) -> _Def | None:
    inside = sorted((d for d in defs if d.start <= line <= d.end), key=lambda d: d.start)
    known = [d for d in inside if d.qualname in existed]
    return known[-1] if known else None


def _add(change: Change, found: _Def) -> None:
    if found.kind == "function":
        change.functions.add(found.qualname)
    else:
        change.classes.add(found.qualname)


def _import_lines(tree: ast.AST) -> set[int]:
    """Lines of module-level imports: a fix that adds ``import re`` changes no behavior there."""
    out: set[int] = set()
    for node in getattr(tree, "body", []):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            out.update(range(node.lineno, (node.end_lineno or node.lineno) + 1))
    return out


# ------------------------------------------------------------- references


@dataclass(frozen=True)
class Ref:
    """One use of a name: ``foo``, ``mod.foo``, ``self.foo``, or ``x.foo`` (base "?")."""

    kind: str  # "name", "attr" or "string"
    name: str
    base: str = ""  # for attr: "self", "cls", "super", a dotted name, or "?"
    line: int = 0
    called: bool = False  # for attr: x.name(...), not a read of x.name


@dataclass
class Reading:
    """What one module defines, imports and refers to, by function."""

    name: str
    package: str = ""  # for relative imports
    imports: dict[str, str] = field(default_factory=dict)  # local name -> absolute dotted
    defined: set[str] = field(default_factory=set)  # top-level defs, classes, assignments
    classes: dict[str, list[str]] = field(default_factory=dict)  # class qualname -> bases
    functions: dict[str, list[Ref]] = field(default_factory=dict)
    owner: dict[str, str] = field(default_factory=dict)  # function qualname -> its class
    decorators: dict[str, list[str]] = field(default_factory=dict)
    module_level: list[Ref] = field(default_factory=list)  # runs at import
    imported_modules: set[str] = field(default_factory=set)
    stars: list[str] = field(default_factory=list)  # from mod import *
    dynamic: list[int] = field(default_factory=list)  # getattr(x, <computed>)
    prefixes: set[str] = field(default_factory=set)  # getattr(x, "visit_" + name)
    parsed: bool = True


_IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_NAME_STRING = re.compile(r"[A-Za-z_][\w.]*(:[A-Za-z_][\w.]*)?")


def read_module(text: str, name: str = "", package: bool = False) -> Reading:
    """A module's imports, definitions, and the names each of its functions uses."""
    reading = Reading(name, name if package else name.rpartition(".")[0])
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError):
        reading.parsed = False
        return reading
    docstrings = _docstring_nodes(tree)

    def refs_in(nodes: Iterable[ast.AST], into: list[Ref], local: set[str] | None = None) -> None:
        local = local or set()
        called: set[int] = set()
        named: set[int] = set()  # strings given to getattr and friends
        computed: dict[int, int] = {}  # getattr(x, <computed>) -> line
        bound: dict[str, int] = {}  # f = getattr(x, <computed>)
        called_names: set[str] = set()
        for root in nodes:
            for node in ast.walk(root):
                if isinstance(node, ast.Call):
                    called.add(id(node.func))
                    if isinstance(node.func, ast.Name):
                        called_names.add(node.func.id)
                    if _dynamic(node, reading):
                        computed[id(node)] = node.lineno
                    if _decorator_name(node.func) in _BY_NAME:
                        named.update(id(a) for a in node.args)
                elif isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
                    for target in node.targets:
                        if isinstance(target, ast.Name):
                            bound[target.id] = id(node.value)
                elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
                    if node.id not in local:  # a parameter or variable hides the global
                        into.append(Ref("name", node.id, line=node.lineno))
                elif isinstance(node, ast.Attribute) and isinstance(node.ctx, ast.Load):
                    into.append(
                        Ref(
                            "attr",
                            node.attr,
                            _base(node.value, local),
                            node.lineno,
                            id(node) in called,
                        )
                    )
                elif (
                    isinstance(node, ast.Constant)
                    and isinstance(node.value, str)
                    and id(node) not in docstrings
                    and _NAME_STRING.fullmatch(node.value)
                    and (id(node) in named or ":" in node.value or "." in node.value)
                ):
                    # getattr(x, "name"), "pkg.mod:func" entry points, dotted paths.
                    # Not any string: kwargs.pop("request") calls nothing.
                    for word in _IDENT.findall(node.value):
                        into.append(Ref("string", word, "?", node.lineno))
                elif isinstance(node, (ast.Import, ast.ImportFrom)):
                    _imports(node, reading)
        # A computed lookup is dispatch only when what it finds is called:
        # getattr(self, name)(...), or f = getattr(...) then f(...). Copying
        # attributes for pickling (requests' __getstate__) calls nothing.
        for call_id, line in computed.items():
            if call_id in called or any(bound.get(n) == call_id for n in called_names):
                reading.dynamic.append(line)

    def walk(body: list[ast.stmt], prefix: str, cls: str, in_function: bool) -> None:
        for node in body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                qual = f"{prefix}{node.name}"
                if not prefix:
                    reading.defined.add(node.name)
                used: list[Ref] = []
                refs_in(node.body, used, _locals(node))
                reading.functions[qual] = used
                reading.owner[qual] = cls
                reading.decorators[qual] = [_decorator_name(d) for d in node.decorator_list]
                if not in_function:
                    # Decorators and defaults run when the def runs, at import.
                    refs_in(node.decorator_list, reading.module_level)
                    defaults = [d for d in node.args.defaults + node.args.kw_defaults if d]
                    refs_in(defaults, reading.module_level)
                walk(node.body, f"{qual}.", "", True)
            elif isinstance(node, ast.ClassDef):
                qual = f"{prefix}{node.name}"
                if not prefix:
                    reading.defined.add(node.name)
                reading.classes[qual] = [b for b in (_dotted(x) for x in node.bases) if b]
                if not in_function:
                    refs_in([*node.decorator_list, *node.bases], reading.module_level)
                    refs_in([k.value for k in node.keywords], reading.module_level)
                walk(node.body, f"{qual}.", qual, in_function)
            elif in_function:
                continue  # already among the enclosing function's names
            elif isinstance(node, (ast.Import, ast.ImportFrom)):
                _imports(node, reading)
            elif _is_all(node):
                continue  # __all__ lists exports; it calls nothing
            elif isinstance(node, (ast.If, ast.Try, ast.With, ast.For, ast.While)):
                heads = [getattr(node, a) for a in ("test", "iter", "target") if hasattr(node, a)]
                heads += [i.context_expr for i in getattr(node, "items", [])]
                refs_in(heads, reading.module_level)
                for block in ("body", "orelse", "finalbody"):
                    walk(getattr(node, block, []) or [], prefix, cls, False)
                for handler in getattr(node, "handlers", []) or []:
                    walk(handler.body, prefix, cls, False)
            else:
                if not prefix:
                    for target in _assigned(node):
                        reading.defined.add(target)
                refs_in([node], reading.module_level)

    walk(tree.body, "", "", False)
    return reading


def _base(node: ast.expr, local: set[str] | None = None) -> str:
    """The object an attribute is read from, as far as it can be named."""
    if isinstance(node, ast.Name):
        if local and node.id in local and node.id not in {"self", "cls"}:
            return "?"  # a variable: its type is unknown
        return node.id
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "super":
        return "super"
    dotted = _dotted(node)
    if dotted and not dotted.startswith(("self.", "cls.")):
        return dotted
    return "?"


# Calls whose string argument names an attribute: getattr(obj, "read").
_BY_NAME = {"getattr", "methodcaller", "attrgetter", "import_module", "__import__"}


def _locals(node: ast.FunctionDef | ast.AsyncFunctionDef) -> set[str]:
    """Names a function binds: parameters and assignments hide globals of that name."""
    args = node.args
    names = {
        a.arg
        for a in [*args.posonlyargs, *args.args, *args.kwonlyargs, args.vararg, args.kwarg]
        if a is not None
    }
    declared: set[str] = set()
    for child in ast.walk(node):
        if child is not node and isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
            names.add(child.name)
        elif isinstance(child, (ast.Global, ast.Nonlocal)):
            declared.update(child.names)
        elif isinstance(child, ast.Name) and isinstance(child.ctx, (ast.Store, ast.Del)):
            names.add(child.id)
        elif isinstance(child, ast.ExceptHandler) and child.name:
            names.add(child.name)
    return names - declared - {"self", "cls"}


def _dotted(node: ast.expr) -> str:
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    return ""


def _assigned(node: ast.stmt) -> list[str]:
    targets = (
        node.targets
        if isinstance(node, ast.Assign)
        else [node.target]
        if isinstance(node, (ast.AnnAssign, ast.AugAssign))
        else []
    )
    return [t.id for t in targets if isinstance(t, ast.Name)]


def _imports(node: ast.Import | ast.ImportFrom, reading: Reading, local_only: bool = False) -> None:
    """Record imports; inside a function they bind no module name but still import."""
    if isinstance(node, ast.Import):
        for alias in node.names:
            reading.imported_modules.add(alias.name)
            if not local_only:
                if alias.asname:
                    reading.imports[alias.asname] = alias.name
                else:
                    top = alias.name.split(".")[0]
                    reading.imports.setdefault(top, top)
        return
    base = node.module or ""
    if node.level:
        parts = reading.package.split(".") if reading.package else []
        keep = len(parts) - (node.level - 1)
        if keep < 0:
            return
        base = ".".join([*parts[:keep], *([node.module] if node.module else [])])
    reading.imported_modules.add(base)
    for alias in node.names:
        if alias.name == "*":
            if base and base not in reading.stars:
                reading.stars.append(base)
            continue
        reading.imported_modules.add(f"{base}.{alias.name}")
        if not local_only:
            reading.imports[alias.asname or alias.name] = f"{base}.{alias.name}"


def _dynamic(call: ast.Call, reading: Reading) -> bool:
    """getattr with a computed name: True when the name is unknown.

    A literal prefix ("visit_" + name) is kept instead: it names the methods it reaches.
    """
    func = call.func
    name = (
        func.id
        if isinstance(func, ast.Name)
        else func.attr
        if isinstance(func, ast.Attribute)
        else ""
    )
    if name not in {"getattr", "methodcaller", "attrgetter"}:
        return False
    index = 1 if name == "getattr" else 0
    if len(call.args) <= index:
        return False
    arg = call.args[index]
    if isinstance(arg, ast.Constant):
        return False
    prefix = ""
    if isinstance(arg, ast.JoinedStr) and arg.values and isinstance(arg.values[0], ast.Constant):
        prefix = str(arg.values[0].value)
    elif (
        isinstance(arg, ast.BinOp)
        and isinstance(arg.op, ast.Add)
        and isinstance(arg.left, ast.Constant)
        and isinstance(arg.left.value, str)
    ):
        prefix = arg.left.value
    if prefix and _IDENT.fullmatch(prefix):
        reading.prefixes.add(prefix)
        return False
    return True


def _is_all(node: ast.stmt) -> bool:
    return "__all__" in _assigned(node)


def _docstring_nodes(tree: ast.AST) -> set[int]:
    out: set[int] = set()
    for node in ast.walk(tree):
        body = getattr(node, "body", None)
        if (
            isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef))
            and body
            and isinstance(body[0], ast.Expr)
            and isinstance(body[0].value, ast.Constant)
            and isinstance(body[0].value.value, str)
        ):
            out.add(id(body[0].value))
    return out


def read_path(path: Path, name: str = "", package: bool = False) -> Reading | None:
    try:
        return read_module(path.read_text(encoding="utf-8", errors="replace"), name, package)
    except OSError:
        return None


# Method names every builtin container, string and file has. ``x.get()`` on an
# object of unknown type is almost always a dict: it counts as a call to a
# changed ``get`` only in a module that imports the changed package.
GENERIC = {
    n
    for t in (dict, list, str, bytes, set, tuple, frozenset, bytearray, int, float, object)
    for n in dir(t)
} | {"read", "readline", "readlines", "write", "writelines", "close", "flush", "seek", "tell"}


# ------------------------------------------------------------------ verdict

Target = tuple[str, str]  # (module, qualname)


class Index:
    """Readings of the vulnerable package and of everything else that can run."""

    def __init__(self, package: dict[str, Reading], others: dict[str, Reading]) -> None:
        self.package = package
        self.modules = {**others, **package}
        self.tops = {m.split(".")[0] for m in package}
        self._ancestors: dict[Target, frozenset[Target]] = {}

    def canonical(self, dotted: str, depth: int = 0) -> Target | None:
        """(module, qualname) a dotted name points to, following re-exports."""
        if depth > 6 or not dotted:
            return None
        parts = dotted.split(".")
        for cut in range(len(parts), 0, -1):
            module = ".".join(parts[:cut])
            if module in self.modules:
                rest = parts[cut:]
                if not rest:
                    return (module, "")
                reading = self.modules[module]
                first = rest[0]
                if first in reading.defined or ".".join(rest) in reading.classes:
                    return (module, ".".join(rest))
                if first in reading.imports:
                    return self.canonical(".".join([reading.imports[first], *rest[1:]]), depth + 1)
                for star in reading.stars:  # from .x import * re-exports x's names
                    star_reading = self.modules.get(star)
                    if star_reading is not None and (
                        first in star_reading.defined or first in star_reading.imports
                    ):
                        return self.canonical(".".join([star, *rest]), depth + 1)
                return (module, ".".join(rest))
        return None

    def resolve(self, reading: Reading, dotted: str) -> Target | None:
        """What a dotted name means inside ``reading``."""
        first, _, rest = dotted.partition(".")
        if first in reading.imports:
            absolute = reading.imports[first] + (f".{rest}" if rest else "")
        elif first in reading.defined or first in reading.classes:
            absolute = f"{reading.name}.{dotted}"
        else:
            for star in reading.stars:
                star_reading = self.modules.get(star)
                if star_reading is not None and (
                    first in star_reading.defined or first in star_reading.imports
                ):
                    return self.canonical(f"{star}.{dotted}")
            absolute = dotted
        return self.canonical(absolute)

    def ancestors_of(self, reading: Reading, qual: str) -> set[Target]:
        """Ancestors of a class in any reading, the project's files included."""
        if reading.name in self.modules:
            return self.ancestors((reading.name, qual))
        out: set[Target] = set()
        for base in reading.classes.get(qual, []):
            found = self.resolve(reading, base)
            if found is not None:
                out |= self.ancestors(found)
        return out

    def bases(self, target: Target) -> list[Target]:
        module, qual = target
        reading = self.modules.get(module)
        if reading is None:
            return []
        out = []
        for base in reading.classes.get(qual, []):
            found = self.resolve(reading, base)
            if found is not None:
                out.append(found)
        return out

    def ancestors(self, target: Target) -> set[Target]:
        if target in self._ancestors:
            return set(self._ancestors[target])
        seen: set[Target] = set()
        queue = [target]
        while queue:
            item = queue.pop()
            if item in seen:
                continue
            seen.add(item)
            queue += self.bases(item)
        self._ancestors[target] = frozenset(seen)
        return seen


def judge(
    changes: dict[str, Change],
    index: Index,
    outside: Iterable[tuple[str, Reading]],
    loaded: set[str],
) -> SymbolEvidence:
    """Whether code that can run refers to what the fix changed.

    ``changes``: changed module -> what changed in it. ``index``: readings of
    the vulnerable package and of other modules. ``outside``: (where, reading)
    for the project's files and every other module that can run. ``loaded``:
    the package's modules the project's imports load, now or later.
    """
    wanted: dict[Target, str] = {}  # target -> why it is wanted
    changed: list[str] = []
    for name, change in changes.items():
        if change.unparsed:
            return SymbolEvidence("unknown", f"can't tell: {name} did not parse.")
        if change.module_level and name in loaded:
            return SymbolEvidence(
                "referenced",
                f"the fix changes code that runs when {name} is imported "
                f"(line {change.module_level[0]}), and the project's imports load it.",
                changed=[f"{name} (module level)"],
                where=name,
            )
        reading = index.package.get(name)
        for qual in sorted(change.functions | change.classes):
            if (
                reading is not None
                and qual not in reading.functions
                and qual not in reading.classes
            ):
                return SymbolEvidence(
                    "unknown",
                    f"can't tell: the installed version has no {name}.{qual} (the code moved).",
                )
            changed.append(f"{name}.{qual}")
            wanted[(name, qual)] = "changed by the fix"
            owner = qual.rpartition(".")[0]
            if _is_dunder(qual.rpartition(".")[2]) and owner:
                # Python calls __iter__, __enter__, __eq__... on any instance.
                wanted.setdefault((name, owner), f"has the changed {qual}")
    if not wanted:
        return SymbolEvidence("unknown", "can't tell: the fix changes no function.")

    families: dict[Target, set[Target]] = {}

    def family(cls: Target) -> set[Target]:
        """The class, its ancestors, and the package's classes that derive from it."""
        if cls not in families:
            related = index.ancestors(cls)
            for module, reading in index.package.items():
                for qual in reading.classes:
                    candidate = (module, qual)
                    if cls in index.ancestors(candidate):
                        related.add(candidate)
            families[cls] = related
        return families[cls]

    def owner_of(target: Target) -> Target | None:
        module, qual = target
        reading = index.modules.get(module)
        cls = reading.owner.get(qual, "") if reading else ""
        return (module, cls) if cls else None

    short: set[str] = set()

    def refresh() -> None:
        short.clear()
        short.update(q.rpartition(".")[2] for _, q in wanted)

    def matches(reading: Reading, ref: Ref, context: str) -> Target | None:
        """The wanted target this reference may reach, if any."""
        # Fast path: only a wanted name, or an alias of one, can reach a wanted target.
        if ref.name not in short and not (
            ref.kind == "name" and reading.imports.get(ref.name, "").rpartition(".")[2] in short
        ):
            return None
        if ref.kind == "name":
            found = index.resolve(reading, ref.name)
            return _wanted_or_constructor(found, wanted)
        if ref.base in {"self", "cls", "super"} and context:
            here = (reading.name, context)
            above = index.ancestors_of(reading, context)
            for module, qual in wanted:
                cls = owner_of((module, qual))
                if (
                    qual.rpartition(".")[2] == ref.name
                    and cls is not None
                    and (cls in above or here in family(cls))
                ):
                    return (module, qual)
            return None
        if ref.base not in {"?", "self", "cls", "super"}:
            found = index.resolve(reading, ref.base)
            if found is not None:
                module, qual = found
                if not qual:  # a module: mod.attr
                    target = index.canonical(f"{module}.{ref.name}")
                    return _wanted_or_constructor(target, wanted)
                for w_module, w_qual in wanted:  # a class: Class.attr
                    cls = owner_of((w_module, w_qual))
                    if (
                        cls is not None
                        and w_qual.rpartition(".")[2] == ref.name
                        and found in family(cls)
                    ):
                        return (w_module, w_qual)
                return None
        # An object of unknown type: any wanted method of that name may be it; a
        # string may name a function too (getattr, dispatch tables, entry points).
        if (
            ref.kind == "attr"
            and not ref.called
            and not any(
                t[1].rpartition(".")[2] == ref.name and _is_property(index, t) for t in wanted
            )
        ):
            return None  # x.name read, not called: data, unless it is a property
        candidates = [
            t
            for t in wanted
            if t[1].rpartition(".")[2] == ref.name
            and (ref.kind == "string" or owner_of(t) is not None)
        ]
        if not candidates:
            return None
        if not reading.name:
            return candidates[0]  # the project's own code: always counts
        if reading.name not in index.package:
            # Another library calls a method on an object it got from the
            # vulnerable package only if it imports that package.
            return candidates[0] if _imports_any(reading, index.tops) else None
        if ref.name not in GENERIC:
            return candidates[0]
        # Inside the package, x.get() is almost always a dict: it counts only in
        # a module that imports the module defining the changed class.
        for target in candidates:
            if _imports_module(reading, target[0]):
                return target
        return None

    # Grow inside the package: a function that may call a wanted one is wanted.
    callers: list[str] = []
    grew = True
    refresh()
    while grew:
        grew = False
        for module, reading in index.package.items():
            for qual, refs in reading.functions.items():
                if (module, qual) in wanted:
                    continue
                context = reading.owner.get(qual, "")
                for ref in refs:
                    hit = matches(reading, ref, context)
                    if hit is not None:
                        wanted[(module, qual)] = f"calls {hit[1]}"
                        owner = reading.owner.get(qual, "")
                        if owner and _is_dunder(qual.rpartition(".")[2]):
                            wanted.setdefault((module, owner), f"has {qual}, which calls {hit[1]}")
                        callers.append(f"{module}.{qual} -> {hit[1]} ({ref.kind} {ref.name})")
                        refresh()
                        grew = True
                        break

    def first_hit(reading: Reading) -> tuple[Ref, Target] | None:
        for ref in reading.module_level:
            hit = matches(reading, ref, "")
            if hit is not None:
                return ref, hit
        for qual, refs in reading.functions.items():
            context = reading.owner.get(qual, "")
            for ref in refs:
                hit = matches(reading, ref, context)
                if hit is not None:
                    return ref, hit
        return None

    # At import: the package's own module-level code, in a module that loads.
    for module in sorted(loaded):
        reading = index.package.get(module)
        if reading is None:
            continue
        for ref in reading.module_level:
            hit = matches(reading, ref, "")
            if hit is not None:
                return SymbolEvidence(
                    "referenced",
                    f"{module} uses {hit[1]} when it is imported (line {ref.line}), and the "
                    "project's imports load it.",
                    changed,
                    callers,
                    f"{module}:{ref.line}",
                )

    dynamic: list[str] = []
    for where, reading in outside:
        found = first_hit(reading)
        if found is not None:
            ref, hit = found
            spot = f"{where}:{ref.line}"
            return SymbolEvidence(
                "referenced",
                f"{spot} uses {ref.name}, which {_reason(hit, wanted)}.",
                changed,
                callers,
                spot,
            )
        if reading.dynamic and where.endswith(".py"):
            dynamic.append(f"{where}:{reading.dynamic[0]}")
    for module, reading in index.package.items():
        if module not in loaded:
            continue
        for prefix in reading.prefixes:
            hits = sorted(q for _, q in wanted if q.rpartition(".")[2].startswith(prefix))
            if hits:
                return SymbolEvidence(
                    "referenced",
                    f"{module} looks up attributes named {prefix}…, like {hits[0]}.",
                    changed,
                    callers,
                    module,
                )
        if reading.dynamic:
            dynamic.append(f"{module}:{reading.dynamic[0]}")
    registered = [
        f"{module}.{qual}"
        for (module, qual) in wanted
        for decorators in [index.modules[module].decorators.get(qual, [])]
        if any(d and d not in _PLAIN_DECORATORS for d in decorators)
    ]
    if registered:
        return SymbolEvidence(
            "unknown",
            f"can't tell: {sorted(registered)[0]} has a decorator that may register it.",
            changed,
            callers,
        )
    if dynamic:
        return SymbolEvidence(
            "unknown",
            f"can't tell: {dynamic[0]} looks up an attribute by a computed name.",
            changed,
            callers,
        )
    return SymbolEvidence("not_referenced", _nothing_refers(changed, callers), changed, callers)


def _is_dunder(name: str) -> bool:
    return len(name) > 4 and name.startswith("__") and name.endswith("__")


def _wanted_or_constructor(found: Target | None, wanted: dict[Target, str]) -> Target | None:
    """A wanted target, or the class whose changed __init__/__new__/__call__ it is."""
    if found is None:
        return None
    if found in wanted:
        return found
    module, qual = found
    for dunder in ("__init__", "__new__", "__call__", "__post_init__"):
        if (module, f"{qual}.{dunder}") in wanted:
            return (module, f"{qual}.{dunder}")
    return None


def _is_property(index: Index, target: Target) -> bool:
    reading = index.modules.get(target[0])
    decorators = reading.decorators.get(target[1], []) if reading else []
    return any(
        d in {"property", "cached_property", "setter", "getter", "deleter"} for d in decorators
    )


def _imports_module(reading: Reading, module: str) -> bool:
    """Whether the module imports ``module`` itself (``from pkg import mod`` counts)."""
    return reading.name == module or any(
        m == module or m.startswith(f"{module}.") for m in reading.imported_modules
    )


def _imports_any(reading: Reading, tops: set[str]) -> bool:
    return any(m.split(".")[0] in tops for m in reading.imported_modules) or (
        reading.name.split(".")[0] in tops
    )


def _reason(hit: Target, wanted: dict[Target, str]) -> str:
    module, qual = hit
    why = wanted[hit]
    return (
        f"the fix changes ({module}.{qual})"
        if why == "changed by the fix"
        else (f"{why} in {module}")
    )


def _nothing_refers(changed: list[str], callers: list[str]) -> str:
    shown = ", ".join(c.rpartition(".")[2] for c in changed[:3])
    more = f" and {len(changed) - 3} more" if len(changed) > 3 else ""
    them = f" or to the {len(callers)} functions of the package that call them" if callers else ""
    return f"nothing the project runs refers to the changed functions ({shown}{more}){them}."
