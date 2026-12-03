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
import itertools
import re
import time
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass, field, replace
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
    probe: dict[str, str] = field(default_factory=dict)  # benchmark measurements only

    def to_dict(self) -> dict[str, object]:
        out: dict[str, object] = {
            "verdict": self.verdict,
            "detail": self.detail,
            "changed": self.changed,
            "callers": self.callers,
            "where": self.where,
        }
        if self.probe:
            out["probe"] = self.probe
        return out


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
    constants: set[str] = field(default_factory=set)  # module-level names assigned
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
    old_statements = _top_statements(old_tree)
    new_statements = _top_statements(new_tree)

    def mark(
        defs: list[_Def], line: int, text: str, statements: list[_Statement], existed: bool
    ) -> None:
        if _trivial(text):
            return
        found = _enclosing(defs, line)
        if found is None:
            statement = next((st for st in statements if st.start <= line <= st.end), None)
            kind = statement.kind if statement else "code"
            if kind == "constant" and statement is not None:
                # A changed constant matters where it is used, not at import.
                change.constants.update(statement.names)
            elif kind == "code":
                change.module_level.append(line)
            # import, metadata (__version__, __all__, docstring), __main__ and
            # TYPE_CHECKING blocks change nothing the project runs at import.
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
            mark(old_defs, i + 1, old_lines[i], old_statements, True)
        for j in range(j1, j2):
            mark(new_defs, j + 1, new_lines[j], new_statements, False)
    # A constant the fix adds is new; only those that existed were changed.
    old_constants = {n for st in old_statements if st.kind == "constant" for n in st.names}
    change.constants &= old_constants
    return change


@dataclass
class _Statement:
    start: int
    end: int
    kind: str  # import, meta, constant, code, main
    names: list[str] = field(default_factory=list)


_META = {"__all__", "__version__", "__version_info__", "__author__", "__license__", "__copyright__"}


def _top_statements(tree: ast.AST) -> list[_Statement]:
    """Module-level statements outside functions and classes, innermost first."""
    out: list[_Statement] = []

    def visit(body: list[ast.stmt], blocked: str = "") -> None:
        for node in body:
            end = node.end_lineno or node.lineno
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            if blocked:
                out.append(_Statement(node.lineno, end, blocked))
            elif isinstance(node, (ast.Import, ast.ImportFrom)):
                out.append(_Statement(node.lineno, end, "import"))
            elif isinstance(node, ast.If) and _is_main_or_typing(node.test):
                out.append(_Statement(node.lineno, node.lineno, "main"))
                visit(node.body, "main")
                visit(node.orelse)
            elif isinstance(node, (ast.If, ast.Try, ast.With, ast.For, ast.While)):
                head_end = node.body[0].lineno - 1 if node.body else end
                out.append(_Statement(node.lineno, max(node.lineno, head_end), "code"))
                visit(node.body)
                visit(getattr(node, "orelse", []) or [])
                visit(getattr(node, "finalbody", []) or [])
                for handler in getattr(node, "handlers", []) or []:
                    out.append(_Statement(handler.lineno, handler.lineno, "import"))
                    visit(handler.body)
            elif isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant):
                out.append(_Statement(node.lineno, end, "meta"))  # a docstring
            elif isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
                names = _assigned(node)
                if names and all(n in _META for n in names):
                    out.append(_Statement(node.lineno, end, "meta"))
                elif names and isinstance(node, (ast.Assign, ast.AnnAssign)):
                    out.append(_Statement(node.lineno, end, "constant", names))
                else:
                    out.append(_Statement(node.lineno, end, "code"))
            else:
                out.append(_Statement(node.lineno, end, "code"))

    visit(getattr(tree, "body", []))
    # Innermost first: a statement inside ``try:`` wins over the ``try`` line span.
    return sorted(out, key=lambda st: st.end - st.start)


def _is_main_or_typing(test: ast.expr) -> bool:
    """``if __name__ == "__main__":`` or ``if TYPE_CHECKING:``: not run on import."""
    if isinstance(test, ast.Name) and test.id == "TYPE_CHECKING":
        return True
    if isinstance(test, ast.Attribute) and test.attr == "TYPE_CHECKING":
        return True
    return (
        isinstance(test, ast.Compare)
        and isinstance(test.left, ast.Name)
        and test.left.id == "__name__"
        and any(isinstance(c, ast.Constant) and c.value == "__main__" for c in test.comparators)
    )


def _outer_existing(defs: list[_Def], line: int, existed: set[str]) -> _Def | None:
    inside = sorted((d for d in defs if d.start <= line <= d.end), key=lambda d: d.start)
    known = [d for d in inside if d.qualname in existed]
    return known[-1] if known else None


def _add(change: Change, found: _Def) -> None:
    if found.kind == "function":
        change.functions.add(found.qualname)
    else:
        change.classes.add(found.qualname)


# ------------------------------------------------------------- references


@dataclass(frozen=True)
class Ref:
    """One use of a name: ``foo``, ``mod.foo``, ``self.foo``, or ``x.foo`` (base "?")."""

    kind: str  # "name", "attr" or "string"
    name: str
    base: str = ""  # for attr: "self", "cls", "super", a dotted name, or "?"
    line: int = 0
    called: bool = False  # name(...) or x.name(...), not a read of the object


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
    module_level: list[Ref] = field(default_factory=list)  # called at import
    # Passed, not called, at import: Image.register_save("AVIF", _save). It runs
    # when the registry is used for that key: can't tell from the code.
    registrations: list[Ref] = field(default_factory=list)
    imported_modules: set[str] = field(default_factory=set)
    stars: list[str] = field(default_factory=list)  # from mod import *
    # Module-level NAME = <expression>: the names it is built from. A name
    # built from a changed constant or class (decode = Decoder()) stands for it.
    assignments: dict[str, list[Ref]] = field(default_factory=dict)
    _names: set[str] | None = None

    def names(self) -> set[str]:
        """Every name it refers to or imports: a quick test before reading refs."""
        if self._names is None:
            found = {r.name for r in [*self.module_level, *self.registrations]}
            for refs in self.functions.values():
                found.update(r.name for r in refs)
            found.update(self.imports)
            for refs in self.assignments.values():
                found.update(r.name for r in refs)
            self._names = found
        return self._names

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
        metadata: set[int] = set()  # setup.__doc__: reads the object, calls nothing
        for root in nodes:
            for node in ast.walk(root):
                if (
                    isinstance(node, ast.Attribute)
                    and _is_dunder(node.attr)
                    and isinstance(node.value, ast.Name)
                ):
                    metadata.add(id(node.value))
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
                    if node.id not in local and id(node) not in metadata:
                        # a parameter or variable hides the global
                        into.append(
                            Ref("name", node.id, line=node.lineno, called=id(node) in called)
                        )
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

    def at_import(refs: list[Ref], assigned: bool) -> None:
        """What a module-level statement calls runs at import; what it passes is registered."""
        for ref in refs:
            if ref.called:
                reading.module_level.append(ref)
            elif not assigned:
                reading.registrations.append(ref)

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
                    # Decorators run when the def runs, at import; defaults are evaluated then.
                    applied: list[Ref] = []
                    refs_in(node.decorator_list, applied)
                    reading.module_level.extend(
                        replace(r, called=True) if r.kind == "name" else r for r in applied
                    )
                    defaults: list[Ref] = []
                    refs_in([d for d in node.args.defaults + node.args.kw_defaults if d], defaults)
                    at_import(defaults, assigned=False)
                walk(node.body, f"{qual}.", "", True)
            elif isinstance(node, ast.ClassDef):
                qual = f"{prefix}{node.name}"
                if not prefix:
                    reading.defined.add(node.name)
                reading.classes[qual] = [b for b in (_dotted(x) for x in node.bases) if b]
                if not in_function:
                    # Subclassing calls nothing: class Avif(ImageFile.ImageFile).
                    applied = []
                    refs_in(node.decorator_list, applied)
                    reading.module_level.extend(
                        replace(r, called=True) if r.kind == "name" else r for r in applied
                    )
                    keywords: list[Ref] = []
                    refs_in([k.value for k in node.keywords], keywords)
                    at_import(keywords, assigned=False)
                walk(node.body, f"{qual}.", qual, in_function)
            elif in_function:
                continue  # already among the enclosing function's names
            elif isinstance(node, (ast.Import, ast.ImportFrom)):
                _imports(node, reading)
            elif _is_all(node):
                continue  # __all__ lists exports; it calls nothing
            elif isinstance(node, ast.If) and _is_main_or_typing(node.test):
                # Not run on import: __main__ runs as a script, TYPE_CHECKING never.
                for child in node.body:
                    if isinstance(child, (ast.Import, ast.ImportFrom)):
                        _imports(child, reading)
                walk(node.orelse, prefix, cls, False)
            elif isinstance(node, (ast.If, ast.Try, ast.With, ast.For, ast.While)):
                heads = [getattr(node, a) for a in ("test", "iter", "target") if hasattr(node, a)]
                heads += [i.context_expr for i in getattr(node, "items", [])]
                tested: list[Ref] = []
                refs_in(heads, tested)
                reading.module_level.extend(r for r in tested if r.called)
                for block in ("body", "orelse", "finalbody"):
                    walk(getattr(node, block, []) or [], prefix, cls, False)
                for handler in getattr(node, "handlers", []) or []:
                    walk(handler.body, prefix, cls, False)
            else:
                found: list[Ref] = []
                if isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value:
                    refs_in([node.value], found)
                    if not prefix:
                        for target in _assigned(node):
                            reading.defined.add(target)
                            # WORD = re.compile(PATTERN), decode = Decoder(),
                            # read = _deprecated(func): the name stands for them.
                            reading.assignments[target] = found
                    at_import(found, assigned=True)
                else:
                    if not prefix:
                        reading.defined.update(_assigned(node))
                    refs_in([node], found)
                    at_import(found, assigned=False)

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
    # "_" + name reaches any private method: no better than a name not known at all.
    if prefix.strip("_") and _IDENT.fullmatch(prefix):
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


@dataclass(frozen=True)
class Pending:
    """A module read only when its text has a name that matters.

    An environment like posthog's loads thousands of modules; parsing them all
    took minutes. A reference's name is an identifier in the module's text,
    so a module whose words share none with the wanted names cannot refer to
    them, and is never parsed.
    """

    words: Callable[[], frozenset[str]]
    load: Callable[[], Reading | None]


class Lazy(Mapping[str, Reading]):
    """Readings by module name, read on first use; a module that cannot be read is absent."""

    def __init__(self, names: Iterable[str], load: Callable[[str], Reading | None]) -> None:
        self._names = set(names)
        self._load = load

    def __getitem__(self, name: str) -> Reading:
        reading = self._load(name) if name in self._names else None
        if reading is None:
            raise KeyError(name)
        return reading

    def __contains__(self, name: object) -> bool:
        return isinstance(name, str) and name in self._names and self._load(name) is not None

    def __iter__(self) -> Iterator[str]:
        return iter(self._names)

    def __len__(self) -> int:
        return len(self._names)


class _Layers(Mapping[str, Reading]):
    """The package's readings, then the others': the package wins a name both have."""

    def __init__(self, first: Mapping[str, Reading], second: Mapping[str, Reading]) -> None:
        self._first = first
        self._second = second

    def __getitem__(self, name: str) -> Reading:
        if name in self._first:
            return self._first[name]
        return self._second[name]

    def __contains__(self, name: object) -> bool:
        return name in self._first or name in self._second

    def __iter__(self) -> Iterator[str]:
        yield from self._first
        yield from (n for n in self._second if n not in self._first)

    def __len__(self) -> int:
        return sum(1 for _ in self)


class Index:
    """Readings of the vulnerable package and of everything else that can run."""

    def __init__(self, package: dict[str, Reading], others: Mapping[str, Reading]) -> None:
        self.package = package
        self.modules: Mapping[str, Reading] = _Layers(package, others)
        self.tops = {m.split(".")[0] for m in package}
        self._ancestors: dict[Target, frozenset[Target]] = {}
        self._families: dict[Target, frozenset[Target]] = {}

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

    def family(self, cls: Target) -> set[Target]:
        """The class, its ancestors, and the package's classes that derive from it."""
        if cls not in self._families:
            related = self.ancestors(cls)
            for module, reading in self.package.items():
                for qual in reading.classes:
                    candidate = (module, qual)
                    if cls in self.ancestors(candidate):
                        related.add(candidate)
            self._families[cls] = frozenset(related)
        return set(self._families[cls])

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
    outside: Iterable[tuple[str, Reading | Pending]],
    loaded: set[str],
    deadline: float | None = None,
    assume: frozenset[str] = frozenset(),
) -> SymbolEvidence:
    """Whether code that can run refers to what the fix changed.

    ``changes``: changed module -> what changed in it. ``index``: readings of
    the vulnerable package and of other modules. ``outside``: (where, reading)
    for the project's files and every other module that can run. ``loaded``:
    the package's modules the project's imports load, now or later.

    ``assume`` is for measuring, never for a report: "typed" drops matches on
    objects of unknown type, as if every type were known and none were the
    changed class; "static" ignores registrations and computed lookups. With
    both, the verdict is the best a type-aware analysis could reach.
    """
    wanted: dict[Target, str] = {}  # target -> why it is wanted
    changed: list[str] = []
    values: set[Target] = set()  # constants and objects: used, not called, at import
    instances: set[Target] = set()  # classes wanted for a special method, not __init__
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
            special = qual.rpartition(".")[2]
            if _is_dunder(special) and owner:
                # Python calls __iter__, __enter__, __eq__... on any instance.
                wanted.setdefault((name, owner), f"has the changed {qual}")
                if special not in _CONSTRUCTORS:
                    instances.add((name, owner))
        for constant in sorted(change.constants):
            if reading is not None and constant not in reading.defined:
                return SymbolEvidence(
                    "unknown",
                    f"can't tell: the installed version has no {name}.{constant} (the code moved).",
                )
            changed.append(f"{name}.{constant}")
            wanted[(name, constant)] = "changed by the fix"
            values.add((name, constant))
    if not wanted:
        return SymbolEvidence("unknown", "can't tell: the fix changes no function.")

    family = index.family

    def owner_of(target: Target) -> Target | None:
        module, qual = target
        reading = index.modules.get(module)
        cls = reading.owner.get(qual, "") if reading else ""
        return (module, cls) if cls else None

    # Wanted targets by their last name part, kept up to date as ``wanted`` grows:
    # every reference is tested against the few targets of its name, not all of them.
    by_short: dict[str, list[Target]] = {}
    short = by_short.keys()
    indexed = [0]

    def refresh() -> None:
        for target in itertools.islice(wanted, indexed[0], None):
            by_short.setdefault(target[1].rpartition(".")[2], []).append(target)
        indexed[0] = len(wanted)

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
            for module, qual in by_short.get(ref.name, ()):
                cls = owner_of((module, qual))
                if cls is not None and (cls in above or here in family(cls)):
                    return (module, qual)
            return None
        if ref.base not in {"?", "self", "cls", "super"}:
            found = index.resolve(reading, ref.base)
            first = ref.base.split(".")[0]
            if found is None and first in reading.imports:
                # Imported from outside what can run here (re, subprocess, os):
                # re.compile() is not FontFile.compile, subprocess.run() not Loop.run.
                if reading.imports[first].split(".")[0] not in index.tops:
                    return None
            elif found is not None:
                module, qual = found
                if not qual:  # a module: mod.attr
                    target = index.canonical(f"{module}.{ref.name}")
                    return _wanted_or_constructor(target, wanted)
                holder = index.modules.get(module)
                if holder is not None and qual in holder.classes:  # a class: Class.attr
                    for w_module, w_qual in by_short.get(ref.name, ()):
                        cls = owner_of((w_module, w_qual))
                        if cls is not None and found in family(cls):
                            return (w_module, w_qual)
                    return None
                # A module-level object (_pool = PoolManager()): its type is unknown here.
        # An object of unknown type: any wanted method of that name may be it; a
        # string may name a function too (getattr, dispatch tables, entry points).
        if _is_dunder(ref.name):
            return None  # x.__init__(): special methods resolve through classes, above
        if "typed" in assume and ref.kind != "string":
            return None
        named = by_short.get(ref.name, ())
        if ref.kind == "attr" and not ref.called and not any(_is_property(index, t) for t in named):
            return None  # x.name read, not called: data, unless it is a property
        candidates = [t for t in named if ref.kind == "string" or owner_of(t) is not None]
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

    # Grow inside the package: a function that may call a wanted one is wanted,
    # and so is a module-level name built from one (RE = re.compile(PATTERN),
    # decode = Decoder()).
    callers: list[str] = []
    grew = True
    refresh()
    while grew:
        grew = False
        if deadline is not None and time.monotonic() > deadline:
            return _out_of_time()
        for count, (module, reading) in enumerate(index.package.items()):
            if deadline is not None and count % 200 == 0 and time.monotonic() > deadline:
                return _out_of_time()
            if not (reading.names() & short):
                continue
            for name, refs in reading.assignments.items():
                if (module, name) in wanted:
                    continue
                hit = next((h for r in refs if (h := matches(reading, r, "")) is not None), None)
                if hit is not None:
                    wanted[(module, name)] = f"is built from {hit[1]}"
                    values.add((module, name))
                    callers.append(f"{module}.{name} -> {hit[1]} (built from)")
                    refresh()
                    grew = True
            for qual, refs in reading.functions.items():
                if (module, qual) in wanted:
                    continue
                context = reading.owner.get(qual, "")
                for ref in refs:
                    hit = matches(reading, ref, context)
                    if (
                        hit is not None
                        and hit in instances
                        and qual.rpartition(".")[2] in _CONSTRUCTORS
                    ):
                        # __init__ builds or keeps the object: its class now holds
                        # one, and using that class's instances may call it.
                        holder = (module, reading.owner.get(qual, ""))
                        if holder[1] and holder not in wanted:
                            wanted[holder] = f"holds a {hit[1]}"
                            instances.add(holder)
                            callers.append(f"{module}.{holder[1]} -> {hit[1]} (holds one)")
                            refresh()
                            grew = True
                        continue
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
        # Outside the package anything counts: a call, a registration, an assignment.
        assigned = [r for refs in reading.assignments.values() for r in refs]
        for ref in [*reading.module_level, *reading.registrations, *assigned]:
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
    registered_at: list[str] = []
    for module in sorted(loaded):
        reading = index.package.get(module)
        if reading is None:
            continue
        if not (reading.names() & short):
            continue
        for ref in reading.registrations:
            hit = matches(reading, ref, "")
            if (
                hit is not None
                and hit not in values
                and not registered_at
                and "static" not in assume
            ):
                registered_at.append(f"{module}:{ref.line} registers {hit[1]}")
        for ref in reading.module_level:
            hit = matches(reading, ref, "")
            # A constant used, or an object built, at import calls nothing changed:
            # its uses are what count, and they joined above.
            if hit is not None and ref.called and hit not in values and hit not in instances:
                return SymbolEvidence(
                    "referenced",
                    f"{module} uses {hit[1]} when it is imported (line {ref.line}), and the "
                    "project's imports load it.",
                    changed,
                    callers,
                    f"{module}:{ref.line}",
                )

    dynamic: list[str] = []
    for count, (where, item) in enumerate(outside):
        if deadline is not None and count % 500 == 0 and time.monotonic() > deadline:
            return _out_of_time()
        if isinstance(item, Pending):
            if not (item.words() & short):
                continue
            loaded_reading = item.load()
            if loaded_reading is None:
                continue
            reading = loaded_reading
        else:
            reading = item
        if not (reading.names() & short) and not reading.dynamic:
            continue
        found = first_hit(reading) if reading.names() & short else None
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
        if reading.dynamic and where.endswith(".py") and "static" not in assume:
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
        if reading.dynamic and "static" not in assume:
            dynamic.append(f"{module}:{reading.dynamic[0]}")
    registered = [
        f"{module}.{qual}"
        for (module, qual) in wanted
        for decorators in [index.modules[module].decorators.get(qual, [])]
        if any(d and d not in _PLAIN_DECORATORS for d in decorators)
    ]
    if registered and "static" not in assume:
        return SymbolEvidence(
            "unknown",
            f"can't tell: {sorted(registered)[0]} has a decorator that may register it.",
            changed,
            callers,
        )
    if registered_at:
        return SymbolEvidence(
            "unknown",
            f"can't tell: {registered_at[0]} at import; it runs when that registry is used "
            "for it (a file format, an event), which the code does not show.",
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


# Special methods an instantiation runs: Cls() calls them; the others need an instance used.
_CONSTRUCTORS = {"__init__", "__new__", "__post_init__", "__init_subclass__", "__set_name__"}


def _is_dunder(name: str) -> bool:
    return len(name) > 4 and name.startswith("__") and name.endswith("__")


def _out_of_time() -> SymbolEvidence:
    return SymbolEvidence(
        "unknown", "can't tell: skipped, the function check ran out of time on this project."
    )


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
