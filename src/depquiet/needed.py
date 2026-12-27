"""The packages that the code of a project tells people to install without a command.

    try:
        import acme_auth
    except ImportError:
        raise RuntimeError("You must install acme_auth to use this")

Whoever reads that writes ``pip install acme_auth``. When it is a package of a company that is only
in its own index, nobody has that name on PyPI, and the message sends people to whoever takes it.

Only a module that the same file imports when it can, and that a text of that file says to install,
counts. A sentence that names another tool or a page (conda, apt, https://) is left out.
"""

from __future__ import annotations

import ast
import re
import sys
import warnings
from collections.abc import Iterator

_LARGEST = 3_000_000  # characters of one file
_QUICK = re.compile(r"\binstall", re.IGNORECASE)
_ERRORS = {"ImportError", "ModuleNotFoundError", "Exception", "BaseException"}
_ELSEWHERE = re.compile(
    r"\b(?:pip[\d.]*|uv|conda|mamba|apt(?:-get)?|yum|dnf|brew|npm|docker|cargo|poetry|pipx)\b"
    r"|https?://|\bfrom source\b|\brebuil[dt]|\bcompil",
    re.IGNORECASE,
)
# Python had these, and PyPI gives their names to nobody.
_GONE = {
    *("aifc", "asynchat", "asyncore", "audioop", "binhex", "cgi", "cgitb", "chunk", "crypt"),
    *("distutils", "formatter", "imghdr", "imp", "lib2to3", "mailcap", "msilib", "nis", "nntplib"),
    *("ossaudiodev", "parser", "pipes", "smtpd", "sndhdr", "spwd", "sunau", "symbol", "telnetlib"),
    *("uu", "xdrlib"),
}


def _guarded(tree: ast.AST) -> set[str]:
    """The modules that are imported only when they are there."""
    found: set[str] = set()
    for node in ast.walk(tree):
        if not isinstance(node, ast.Try) or not any(map(_catches, node.handlers)):
            continue
        for line in node.body:
            for inside in ast.walk(line):
                if isinstance(inside, ast.Import):
                    found |= {one.name.partition(".")[0] for one in inside.names}
                elif isinstance(inside, ast.ImportFrom) and inside.module and not inside.level:
                    found.add(inside.module.partition(".")[0])
    return found - set(sys.stdlib_module_names) - _GONE


def _catches(handler: ast.ExceptHandler) -> bool:
    kinds = handler.type.elts if isinstance(handler.type, ast.Tuple) else [handler.type]
    return any(k is None or (isinstance(k, ast.Name) and k.id in _ERRORS) for k in kinds)


def _texts(tree: ast.AST) -> Iterator[tuple[int, str]]:
    """The texts of the code, without its documentation."""
    skip: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Expr) and isinstance(node.value, (ast.Constant, ast.JoinedStr)):
            skip |= {id(inside) for inside in ast.walk(node.value)}
        elif id(node) in skip:
            continue
        elif isinstance(node, ast.JoinedStr):  # f"install {name}": what is not written is {}
            skip |= {id(part) for part in node.values}
            parts = (p.value if isinstance(p, ast.Constant) else "{}" for p in node.values)
            yield node.lineno, "".join(map(str, parts))
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            yield node.lineno, node.value


def _asks_for(name: str, text: str) -> bool:
    """Whether a text says to install ``name``, or that it is not installed.

    Only with the name as the code writes it: "OpenTelemetry is not installed" is about a project,
    and says nothing of a package that is called opentelemetry.
    """
    said = rf"(?<![\w./-])(?:{re.escape(name)}|{re.escape(name.replace('_', '-'))})(?![\w/-]|\.\w)"
    return bool(
        re.search(rf"\b[Ii]nstall(?:ing)?\b(?:\s+(?:the|a|an))?\s+[`'\"]*{said}", text)
        or re.search(
            rf"{said}[`'\"]*(?:\s+(?:package|module|library|python|to|must|needs?|has|should|and"
            r"|or|is|are|was|not|be|which|required|\w+))?(?:\s+\w+){0,3}?\s+"
            r"(?:not|be|isn't|aren't)\s+installed\b",
            text,
        )
    )


def modules(code: str) -> Iterator[tuple[str, int]]:
    """Each module that a file says to install, and the line of the text."""
    if len(code) > _LARGEST or not _QUICK.search(code) or "import" not in code:
        return
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            tree = ast.parse(code)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return
    if not (guarded := _guarded(tree)):
        return
    said: set[str] = set()
    for line, text in _texts(tree):
        if _QUICK.search(text) and not _ELSEWHERE.search(text):
            for name in sorted(guarded - said):
                if _asks_for(name, text):
                    said.add(name)
                    yield name, line
