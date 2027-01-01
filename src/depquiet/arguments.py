"""What a function of a program is called with: download("acme-dev/tool"), and inside {repo}.

It only looks at the calls in the same file that have the text itself, or a variable of the file.
"""

from __future__ import annotations

import re
from bisect import bisect_left, bisect_right
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass, field
from itertools import islice
from pathlib import Path

_PARAMS = r"\((?P<params>[^()]{0,400})\)"
_WORDS = (
    r"(?:(?:export|default|async|public|private|protected|static|final|pub|internal|override"
    r"|suspend|abstract)\s+)"
)
_DEFINED = (
    # def get(repo): and func (c *Client) get(repo string)
    re.compile(
        rf"^(?P<indent>[ \t]*){_WORDS}*(?:def|function|func|fn|fun)\s+(?:\([^()\n]*\)\s*)?"
        rf"(?P<name>\w+)\s*(?:<[^<>\n]*>)?{_PARAMS}",
        re.MULTILINE,
    ),
    # const get = async (repo) =>
    re.compile(
        rf"^(?P<indent>[ \t]*)(?:export\s+)?(?:const|let|var)\s+(?P<name>\w+)\s*=\s*(?:async\s*)?"
        rf"{_PARAMS}\s*(?::[^=\n]{{0,80}})?=>",
        re.MULTILINE,
    ),
    # private static String get(String repo) {
    re.compile(
        rf"^(?P<indent>[ \t]*){_WORDS}+(?:[\w<>\[\],.?]+\s+){{0,3}}(?P<name>\w+)\s*{_PARAMS}",
        re.MULTILINE,
    ),
)
_SHELL = re.compile(
    r"^(?P<indent>[ \t]*)(?:function\s+(?P<name>[\w-]+)\s*(?:\(\s*\))?|(?P<name2>[\w-]+)\s*\(\s*\))"
    r"\s*\{?",
    re.MULTILINE,
)
_TAKES = re.compile(r"\b(?P<name>[A-Za-z_]\w*)=[\"']?\$\{?(?P<at>[1-9])\b")  # local repo="$1"
_WORD = re.compile(r"\"([^\"]*)\"|'([^']*)'|(\S+)")
_TEXT = re.compile(
    r"(?:(?P<key>\w+)\s*[=:]\s*)?(?:[bfru]?(?P<quote>[\"'`])(?P<text>[\w./:-]+)(?P=quote)"
    r"|(?P<variable>[A-Za-z_]\w*))\s*"
)
_VALUE = re.compile(r"(?:https?://\S+|[A-Za-z\d][\w.-]*(?:/[\w.-]+)?/?)")
_LAST = {".java", ".cs", ".php", ".dart"}  # the type of a parameter goes before its name
_SHELLS = {".sh", ".bash", ".zsh", ""}
_FUNCTIONS = 400  # of one file
_CALLS = 400  # of one function, with their arguments
_USES = 2_000  # places with its name and a parenthesis

Values = Sequence[tuple[str, int]]


@dataclass
class _Function:
    name: str
    line: int
    indent: int
    params: dict[str, int]  # the name, and which one it is
    calls: list[tuple[list[str], int]] | None = None  # the arguments, and the line


@dataclass
class Functions:
    """The functions of a file."""

    text: str
    path: Path
    variable: Callable[[str], str]  # the text that a variable has, or ""
    _all: dict[str, list[_Function]] | None = field(default=None, init=False)  # by parameter
    _ends: list[int] = field(default_factory=list, init=False)  # of the lines
    _lines: list[str] = field(default_factory=list, init=False)

    def values(self, name: str, line: int) -> Values:
        """What a parameter is in the calls of the function that a line belongs to."""
        if self._all is None:
            self._ends = [m.start() for m in re.finditer("\n", self.text)]
            self._lines = self.text.splitlines()
            shell = self.path.suffix in _SHELLS
            self._all = {}
            for one in islice(self._in_shell() if shell else self._defined(), _FUNCTIONS):
                for param in one.params:
                    self._all.setdefault(param, []).append(one)
        if not (having := self._all.get(name)):
            return ()
        said = self._lines[line - 1] if line <= len(self._lines) else ""
        indent = len(said) - len(said.lstrip())
        for one in reversed(having[: bisect_right(having, line, key=lambda f: f.line)]):
            if one.indent < indent or one.line == line:
                return self._given(one, name)
        return ()

    def _at(self, position: int) -> int:
        return bisect_left(self._ends, position) + 1

    def _defined(self) -> Iterator[_Function]:
        found = {m.start("name"): m for kind in _DEFINED for m in kind.finditer(self.text)}
        for _, m in sorted(found.items()):
            names = []
            for part in m["params"].split(","):
                words = part.split("=")[0].split(":")[0].replace("$", " ").split()
                if words and words[0] not in ("self", "cls", "this", "&self"):
                    names.append(words[-1 if self.path.suffix in _LAST else 0].lstrip("*&."))
            params = {name: i for i, name in enumerate(names)}
            yield _Function(m["name"], self._at(m.start("name")), len(m["indent"]), params)

    def _in_shell(self) -> Iterator[_Function]:
        found = list(_SHELL.finditer(self.text))
        ends = [*(m.start() for m in found[1:]), len(self.text)]
        for m, end in zip(found, ends, strict=False):
            body = self.text[m.end() : end]
            params = {str(n): n - 1 for n in range(1, 10)}
            params |= {t["name"]: int(t["at"]) - 1 for t in _TAKES.finditer(body)}
            name = m["name"] or m["name2"]
            yield _Function(name, self._at(m.start()), len(m["indent"]), params)

    def _given(self, one: _Function, param: str) -> Values:
        if one.calls is None:
            shell = self.path.suffix in _SHELLS
            calls = self._shell_calls(one) if shell else self._calls(one)
            one.calls = list(islice(calls, _CALLS))
        out = []
        for arguments, line in one.calls:
            texts = [m for a in arguments if (m := _TEXT.fullmatch(a.strip()))]
            named = next((m for m in texts if m["key"] == param), None)
            at = one.params[param]
            m = named or (_TEXT.fullmatch(arguments[at].strip()) if at < len(arguments) else None)
            if m is None or (m["key"] and m is not named):
                continue
            value = m["text"] or self.variable(m["variable"] or "")
            if _VALUE.fullmatch(value):
                out.append((value, line))
        return out

    def _calls(self, one: _Function) -> Iterator[tuple[list[str], int]]:
        for m in islice(re.finditer(rf"(?<!\w){re.escape(one.name)}\s*\(", self.text), _USES):
            line = self._at(m.start())
            if line == one.line:
                continue
            parts, deep, start = [], 0, m.end()
            for at in range(m.end(), min(m.end() + 500, len(self.text))):
                c = self.text[at]
                if deep == 0 and c in ",)":
                    parts.append(self.text[start:at])
                    start = at + 1
                    if c == ")":
                        yield parts, line
                        break
                deep += (c in "([{") - (c in ")]}")

    def _shell_calls(self, one: _Function) -> Iterator[tuple[list[str], int]]:
        kind = rf"(?:^|[;&|(!]|\b(?:if|then|else|do))[ \t]*{re.escape(one.name)}[ \t]+([^\n|;&)]+)"
        for m in islice(re.finditer(kind, self.text, re.MULTILINE), _USES):
            words = [w[w.lastindex or 0] for w in _WORD.finditer(m[1])]  # "" is one too
            yield [w if w.startswith("$") else f'"{w}"' for w in words], self._at(m.start(1))
