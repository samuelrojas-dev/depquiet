"""How much there is in a file of a package: almost nothing, or something.

Whoever has a name on PyPI can hold it with an empty package. That is fine when it is the project
that should have it. When it is not, the next release can bring anything, so it is worth a look.
This reads the file in memory: it writes nothing to the disk and runs nothing.
"""

from __future__ import annotations

import ast
import io
import re
import tarfile
import warnings
import zipfile
import zlib
from collections.abc import Iterator
from dataclasses import dataclass

from depquiet.pynames import pep503

LARGE = 12_000  # bytes: a file that is not smaller has something in it
_LINES, _CHARACTERS = 10, 1_000  # of code: up to here it is almost nothing
_MOST = 200_000  # bytes read of one file inside

# What every package has. It says what the package is, and does nothing.
_ABOUT = re.compile(
    r"(?:^|/)(?:[^/]+\.(?:dist-info|egg-info)/|(?:tests?|docs?|\.github)/"
    r"|(?:PKG-INFO|setup\.cfg|pyproject\.toml|MANIFEST\.in|tox\.ini|Makefile|\.git\w+"
    r"|(?:poetry|uv)\.lock|requirements[^/]*\.txt"
    r"|(?:readme|licen[cs]e|copying|notice|authors|changelog|changes|history)[^/]*)$)",
    re.IGNORECASE,
)
_OUTSIDE = {
    *("ftplib", "http", "httpx", "requests", "smtplib", "socket", "subprocess", "urllib"),
    *("urllib3",),
}
_RUNS = re.compile(r"os\.(?:system|popen|exec\w*|spawn\w*|startfile)|exec|eval|__import__")


@dataclass(frozen=True)
class Bare:
    """Almost nothing: some lines of code, and what its setup.py does when it is installed."""

    lines: int
    acts: bool = False  # it runs programs or uses the network
    brings: frozenset[str] = frozenset()  # the packages that it asks for, also in its extras

    def alias(self, name: str) -> bool:
        """Whether the package ``name`` is there to bring another one, whose name looks like it."""
        words = set(pep503(name).split("-"))
        return any(words & set(other.split("-")) for other in self.brings)


def _files(filename: str, data: bytes) -> Iterator[tuple[str, bytes]]:
    """What is inside, without the folder that every source file has at the top."""
    if filename.endswith((".whl", ".zip")):
        with zipfile.ZipFile(io.BytesIO(data)) as packed:
            for info in packed.infolist():
                if not info.is_dir():
                    path = info.filename if filename.endswith(".whl") else _below(info.filename)
                    with packed.open(info) as one:
                        yield path, one.read(_MOST)
    else:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
            for member in archive:
                if member.isreg() and (file := archive.extractfile(member)):
                    yield _below(member.name), file.read(_MOST)


def _below(path: str) -> str:
    return path.partition("/")[2] or path


def _brings(path: str, text: str) -> set[str]:
    """The packages that this one asks for, as an alias does, and one that only has extras."""
    line = r"^[ \t]*" if path.endswith("requires.txt") else r"^Requires-Dist:[ \t]*"
    return {pep503(name) for name in re.findall(rf"{line}(\w[\w.-]*)", text, re.MULTILINE)}


def _in_setup(source: str) -> tuple[bool, bool]:
    """Whether a setup.py decides something, and whether it runs programs or uses the network."""
    try:
        with warnings.catch_warnings():  # about how somebody else writes
            warnings.simplefilter("ignore")
            nodes = list(ast.walk(ast.parse(source)))
    except (SyntaxError, ValueError):
        return True, False
    outside: set[str] = set()
    for node in nodes:
        if isinstance(node, ast.Import):
            named = [a for a in node.names if a.name.partition(".")[0] in _OUTSIDE]
            outside |= {a.asname or a.name.partition(".")[0] for a in named}
        elif isinstance(node, ast.ImportFrom) and str(node.module).partition(".")[0] in _OUTSIDE:
            outside |= {a.asname or a.name for a in node.names}
    called = [ast.unparse(node.func) for node in nodes if isinstance(node, ast.Call)]
    acts = any(c.partition(".")[0] in outside or _RUNS.fullmatch(c) for c in called)
    ordinary = 'if __name__ == "__main__"', "if __name__ == '__main__'"
    choices = (ast.Raise, ast.If, ast.For, ast.While, ast.Try, ast.ClassDef)
    decides = any(
        isinstance(node, choices) and not ast.unparse(node).startswith(ordinary) for node in nodes
    )
    return decides, acts


def bare(filename: str, data: bytes) -> Bare | None:
    """What a file of PyPI has when it is almost nothing, and None when it has something."""
    lines, characters, acts = 0, 0, False
    brings: set[str] = set()
    try:
        for path, content in _files(filename, data):
            text = content.decode("utf-8", "replace")
            if path.endswith(("/METADATA", "PKG-INFO", "/requires.txt")):
                brings |= _brings(path, text)
            if path.endswith(".pyi"):  # the types of another package
                return None
            if path == "setup.py":
                decides, acts = _in_setup(text)
                if not decides or acts:
                    continue
            elif _ABOUT.search(path):
                continue
            code = [s for line in text.splitlines() if (s := line.strip()) and s[0] != "#"]
            lines, characters = lines + len(code), characters + sum(map(len, code))
    except (OSError, EOFError, RuntimeError, tarfile.TarError, zipfile.BadZipFile, zlib.error) as e:
        raise ValueError(f"{filename} cannot be read") from e
    if lines > _LINES or characters > _CHARACTERS:
        return None
    return Bare(lines, acts, frozenset(brings))
