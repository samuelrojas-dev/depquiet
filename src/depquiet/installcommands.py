"""The install commands of a project: ``pip install acme``, ``uvx acme``.

It tells people to run them, in its documents and in the messages of its code, or runs them itself:
in Dockerfiles, in workflows, or in Python as ``[sys.executable, "-m", "pip", "install", "acme"]``.

A sentence about a command is not one ("each pip install takes a minute"), so what stands before
and after it has to be what stands around a command: a line, a quote, "run", a prompt.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from fnmatch import fnmatch
from pathlib import Path

from depquiet.filters.reachability import _source_files, is_test_path
from depquiet.pynames import pep503
from depquiet.pyrequirements import is_pypi

_TOOL = re.compile(
    r"(?<![\w-])(?:(?P<all>(?:uv[ \t]+)?pip[\d.]*[ \t]+install|easy_install"
    r"|(?:uv|poetry|pdm)[ \t]+add)"
    r"|(?P<one>uvx|pipx[ \t]+(?:install|run)|uv[ \t]+tool[ \t]+(?:install|run)))(?=[ \t])"
)
_WITH = r"\s*(?:[\w./~-]*/)?(?:python[\d.]*\s+-m\s+)?$"  # venv/bin/, python3 -m
_BEFORE = re.compile(
    r"(?:^|[`'\"\u201c\u2018(>:;=|&$%!#*+-]|\d[.)]|\\n|\bRUN|\bsudo(?: -H)?"
    r"|\b(?:run|running|via|with|using|use|try|do|execute|type|by|or|and|then|command|install))"
    + _WITH,
    re.IGNORECASE,
)
_QUOTED = re.compile(r"([`'\"])" + _WITH)
_DENIED = re.compile(r"\b(?:not|never|don't|instead of|rather than)[\s`'\"*]*$", re.IGNORECASE)
# Where a command ends, and where the sentence around it goes on.
_ENDS = re.compile(r"&&|\|\||\\n|\\t|[;|)<`\u201d\u2019]|\s#|\s--\s|\s\u2014|\s->|\s[-/]\s")
_GOES_ON = re.compile(
    r",\s|:\s|\.(?=\s|$)|\s\(|,?\s(?:to|for|or|and|if|in|then|before|first|from|with|instead|as|when"
    r"|manually|is|will|the|on|after|into|which|that|you|by|via|again|it|a|an|at|not|so|but|this"
    r"|inside|within|during|under)\b",
    re.IGNORECASE,
)
# "pip install failed": what is said of an install, and no package has these names.
_PROSE = {
    *("already", "anyway", "automatically", "command", "commands", "complete", "completed"),
    *("eggfile", "error", "errors", "everything", "everywhere", "exited", "fail", "failed"),
    *("fails", "failure", "fallback", "file", "hangs", "install", "installed", "installing"),
    *("installs", "interrupted", "launches", "locally", "manually", "module", "modules"),
    *("packages", "pip", "python", "python3", "resolves", "runs", "skipped", "step", "succeed"),
    *("succeeded", "succeeds", "success", "successfully", "takes", "tarball", "them", "these"),
    *("unable", "wheels", "without", "works"),
}
_TAKES_ONE = {
    *("-r", "--requirement", "-c", "--constraint", "-e", "--editable", "-i", "--index-url"),
    *("--extra-index-url", "-f", "--find-links", "-t", "--target", "--index", "--default-index"),
    *("--python", "-p", "--prefix", "--root", "--platform", "--group", "-G", "--extra", "-E"),
    *("--source", "--config-settings", "-C", "--timeout", "--trusted-host", "--proxy", "--abi"),
    *("--cache-dir", "--only-binary", "--no-binary", "--python-version", "--implementation"),
    *("--log", "--progress-bar", "--upgrade-strategy", "--index-strategy", "--torch-backend"),
    *("--override", "--overrides", "--directory", "--project", "--rev", "--branch", "--tag"),
    *("--script", "--package", "--bounds", "--resolution", "--prerelease", "--link-mode"),
    *("--exclude-newer", "--marker", "-m", "--optional", "--retries", "--report", "-g"),
    *(
        "--python-platform",
        "--python-preference",
        "--generate-shell-completion",
        "--from",
        "--spec",
        "--with",
    ),
}
_NAME = re.compile(r"([A-Za-z0-9](?:[\w.-]*[A-Za-z0-9])?)(?:\[[\w,. -]*\])?(?:[=<>~!].*|@[\w.]+)?")
_NOT_A_NAME = re.compile(
    r"\.(?:py|whl|zip|tar|gz|bz2|tgz|txt|toml|md|rst|json|ya?ml|egg|ipynb|cfg|lock|sh|exe|git|in)$"
    r"|^(?:[\d.]+s?|[0-9a-f]{12,})$",
    re.IGNORECASE,
)
# Names that only show where the real one goes: my-package, NAME, cupy-cudaXX.
_EXAMPLE = re.compile(
    r"(?:^|[-_.])(?:your|my|some|any|example|sample|foo|bar|baz|quux|names?|packages?\d*|pkg\d*"
    r"|placeholder|xxx+|x|y|z|abc|cu[a-z]*x+|random)(?:[-_.]|$)|cuda?xyz|^(?:your|some|pkgname)|^(?-i:[A-Z_\d-]+)$",
    re.IGNORECASE,
)

# In Python, a command is also a list: ["pip", "install", "acme"].
_LISTED = re.compile(
    r"""(?:[\[(]|["']-m["']\s*,|["']uv["']\s*,)\s*"""
    r"""["']pip[\d.]*["']\s*,\s*["']install["']\s*,([^\]]{0,600})\]"""
)
_ITEM = re.compile(r"""[rRfF]{0,2}(?:"([^"\n]*)"|'([^'\n]*)')|([\w.*]+)""")
_TITLE = re.compile(r"[^`<]*<https?:")  # `pip install docs <https://...>`_ is a link in a .rst

_WRITTEN = {
    *(".md", ".rst", ".txt", ".adoc", ".mdx", ".py", ".ipynb", ".sh", ".bash", ".zsh", ".ps1"),
    *(".bat", ".yml", ".yaml", ".toml", ".cfg", ".mk", ".j2", ".dockerfile", ""),
}
_BARE = re.compile(r"^(?:Dockerfile|Containerfile|Makefile|justfile|README|INSTALL)", re.IGNORECASE)
_PAST = re.compile(r"^(?:change|history|news|releas|what.?s.?new|migrat|upgrad)", re.IGNORECASE)
_LARGEST = 3_000_000  # bytes of one file


@dataclass(frozen=True)
class Command:
    """An install command: what it names, and where it is."""

    names: tuple[str, ...]
    line: int
    beside: str = ""  # the option that makes pip look in another place and in PyPI


def _read(rest: str, only_first: bool) -> tuple[list[str], str]:
    """The packages after ``pip install``, and the other place that it looks in."""
    out, chosen, beside, words = [], [], "", iter(rest.split())
    for word in words:
        word = word.strip("\"',.:;")
        if not word.startswith("-"):
            out.append(word)
            continue
        option, _, value = word.partition("=")
        if option in _TAKES_ONE:
            value = value or next(words, "").strip("\"'")
        if option in ("--no-index", "-i", "--index-url", "--default-index"):
            if not is_pypi(value):
                return [], ""  # PyPI is not asked
        elif option in ("--extra-index-url", "-f", "--find-links") and not is_pypi(value):
            beside = option
        elif option in ("--from", "--spec", "--with") and only_first:
            chosen.append(value)
    named = (chosen or out[:1]) if only_first else out
    names = [m[1] for word in named if (m := _NAME.fullmatch(word))]
    return [n for n in names if not _NOT_A_NAME.search(n) and not _EXAMPLE.search(n)], beside


def commands(text: str) -> Iterator[Command]:
    """The install commands in a text."""
    for m in _LISTED.finditer(text):
        # What is not written out, such as a variable, is not a name: "{}".
        items = [a or b or ("" if c in ("f", "r") else "{}") for a, b, c in _ITEM.findall(m[1])]
        names, beside = _read(" ".join(items), only_first=False)
        if names:
            line = text.count("\n", 0, m.start()) + 1
            yield Command(tuple(dict.fromkeys(pep503(n) for n in names)), line, beside)
    for m in _TOOL.finditer(text):
        before = text[text.rfind("\n", 0, m.start()) + 1 : m.start()]
        if not _BEFORE.search(before) or _DENIED.search(before):
            continue
        if _TITLE.match(text, m.end()):
            continue
        rest = re.split(r"(?<!\\)\n", text[m.end() : m.end() + 400], maxsplit=1)[0]
        rest = re.sub(r"\\\n\s*", " ", rest)
        rest = re.sub(r"\$?\{\{.*?\}\}|\$\([^)]*\)", "{}", rest)
        rest = re.sub(r"\s+@\s+", "@", rest)  # "acme @ git+https://..."
        if quote := _QUOTED.search(before):
            rest = rest.split(quote[1], 1)[0]
        said, *more = _GOES_ON.split(_ENDS.split(rest, maxsplit=1)[0], maxsplit=1)
        names, beside = _read(said, only_first=bool(m["one"]))
        if any(name.lower() in _PROSE for name in names):
            continue
        # An ordinary word in the middle of a sentence is a word of the sentence.
        kept = [n for n in names if not (more and re.fullmatch(r"[a-z]+", n))]
        if kept:
            line = text.count("\n", 0, m.start()) + 1
            yield Command(tuple(dict.fromkeys(pep503(n) for n in kept)), line, beside)


def _notebook(data: bytes) -> Iterator[tuple[str, str]]:
    """The cells of a notebook, which is one long line of JSON for a reader of lines."""
    try:
        cells = json.loads(data).get("cells") or []
        for number, cell in enumerate(cells, 1):
            yield f", cell {number}", "".join(cell.get("source") or ())
    except (ValueError, AttributeError, TypeError):
        return


def in_project(project: Path, exclude: Sequence[str] = ()) -> Iterator[tuple[str, Command]]:
    """Every install command of a project and its place, without its tests and its changelog."""
    for path in sorted(_source_files(project, _WRITTEN)):
        rel = path.relative_to(project)
        if path.suffix == "" and not _BARE.match(path.name):
            continue
        if is_test_path(rel) or _PAST.match(path.name):
            continue
        if any(fnmatch(rel.as_posix(), pattern) for pattern in exclude):
            continue
        try:
            data = path.read_bytes()
        except OSError:
            continue
        if len(data) > _LARGEST or not re.search(rb"install|uvx|pipx|add", data):
            continue
        if path.suffix == ".ipynb":
            for cell, text in _notebook(data):
                for command in commands(text):
                    yield f"{rel.as_posix()}{cell}", command
        else:
            for command in commands(data.decode("utf-8", "replace")):
                yield f"{rel.as_posix()}:{command.line}", command
