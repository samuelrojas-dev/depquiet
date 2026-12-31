"""The install commands of a project: ``pip install acme``, ``uvx acme``, ``npx acme``.

It tells people to run them, in its documents and in the messages of its code, or runs them itself:
in Dockerfiles, in workflows, or in Python as ``[sys.executable, "-m", "pip", "install", "acme"]``.
The configuration of an MCP server is one too: ``"command": "npx", "args": ["-y", "acme"]``.
``needed`` finds the messages without a command: "You must install acme_auth".

A sentence about a command is not one ("each pip install takes a minute"), so what stands before
and after it has to be what stands around a command: a line, a quote, "run", a prompt.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass
from fnmatch import fnmatch
from pathlib import Path

from depquiet import needed
from depquiet.filters.reachability import _source_files, is_test_path
from depquiet.pynames import pep503
from depquiet.pyrequirements import is_pypi

_TOOL = re.compile(
    r"(?<![\w-])(?:(?P<all>(?:uv(?:[ \t]+--[\w-]+)*[ \t]+)?pip[\d.]*[ \t]+install|easy_install"
    r"|(?:uv|poetry|pdm)[ \t]+add)"
    r"|(?P<one>uvx|pipx[ \t]+(?:install|run)|uv[ \t]+tool[ \t]+(?:install|run)))(?=[ \t])"
)
_NPM = re.compile(
    r"(?<![\w./@-])(?:(?P<all>npm(?:[ \t]+--prefix[ \t=]+\S+)?[ \t]+(?:i|install|add)"
    r"|yarn(?:[ \t]+(?:global|workspace[ \t]+\S+))?[ \t]+add"
    r"|pnpm(?:[ \t]+(?:--filter|-F|--dir|-C)[ \t=]+\S+)*[ \t]+(?:i|install|add)"
    r"|bun[ \t]+(?:i|install|add))"
    r"|(?P<one>npx|bunx|pnpx|(?:pnpm|yarn)[ \t]+dlx|npm[ \t]+exec)"
    r"|(?P<create>npm[ \t]+init|(?:npm|yarn|pnpm|bun)[ \t]+create))(?=[ \t])"
)
_WITH = r"(?:[\w./~-]*/)?(?:python[\d.]*\s+-m\s+)?$"  # venv/bin/, python3 -m
_BEFORE = re.compile(
    r"(?:^|[`'\"\u201c\u2018(>:;=|&$%!#*+-]|\d[.)]|\\n|\bRUN|\bsudo(?: -H)?|\b[A-Z][A-Z\d_]*=\S*"
    r"|\b(?:run|running|via|with|using|use|try|do|execute|type|by|or|and|then|command|install))\s*"
    + _WITH,
    re.IGNORECASE,
)
_QUOTED = re.compile(r"([`'\"])(\s*)" + _WITH)
_SENTENCE = re.compile(
    r"(?<!^)\b(?:run|running|via|with|using|use|try|do|execute|type|by|or|and|then|command)\s*$"
)
# "Do not run pip install acme" and "pip install acme does not work" tell nobody to do it.
_DENIED = re.compile(
    r"(?:\b(?:not|never|don't|don\u2019t|instead of|rather than|no longer|cannot|can't)[\s`'\"*]*"
    r"(?:(?:need|have|want)\s+to\s+)?"
    r"(?:(?:use|run|type|try|do|execute|suggest|recommend|write|call|say|assume)[\s`'\"*]*)?"
    r"|\b(?:avoid|avoiding|stop using|wrong|bad)[\s`'\"*:]*|\u274c[^\n`]*)$",
    re.IGNORECASE,
)
_DENIED_AFTER = re.compile(
    r"[\s`'\"*)]*(?:(?:is|are|was)\s+(?:not\b|wrong\b)|isn't\b|(?:does|do|did|will|would|can)(?:\s+not|n't)\s"
    r"+(?:work|exist|install)|won't\s+work|fails\b|will\s+fail)",
    re.IGNORECASE,
)
# In a workflow, "name: pip install the requirements" is the title of a step.
_NAMED = re.compile(
    r"^\s*(?:-\s*)?(?:name|displayName|title|label)\s*:\s*[\"']?\s*$", re.IGNORECASE
)
# Where a command ends, and where the sentence around it goes on.
_ENDS = re.compile(
    r"&&|\|\||\\n|\\t|[;|)<`\u201d\u2019]|\s#|\s--\s|\s\u2014|\s->|\s[-/]\s|\s[&\d]?>>?(?![=\s]*\d)"
)
_GOES_ON = re.compile(
    r",\s|:\s|\.(?=\s|$)|\s\(|,?\s(?:to|for|or|and|if|in|then|before|first|from|with|instead|as|when"
    r"|manually|is|will|the|on|after|into|which|that|you|by|via|again|it|a|an|at|not|so|but|this"
    r"|inside|within|during|under)\b",
    re.IGNORECASE,
)
# "pip install failed": what is said of an install, and no package has these names.
_PROSE = {
    *("already", "anyway", "automatically", "cannot", "command", "commands", "complete"),
    *("completed", "did", "do", "does", "doesn't"),
    *("documentation", "eggfile", "error", "errors", "everything", "everywhere", "exited"),
    *("fail", "failed", "fails", "failure", "fallback", "file", "had", "hangs", "install"),
    *("installed", "installing", "installs", "interrupted", "launches", "locally", "manually"),
    *("module", "modules", "none", "packages", "pip", "python", "python3", "removed"),
    *("resolves", "runs", "skipped", "step", "succeed"),
    *("succeeded", "succeeds", "success", "successfully", "takes", "tarball", "them", "these"),
    *("unable", "wheels", "without", "works"),
}
_TAG = re.compile(r"\{%.*?%\}")  # {% else %} in a template is not for pip
# After "uvx" it is a sentence: "uvx can add options". But "pip install can" asks for a package.
_HELPS = {"can", "could", "is", "may", "might", "must", "should", "was", "will", "would"}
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
    "-ErrorAction",  # of PowerShell
    *(
        "--python-platform",
        "--python-preference",
        "--generate-shell-completion",
        "--from",
        "--spec",
        "--with",
    ),
}
_NPM_PROSE = {
    *_PROSE,
    *("again", "all", "are", "at", "cross-compilation", "dependencies", "dependency"),
    *("finishes", "first", "from", "unexpectedly"),
    *("global", "globally", "has", "is", "itself", "now", "once", "only", "output", "package"),
    *("process", "script", "scripts", "steps", "the", "tool", "warnings", "was", "will"),
}
_NPM_TAKES_ONE = {
    *("-w", "--workspace", "--prefix", "--registry", "--filter", "-F", "-C", "--dir", "--cwd"),
    *("--tag", "--loglevel", "--cache", "--userconfig", "-c", "--call", "--omit", "--include"),
    *("--store-dir", "--virtual-store-dir", "--modules-dir", "--global-dir", "--reporter"),
    *("--cache-folder", "--modules-folder", "--mutex", "--network-timeout", "--node-linker"),
    *("-p", "--package", "--config", "--allow-build", "--cpu", "--os", "--libc", "--linker"),
    *("--backend", "--env-file", "--install-strategy", "--location", "--access", "--before"),
    *("--network-concurrency", "--child-concurrency", "--lockfile-dir", "--script-shell"),
    *("--fetch-timeout", "--fetch-retries", "--maxsockets", "--depth"),
}
_NPM_ONLY_LOCAL = {"--no-install", "--no", "--offline"}  # npx runs what is there, or nothing
_NPM_NAME = re.compile(r"((?:@[a-z\d~-][\w.~-]*/)?[A-Za-z\d~][\w.~-]*)(?:@[\w.^~<>=*|+-]*)?")
_NPM_NOT_A_NAME = re.compile(
    r"\.(?:[cm]?[jt]sx?|json|md|tgz|git|sh|gz|zip|vsix|node|exe|cmd|bat|ps1)$|^v?[\d.]+(?:-[\w.]+)?$|^[.\d]",
    re.IGNORECASE,
)
_NPM_EXAMPLE = re.compile(r"@(?:org|scope|company|user|username|author|namespace|vendor|team)/")
_APART = re.compile(r"-[^=]*$")
_WORD = re.compile(r"""(?:[^\s"']|"[^"\n]*"|'[^'\n]*')+""")  # "3 days" is one
_NAME = re.compile(  # "acme {version}" is acme, and nobody knows what "acme-cu{version}" is
    r"([A-Za-z0-9](?:[\w.-]*[A-Za-z0-9])?)\s*(?:\[[\w,. -]*\])?"
    r"(?:\s*[=<>~!].*|\s*@[\w.]+|\s+\{.*|\s*)"
)
_NOT_A_NAME = re.compile(
    r"\.(?:py|whl|zip|tar|gz|bz2|tgz|txt|toml|md|rst|json|ya?ml|egg|ipynb|cfg|lock|sh|exe|git|in)$"
    r"|^(?:[\d.]+s?|[0-9a-f]{12,})$",
    re.IGNORECASE,
)
# Names that only show where the real one goes: my-package, mylib, NAME, cupy-cudaXX.
_EXAMPLE = re.compile(
    r"(?:^|[-_.])(?:your|my|some|any|example|sample|foo|bar|baz|quux|names?|packages?\d*|pkg\d*"
    r"|placeholder|xxx+|x|y|z|abc|cu[a-z]*x+|random)(?:[-_.]|$)|cuda?xyz|^(?:your|some|pkgname)"
    r"|^(?:my|example|sample)(?:app|code|extension|library|lib|module|package|pkg|plugin|project"
    r"|proj|script|service|site|tool)s?$"
    r"|^(?-i:[A-Z_\d-]+)$|^[a-z]$",
    re.IGNORECASE,
)

# A variable with the address of another index: $ACME_INDEX_URL, ${ACME_INDEXES[@]}.
_INDEX = re.compile(r"\$\w*(?:INDEX|FIND_LINKS)\w*", re.IGNORECASE)
_VARIABLE = re.compile(r"\$?\{\{.*?\}\}|\$\([^)]*\)|\$\{[^}]*\}")

# In Python, a command is also a list: ["pip", "install", "acme"].
_LISTED = re.compile(
    r"""(?:[\[(]|["']-m["']\s*,|["']uv["']\s*,)\s*"""
    r"""["']pip[\d.]*["']\s*,\s*["']install["']\s*,"""
)
_TOKEN = re.compile(r"""[A-Za-z]{0,2}(?:"([^"\n]*)"|'([^'\n]*)')|(#.*|//.*|\s+)|(\w+|.)""")
# run("npx", ["acme"]), run(["npx", "acme"]) and "command": "npx", "args": ["-y", "acme"].
_RUNNER = r"""["'](?:[\w./\\:-]*[/\\])?(npx|bunx|uvx|pipx|pnpm|yarn|npm|cmd)(?:\.cmd|\.exe)?["']"""
_RUNS = re.compile(rf"""[\[(]\s*{_RUNNER}\s*,\s*\[?|,\s*{_RUNNER}\s*,\s*\[""")
_TOOLS = {"npm", "npx", "pnpm", "yarn", "bun", "bunx", "uv", "uvx", "pip", "pipx", "node", "deno"}
_TOOLS |= {"python", "python3", "docker"}  # ["npx", "uvx", "python"] is a list of programs
_SERVER = re.compile(rf"""["']?command["']?\s*[:=]\s*{_RUNNER}\s*,?\s*["']?args["']?\s*[:=]\s*\[""")
_SERVER_YAML = re.compile(
    r"""command:[ \t]*["']?(npx|bunx|uvx|pipx)["']?[ \t]*\n\s*args:[ \t]*\n"""
    r"((?:[ \t]*-[ \t].*\n?)+)"
)
_TITLE = re.compile(r"[^`<]*<https?:")  # `pip install docs <https://...>`_ is a link in a .rst

_WRITTEN = {
    *(".md", ".rst", ".txt", ".adoc", ".mdx", ".py", ".ipynb", ".sh", ".bash", ".zsh", ".ps1"),
    *(".bat", ".yml", ".yaml", ".toml", ".cfg", ".mk", ".j2", ".dockerfile", ""),
    *(".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts", ".vue", ".svelte", ".astro"),
    *(".json", ".jsonc", ".mdc"),
}
_BARE = re.compile(r"^(?:Dockerfile|Containerfile|Makefile|justfile|README|INSTALL)", re.IGNORECASE)
_IMAGE = re.compile(r"^(?:Dockerfile|Containerfile|Makefile)\.", re.IGNORECASE)  # Dockerfile.ci
_PAST = re.compile(r"^(?:change|history|news|releas|what.?s.?new|migrat|upgrad)", re.IGNORECASE)
_NOTES = re.compile(r"\.(?:mdx?|rst|txt|adoc|ipynb)$|^[^.]+$", re.IGNORECASE)
_LIST_OF_CHANGES = re.compile(r"^change.*\.(?:ya?ml|json|toml)$", re.IGNORECASE)
_CODE = {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts"}
_FOR_TESTS = re.compile(r"(?:^|[._-])(?:tests?|specs?|mocks?|fixtures?|e2e)[._-]", re.IGNORECASE)
_LARGEST = 3_000_000  # bytes of one file
_LONGEST = 8_000  # characters of one command
_QUICK = re.compile(rb"pip|npx|uvx|bunx|npm |yarn |bun |easy_install|\buv[ \"']|poetry|pdm")


@dataclass(frozen=True)
class Command:
    """An install command: what it names, and where it is."""

    names: tuple[str, ...]
    line: int
    beside: str = ""  # the option that makes pip look in another place and in PyPI
    npm: bool = False  # npm has these names, or PyPI
    runs: bool = False  # it runs the first one right away: uvx, npx
    examples: tuple[str, ...] = ()  # names of npm that show where the real one goes: my-package
    module: bool = False  # a message says to install it, by the name that the code imports


def _read(said: Iterable[str], only_first: bool) -> tuple[list[str], str]:
    """The packages after ``pip install``, and the other place that it looks in."""
    out, chosen, beside = [], [], ""
    words = [word.strip("\"',.:;") for word in said]
    # Some documents that a program writes say: pip install '--pre acme'
    words = [w for word in words for w in (word.split() if _APART.match(word) else [word])]
    while words:
        word = words.pop(0)
        if _INDEX.fullmatch(word):  # its options are not here, and it may be --extra-index-url
            beside = beside or word
            continue
        if not word.startswith("-"):
            out.append(word)
            continue
        option, _, value = word.partition("=")
        value = value.strip("\"'")
        if option in _TAKES_ONE and not value and words and not words[0].startswith("-"):
            value = words.pop(0)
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


def _list(text: str, start: int) -> list[str]:
    """What a list in Python has, up to the bracket that closes it.

    "{}" is one that is not written out, such as a variable or ``str(root / "bin")``.
    """
    items: list[str] = []
    now: list[str] = []
    depth = 0
    for token in _TOKEN.finditer(text, start, start + _LONGEST):
        double, single, nothing, other = token.groups()
        if nothing is not None:
            continue
        if not depth and other in (",", ")", "]", "}"):
            if now:
                items.append("{}" if "{}" in now else "".join(now))
            if other != ",":
                return items
            now = []
            continue
        depth += (other in ("(", "[", "{")) - (other in (")", "]", "}"))
        now.append("{}" if other else double or single or "")
    return []


def _read_npm(said: Iterable[str], only_first: bool) -> list[str]:
    """The packages after ``npm install``, or the one that ``npx`` runs."""
    out, chosen = [], []
    words = [word.strip("\"',.:;") for word in said]
    while words:
        word = words.pop(0)
        if not word.startswith("-"):
            out.append(word)
            if only_first:  # the rest is for the program
                break
            continue
        option, _, value = word.partition("=")
        if option in _NPM_TAKES_ONE and not value and words and not words[0].startswith("-"):
            value = words.pop(0)
        elif words and words[0] in ("true", "false"):  # --unsafe-perm true
            words.pop(0)
        if only_first and option in _NPM_ONLY_LOCAL and value != "false":
            return []
        if option == "--registry" and "registry.npmjs.org" not in value:
            return []  # npm is not asked
        if option in ("-p", "--package"):
            chosen.append(value)
    names = [m[1] for word in chosen or out if (m := _NPM_NAME.fullmatch(word))]
    return [name for name in names if not _NPM_NOT_A_NAME.search(name)]


def _npm_example(name: str) -> bool:
    parts = name.removeprefix("@").split("/")
    return bool(_NPM_EXAMPLE.match(name)) or any(_EXAMPLE.search(part) for part in parts)


def _command_npm(text: str, at: int, names: Iterable[str], runs: bool) -> Command:
    named, examples = list(dict.fromkeys(names)), []
    for name in named[:]:
        if _npm_example(name):
            named.remove(name)
            examples.append(name)
    line = text.count("\n", 0, at) + 1
    return Command(tuple(named), line, npm=True, runs=runs, examples=tuple(examples))


def _created(name: str, tool: str) -> str:
    """``npm create acme`` runs create-acme, and ``npm create @acme/app`` @acme/create-app."""
    scope, _, name = name.rpartition("/")
    if tool.startswith("pnpm") and name.startswith("create-"):  # pnpm does not add it twice
        return f"{scope}/{name}" if scope else name
    return f"{scope}/create-{name}" if scope else f"create-{name}"


def _variable(found: re.Match[str]) -> str:
    """What stands for a variable: its name when it is an index, and else nobody knows."""
    named = re.search(r"\w*(?:INDEX|FIND_LINKS)\w*", found[0], re.IGNORECASE)
    return f"${named[0]}" if named else "{}"


def _said(text: str, start: int, end: int) -> tuple[list[str], bool, bool] | None:
    """The words of a command, whether its sentence goes on, and whether it is loose in one.

    None when it is not a command.
    """
    before = text[text.rfind("\n", 0, start) + 1 : start]
    if not _BEFORE.search(before) or _DENIED.search(before) or _NAMED.match(before):
        return None
    if _TITLE.match(text, end):
        return None
    rest = re.split(r"(?<!\\)\n", text[end : end + _LONGEST], maxsplit=1)[0]
    if len(rest) == _LONGEST:  # its last name can be half of one
        rest = rest[: max(rest.rfind(" "), 0)]
    rest = re.sub(r"\\\n\s*", " ", rest)
    rest = _VARIABLE.sub(_variable, rest)
    rest = re.sub(r"\s+@\s+", "@", rest)  # "acme @ git+https://..."
    # The quote that the command is in ends it. An apostrophe can be part of a word.
    quoted, inside = _QUOTED.search(before), False
    for mark in ('"', "`", "'"):
        alone = re.compile(rf"(?<!\\){mark}")  # not one that is inside of a text: \"
        opened = mark != "'" and len(alone.findall(before)) % 2
        if opened or (quoted and quoted[1] == mark and (mark == "'" or not quoted[2])):
            rest, *after = alone.split(rest, maxsplit=1)
            if after and _DENIED_AFTER.match(after[0]):
                return None
            rest, inside = rest.rstrip(" .!").replace(f"\\{mark}", mark), True
        elif quoted and quoted[1] == mark:
            rest = ""  # it is closed: each can use "its" uvx version
    rest = _ENDS.split(_TAG.sub(" ", rest), maxsplit=1)[0]
    said, *more = _GOES_ON.split(rest, maxsplit=1)
    return _WORD.findall(said), bool(more), not inside and bool(_SENTENCE.search(before))


def commands(text: str) -> Iterator[Command]:
    """The install commands in a text."""
    yield from _pip(text)
    yield from _npm(text)
    yield from _started(text)


def _command(
    text: str, at: int, names: Iterable[str], beside: str = "", runs: bool = False
) -> Command:
    line = text.count("\n", 0, at) + 1
    return Command(tuple(dict.fromkeys(pep503(name) for name in names)), line, beside, runs=runs)


def _pip(text: str) -> Iterator[Command]:
    for m in _LISTED.finditer(text):
        if text[: m.start()].rstrip().endswith("{"):  # {"uv", "pip"} is a set of words
            continue
        names, beside = _read(_list(text, m.end()), only_first=False)
        if names:
            yield _command(text, m.start(), names, beside)
    for m in _TOOL.finditer(text):
        found = _said(text, m.start(), m.end())
        if found is None:
            continue
        words, goes_on, _ = found
        names, beside = _read(words, only_first=bool(m["one"]))
        prose = _PROSE | _HELPS if m["one"] else _PROSE
        if any(name.lower() in prose for name in names):
            continue
        # An ordinary word in the middle of a sentence is a word of the sentence.
        kept = [n for n in names if not (goes_on and re.fullmatch(r"[a-z]+", n))]
        if kept:
            runs = bool(m["one"]) and not m["one"].endswith("install")
            yield _command(text, m.start(), kept, beside, runs)


def _npm(text: str) -> Iterator[Command]:
    for m in _NPM.finditer(text):
        found = _said(text, m.start(), m.end())
        if found is None:
            continue
        words, goes_on, loose = found
        names = _read_npm(words, only_first=not m["all"])
        if any(name in _NPM_PROSE for name in names):
            continue
        kept = [n for n in names if not ((goes_on or loose) and re.fullmatch(r"[a-z]+", n))]
        if m["create"]:
            kept = [_created(name, m["create"]) for name in kept]
        if kept:
            yield _command_npm(text, m.start(), kept, bool(m["one"]))


def _started(text: str) -> Iterator[Command]:
    """What a program or the configuration of an MCP server starts with npx or uvx."""
    found = [(m, m[1], _list(text, m.end())) for m in _SERVER.finditer(text)]
    found += [(m, m[1] or m[2], _list(text, m.end())) for m in _RUNS.finditer(text)]
    for m in _SERVER_YAML.finditer(text):
        items = [re.sub(r"^\s*-\s+|\s+#.*$", "", item) for item in m[2].splitlines()]
        found.append((m, m[1], [item.strip().strip("\"'") for item in items if item.strip()]))
    for m, tool, items in found:
        if tool == "cmd":  # Windows: cmd /c npx acme
            tool, items = next(
                ((x, items[i + 1 :]) for i, x in enumerate(items) if x in ("npx", "uvx", "bunx")),
                ("", []),
            )
        if tool in ("pnpm", "yarn", "npm", "pipx"):  # pnpm dlx acme, npm exec acme, pipx run acme
            runs = {"npm": ("exec", "x"), "pipx": ("run",)}.get(tool, ("dlx",))
            if not items or items[0] not in runs:
                continue
            tool, items = "uvx" if tool == "pipx" else "npx", items[1:]
        if items and items[0] in _TOOLS:
            continue
        if tool == "uvx":
            names, beside = _read(items, only_first=True)
            if names:
                yield _command(text, m.start(), names, beside, runs=True)
        elif tool and (names := _read_npm(items, only_first=True)):
            yield _command_npm(text, m.start(), names, runs=True)


def _notebook(data: bytes) -> Iterator[tuple[str, str]]:
    """The cells of a notebook, which is one long line of JSON for a reader of lines."""
    try:
        cells = json.loads(data).get("cells") or []
        for number, cell in enumerate(cells, 1):
            yield f", cell {number}", "".join(cell.get("source") or ())
    except (ValueError, AttributeError, TypeError):
        return


def _is_python(path: Path) -> bool:
    return path.suffix == ".py"


def is_left_out(rel: Path) -> bool:
    """Whether a file is a test, or a document about other versions, whose commands were for those.

    A program or a workflow called release or upgrade is not one of these. And .github/actions/test
    is an action, which runs with the keys of the project.
    """
    action = rel.parts[:2] == (".github", "actions")
    if is_test_path(Path(rel.name) if action else rel):
        return True
    if _LIST_OF_CHANGES.match(rel.name):
        return rel.parts[0] != ".github"
    return bool(_PAST.match(rel.name) and _NOTES.search(rel.name))


def in_project(project: Path, exclude: Sequence[str] = ()) -> Iterator[tuple[str, Command]]:
    """Every install command of a project and its place, without its tests and its changelog."""
    files = sorted(_source_files(project, _WRITTEN, also=_IMAGE))
    parts = (path.relative_to(project).with_suffix("").parts for path in files if _is_python(path))
    own = {part for place in parts for part in place}  # the modules of the project itself
    for path in files:
        rel = path.relative_to(project)
        if path.suffix == "" and not _BARE.match(path.name):
            continue
        if is_left_out(rel):
            continue
        if path.suffix in _CODE and _FOR_TESTS.search(path.name):
            continue
        if any(fnmatch(rel.as_posix(), pattern) for pattern in exclude):
            continue
        try:
            data = path.read_bytes()
        except OSError:
            continue
        if len(data) > _LARGEST:
            continue
        if _is_python(path) and b"nstall" in data:
            for module, line in needed.modules(data.decode("utf-8", "replace")):
                if module not in own:
                    yield (
                        f"{rel.as_posix()}:{line}",
                        Command((pep503(module),), line, module=True),
                    )
        if not _QUICK.search(data):
            continue
        if path.suffix in (".json", ".jsonc") and path.name != "package.json":
            if len(data) < _LARGEST // 10 and b"command" in data:  # the servers of a configuration
                for command in _started(data.decode("utf-8", "replace")):
                    yield f"{rel.as_posix()}:{command.line}", command
        elif path.suffix == ".ipynb":
            for cell, text in _notebook(data):
                for command in commands(text):
                    yield f"{rel.as_posix()}{cell}", command
        else:
            for command in commands(data.decode("utf-8", "replace")):
                yield f"{rel.as_posix()}:{command.line}", command
