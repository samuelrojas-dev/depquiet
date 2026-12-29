"""The addresses that a program puts together: REPO = "acme-dev/tool", and later github.com/{REPO}.

Each line with such an address is written again with what the variables are, and is read like any
other. A constant can be in another file of the project, when they all say the same about it.
Nothing is run: a variable that a program computes stays unknown.
"""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Collection, Iterable, Iterator, Mapping, Sequence
from itertools import islice
from pathlib import Path

from depquiet.arguments import Functions

_SERVERS = (
    r"(?:github\.com|api\.github\.com/repos|raw\.githubusercontent\.com|codeload\.github\.com)"
)
# acme-dev, acme-dev/tool, https://github.com/acme-dev/tool and what comes after it.
_VALUE = rf"(?P<value>(?:https?://{_SERVERS}(?:/[^\s\"'`]*)?|[A-Za-z\d][\w.-]*(?:/[\w.-]+)?/?))"
_NAME = r"(?P<name>[A-Za-z_]\w*)"
# What a program takes when nobody says another thing: os.getenv("ACME_REPO", "acme-dev/tool")
_OR = (
    r"(?:(?:process\.env\.\w+|import\.meta\.env\.\w+)\s*(?:\|\||\?\?)\s*"
    r"|(?:os\.)?(?:environ\.get|getenv|env)\(\s*[\"']\w+[\"']\s*,\s*)?"
)
_SET = re.compile(  # const REPO: &str = "acme-dev/tool"
    rf"(?<![\w-]){_NAME}(?:[ \t]*:[ \t]*[^=\n,;(){{}}]{{1,40}}?)?[ \t]*[:?]?=\s*{_OR}[bfru]?"
    rf"(?P<quote>[\"'`]){_VALUE}(?P=quote)"
)
_GO = re.compile(  # const repo string = "acme-dev/tool"
    rf"\b(?:const|var)\s+{_NAME}\s+\w+\s*=\s*(?P<quote>[\"`]){_VALUE}(?P=quote)"
)
_SHELL = re.compile(  # REPO=acme-dev/tool, ARG REPO=acme-dev/tool, REPO="${REPO:-acme-dev/tool}"
    rf"^[ \t]*(?:(?:export|readonly|local|declare|typeset|ARG|ENV|set)\s+(?:-\w+\s+)*)?{_NAME}"
    rf"(?:\s*[:?]?=\s*|(?<=\w)[ ](?=[\w-]+/))[\"']?(?:\$\{{\w+:?[-=])?{_VALUE}\}}?[\"']?"
    r"(?=\s*(?:$|[#;&\\]))",
    re.MULTILINE,
)
_KEY = re.compile(  # "repo": "acme-dev/tool", and in YAML also without quotes
    rf"(?<![\w.-])(?P<around>[\"']?){_NAME}(?P=around)\s*(?::|=>)\s*(?P<quote>[\"'`]){_VALUE}(?P=quote)"
)
_YAML = re.compile(
    rf"^[ \t]*(?:-[ \t]+)?{_NAME}:[ \t]+[\"']?{_VALUE}[\"']?(?=[ \t]*(?:$|#))", re.MULTILINE
)
_SHELLS = {".sh", ".bash", ".zsh", ".mk", ".bat", ".dockerfile", ".j2", "", ".yml", ".yaml", ".md"}
_OF = r"(?P<of>(?:\w+(?:\.|::|->))*)"
_USED = re.compile(
    # ${{ env.REPO }}, {{ repo }}, ${REPO}, ${REPO:-acme-dev/tool}, {REPO}, #{REPO}, \(repo)
    rf"\$?\{{\{{\s*{_OF}(?P<a>\w+)\s*\}}\}}"
    rf"|[$#]?\{{{_OF.replace('of', 'of2')}(?P<b>\w+)(?::?-(?P<else>[\w./-]+))?\}}"
    rf"|[\\$]\({_OF.replace('of', 'of3')}\$?(?P<c>\w+)\)"
    r"|\$(?P<d>\w+)|%(?P<e>\w+)%"
    r"|[$#]?\{(?P<of5>\w+)\[[\"'](?P<g>\w+)[\"']\]\}"  # {tool["repo"]}
    # "https://github.com/" + REPO + "/releases"
    rf"|[\"'`]\s*[+.~]\s*{_OF.replace('of', 'of4')}\$?(?P<f>[A-Za-z_]\w*)\b(?!\()"
    r"(?:\s*[+.~]\s*[\"'`]|(?=\s*(?:[),;]|$)))"
)
_HOLE = re.compile(r"%[sv]|\{\d?\}")
_FORMAT = re.compile(  # "https://github.com/%s/%s/releases", owner, repo
    r"(?P<quote>[\"'`])(?P<text>[^\"'`\n]*(?:%[sv]|\{\d?\})[^\"'`\n]*)(?P=quote)"
    r"\s*(?:,|\.format\(|%\s*\(?)\s*(?P<args>[^()\n]{1,200})"
)
_ARGUMENT = re.compile(rf"\s*(?:[\"'`]([\w./-]+)[\"'`]|{_OF}\$?([A-Za-z_]\w*))\s*(?:,|$)")
_ADDRESS = re.compile(rf"{_SERVERS}[/:]")
# An address whose account or repository is not there, or one that a variable has.
_APART = re.compile(
    rf"{_SERVERS}[/:](?:[\w.-]+/)?(?:[$#{{%\\]|[\"'`]\s*[+.~])"
    rf"|[=:>]\s*[\"'`]?https?://{_SERVERS}\b"
)
# With a variable that has the whole address, which can be a parameter: git clone "$1"
_GETS = re.compile(r"\b(?:git\s+clone|curl|wget)\b[^\n]*\$")
_LONGEST = 2_000  # characters of a line: a longer one is data
_MOST = 400  # values of one variable: the list of what a program installs
_TOGETHER = 3  # lines between the account and the repository of one thing
_LINES = 5_000  # of one file, with the values of their variables
_WORDS = {"github", "secrets", "steps", "needs", "runner"}  # of GitHub Actions, and not of the file

# A constant that can be in another file.
_CONSTANT = re.compile(r"[A-Z][A-Z\d]*(?:_[A-Z\d]+)+|[A-Z]{4,}")
# Where a command that is a list, or the updates of a program, can have a variable.
_CALL = re.compile(
    r"[\"'](?:plugins?|extensions?|clone|skills|tap|degit|tiged|install|repo)(?:@[\w.^~-]*)?[\"']\s*,"
    r"|\.repo_owner\(|\bselfupdate\.\w+\(|\b(?:ParseSlug|NewRepositorySlug|buildUpdateChecker"
    r"|Git[Hh]ub(?:Source|UpdateManager)|updateElectronApp|setGitHubUserAndRepo|get_repo"
    r"|[gG]etLatestRelease|[lL]istReleases|[gG]etReleaseByTag|download(?:Tar|Zip)ballArchive)\("
)
_ALONE = re.compile(r"(?<=[\[(,:])(\s*)(?:[\w]+(?:\.|::))*([A-Za-z_]\w*)(?=\s*[,\])}])")
_WHOLE_CALL = 300  # characters

Place = int | str  # a line of the same file, or the file and the line of another one
Known = Mapping[str, Sequence[tuple[str, Place]]]  # name -> its values, and where each one is
Used = Sequence[tuple[re.Match[str], Sequence[tuple[str, Place]]]]  # each use in a line


def known(text: str, path: Path) -> tuple[Known, Known]:
    """The variables that a file sets with a text, and the keys of its objects."""
    yaml = path.suffix in (".yml", ".yaml")
    kinds = [_SET, _GO] if path.suffix == ".go" else [_SET]
    kinds += [_SHELL] if path.suffix in _SHELLS or path.name.startswith("Dockerfile") else []
    out: list[dict[str, dict[str, Place]]] = [defaultdict(dict), defaultdict(dict)]
    for which, kind in (*((0, k) for k in kinds), (1, _KEY), *(((0, _YAML),) if yaml else ())):
        last, number = 0, 1
        for m in kind.finditer(text):
            number, last = number + text.count("\n", last, m.start("value")), m.start("value")
            if len(out[which][m["name"]]) < _MOST:
                out[which][m["name"]].setdefault(m["value"], number)
    variables, keys = ({k: list(v.items()) for k, v in one.items()} for one in out)
    return variables, keys


def _name(m: re.Match[str]) -> str:
    return next(m[x] for x in "abcdefg" if m[x])


def _values(m: re.Match[str], variables: Known, keys: Known) -> Sequence[tuple[str, Place]]:
    """What one use of a variable can be."""
    of = next((m[x] for x in ("of", "of2", "of3", "of4", "of5") if m[x]), "")
    if of.split(".")[0] in _WORDS:
        return ()
    if m["else"]:
        return ((m["else"], 0),)
    # config.repo is a key of an object, or a variable of a class.
    return (*(keys.get(_name(m), ()) if of else ()), *variables.get(_name(m), ()))


def _formats(line: str) -> str:
    """The text of "https://github.com/%s/%s", owner, repo: https://github.com/{owner}/{repo}."""

    def fill(m: re.Match[str]) -> str:
        said = [a[1] or f"{{{a['of'] or ''}{a[3]}}}" for a in _ARGUMENT.finditer(m["args"] + ",")]
        rest = iter(said)

        def one(hole: re.Match[str]) -> str:
            at = hole[0].strip("{}%sv")
            value = said[int(at)] if at and int(at) < len(said) else next(rest, "")
            return value or hole[0]

        return f"{m['quote']}{_HOLE.sub(one, m['text'])}{m['quote']}"

    return _FORMAT.sub(fill, line)


def constants(text: str, path: Path) -> set[str]:
    """The constants that are a part of an address, and that this file does not set."""
    if not _APART.search(text):
        return set()
    names: set[str] = set()
    for line in text.splitlines():
        if len(line) <= _LONGEST and _ADDRESS.search(line):
            line = _formats(line) if _HOLE.search(line) else line
            names |= {_name(m) for m in _USED.finditer(line) if _is_address(line, m)}
    names = {name for name in names if _CONSTANT.fullmatch(name)}
    return names - set().union(*known(text, path)) if names else names


def shared(names: Collection[str], files: Iterable[tuple[str, str, Path]]) -> Known:
    """What the other files say of some constants, when they all say the same.

    ``files`` has the name of each file in the project, its text and its path.
    """
    out: dict[str, dict[str, Place]] = defaultdict(dict)
    for place, text, path in files:
        for one in known(text, path):
            for name in one.keys() & set(names):
                for value, line in one[name]:
                    out[name].setdefault(value, f"{place}:{line}")
    return {name: list(values.items()) for name, values in out.items() if len(values) == 1}


def filled(
    text: str, path: Path, others: Known | None = None
) -> Iterator[tuple[int, str, dict[str, Place]]]:
    """Each line with an address that has a variable, with its values.

    It gives the number of the line, the line and, for each value in it, the place that sets it.
    ``others`` has the constants of the rest of the project.
    """
    calls = list(islice(_CALL.finditer(text), _LINES))
    if not calls and not _APART.search(text) and not _GETS.search(text):
        return
    variables, keys = known(text, path)
    variables = {**(others or {}), **variables}

    def value(name: str) -> str:
        said = variables.get(name, ())
        return said[0][0] if len(said) == 1 else ""

    functions = Functions(text, path, value)
    yield from islice(_calls(text, calls, variables, functions), _LINES)
    yield from islice(_lines(text, variables, keys, functions), _LINES)


def _lines(
    text: str, variables: Known, keys: Known, functions: Functions
) -> Iterator[tuple[int, str, dict[str, Place]]]:
    whole = {
        name
        for one in (variables, keys)
        for name, values in one.items()
        if any(value.startswith("http") for value, _ in values)
    }
    has_whole = re.compile(rf"\b(?:{'|'.join(sorted(whole)) or '(?!)'})\b")
    lines = text.splitlines()
    seen = set()
    for number, line in enumerate(lines, 1):
        if len(line) > _LONGEST:
            continue
        if not (_ADDRESS.search(line) or has_whole.search(line) or _GETS.search(line)):
            continue
        if _HOLE.search(line):
            line = _formats(" ".join(lines[number - 1 : number + 3]))
        used = [(m, _values(m, variables, keys)) for m in _USED.finditer(line)]
        given = {m.start(): functions.values(_name(m), number) for m, _ in used if _is_plain(m)}
        used = [(m, given.get(m.start()) or values) for m, values in used]
        if line not in seen or any(given.values()):  # the same line gets the same values
            seen.add(line)
            yield from ((number, *one) for one in _each(line, used))


def _calls(
    text: str, calls: Iterable[re.Match[str]], variables: Known, functions: Functions
) -> Iterator[tuple[int, str, dict[str, Place]]]:
    """Each call with the texts of its variables: ["git", "clone", REPO]."""
    for call in calls:
        number = text.count("\n", 0, call.start()) + 1
        said = text[call.start() : call.end() + _WHOLE_CALL]
        used = []
        for m in _ALONE.finditer(said):
            values = functions.values(m[2], number) or variables.get(m[2], ())
            # Of a variable with two values, it can be any of them.
            if len(values) == 1 or (values and values is not variables.get(m[2])):
                used.append((m, [(f'{m[1]}"{value}"', at) for value, at in values]))
        for line, where in _each(said, used) if used else ():
            yield number, " ".join(line.split()), {v.strip()[1:-1]: at for v, at in where.items()}


def _is_plain(m: re.Match[str]) -> bool:
    """Whether it is {repo}, and not {config.repo}: only the first one can be a parameter."""
    return not any(m[x] for x in ("of", "of2", "of3", "of4", "of5", "else"))


def _each(line: str, used: Used) -> Iterator[tuple[str, dict[str, Place]]]:
    """The line with each value of its variables, when it is known what the address is."""
    many = [(m, v) for m, v in used if len(v) > 1 and _is_address(line, m)]
    if not any(v for _, v in used):
        return
    one = {m.start(): v[0] for m, v in used if len(v) == 1}
    if not many:
        yield _write(line, used, one)
        return
    # Two variables with several values: they go together when they are set next to each other.
    first, rest = many[0], many[1:]
    for value, at in first[1]:
        chosen = {**one, first[0].start(): (value, at)}
        for m, values in rest:
            if near := [v for v in values if _between(at, v[1]) <= _TOGETHER]:
                chosen[m.start()] = min(near, key=lambda v: _between(at, v[1]))
        yield _write(line, used, chosen)


def _between(one: Place, other: Place) -> int:
    """The lines between two places of a file."""
    return abs(other - one) if isinstance(one, int) and isinstance(other, int) else _LINES


def _is_address(line: str, m: re.Match[str]) -> bool:
    """Whether a variable is the account or the repository of an address, and not a version."""
    before = line[: m.start()]
    at = max((x.end() for x in _ADDRESS.finditer(before)), default=-1)
    return at < 0 or before.count("/", at) < 2


def _write(
    line: str, used: Used, chosen: Mapping[int, tuple[str, Place]]
) -> tuple[str, dict[str, Place]]:
    out, end = "", 0
    where: dict[str, Place] = {}
    for m, _ in used:
        if m.start() in chosen:
            value, at = chosen[m.start()]
            out += line[end : m.start()]
            out += value.rstrip("/")
            end = m.end()
            where[value] = at
    return out + line[end:], where
