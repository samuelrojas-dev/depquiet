"""The repositories of GitHub that a program takes code from, by the way that programs write it.

A guide says ``claude plugin marketplace add acme-dev/tool``. A program has the same command as a
list, ``["plugin", "marketplace", "add", "acme-dev/tool"]``, often with one word in each line. It
also has the address of a release that it downloads, the repository of a plugin in a file of
settings, and the one that it asks for its own updates.
"""

from __future__ import annotations

import re
from collections.abc import Iterator, Sequence
from itertools import islice
from pathlib import Path

from depquiet.installcommands import _list

THERE = r"(?P<owner>[A-Za-z\d](?:[A-Za-z\d-]{0,38}))/(?P<repo>[\w.-]+?)(?:\.git)?"
HUB = r"(?:(?:https?|git|ssh)://(?:[^@/\s]{1,80}@)?(?:www\.)?github\.com/|git@github\.com:)"
# Languages whose install commands are not read, but whose programs can take something from GitHub.
PROGRAMS = {".go", ".rs", ".rb", ".php", ".cs", ".java", ".kt", ".swift", ".lua", ".dart"}
_TEST = re.compile(r"(?:^|_)tests?\.(?:rs|dart|lua|php)$|(?:[a-z\d]Tests?|^Tests?)\.[a-z]+$")
_TESTS = re.compile(r"testdata|(?:.*[a-z\d.])?Tests?")  # and its folder: commonTest, Acme.Tests
# In Rust the tests are often at the end of the file that they are about.
_INSIDE = re.compile(r"^\s*#\[cfg\(test\)\]\s*(?:pub\s+)?mod\s+\w+\s*\{", re.MULTILINE)
_CODE = {
    *PROGRAMS,
    *(".py", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts", ".vue", ".svelte"),
    *(".sh", ".bash", ".zsh", ".ps1", ".bat", ".mk", ".json", ".jsonc", ".yml", ".yaml", ".toml"),
    "",
}
# The first word of a command that is in a list, and what comes before it in a terminal.
_BEFORE = {
    **{"plugin": "", "plugins": "", "extensions": "", "extension": "gh ", "clone": "git "},
    **{"skills": "npx ", "tap": "brew ", "degit": "", "tiged": "", "install": "cargo "},
    "repo": "gh ",
}
_FIRST = re.compile(
    r"""(?<!\w)["'](?P<word>plugins?|extensions?|clone|skills|tap|degit|tiged|install|repo|add)"""
    r"""(?:@[\w.^~-]*)?["']\s*,"""
)
_SKILLS = re.compile(r"(?<![\w./-])skills(?![\w./-])")  # the program, and not a name with it
_ONE = re.compile(rf"{THERE}(?:[@#].*)?")  # acme/tool, and nothing before it
_COMMIT = re.compile(
    r"(?<![\da-f])(?!0{40})(?:[\da-f]{40}|[\da-f]{64})(?![\da-f])"
    r"|(?<![\dA-F])(?!0{40})[\dA-F]{64}(?![\dA-F])"
    r"|\bsha(?:256|384|512)-(?!A{40})"  # Nix writes AAAA... where the hash is not known yet
)
SHA256 = re.compile(
    r"(?<![\da-f])(?!0{64})[\da-f]{64}(?![\da-f])|\bsha256-(?!A{40})", re.IGNORECASE
)
_PIPED = re.compile(r"\|\s*(?:sudo\s+(?:-\S+\s+)*)?(?:env\s+)?(?:\w+=\S+\s+)*(?:ba|z|da|k)?sh\b")
_ACTION = re.compile(r"\s*(?:-\s*)?uses:")
_MOST = 1_000  # commands in one file: with more, it is data
_NEXT = 3  # lines after a clone where its commit can be
_NEAR = 6  # lines around a download where its hash can be
_DOWNLOAD = re.compile(
    rf"https?://(?:github\.com/{THERE}/(?:releases/(?:latest/)?download|archive|zipball|tarball)/"
    r"|(?P<server>codeload\.github\.com|raw\.githubusercontent\.com(?:/wiki)?"
    r"|api\.github\.com/repos)/"
    rf"{THERE.replace('owner', 'owner2').replace('repo', 'repo2')}/)(?P<rest>[^\s\"'`<>)]*)"
)
_FROM_API = re.compile(r"releases|tarball|zipball|contents")
# A picture, a text and the schema of a file of settings are not code.
_SEEN = re.compile(
    r"\.(?:png|jpe?g|gif|svg|webp|ico|bmp|avif|mp4|webm|pdf|md|mdx|rst|txt|ttf|woff2?)(?:[?#]|$)"
    r"|LICEN[CS]E|schema",
    re.IGNORECASE,
)
_REMARK = re.compile(r"\s*(?://|/?\*|#|--|<!--)")
_TEXT = r"[\"']?\s*:\s*(?P<quote>[\"']?)"
_SOURCE = re.compile(
    rf"[\"']source[\"']\s*:\s*[\"']github[\"']\s*,\s*[\"']repo[\"']\s*:\s*[\"']{THERE}[\"']"
    r"(?P<rest>[^}]*)"
)
_CLONED = re.compile(
    rf"[\"']source[\"']\s*:\s*[\"'](?:url|git|git-subdir)[\"']\s*,\s*[\"']url[\"']\s*:\s*"
    rf"[\"']{HUB}{THERE}/?[\"'](?P<rest>[^}}]*)"
)
# degit("acme/tool#main"), and `acme/templates/${name}#main` in a file that uses it
_DEGIT = re.compile(r"\b(?:degit|tiged|giget)\b")
_COPIED = re.compile(
    rf"\b(?:degit|tiged)\(\s*[\"'`](?:github:|gh:|{HUB})?{THERE}(?P<rest>[/#][^\"'`]*)?[\"'`]"
    rf"|(?:\bdownloadTemplate\(\s*[\"'`](?:github:|gh:)|[\"'`]gh:)"
    rf"{THERE.replace('owner', 'owner2').replace('repo', 'repo2')}(?P<rest2>[/#][^\"'`]*)?[\"'`]"
    rf"|[\"'`]{THERE.replace('owner', 'owner3').replace('repo', 'repo3')}"
    r"(?P<rest3>(?:/[^\s\"'`#]*)?#(?:\$\{|main\b|master\b)[^\"'`]*)[\"'`]"
)
_WORD = r"[\"'`](?P<owner2>[A-Za-z\d][A-Za-z\d-]{0,38})[\"'`]"
_NEWEST = re.compile(
    # An address or a part: selfupdate.UpdateSelf(v, "acme/tool"), buildUpdateChecker("https://...
    r"(?:\bselfupdate\.\w+\([^()\n]{0,80}|\bParseSlug\(\s*|\bbuildUpdateChecker\(\s*"
    r"|\bGit[Hh]ub(?:Source|UpdateManager)\(\s*|\bupdateElectronApp\([^()]{0,80}?\brepo:\s*)"
    rf"[\"'`]{HUB.replace('(?:', '(?:', 1)}?{THERE}/?[\"'`]"
    rf"|\bget_repo\(\s*[\"']{THERE.replace('owner', 'owner3').replace('repo', 'repo3')}[\"']\s*\)"
    r"\s*\.\s*get_(?:latest_)?releases?\("
    # Two words: .repo_owner("acme").repo_name("tool"), getLatestRelease({ owner: "acme", ...
    r"|(?:\.repo_owner\(\s*|\bNewRepositorySlug\(\s*|\bsetGitHubUserAndRepo\(\s*"
    r"|\b(?:[gG]etLatestRelease|[lL]istReleases|[gG]etReleaseByTag|download(?:Tar|Zip)ballArchive)"
    rf"\((?:\s*\{{\s*owner:\s*|\s*[\w.()]+\s*,\s*)){_WORD}\s*(?:\)\s*\.repo_name\(|,(?:\s*repo:)?)\s*"
    r"[\"'`](?P<repo2>[\w.-]+)[\"'`]"
)
_UPDATES = re.compile(r"\bprovider[\"']?\s*:\s*[\"']?github\b[\"']?")  # of electron-builder
_OWNER = re.compile(rf"\bowner{_TEXT}(?P<owner>[A-Za-z\d][A-Za-z\d-]{{0,38}})(?=[\s\"',}}]|$)")
_REPO = re.compile(rf"\brepo{_TEXT}(?P<repo>[\w.-]+)")


def is_test(path: Path) -> bool:
    """Whether a file of these languages is a test, by the names that they give them."""
    if any(_TESTS.fullmatch(part) for part in path.parts):
        return True
    return path.suffix in PROGRAMS and bool(_TEST.search(path.name))


def without_tests(text: str, path: Path) -> str:
    """The text of a program, without the tests that are inside."""
    inside = _INSIDE.search(text) if path.suffix == ".rs" else None
    return text[: inside.start()] if inside else text


def _line(text: str, at: int) -> int:
    return text.count("\n", 0, at) + 1


def has_hash(lines: Sequence[str], number: int, kind: re.Pattern[str] = _COMMIT) -> bool:
    """Whether there is a sha256 or a commit near a download, and not the one of an action."""
    if _PIPED.search(lines[number - 1]):  # nobody can look at it before it runs
        return False
    near = lines[max(number - 1 - _NEAR, 0) : number + _NEAR]
    return any(kind.search(line) and not _ACTION.match(line) for line in near)


def lists(text: str) -> Iterator[tuple[str, int]]:
    """Each command that is written as a list, as in a terminal, with the line of its address."""
    for m in islice(_FIRST.finditer(text), _MOST):
        words = _list(text, m.start())
        address = next((w for w in words[1:] if "/" in w and not w.startswith("-")), "")
        if not address or (m["word"] == "tap" and "brew" not in text):  # "tap", "image/vnd.tap"
            continue
        at = max(text.find(address, m.end()), m.start())  # it can have a backslash
        number = _line(text, at)
        if m["word"] == "add":
            # ["add", "acme/skills"] is of "npx skills", and could be of git: git add docs/a.md
            one = _ONE.fullmatch(address)
            if not one or "skill" not in one["repo"].lower():
                continue
            if not _SKILLS.search(text):
                continue
            words = ["skills", *words]
        said = _BEFORE["skills" if m["word"] == "add" else m["word"]] + " ".join(words)
        if m["word"] == "clone":  # it goes to its commit afterwards
            said += " " + " ".join(text[at : at + 2_000].splitlines()[1 : 1 + _NEXT])
        yield said, number


def downloads(text: str, path: Path) -> Iterator[tuple[str, str, int]]:
    """The owner, the repository and the line of what a program downloads, without a hash."""
    lines = text.splitlines()
    program = path.suffix.lower() in _CODE
    for number, line in enumerate(lines, 1):
        if "github" not in line or _REMARK.match(line):
            continue
        for m in _DOWNLOAD.finditer(line):
            server, rest = m["server"] or "", m["rest"]
            if server and (not program or _SEEN.search(rest) or "schema" in line.lower()):
                continue
            if server.startswith("api") and not _FROM_API.match(rest):
                continue
            if _COMMIT.search(rest) or has_hash(lines, number):
                continue
            yield m["owner"] or m["owner2"], m["repo"] or m["repo2"], number


def templates(text: str) -> Iterator[tuple[str, str, int]]:
    """The owner, the repository and the line of each template that a program copies."""
    if not _DEGIT.search(text):
        return
    for m in _COPIED.finditer(text):
        n = next(n for n in ("", "2", "3") if m[f"owner{n}"])
        if not _COMMIT.search(m[f"rest{n}"] or ""):
            yield m[f"owner{n}"], m[f"repo{n}"], _line(text, m.start(f"owner{n}"))


def updates(text: str) -> Iterator[tuple[str, str, int]]:
    """The owner, the repository and the line of where a program looks for its newest release."""
    for m in _NEWEST.finditer(text):
        n = next(n for n in ("", "2", "3") if m[f"owner{n}"])
        yield m[f"owner{n}"], m[f"repo{n}"], _line(text, m.start(f"owner{n}"))


def settings(text: str, path: Path) -> Iterator[tuple[str, str, int]]:
    """The owner, the repository and the line of each plugin, and of the updates of a program."""
    for m in (*_SOURCE.finditer(text), *_CLONED.finditer(text)):
        if not _COMMIT.search(m["rest"]):
            yield m["owner"], m["repo"], _line(text, m.start("owner"))
    for m in _UPDATES.finditer(text):
        start = max(text.rfind("{", 0, m.start()), text.rfind("\n\n", 0, m.start()), 0)
        ends = [end for x in ("}", "\n\n") if (end := text.find(x, m.end())) > 0]
        some = text[start : min(ends, default=len(text))]
        owner, repo = _OWNER.search(some), _REPO.search(some)
        if not owner or not repo:
            continue
        # In YAML a text needs no quotes. In a program a word without them is a variable.
        if path.suffix in (".yml", ".yaml") or (owner["quote"] and repo["quote"]):
            yield owner["owner"], repo["repo"], _line(text, start + owner.start())
