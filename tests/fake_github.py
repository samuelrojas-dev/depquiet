"""An invented library on an invented GitHub, for the tests that read code."""

from __future__ import annotations

import difflib
from typing import Any

from depquiet import forkread
from depquiet.forkcheck import Release, blob
from depquiet.forkread import GitHub, NoAnswer, Unreadable

# One file in several states. The fix takes out two lines and puts in four.
BEFORE = """\
def parse(text):
    parts = text.split(",")
    size = int(parts[0])
    return parts[1:size]
"""
AFTER = """\
def parse(text):
    parts = text.split(",")
    size = min(int(parts[0]), MAX_SIZE)
    if len(parts) < size:
        raise ValueError("too short")
    return parts[1 : size + 1]
"""
LATER = AFTER + "\n\ndef dump(parts):\n    return str(parts)\n"
OTHER = "def parse(text):\n    return json.loads(text)\n"

LIB = "github.com/o/lib"
PATH = "lib/a.py"


def sha(name: str) -> str:
    return name.encode().hex().ljust(40, "0")[:40]


FIX = f"https://github.com/o/lib/commit/{sha('fix')}"


def diff_of(changes: dict[str, tuple[str, str]]) -> str:
    """A commit's diff as GitHub writes it, from the text of each file before and after."""
    out = []
    for path, (old, new) in changes.items():
        lines = difflib.unified_diff(
            old.splitlines(),
            new.splitlines(),
            f"a/{path}" if old else "/dev/null",
            f"b/{path}" if new else "/dev/null",
            lineterm="",
        )
        out.append("\n".join([f"diff --git a/{path} b/{path}", *lines]))
    return "\n".join(out) + "\n"


class FakeGitHub:
    """Repositories as ``{commit or tag: {path: text}}``, their tags, and the diffs and the
    messages of their commits. Without ``git``, there are no lists of files."""

    def __init__(self) -> None:
        self.trees: dict[str, dict[str, dict[str, str]]] = {}
        self.tags: dict[str, dict[str, str]] = {}
        self.diffs: dict[str, str] = {}
        self.logs: dict[tuple[str, str, str], list[tuple[str, str]]] = {}
        self.asked: list[str] = []
        self.down: tuple[str, ...] = ()  # parts of the addresses that nobody answers
        self.refused: tuple[str, ...] = ()  # and of the ones that get an HTTP error
        self.git = True

    def release(self, repository: str, tag: str, files: dict[str, str]) -> None:
        self.tags.setdefault(repository, {})[tag] = sha(tag)
        self.trees.setdefault(repository, {})[sha(tag)] = files
        self.trees[repository][tag] = files

    def get(self, url: str, body: bytes | None = None, headers: Any = None) -> bytes | None:
        self.asked.append(url)
        if any(part in url for part in self.down):
            raise NoAnswer("timed out")
        if any(part in url for part in self.refused):
            raise Unreadable(f"{url}: HTTP 403")
        host, _, path = url.removeprefix("https://").partition("/")
        if host == "raw.githubusercontent.com":
            owner, repo, ref, file = path.split("/", 3)
            text = self.trees.get(f"{owner}/{repo}", {}).get(ref, {}).get(file)
            return None if text is None else text.encode()
        if path.endswith("/git-upload-pack"):
            start = (body or b"").split(b"refs/tags/")[1].split(b"\n")[0].decode()
            tags = self.tags.get(path.removesuffix("/git-upload-pack"), {})
            lines = [f"{c} refs/tags/{t}\n" for t, c in tags.items() if t.startswith(start)]
            return b"".join(forkread._packet(line) for line in lines) + b"0000"
        return self.diffs.get(url, "").encode() or None

    def web(self) -> GitHub:
        """What a scan gets, with this instead of the network and of git."""
        web = GitHub(self.get)

        def ids(
            repository: str, paths: list[str], commits: list[str]
        ) -> dict[tuple[str, str], str]:
            trees = self.trees[repository] if self.git else {}
            return {
                (c, p): blob(trees[c][p].encode()) if p in trees[c] else ""
                for c in commits
                for p in paths
                if self.git
            }

        def changed(repository: str, before: Release, after: Release) -> list[str]:
            old, new = (self.trees[repository][r.ref] if self.git else {} for r in (before, after))
            return [path for path in {**old, **new} if old.get(path) != new.get(path)]

        web.ids = ids  # type: ignore[method-assign]
        web.changed = changed  # type: ignore[method-assign]
        web.log = lambda repository, before, after: self.logs.get(  # type: ignore[method-assign]
            (repository, before.tag, after.tag), []
        )
        return web


def advisory(
    *events: dict[str, str], links: tuple[str, ...] = (FIX,), package: str = LIB, **more: Any
) -> dict[str, Any]:
    """About ``package``, before 1.1.1 if no ``events`` say otherwise."""
    events = events or ({"introduced": "0"}, {"fixed": "1.1.1"})
    return {
        "id": "GHSA-aaaa-bbbb-cccc",
        "aliases": ["CVE-2026-1"],
        "summary": "parse reads past the end",
        "modified": "2026-06-01T00:00:00Z",
        "published": "2026-06-01T00:00:00Z",
        "database_specific": {"severity": "HIGH"},
        "references": [
            {"type": "PACKAGE" if link.count("/") == 4 else "WEB", "url": link} for link in links
        ],
        "affected": [
            {
                "package": {"name": package, "ecosystem": more.pop("ecosystem", "Go")},
                "ranges": [{"type": "SEMVER", "events": list(events)}],
            }
        ],
        **more,
    }
