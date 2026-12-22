"""Maven's version order, as ``ComparableVersion`` in Maven itself compares two versions.

Maven knows a few qualifiers (``alpha``, ``beta``, ``milestone``, ``rc``, ``snapshot``, ``sp``)
and puts every other one *after* the release: ``2.9.0.pr1``, ``32.0.0-jre`` and ``1.5.2.1-PN``
are newer than the version they follow. Semver's order has those three the other way round.
"""

from __future__ import annotations

import re
from functools import total_ordering
from itertools import zip_longest

_TOKEN = re.compile(r"([.\-_]?)(\d+|[^\d.\-_]+|(?=[.\-_]|$))")
_NULL = (0, "", "final", "ga", "release")
_KNOWN = ("alpha", "beta", "milestone", "rc", "snapshot", "", "sp")
_SHORT = {"a": "alpha", "b": "beta", "m": "milestone"}
_SAME = {"cr": "rc", "final": "", "ga": "", "release": ""}

Token = tuple[str, "int | str"]


def _tokens(version: str) -> list[Token]:
    out: list[Token] = []
    found = [m for m in _TOKEN.finditer(version.strip().lower()) if m.group(0)]
    for i, match in enumerate(found):
        sep, text = match.groups()
        if text.isdigit() or not text:
            value: int | str = int(text or 0)
        else:
            after = found[i + 1].group(0) if i + 1 < len(found) else ""
            value = _SHORT.get(text, text) if after[:1].isdigit() else text
        # A change between digits and letters is a hyphen, and so is the dot before letters.
        hyphen = i and (sep != "." or isinstance(value, str))
        out.append(("-" if hyphen else "." if i else "", value))
    # Drop what adds nothing ("1.0.0", "1.0.Final") at the end and before every hyphen.
    i = len(out) - 1
    while i > 0:
        if out[i][1] in _NULL:
            out.pop(i)
        else:
            while i > 0 and out[i][0] != "-":
                i -= 1
        i -= 1
    return out


def _rank(token: Token) -> tuple[int, int, str]:
    sep, value = token
    if isinstance(value, int):
        return (2 if sep == "-" else 3, value, "")
    value = _SAME.get(value, value)
    return (1, _KNOWN.index(value), "") if value in _KNOWN else (1, len(_KNOWN), value)


@total_ordering
class MavenVersion:
    __slots__ = ("tokens",)

    def __init__(self, version: str) -> None:
        self.tokens = _tokens(version)

    def _pairs(self, other: MavenVersion) -> list[tuple[Token, Token]]:
        def pad(token: Token) -> Token:
            return (token[0], "" if token[0] == "-" else 0)

        return [
            (a or pad(b), b or pad(a))  # the shorter one is filled with what means nothing
            for a, b in zip_longest(self.tokens, other.tokens)
        ]

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, MavenVersion):
            return NotImplemented
        return all(_rank(a) == _rank(b) for a, b in self._pairs(other))

    def __lt__(self, other: MavenVersion) -> bool:
        for a, b in self._pairs(other):
            if _rank(a) != _rank(b):
                return _rank(a) < _rank(b)
        return False

    __hash__ = None  # type: ignore[assignment]
