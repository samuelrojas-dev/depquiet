"""``depquiet names --fix``: write where GitHub sends an old address, in the files that have it.

GitHub only sends an address to another one when the owner of the repository gave it a new name or
moved it, so its owner chose the new address. What leads nowhere is left for a person: the
entry can go out, or its author can have the code in another place.
"""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from depquiet.names import _some, _wrap
from depquiet.repositories import Later, Nobodys

_ADDRESS = re.compile(r"[A-Za-z\d][A-Za-z\d-]{0,38}/[\w.-]+")  # what goes into a file, no more
_PLACE = re.compile(r"(?P<file>.+):(?P<line>\d+)")
_NOWHERE = "It leads nowhere. Take it out, or look for where its author has the code now."
_NOT_SAID = "GitHub did not say where it leads."
_AGAIN = "Somebody has a repository there. Look at whose it is."
PAGE = "This page is of the old account, and GitHub does not send it to the new one."
_IN_PARTS = "It is not written in one piece there. Write {} by hand."
_NOT_WRITTEN = "This file cannot be written. Write {} by hand."

# A text, and what to put in the place of each address -> the new text, and the lines that changed
Change = Callable[[str, dict[str, str]], tuple[str, dict[str, list[int]]]]


@dataclass(frozen=True)
class Left:
    """An address that is still there."""

    name: str
    where: tuple[str, ...]
    why: str


@dataclass
class Written:
    new: dict[str, str] = field(default_factory=dict)  # old -> new, of what is in the files now
    files: list[str] = field(default_factory=list)
    left: list[Left] = field(default_factory=list)
    also: list[Left] = field(default_factory=list)  # what is worth a look, and is not wrong

    @property
    def done(self) -> set[str]:
        """The addresses that are not in any file now."""
        return self.new.keys() - {one.name for one in self.left}

    def to_dict(self) -> dict[str, Any]:
        def shown(ones: list[Left]) -> list[dict[str, Any]]:
            return [{"name": o.name, "where": list(o.where), "why": o.why} for o in ones]

        return {
            "written": self.new,
            "files": self.files,
            "left": shown(self.left),
            "look_also": shown(self.also),
        }


def moves(found: Iterable[Nobodys | Later]) -> tuple[dict[str, str], list[Left]]:
    """The new address of each one, and the ones that have none."""
    new, left = {}, []
    for one in found:
        if one.now is None:
            left.append(Left(one.name, one.where, _NOT_SAID))
        elif not one.now or not _ADDRESS.fullmatch(one.now):
            left.append(Left(one.name, one.where, _NOWHERE))
        elif one.now.lower() == one.name.lower():
            left.append(Left(one.name, one.where, _AGAIN))
        else:
            new[one.name] = one.now
    return new, left


def _ways(old: str, now: str) -> Iterator[tuple[str, str]]:
    """How a file can write an address: "brew tap acme/tools" is acme/homebrew-tools."""
    yield old, now
    tap = "/homebrew-"
    if tap in old.lower() and tap in now.lower():
        yield re.sub(tap, "/", old, flags=re.IGNORECASE), re.sub(tap, "/", now, flags=re.IGNORECASE)


def on_lines(numbers: Iterable[int]) -> Change:
    """The change of a file of a project: only the lines that take code from the address."""

    def change(text: str, new: dict[str, str]) -> tuple[str, dict[str, list[int]]]:
        lines, changed = text.splitlines(keepends=True), defaultdict(list)
        for number in sorted(set(numbers)):
            for old, now in new.items() if number <= len(lines) else ():
                line, many = lines[number - 1], 0
                for this, other in _ways(old, now):
                    # Not in acme-dev/tool-kit nor acme-dev/tool.js, and yes in acme-dev/tool.git
                    it = rf"(?<![\w.-]){re.escape(this)}(?![\w-]|\.(?!git(?![\w-]))\w)"
                    line, more = re.subn(it, other, line, flags=re.IGNORECASE)
                    many += more
                if many:
                    lines[number - 1] = line
                    changed[old].append(number)
        return "".join(lines), changed

    return change


def _write(file: Path, new: dict[str, str], change: Change) -> dict[str, list[int]] | None:
    """The lines that changed for each address. None when the file cannot be written."""
    try:
        if file.is_symlink():  # what is behind it can be of another project
            return None
        before = file.read_bytes().decode("utf-8")
        after, changed = change(before, new)
        if after != before:
            file.write_bytes(after.encode("utf-8"))
    except (OSError, UnicodeDecodeError):
        return None
    return changed


def in_project(project: Path, found: Iterable[Nobodys | Later]) -> Written:
    """Write the new addresses in the lines of a project that take code from the old ones."""
    found = list(found)
    new, left = moves(found)
    out = Written(left=left)
    asked: dict[str, dict[str, list[int]]] = defaultdict(lambda: defaultdict(list))
    odd: dict[str, list[str]] = defaultdict(list)  # places that are not a line of a file
    for one in found:
        for place in one.where if one.name in new else ():
            if m := _PLACE.fullmatch(place):
                asked[m["file"]][one.name].append(int(m["line"]))
            else:
                odd[one.name].append(place)
    parts: dict[str, list[str]] = defaultdict(list, odd)
    closed: dict[str, list[str]] = defaultdict(list)
    for place, names in sorted(asked.items()):
        numbers = [n for lines in names.values() for n in lines]
        changed = _write(project / place, {n: new[n] for n in names}, on_lines(numbers))
        if changed:
            out.files.append(place)
        for name, lines in names.items():
            if changed is None:
                closed[name] += [f"{place}:{n}" for n in lines]
                continue
            if name in changed:
                out.new[name] = new[name]
            parts[name] += [f"{place}:{n}" for n in lines if n not in changed.get(name, ())]
    _still(out, new, parts, _IN_PARTS)
    _still(out, new, closed, _NOT_WRITTEN)
    return out


def _still(out: Written, new: dict[str, str], places: dict[str, list[str]], why: str) -> None:
    for name, where in places.items():
        if where:
            out.left.append(Left(name, tuple(where), why.format(new[name])))


def in_list(
    files: Iterable[tuple[str, Path]],
    found: Iterable[Nobodys | Later],
    change: Callable[[Path], Change],
    known: dict[str, list[str]],
) -> Written:
    """Write the new addresses in every place of a list.

    ``known`` has the places of all the addresses of the list, by their name in small letters.
    """
    found = list(found)
    new, left = moves(found)
    out = Written(left=left)
    closed: dict[str, list[str]] = defaultdict(list)
    where = {one.name: one.where for one in found}
    for place, file in files:
        changed = _write(file, new, change(file)) if new else {}
        if changed:
            out.files.append(place or file.name)
        for name in changed or ():
            out.new[name] = new[name]
        if changed is None:
            for name in new:
                closed[name] += [w for w in where[name] if not place or w.startswith(f"{place}:")]
    _still(out, new, closed, _NOT_WRITTEN)
    for name, now in sorted(out.new.items()):
        if there := known.get(now.lower()):
            why = f"The list had {now} already, in {_some(there, 3)}. One of the two is enough."
            out.also.append(Left(name, where[name], why))
    return out


def offer(found: Iterable[Nobodys | Later], more: str = "") -> Iterator[str]:
    """That it can write them, when there is a new address."""
    if moves(found)[0]:
        yield f"depquiet names{more} --fix writes the new address of the ones that have one."


def lines(written: Written) -> Iterator[str]:
    """What it did, for a person."""
    if written.new:
        many = f"{len(written.new)} repositor{'y' if len(written.new) == 1 else 'ies'}"
        yield from _wrap(
            f"Wrote the new address of {many} in {_some(written.files)}. Look at the change with "
            "git diff.",
            0,
        )
    else:
        yield "No file was changed: there is no new address to write."
    for title, ones in (("Left for you:", written.left), ("Look also at:", written.also)):
        if ones:
            yield title
        for one in ones:
            yield from _wrap(f"{one.name}  {_some(one.where, 3)}", 2)
            yield from _wrap(one.why)
