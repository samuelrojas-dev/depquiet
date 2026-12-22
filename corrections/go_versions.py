"""Find advisories whose Go version does not exist, though its commit does.

A Go module without a release for a commit names it with a pseudo-version, whose prefix depends
on the tags before it: ``v1.9.2-0.20250521183405-c7a690348df7``. Written by hand, it is easy to
get wrong (``0.0.0-2025...`` for a module with tags, a hash one character too long, another
date), and version order then puts it in the wrong place:

- before the real one: vulnerable versions are missed (*missed*);
- after it: the fixed version is still reported (*false alarm*).

For each pseudo-version in the ranges, this asks proxy.golang.org which version its commit
really has and compares the two. A date with no commit (``0.0.0-20230621``) needs no lookup: a
plain number sorts before every real pseudo-version of that prefix, so as a fixed version it
covers none of them, and as the start of a range it covers them all.

    python corrections/go_versions.py ADVISORY_DATABASE_ROOT [--since 2020] [--json]

Exits 1 when a wrong version is not yet in ``go_versions_checked.json``. Reads version metadata
only; downloads no code.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import urllib.error
import urllib.request
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

import fixed_in_release as fir

from depquiet.rangecheck_locks import go_key

CHECKED = Path(__file__).with_name("go_versions_checked.json")
PROXY = "https://proxy.golang.org"
DATED = re.compile(r"\d{12,14}-([0-9a-f]{7,})$")
DATE_ONLY = re.compile(r"-(?:0\.)?\d{8,14}$")


class Unreadable(Exception):
    """The proxy gave no answer; not the same as "no such commit"."""


def dated(advisory: dict[str, Any]) -> list[tuple[str, str, str]]:
    """(module, event, version) for each version in a Go range that names a date and a commit."""
    out = []
    for a in advisory.get("affected", []):
        if a.get("package", {}).get("ecosystem") != "Go":
            continue
        for r in a.get("ranges", []):
            for event in r.get("events", []):
                out += [
                    (a["package"]["name"], k, v)
                    for k, v in event.items()
                    if DATED.search(v) or DATE_ONLY.search(v)
                ]
    return out


def real_version(module: str, commit: str, tries: int = 3) -> str | None:
    """The version Go gives ``commit`` in ``module``; None when the proxy says there is none."""
    path = re.sub("[A-Z]", lambda m: "!" + m.group().lower(), module)
    for _ in range(tries):
        try:
            with urllib.request.urlopen(f"{PROXY}/{path}/@v/{commit}.info", timeout=60) as r:
                return str(json.load(r)["Version"])
        except urllib.error.HTTPError as e:
            if e.code in (404, 410):
                reason = e.read().decode(errors="replace")
                if "timed out" in reason or "temporarily" in reason:
                    continue
                return None
        except OSError:
            continue
    raise Unreadable(module)


def judge(listed: str, real: str) -> str | None:
    """What reading ``listed`` instead of ``real`` as a bound does; None when they are equal."""
    a, b = go_key(listed), go_key(real)
    if a is None or b is None:
        return "unordered"
    if a == b:
        return None
    return "missed" if a < b else "false alarm"


def find(
    advisories: Iterable[dict[str, Any]],
    lookup: Callable[[str, str], str | None] = real_version,
    workers: int = 12,
) -> tuple[list[dict[str, Any]], int]:
    """(wrong versions, how many could not be read)."""
    uses: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for adv in advisories:
        for module, event, version in dated(adv):
            uses.setdefault((module, version), []).append(
                {
                    "id": adv["id"],
                    "event": event,
                    "severity": adv.get("database_specific", {}).get("severity") or "",
                }
            )

    def one(item: tuple[str, str]) -> str | Unreadable | None:
        match = DATED.search(item[1])
        if match is None:
            return None  # a date with no commit: judged below without a lookup
        try:
            return lookup(item[0], match.group(1)[:12])
        except Unreadable as e:
            return e

    with ThreadPoolExecutor(workers) as pool:
        reals = list(pool.map(one, uses))
    found, unread = [], 0
    for ((module, version), where), real in zip(uses.items(), reals, strict=True):
        if isinstance(real, Unreadable):
            unread += 1
        elif not DATED.search(version):
            found += [
                {
                    **w,
                    "module": module,
                    "listed": version,
                    "real": "no commit named",
                    "effect": "false alarm" if w["event"] == "introduced" else "missed",
                }
                for w in where
            ]
        elif real and (effect := judge(version, real)):
            found += [
                {**w, "module": module, "listed": version, "real": real, "effect": effect}
                for w in where
            ]
    return found, unread


def key(row: dict[str, Any]) -> str:
    return f"{row['id']} {row['module']} {row['event']}"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("root", type=Path)
    ap.add_argument("--since", default="0000")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()
    found, unread = find(fir.advisories(args.root, args.since))
    checked = json.loads(CHECKED.read_text(encoding="utf-8")) if CHECKED.exists() else {}
    new = [r for r in found if key(r) not in checked]
    if args.json:
        print(json.dumps(found, indent=1))
    else:
        for r in sorted(found, key=lambda r: (r["effect"], r["id"])):
            seen = f" (checked: {checked[key(r)]})" if key(r) in checked else ""
            print(
                f"{r['effect']}: {r['id']} ({r['severity'].lower()}) {r['module']} "
                f"{r['event']} {r['listed']}, really {r['real']}{seen}"
            )
        print(f"{len(found)} wrong versions, {len(new)} not checked; {unread} could not be read")
    return 1 if new else 0


if __name__ == "__main__":
    sys.exit(main())
