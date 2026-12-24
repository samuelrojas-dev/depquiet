"""PHP applications whose advisories name something their lockfile does not hold.

GitHub's advisories name a Packagist package. When that package is an application (Composer's
``"type": "project"``), nobody installs it as a dependency: its users have a copy of it, or
install its code under another name. A scanner that matches a lockfile's names reports nothing.
``src/depquiet/data/applications.json`` tells depquiet what to look up instead:

- ``installed``: the locked package and the name its advisories use, with the same versions;
- ``itself``: the file where an application writes its own version;
- ``cloned``: the repositories of the others, whose release is the tag of the clone. This part
  is built here from Packagist's metadata.

Usage:
  python corrections/applications.py check [--history]
      The files give back the version of each application's newest releases, and each pair of
      names has the same releases. Exit 1 when one does not: that row would be wrong.
      --history also reads some 25 releases across each application's life, and counts them.
  python corrections/applications.py study ADVISORY_DATABASE_DIR [--write]
      The counts in docs/applications.md. --write rebuilds ``cloned``.

Reads public metadata, tags and single files; installs and runs nothing.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from collections import Counter
from collections.abc import Iterable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "src"))
sys.path.insert(0, str(HERE))

from installable import _fetch  # noqa: E402

from depquiet.applications import version_in  # noqa: E402
from depquiet.rangecheck_locks import is_regular, vkey  # noqa: E402

DATA = HERE.parent / "src" / "depquiet" / "data" / "applications.json"
RELEASES = 3  # how many of an application's newest releases to read
# A template people start their own project from: a clone of it is not an application.
TEMPLATES = {"magento/project-community-edition", "shopware/production", "laravel/laravel"}


# ------------------------------------------------------------------- Packagist and GitHub


def expand(releases: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Packagist's p2 format: each release lists only what changed from the one before."""
    out, current = [], {}  # type: ignore[var-annotated]
    for release in releases:
        for key, value in release.items():
            if value == "__unset":
                current.pop(key, None)
            else:
                current[key] = value
        out.append(dict(current))
    return out


def packagist(name: str) -> list[dict[str, Any]]:
    """The package's releases, newest first; none when Packagist does not have it."""
    raw = _fetch(f"https://repo.packagist.org/p2/{name}.json")
    return expand(json.loads(raw)["packages"].get(name, [])) if raw else []


def _remote(repository: str, *flags: str, ref: str = "") -> list[list[str]]:
    """``git ls-remote``: a [commit, ref] pair for each ref; none when it does not answer."""
    run = subprocess.run(
        ["git", "ls-remote", *flags, f"https://github.com/{repository}", *([ref] if ref else [])],
        capture_output=True,
        text=True,
        timeout=120,
    )
    return [line.split() for line in run.stdout.splitlines()] if run.returncode == 0 else []


def newest_tags(names: Iterable[str], pattern: str, count: int = RELEASES) -> dict[str, str]:
    """The newest final releases among tag ``names``: tag -> version. ``pattern`` is how the
    application writes them: ``v{}``, ``release-{}``, ``RELEASE_{_}`` (5_2_1 for 5.2.1), or
    ``{3}`` for three numbers, when older tags of something else have two."""
    before, _, after = pattern.partition("{")
    number = {"_}": r"\d+(?:_\d+)+", "3}": r"\d+\.\d+\.\d+"}.get(after, r"\d+(?:\.\d+)+")
    found = {}
    for name in names:
        match = re.fullmatch(re.escape(before) + f"({number})", name)
        if match:
            found[name] = match[1].replace("_", ".")
    newest = sorted(found, key=lambda tag: vkey(found[tag]) or (), reverse=True)[:count]
    return {tag: found[tag] for tag in newest}


# ------------------------------------------------------------------- check


def releases_of(row: dict[str, Any], count: int = RELEASES) -> dict[str, str]:
    refs = [ref.removeprefix("refs/tags/") for _, ref in _remote(row["repo"], "--tags", "--refs")]
    return newest_tags(refs, row["tags"], count)


def version_at(row: dict[str, Any], tag: str) -> str:
    """The version the application's own file states in the release ``tag``."""
    for name in row["files"]:
        raw = _fetch(f"https://raw.githubusercontent.com/{row['repo']}/{tag}/{name}")
        if version := version_in(row, (raw or b"").decode("utf-8", "replace")):
            return version
    return ""


def check_file(row: dict[str, Any]) -> list[str]:
    """What is wrong with an ``itself`` row, read at the application's newest releases.

    One of them may be the application's own slip: the file of Concrete CMS 9.5.6 says 9.5.5."""
    tags = releases_of(row)
    if not tags:
        return [f"{row['product']}: no release tag like {row['tags']} in {row['repo']}"]
    wrong = []
    for tag, version in tags.items():
        got = version_at(row, tag)
        if vkey(got) != vkey(version):
            wrong.append(f"{row['product']} {version}: the version file says {got or 'nothing'}")
    return wrong if len(wrong) > 1 else []


def history(row: dict[str, Any]) -> tuple[int, list[str], int]:
    """Of some 25 releases across its life: read right, read wrong (which), not read."""
    tags = list(releases_of(row, 10**6).items())
    right, wrong, unread = 0, [], 0
    for tag, version in tags[:: max(1, len(tags) // 24)]:
        got = version_at(row, tag)
        if not got:
            unread += 1
        elif vkey(got) == vkey(version):
            right += 1
        else:
            wrong.append(f"{version} says {got}")
    return right, wrong, unread


def check_pair(row: dict[str, Any]) -> list[str]:
    """What is wrong with an ``installed`` row: a release that only the locked name has."""
    ours = {r["version"].lstrip("v") for r in packagist(row["package"])}
    theirs = {r["version"].lstrip("v") for name in row["named"] for r in packagist(name)}
    newest = max((vkey(v) or () for v in theirs), default=())
    only = [v for v in ours - theirs if is_regular(v) and (vkey(v) or ()) < newest]
    if not theirs or len(only) > len(ours) // 20:
        return [f"{row['package']}: {len(only)} of {len(ours)} releases are not {row['named']}'s"]
    return []


def check(data: dict[str, Any]) -> list[str]:
    with ThreadPoolExecutor(8) as pool:
        found = [*pool.map(check_file, data["itself"]), *pool.map(check_pair, data["installed"])]
    return [line for lines in found for line in lines]


# ------------------------------------------------------------------- study


def advisories(root: Path) -> dict[str, tuple[str, set[str]]]:
    """Every reviewed advisory on a Packagist package: id -> (severity, names)."""
    out = {}
    for path in root.glob("advisories/github-reviewed/*/*/*/*.json"):
        text = path.read_text(encoding="utf-8")
        if '"Packagist"' not in text:
            continue
        record = json.loads(text)
        names = {
            entry["package"]["name"].lower()
            for entry in record.get("affected", [])
            if entry["package"]["ecosystem"] == "Packagist"
        }
        if names and not record.get("withdrawn"):
            severity = str(record.get("database_specific", {}).get("severity", "")).lower()
            out[record["id"]] = (severity, names)
    return out


def is_application(releases: list[dict[str, Any]]) -> bool:
    """Whether most of the package's releases are Composer projects, not dependencies."""
    kinds = Counter(release.get("type") or "library" for release in releases)
    return bool(kinds) and kinds.most_common(1)[0][0] == "project"


def repository(releases: list[dict[str, Any]]) -> str:
    url = str(((releases or [{}])[0].get("source") or {}).get("url", ""))
    match = re.fullmatch(r"https://github\.com/([\w.-]+/[\w.-]+?)(?:\.git)?/?", url)
    return match[1].lower() if match else ""


def cloned(projects: dict[str, str]) -> dict[str, list[str]]:
    """Repository -> advisory names, from advisory name -> repository. A repository that moved
    is also listed under its old address while GitHub still leads from there to the new one."""
    out: dict[str, set[str]] = {}
    for name, repo in projects.items():
        if not repo or name in TEMPLATES:
            continue
        out.setdefault(repo, set()).add(name)
        if name != repo:
            old, new = _remote(name, ref="HEAD"), _remote(repo, ref="HEAD")
            if old and old == new:
                out.setdefault(name, set()).add(name)
    return {repo: sorted(names) for repo, names in sorted(out.items())}


def study(root: Path, data: dict[str, Any], write: bool) -> None:
    found = advisories(root)
    names = sorted({name for _, named in found.values() for name in named})
    with ThreadPoolExecutor(8) as pool:
        releases = dict(zip(names, pool.map(packagist, names), strict=True))
    projects = {name for name in names if is_application(releases[name])}
    only = {i: v for i, v in found.items() if v[1] <= projects}
    if write:
        data["cloned"] = cloned({name: repository(releases[name]) for name in sorted(projects)})
        save(data)
    installed = {name for row in data["installed"] for name in row["named"]}
    itself = {name for row in data["itself"] for name in row["named"]}
    tagged = {name for named in data["cloned"].values() for name in named}

    def line(label: str, some: dict[str, tuple[str, set[str]]]) -> None:
        levels = Counter(severity for severity, _ in some.values())
        print(
            f"{label}: {len(some)} ({100 * len(some) / len(found):.1f}%), "
            f"{levels['critical']} critical, {levels['high']} high"
        )

    print(f"Reviewed advisories on Packagist packages: {len(found)}, naming {len(names)} packages")
    line(f"Naming only applications ({len(projects)})", only)
    left = dict(only)
    for label, covered in (
        ("found by the locked name", installed),
        ("found by the version file", itself),
        ("found by the tag of a clone", tagged),
    ):
        some = {i: v for i, v in left.items() if v[1] & covered}
        line(f"  {label}", some)
        left = {i: v for i, v in left.items() if i not in some}
    line("  not found", left)


def save(data: dict[str, Any]) -> None:
    """One row a line, as the file is written by hand."""
    rows = []
    for key in ("installed", "itself"):
        inner = ",\n".join("  " + json.dumps(row, ensure_ascii=False) for row in data[key])
        rows.append(f' "{key}": [\n{inner}\n ]')
    inner = ",\n".join(f"  {json.dumps(k)}: {json.dumps(v)}" for k, v in data["cloned"].items())
    rows.append(f' "cloned": {{\n{inner}\n }}')
    text = f'{{\n "about": {json.dumps(data["about"])},\n' + ",\n".join(rows) + "\n}\n"
    DATA.write_text(text, encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n")[0])
    todo = parser.add_subparsers(dest="todo", required=True)
    rows = todo.add_parser("check")
    rows.add_argument("--history", action="store_true")
    counts = todo.add_parser("study")
    counts.add_argument("database", type=Path)
    counts.add_argument("--write", action="store_true")
    args = parser.parse_args()
    data = json.loads(DATA.read_text(encoding="utf-8"))
    if args.todo == "study":
        study(args.database, data, args.write)
        return 0
    if args.history:
        with ThreadPoolExecutor(8) as pool:
            for row, (right, slips, unread) in zip(
                data["itself"], pool.map(history, data["itself"]), strict=True
            ):
                print(
                    f"{row['product']}: {right} read right, {unread} not read, {slips or 0} wrong"
                )
    wrong = check(data)
    for line in wrong:
        print(f"- {line}")
    print(f"{len(data['itself']) + len(data['installed'])} rows checked, {len(wrong)} problems")
    return 1 if wrong else 0


if __name__ == "__main__":
    raise SystemExit(main())
