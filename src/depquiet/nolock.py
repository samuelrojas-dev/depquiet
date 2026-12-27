"""Why a scan found nothing to read in a project, and what to do about it.

The first time somebody runs depquiet, there is often a ``package.json`` and no lockfile next to it:
a new project, or a folder of a repository whose lockfile is further up. "No manifest" is not true
there, and does not say what to do.
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Callable, Iterable
from functools import partial
from pathlib import Path

# A manifest, the lockfile that is missing, and the command that writes it. None of them runs the
# scripts of a package: nobody has looked at those versions yet.
_WRITES = (
    ("Cargo.toml", "Cargo.lock", "cargo generate-lockfile"),
    ("composer.json", "composer.lock", "composer update --no-install"),
    ("Gemfile", "Gemfile.lock", "bundle lock"),
    ("Pipfile", "Pipfile.lock", "pipenv lock"),
    ("pubspec.yaml", "pubspec.lock", "dart pub get"),
)
_NODE = {
    "npm": ("package-lock.json", "npm install --package-lock-only --ignore-scripts"),
    "pnpm": ("pnpm-lock.yaml", "pnpm install --lockfile-only"),
    "yarn": ("yarn.lock", "yarn install --mode=update-lockfile"),
    "bun": ("bun.lock", "bun install --lockfile-only"),
}
_OLD_BUN = (
    "bun.lockb is the old lockfile of Bun, and it is not text. Write bun.lock with "
    '"bun install --save-text-lockfile --frozen-lockfile --lockfile-only" and run depquiet again.'
)


def why(project: Path, can_scan: Callable[[Path], bool]) -> str:
    """What to tell somebody whose ``project`` has nothing that a scan can read."""
    here = project.resolve()
    manifest = _manifest(here)
    if above := _above(here, can_scan):
        if manifest:
            return _no_lock(*manifest, above)
        return f"there is a lockfile in {above}. {_run_in(above)}"
    if manifest is None:
        return (
            f"no supported manifest or lockfile in {here}: run depquiet in a project directory, "
            "pass --path, or pipe in scanner output with --stdin."
        )
    name, lock, command = manifest
    if not lock:
        return f"{name} cannot be read: {command}"
    if (here / "bun.lockb").is_file():
        return _OLD_BUN
    return _no_lock(name, lock, command)


_NODE_LOCKS = (
    "package-lock.json",
    "npm-shrinkwrap.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "bun.lock",
)
_ASKS = {  # what a manifest looks like when it asks for packages
    "Cargo.toml": re.compile(r"^\[(?:[\w.\"'()=, -]+\.)?(?:dev-|build-)?dependencies[.\]]", re.M),
    "composer.json": re.compile(r'"[\w.-]+/[\w.-]+"\s*:\s*"[^"]*\d'),
    "Gemfile": re.compile(r"^\s*gem[ (]", re.M),
    "pubspec.yaml": re.compile(r"^(?:dev_)?dependencies:\s*\n\s+\w", re.M),
}


_READS = {"npm": "package-lock.json", "pnpm": "pnpm-lock.yaml"}  # the one that its audit reads


def left_out(project: Path, scanners: Iterable[str] = ()) -> str:
    """What the ``scanners`` left out of a project: a manifest without a lockfile, or a second one.

    Next to the ``requirements.txt`` of a service, a ``package.json`` without a lockfile was left
    out, and the report said "No vulnerabilities found".
    """
    here = project.resolve()
    found = []
    if read := next((_READS[name] for name in scanners if name in _READS), ""):
        also = [lock for lock in _NODE_LOCKS if lock != read and (here / lock).is_file()]
        if also:
            found.append(
                f"{' and '.join(also)}. There is a {read} too, and only that one was read. "
                "Keep the one that you install from."
            )
    if not _has(here, _NODE_LOCKS) and _node_asks(here):
        if (here / "bun.lockb").is_file():
            found.append(_OLD_BUN)
        elif manifest := _manifest(here):
            found.append(_no_lock(*manifest, _above(here, lambda p: _has(p, _NODE_LOCKS))))
    for name, lock, command in _WRITES:
        if name in _ASKS and (here / name).is_file() and not (here / lock).is_file():
            try:
                if _ASKS[name].search((here / name).read_text("utf-8", "replace")):
                    above = _above(here, partial(_has, names=(lock,)))
                    found.append(_no_lock(name, lock, command, above))
            except OSError:
                continue
    return " ".join(f"Not scanned: {one}" for one in found)


def _node_asks(here: Path) -> bool:
    try:
        data = json.loads((here / "package.json").read_text(encoding="utf-8-sig"))
        return any(data.get(p) for p in ("dependencies", "devDependencies", "optionalDependencies"))
    except (OSError, ValueError, RecursionError, AttributeError):
        return False


def _has(folder: Path, names: Iterable[str]) -> bool:
    return any((folder / name).is_file() for name in names)


def _run_in(folder: Path) -> str:
    try:
        way = os.path.relpath(folder, Path.cwd())
    except ValueError:  # another drive of Windows
        way = str(folder)
    way = f'"{way}"' if " " in way else way
    return f"Scan it there: depquiet --path {way}"


def _no_lock(name: str, lock: str, command: str, above: Path | None = None) -> str:
    if above:
        return f"{name} is here, and its lockfile is in {above}. {_run_in(above)}"
    return (
        f"{name} has no lockfile, and only {lock} says which versions you get. Write it with "
        f'"{command}" and run depquiet again.'
    )


def _manifest(here: Path) -> tuple[str, str, str] | None:
    package = here / "package.json"
    if package.is_file():
        try:
            data = json.loads(package.read_text(encoding="utf-8-sig"))
        except (OSError, ValueError, RecursionError) as e:
            return "package.json", "", f"{e}"
        said = str(data.get("packageManager") or "") if isinstance(data, dict) else ""
        if said.startswith("yarn@1."):
            return "package.json", "yarn.lock", "yarn install --ignore-scripts"
        return "package.json", *_NODE.get(said.partition("@")[0], _NODE["npm"])
    return next((row for row in _WRITES if (here / row[0]).is_file()), None)


def _above(here: Path, can_scan: Callable[[Path], bool]) -> Path | None:
    """The folder of the same repository, further up, that a scan can read."""
    above = [here, *here.parents]
    top = next((n for n, folder in enumerate(above) if (folder / ".git").exists()), 0)
    # Without a repository there is no top: a lockfile in the home folder is of something else.
    return next((folder for folder in above[1 : top + 1] if can_scan(folder)), None)
