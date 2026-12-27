"""Why a scan found nothing to read in a project, and what to do about it.

The first time somebody runs depquiet, there is often a ``package.json`` and no lockfile next to it:
a new project, or a folder of a repository whose lockfile is further up. "No manifest" is not true
there, and does not say what to do.
"""

from __future__ import annotations

import json
import os
from collections.abc import Callable
from pathlib import Path

# A manifest, the lockfile that is missing, and the command that writes it.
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
    "yarn": ("yarn.lock", "yarn install"),
    "bun": ("yarn.lock", "bun install --yarn --ignore-scripts"),
}


def why(project: Path, can_scan: Callable[[Path], bool]) -> str:
    """What to tell somebody whose ``project`` has nothing that a scan can read."""
    here = project.resolve()
    manifest = _manifest(here)
    if above := _above(here, can_scan):
        has = f"{manifest[0]} is here, and its lockfile is" if manifest else "there is a lockfile"
        up = os.path.relpath(above, Path.cwd())
        return f'{has} in {above}. Run "depquiet --path {up}".'
    if manifest is None:
        return (
            f"no supported manifest or lockfile in {here}: run depquiet in a project directory, "
            "pass --path, or pipe in scanner output with --stdin."
        )
    name, lock, command = manifest
    if not lock:
        return f"{name} cannot be read: {command}"
    if bun := next((b for b in ("bun.lock", "bun.lockb") if (here / b).is_file()), ""):
        lock, command = _NODE["bun"]
        return (
            f'depquiet does not read {bun} yet. Write a {lock} too with "{command}" and run '
            "depquiet again."
        )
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
        return "package.json", *_NODE.get(said.partition("@")[0], _NODE["npm"])
    return next((row for row in _WRITES if (here / row[0]).is_file()), None)


def _above(here: Path, can_scan: Callable[[Path], bool]) -> Path | None:
    """The folder of the same repository, further up, that a scan can read."""
    above = [here, *here.parents]
    top = next((n for n, folder in enumerate(above) if (folder / ".git").exists()), 0)
    # Without a repository there is no top: a lockfile in the home folder is of something else.
    return next((folder for folder in above[1 : top + 1] if can_scan(folder)), None)
