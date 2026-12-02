"""Which locked versions a lock refresh changed, for the upstream-plan workflow.

A newer uv can rewrite a whole uv.lock (simplified markers, a new lock revision)
without moving a single version, and the diff then looks like a big upgrade. This
compares the versions in each changed uv.lock against HEAD, so the job log says
what really moved and whether the lock format changed with it.
"""

from __future__ import annotations

import subprocess
import sys
import tomllib
from pathlib import Path


def versions(text: str) -> tuple[object, dict[str, set[str]]]:
    """Lock revision and name -> locked versions (a fork can lock several)."""
    data = tomllib.loads(text) if text else {}
    found: dict[str, set[str]] = {}
    for package in data.get("package", []):
        if "version" in package:
            found.setdefault(package["name"], set()).add(package["version"])
    return data.get("revision"), found


def changes(before: str, after: str) -> list[str]:
    """One line per changed package, plus one for a changed lock revision."""
    old_revision, old = versions(before)
    new_revision, new = versions(after)
    lines = []
    if old_revision != new_revision:
        lines.append(f"lock revision: {old_revision} -> {new_revision}")
    for name in sorted(old.keys() | new.keys()):
        was, now = old.get(name, set()), new.get(name, set())
        if was != now:
            lines.append(f"{name}: {_listed(was)} -> {_listed(now)}")
    return lines


def _listed(found: set[str]) -> str:
    return ", ".join(sorted(found)) or "(none)"


def _git(project: Path, *args: str) -> str:
    run = subprocess.run(["git", *args], cwd=project, capture_output=True, text=True, check=False)
    return run.stdout


def main(argv: list[str]) -> int:
    project = Path(argv[0] if argv else ".")
    changed = _git(project, "diff", "--name-only").split()
    locks = [name for name in changed if Path(name).name == "uv.lock"]
    if not locks:
        print("no uv.lock changed")
    for name in locks:
        lines = changes(_git(project, "show", f"HEAD:{name}"), (project / name).read_text())
        print(f"{name}:")
        for line in lines or ["no locked version changed"]:
            print(f"  {line}")
        if all(line.startswith("lock revision") for line in lines):
            print("  only the lock format changed: rerun with the project's uv version")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
