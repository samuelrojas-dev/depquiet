"""The upstream-plan summary: a lock rewritten by a newer uv shows as no version change."""

from __future__ import annotations

import importlib.util
import subprocess
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "benchmarks" / "upstream" / "lock_changes.py"
spec = importlib.util.spec_from_file_location("lock_changes", SCRIPT)
assert spec and spec.loader
lock_changes = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lock_changes)


def lock(revision: int, *packages: tuple[str, str]) -> str:
    body = "".join(
        f'\n[[package]]\nname = "{name}"\nversion = "{version}"\n' for name, version in packages
    )
    return f"version = 1\nrevision = {revision}\n{body}"


def test_a_format_only_rewrite_moves_no_version() -> None:
    before = lock(3, ("virtualenv", "21.14.5"), ("packaging", "24.2"))
    after = lock(5, ("virtualenv", "21.14.5"), ("packaging", "24.2"))
    assert lock_changes.changes(before, after) == ["lock revision: 3 -> 5"]


def test_upgrades_additions_and_forks_are_listed() -> None:
    before = lock(3, ("semver", "2.13.0"), ("pillow", "11.3.0"), ("pillow", "12.2.0"))
    after = lock(3, ("semver", "3.1.3"), ("pillow", "12.2.0"), ("idna", "3.20"))
    assert lock_changes.changes(before, after) == [
        "idna: (none) -> 3.20",
        "pillow: 11.3.0, 12.2.0 -> 12.2.0",
        "semver: 2.13.0 -> 3.1.3",
    ]


def test_main_reads_the_changed_lock_against_head(tmp_path: Path, capsys) -> None:
    def git(*args: str) -> None:
        subprocess.run(["git", *args], cwd=tmp_path, check=True, capture_output=True)

    git("init", "-q")
    (tmp_path / "uv.lock").write_text(lock(3, ("virtualenv", "21.14.5")))
    git("add", "uv.lock")
    git("-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "lock")
    (tmp_path / "uv.lock").write_text(lock(5, ("virtualenv", "21.14.5")))

    assert lock_changes.main([str(tmp_path)]) == 0
    out = capsys.readouterr().out
    assert "lock revision: 3 -> 5" in out
    assert "only the lock format changed" in out
