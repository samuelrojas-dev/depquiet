"""depquiet in a real git hook."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

_CLONE = """
import subprocess
import sys
from types import SimpleNamespace

from depquiet import cli, mcp_server

def scan(*_):
    return subprocess.run(["git", "clone", "-q", "-b", "v1", *sys.argv[1:]]).returncode

cli._main = scan
mcp_server.build_server = lambda: SimpleNamespace(run=scan)
"""


@pytest.mark.parametrize("start", ["sys.exit(cli.main([]))", "mcp_server.main()"])
@pytest.mark.parametrize("linked", [False, True], ids=["main", "linked"])
def test_a_commit_keeps_its_files_when_a_hook_runs_depquiet(
    start: str, linked: bool, tmp_path: Path
) -> None:
    """pip, npm and others clone a package from git. In a hook, with "git commit -a", that clone
    wrote in the commit. Up to 0.118.0, a clone of the project's own first release undid all that
    came after it, and the commit ended well."""
    mine, old, hooks = tmp_path / "mine", tmp_path / "old", tmp_path / "hooks"

    def git(*args: str) -> str:
        settings = ("user.name=t", "user.email=t@example.com", f"core.hooksPath={hooks}")
        options = [part for setting in settings for part in ("-c", setting)]
        done = subprocess.run(
            ["git", *options, *args], cwd=mine, capture_output=True, text=True, check=True
        )
        return done.stdout

    mine.mkdir()
    git("init", "-q")
    for name in ("first.txt", "second.txt"):
        (mine / name).write_text("1", encoding="utf-8")
        git("add", ".")
        git("commit", "-q", "-m", name)
        if name == "first.txt":
            git("tag", "v1")
    repository = mine
    if linked:
        git("worktree", "add", "-q", str(tmp_path / "linked"))
        mine = tmp_path / "linked"
    (tmp_path / "hook.py").write_text(f"{_CLONE}\n{start}\n", encoding="utf-8")
    hooks.mkdir()
    command = [Path(sys.executable), tmp_path / "hook.py", repository, old]
    line = " ".join(f'"{part.as_posix()}"' for part in command)
    (hooks / "pre-commit").write_text(f"#!/bin/sh\nexec {line}\n", encoding="utf-8", newline="\n")
    (hooks / "pre-commit").chmod(0o755)

    (mine / "first.txt").write_text("2", encoding="utf-8")
    git("commit", "-q", "-a", "-m", "Change the first file")

    assert [p.name for p in old.iterdir() if p.is_file()] == ["first.txt"]
    assert git("show", "--format=", "--name-status", "HEAD").split() == ["M", "first.txt"]
