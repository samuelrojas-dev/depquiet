"""The environment for git in a temporary folder of depquiet's own."""

from __future__ import annotations

import os

# What tells git which repository it works on: ``git rev-parse --local-env-vars``, without the
# ones that hold settings, as a proxy can be there.
_REPOSITORY = {
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_COMMON_DIR",
    "GIT_DIR",
    "GIT_GRAFT_FILE",
    "GIT_IMPLICIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_NAMESPACE",
    "GIT_NO_REPLACE_OBJECTS",
    "GIT_OBJECT_DIRECTORY",
    "GIT_PREFIX",
    "GIT_REPLACE_REF_BASE",
    "GIT_SHALLOW_FILE",
    "GIT_WORK_TREE",
}


def git_env() -> dict[str, str]:
    """The environment, without the repository that it may name, and with no questions asked.

    In a linked worktree, git runs the hooks with ``GIT_DIR``. Every git command that starts there
    works on that repository, whatever its folder, and "git init" marks the main one as bare.
    """
    mine = {name: value for name, value in os.environ.items() if name not in _REPOSITORY}
    return {**mine, "GIT_TERMINAL_PROMPT": "0"}
