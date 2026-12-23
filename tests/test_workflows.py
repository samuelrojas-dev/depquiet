"""The weekly checks have to be able to fail."""

from __future__ import annotations

from pathlib import Path

import pytest

WORKFLOWS = sorted((Path(__file__).resolve().parent.parent / ".github" / "workflows").glob("*.yml"))


@pytest.mark.parametrize("path", WORKFLOWS, ids=lambda p: p.name)
def test_a_check_that_fails_before_a_pipe_fails_the_job(path: Path):
    # GitHub runs a step with "bash -e" unless told otherwise, and "check | tee" then passes
    # whatever the check says. Asking for bash by name adds pipefail.
    text = path.read_text(encoding="utf-8")
    if "| tee" in text:
        assert "shell: bash" in text or "pipefail" in text
