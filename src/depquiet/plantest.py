"""Run the project's own tests against a fix plan, and find the fix that breaks them.

A resolver says the fixes install together; it cannot say the project still
works. Real case (mitmproxy, 2026-11-28): the plan moved urwid from 3.0.3 to
4.0.7, uv locked it, and CI failed mypy with 63 errors in the console, the
Windows tests and the standalone builds. Keeping urwid at 3.0.3 made all of it
pass, and urwid's advisory was in a module mitmproxy does not import.

``bisect_fixes`` runs the command without the plan, then with it. When the plan
breaks it, a binary search over the fixes, in the order they were verified,
finds the one that does; it is left out with the end of the failing output,
and the search goes on until the rest pass. Every run costs a lock, a
``uv sync`` and the command, so the search has a budget.

It assumes that adding a fix never makes a failing run pass. A test that
fails at random breaks that, so the first failure is run twice before any fix
is blamed.
"""

from __future__ import annotations

import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from typing import Generic, TypeVar

T = TypeVar("T")

# Runs per plan, the two first ones included (without the plan, with it).
MAX_RUNS = 16
TAIL_LINES = 15


@dataclass
class Run:
    """One run of the test command."""

    passed: bool
    output: str = ""
    seconds: float = 0.0

    def tail(self, lines: int = TAIL_LINES) -> str:
        return "\n".join(self.output.strip().splitlines()[-lines:])


@dataclass
class Outcome(Generic[T]):
    """What the runs showed.

    result is one of:
    - passed: the command passes with every fix;
    - excluded: it passes once ``breaking`` are left out;
    - failed-before: it fails without any fix, so it cannot judge them;
    - flaky: it failed with the plan, then passed with the same plan;
    - unresolved: it fails with the plan and the search could not say why
      (budget spent, or a subset could not be locked).
    """

    result: str
    runs: int = 0
    seconds: float = 0.0
    breaking: list[tuple[T, Run]] = field(default_factory=list)
    kept: list[T] = field(default_factory=list)
    before: Run | None = None
    last_failure: Run | None = None
    detail: str = ""


def bisect_fixes(
    fixes: Sequence[T],
    run: Callable[[list[T]], Run | None],
    *,
    max_runs: int = MAX_RUNS,
) -> Outcome[T]:
    """Run the command without the fixes, with them, and bisect a failure.

    ``run(subset)`` applies exactly those fixes and runs the command; None
    means the subset could not be set up (it would not lock), which stops the
    search rather than blame a fix for it.
    """
    started = time.monotonic()
    count = 0

    def go(subset: list[T]) -> Run | None:
        nonlocal count
        count += 1
        return run(subset)

    def done(outcome: Outcome[T]) -> Outcome[T]:
        outcome.runs = count
        outcome.seconds = time.monotonic() - started
        return outcome

    before = go([])
    if before is None or not before.passed:
        return done(Outcome("failed-before", before=before))
    remaining = list(fixes)
    full = go(remaining)
    if full is None:
        return done(Outcome("unresolved", kept=remaining, detail="the plan could not be set up"))
    if full.passed:
        return done(Outcome("passed", kept=remaining, before=before))
    again = go(remaining)
    if again is not None and again.passed:
        return done(Outcome("flaky", kept=remaining, before=before, last_failure=full))
    breaking: list[tuple[T, Run]] = []
    failure = again or full
    while remaining:
        # remaining[:lo] passes, remaining[:hi] fails.
        lo, hi = 0, len(remaining)
        while hi - lo > 1:
            if count >= max_runs:
                return done(
                    Outcome(
                        "unresolved",
                        breaking=breaking,
                        kept=remaining,
                        before=before,
                        last_failure=failure,
                        detail=f"no single fix found within {max_runs} runs",
                    )
                )
            mid = (lo + hi) // 2
            probe = go(remaining[:mid])
            if probe is None:
                return done(
                    Outcome(
                        "unresolved",
                        breaking=breaking,
                        kept=remaining,
                        before=before,
                        last_failure=failure,
                        detail="part of the plan could not be locked on its own",
                    )
                )
            if probe.passed:
                lo = mid
            else:
                hi, failure = mid, probe
        breaking.append((remaining[hi - 1], failure))
        remaining = remaining[: hi - 1] + remaining[hi:]
        if not remaining:
            break
        if count >= max_runs:
            return done(
                Outcome(
                    "unresolved",
                    breaking=breaking,
                    kept=remaining,
                    before=before,
                    last_failure=failure,
                    detail=f"the rest was not run again within {max_runs} runs",
                )
            )
        rest = go(remaining)
        if rest is None:
            return done(
                Outcome(
                    "unresolved",
                    breaking=breaking,
                    kept=remaining,
                    before=before,
                    last_failure=failure,
                    detail="the plan without the breaking fix could not be locked",
                )
            )
        if rest.passed:
            break
        failure = rest
    return done(Outcome("excluded", breaking=breaking, kept=remaining, before=before))


def duration(seconds: float) -> str:
    """'48s', '3m 05s'."""
    seconds = round(seconds)
    if seconds < 60:
        return f"{seconds}s"
    return f"{seconds // 60}m {seconds % 60:02d}s"
