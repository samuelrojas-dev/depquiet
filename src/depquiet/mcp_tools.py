"""The MCP-facing signatures of depquiet's two tools: parameter and result schemas.

``mcp_server.triage_alerts`` and ``mcp_server.plan_fixes`` are plain Python and
run without the SDK. This module wraps them with ``Annotated`` parameters and
``TypedDict`` results, which the SDK turns into the input and output schemas an
agent reads: what each argument means and what comes back. It imports pydantic
at the top, so only ``build_server`` imports it (``depquiet[mcp]`` brings
pydantic with the SDK).

No ``from __future__ import annotations`` here: the SDK resolves these
annotations at runtime, and string annotations would hide ``Field``.
"""

from typing import Annotated, Any, NotRequired

from pydantic import Field
from typing_extensions import TypedDict

from depquiet import mcp_server

TRIAGE_DESCRIPTION = (
    "Scan a project's locked dependencies for known vulnerabilities and sort every alert "
    "into action (fix now), review (worth a look, not urgent) or filtered (deprioritized: "
    "dev-only, test-only...), with the reasons. Use it first, to see which alerts matter; "
    "then call plan_fixes for the change that closes them. Works on Python (uv, Poetry, pip "
    "requirements) and JavaScript (npm, pnpm) projects. Read-only: runs pip-audit or the "
    "package manager's audit, which query their advisory databases over the network, plus "
    "EPSS and CISA KEV lookups unless offline=true."
)

PLAN_DESCRIPTION = (
    "Work out the change that closes a project's action alerts and check it with the "
    "project's own resolver (uv lock --dry-run, Poetry, or npm) on a temporary copy. "
    "Returns the requirement edits as a unified diff, the lock command to run, every "
    "version the lock moves (downgrades included), the alerts left out and why, and whether"
    " raising requires-python would unblock more fixes. Use it after triage_alerts reports "
    "action alerts; only uv, Poetry and npm (package-lock.json) projects get a plan (for "
    "others it explains why there is none). Read-only: never edits or relocks the project; "
    "show the user the plan and apply the diff only when they agree. Needs network access, "
    "and can take a few minutes on large projects. Resolving can build source distributions, "
    "which runs the build code of the project and its dependencies: use it only on code the "
    "user trusts, and ask before running it on a repository that was just cloned. With "
    "test_command (uv projects) it also runs that command on the copy, without the plan and "
    "with it, and leaves out a fix that breaks it."
)

Path = Annotated[
    str,
    Field(
        description=(
            "Absolute path of the project folder: the one holding pyproject.toml, uv.lock, "
            "poetry.lock, requirements*.txt or package.json."
        )
    ),
]


_READING = (
    "What the code of a package from git or a fork says about the fix: verdict (has, lacks, seems "
    "to lack), the commit, the files, the release whose files they are (same_as) or how many of "
    "the lines that the fix removes and adds were found."
)


class Alert(TypedDict, total=False):
    """One vulnerability alert. Empty fields are left out."""

    cve: Annotated[str, Field(description="Advisory ID: a CVE, GHSA or PYSEC ID.")]
    title: str
    package: Annotated[str, Field(description="The vulnerable package.")]
    version: Annotated[str, Field(description="The locked version that is vulnerable.")]
    severity: str
    verdict: Annotated[str, Field(description="action, review or filtered.")]
    malware: Annotated[
        bool,
        Field(description="This release is known malware: it can run as soon as it is installed."),
    ]
    malware_doubt: Annotated[
        str, Field(description="Why a report that this release is malware may be a false alarm.")
    ]
    reasons: Annotated[list[str], Field(description="Why the alert got that verdict.")]
    fix_version: Annotated[str, Field(description="First version with the fix.")]
    fix_package: Annotated[
        str, Field(description="The direct dependency to upgrade, when it differs from package.")
    ]
    is_dev: bool
    dependency_type: Annotated[str, Field(description="direct, transitive or unknown.")]
    introduced_by: Annotated[list[str], Field(description="Dependency path to the package.")]
    own_parents: Annotated[
        list[str],
        Field(description="The project's own workspace packages that also pull it in."),
    ]
    python_scope: Annotated[
        str,
        Field(description='Like "<3.11.5": only Pythons below it install the vulnerable copy.'),
    ]
    epss_score: Annotated[float, Field(description="EPSS exploit probability, 0 to 1.")]
    url: str
    fix_evidence: NotRequired[
        Annotated[
            dict[str, Any],
            Field(
                description=(
                    "With fix_evidence: the files the advisory's fix commit changed and "
                    "whether the project's imports load them (verdict: imported, loaded, "
                    "on_demand, not_loaded, unknown, no_commit, unavailable). Evidence only: "
                    "it never changes the alert's verdict."
                )
            ),
        ]
    ]
    locked_from: Annotated[
        str, Field(description="Where the project takes the package from: git, a fork, a file.")
    ]
    fix_reading: Annotated[dict[str, Any], Field(description=_READING)]


class CheckedInCode(TypedDict, total=False):
    """A locked package with no release to compare, whose code does not have some known bugs."""

    package: str
    version: Annotated[str, Field(description="A branch, or the version of a fork.")]
    ecosystem: str
    lockfile: str
    source: Annotated[str, Field(description="Where the project takes it from.")]
    advisories: Annotated[list[dict[str, Any]], Field(description=f"Each with its id. {_READING}")]


class NotChecked(TypedDict, total=False):
    """A locked package with no release that an advisory can be compared with."""

    package: str
    version: Annotated[str, Field(description="A branch, or the version of a fork.")]
    ecosystem: str
    lockfile: str
    why: Annotated[str, Field(description="Where it comes from, and what could not be told.")]
    advisories: Annotated[list[str], Field(description="The advisories whose fix it may lack.")]
    severity: Annotated[str, Field(description="The worst of those advisories.")]
    fork: Annotated[str, Field(description="The module that go.mod builds instead of package.")]


class TriageResult(TypedDict):
    ok: Annotated[bool, Field(description="false when the scan could not run; see error.")]
    error: NotRequired[str]
    details: NotRequired[Annotated[str, Field(description="The end of depquiet's stderr.")]]
    project: NotRequired[str]
    total: NotRequired[Annotated[int, Field(description="Number of alerts.")]]
    counts: NotRequired[Annotated[dict[str, int], Field(description="Alerts per verdict.")]]
    packages: NotRequired[
        Annotated[
            dict[str, int] | None,
            Field(
                description=(
                    "How many locked packages have alerts, have none, and could not be checked. "
                    "Do not call the project clean while not_checked is above 0."
                )
            ),
        ]
    ]
    not_checked: NotRequired[list[NotChecked]]
    checked_in_code: NotRequired[list[CheckedInCode]]
    alerts: NotRequired[list[Alert]]
    notes: NotRequired[Annotated[str | None, Field(description="Scanner warnings, if any.")]]
    next: NotRequired[
        Annotated[str | None, Field(description="The suggested next call, when there is one.")]
    ]


class PlanResult(TypedDict):
    ok: Annotated[bool, Field(description="false when no plan could be made; see error.")]
    error: NotRequired[str]
    details: NotRequired[Annotated[str, Field(description="The end of depquiet's stderr.")]]
    project: NotRequired[str]
    plan: NotRequired[
        Annotated[
            dict[str, Any],
            Field(
                description=(
                    "The plan: status, tool (uv, poetry or npm), command, note, included (packages "
                    "the plan fixes, with target versions and edits), left_out (with why), "
                    "lock_changes (from/to) and python_floor."
                )
            ),
        ]
    ]
    diff: NotRequired[
        Annotated[
            str | None,
            Field(description="Unified diff of the requirement edits; null when none are needed."),
        ]
    ]
    pull_request_description: NotRequired[
        Annotated[str | None, Field(description="The plan as Markdown, ready for a PR body.")]
    ]
    notes: NotRequired[str | None]
    hint: NotRequired[
        Annotated[
            str | None,
            Field(description="Set when raise_python_floor=true would let more fixes in."),
        ]
    ]
    applied: NotRequired[
        Annotated[bool, Field(description="Always false: the project is never changed.")]
    ]


def triage_alerts(
    path: Path,
    offline: Annotated[
        bool,
        Field(
            description=(
                "Skip the EPSS and CISA KEV downloads (cached copies are still used). The "
                "scanner itself still needs its advisory database."
            )
        ),
    ] = False,
    fix_evidence: Annotated[
        bool,
        Field(
            description=(
                "Python alerts: read each advisory's fix commit and say whether the project's "
                "imports load the code it changed, in the project's .venv. Needs network "
                "access (OSV.dev, GitHub)."
            )
        ),
    ] = False,
) -> TriageResult:
    return mcp_server.triage_alerts(path, offline, fix_evidence)  # type: ignore[return-value]


def plan_fixes(
    path: Path,
    raise_python_floor: Annotated[
        bool,
        Field(
            description=(
                "When a fix needs a newer Python than requires-python allows, "
                "raise requires-python in the plan (checked with the resolver). This drops "
                "support for older Pythons: ask the user first."
            )
        ),
    ] = False,
    include_filtered: Annotated[
        bool,
        Field(
            description=(
                "Also plan fixes for filtered alerts (dev-only, test-only...). They need no "
                "action, but Dependabot keeps them open until the package moves."
            )
        ),
    ] = False,
    test_command: Annotated[
        str | None,
        Field(
            description=(
                "uv projects: a command that checks the project, such as 'pytest -x -q' or "
                "'mypy'. It runs on the temporary copy without the plan and with it; a fix "
                "that breaks it is left out with the failing output. It runs the project's "
                "code: ask the user for the command, or use the one they run their tests with."
            )
        ),
    ] = None,
) -> PlanResult:
    return mcp_server.plan_fixes(path, raise_python_floor, include_filtered, test_command)  # type: ignore[return-value]
