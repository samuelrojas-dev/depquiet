"""One verified change that lets the suggested fixes install together.

``--check-fixes`` answers per package: this fix installs, or this pin blocks
it. A team then asks a different question: what do I change so that the
fixes install? Upgrading one package at a time (what bots do) does not tell
you whether two upgrades fit together, and a blocked fix is often blocked by
a requirement in your own ``pyproject.toml``.

``build_fix_plan`` takes the fix checks and:

1. For every fix blocked by the project's own requirement, widens that
   requirement just enough to allow the fix (``==2.31.0`` becomes
   ``==2.33.0``; ``<3.7`` becomes ``<4``; other clauses are kept).
2. Applies those edits to a temporary copy of the project and asks uv's
   resolver (``uv lock --dry-run --upgrade-package pkg==fix ...``) whether
   everything resolves together.
3. If not, adds the fixes one at a time and keeps each one that still
   resolves with the ones already kept, so the plan is the largest set that
   was verified as a whole.

A fix hidden by the project's ``exclude-newer`` cooldown gets the narrowest
exemption uv supports: an ``exclude-newer-package`` cut-off for that package
only, one second after the fix was published. The rest of the project keeps
the cooldown, and the package cannot move past the fix release either, which
is what uv's maintainers suggest instead of a blanket bypass (astral-sh/uv#18995).

A fix that only supports a newer Python than the project's ``requires-python``
(pytest 9 on a project that still declares ``>=3.9``) is checked once more,
on a copy with the floor raised to what the fix needs: if it resolves, the
plan says so, with the exact edit. Dropping a Python version is the
maintainer's decision (harmless for an application, a breaking change for a
published library), so the edit goes into the diff only with
``--raise-python-floor``.

The result is a unified diff of the ``pyproject.toml`` edits plus the
``uv lock`` command to run. Nothing in the project is changed. What is
verified is resolution only: whether the code works with the new versions
(a major version jump especially) is for the project's tests to say.

Like ``uv lock``, this can run the project's build hooks, so it is for
trusted code.
"""

from __future__ import annotations

import difflib
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
import tomllib
from dataclasses import dataclass, field
from datetime import UTC
from pathlib import Path
from typing import Any

from depquiet import plantest
from depquiet.fixcheck import FixCheck, _explain, _pep503, _run_lock, _write_lock, fix_targets
from depquiet.fixevidence import markdown as evidence_markdown
from depquiet.models import FilterReason, ScanResult, Verdict, clip, first_items, version_key

_REQUIREMENT = re.compile(
    r"^\s*(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)\s*(?P<extras>\[[^\]]*\])?\s*"
    r"(?P<spec>[^;]*?)\s*(?P<marker>;.*)?$"
)
_CLAUSE = re.compile(r"^\s*(===|==|!=|~=|<=|>=|<|>)\s*(\S+?)\s*$")
_COPY_IGNORE = shutil.ignore_patterns(
    ".git",
    ".venv",
    "venv",
    "node_modules",
    "__pycache__",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    "dist",
    "build",
    ".tox",
    ".nox",
)


def lockfile_name(tool: str) -> str:
    return {"poetry": "poetry.lock", "npm": "package-lock.json"}.get(tool, "uv.lock")


def resolver_name(tool: str) -> str:
    return {"poetry": "Poetry's", "npm": "npm's"}.get(tool, "uv's")


@dataclass
class PlanEdit:
    """One change in one file, before and after.

    ``requirement``: ``old`` and ``new`` are requirement strings.
    ``cooldown``: ``old`` and ``new`` are the package's ``exclude-newer-package``
    value ("" when absent).
    """

    file: str  # relative to the project
    package: str
    old: str
    new: str
    kind: str = "requirement"
    # npm ``override``: the parent the override is scoped to ("" for a global one).
    scope: str = ""


def _spec(item: PlanItem) -> str:
    """The --upgrade-package argument for an item: a forked fix is asked for by name."""
    return item.package if item.forked_below else f"{item.package}=={item.version}"


@dataclass
class PlanItem:
    """One package's fix and how the plan handles it."""

    package: str
    version: str
    installed: str = ""
    edits: list[PlanEdit] = field(default_factory=list)
    also_upgrade: list[str] = field(default_factory=list)
    included: bool = False
    why: str = ""  # why it is left out
    published: str = ""  # set when the plan exempts the fix from a cooldown
    expires: str = ""  # when a rolling cooldown admits the fix by itself
    python_floor: str = ""  # set when the plan raises requires-python for it
    fixed_in: str = ""  # the advisory's fix, when ``version`` is a newer release already locked
    # Not asked for, but the verified lock moves it past the fix anyway.
    carried: bool = False
    # The advisory's fix when that release carries advisories of its own and the
    # plan moves on to the one that fixes those too. LightRAG (2026-11-27): the
    # fix for virtualenv was 21.14.10, which has PYSEC-2026-4402, fixed in 21.14.13.
    stepped_from: str = ""
    # Set on the newest fix that installs on the current Python range, when the
    # full fix needs a newer Python: "closes 5 of 8 alerts; 3 need Python >=3.11.5".
    partial: str = ""
    # Set when the partial fix lets uv fork the lock by Python version instead of
    # pinning one release: the version the oldest Pythons keep ("2.10"), while
    # ``version`` is what the newer ones get. Real case (FinanceDatabase PR 269,
    # 2026-11-22): the maintainer kept requires-python >=3.11 and merged
    # ``uv lock --upgrade-package soupsieve``: 4.1.3 on 3.11.5+, 2.10 below.
    forked_below: str = ""
    # npm: who holds the vulnerable copy back ("typography 0.5.19 requires
    # postcss-selector-parser@6.0.10"), and npm audit's own fix when it is a downgrade.
    held_by: list[str] = field(default_factory=list)
    # Packages that hold this fix back and that no release of lets it in: only a
    # change in them unblocks it (the dashboard groups alerts by them).
    blocked_by: list[str] = field(default_factory=list)
    # Of those, the ones whose capping release never imports the package
    # (cleanlab-tlm 1.1.39 and semver): the cap is not there for their own code,
    # so the fix belongs upstream, in loosening or dropping the requirement.
    unused_caps: list[str] = field(default_factory=list)
    # The project's own dependencies the fix would move back ("semgrep 1.187.0 →
    # 1.136.0"): an older release of them allows the fix, and moving back is the
    # maintainer's call, so the plan leaves the fix out.
    needs_older: list[str] = field(default_factory=list)
    audit_note: str = ""
    # Main platforms the locked release has a wheel for and the fix has none for
    # (cryptography 50.0.0: "macOS Intel"); the plan leaves such a fix out.
    no_wheel_for: list[str] = field(default_factory=list)
    # --test: the end of the command's output with this fix, when it broke it.
    test_failure: str = ""
    # --test: the advisory's fix broke the command and this newer release, the
    # newest the project's requirements allow, passes it ("4.0.7").
    tested_from: str = ""
    # npm: copies of the package the plan leaves, and why ("glob 10.5.0 under ...").
    leaves: str = ""

    @property
    def major_jump(self) -> bool:
        return bool(self.installed) and _major(self.installed) != _major(self.version)


@dataclass
class LockChange:
    """A package the plan moves in the lockfile besides the fixes themselves."""

    package: str
    old: str  # "" when the plan adds it; "1.0, 2.0" in a lock forked by Python version
    new: str  # "" when the plan removes it

    @property
    def downgrade(self) -> bool:
        """Some copy ends older than every copy before: uv went back to fit the fixes.

        On a public uv SDK, keeping Python 3.9 took jupyterlab from 4.5.7 to
        2.3.2 (for 3.9) and 4.x (for newer Pythons): the plan must say so.
        """
        if not self.old or not self.new:
            return False
        olds = [v.strip() for v in self.old.split(",") if v.strip()]
        lowest = min(olds, key=version_key)
        return any(version_key(v.strip()) < version_key(lowest) for v in self.new.split(","))

    @property
    def order(self) -> tuple[int, str]:
        """Downgrades first, then moves (a parent that has to move), additions, removals."""
        kind = 3 if not self.new else 2 if not self.old else 0 if self.downgrade else 1
        return kind, self.package.lower()

    def describe(self) -> str:
        if not self.old:
            return f"{self.package} {self.new} (added)"
        if not self.new:
            return f"{self.package} {self.old} (removed: nothing requires it any more)"
        if self.downgrade:
            return f"⚠ {self.package} {self.old} → {self.new} (an older version)"
        return f"{self.package} {self.old} → {self.new}"


@dataclass
class PythonFloor:
    """Raising ``requires-python``: which fixes it lets install, verified on a copy."""

    floor: str  # "3.10": the new floor is ``>=3.10``
    edits: list[PlanEdit] = field(default_factory=list)
    unblocked: list[str] = field(default_factory=list)  # packages it lets install
    still_blocked: list[str] = field(default_factory=list)  # still do not resolve
    alerts: int = 0  # shown alerts the unblocked fixes clear
    dropped: str = ""  # "3.9", "3.8 and 3.9": the Python versions it stops supporting
    adopted: bool = False  # in the diff (--raise-python-floor)
    problem: str = ""  # why it could not be planned
    # Set when the floor the fixes asked for left uv splitting the lock just above
    # it, with older copies below the split: the floor the plan moved to instead.
    refined_from: str = ""
    avoids: list[str] = field(default_factory=list)  # the packages that split held back
    # Unblocked packages that reach the project only through development
    # dependencies: a higher floor would cost users an install to clear them.
    dev_only: list[str] = field(default_factory=list)
    # uv: the ``[tool.uv] environments`` marker that gets the same fixes into the
    # lock with requires-python unchanged, verified with uv ("" when not checked
    # or it did not resolve). What wagtail did after a higher floor broke its
    # downstream projects (2026-11-25).
    lock_environment: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "floor": f">={self.floor}",
            "drops_python": self.dropped or None,
            "unblocks": self.unblocked,
            "still_blocked": self.still_blocked,
            "alerts_cleared": self.alerts,
            "adopted": self.adopted,
            "problem": self.problem or None,
            "refined_from": f">={self.refined_from}" if self.refined_from else None,
            "dev_only": self.dev_only,
            "lock_environment": self.lock_environment or None,
            "avoids_older": self.avoids,
            "edits": [e.__dict__ for e in self.edits],
        }


@dataclass
class PlanTest:
    """The project's own command run against the plan (--test)."""

    command: str
    # passed, excluded, failed-before, flaky, unresolved: see plantest.Outcome.
    result: str
    runs: int = 0
    seconds: float = 0.0
    breaking: list[str] = field(default_factory=list)  # "urwid 4.0.7"
    # A fix that broke the command, taken at a newer release that passes it.
    moved: list[str] = field(default_factory=list)  # "urwid 4.0.7 → 4.2.5"
    detail: str = ""
    output: str = ""  # the end of a failing run, when no fix took the blame

    @property
    def confirms(self) -> bool:
        """The command passes with what the plan now includes."""
        return self.result in ("passed", "excluded")

    def summary(self) -> str:
        cmd, took = f"`{self.command}`", f"{self.runs} runs, {plantest.duration(self.seconds)}"
        moved = ""
        if self.moved:
            newest = "the newest release" if len(self.moved) == 1 else "the newest releases"
            moved = (
                f"; {', '.join(self.moved)}: the advisory's fix broke it, {newest} your "
                "requirements allow passes it"
            )
        if self.result == "passed":
            return f"Tested: {cmd} passes with the plan{moved} ({took})."
        if self.result == "excluded":
            names = ", ".join(self.breaking)
            them = "it" if len(self.breaking) == 1 else "them"
            return (
                f"Tested: {cmd} fails with {names}, so the plan leaves {them} out; it passes "
                f"with the rest{moved} ({took})."
            )
        if self.result == "failed-before":
            return (
                f"Not tested: {cmd} already fails without any change, so it cannot tell "
                "whether a fix breaks something."
            )
        if self.result == "flaky":
            return (
                f"Not conclusive: {cmd} failed with the plan, then passed with the same plan: "
                "a test that fails at random. No fix was left out."
            )
        return (
            f"{cmd} fails with the plan, and depquiet could not tell which fix breaks it "
            f"({self.detail}; {took})."
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "command": self.command,
            "result": self.result,
            "runs": self.runs,
            "seconds": round(self.seconds, 1),
            "breaking": self.breaking,
            "moved": self.moved,
            "detail": self.detail or None,
            "output": self.output or None,
        }


@dataclass
class FixPlan:
    status: str  # "verified", "partial", "none", "unsupported"
    items: list[PlanItem] = field(default_factory=list)
    diff: str = ""
    note: str = ""
    tool: str = "uv"  # the resolver that verified it: "uv" or "poetry"
    # Everything else the verified lock moves: a parent that has to move with a
    # fix, packages that are no longer required. A reviewer sees these in the
    # lockfile diff, so the plan names them.
    lock_changes: list[LockChange] = field(default_factory=list)
    python_floor: PythonFloor | None = None
    # npm: the whole planned package.json, written by --apply.
    manifest: str = ""
    # --test: what running the project's own command against the plan showed.
    tested: PlanTest | None = None

    @property
    def downgrades(self) -> list[LockChange]:
        return [c for c in self.lock_changes if c.downgrade]

    def downgrade_warning(self) -> str:
        """One sentence for a plan that moves packages back, "" when it does not."""
        names = [c.package for c in self.downgrades]
        if not names:
            return ""
        text = (
            f"The lock moves {first_items(names, 4)} to an older version to fit the fixes "
            "together: check that before merging."
        )
        floor = self.python_floor
        if floor is not None and not floor.adopted and floor.avoids and not floor.unblocked:
            text += (
                f" Raising requires-python to >={floor.floor} avoids it (verified; see "
                "Python floor)."
            )
        elif floor is not None and not floor.adopted and floor.unblocked:
            text += (
                " In a lock forked by Python version this is usually the copy for the oldest "
                "Python you support; raising requires-python (see Python floor) may avoid it."
            )
        return text

    # Planned for filtered alerts too (--fix-filtered): the report lists them.
    include_filtered: bool = False
    # uv: included fixes whose release needs a newer Python than the oldest one
    # requires-python allows (package -> that release's lowest Python).
    needs_newer_python: dict[str, str] = field(default_factory=dict)
    project_python: str = ""  # the oldest Python requires-python allows
    lock_environments: list[str] = field(default_factory=list)  # [tool.uv] environments

    def dependabot_note(self) -> str:
        """Explain how the project and release Python requirements differ."""
        if not self.needs_newer_python or not self.project_python:
            return ""
        needs = ", ".join(
            f"{name} {next((i.version for i in self.included if i.package == name), '')} "
            f"needs Python >={python}"
            for name, python in self.needs_newer_python.items()
        )
        text = f"The oldest Python allowed by requires-python is {self.project_python}. {needs}."
        if self.lock_environments:
            text += " uv restricts the lock to [tool.uv] environments ("
            text += ", ".join(self.lock_environments) + ")."
        else:
            text += " uv locks these releases only for the Python versions they support."
        return text

    @property
    def edits(self) -> list[PlanEdit]:
        """Every file edit of the plan: the fixes', then a raised Python floor."""
        found = [e for i in self.included for e in i.edits]
        if self.python_floor is not None and self.python_floor.adopted:
            found += self.python_floor.edits
        return found

    @property
    def included(self) -> list[PlanItem]:
        return [i for i in self.items if i.included]

    @property
    def left_out(self) -> list[PlanItem]:
        return [i for i in self.items if not i.included]

    @property
    def command(self) -> str:
        if self.tool == "npm":
            packages = list(
                dict.fromkeys(
                    n
                    for i in self.included
                    for n in [i.package, *[s.split("==")[0] for s in i.also_upgrade]]
                )
            )
            return "npm update " + " ".join(packages) if packages else ""
        if self.tool == "poetry":
            names: list[str] = []
            for item in self.included:
                for name in [item.package, *[s.split("==")[0] for s in item.also_upgrade]]:
                    if name not in names:
                        names.append(name)
            return "poetry update --lock " + " ".join(names) if names else ""
        specs: list[str] = []
        # A carried fix needs no flag of its own: the command that was verified moves it.
        for item in (i for i in self.included if not i.carried):
            specs.append(_spec(item))
            specs.extend(n for n in item.also_upgrade if n not in specs)
        return "uv lock " + " ".join(f"--upgrade-package {s}" for s in specs) if specs else ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "tool": self.tool,
            "dependabot_cannot": (
                {
                    "requires_python_oldest": self.project_python,
                    "needs_newer_python": self.needs_newer_python,
                    "lock_environments": self.lock_environments,
                }
                if self.dependabot_note()
                else None
            ),
            "command": self.command,
            "diff": self.diff,
            "note": self.note,
            "included": [
                {
                    "package": i.package,
                    "version": i.version,
                    "fixed_in": i.fixed_in or None,
                    "stepped_from": i.stepped_from or None,
                    "tested_from": i.tested_from or None,
                    "carried": i.carried,
                    "partial": i.partial or None,
                    "forked_below": i.forked_below or None,
                    "installed": i.installed,
                    "major_version_change": i.major_jump,
                    "also_upgrade": i.also_upgrade,
                    "cooldown_exemption": (
                        {
                            "published": i.published,
                            "cutoff": i.edits[0].new,
                            "remove_after": i.expires,
                        }
                        if i.published
                        else None
                    ),
                    "edits": [e.__dict__ for e in i.edits],
                    "held_by": i.held_by,
                    "npm_audit_note": i.audit_note or None,
                    "leaves": i.leaves or None,
                }
                for i in self.included
            ],
            "tested": self.tested.to_dict() if self.tested else None,
            "left_out": [
                {
                    "package": i.package,
                    "version": i.version,
                    "why": i.why,
                    "held_by": i.held_by,
                    "blocked_by": i.blocked_by,
                    "unused_caps": i.unused_caps,
                    "needs_older": i.needs_older,
                    "no_wheel_for": i.no_wheel_for,
                    "test_failure": i.test_failure or None,
                    "npm_audit_note": i.audit_note or None,
                }
                for i in self.left_out
            ],
            "lock_changes": [
                {"package": c.package, "from": c.old or None, "to": c.new or None}
                for c in self.lock_changes
            ],
            "python_floor": self.python_floor.to_dict() if self.python_floor else None,
        }


def _major(version: str) -> str:
    return version.split(".", 1)[0]


def _satisfies(version: str, op: str, bound: str) -> bool:
    """Whether ``version`` meets one PEP 440 clause (good enough for release numbers)."""
    if bound.endswith(".*") and op in ("==", "!="):
        prefix = bound[:-2]
        hit = version == prefix or version.startswith(prefix + ".")
        return hit if op == "==" else not hit
    v, b = version_key(version), version_key(bound)
    if op in ("==", "==="):
        return v == b
    if op == "!=":
        return v != b
    if op == "<":
        return v < b
    if op == "<=":
        return v <= b
    if op == ">":
        return v > b
    if op == ">=":
        return v >= b
    if op == "~=":
        parts = bound.split(".")
        prefix = ".".join(parts[:-1]) if len(parts) > 1 else parts[0]
        return v >= b and (version == prefix or version.startswith(prefix + "."))
    return False


def widen(requirement: str, version: str) -> str | None:
    """The requirement changed just enough to allow ``version``; None if it already does.

    Clauses that ``version`` meets are kept. A failing exact pin moves to the
    fix, a failing ``<`` moves to the fix's next major, a failing ``<=`` moves to
    the fix itself, ``~=`` becomes ``>=fix,<next major``, and a failing ``!=`` is
    dropped. Extras and markers are kept as written.

    ``<=`` names the newest release a project has tested, and moves only as far
    as the fix. Real case (mitmproxy, 2026-11-28): every dependency is capped
    that way (``tornado>=6.5.0,<=6.5.10``), and ``<7`` would have dropped the
    project's own rule for tornado.
    """
    match = _REQUIREMENT.match(requirement)
    if not match:
        return None
    spec = match.group("spec").strip()
    clauses = [c for c in (part.strip() for part in spec.split(",")) if c]
    parsed = [_CLAUSE.match(c) for c in clauses]
    if not clauses or any(p is None for p in parsed):
        return None
    pairs = [(p.group(1), p.group(2)) for p in parsed if p is not None]
    if all(_satisfies(version, op, bound) for op, bound in pairs):
        return None
    cap = f"<{int(_major(version)) + 1}" if _major(version).isdigit() else ""
    out: list[str] = []
    for op, bound in pairs:
        if _satisfies(version, op, bound):
            out.append(f"{op}{bound}")
        elif op in ("==", "==="):
            out.append(f"=={version}")
        elif op == "<=":
            out.append(f"<={version}")
        elif op == "<":
            if cap:
                out.append(cap)
        elif op == "~=":
            out.append(f">={version}")
            if cap:
                out.append(cap)
        # a failing != is dropped; a failing > or >= cannot happen for a newer fix
    out = list(dict.fromkeys(out))
    name = match.group("name") + (match.group("extras") or "")
    marker = match.group("marker") or ""
    return f"{name}{','.join(out)}{marker}"


def _inside(path: Path, project: Path) -> str | None:
    """``path`` relative to the project, as the plan names it; None if it lives outside.

    A pyproject.toml can be a link to a file outside the project: depquiet then
    crashed with a ValueError (end-to-end review, 2026-11-27).
    """
    try:
        return str(path.resolve().relative_to(project.resolve())).replace("\\", "/")
    except ValueError:
        return None


def _linked_outside(project: Path) -> list[str]:
    """Requirement files that are links to files outside the project."""
    candidates = [*_member_pyprojects(project), project / "uv.toml"]
    return [
        f"{p.relative_to(project).as_posix() if p.is_relative_to(project) else p} → {p.resolve()}"
        for p in candidates
        if p.exists() and _inside(p, project) is None
    ]


def _member_pyprojects(project: Path) -> list[Path]:
    """The root pyproject.toml and those of workspace members in uv.lock."""
    files = [project / "pyproject.toml"]
    try:
        lock = tomllib.loads((project / "uv.lock").read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError):
        return [f for f in files if f.is_file()]
    for pkg in lock.get("package", []):
        source = pkg.get("source") or {}
        path = source.get("editable") or source.get("virtual")
        if isinstance(path, str):
            candidate = (project / path / "pyproject.toml").resolve()
            if candidate.is_file() and candidate not in [f.resolve() for f in files]:
                files.append(candidate)
    return [f for f in files if f.is_file()]


def _requirement_strings(data: dict[str, Any]) -> list[str]:
    """Every requirement string a uv project declares."""
    found: list[str] = []
    project = data.get("project") or {}
    found += project.get("dependencies") or []
    for reqs in (project.get("optional-dependencies") or {}).values():
        found += reqs or []
    for reqs in (data.get("dependency-groups") or {}).values():
        found += [r for r in reqs or [] if isinstance(r, str)]
    uv = (data.get("tool") or {}).get("uv") or {}
    for key in ("constraint-dependencies", "override-dependencies", "dev-dependencies"):
        found += uv.get(key) or []
    return [r for r in found if isinstance(r, str)]


def _edits_for(project: Path, package: str, version: str) -> list[PlanEdit]:
    edits: list[PlanEdit] = []
    key = _pep503(package)
    for path in _member_pyprojects(project):
        try:
            data = tomllib.loads(path.read_text(encoding="utf-8"))
        except (OSError, tomllib.TOMLDecodeError):
            continue
        for req in dict.fromkeys(_requirement_strings(data)):
            match = _REQUIREMENT.match(req)
            if not match or _pep503(match.group("name")) != key:
                continue
            new = widen(req, version)
            rel = _inside(path, project)
            if new is not None and new != req and rel is not None:
                edits.append(PlanEdit(file=rel, package=package, old=req, new=new))
    return edits


def _set_poetry_constraint(text: str, package: str, old: str, new: str) -> str:
    """Replace one package's constraint in the ``[tool.poetry...]`` tables.

    Only on that package's own line: another package pinned to the same
    version string must not change with it.
    """
    key = _pep503(package)
    entry = re.compile(r"^\s*(?P<q>[\"']?)(?P<name>[A-Za-z0-9_.-]+)(?P=q)\s*=\s*(?P<value>.*)$")
    in_poetry = False
    lines = text.splitlines(keepends=True)
    for i, line in enumerate(lines):
        stripped = line.strip()
        if stripped.startswith("["):
            in_poetry = stripped.lstrip("[").strip().startswith("tool.poetry")
            continue
        match = entry.match(line.rstrip("\r\n")) if in_poetry else None
        if match is None or _pep503(match.group("name")) != key:
            continue
        for quote in ('"', "'"):
            if f"{quote}{old}{quote}" in match.group("value"):
                value = match.group("value").replace(
                    f"{quote}{old}{quote}", f"{quote}{new}{quote}", 1
                )
                lines[i] = line[: match.start("value")] + value + line[len(line.rstrip("\r\n")) :]
                break
    return "".join(lines)


def unique_edits(edits: list[PlanEdit]) -> list[PlanEdit]:
    """Edits without repeats: two fixes can ask for the same change to a shared holder."""
    seen: list[PlanEdit] = []
    for edit in edits:
        key = (edit.file, edit.package, edit.old, edit.kind)
        if all((e.file, e.package, e.old, e.kind) != key for e in seen):
            seen.append(edit)
    return seen


def _edit_text(text: str, edit: PlanEdit) -> str:
    if edit.kind == "python":
        return _set_requires_python(text, edit.old, edit.new)
    if edit.kind == "cooldown":
        return _set_cooldown(text, edit.file, edit.package, edit.new)
    if edit.kind == "environments":
        return set_lock_environments(text, edit.new)
    if edit.kind == "poetry":
        return _set_poetry_constraint(text, edit.package, edit.old, edit.new)
    for quote in ('"', "'"):
        text = text.replace(f"{quote}{edit.old}{quote}", f"{quote}{edit.new}{quote}")
    return text


def _apply(root: Path, edits: list[PlanEdit]) -> None:
    for edit in edits:
        path = root / edit.file
        path.write_text(_edit_text(path.read_text(encoding="utf-8"), edit), encoding="utf-8")


# --- exclude-newer cooldown exemptions ------------------------------------------

_PUBLISHED = re.compile(r"published at (\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.\d+)?Z")
_KEY = r"(?:\"[^\"]+\"|'[^']+'|[A-Za-z0-9_.-]+)"
_INLINE = re.compile(
    r"^(?P<lead>\s*exclude-newer-package\s*=\s*\{)(?P<body>.*)\}(?P<tail>\s*(?:#.*)?)$"
)
_ENTRY = re.compile(rf"\s*(?P<key>{_KEY})\s*=\s*(?P<value>\"[^\"]*\"|'[^']*'|true|false)\s*")


def published_at(detail: str) -> str:
    """The fix's upload time from uv's cooldown hint, as ``YYYY-MM-DDTHH:MM:SSZ``."""
    match = _PUBLISHED.search(detail)
    return f"{match.group(1)}Z" if match else ""


def cutoff_after(published: str) -> str:
    """One second after ``published``: admits that upload and nothing newer."""
    from datetime import datetime, timedelta

    moment = datetime.strptime(published, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
    return (moment + timedelta(seconds=1)).strftime("%Y-%m-%dT%H:%M:%SZ")


def _section(lines: list[str], header: str) -> tuple[int, int] | None:
    """Line range (start, end) of a TOML table; header "" is the top level."""
    if header == "":
        start = 0
    else:
        target = re.compile(rf"^\s*\[\s*{re.escape(header)}\s*\]\s*(#.*)?$")
        found = next((i for i, line in enumerate(lines) if target.match(line)), None)
        if found is None:
            return None
        start = found + 1
    end = next(
        (i for i in range(start, len(lines)) if lines[i].lstrip().startswith("[")), len(lines)
    )
    return start, end


def _cooldown_file(project: Path) -> tuple[str, str] | None:
    """(file, table) where the project sets ``exclude-newer``, if it does."""
    for name, table in (("pyproject.toml", "tool.uv"), ("uv.toml", "")):
        try:
            data = tomllib.loads((project / name).read_text(encoding="utf-8"))
        except (OSError, tomllib.TOMLDecodeError):
            continue
        section: Any = data
        for part in [p for p in table.split(".") if p]:
            section = section.get(part, {}) if isinstance(section, dict) else {}
        if isinstance(section, dict) and "exclude-newer" in section:
            return name, table
    return None


def _set_cooldown(text: str, file: str, package: str, value: str) -> str:
    """Set (or with value "" remove) ``package`` in ``exclude-newer-package``."""
    table = "tool.uv" if file.endswith("pyproject.toml") else ""
    nl = "\r\n" if "\r\n" in text else "\n"
    # TOML reads an unquoted ``zope.interface`` as a nested table.
    name = package if re.fullmatch(r"[A-Za-z0-9_-]+", package) else f'"{package}"'
    lines = text.splitlines(keepends=True)
    span = _section(lines, table)
    if span is None:
        return text
    start, end = span
    key = _pep503(package)

    def same(raw: str) -> bool:
        return _pep503(raw.strip("\"'")) == key

    for i in range(start, end):
        match = _INLINE.match(lines[i].rstrip("\r\n"))
        if not match:
            continue
        entries = [(m.group("key"), m.group("value")) for m in _ENTRY.finditer(match.group("body"))]
        kept = [(k, v) for k, v in entries if not same(k)]
        if value:
            kept.append((name, f'"{value}"'))
        if not kept:
            del lines[i]
            return "".join(lines)
        body = ", ".join(f"{k} = {v}" for k, v in kept)
        newline = nl if lines[i].endswith("\n") else ""
        lines[i] = f"{match.group('lead')} {body} }}{match.group('tail')}{newline}"
        return "".join(lines)

    sub = _section(lines, f"{table}.exclude-newer-package" if table else "exclude-newer-package")
    if sub is not None:
        s_start, s_end = sub
        for i in range(s_start, s_end):
            entry = re.match(rf"^\s*(?P<key>{_KEY})\s*=", lines[i])
            if entry and same(entry.group("key")):
                if value:
                    lines[i] = f'{name} = "{value}"{nl}'
                else:
                    del lines[i]
                return "".join(lines)
        if value:
            lines.insert(s_start, f'{name} = "{value}"{nl}')
        return "".join(lines)

    if not value:
        return text
    anchor = next(
        (i for i in range(start, end) if re.match(r"^\s*exclude-newer\s*=", lines[i])), None
    )
    if anchor is None:
        return text
    if not lines[anchor].endswith("\n"):
        lines[anchor] += nl
    lines.insert(anchor + 1, f'exclude-newer-package = {{ {name} = "{value}" }}{nl}')
    return "".join(lines)


_DURATION = re.compile(
    r"^\s*(\d+)\s*(second|minute|hour|day|week)s?\s*$|^P(?:(\d+)W)?(?:(\d+)D)?(?:T(?:(\d+)H)?)?$",
    re.I,
)


def _parse_moment(value: str) -> Any:
    from datetime import date, datetime

    text = value.strip()
    try:
        moment = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        try:
            moment = datetime.combine(date.fromisoformat(text), datetime.min.time())
        except ValueError:
            return None
    return moment if moment.tzinfo else moment.replace(tzinfo=UTC)


def _parse_window(value: str) -> Any:
    """A relative cooldown ("7 days", "1 week", "P7D") as a timedelta, else None."""
    from datetime import timedelta

    match = _DURATION.match(value.strip())
    if not match:
        return None
    if match.group(1):
        unit = match.group(2).lower()
        return timedelta(**{f"{unit}s": int(match.group(1))})
    weeks, days, hours = (int(g or 0) for g in match.group(3, 4, 5))
    window = timedelta(weeks=weeks, days=days, hours=hours)
    return window if window else None


def _global_cooldown(project: Path) -> tuple[str, str, str] | None:
    """(file, table, raw exclude-newer value) where the project sets it."""
    where = _cooldown_file(project)
    if where is None:
        return None
    file, table = where
    data = tomllib.loads((project / file).read_text(encoding="utf-8"))
    section: Any = data
    for part in [p for p in table.split(".") if p]:
        section = section.get(part, {})
    return file, table, str(section.get("exclude-newer", ""))


def cooldown_expiry(project: Path, published: str) -> str:
    """When a rolling cooldown starts admitting ``published`` by itself (YYYY-MM-DD)."""
    found = _global_cooldown(project)
    window = _parse_window(found[2]) if found else None
    moment = _parse_moment(published) if published else None
    if window is None or moment is None:
        return ""
    return str((moment + window).date())


def stale_exemptions(project: Path, now: Any = None) -> list[tuple[str, str, str]]:
    """Per-package cut-offs older than the project's own cut-off.

    An ``exclude-newer-package`` date only helps while it is newer than the
    global cut-off. Once the cooldown moves past it (a rolling window, or a
    date moved forward), it holds that package back on old releases, which
    can bring vulnerabilities back. Returns (package, entry, global cut-off).
    """
    from datetime import datetime

    found = _global_cooldown(project)
    if found is None:
        return []
    file, table, raw = found
    window = _parse_window(raw)
    cutoff = (now or datetime.now(UTC)) - window if window is not None else _parse_moment(raw)
    if cutoff is None:
        return []
    data = tomllib.loads((project / file).read_text(encoding="utf-8"))
    section: Any = data
    for part in [p for p in table.split(".") if p]:
        section = section.get(part, {})
    per = section.get("exclude-newer-package", {}) if isinstance(section, dict) else {}
    stale: list[tuple[str, str, str]] = []
    for name, value in per.items() if isinstance(per, dict) else []:
        if not isinstance(value, str) or _parse_window(value) is not None:
            continue
        moment = _parse_moment(value)
        if moment is not None and moment < cutoff:
            stale.append((name, value, cutoff.strftime("%Y-%m-%dT%H:%M:%SZ")))
    return stale


def _current_cooldown(project: Path, file: str, table: str, package: str) -> str:
    try:
        data = tomllib.loads((project / file).read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError):
        return ""
    section: Any = data
    for part in [p for p in table.split(".") if p]:
        section = section.get(part, {}) if isinstance(section, dict) else {}
    per = section.get("exclude-newer-package", {}) if isinstance(section, dict) else {}
    if not isinstance(per, dict):
        return ""
    for name, val in per.items():
        if _pep503(name) == _pep503(package):
            return str(val).lower() if isinstance(val, bool) else str(val)
    return ""


def _cooldown_edits(project: Path, check: FixCheck) -> list[PlanEdit] | str:
    """The exemption for one fix, or why none can be written."""
    published = published_at(check.detail)
    if not published:
        return "uv did not say when the fix was published, so no exemption was planned."
    where = _cooldown_file(project)
    if where is None:
        return (
            "the exclude-newer cut-off is not set in pyproject.toml or uv.toml (an "
            f"environment variable or user config?): exempt {check.package} there with "
            f'exclude-newer-package = {{ {check.package} = "{cutoff_after(published)}" }}'
        )
    file, table = where
    old = _current_cooldown(project, file, table, check.package)
    new = cutoff_after(published)
    after = _set_cooldown((project / file).read_text(encoding="utf-8"), file, check.package, new)
    try:
        parsed = tomllib.loads(after)
    except tomllib.TOMLDecodeError:
        return f"depquiet could not edit {file} safely; add the exemption by hand."
    section: Any = parsed
    for part in [p for p in table.split(".") if p]:
        section = section.get(part, {})
    per = section.get("exclude-newer-package", {}) if isinstance(section, dict) else {}
    if not isinstance(per, dict) or not any(
        _pep503(k) == _pep503(check.package) and v == new for k, v in per.items()
    ):
        return f"depquiet could not edit {file} safely; add the exemption by hand."
    return [PlanEdit(file=file, package=check.package, old=old, new=new, kind="cooldown")]


def _locked_versions(project: Path, *, highest: bool = False) -> dict[str, str]:
    """Package -> its locked version.

    A lock forked by Python version holds a package twice (pytest 8.4.2 for
    Python 3.9, 9.2.0 for 3.10+). The lowest is the one an alert is about,
    so it is the default.
    """
    try:
        lock = tomllib.loads((project / "uv.lock").read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError):
        return {}
    found: dict[str, str] = {}
    for p in lock.get("package", []):
        if not isinstance(p, dict) or "name" not in p:
            continue
        key, version = _pep503(p["name"]), str(p.get("version", ""))
        known = found.get(key)
        if (
            known is None
            or (highest and version_key(version) > version_key(known))
            or (not highest and version_key(version) < version_key(known))
        ):
            found[key] = version
    return found


def _resolves(
    root: Path,
    executable: str,
    items: list[PlanItem],
    timeout: int,
    output: list[str] | None = None,
) -> str | None:
    """None when the items resolve together, else uv's explanation.

    On success, uv's report (its Update/Add/Remove lines) replaces the
    contents of ``output``: the last success is the plan's final lock.
    """
    specs: list[str] = []
    for item in items:
        specs.append(_spec(item))
        specs.extend(n for n in item.also_upgrade if n not in specs)
    answer = _run_lock(root, executable, specs, timeout)
    if isinstance(answer, str):
        return answer
    code, stdout, stderr = answer
    if code == 0 and output is not None:
        output[:] = [stdout + "\n" + stderr]
    return None if code == 0 else _explain(stderr or stdout)


def _loosen(requirement: str, floor: str) -> str | None:
    """The requirement with its upper bounds and pins removed (floor kept)."""
    match = _REQUIREMENT.match(requirement)
    if not match:
        return None
    clauses = [c.strip() for c in match.group("spec").split(",") if c.strip()]
    kept = []
    for clause in clauses:
        parsed = _CLAUSE.match(clause)
        if parsed is None:
            return None
        if parsed.group(1) in (">", ">="):
            kept.append(clause)
    if not kept and floor:
        kept.append(f">={floor}")
    name = match.group("name") + (match.group("extras") or "")
    return f"{name}{','.join(kept)}{match.group('marker') or ''}"


@dataclass
class _NoBlockerVersion:
    """uv found no version of the blockers that lets the fix in, with the project as it is."""

    explain: str


def _plan_chain(
    project: Path,
    executable: str,
    item: PlanItem,
    blockers: list[str],
    installed: dict[str, str],
    timeout: int,
) -> str | _NoBlockerVersion | None:
    """Fill ``item`` so that its blockers move too; why not if that fails.

    On a copy of the project, the blockers' requirements are loosened to let
    the resolver pick versions that allow the fix. The versions it picks are
    then written back in the project's own style (an exact pin stays an
    exact pin) and the result is resolved again: only that is proposed.
    """
    from depquiet.fixcheck import _updates

    loosened: list[PlanEdit] = []
    for blocker in blockers:
        floor = installed.get(_pep503(blocker), "")
        for edit in _edits_matching(project, blocker):
            new = _loosen(edit.old, floor)
            if new and new != edit.old:
                loosened.append(PlanEdit(edit.file, blocker, edit.old, new))
    with tempfile.TemporaryDirectory(prefix="depquiet-fixplan-") as tmp:
        root = Path(tmp) / "project"
        shutil.copytree(project, root, ignore=_COPY_IGNORE, symlinks=True)
        _apply(root, loosened)
        answer = _run_lock(
            root, executable, [f"{item.package}=={item.version}", *blockers], timeout
        )
        if isinstance(answer, str):
            return answer
        code, stdout, stderr = answer
        if code != 0:
            return _NoBlockerVersion(_explain(stderr or stdout))
        picked = {
            _pep503(u.split(" ")[0]): u.split(" -> v")[-1] for u in _updates(f"{stdout}\n{stderr}")
        }
        final: list[PlanEdit] = []
        specs: list[str] = []
        for blocker in blockers:
            target = picked.get(_pep503(blocker))
            if not target:
                return f"blocked by {blocker}; uv did not report a version of it to move to."
            specs.append(f"{blocker}=={target}")
            final += [
                PlanEdit(e.file, blocker, e.old, new)
                for e in _edits_matching(project, blocker)
                if (new := widen(e.old, target)) is not None and new != e.old
            ]
        _revert(root, loosened)
        _apply(root, final)
        answer = _run_lock(root, executable, [f"{item.package}=={item.version}", *specs], timeout)
        if isinstance(answer, str) or answer[0] != 0:
            return f"blocked by {', '.join(blockers)}; the pinned versions did not verify."
    item.edits = final
    item.also_upgrade = specs
    return None


def _edits_matching(project: Path, package: str) -> list[PlanEdit]:
    """Every requirement of ``package`` the project declares, as no-op edits."""
    key = _pep503(package)
    found: list[PlanEdit] = []
    for path in _member_pyprojects(project):
        try:
            data = tomllib.loads(path.read_text(encoding="utf-8"))
        except (OSError, tomllib.TOMLDecodeError):
            continue
        rel = _inside(path, project)
        if rel is None:
            continue
        for req in dict.fromkeys(_requirement_strings(data)):
            match = _REQUIREMENT.match(req)
            if match and _pep503(match.group("name")) == key:
                found.append(PlanEdit(rel, package, req, req))
    return found


# --- the Python floor (requires-python) --------------------------------------

_REQUIRES_PYTHON = re.compile(
    r"""^(?P<lead>\s*requires-python\s*=\s*)(?P<q>["'])(?P<spec>[^"']*)(?P=q)"""
)


def raise_floor(spec: str, floor: str) -> str | None:
    """``requires-python`` raised to at least ``floor``; None if that cannot be written.

    ``>=3.9`` → ``>=3.10``; ``>=3.9,<4`` → ``>=3.10,<4`` (upper bounds kept).
    A spec that already admits nothing below ``floor`` comes back unchanged.
    None when an upper bound excludes ``floor`` or a clause is not a plain
    bound (``~=``, ``==3.9.*``): those are for a person to rewrite.
    """
    clauses = [c.strip() for c in spec.split(",") if c.strip()]
    parsed = [_CLAUSE.match(c) for c in clauses]
    if any(p is None for p in parsed):
        return None
    out: list[str] = []
    covered = False
    for match in parsed:
        assert match is not None
        op, bound = match.group(1), match.group(2)
        if op in (">=", ">"):
            if version_key(bound) >= version_key(floor):
                covered = True
                out.append(f"{op}{bound}")
            continue  # a lower floor is replaced
        if op in ("<", "<=", "!=") and "*" not in bound:
            if not _satisfies(floor, op, bound):
                return None
            out.append(f"{op}{bound}")
            continue
        return None
    if not covered:
        out.insert(0, f">={floor}")
    return (", " if ", " in spec else ",").join(out)


def _old_floor(spec: str) -> str:
    """The lowest Python a ``requires-python`` admits, from its ``>=`` clause."""
    bounds = [m.group(2) for c in spec.split(",") if (m := _CLAUSE.match(c)) and m.group(1) == ">="]
    return max(bounds, key=version_key) if bounds else ""


def dropped_pythons(old: str, new: str) -> str:
    """``3.8``, ``3.10`` → ``3.8 and 3.9``: the minor versions a raised floor stops supporting."""
    a, b = old.split("."), new.split(".")
    if len(a) < 2 or len(b) < 2 or a[0] != "3" or b[0] != "3":
        return ""
    if not (a[1].isdigit() and b[1].isdigit()):
        return ""
    minors = [f"3.{m}" for m in range(int(a[1]), int(b[1]))]
    if any(p.isdigit() and int(p) for p in b[2:]):
        minors.append(f"3.{b[1]} below {new}")
    if not minors:
        return ""
    return minors[0] if len(minors) == 1 else ", ".join(minors[:-1]) + " and " + minors[-1]


def _set_requires_python(text: str, old: str, new: str) -> str:
    """Replace ``requires-python`` in the ``[project]`` table only."""
    lines = text.splitlines(keepends=True)
    span = _section(lines, "project")
    if span is None:
        return text
    for i in range(*span):
        match = _REQUIRES_PYTHON.match(lines[i])
        if match and match.group("spec") == old:
            q = match.group("q")
            lines[i] = match.group("lead") + q + new + q + lines[i][match.end() :]
            break
    return "".join(lines)


def _floor_edits(project: Path, floor: str) -> tuple[list[PlanEdit], str, str]:
    """(edits, dropped versions, problem) for raising every member's floor to ``floor``."""
    edits: list[PlanEdit] = []
    olds: list[str] = []
    for path in _member_pyprojects(project):
        try:
            data = tomllib.loads(path.read_text(encoding="utf-8"))
        except (OSError, tomllib.TOMLDecodeError):
            continue
        spec = (data.get("project") or {}).get("requires-python")
        if not isinstance(spec, str):
            continue
        rel = _inside(path, project)
        if rel is None:
            continue
        new = raise_floor(spec, floor)
        if new is None:
            problem = f"{rel} declares requires-python {spec!r}, which depquiet will not rewrite."
            return [], "", problem
        if new != spec:
            text = path.read_text(encoding="utf-8")
            if _set_requires_python(text, spec, new) == text:
                return [], "", f"depquiet could not edit requires-python in {rel} safely."
            edits.append(PlanEdit(rel, "python", spec, new, kind="python"))
            if _old_floor(spec):
                olds.append(_old_floor(spec))
    if not edits:
        return [], "", "no pyproject.toml declares a requires-python below the fix's floor."
    lowest = min(olds, key=version_key) if olds else ""
    return edits, dropped_pythons(lowest, floor) if lowest else "", ""


_TOOL_UV = re.compile(r"^\[tool\.uv\][ \t]*(?:#.*)?$", re.MULTILINE)
_TABLE = re.compile(r"^\[", re.MULTILINE)


def set_lock_environments(text: str, marker: str) -> str:
    """``text`` with ``[tool.uv] environments = [marker]``; unchanged if environments is set.

    uv then resolves the lock only for those Pythons. requires-python, and so
    who can install the package, stays as it is.
    """
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return text
    uv = (data.get("tool") or {}).get("uv") or {}
    if "environments" in uv:
        return text
    line = f'environments = ["{marker}"]\n'
    header = _TOOL_UV.search(text)
    if header:
        cut = header.end() + 1 if header.end() < len(text) else header.end()
        new = text[:cut] + ("" if text[cut - 1 : cut] == "\n" else "\n") + line + text[cut:]
    else:
        new = text + ("" if text.endswith("\n") else "\n") + "\n[tool.uv]\n" + line
    try:
        envs = tomllib.loads(new)["tool"]["uv"]["environments"]
    except (tomllib.TOMLDecodeError, KeyError, TypeError):
        return text
    return new if envs == [marker] else text


def _verify_lock_environment(
    project: Path,
    executable: str,
    kept: list[PlanItem],
    unblocked: list[PlanItem],
    floor: str,
    timeout: int,
) -> str:
    """The marker if the fixes resolve with it and requires-python unchanged, else ""."""
    if not (project / "uv.lock").exists() or not (project / "pyproject.toml").exists():
        return ""
    marker = f"python_full_version >= '{floor}'"
    text = (project / "pyproject.toml").read_text(encoding="utf-8")
    if set_lock_environments(text, marker) == text:
        return ""
    edit = PlanEdit("pyproject.toml", "python", "", marker, kind="environments")
    output: list[str] = []
    with tempfile.TemporaryDirectory(prefix="depquiet-environments-") as tmp:
        root = Path(tmp) / "project"
        shutil.copytree(project, root, ignore=_COPY_IGNORE, symlinks=True)
        _apply(root, [e for i in kept for e in i.edits] + [edit])
        if _resolves(root, executable, [*kept, *unblocked], timeout, output) is not None:
            return ""
    if output and any(c.downgrade for c in _uv_lock_changes(output[0], [*kept, *unblocked])):
        return ""
    return marker


def _plan_python_floor(
    project: Path,
    executable: str,
    kept: list[PlanItem],
    waiting: list[PlanItem],
    floors: dict[str, str],
    result: ScanResult,
    timeout: int,
    include_filtered: bool = False,
    retry: list[PlanItem] | None = None,
) -> tuple[PythonFloor, str]:
    """Check, on a copy, which fixes install once requires-python is raised.

    Returns the option and uv's report of that resolution ("" if none did).

    The floor is the highest any waiting fix needs, so one edit covers them
    all. The fixes already in the plan stay in the check: the floor is
    proposed only if everything resolves together.

    ``retry``: fixes left out for a reason that names requires-python (one
    that only fits together with a newer package, say). Once the floor is
    raised they often resolve, so they are tried again on the same copy.
    """
    retry = retry or []
    floor = max(floors.values(), key=version_key)
    edits, dropped, problem = _floor_edits(project, floor)
    option = PythonFloor(floor, edits=edits, dropped=dropped, problem=problem)
    if problem:
        option.still_blocked = [i.package for i in waiting]
        return option, ""
    trying = [*waiting, *retry]
    with tempfile.TemporaryDirectory(prefix="depquiet-fixplan-") as tmp:
        root = Path(tmp) / "project"
        shutil.copytree(project, root, ignore=_COPY_IGNORE, symlinks=True)
        _apply(root, [e for i in kept for e in i.edits] + edits)
        local: list[str] = []
        reason = _resolves(root, executable, [*kept, *trying], timeout, local)
        if reason is None:
            unblocked = list(trying)
        else:
            unblocked = []
            for item in trying:
                reason = _resolves(root, executable, [*kept, *unblocked, item], timeout, local)
                if reason is None:
                    unblocked.append(item)
                elif item.package in floors:
                    item.why = (
                        f"needs Python >={floors[item.package]}, and with requires-python "
                        f"raised to >={floor} it still does not resolve: {reason}"
                    )
                else:
                    item.why = (
                        f"still does not resolve with requires-python raised to >={floor}: {reason}"
                    )
        if unblocked and local:
            refined = _refine_floor(
                project, root, executable, [*kept, *unblocked], floor, edits, local[0], timeout
            )
            if refined is not None:
                option.refined_from = floor
                option.floor, option.edits, option.dropped, local[0], option.avoids = refined
    option.unblocked = [i.package for i in unblocked]
    option.still_blocked = [i.package for i in waiting if i not in unblocked]
    keys = {_pep503(i.package) for i in unblocked}
    option.alerts = sum(
        1
        for r in result.results
        if (include_filtered or r.verdict is not Verdict.FILTERED)
        and _pep503(r.vuln.package) in keys
    )
    if unblocked and not option.problem:
        option.lock_environment = _verify_lock_environment(
            project, executable, kept, unblocked, option.floor, timeout
        )
    option.dev_only = [
        i.package
        for i in unblocked
        if (found := [r for r in result.results if _pep503(r.vuln.package) == _pep503(i.package)])
        and all(FilterReason.DEV_DEPENDENCY in r.reasons for r in found)
    ]
    return option, (local[0] if unblocked and local else "")


_PYTHON_SPLIT = re.compile(r"python_(?:full_)?version\s*(?:<|>=)\s*'(\d+\.\d+(?:\.\d+)?)'")


def _refine_floor(
    project: Path,
    root: Path,
    executable: str,
    items: list[PlanItem],
    floor: str,
    edits: list[PlanEdit],
    report: str,
    timeout: int,
) -> tuple[str, list[PlanEdit], str, str, list[str]] | None:
    """A slightly higher floor, when the one the fixes asked for still moves packages back.

    On a public uv SDK, ``>=3.11`` let every fix in, but uv split the
    lock at 3.11.5 and gave Python 3.11.0-3.11.4 beautifulsoup4 4.6.3 (2018).
    uv's split points are in the lock it writes, not in its dry-run report:
    the lock is written on another temporary copy, and the splits above the
    floor are tried, lowest first, until one resolves without a downgrade.
    Returns (floor, edits, dropped, report, packages it keeps current), or None.
    """
    held = [c.package for c in _uv_lock_changes(report, items) if c.downgrade]
    if not held:
        return None
    specs: list[str] = []
    for item in items:
        specs.append(_spec(item))
        specs.extend(n for n in item.also_upgrade if n not in specs)
    scratch = root.parent / "split-probe"
    shutil.copytree(root, scratch, ignore=_COPY_IGNORE, symlinks=True)
    try:
        answer = _write_lock(scratch, executable, specs, timeout)
        if isinstance(answer, str) or answer[0] != 0:
            return None
        lock_text = (scratch / "uv.lock").read_text(encoding="utf-8")
    except OSError:
        return None
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
    splits = sorted(
        {v for v in _PYTHON_SPLIT.findall(lock_text) if version_key(v) > version_key(floor)},
        key=version_key,
    )
    current = edits
    for candidate in splits[:3]:
        new_edits, dropped, problem = _floor_edits(project, candidate)
        if problem:
            continue
        _revert(root, current)
        _apply(root, new_edits)
        out: list[str] = []
        if _resolves(root, executable, items, timeout, out) is None and out:
            still = [c for c in _uv_lock_changes(out[0], items) if c.downgrade]
            if not still:
                return candidate, new_edits, dropped, out[0], held
        _revert(root, new_edits)
        _apply(root, current)
    return None


def _project_floor(project: Path) -> str:
    """The lowest Python any member's ``requires-python`` admits ("" when none says)."""
    floors: list[str] = []
    for path in _member_pyprojects(project):
        try:
            data = tomllib.loads(path.read_text(encoding="utf-8"))
        except (OSError, tomllib.TOMLDecodeError):
            continue
        spec = (data.get("project") or {}).get("requires-python")
        if isinstance(spec, str) and _old_floor(spec):
            floors.append(_old_floor(spec))
    return min(floors, key=version_key) if floors else ""


def _avoid_split(
    project: Path, executable: str, included: list[PlanItem], report: str, timeout: int
) -> tuple[PythonFloor, str] | None:
    """The floor that keeps one copy of a package, when the plan fits only by splitting.

    Real case (NVIDIA warp, 2026-11-20): requires-python >=3.11, and soupsieve 4.0
    (which needs 3.11.5) still resolves: uv splits the lock and gives the oldest
    Pythons beautifulsoup4 4.6.3 (2018), which does not use soupsieve at all. On
    an own fixture the split is at 3.11.5. The plan is valid, but the reviewer
    should know that raising requires-python to the split point keeps one
    current beautifulsoup4. Returns (option, uv's report), or None.
    """
    if not any(c.downgrade for c in _uv_lock_changes(report, included)):
        return None
    current = _project_floor(project)
    if not current:
        return None
    with tempfile.TemporaryDirectory(prefix="depquiet-fixplan-") as tmp:
        root = Path(tmp) / "project"
        shutil.copytree(project, root, ignore=_COPY_IGNORE, symlinks=True)
        _apply(root, [e for i in included for e in i.edits])
        refined = _refine_floor(project, root, executable, included, current, [], report, timeout)
    if refined is None:
        return None
    floor, edits, dropped, new_report, held = refined
    option = PythonFloor(floor, edits=edits, dropped=dropped, refined_from=current, avoids=held)
    return option, new_report


# Shown when the project has no lockfile --fix-plan can work with.
UNSUPPORTED_NOTE = (
    "--fix-plan works on projects with a uv.lock, a poetry.lock or a package-lock.json "
    "(uv, Poetry, npm): it verifies the change with that resolver. This project has none of them."
)
BUN = "With a recent Bun, `bun audit fix --dry-run` shows what it can change inside your ranges."
# No alert left to act on has a fixed version: there is nothing to plan, which
# is not the same as a plan that failed.
NOTHING_TO_FIX = "Nothing to fix: no Python alert left to act on has a fixed version."


LINKED_OUTSIDE_NOTE = (
    "{files}: a link to a file outside the project. depquiet verifies the plan on a copy of "
    "the project, which cannot follow that link, so it plans nothing here. Run depquiet in the "
    "folder that holds the real file, or replace the link with the file."
)


def build_fix_plan(
    result: ScanResult,
    project: Path,
    checks: dict[str, FixCheck],
    *,
    timeout: int = 300,
    raise_python_floor: bool = False,
    include_filtered: bool = False,
    test_command: str | None = None,
    test_timeout: int = 1800,
) -> FixPlan:
    # The project first: fix_targets counts Python alerts only, so on an npm
    # project "nothing to fix" would be false.
    if not (project / "uv.lock").is_file():
        bun = f" {BUN}" if (project / "bun.lock").is_file() else ""
        return FixPlan("unsupported", note=UNSUPPORTED_NOTE + bun)
    linked = _linked_outside(project)
    if linked:
        return FixPlan("unsupported", note=LINKED_OUTSIDE_NOTE.format(files="; ".join(linked)))
    targets = fix_targets(result, include_filtered=include_filtered)
    if not targets:
        return FixPlan("none", note=NOTHING_TO_FIX)
    found = shutil.which("uv")
    if found is None:
        return FixPlan("unsupported", note="--fix-plan needs uv on PATH.")
    executable = found
    installed = _locked_versions(project)
    newest = _locked_versions(project, highest=True)
    items: list[PlanItem] = []
    # Fixes held back only by the project's Python floor: checked again below,
    # once the plan without them is known.
    floors: dict[str, str] = {}
    for package, version in sorted(targets.items()):
        item = PlanItem(package, version, installed.get(_pep503(package), ""))
        check = checks.get(package)
        if check is None or check.status == "error":
            item.why = f"could not be checked: {check.detail if check else 'no answer'}"
        elif check.status == "resolves":
            item.also_upgrade = list(check.also_upgrade)
        elif check.reason == "own-pin":
            item.edits = _edits_for(project, package, version)
            if not item.edits:
                item.why = f"blocked by a requirement depquiet could not edit: {check.next_step}"
        elif check.reason == "cooldown":
            planned = _cooldown_edits(project, check)
            if isinstance(planned, str):
                item.why = planned
            else:
                item.edits = planned
                item.published = published_at(check.detail)
                item.expires = cooldown_expiry(project, item.published)
        elif check.reason == "dependency" and check.also_upgrade:
            # Another package holds it back, and the project pins that package:
            # find the blocker version that allows the fix, and pin that.
            chained = _plan_chain(project, executable, item, check.also_upgrade, installed, timeout)
            if isinstance(chained, _NoBlockerVersion):
                _explain_blockers(item, list(check.also_upgrade), chained.explain)
            elif isinstance(chained, str):
                item.why = chained
        elif check.reason == "python" and check.python_floor:
            floors[package] = check.python_floor
            item.why = check.next_step
            # In a lock forked by Python version, the newer fork may already be
            # past the fix: aim there, so that fork is not moved back down.
            ahead = newest.get(_pep503(package), "")
            if ahead and version_key(ahead) > version_key(version):
                item.fixed_in, item.version = version, ahead
        else:
            item.why = check.next_step or check.detail
        items.append(item)

    candidates = [i for i in items if not i.why]
    waiting = [i for i in items if i.package in floors]
    if not candidates and not waiting:
        return FixPlan("none", items=items, note="No fix could be planned.")

    report: list[str] = []
    if candidates:
        _step_past_vulnerable_fixes(project, candidates)
        _verify_candidates(project, executable, candidates, timeout, report)
    option = None
    if waiting:
        kept = [i for i in candidates if i.included]
        retry = [
            i for i in items if not i.included and i not in waiting and "requires-python" in i.why
        ]
        for item in retry:
            item.edits, item.also_upgrade = [], []
        option, floor_report = _plan_python_floor(
            project,
            executable,
            kept,
            waiting,
            floors,
            result,
            timeout,
            include_filtered,
            retry,
        )
        unblocked = [i for i in [*waiting, *retry] if i.package in option.unblocked]
        for item in unblocked:
            # The Python floor is what held it back, not the package a first attempt
            # named (crewAI, 2026-11-27: "blocked by litellm" for filelock, which a
            # higher requires-python lets in).
            item.blocked_by, item.needs_older = [], []
            if raise_python_floor:
                item.included = True
                item.python_floor = option.floor
            else:
                need = (
                    f"needs Python >={floors[item.package]}"
                    if item.package in floors
                    else ("does not fit with the project's current requires-python")
                )
                item.why = (
                    f"{need}: raising requires-python to >={option.floor} lets it install "
                    "(verified; --raise-python-floor adds that change to the plan)."
                )
        if raise_python_floor and unblocked:
            option.adopted = True
            report[:] = [floor_report]

    if waiting and not (option is not None and option.adopted):
        items += _partial_fixes(
            project, executable, items, floors, result, installed, timeout, include_filtered, report
        )
    if report and not raise_python_floor and any(i.included for i in items):
        _keep_top_copies(project, executable, items, timeout, report)
    if report and not raise_python_floor and any(i.included for i in items):
        _fork_instead(project, executable, items, result, timeout, include_filtered, report)
    if report and any(i.included for i in items):
        _guard_direct(project, executable, items, timeout, report)
    if report and any(i.included for i in items):
        _guard_wheels(project, executable, items, timeout, report)
    if option is None and report and any(i.included for i in items):
        split = _avoid_split(
            project, executable, [i for i in items if i.included], report[0], timeout
        )
        if split is not None:
            option, split_report = split
            if raise_python_floor:
                option.adopted = True
                report[:] = [split_report]
    tested = None
    if test_command and report and any(i.included for i in items):
        extra = option.edits if option is not None and option.adopted else []
        tested = _test_plan(
            project, executable, items, extra, test_command, test_timeout, timeout, report
        )
    if report:
        _count_carried(items, report[0])
    included = [i for i in items if i.included]
    edits = [e for i in included for e in i.edits]
    if option is not None and option.adopted:
        edits += option.edits
    diff = _diff(project, edits)
    if not included:
        status = "none"
    elif all(i.included for i in items):
        status = "verified"
    else:
        status = "partial"
    note = "Verified with uv's resolver only: run your tests, above all for a major version change."
    if tested is not None and tested.confirms:
        note = f"Verified with uv's resolver and your own command (`{tested.command}`)."
    if any(i.published for i in included):
        note += (
            " A cooldown exemption admits a release younger than your cooldown: check that "
            "it is the advisory's fix and comes from the project's usual publisher. Remove "
            "it once your cooldown admits the fix by itself: left in place, it holds the "
            "package on that release."
        )
    if option is not None and option.adopted:
        note += (
            f" The plan raises requires-python to >={option.floor}: users on older Python "
            "versions can no longer install the project."
        )
    plan = FixPlan(
        status,
        items=items,
        diff=diff,
        note=note,
        python_floor=option,
        include_filtered=include_filtered,
        tested=tested,
    )
    if included and report:
        plan.lock_changes = _uv_lock_changes(report[0], included)
    if included and not (option is not None and option.adopted):
        _note_newer_pythons(plan, project)
    return plan


def _release_pythons(packages: list[tuple[str, str]]) -> dict[str, str]:
    """Normalized name -> the lowest Python that release supports, from PyPI ("" if unknown)."""
    import urllib.request
    from concurrent.futures import ThreadPoolExecutor

    def one(item: tuple[str, str]) -> tuple[str, str]:
        name, version = item
        url = f"https://pypi.org/pypi/{_pep503(name)}/{version}/json"
        try:
            with urllib.request.urlopen(url, timeout=15) as response:
                spec = (json.load(response).get("info") or {}).get("requires_python") or ""
        except (OSError, ValueError):
            return _pep503(name), ""
        return _pep503(name), _old_floor(spec) if isinstance(spec, str) else ""

    if not packages:
        return {}
    with ThreadPoolExecutor(max_workers=8) as pool:
        return dict(pool.map(one, packages))


def _newest_requirements(
    blockers: list[str], package: str
) -> dict[str, tuple[str, list[str]] | None]:
    """Blocker -> its newest release on PyPI and what that release requires of ``package``.

    None for a blocker PyPI could not answer for (offline, a private index).
    """
    import urllib.request
    from concurrent.futures import ThreadPoolExecutor

    key = _pep503(package)

    def one(blocker: str) -> tuple[str, tuple[str, list[str]] | None]:
        url = f"https://pypi.org/pypi/{_pep503(blocker)}/json"
        try:
            with urllib.request.urlopen(url, timeout=15) as response:
                info = json.load(response).get("info") or {}
        except (OSError, ValueError):
            return blocker, None
        newest = info.get("version")
        if not isinstance(newest, str) or not newest:
            return blocker, None
        wanted = []
        for req in info.get("requires_dist") or []:
            match = _REQUIREMENT.match(_unparen(req)) if isinstance(req, str) else None
            if match and _pep503(match.group("name")) == key:
                wanted.append(req.split(";", 1)[0].strip())
        return blocker, (newest, wanted)

    if not blockers:
        return {}
    with ThreadPoolExecutor(max_workers=8) as pool:
        return dict(pool.map(one, blockers))


def _unparen(requirement: str) -> str:
    """``pillow (>=9.0)`` as ``pillow >=9.0``: older metadata wraps the clauses."""
    head, sep, marker = requirement.partition(";")
    return head.replace("(", " ").replace(")", " ") + sep + marker


def _caps(requirement: str, version: str) -> bool:
    """Whether a requirement keeps its package below the fixed ``version`` (markers ignored).

    Only an upper bound does: a floor above the fix (langgraph 1.2.24 requires
    langgraph-sdk>=0.4.6, past the 0.4.4 fix) still lets a fixed release in.
    """
    match = _REQUIREMENT.match(_unparen(requirement))
    if not match:
        return False
    for clause in (c.strip() for c in match.group("spec").split(",")):
        parsed = _CLAUSE.match(clause) if clause else None
        if parsed is None or parsed.group(1) in (">", ">=", "!="):
            continue
        op, bound = parsed.group(1), parsed.group(2)
        if not _satisfies(version, op, bound) and version_key(version) >= version_key(
            bound.removesuffix(".*")
        ):
            return True
    return False


def _explain_blockers(item: PlanItem, blockers: list[str], explain: str) -> None:
    """Say what holds ``item`` back; claim no release allows it only where that is checked.

    uv failing with the blockers loosened only says that no version of them
    fits with the rest of the project. camel (2026-11-27): uv named crawl4ai for
    pillow 13.0.0, and depquiet said no version of crawl4ai allowed it, yet
    crawl4ai 0.9.6 requires only pillow>=10.4: camel's own psutil<6 and its
    agentops<0.4 kept uv on crawl4ai 0.6.3. So the newest release's own
    requirements decide: a blocker is one nothing in the project can get past
    only when its newest release leaves the fix out.
    """
    newest = _newest_requirements(blockers, item.package)
    capped: dict[str, str] = {}  # blocker -> "semgrep 1.187.0 requires wcmatch~=8.3"
    releases: dict[str, str] = {}  # blocker -> its newest release
    allowing: list[str] = []  # "crawl4ai 0.9.6"
    for blocker in blockers:
        found = newest.get(blocker)
        if found is None:
            continue
        release, requirements = found
        caps = list(dict.fromkeys(r for r in requirements if _caps(r, item.version)))
        if caps:
            capped[blocker] = f"{blocker} {release} requires {', '.join(caps)}"
            releases[blocker] = release
        else:
            allowing.append(f"{blocker} {release}")
    if capped:
        item.blocked_by = list(capped)
        them = "it" if len(capped) == 1 else "them"
        # The capping requirement is the whole explanation: uv's own words, cut
        # to fit a line, only added noise after it (end-to-end review).
        item.why = (
            f"blocked by {', '.join(capped)}, and no release of {them} allows the fix: "
            f"the newest, {'; '.join(capped.values())}."
        )
        unused = _unused_caps(releases, item.package)
        if unused:
            item.unused_caps = unused
            item.why += " " + _unused_caps_line(unused, releases, item.package)
    elif len(allowing) < len(blockers):
        them = "it" if len(blockers) == 1 else "them"
        item.why = (
            f"blocked by {', '.join(blockers)}: uv found no version of {them} that fits with the "
            f"rest of the project, and PyPI could not say whether the newest release allows "
            f"{item.package} {item.version}. uv: {explain}"
        )
    else:
        item.why = (
            f"held back through {', '.join(blockers)}, though the newest release allows the fix "
            f"({', '.join(allowing)}): something else in the project keeps uv from moving to it. "
            f"uv: {explain}"
        )


def _unused_caps(releases: dict[str, str], package: str) -> list[str]:
    """The blockers whose capping release has no file that imports ``package`` (PyPI wheels)."""
    from concurrent.futures import ThreadPoolExecutor

    from depquiet.unusedcap import imports_package

    if not releases:
        return []
    names = list(releases)
    with ThreadPoolExecutor(max_workers=4) as pool:
        found = list(pool.map(lambda b: imports_package(b, releases[b], package), names))
    return [b for b, uses in zip(names, found, strict=True) if uses is False]


def _unused_caps_line(unused: list[str], releases: dict[str, str], package: str) -> str:
    """Where the fix belongs when the cap is not for the blocker's own code (cleanlab-tlm #137).

    Not "the cap guards nothing": pydrive2 1.21.3 caps pyOpenSSL without
    importing it, for oauth2client, which broke on pyOpenSSL 24.3 (pydrive2 #361).
    """
    wheels = ", ".join(f"{b} {releases[b]}" for b in unused)
    them = "its" if len(unused) == 1 else "their"
    return (
        f"No file in the {wheels} wheel imports {package}, so the cap is not there for "
        f"{them} own code: the fix belongs upstream, in loosening or dropping it. An override "
        f"in this project works too, but anything that installs without uv's overrides (pip, "
        f"for one) then finds a conflict."
    )


def _note_newer_pythons(plan: FixPlan, project: Path) -> None:
    """Record the included fixes Dependabot cannot open: they need a newer Python."""
    oldest = _project_floor(project)
    if not oldest:
        return
    found = _release_pythons([(i.package, i.version) for i in plan.included])
    needs = {
        i.package: found[_pep503(i.package)]
        for i in plan.included
        if found.get(_pep503(i.package))
        and version_key(found[_pep503(i.package)]) > version_key(oldest)
    }
    if not needs:
        return
    plan.needs_newer_python, plan.project_python = needs, oldest
    try:
        data = tomllib.loads((project / "pyproject.toml").read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError):
        return
    envs = ((data.get("tool") or {}).get("uv") or {}).get("environments")
    if isinstance(envs, str):
        envs = [envs]
    if isinstance(envs, list):
        plan.lock_environments = [e for e in envs if isinstance(e, str)]


def _final_versions(report: str) -> dict[str, list[str]]:
    """Package -> every version it ends at, from uv's Update/Add lines."""
    found: dict[str, list[str]] = {}
    for line in report.splitlines():
        match = re.match(r"^\s*(Update|Add)\s+([A-Za-z0-9][A-Za-z0-9._-]*)\s+(.*)$", line)
        if not match:
            continue
        tail = match.group(3).split("->")[-1]
        versions = re.findall(r"v([0-9][^\s,]*)", tail)
        if versions:
            found[_pep503(match.group(2))] = versions
    return found


def _count_carried(items: list[PlanItem], report: str) -> None:
    """A fix left out can still land: the verified lock may move its package past it.

    On a public uv SDK, ``jupyterlab==4.5.11`` did not resolve with the
    rest, while the same verified lock moved jupyterlab 4.5.7 → 4.6.6. The
    alert closes, so the plan counts it, at the version the lock reaches.
    """
    final = _final_versions(report)
    for item in items:
        if item.included:
            continue
        versions = final.get(_pep503(item.package), [])
        if versions and all(version_key(v) >= version_key(item.version) for v in versions):
            reached = max(versions, key=version_key)
            item.fixed_in = item.fixed_in or (item.version if reached != item.version else "")
            item.version = reached
            item.included, item.carried, item.why = True, True, ""


def _partial_fixes(
    project: Path,
    executable: str,
    items: list[PlanItem],
    floors: dict[str, str],
    result: ScanResult,
    installed: dict[str, str],
    timeout: int,
    include_filtered: bool,
    report: list[str],
) -> list[PlanItem]:
    """The newest fix that still installs on the project's Python, for fixes that need a newer one.

    Each advisory has its own fix. In a real run, soupsieve 2.8.3 had 8: 5
    fixed by releases that install on Python 3.10 (2.8.4 to 2.10), 3 only by
    releases that need 3.11.5. Keeping requires-python >=3.10, moving to 2.10
    still closes 5 of them; Dependabot reported only "cannot update". Each
    candidate is checked with uv together with the fixes already in the plan.
    """
    kept = [i for i in items if i.included]
    found: list[PlanItem] = []
    for blocked in items:
        if blocked.included or blocked.package not in floors:
            continue
        key = _pep503(blocked.package)
        fixes = [
            f.vuln.fix_version
            for f in result.results
            if _pep503(f.vuln.package) == key
            and f.vuln.fix_version
            and not f.vuln.fix_package
            and (include_filtered or f.verdict is not Verdict.FILTERED)
        ]
        now = installed.get(key, blocked.installed)
        options = sorted(
            {
                v
                for v in fixes
                if version_key(v) < version_key(blocked.fixed_in or blocked.version)
                and (not now or version_key(v) > version_key(now))
            },
            key=version_key,
            reverse=True,
        )
        # Only when an older release closes something: the bottom copy must count.
        forked = (
            _forked_fix(
                project, executable, kept, blocked, fixes, floors[blocked.package], now, timeout
            )
            if options
            else None
        )
        if forked is not None:
            item, lock_report = forked
            report[:] = lock_report
            kept.append(item)
            found.append(item)
            continue
        for version in options[:3]:
            trial = PlanItem(blocked.package, version, now)
            output: list[str] = []
            with tempfile.TemporaryDirectory(prefix="depquiet-partial-") as tmp:
                root = Path(tmp) / "project"
                shutil.copytree(project, root, ignore=_COPY_IGNORE, symlinks=True)
                _apply(root, [e for i in kept for e in i.edits])
                if _resolves(root, executable, [*kept, trial], timeout, output) is not None:
                    continue
            if _brings_new(blocked.package, now, [version], timeout):
                continue
            closes = sum(1 for v in fixes if version_key(v) <= version_key(version))
            trial.included = True
            trial.partial = (
                f"closes {closes} of {len(fixes)} alerts; the other "
                f"{len(fixes) - closes} need Python >={floors[blocked.package]}"
            )
            report[:] = output
            kept.append(trial)
            found.append(trial)
            break
    return found


def _advisories(package: str, versions: list[str], timeout: int) -> dict[str, list[set[str]]]:
    """Each version's advisories as alias sets, from pip-audit; empty when it cannot run.

    A partial fix moves the oldest Pythons to a release the scan never saw, and
    that release can carry advisories of its own. Real case (whisperX,
    2026-11-23): filelock 3.19.1 had 4 alerts; the 4.1.0 that uv kept for
    Python 3.10 has 17 others, all fixed only in 4.2.10.
    """
    executable = shutil.which("pip-audit")
    found: dict[str, list[set[str]]] = {}
    if executable is None:
        return found
    with tempfile.TemporaryDirectory(prefix="depquiet-advisories-") as tmp:
        for n, version in enumerate(dict.fromkeys(versions)):
            req = Path(tmp) / f"r{n}.txt"
            out = Path(tmp) / f"o{n}.json"
            req.write_text(f"{package}=={version}\n", encoding="utf-8")
            try:
                subprocess.run(
                    [
                        executable,
                        "-r",
                        str(req),
                        "--no-deps",
                        "--disable-pip",
                        "-f",
                        "json",
                        "--progress-spinner",
                        "off",
                        "-o",
                        str(out),
                    ],
                    capture_output=True,
                    text=True,
                    timeout=timeout,
                    check=False,
                )
                data = json.loads(out.read_text(encoding="utf-8"))
            except (OSError, ValueError, subprocess.TimeoutExpired):
                return {}
            vulns = [v for d in data.get("dependencies", []) for v in d.get("vulns", [])]
            found[version] = [{v["id"], *v.get("aliases", [])} for v in vulns]
    return found


def _brings_new(package: str, now: str, versions: list[str], timeout: int) -> bool:
    """Whether any of ``versions`` has an advisory that ``now`` does not."""
    if not now:
        return False
    known = _advisories(package, [now, *versions], timeout)
    if now not in known:
        return False
    seen = set().union(*known[now]) if known[now] else set()
    return any(not (ids & seen) for v in versions for ids in known.get(v, []))


def _forked_fix(
    project: Path,
    executable: str,
    kept: list[PlanItem],
    blocked: PlanItem,
    fixes: list[str],
    floor: str,
    now: str,
    timeout: int,
) -> tuple[PlanItem, list[str]] | None:
    """The full fix for newer Pythons and the best one for older, when uv forks the lock.

    ``uv lock --upgrade-package soupsieve`` (no version) lets uv lock the newest
    release on the Pythons that can install it and an older one below, without
    touching requires-python. Kept only when the fork reaches the full fix on
    top, moves the bottom copy forward, and moves nothing else back.
    """
    trial = PlanItem(blocked.package, blocked.version, now, forked_below="?")
    output: list[str] = []
    with tempfile.TemporaryDirectory(prefix="depquiet-forked-") as tmp:
        root = Path(tmp) / "project"
        shutil.copytree(project, root, ignore=_COPY_IGNORE, symlinks=True)
        _apply(root, [e for i in kept for e in i.edits])
        if _resolves(root, executable, [*kept, trial], timeout, output) is not None or not output:
            return None
    versions = sorted(_final_versions(output[0]).get(_pep503(blocked.package), []), key=version_key)
    if len(versions) < 2:
        return None
    low, high = versions[0], versions[-1]
    full = blocked.fixed_in or blocked.version
    if version_key(high) < version_key(full) or (now and version_key(low) <= version_key(now)):
        return None
    if any(c.downgrade for c in _uv_lock_changes(output[0], [*kept, trial])):
        return None
    closes = sum(1 for v in fixes if version_key(v) <= version_key(low))
    if not closes or _brings_new(blocked.package, now, [low, high], timeout):
        return None
    trial.version, trial.forked_below, trial.included = high, low, True
    trial.partial = (
        f"Python >={floor} gets {high}, which closes all {len(fixes)} alerts; older "
        f"Pythons keep {low}, which closes {closes}"
    )
    return trial, output


def _copy_floor(project: Path, package: str, version: str) -> str:
    """The lowest Python a locked copy is for, read from its resolution markers ("3.11.5")."""
    try:
        lock = tomllib.loads((project / "uv.lock").read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError):
        return ""
    key = _pep503(package)
    bounds: list[str] = []
    for p in lock.get("package", []):
        if not isinstance(p, dict) or _pep503(str(p.get("name", ""))) != key:
            continue
        if str(p.get("version", "")) != version:
            continue
        for marker in p.get("resolution-markers", []):
            found = re.findall(r"python_full_version\s*(>=|==)\s*'([0-9.]+)(\.\*)?'", str(marker))
            lows = [v for op, v, _ in found if op == ">=" or op == "=="]
            if not lows:
                return ""  # a marker with no lower bound: the copy is for every Python
            bounds.append(max(lows, key=version_key))
    return min(bounds, key=version_key) if bounds else ""


def _keep_top_copies(
    project: Path, executable: str, items: list[PlanItem], timeout: int, report: list[str]
) -> None:
    """Leave out a pinned fix that would move back a copy the lock already has fixed.

    Real case (prefect, 2026-11-25): the lock already holds soupsieve 4.1.3 for
    Python 3.11.5+ and 2.10 below. The alerts on the 2.10 copy made the plan pin
    ``soupsieve==4.0.0``, which took the newer Pythons from 4.1.3 back to 4.0 and
    gave the older ones beautifulsoup4 4.6.3 (2018). Only a higher
    requires-python fixes the 2.10 copy.
    """
    top = _locked_versions(project, highest=True)
    low = _locked_versions(project)
    dropped = False
    for item in items:
        key = _pep503(item.package)
        if (
            not item.included
            or item.carried
            or item.forked_below
            or key not in top
            or version_key(top[key]) <= version_key(item.version)
        ):
            continue
        item.included = False
        floor = _copy_floor(project, item.package, top[key])
        raise_to = f" to >={floor}" if floor else ""
        item.why = (
            f"already locked at {top[key]} for the Pythons that can install it; the "
            f"{low.get(key, item.installed)} copy is for older Pythons, and pinning {item.version} "
            f"would move the newer copy back. Only raising requires-python{raise_to} fixes the "
            "older copy."
        )
        dropped = True
    if not dropped:
        return
    kept = [i for i in items if i.included]
    if not kept:
        report.clear()
        return
    output: list[str] = []
    with tempfile.TemporaryDirectory(prefix="depquiet-keep-") as tmp:
        root = Path(tmp) / "project"
        shutil.copytree(project, root, ignore=_COPY_IGNORE, symlinks=True)
        _apply(root, [e for i in kept for e in i.edits])
        if _resolves(root, executable, kept, timeout, output) is None and output:
            report[:] = output


def _fork_instead(
    project: Path,
    executable: str,
    items: list[PlanItem],
    result: ScanResult,
    timeout: int,
    include_filtered: bool,
    report: list[str],
) -> None:
    """Ask for a fix by name when pinning it moves another package back.

    Real case (FinanceDatabase, 2026-11-22, requires-python >=3.11): with
    ``soupsieve==4.0.0`` uv gave Python 3.11.0-3.11.4 yfinance 0.1.96 (2022)
    so that every Python got soupsieve 4. ``--upgrade-package soupsieve``
    kept yfinance 1.4.1 and gave those Pythons soupsieve 2.10 instead: the
    change the maintainer merged. The item becomes a forked fix when that
    leaves nothing moved back.
    """
    included = [i for i in items if i.included]
    if not any(c.downgrade for c in _uv_lock_changes(report[0], included)):
        return
    for item in included:
        if item.carried or item.forked_below or item.partial:
            continue
        item.forked_below = "?"
        output: list[str] = []
        with tempfile.TemporaryDirectory(prefix="depquiet-fork-") as tmp:
            root = Path(tmp) / "project"
            shutil.copytree(project, root, ignore=_COPY_IGNORE, symlinks=True)
            _apply(root, [e for i in included for e in i.edits])
            failure = _resolves(root, executable, included, timeout, output)
        item.forked_below = ""
        if failure is not None or not output:
            continue
        versions = sorted(
            _final_versions(output[0]).get(_pep503(item.package), []), key=version_key
        )
        if len(versions) < 2:
            continue
        low, high = versions[0], versions[-1]
        full = item.fixed_in or item.version
        if version_key(high) < version_key(full) or (
            item.installed and version_key(low) <= version_key(item.installed)
        ):
            continue
        if any(c.downgrade for c in _uv_lock_changes(output[0], included)):
            continue
        if _brings_new(item.package, item.installed, [low, high], timeout):
            continue
        key = _pep503(item.package)
        fixes = [
            f.vuln.fix_version
            for f in result.results
            if _pep503(f.vuln.package) == key
            and f.vuln.fix_version
            and not f.vuln.fix_package
            and (include_filtered or f.verdict is not Verdict.FILTERED)
        ]
        closes = sum(1 for v in fixes if version_key(v) <= version_key(low))
        item.version, item.forked_below = high, low
        item.partial = (
            f"newer Pythons get {high}, which closes all {len(fixes)} alerts; older Pythons "
            f"keep {low}, which closes {closes}, so nothing else moves back"
        )
        report[:] = output
        return


def _direct_names(project: Path) -> set[str]:
    """The packages the project itself depends on: dependencies, extras, groups."""
    names: set[str] = set()
    for path in _member_pyprojects(project):
        try:
            data = tomllib.loads(path.read_text(encoding="utf-8"))
        except (OSError, tomllib.TOMLDecodeError):
            continue
        project_table = data.get("project") or {}
        found: list[Any] = list(project_table.get("dependencies") or [])
        for reqs in (project_table.get("optional-dependencies") or {}).values():
            found += reqs or []
        for reqs in (data.get("dependency-groups") or {}).values():
            found += reqs or []
        found += ((data.get("tool") or {}).get("uv") or {}).get("dev-dependencies") or []
        for req in found:
            match = _REQUIREMENT.match(req) if isinstance(req, str) else None
            if match:
                names.add(_pep503(match.group("name")))
    return names


def _direct_moved_back(report: str, included: list[PlanItem], direct: set[str]) -> list[LockChange]:
    """Direct dependencies whose newest locked copy ends older than before.

    A lock forked by Python version that gives only the older Pythons an older
    copy (warp: beautifulsoup4 4.15.0 → 4.6.3, 4.15.0) is not one: the newest
    copy stays, and the Python floor section already offers the floor that
    avoids the split.
    """

    def newest(versions: str) -> tuple[Any, ...]:
        return max((version_key(v.strip()) for v in versions.split(",") if v.strip()), default=())

    return [
        c
        for c in _uv_lock_changes(report, included)
        if c.old and c.new and _pep503(c.package) in direct and newest(c.new) < newest(c.old)
    ]


def _guard_direct(
    project: Path, executable: str, items: list[PlanItem], timeout: int, report: list[str]
) -> None:
    """Leave out a fix that only fits by moving one of the project's own dependencies back.

    Real case (depquiet-floor-test demo, 2026-11-27): fixing mcp moved semgrep,
    which the project depends on directly, from 1.187.0 back to 1.136.0, and 16
    other packages with it. The plan said so with a warning, but a security fix
    should not quietly cost a direct dependency 51 releases: the plan keeps the
    other fixes and reports this one as held back, with the version that allows it.
    """
    included = [i for i in items if i.included]
    direct = _direct_names(project)
    if not direct or not _direct_moved_back(report[0], included, direct):
        return
    kept: list[PlanItem] = []
    last: list[str] = []
    with tempfile.TemporaryDirectory(prefix="depquiet-direct-") as tmp:
        root = Path(tmp) / "project"
        shutil.copytree(project, root, ignore=_COPY_IGNORE, symlinks=True)
        for item in included:
            _apply(root, item.edits)
            trial: list[str] = []
            reason = _resolves(root, executable, [*kept, item], timeout, trial)
            moved = (
                _direct_moved_back(trial[0], [*kept, item], direct)
                if reason is None and trial
                else []
            )
            if reason is None and not moved:
                kept.append(item)
                last = trial
                continue
            _revert(root, item.edits)
            item.included = False
            if moved:
                item.needs_older = [f"{c.package} {c.old} → {c.new}" for c in moved]
                item.blocked_by = [c.package for c in moved]
                item.why = (
                    "fits only by moving "
                    + ", ".join(f"{c.package} back from {c.old} to {c.new}" for c in moved)
                    + ", which the project depends on directly: left out. Move it back "
                    "yourself if you accept that."
                )
            else:
                item.why = f"does not resolve together with the rest: {reason}"
    if kept and last:
        report[:] = last
    elif not kept:
        report.clear()


# The platforms most projects install on. A fix that loses a wheel for one of
# these is left out; losing one elsewhere (Windows 32-bit, ppc64le) is not.
MAIN_PLATFORMS = (
    "Linux x86_64",
    "Linux ARM64",
    "macOS Intel",
    "macOS Apple silicon",
    "Windows x64",
)
_PLATFORM_ORDER = {name: n for n, name in enumerate(MAIN_PLATFORMS)}


def wheel_platforms(filename: str) -> set[str] | None:
    """Where a wheel installs, by its platform tag; None for a pure-Python wheel."""
    stem = filename.rsplit("/", 1)[-1].removesuffix(".whl")
    tags = stem.split("-")[-1].split(".")
    if "any" in tags:
        return None
    found: set[str] = set()
    for tag in tags:
        mac = re.match(r"macosx_\d+_\d+_(.+)$", tag)
        linux = re.match(r"(manylinux_\d+_\d+|musllinux_\d+_\d+|manylinux\d+|linux)_(.+)$", tag)
        if mac:
            if mac.group(1) in ("x86_64", "intel", "universal", "universal2", "fat64", "fat3"):
                found.add("macOS Intel")
            if mac.group(1) in ("arm64", "universal2"):
                found.add("macOS Apple silicon")
        elif linux:
            arch = linux.group(2)
            name = {"x86_64": "x86_64", "aarch64": "ARM64"}.get(arch, arch)
            found.add(
                f"musl Linux {arch}" if linux.group(1).startswith("musl") else f"Linux {name}"
            )
        elif tag == "win_amd64":
            found.add("Windows x64")
        elif tag == "win32":
            found.add("Windows 32-bit")
        elif tag.startswith("win_"):
            found.add(f"Windows {tag[4:]}")
    return found


def _lock_platforms(text: str) -> dict[tuple[str, str], tuple[set[str] | None, bool]]:
    """(name, version) -> (platforms its wheels cover, None if one is pure; has an sdist)."""
    try:
        lock = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return {}
    found: dict[tuple[str, str], tuple[set[str] | None, bool]] = {}
    for p in lock.get("package", []):
        if not isinstance(p, dict) or "name" not in p:
            continue
        covered: set[str] = set()
        pure = False
        for wheel in p.get("wheels") or []:
            url = (wheel.get("url") or wheel.get("path") or "") if isinstance(wheel, dict) else ""
            where = wheel_platforms(str(url)) if url else set()
            if where is None:
                pure = True
                break
            covered |= where
        key = (_pep503(p["name"]), str(p.get("version", "")))
        found[key] = (None if pure else covered, "sdist" in p)
    return found


def _lost_platforms(
    old: dict[tuple[str, str], tuple[set[str] | None, bool]],
    new: dict[tuple[str, str], tuple[set[str] | None, bool]],
    item: PlanItem,
) -> tuple[list[str], bool]:
    """Main platforms the installed release has a wheel for and the fix has none for."""
    name = _pep503(item.package)
    before, after = old.get((name, item.installed)), new.get((name, item.version))
    if before is None or after is None or before[0] is None or after[0] is None:
        return [], False
    lost = sorted(set(MAIN_PLATFORMS) & (before[0] - after[0]), key=_PLATFORM_ORDER.__getitem__)
    return lost, after[1]


def _guard_wheels(
    project: Path, executable: str, items: list[PlanItem], timeout: int, report: list[str]
) -> None:
    """Leave out a fix whose release drops a wheel for a platform the locked one installs on.

    Real case (usestrix/strix, 2026-11-28): the plan widened ``cryptography<49``
    to take 50.0.0. uv resolved it, but 50.0.0 ships arm64-only macOS wheels where
    48.0.1 had universal2 ones, so the Intel macOS build would compile it from
    source. The cap's own comment in pyproject.toml said so. A resolver checks
    versions, not wheels: the plan compares the wheels in the two locks.
    """
    included = [i for i in items if i.included]
    try:
        before = _lock_platforms((project / "uv.lock").read_text(encoding="utf-8"))
    except OSError:
        return

    def on_main_platforms(item: PlanItem) -> bool:
        covered = before.get((_pep503(item.package), item.installed), (None, False))[0]
        return bool(covered and set(MAIN_PLATFORMS) & covered)

    if not any(
        on_main_platforms(i) for i in included
    ):  # pure-Python fixes only: no wheel to lose, no extra lock to run
        return
    with tempfile.TemporaryDirectory(prefix="depquiet-wheels-") as tmp:
        root = Path(tmp) / "project"
        shutil.copytree(project, root, ignore=_COPY_IGNORE, symlinks=True)
        _apply(root, [e for i in included for e in i.edits])
        specs: list[str] = []
        for item in included:
            specs += [_spec(item), *(n for n in item.also_upgrade if n not in specs)]
        # Written, not --dry-run: the wheels are only in the lock uv writes (on this copy).
        answer = _write_lock(root, executable, specs, timeout)
        if isinstance(answer, str) or answer[0] != 0:
            return
        try:
            after = _lock_platforms((root / "uv.lock").read_text(encoding="utf-8"))
        except OSError:
            return
        dropped = []
        for item in included:
            lost, sdist = _lost_platforms(before, after, item)
            if not lost:
                continue
            where = " or ".join([", ".join(lost[:-1]), lost[-1]] if len(lost) > 1 else lost)
            then = "means building it from source" if sdist else "is not possible"
            item.included = False
            item.no_wheel_for = lost
            item.why = (
                f"{item.package} {item.version} has no wheel for {where}, which "
                f"{item.installed} has: installing it there {then}. Left out; add it yourself if "
                "the project does not install there."
            )
            dropped.append(item)
        if not dropped:
            return
        kept = [i for i in included if i.included]
        shutil.rmtree(root)
        shutil.copytree(project, root, ignore=_COPY_IGNORE, symlinks=True)
        _apply(root, [e for i in kept for e in i.edits])
        trial: list[str] = []
        if kept and _resolves(root, executable, kept, timeout, trial) is None:
            report[:] = trial
            return
    # Without the dropped fixes the rest no longer resolve as one set: keep what does.
    if kept:
        for item in kept:
            item.included = False
        _verify_candidates(project, executable, kept, timeout, report)
    else:
        report.clear()


def _run_tests(root: Path, executable: str, command: str, timeout: int) -> plantest.Run:
    """``uv sync --frozen`` on the copy, then the project's command in its environment.

    A sync that fails counts as a failing run: a fix that cannot be installed
    breaks the project as surely as a failing test.
    """
    venv = root / ".venv"
    env = dict(os.environ)
    env.pop("PYTHONHOME", None)
    env["VIRTUAL_ENV"] = str(venv)
    env["UV_PROJECT_ENVIRONMENT"] = str(venv)
    scripts = venv / ("Scripts" if os.name == "nt" else "bin")
    env["PATH"] = f"{scripts}{os.pathsep}{env.get('PATH', '')}"
    started = time.monotonic()
    try:
        sync = subprocess.run(
            [executable, "sync", "--frozen"],
            cwd=root,
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        if sync.returncode != 0:
            return plantest.Run(
                False, f"uv sync --frozen failed:\n{sync.stderr}", time.monotonic() - started
            )
        done = subprocess.run(
            command,
            shell=True,
            cwd=root,
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return plantest.Run(False, f"timed out after {timeout}s", time.monotonic() - started)
    except OSError as exc:
        return plantest.Run(False, f"could not run it: {exc}", time.monotonic() - started)
    return plantest.Run(
        done.returncode == 0, f"{done.stdout}{done.stderr}", time.monotonic() - started
    )


def _last_line(output: str) -> str:
    """The line that says what broke: mypy's first error, pytest's first FAILED, else the last."""
    lines = [line.strip() for line in output.strip().splitlines() if line.strip()]
    for pattern in (r": error: ", r"^FAILED ", r"^E\s"):
        found = next((line for line in lines if re.search(pattern, line)), None)
        if found:
            return clip(found, 110)
    return clip(lines[-1], 110) if lines else "no output"


def _newest_allowed(
    root: Path,
    project: Path,
    touched: set[str],
    executable: str,
    kept: list[PlanItem],
    item: PlanItem,
    extra_edits: list[PlanEdit],
    timeout: int,
) -> str | None:
    """The newest release of ``item`` the requirements allow next to ``kept``, if newer.

    Real case (depquiet-green-pr-demo, 2026-11-28): urwid 4.0.7, the advisory's
    fix, broke mypy; 4.1.x and later, which the project's ``urwid<5`` allows,
    pass it. A release that carries advisories of its own is not offered.
    """
    for rel in touched:
        if (project / rel).is_file():
            shutil.copyfile(project / rel, root / rel)
    _apply(root, [e for i in [*kept, item] for e in i.edits] + extra_edits)
    specs: list[str] = []
    for other in kept:
        specs += [_spec(other), *(n for n in other.also_upgrade if n not in specs)]
    specs += [item.package, *(n for n in item.also_upgrade if n not in specs)]
    answer = _write_lock(root, executable, specs, timeout)
    if isinstance(answer, str) or answer[0] != 0:
        return None
    newer = _locked_versions(root, highest=True).get(_pep503(item.package))
    if not newer or version_key(newer) <= version_key(item.version):
        return None
    advisories = _release_advisories([(item.package, newer)])
    if _next_fix(newer, advisories.get((item.package, newer), [])) or any(
        not a.get("withdrawn") for a in advisories.get((item.package, newer), [])
    ):
        return None
    return newer


def _test_plan(
    project: Path,
    executable: str,
    items: list[PlanItem],
    extra_edits: list[PlanEdit],
    command: str,
    test_timeout: int,
    lock_timeout: int,
    report: list[str],
) -> PlanTest:
    """Run ``command`` without the plan, with it, and leave out a fix that breaks it.

    Each run starts from the project's own files: the ones the plan edits and
    uv.lock are copied back, the subset's edits applied, the lock written for
    it, the environment synced. The fixes are tried in the plan's order, so
    every prefix is a set the plan already locked.
    """
    included = [i for i in items if i.included]
    touched = (
        {"uv.lock"} | {e.file for i in included for e in i.edits} | {e.file for e in extra_edits}
    )
    with tempfile.TemporaryDirectory(prefix="depquiet-test-") as tmp:
        root = Path(tmp) / "project"
        shutil.copytree(project, root, ignore=_COPY_IGNORE, symlinks=True)

        def run(subset: list[PlanItem]) -> plantest.Run | None:
            for rel in touched:
                source = project / rel
                if source.is_file():
                    shutil.copyfile(source, root / rel)
            if subset:
                _apply(root, [e for i in subset for e in i.edits] + extra_edits)
                specs: list[str] = []
                for item in subset:
                    specs += [_spec(item), *(n for n in item.also_upgrade if n not in specs)]
                answer = _write_lock(root, executable, specs, lock_timeout)
                if isinstance(answer, str) or answer[0] != 0:
                    return None
            return _run_tests(root, executable, command, test_timeout)

        outcome = plantest.bisect_fixes(included, run)
        moved: list[tuple[PlanItem, str]] = []
        tried: dict[int, str] = {}  # a newer release that broke the command too
        extra_runs = 0
        if outcome.result == "excluded":
            kept = list(outcome.kept)
            for item, _failed in outcome.breaking:
                newer = _newest_allowed(
                    root, project, touched, executable, kept, item, extra_edits, lock_timeout
                )
                if newer is None:
                    continue
                candidate = PlanItem(
                    item.package,
                    newer,
                    item.installed,
                    edits=item.edits,
                    also_upgrade=item.also_upgrade,
                )
                # One more run of the command: the lock that found the release is
                # not a run, and the summary counts runs of the command only.
                extra_runs += 1
                again = run([*kept, candidate])
                if again is not None and again.passed:
                    moved.append((item, newer))
                    kept.append(candidate)
                else:
                    tried[id(item)] = newer
    tested = PlanTest(
        command,
        outcome.result,
        runs=outcome.runs + extra_runs,
        seconds=outcome.seconds,
        breaking=[
            f"{i.package} {i.version}"
            for i, _ in outcome.breaking
            if id(i) not in {id(m) for m, _ in moved}
        ],
        moved=[f"{i.package} {i.version} → {newer}" for i, newer in moved],
        detail=outcome.detail,
    )
    if moved and not tested.breaking:
        tested.result = "passed"
    if outcome.result == "failed-before" and outcome.before is not None:
        tested.output = outcome.before.tail()
    elif outcome.result in ("flaky", "unresolved") and outcome.last_failure is not None:
        tested.output = outcome.last_failure.tail()
    if outcome.result != "excluded":
        return tested
    stepped = {id(i): newer for i, newer in moved}
    for item, failed in outcome.breaking:
        if id(item) in stepped:
            item.tested_from, item.version = item.version, stepped[id(item)]
            item.test_failure = failed.tail()
            continue
        item.included = False
        item.test_failure = failed.tail()
        newer = tried.get(id(item))
        too = (
            f" {newer}, the newest release your requirements allow, fails it too." if newer else ""
        )
        item.why = (
            f"{item.package} {item.version} breaks your own command: `{command}` fails with it "
            f"({_last_line(failed.output)}).{too} Left out; the other fixes pass it."
        )
    kept = [i for i in included if i.included]
    if not kept:
        report.clear()
        return tested
    with tempfile.TemporaryDirectory(prefix="depquiet-test-") as tmp:
        root = Path(tmp) / "project"
        shutil.copytree(project, root, ignore=_COPY_IGNORE, symlinks=True)
        _apply(root, [e for i in kept for e in i.edits] + extra_edits)
        trial: list[str] = []
        if _resolves(root, executable, kept, lock_timeout, trial) is None:
            report[:] = trial
    return tested


def _verify_candidates(
    project: Path, executable: str, candidates: list[PlanItem], timeout: int, report: list[str]
) -> None:
    """Mark the largest set of candidates that resolves together as included."""
    with tempfile.TemporaryDirectory(prefix="depquiet-fixplan-") as tmp:
        root = Path(tmp) / "project"
        shutil.copytree(project, root, ignore=_COPY_IGNORE, symlinks=True)
        everything = [e for i in candidates for e in i.edits]
        _apply(root, everything)
        failure = _resolves(root, executable, candidates, timeout, report)
        if failure is None:
            for item in candidates:
                item.included = True
        else:
            # Keep each fix that still resolves with the ones already kept.
            shutil.rmtree(root)
            shutil.copytree(project, root, ignore=_COPY_IGNORE, symlinks=True)
            kept: list[PlanItem] = []
            for item in candidates:
                _apply(root, item.edits)
                reason = _resolves(root, executable, [*kept, item], timeout, report)
                if reason is not None and item.stepped_from:
                    # The later release does not fit: the advisory's own fix still might.
                    _revert(root, item.edits)
                    _step_back(project, item)
                    _apply(root, item.edits)
                    reason = _resolves(root, executable, [*kept, item], timeout, report)
                if reason is None:
                    item.included = True
                    kept.append(item)
                else:
                    _revert(root, item.edits)
                    item.why = f"does not resolve together with the rest: {reason}"


def _release_advisories(
    packages: list[tuple[str, str]],
) -> dict[tuple[str, str], list[dict[str, Any]]]:
    """(name, version) -> that release's advisories on PyPI; a pair is missing if PyPI can't say."""
    import urllib.request
    from concurrent.futures import ThreadPoolExecutor

    def one(item: tuple[str, str]) -> tuple[tuple[str, str], list[dict[str, Any]] | None]:
        name, version = item
        url = f"https://pypi.org/pypi/{_pep503(name)}/{version}/json"
        try:
            with urllib.request.urlopen(url, timeout=15) as response:
                found = json.load(response).get("vulnerabilities")
        except (OSError, ValueError):
            return item, None
        return item, [v for v in found if isinstance(v, dict)] if isinstance(found, list) else None

    if not packages:
        return {}
    with ThreadPoolExecutor(max_workers=8) as pool:
        return {key: vulns for key, vulns in pool.map(one, packages) if vulns is not None}


def _next_fix(version: str, advisories: list[dict[str, Any]]) -> str:
    """The release that fixes every advisory ``version`` carries that has a fix; "" if none."""
    target = ""
    for advisory in advisories:
        if advisory.get("withdrawn"):
            continue
        later = [
            f
            for f in advisory.get("fixed_in") or []
            if isinstance(f, str) and version_key(f) > version_key(version)
        ]
        if later:
            first = min(later, key=version_key)
            if not target or version_key(first) > version_key(target):
                target = first
    return target


def _step_past_vulnerable_fixes(project: Path, candidates: list[PlanItem], steps: int = 3) -> None:
    """Move each fix past advisories that the fixed release itself carries.

    An advisory names the first release that fixes it, and that release can
    carry advisories published later. LightRAG (2026-11-27): the plan moved
    virtualenv to 21.14.10 and langgraph-sdk to 0.4.4, which a scan of the new
    lock flagged again (PYSEC-2026-4402, fixed in 21.14.13; CVE-2026-118667,
    fixed in 0.4.6). PyPI lists each release's advisories, so the plan asks
    before proposing a version, and verifies the later one with the rest.
    """
    pending = [i for i in candidates if not (i.carried or i.partial or i.forked_below)]
    for _ in range(steps):
        found = _release_advisories([(i.package, i.version) for i in pending])
        moved = []
        for item in pending:
            target = _next_fix(item.version, found.get((item.package, item.version), []))
            if not target:
                continue
            edits = _edits_for(project, item.package, target) if item.edits else []
            if item.edits and not edits:
                continue
            item.stepped_from = item.stepped_from or item.version
            item.version, item.edits = target, edits or item.edits
            moved.append(item)
        if not moved:
            return
        pending = moved


def _step_back(project: Path, item: PlanItem) -> None:
    """Back to the advisory's own fix, when the later release does not resolve."""
    item.version, item.stepped_from = item.stepped_from, ""
    if item.edits:
        item.edits = _edits_for(project, item.package, item.version)


# A lock forked by Python version lists each locked version: ``Update x v1.0, v2.0 -> v2.0``.
_LOCK_LINE = re.compile(
    r"^\s*(Update|Add|Remove)\s+([A-Za-z0-9][A-Za-z0-9._-]*)\s+(v[^\s,]+(?:,\s*v[^\s,]+)*)"
    r"(?:\s+->\s+(v[^\s,]+(?:,\s*v[^\s,]+)*))?",
    re.M,
)


def _uv_lock_changes(report: str, included: list[PlanItem]) -> list[LockChange]:
    """What the verified plan moves in uv.lock besides its fixes, from uv's own report."""
    planned = {_pep503(i.package) for i in included}
    planned |= {_pep503(s.split("==")[0]) for i in included for s in i.also_upgrade}
    changes: list[LockChange] = []
    for verb, name, versions, second in _LOCK_LINE.findall(report):
        if _pep503(name) in planned:
            continue
        first = ", ".join(v.strip()[1:] for v in versions.split(","))
        if verb == "Update":
            last = ", ".join(v.strip()[1:] for v in second.split(",") if v.strip())
            changes.append(LockChange(name, first, last))
        elif verb == "Add":
            changes.append(LockChange(name, "", first))
        else:
            changes.append(LockChange(name, first, ""))
    return sorted(changes, key=lambda c: c.order)


def _revert(root: Path, edits: list[PlanEdit]) -> None:
    _apply(root, [PlanEdit(e.file, e.package, e.new, e.old) for e in edits])


def _diff(project: Path, edits: list[PlanEdit]) -> str:
    by_file: dict[str, list[PlanEdit]] = {}
    for edit in edits:
        by_file.setdefault(edit.file, []).append(edit)
    chunks: list[str] = []
    for rel, file_edits in sorted(by_file.items()):
        before = (project / rel).read_text(encoding="utf-8")
        after = before
        for edit in file_edits:
            after = _edit_text(after, edit)
        chunks.extend(
            difflib.unified_diff(
                before.splitlines(keepends=True),
                after.splitlines(keepends=True),
                fromfile=f"a/{rel}",
                tofile=f"b/{rel}",
            )
        )
    return "".join(chunks)


def apply_fix_plan(plan: FixPlan, project: Path, *, timeout: int = 900) -> str:
    """Apply a verified plan to the project itself: edit the files, then relock.

    Returns "" on success, or what went wrong. On any failure every file is
    put back exactly as it was, the lock file included, so a failed apply never
    leaves the project half-changed.
    """
    tool = plan.tool
    if tool == "npm":
        from depquiet.npmplan import apply_npm_plan

        return apply_npm_plan(plan, project, timeout=timeout)
    lockfile = lockfile_name(tool)
    executable = shutil.which(tool)
    if executable is None:
        return f"{tool} is not on PATH."
    if not plan.included:
        return "the plan has no fix to apply."
    seen = unique_edits(plan.edits)
    touched = sorted({e.file for e in seen} | {lockfile})
    before = {name: (project / name).read_bytes() for name in touched if (project / name).is_file()}

    def restore() -> None:
        for name, data in before.items():
            (project / name).write_bytes(data)

    env = dict(os.environ)
    if tool == "poetry":
        # Only the lock file changes: never create or touch a virtualenv.
        env.update(POETRY_VIRTUALENVS_CREATE="false", NO_COLOR="1")
        cmd = [executable, *plan.command.split()[1:], "--no-interaction", "--no-ansi"]
    else:
        cmd = [executable, "lock", *plan.command.split()[2:]]
    try:
        _apply(project, seen)
        r = subprocess.run(
            cmd,
            cwd=project,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            env=env,
        )
    except subprocess.TimeoutExpired:
        restore()
        return f"{tool} timed out after {timeout} s; nothing was changed."
    except OSError as e:
        restore()
        return f"could not apply the plan ({e}); nothing was changed."
    if r.returncode != 0:
        restore()
        tail = " ".join((r.stderr or r.stdout).split())[-300:]
        return f"{tool} lock failed, nothing was changed: {tail}"
    return ""


def _how(item: PlanItem) -> str:
    text = _how_change(item)
    if item.stepped_from:
        text += (
            f"; {item.stepped_from}, the advisory's fix, has advisories of its own, "
            f"fixed in {item.version}"
        )
    if item.tested_from:
        text += (
            f"; {item.tested_from}, the advisory's fix, breaks your command; {item.version}, "
            "the newest release your requirements allow, passes it"
        )
    return f"{text}; it leaves {item.leaves}" if item.leaves else text


def _how_change(item: PlanItem) -> str:
    own = [e for e in item.edits if _pep503(e.package) == _pep503(item.package)]
    if item.carried:
        return "moves past the fix with the rest of the plan"
    if item.forked_below:
        return f"`requires-python` unchanged; uv locks one release per Python range: {item.partial}"
    if item.partial:
        return f"the newest fix the current Python range allows: {item.partial}"
    if item.python_floor:
        return f"raises `requires-python` to `>={item.python_floor}`, which the fix needs"
    if item.published:
        text = (
            "exempted from the `exclude-newer` cooldown, only up to this release "
            f"(published {item.published[:10]})"
        )
        return text + (f"; remove the entry after {item.expires}" if item.expires else "")
    if item.also_upgrade:
        moved = ", ".join(f"`{s.replace('==', '` → ')}" for s in item.also_upgrade)
        return f"also moves {moved}, which held it back"
    overrides = [e.scope for e in item.edits if e.kind == "override"]
    if overrides:
        return f"`overrides` scoped to {', '.join(f'`{o}`' for o in overrides)}, which pins it"
    if own:
        return "widens the project's own requirement"
    return "lockfile upgrade"


def _id_list(ids: list[str], shown: int = 6) -> str:
    """Up to ``shown`` advisory ids, then how many more: a table row never undercounts."""
    if not ids:
        return "-"
    return first_items(ids, shown)


def fix_plan_markdown(plan: FixPlan, result: ScanResult, version: str = "") -> str:
    """The plan as a pull request description."""

    def cell(text: str) -> str:
        return " ".join(str(text).split()).replace("|", "\\|")

    advisories: dict[str, list[str]] = {}
    fixed_by: dict[str, str] = {}  # advisory -> its fix version, for partial fixes
    for r in result.results:
        if plan.include_filtered or r.verdict is not Verdict.FILTERED:
            known = advisories.setdefault(_pep503(r.vuln.package), [])
            if r.vuln.cve not in known:
                known.append(r.vuln.cve)
            fixed_by[r.vuln.cve] = r.vuln.fix_version or ""
    n = len(plan.included)
    resolver = resolver_name(plan.tool)
    files = {
        "poetry": "`pyproject.toml` requirements and `poetry.lock`",
        "npm": "`package.json` (requirements and `overrides`) and `package-lock.json`",
    }.get(plan.tool, "`pyproject.toml`/`uv.toml` requirements and `uv.lock`")
    if plan.python_floor is not None and plan.python_floor.adopted:
        requirements = any(e.kind != "python" for i in plan.included for e in i.edits)
        files = (
            "`pyproject.toml` requirements and `requires-python`, and `uv.lock`"
            if requirements
            else "`requires-python` in `pyproject.toml`, and `uv.lock`"
        )
    confirmed = "this fix installs" if n == 1 else f"these {n} fixes install together"
    lines = [
        "## Security fixes verified by depquiet",
        "",
        f"{resolver} resolver confirmed that {confirmed}. This pull request changes only {files}.",
        "",
    ]
    if plan.tested is not None:
        lines += [f"🧪 {plan.tested.summary()}", ""]
    lines += [
        "| Package | From | To | Advisories | How |",
        "|---|---|---|---|---|",
    ]
    for item in plan.included:
        known = advisories.get(_pep503(item.package), [])
        if item.partial:  # only the advisories this release closes
            known = [
                a
                for a in known
                if fixed_by.get(a) and version_key(fixed_by[a]) <= version_key(item.version)
            ]
        ids = _id_list(known)
        major = " **(major version change)**" if item.major_jump else ""
        lines.append(
            f"| `{cell(item.package)}` | {cell(item.installed or '?')} "
            f"| {cell(item.version)}{major} | {cell(ids)} | {cell(_how(item))} |"
        )
    if plan.dependabot_note():
        lines += ["", "### Python version requirements", "", cell(plan.dependabot_note())]
    offered = [(i, i.audit_note) for i in plan.included if i.audit_note]
    if offered:
        # The reason to read this pull request instead of running the tool's own
        # fix: npm audit fix --force would have moved these parents back.
        lines += ["", "### Instead of what npm audit offers", ""]
        lines += [f"- `{cell(i.package)}`: {cell(note)}." for i, note in offered]
    held = [(i, h) for i in plan.included for h in i.held_by]
    if held:
        lines += ["", "### What held these packages back", ""]
        lines += [f"- `{cell(i.package)}`: {cell(h)}." for i, h in held]
    if plan.lock_changes:
        lockfile = lockfile_name(plan.tool)
        lines += ["", f"### Other changes in `{lockfile}`", ""]
        lines += [f"- {cell(c.describe())}" for c in plan.lock_changes]
        if plan.downgrade_warning():
            lines += ["", f"**{plan.downgrade_warning()}**"]
    floor = plan.python_floor
    if floor is not None and floor.adopted:
        lines += [
            "",
            "### Python floor",
            "",
            f"Raises `requires-python` to `>={floor.floor}`, "
            + (
                f"so every Python gets the same {cell(first_items(floor.avoids, 4))}"
                if not floor.unblocked
                else (
                    "which this fix needs"
                    if len(floor.unblocked) == 1
                    else "which these fixes need"
                )
                + f": {', '.join(f'`{cell(n)}`' for n in floor.unblocked)}"
            )
            + ". Python "
            + (floor.dropped or f"below {floor.floor}")
            + (" are" if " and " in floor.dropped else " is")
            + " no longer supported: fine for an application, a breaking change for "
            "users of a published library.",
        ]
        if floor.refined_from:
            lines += [
                "",
                f"`>={floor.floor}` rather than `>={floor.refined_from}`: with "
                f"`>={floor.refined_from}`, uv splits the lock at {floor.floor} and older "
                f"Pythons get older {cell(first_items(floor.avoids, 4))}.",
            ]
    if plan.left_out:
        lines += ["", "### Not included", ""]
        lines += [
            f"- `{cell(i.package)}` → {cell(i.version)}: {cell(clip(i.why, 360))}"
            for i in plan.left_out
        ]
    lines += evidence_markdown(result.results)
    by = f" {version}" if version else ""
    lines += [
        "",
        "### Before merging",
        "",
        "- " + plan.note,
        *(["- " + plan.downgrade_warning()] if plan.downgrade_warning() else []),
        (
            f"- depquiet ran `{plan.tested.command}` on a copy with these versions; your CI is "
            "the last word."
            if plan.tested is not None and plan.tested.confirms
            else "- depquiet checked that the versions resolve, not that your code works with "
            "them: let your tests decide."
        ),
        "",
        "---",
        f"Opened by [depquiet](https://github.com/samuelrojas-dev/depquiet){by}.",
    ]
    return "\n".join(lines) + "\n"


def python_floor_lines(option: PythonFloor | None, tool: str = "uv") -> list[str]:
    """What raising requires-python would do, in plain lines ([] when not relevant)."""
    if option is None:
        return []
    lines = ["", "Python floor:"]
    if option.problem:
        lines.append(f"  some fixes need a newer Python, but {option.problem}")
        return lines
    if not option.unblocked and option.avoids:
        avoids = first_items(option.avoids, 4)
        lines.append(
            f"  Raising requires-python to >={option.floor} "
            f"{'keeps' if option.adopted else 'would keep'} one current {avoids} for every "
            f"Python, verified with uv's resolver: with >={option.refined_from}, uv splits the "
            f"lock at {option.floor} and gives older Pythons an older {avoids}."
        )
        drop = f"Python {option.dropped}" if option.dropped else f"Python below {option.floor}"
        lines.append(
            f"  It drops {drop}: fine for an application, a breaking change for users of a "
            "published library."
        )
        if not option.adopted:
            lines.append("  Add --raise-python-floor to put that change in the plan.")
        return lines
    if not option.unblocked:
        lines.append(
            f"  raising requires-python to >={option.floor} does not let the waiting fixes "
            "install either."
        )
        return lines
    fixes = "fix" if len(option.unblocked) == 1 else "fixes"
    alerts = "alert" if option.alerts == 1 else "alerts"
    lines.append(
        f"  Raising requires-python to >={option.floor} "
        f"{'lets' if option.adopted else 'would let'} {len(option.unblocked)} {fixes} "
        f"install ({', '.join(option.unblocked)}; {option.alerts} {alerts}), verified with "
        f"{'Poetry' if tool == 'poetry' else 'uv'}'s resolver."
    )
    drop = f"Python {option.dropped}" if option.dropped else f"Python below {option.floor}"
    lines.append(
        f"  It drops {drop}: fine for an application, a breaking change for users of a "
        "published library."
    )
    if option.lock_environment:
        lines.append(
            "  For a library, keep requires-python and add this to pyproject.toml instead: "
            f'[tool.uv] environments = ["{option.lock_environment}"]. uv then locks only for '
            "those Pythons, so your CI and development get the fixes and users still install on "
            "older ones, where the fixes do not apply. Verified with uv's resolver."
        )
        lines.append(
            "  Dependabot does not read environments: it still picks its Python from "
            "requires-python, so it will not open these updates itself, and each later fix "
            "that needs a newer Python means another manual uv lock. Raising requires-python "
            "is the only change Dependabot follows. depquiet's fix-pr Action can do that relock "
            "on a schedule and open the pull request."
        )
    if option.dev_only:
        lines.append(
            f"  {', '.join(option.dev_only)} reach the project only through development "
            "dependencies: for a library, a higher floor would stop users on older Pythons from "
            "installing it, to clear alerts in tools they never install."
        )
    if option.refined_from:
        lines.append(
            f"  >={option.floor}, not >={option.refined_from}: with >={option.refined_from}, uv "
            f"splits the lock at {option.floor} and gives older Pythons older "
            f"{first_items(option.avoids, 4)}."
        )
    if option.still_blocked:
        lines.append(f"  Still blocked even then: {', '.join(option.still_blocked)}.")
    if not option.adopted:
        lines.append("  Add --raise-python-floor to put that change in the plan.")
    return lines


def print_fix_plan(plan: FixPlan, file: Any, *, applying: bool = False) -> None:
    """Human summary (to stderr); the diff itself is written by the caller.

    ``applying``: the caller runs the command next (``--apply``, ``--fix``), so it
    is not left to the reader.
    """
    print("\n🔧 Fix plan", file=file)
    if plan.status == "unsupported" or (plan.status == "none" and not plan.items):
        print(f"   {plan.note}", file=file)
        return
    for item in plan.included:
        jump = "  (major version change)" if item.major_jump else ""
        own = [e for e in item.edits if _pep503(e.package) == _pep503(item.package)]
        if item.carried:
            how = "moves past the fix with the rest of the plan"
        elif item.forked_below:
            how = (
                f"requires-python unchanged, uv locks one release per Python range ({item.partial})"
            )
        elif item.partial:
            how = f"the newest fix your Python range allows ({item.partial})"
        elif item.python_floor:
            how = f"raise requires-python to >={item.python_floor}, which the fix needs"
        elif item.published:
            how = (
                f"exempt it from your exclude-newer cooldown, only up to this release "
                f"(published {item.published[:10]}"
                + (f"; remove the entry after {item.expires}" if item.expires else "")
                + ")"
            )
        elif item.also_upgrade:
            moved = ", ".join(s.replace("==", " → ") for s in item.also_upgrade)
            how = f"also move {moved}, which holds it back"
        elif any(e.kind == "override" for e in item.edits):
            scopes = ", ".join(e.scope for e in item.edits if e.kind == "override")
            how = f"override it under {scopes}"
        elif own:
            how = "widen your requirement"
        else:
            how = "upgrade"
        print(
            f"   ✓ {item.package} {item.installed or '?'} → {item.version}: {how}{jump}",
            file=file,
        )
        for held in item.held_by:
            print(f"     ({held})", file=file)
        if item.audit_note:
            print(f"     (instead of what npm audit offers: {item.audit_note})", file=file)
        if item.leaves:
            print(f"     (it leaves {item.leaves})", file=file)
        if item.carried:
            print(
                f"     (asking for {item.fixed_in or item.version} itself did not resolve; "
                f"the verified lock takes it to {item.version}, past the fix)",
                file=file,
            )
        elif item.stepped_from:
            print(
                f"     ({item.stepped_from}, the advisory's fix, has advisories of its own, "
                f"fixed in {item.version})",
                file=file,
            )
        if item.tested_from:
            print(
                f"     ({item.tested_from}, the advisory's fix, breaks your command; "
                f"{item.version}, the newest release your requirements allow, passes it)",
                file=file,
            )
        elif item.fixed_in:
            print(
                f"     (fixed in {item.fixed_in}; {item.version} is already in your lock "
                "for newer Pythons, so that copy is not moved back)",
                file=file,
            )
    floor = plan.python_floor
    for item in plan.left_out:
        why = item.why
        if floor is not None and not floor.adopted and item.package in floor.unblocked:
            why = "needs a newer Python: see Python floor below"
        print(f"   ✗ {item.package} → {item.version or '?'}: {clip(why, 360)}", file=file)
    if plan.lock_changes:
        lockfile = lockfile_name(plan.tool)
        print(f"\n   It also changes {lockfile}:", file=file)
        for change in plan.lock_changes:
            print(f"     · {change.describe()}", file=file)
        if plan.downgrade_warning():
            print(f"   {plan.downgrade_warning()}", file=file)
    for line in python_floor_lines(plan.python_floor, plan.tool):
        print(f"   {line}" if line else "", file=file)
    if plan.tested is not None:
        print(f"\n   🧪 {plan.tested.summary()}", file=file)
        if plan.tested.output:
            print("      Its last lines:", file=file)
            for line in plan.tested.output.splitlines():
                print(f"      | {line}", file=file)
    if plan.included:
        partial = sum(1 for i in plan.included if i.partial)
        packages = len({_pep503(i.package) for i in plan.items})
        full = len(plan.included) - partial
        fixes = f"{partial} partial fix{'es' if partial > 1 else ''}"
        if plan.status == "verified":
            verdict = "all fixes resolve together"
        elif full:
            verdict = f"{full} of {packages} fixes resolve together"
            verdict += f", plus {fixes} on your current Python range" if partial else ""
        else:
            verb = "resolves" if partial == 1 else "resolve together"
            verdict = f"{fixes} on your current Python range {verb}"
        resolver = resolver_name(plan.tool)
        if plan.tested is not None and plan.tested.confirms:
            verdict += " and pass your command"
        if plan.dependabot_note():
            print(f"\n   {plan.dependabot_note()}", file=file)
        print(f"\n   Verified with {resolver} resolver: {verdict}.", file=file)
        print(f"   {'Running' if applying else 'Then run'}: {plan.command}", file=file)
        print(f"   {plan.note}", file=file)
