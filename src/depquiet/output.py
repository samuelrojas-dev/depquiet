"""Terminal output — the first thing users see, and what gets screenshotted.

The output is designed to be emotional: the before/after contrast of
"89 alerts → 3 actionable" is what makes developers share depquiet.
Colors and symbols make it scannable in <5 seconds.
"""

from __future__ import annotations

import sys
import textwrap
from collections import Counter
from typing import Any

from depquiet import malware
from depquiet.clears import best as best_release
from depquiet.models import (
    FilterReason,
    ScanResult,
    clip,
    epss_percent,
    first_items,
    is_prerelease,
    short_title,
)

# ANSI colors — disabled when not a TTY
_RED = "\033[91m"
_YELLOW = "\033[93m"
_GREEN = "\033[92m"
_DIM = "\033[2m"
_BOLD = "\033[1m"
_RESET = "\033[0m"
_CYAN = "\033[96m"


# What produced the alerts, in words: "pip" alone read as if the project used
# pip, when it is pip-audit reading a uv or Poetry lockfile.
_SOURCE_LABELS = {
    "pip": "Python, via pip-audit",
    "uv": "Python, via uv audit",
    "npm": "npm audit",
    "pnpm": "pnpm audit",
    "osv": "lockfiles, via OSV.dev",
    "pypi": "Python, via PyPI's advisory data",
    "sbom": "SBOM",
}


def _source_label(package_manager: str) -> str:
    """``pip+npm`` → ``Python, via pip-audit + npm audit``; unknown names stay as they are."""
    return " + ".join(_SOURCE_LABELS.get(p, p) for p in package_manager.split("+"))


def _count(n: int, noun: str) -> str:
    """``1 alert``, ``3 alerts``: the noun agrees with the count."""
    return f"{n} {noun}" if n == 1 else f"{n} {noun}s"


def _c(code: str, text: str) -> str:
    """Wrap text in ANSI color if stdout is a TTY."""
    if not sys.stdout.isatty():
        return text
    return f"{code}{text}{_RESET}"


def print_scan_result(result: ScanResult, *, plan_follows: bool = False, missed: int = 0) -> None:
    """Print the full triage result to stdout.

    ``plan_follows``: a fix plan is printed after the report. Each alert's
    fix check would repeat it, three or four lines per alert above the plan
    the user asked for, so the list gets one summary line instead.

    ACTION alerts are grouped by package, the shape of the fix, unless the
    run checked each fix (--check-fixes without a plan): then each alert keeps
    its own check. Listed one by one, a first scan of depquiet-floor-test put
    71 alerts on 170 lines, pillow's on 40 of them with two different fix
    versions (end-to-end review, 2026-11-27).

    ``missed``: how many vulnerabilities the scanner does not report are listed
    after the report, so an empty scan is not called clean above them.
    """
    if not result.scanned:
        print(f"\n{_c(_YELLOW, '⚠️')}  Nothing scanned: {result.note}")
        return
    if result.note:
        print(f"\n{_c(_YELLOW, '⚠️')}  {result.note}")
    if not result.results and missed:
        print(f"\n{_c(_YELLOW, '⚠️')}  The scanner reports nothing, but it misses {missed}, below.")
        return
    counts = result.counts
    if not result.results and result.partial:
        what = "what was scanned"
        if counts and result.not_checked:
            what = f"the {_count(counts['without_alerts'], 'package')} that could be compared"
        print(f"\n{_c(_YELLOW, '⚠️')}  No alerts in {what}.")
        _print_checked_in_code(result)
        _print_not_checked(result)
        return
    if not result.results:
        where = f" in {_count(counts['locked'], 'locked package')}" if counts else ""
        print(f"\n{_c(_GREEN, '✅')} No vulnerabilities found{where}.")
        _print_checked_in_code(result)
        return

    total = len(result.results)
    action = sorted((r for r in result.action if not r.vuln.malware), key=_priority)
    review = sorted(result.review, key=_priority)
    filtered = result.filtered

    # Header
    print()
    print(
        f"{_c(_BOLD, 'depquiet')} scan — {_source_label(result.source or result.package_manager)} "
        f"({_count(result.total_dependencies, 'vulnerable package')})"
    )
    print()

    if result.malware:
        _print_malware(result.malware)

    # Filtered summary
    if filtered:
        pct = result.filter_rate
        heading = "FILTERED: " + _count(len(filtered), "alert")
        print(f"{_c(_GREEN, '✅')} {_c(_BOLD, heading)} ({pct:.0f}%)")

        # Group by reason
        by_reason: dict[FilterReason, int] = {}
        for r in filtered:
            for reason in r.reasons:
                by_reason[reason] = by_reason.get(reason, 0) + 1

        reason_labels = {
            FilterReason.UNREACHABLE: "no usage observed in inspected imports or dependency roots",
            FilterReason.TEST_ONLY: "imported only from test code, not from application sources",
            FilterReason.DEV_DEPENDENCY: "development-only paths in available dependency metadata",
            FilterReason.LOW_EPSS: "EPSS below configured threshold — lower remediation priority",
            FilterReason.COMMUNITY_TEMPLATE: "community template — dismissal conditions matched",
            FilterReason.OUTSIDE_RANGE: "outside GitHub's own range, which its OSV record lost",
            FilterReason.WRONG_PACKAGE: "the advisory is about another product, not this package",
            FilterReason.FIXED_IN_CODE: "its code, from git or a fork, does not have the bug",
        }

        ordered = sorted(by_reason.items(), key=lambda x: (-x[1], x[0].value))
        for i, (reason, count) in enumerate(ordered):
            label = reason_labels.get(reason, reason.value)
            prefix = "└─" if i == len(ordered) - 1 else "├─"
            print(f"   {_c(_DIM, prefix)} {count} {label}")
        if sum(by_reason.values()) > len(filtered):
            print(f"   {_c(_DIM, '(an alert can match more than one reason)')}")

    # Review
    if review:
        print()
        print(f"{_c(_YELLOW, '⚠️')}  {_c(_BOLD, 'REVIEW: ' + _count(len(review), 'alert'))}")
        for r in review:
            epss_str = (
                f"EPSS {epss_percent(r.epss_score)}" if r.epss_score is not None else "no EPSS"
            )
            print(
                f"   {r.vuln.cve:20s} {r.vuln.package:25s} {r.vuln.severity_label:10s} {epss_str}"
            )
            if r.vuln.malware_doubt:
                for line in textwrap.wrap(f"Malware? {r.vuln.malware_doubt}", 95):
                    print(f"     {_c(_DIM, line)}")
            if r.vuln.from_fork or r.vuln.fix_reading:
                _print_dim(r.vuln.origin)
            _print_fix_evidence(r)

    # Action required
    if action and (plan_follows or not any(r.fix_check for r in action)):
        print()
        print(f"{_c(_RED, '🔴')} {_c(_BOLD, 'ACTION REQUIRED: ' + _count(len(action), 'alert'))}")
        _print_by_package(action)
    elif action:
        print()
        print(f"{_c(_RED, '🔴')} {_c(_BOLD, 'ACTION REQUIRED: ' + _count(len(action), 'alert'))}")
        for r in action:
            epss_str = f"EPSS {epss_percent(r.epss_score)}" if r.epss_score is not None else ""
            fix_str = ""
            if r.vuln.fix_version:
                target = f"{r.vuln.fix_package} " if r.vuln.fix_package else ""
                fix_str = f"FIX: update {target}to {r.vuln.fix_version}"
                if is_prerelease(r.vuln.fix_version):
                    fix_str += " (pre-release)"
            parts = [r.vuln.cve, r.vuln.package]
            if epss_str:
                parts.append(epss_str)
            if fix_str:
                parts.append(fix_str)

            print(f"   {_c(_RED, '•')} {'  '.join(parts)}")

            # Show where it's imported
            if r.dependency_type == "transitive" and (r.introduced_by or r.own_parents):
                print(f"     {_c(_DIM, _via(r.introduced_by, r.own_parents))}")
            if r.reachable_imports:
                for imp in r.reachable_imports[:3]:
                    print(f"     {_c(_DIM, '→')} {imp}")
                if len(r.reachable_imports) > 3:
                    rest = len(r.reachable_imports) - 3
                    print(f"     {_c(_DIM, f'→ and {rest} more (depquiet explain shows all)')}")

            if r.python_scope:
                print(f"     {_c(_YELLOW, _scope_line(r.python_scope))}")
            if r.vuln.title:
                print(f"     {_c(_DIM, _one_line(r.vuln.title))}")
            _print_fix_evidence(r)
            if r.fix_check is not None:
                _print_fix_check(r.fix_check)

    _print_checked_in_code(result)
    _print_not_checked(result)

    # Summary line
    print()
    parts = []
    if result.malware:
        parts.append(_c(_RED, f"{len(result.malware)} malware"))
    if action:
        parts.append(_c(_RED, f"{len(action)} actionable"))
    if review:
        parts.append(_c(_YELLOW, f"{len(review)} review"))
    if filtered:
        parts.append(_c(_GREEN, f"{len(filtered)} filtered"))

    print(f"Total: {_count(total, 'alert')} — {' | '.join(parts)}")
    if counts:
        print(result.counts_text)
    called = [r for r in result.results if r.evidence and r.evidence.analysis == "govulncheck"]
    if called and len(called) == len(result.results):
        print(
            "Verdicts come from govulncheck's analysis of your Go build: a call it found, "
            "an import with no call, or a module nothing imports."
        )
    else:
        print(
            "Verdicts come from how each package is used (imports, dependency type, lockfile), "
            "not from whether your code calls the vulnerable function."
        )
    print()


def _print_dim(text: str) -> None:
    """A detail under an alert, on as many lines as it needs."""
    for line in textwrap.wrap(text, 95, break_long_words=False, break_on_hyphens=False):
        print(f"     {_c(_DIM, line)}")


def _print_checked_in_code(result: ScanResult) -> None:
    """The packages without a release to compare whose code does not have some known bugs."""
    if not result.checked_in_code:
        return
    print()
    heading = f"CHECKED IN THE CODE: {_count(len(result.checked_in_code), 'package')}"
    print(f"{_c(_GREEN, '✅')} {_c(_BOLD, heading)}, with no release to compare")
    for one in result.checked_in_code[:_NOT_CHECKED_SHOWN]:
        print(f"   {_c(_GREEN, '•')} {one.package}")
        _print_dim(one.text())
    if len(result.checked_in_code) > _NOT_CHECKED_SHOWN:
        rest = len(result.checked_in_code) - _NOT_CHECKED_SHOWN
        print(f"   {_c(_DIM, f'... and {rest} more (--json lists them all)')}")


def _print_not_checked(result: ScanResult) -> None:
    """The packages that no scanner can compare, with the advisories to read by hand."""
    if not result.not_checked:
        return
    print()
    heading = f"NOT CHECKED: {_count(len({one.key for one in result.not_checked}), 'package')}"
    print(f"{_c(_YELLOW, '❔')} {_c(_BOLD, heading)}, with no release to compare")
    for one in result.not_checked[:_NOT_CHECKED_SHOWN]:
        severity = f"  {one.severity}" if one.severity else ""
        print(f"   {_c(_YELLOW, '•')} {one.package}{severity}")
        _print_dim(one.text())
    if len(result.not_checked) > _NOT_CHECKED_SHOWN:
        rest = len(result.not_checked) - _NOT_CHECKED_SHOWN
        print(f"   {_c(_DIM, f'... and {rest} more (--json lists them all)')}")


_NOT_CHECKED_SHOWN = 10


def _print_malware(rows: list[Any]) -> None:
    """The releases that are malware, above everything else."""
    found = malware.releases(r.vuln for r in rows)
    print(f"{_c(_RED, '🦠')} {_c(_BOLD, 'MALWARE: ' + _count(len(found), 'release'))}")
    for name, vulns in found.items():
        files = ", ".join(dict.fromkeys(v.manifest for v in vulns if v.manifest))
        print(f"   {_c(_RED, '•')} {_c(_BOLD, name)}{f'  ({files})' if files else ''}")
        print(f"     {_c(_DIM, first_items([v.cve for v in vulns], 4))}")
        print(f"     {_c(_DIM, _one_line(vulns[0].title, 160))}")
    print(f"   {malware.ADVICE}")
    print()


def _print_by_package(action: list[Any]) -> None:
    """The alerts grouped by package, most urgent first: the shape of the fix plan.

    One upgrade per package clears all its alerts (``clears`` looks for the release that does), so
    twenty tornado alerts are one line of the plan; listed one by one they pushed it off the screen.
    """
    groups: dict[tuple[str, str], list[Any]] = {}
    for r in action:
        groups.setdefault((r.vuln.package, r.vuln.registry), []).append(r)
    names = Counter(package for package, _ in groups)
    for (package, registry), rows in groups.items():
        # The gem brotli and PyPI's are two packages, each with its own fixed release.
        which = f" ({registry})" if names[package] > 1 and registry else ""
        ids = [r.vuln.cve for r in rows]
        # npm audit's fix for a transitive package is often a version of the parent
        # that pulls it in: name that package, or "update to 0.5.4" reads as a
        # version of this one (postcss-selector-parser 6.0.10 → "0.5.4").
        target, highest, left = best_release(rows)
        named = f"{target} " if target and target != package else ""
        fix_str = f"  FIX: update {named}to {highest}" if highest else ""
        if highest and is_prerelease(highest):
            fix_str += " (pre-release)"
        unfixed = [r.vuln for r in rows if not r.vuln.fix_version]
        if highest and unfixed:
            # "update to 2.4.7-p8" must not read as the end of all 94.
            fix_str += f" ({len(unfixed)} list no fixed release)"
        told = {i for v in unfixed for i in (*v.ids, *v.advisory_ids)}
        if still := [i for i in left if i not in told]:
            fix_str += f" ({highest} still has {first_items(still, 2)})"
        noun = _count(len(rows), "alert")
        kev = [r.vuln.cve for r in rows if getattr(r, "kev_entry", None) is not None]
        kev_str = f"  {_c(_RED, 'KNOWN EXPLOITED: ' + ', '.join(kev))}" if kev else ""
        print(f"   {_c(_RED, '•')} {package}{which}  {noun}{fix_str}{kev_str}")
        print(f"     {_c(_DIM, first_items(ids, 4))}")
        for origin in sorted({r.vuln.locked_from for r in rows if r.vuln.locked_from}):
            print(f"     {_c(_DIM, f'from {origin}: update it there')}")
        if read := [r for r in rows if r.vuln.fix_reading]:
            named = f"{read[0].vuln.cve}: " if len(rows) > 1 else ""
            more = f" (depquiet explain shows the other {len(read) - 1})" if len(read) > 1 else ""
            _print_dim(f"{named}{read[0].vuln.fix_reading.text}{more}")
        transitive = [r for r in rows if r.dependency_type == "transitive"]
        parents = sorted({p for r in transitive for p in r.introduced_by or []})
        own = sorted({p for r in transitive for p in r.own_parents or []})
        if parents or own:
            print(f"     {_c(_DIM, _via(parents, own))}")
        for scope in sorted({r.python_scope for r in rows if r.python_scope}):
            scoped = sum(1 for r in rows if r.python_scope == scope)
            share = "" if scoped == len(rows) else f"{scoped} of {len(rows)}: "
            print(f"     {_c(_YELLOW, share + _scope_line(scope))}")
        imports = list(dict.fromkeys(i for r in rows for i in r.reachable_imports))
        for imp in imports[:3]:
            print(f"     {_c(_DIM, '→')} {imp}")
        if len(imports) > 3:
            rest = len(imports) - 3
            print(f"     {_c(_DIM, f'→ and {rest} more (depquiet explain shows all)')}")
        for r in rows:
            _print_fix_evidence(r, named=len(rows) > 1)
    _print_check_summary(action)


def _print_fix_evidence(r: Any, *, named: bool = False) -> None:
    """--fix-evidence: what the advisory's fix changed and whether imports load it."""
    evidence = getattr(r, "fix_evidence", None)
    if evidence is None:
        return
    marks = {"imported": "🔴", "loaded": "🔴", "on_demand": "🟡", "not_loaded": "🟢"}
    mark = marks.get(evidence.verdict, "⚪")
    who = f"{r.vuln.cve}: " if named else ""
    print(f"     {mark} {_c(_DIM, who + _one_line(evidence.line(), 400))}")


def _via(parents: list[str], own: list[str]) -> str:
    """``via a, b, c and 3 more`` for third-party parents; the project's own apart."""
    if not parents:
        return "via the project's own packages: " + first_items(own, 3)
    line = "via " + first_items(parents, 3)
    if own:
        noun = "package" if len(own) == 1 else "packages"
        line += f" (and {len(own)} of the project's own {noun})"
    return line


def _scope_line(cap: str) -> str:
    """For an alert whose vulnerable copy only older Pythons install."""
    return f"only installed on Python below {cap}; requires-python >={cap} would drop this copy"


def _print_check_summary(action: list[Any]) -> None:
    """One line in place of every alert's fix check, when the plan follows."""
    checks = [r.fix_check for r in action if r.fix_check is not None]
    if not checks:
        return
    resolves = sum(1 for c in checks if c.status == "resolves")
    blocked = len(checks) - resolves
    parts = [f"{resolves} resolve on their own"] if resolves else []
    if blocked:
        parts.append(f"{blocked} blocked")
    alerts = _count(len(checks), "alert")
    line = f"Fix checks for {alerts}: {', '.join(parts)}. The fix plan below puts them together."
    print(f"\n   {_c(_DIM, line)}")


def _print_fix_check(check: Any) -> None:
    also = getattr(check, "also_upgrade", [])
    next_step = getattr(check, "next_step", "")
    if check.status == "resolves":
        if also:
            line = f"fix check: resolves if {', '.join(also)} is upgraded in the same step"
            print(f"     {_c(_GREEN, '✓')} {line}")
            print(f"       {_c(_DIM, check.command)}")
        else:
            line = f"fix check: resolves ({check.command})"
            print(f"     {_c(_GREEN, '✓')} {_c(_DIM, line)}")
        return
    label = "blocked" if check.status == "blocked" else "could not check"
    print(f"     {_c(_YELLOW, '✗')} fix check: {label}: {clip(check.detail, 240)}")
    if next_step:
        print(f"       → {next_step}")


def _one_line(title: str, width: int = 80) -> str:
    """An advisory title or description as one readable line."""
    return short_title(title, width)


_SEVERITY_ORDER = {"critical": 0, "high": 1, "moderate": 2, "low": 3, "info": 4}


def _priority(r: Any) -> tuple[int, float, int]:
    """Most urgent first: known exploited (KEV), then EPSS, then severity.

    EPSS orders the list; by default it never hides an alert.
    """
    kev = 0 if getattr(r, "kev_entry", None) is not None else 1
    epss = -(r.epss_score if r.epss_score is not None else -1.0)
    severity = _SEVERITY_ORDER.get(r.vuln.severity.value, 2) if r.vuln.severity_known else 2
    return (kev, epss, severity)
