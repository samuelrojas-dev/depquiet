"""GitHub-flavored Markdown summary — for $GITHUB_STEP_SUMMARY and --summary.

Renders a rich Markdown report that GitHub Actions displays directly in
the PR checks page. This is the first thing a security team sees when
evaluating depquiet in CI, so it needs to look polished.
"""

from __future__ import annotations

from pathlib import Path

from depquiet import malware
from depquiet.corrections import Correction
from depquiet.fixcheck import FixCheck
from depquiet.models import (
    FilterReason,
    ScanResult,
    TriageResult,
    advisory_url,
    epss_percent,
    first_items,
)
from depquiet.rangecheck import Missed

_SHOWN = 10  # rows for one package and release in the corrections table


def render_summary(result: ScanResult, missed: int = 0) -> str:
    """Return a complete GFM summary of the scan result.

    ``missed`` vulnerabilities the scanner does not report follow it, so it is not all clear.
    """
    if not result.scanned:
        note = result.note or "The scan could not be completed."
        return f"## ⚠️ depquiet — Scan incomplete\n\n{note}"
    lines: list[str] = []

    total = len(result.results)
    action_count = len(result.action)
    review_count = len(result.review)
    filtered_count = len(result.filtered)
    filter_rate = result.filter_rate

    # Title with status badge
    bad = malware.releases(r.vuln for r in result.malware)
    if bad:
        lines.append(f"## 🦠 depquiet — Malware in your dependencies: {', '.join(bad)}")
    elif not result.results and missed:
        lines.append(f"## ⚠️ depquiet — {missed} your scanner does not report")
    elif not result.results and result.partial:
        lines.append("## ⚠️ depquiet — No alerts, but not everything was scanned")
    elif not result.results:
        lines.append("## ✅ depquiet — All clear")
    elif action_count == 0:
        lines.append("## ⚠️ depquiet — No action-priority findings")
    else:
        lines.append(f"## 🔴 depquiet — {action_count} action required")

    lines.append("")

    # Stats bar
    lines.append(
        f"**{total}** alerts scanned · "
        f"**{filtered_count}** filtered ({filter_rate:.0f}%) · "
        f"**{review_count}** review · "
        f"**{action_count}** action"
    )
    lines.append("")
    if result.counts_text:
        lines.append(f"{result.counts_text}.")
        lines.append("")

    if result.partial and result.note:
        lines.append(f"⚠️ {result.note}")
        lines.append("")

    if not result.results:
        clean = "" if result.partial else "No vulnerabilities found. 🎉"
        found = "The scanner reports nothing." if missed else clean
        lines += [found, ""] if found else []
        lines += [*_not_checked(result), *_checked_in_code(result)]
        return "\n".join(lines).rstrip("\n")

    lines.append("Priorities guide triage. Product impact remains under investigation.")
    lines.append("")

    if bad:
        lines.append("### 🦠 Malware")
        lines.append("")
        for name, vulns in bad.items():
            ids = ", ".join(f"[{v.cve}]({_md_url(v.url)})" if v.url else v.cve for v in vulns)
            lines.append(f"- `{name}`: {ids}")
        lines.append("")
        lines.append(malware.ADVICE)
        lines.append("")

    # Action items table
    if any(not r.vuln.malware for r in result.action):
        lines.append("### 🔴 Action required")
        lines.append("")
        lines.append("| CVE | Package | Severity | EPSS | Fix |")
        lines.append("|-----|---------|----------|------|-----|")
        for r in result.action:
            if r.vuln.malware:
                continue
            epss = epss_percent(r.epss_score) if r.epss_score is not None else "—"
            fix = f"`{r.vuln.fix_label}`" if r.vuln.fix_version else "—"
            sev = _severity_badge(r.vuln.severity_label)
            cve = r.vuln.cve
            if r.vuln.url:
                cve = f"[{r.vuln.cve}]({_md_url(r.vuln.url)})"
            lines.append(f"| {cve} | `{r.vuln.package}` | {sev} | {epss} | {fix} |")
        lines += ["", *_from_git(result.action)]

    lines.extend(_fix_checks(result))
    lines.extend(_not_checked(result))
    lines.extend(_checked_in_code(result))

    # Review items table (collapsed if >5)
    if result.review:
        lines.append("### ⚠️ Review")
        lines.append("")
        if len(result.review) > 5:
            lines.append("<details>")
            lines.append(f"<summary>{len(result.review)} items to review</summary>")
            lines.append("")
        lines.append("| CVE | Package | Severity | EPSS |")
        lines.append("|-----|---------|----------|------|")
        for r in result.review:
            epss = epss_percent(r.epss_score) if r.epss_score is not None else "—"
            sev = _severity_badge(r.vuln.severity_label)
            cve = r.vuln.cve
            if r.vuln.url:
                cve = f"[{r.vuln.cve}]({_md_url(r.vuln.url)})"
            lines.append(f"| {cve} | `{r.vuln.package}` | {sev} | {epss} |")
        doubts = {r.vuln.package: r.vuln.malware_doubt for r in result.review}
        if any(doubts.values()):
            lines.append("")
            lines += [f"- `{name}`, malware? {why}" for name, why in doubts.items() if why]
        lines += ["", *_from_git(result.review)]
        if len(result.review) > 5:
            lines += ["</details>", ""]

    # Filtered breakdown (collapsed)
    if result.filtered:
        by_reason: dict[FilterReason, int] = {}
        for r in result.filtered:
            for reason in r.reasons:
                by_reason[reason] = by_reason.get(reason, 0) + 1

        reason_labels = {
            FilterReason.UNREACHABLE: "No dependency usage observed",
            FilterReason.TEST_ONLY: "Imported only from test code",
            FilterReason.DEV_DEPENDENCY: "Dev dependency only",
            FilterReason.LOW_EPSS: "Low EPSS score",
            FilterReason.COMMUNITY_TEMPLATE: "Community template match",
            FilterReason.IGNORED: "Suppressed (.depquiet-ignore)",
            FilterReason.OUTSIDE_RANGE: "Outside GitHub's own range",
            FilterReason.WRONG_PACKAGE: "Advisory is about another product",
            FilterReason.FIXED_IN_CODE: "Its code does not have the bug",
        }

        lines.append("<details>")
        lines.append(f"<summary>✅ {filtered_count} alerts filtered ({filter_rate:.0f}%)</summary>")
        lines.append("")
        lines.append("| Reason | Count |")
        lines.append("|--------|------:|")
        for reason, count in sorted(by_reason.items(), key=lambda x: -x[1]):
            label = reason_labels.get(reason, reason.value)
            lines.append(f"| {label} | {count} |")
        lines.append("")
        lines.append("</details>")
        lines.append("")

    # Footer
    lines.append("---")
    lines.append(
        f"*Generated by [depquiet](https://github.com/samuelrojas-dev/depquiet) v{_get_version()}*"
    )

    return "\n".join(lines)


def _from_git(results: list[TriageResult]) -> list[str]:
    """Where the packages that no registry gives come from, and what their code shows."""
    lines: list[str] = []
    apart = [r.vuln for r in results if r.vuln.locked_from]
    for package, origin in dict.fromkeys((v.package, v.locked_from) for v in apart):
        about = [v for v in apart if (v.package, v.locked_from) == (package, origin)]
        read = [f"- {v.cve}: {_cell(v.fix_reading.text)}" for v in about if v.fix_reading]
        fork = "" if read or not about[0].from_fork else " A fork may have the fix: look there."
        lines += [f"`{_cell(package)}` is taken from {_cell(origin)}.{fork}", ""]
        if read:
            lines += ["<details>", "<summary>What its code shows</summary>", "", *read, ""]
            lines += ["</details>", ""]
    return lines


def _not_checked(result: ScanResult) -> list[str]:
    """The locked packages with no release that an advisory can be compared with."""
    if not result.not_checked:
        return []
    lines = [
        "### ❔ Not checked",
        "",
        "These packages have no release to compare. Read these advisories by hand.",
        "",
        "| Package | Why | Advisories |",
        "|---------|-----|------------|",
    ]
    for one in result.not_checked:
        links = [f"[{name}]({url})" for name, url in one.links().items()]
        severity = f" ({one.severity})" if one.severity else ""
        shown = first_items(links, _SHOWN) or "—"
        lines.append(f"| `{_cell(one.package)}`{severity} | {_cell(one.why)} | {shown} |")
    return [*lines, ""]


def _checked_in_code(result: ScanResult) -> list[str]:
    """The packages without a release to compare whose code does not have some known bugs."""
    if not result.checked_in_code:
        return []
    n = len(result.checked_in_code)
    packages = f"{n} package{'' if n == 1 else 's'} with no release to compare"
    lines = [
        "<details>",
        f"<summary>✅ Checked in the code: {packages}</summary>",
        "",
        "| Package | Taken from | Its code does not have the bug of |",
        "|---------|------------|-----------------------------------|",
    ]
    for one in result.checked_in_code:
        links = [f"[{name}]({advisory_url(name)})" for name, _ in one.readings]
        shown = first_items(links, _SHOWN)
        lines.append(f"| `{_cell(one.package)}` | {_cell(one.source)} | {shown} |")
    return [*lines, "", "</details>", ""]


def _fix_checks(result: ScanResult) -> list[str]:
    """``--check-fixes`` answers, one row per upgrade, blocked ones first."""
    seen: dict[tuple[str, str], FixCheck] = {}
    for r in result.results:
        check = r.fix_check
        if check is not None:
            seen.setdefault((check.package, check.version), check)
    if not seen:
        return []
    order = {"blocked": 0, "error": 1, "resolves": 2}
    checks = sorted(seen.values(), key=lambda c: (order.get(c.status, 3), c.package))
    lines = [
        "### 🔧 Can the fixes be installed?",
        "",
        "| Upgrade | uv's resolver | Next step |",
        "|---------|---------------|-----------|",
    ]
    for c in checks:
        status, also = c.status, c.also_upgrade
        if status == "resolves" and also:
            answer = "✅ with " + ", ".join(f"`{n}`" for n in also)
            step = f"`{c.command}`"
        elif status == "resolves":
            answer, step = "✅ resolves", f"`{c.command}`"
        elif status == "blocked":
            answer = "❌ blocked"
            step = _cell(c.next_step or c.detail)
        else:
            answer, step = "⚠️ could not check", _cell(c.detail)
        upgrade = f"`{c.package}` → `{c.version}`"
        lines.append(f"| {upgrade} | {answer} | {step} |")
    lines.append("")
    return lines


def _md_url(url: str) -> str:
    """A URL safe inside a Markdown link: parentheses would end it early."""
    return url.replace("(", "%28").replace(")", "%29")


def _cell(text: str) -> str:
    """One Markdown table cell: no pipes or newlines, bounded length."""
    text = " ".join(text.split()).replace("|", "\\|")
    return text if len(text) <= 300 else text[:297] + "..."


def write_summary(
    result: ScanResult,
    path: Path,
    range_check: list[Missed] | None = None,
    dependabot: list[str] | None = None,
    corrections: list[Correction] | None = None,
) -> None:
    """Write the GFM summary to a file (typically $GITHUB_STEP_SUMMARY)."""
    md = render_summary(result, len(corrections or []))
    if corrections:
        md += "\n\n" + render_corrections(corrections)
    if range_check is not None:
        md += "\n\n" + render_range_check(range_check)
    if dependabot:
        # The --dependabot-check lines, as a section: its first line is the heading.
        md += (
            "\n\n### 🤖 "
            + dependabot[0].rstrip(":")
            + "\n\n"
            + "\n".join(f"- {line.strip()}" for line in dependabot[1:])
        )
    path.write_text(md + "\n", encoding="utf-8")


def render_corrections(found: list[Correction]) -> str:
    """The vulnerabilities in locked releases that the advisories, as written, do not reach."""
    lines = [
        f"### 🔍 Not reported by your scanner: {len(found)}",
        "",
        "The advisory has a wrong range or path or names another package, or the bug is in a "
        "program this package carries (Node.js, Chromium, Deno).",
        "",
        "| Package | Version | Advisory | Severity | Fix | Why |",
        "|:--|:--|:--|:--|:--|:--|",
    ]
    shown: dict[tuple[str, str, str], int] = {}
    for c in found:
        key = (c.kind, c.package, c.version)
        shown[key] = shown.get(key, 0) + 1
        if shown[key] > _SHOWN:
            continue
        severity = c.severity.lower() + (", used in real attacks" if c.exploited else "")
        lines.append(
            f"| {_cell(c.package)} | {_cell(c.version)} | [{c.id}]({c.url}) "
            f"| {_cell(severity.removeprefix(', '))} "
            f"| {_cell(c.upgrade_to) or '—'} | {_cell(c.note)} |"
        )
    lines += [
        f"\nAnd {n - _SHOWN} more in {_cell(package)} {_cell(version)} (`--json` lists them all)."
        for (_, package, version), n in shown.items()
        if n > _SHOWN
    ]
    return "\n".join(lines)


def render_range_check(found: list[Missed]) -> str:
    """The --range-check findings: releases scanners reading the advisory report clean."""
    if not found:
        return (
            "### 🔍 Range check\n\nNo installed or locked release outside an advisory's "
            "range still has the code its fix removes."
        )
    lines = [
        f"### 🔍 Range check: {len(found)} release(s) scanners report clean",
        "",
        "An advisory's version range leaves these out, but their code still has what the "
        "fix removes. Evidence only: no alert or exit code changes.",
        "",
        "| Package | Version | Advisory | Why the range leaves it out | Fix lines found "
        "| Has the fix | Fix |",
        "|:--|:--|:--|:--|:--|:--|:--|",
    ]
    for m in found:
        lines.append(
            f"| {_cell(m.package)} | {_cell(m.version)} "
            f"| [{m.advisory}](https://osv.dev/vulnerability/{m.advisory}) "
            f"| {_cell(m.range)} "
            f"| {m.removed[0]} of {m.removed[1]} removed, {m.added[0]} of {m.added[1]} added "
            f"| {_cell(m.upgrade_to) or '—'} "
            f"| [commit]({m.commit}) |"
        )
    return "\n".join(lines)


def _severity_badge(severity: str) -> str:
    """Map severity to a visual badge for markdown tables."""
    badges = {
        "critical": "🟣 Critical",
        "high": "🔴 High",
        "moderate": "🟡 Moderate",
        "low": "🟢 Low",
        "info": "Info",
        "unknown": "⚪ Unknown",
    }
    return badges.get(severity, severity)


def _get_version() -> str:
    """Get the depquiet version string."""
    try:
        from depquiet import __version__

        return __version__
    except ImportError:
        return "?"
