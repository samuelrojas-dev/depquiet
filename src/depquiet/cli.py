"""CLI entry point — `depquiet` or `python -m depquiet`.

Usage:
    depquiet                     # auto-detect, scan, triage
    depquiet --path ./my-app     # scan a specific directory
    depquiet --offline           # skip EPSS API (fully offline)
    depquiet --sarif out.sarif   # write SARIF for GitHub Code Scanning
    depquiet --json              # machine-readable JSON output
    depquiet --epss-threshold 0.05  # custom EPSS threshold
    cat audit.json | depquiet --stdin  # pipe in npm audit / pip-audit JSON
    depquiet diff base.json head.json  # compare two scans
"""

from __future__ import annotations

import argparse
import contextlib
import difflib
import hashlib
import json
import os
import sys
import tempfile
from collections import Counter
from dataclasses import asdict, replace
from datetime import date
from pathlib import Path
from typing import Any

from depquiet import __version__, applications
from depquiet.annotations import build_annotations, write_annotations
from depquiet.assessment import assess_finding, decision_trace_to_json
from depquiet.baseline import apply_baseline, load_baseline
from depquiet.config import load_config
from depquiet.corrections import (
    Correction,
    correction_lines,
    with_go_imports,
    without_alerts,
    without_test_browsers,
)
from depquiet.corrections import check as check_corrections
from depquiet.dependabot_check import DependabotStatus
from depquiet.dependabot_check import check as check_dependabot
from depquiet.diff import diff_scans, diff_to_json, format_diff, format_diff_markdown
from depquiet.engine import scan
from depquiet.finding_identity import parse_report, validate_project_id
from depquiet.fix import apply_fixes, print_fix_report
from depquiet.fixcheck import _pep503, check_fixes
from depquiet.fixevidence import collect as collect_fix_evidence
from depquiet.fixevidence import summary as fix_evidence_summary
from depquiet.fixplan import (
    UNSUPPORTED_NOTE as FIX_PLAN_UNSUPPORTED,
)
from depquiet.fixplan import (
    FixPlan,
    apply_fix_plan,
    build_fix_plan,
    fix_plan_markdown,
    lockfile_name,
    print_fix_plan,
    stale_exemptions,
)
from depquiet.gitenv import outside_a_hook
from depquiet.html_report import write_html
from depquiet.ignore import apply_ignores, load_ignore, print_ignore_warnings
from depquiet.kev import KevCatalog, apply_kev, fetch_kev_catalog, load_kev_from_file
from depquiet.license import LicenseReport, print_license_report, scan_licenses
from depquiet.models import ScanResult, TriageResult, package_key
from depquiet.npmplan import build_npm_plan, is_npm_project
from depquiet.open_ranges import OpenRange, open_range_lines
from depquiet.open_ranges import check as check_open_ranges
from depquiet.output import print_scan_result
from depquiet.parsers.govulncheck import wrap_messages
from depquiet.parsers.osv import parse_lockfiles, parse_runtimes
from depquiet.parsers.sbom import SbomParser, is_cyclonedx, is_spdx
from depquiet.poetryplan import build_poetry_plan, is_poetry_project
from depquiet.policy import load_policy
from depquiet.pyscope import apply_python_scopes, scope_summary
from depquiet.rangecheck import Missed, range_check_lines
from depquiet.rangecheck import collect as collect_range_check
from depquiet.rangecheck_locks import ECOSYSTEMS as LOCK_ECOSYSTEMS
from depquiet.rangecheck_locks import collect as collect_lock_range_check
from depquiet.sarif import write_sarif
from depquiet.sbom import write_sbom
from depquiet.summary import write_summary
from depquiet.vex import build_vex, write_vex


def _write_diff_summary(path: Path, text: str) -> None:
    """Replace a summary only after its complete UTF-8 text is written."""
    temporary: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            newline="\n",
            dir=path.parent,
            prefix=".depquiet-diff-",
            suffix=".tmp",
            delete=False,
        ) as stream:
            temporary = Path(stream.name)
            stream.write(text)
        os.replace(temporary, path)
        temporary = None
    finally:
        if temporary is not None:
            with contextlib.suppress(OSError):
                temporary.unlink(missing_ok=True)


def diff_main(argv: list[str]) -> int:
    """Run the `depquiet diff` subcommand. Returns exit code."""
    parser = argparse.ArgumentParser(
        prog="depquiet diff",
        description="Compare two depquiet scans to show new, fixed, and changed findings.",
    )
    parser.add_argument(
        "base",
        type=Path,
        help="Path to the base/before scan JSON (from depquiet --json)",
    )
    parser.add_argument(
        "head",
        type=Path,
        help="Path to the head/after scan JSON (from depquiet --json)",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="json_output",
        help="Print machine-readable JSON diff to stdout",
    )
    parser.add_argument(
        "--markdown",
        action="store_true",
        help="Output GitHub-flavored Markdown (for PR comments or step summaries)",
    )
    parser.add_argument(
        "--summary",
        type=Path,
        metavar="FILE",
        help="Write Markdown diff summary to FILE (for $GITHUB_STEP_SUMMARY)",
    )
    parser.add_argument(
        "--fail-on-new",
        action="store_true",
        help="Exit 1 if any new ACTION findings are detected",
    )
    identity = parser.add_mutually_exclusive_group()
    identity.add_argument(
        "--instances", action="store_true", help="Compare project-scoped instance contexts"
    )
    identity.add_argument(
        "--legacy-identities",
        action="store_true",
        help="Explicitly use legacy reported-version identities",
    )
    parser.add_argument("--project-id", help="Bind missing report scopes to this stable project ID")
    args = parser.parse_args(argv)

    # Validate input files exist
    for path in (args.base, args.head):
        if not path.is_file():
            print(f"Error: file not found: {path}", file=sys.stderr)
            return 1

    try:
        mode = True if args.instances else False if args.legacy_identities else None
        diff = diff_scans(args.base, args.head, project_id=args.project_id, instance_aware=mode)
        if args.json_output:
            output = json.dumps(diff_to_json(diff), indent=2)
        elif args.markdown:
            output = format_diff_markdown(diff)
        else:
            output = format_diff(diff)

        # Validate inputs and render before producing any successful artifact.
        if args.summary:
            md = format_diff_markdown(diff)
            _write_diff_summary(args.summary, md + "\n")
    except (OSError, ValueError, TypeError) as exc:
        print(f"Error: cannot compare scans: {exc}", file=sys.stderr)
        return 2

    print(output)

    if args.fail_on_new and diff.has_new_action:
        return 1
    return 0


def org_main(argv: list[str]) -> int:
    """What scanners miss across every active repository of a GitHub organization or user."""
    from depquiet.orgscan import OrgScanError, report_lines
    from depquiet.orgscan import scan as org_scan

    parser = argparse.ArgumentParser(
        prog="depquiet org",
        description=(
            "Read every active repository's root lockfiles and Dependabot config (read-only) "
            "and report locked releases an advisory's range wrongly leaves out, which scanners "
            "call clean, and uv.lock files Dependabot version updates never refresh. Set "
            "GITHUB_TOKEN for "
            "the API rate limit."
        ),
    )
    parser.add_argument("owner", help="GitHub organization or user, e.g. microsoft")
    parser.add_argument(
        "--days", type=int, default=90, help="Repositories pushed in the last N days (90)"
    )
    parser.add_argument(
        "--limit", type=int, default=1000, help="At most this many repositories (1000)"
    )
    parser.add_argument(
        "--deep",
        action="store_true",
        help="Read lockfiles in subdirectories too (lists files with a tree-only git clone)",
    )
    parser.add_argument(
        "--open-ranges",
        action="store_true",
        help="Also list locked releases from the year after an advisory range that names no "
        "fix ended: leads to check, not findings (never counted by --fail-on-findings)",
    )
    parser.add_argument("--json", action="store_true", dest="json_output")
    parser.add_argument(
        "--fail-on-findings",
        action="store_true",
        help="Exit 1 when a repository locks a release an advisory leaves out",
    )
    args = parser.parse_args(argv)
    try:
        results = org_scan(
            args.owner,
            days=args.days,
            limit=args.limit,
            deep=args.deep,
            open_ranges=args.open_ranges,
        )
    except OrgScanError as exc:
        print(f"depquiet org: {exc}", file=sys.stderr)
        return 2
    if args.json_output:
        print(
            json.dumps(
                {
                    "owner": args.owner,
                    "days": args.days,
                    "deep": args.deep,
                    "repositories": [r.to_dict() for r in results],
                },
                indent=2,
            )
        )
    else:
        print("\n".join(report_lines(args.owner, results, args.days, args.deep)))
    if any(r.problem for r in results) and not any(r.lockfiles for r in results):
        return 2
    return 1 if args.fail_on_findings and any(r.corrections for r in results) else 0


def history_main(argv: list[str]) -> int:
    """``depquiet history``: exit 1 for malware, 2 when it could not tell, 0 for none."""
    from depquiet import history
    from depquiet.scanners import ScanError

    parser = argparse.ArgumentParser(
        prog="depquiet history",
        description=(
            "Did this project ever depend on a release that is malware? Reads every version of "
            "every lockfile and package.json in the git history, and says which known malicious "
            "releases they named and from when to when. Runs nothing; sends package names and "
            "versions to OSV.dev."
        ),
    )
    parser.add_argument(
        "path",
        nargs="?",
        type=Path,
        default=Path(),
        help="the repository (default: this directory)",
    )
    parser.add_argument(
        "--since", default="", metavar="DATE", help="read only from this date on (2025-07-01)"
    )
    parser.add_argument(
        "--branch-only",
        action="store_true",
        help="read only the branch that is checked out, not the other branches and tags",
    )
    parser.add_argument("--json", action="store_true", help="print machine-readable JSON")
    args = parser.parse_args(argv)
    try:
        report = history.read(args.path, since=args.since, everywhere=not args.branch_only)
    except ScanError as exc:
        print(f"depquiet history: {exc}", file=sys.stderr)
        return 2
    if args.json:
        json.dump(report.to_dict(), sys.stdout, indent=2)
        print()
    else:
        print("\n".join(history.lines(report)))
    if report.malware:
        return 1
    return 2 if report.shallow or not report.versions else 0


def models_main(argv: list[str]) -> int:
    """``depquiet models``: exit 1 when the project asks for an AI model that goes away."""
    from depquiet import aimodels

    parser = argparse.ArgumentParser(
        prog="depquiet models",
        description=(
            "Which AI models does this project ask for, and which of them are switched off or soon "
            "will be? Reads your files and the Python packages you installed, because a package "
            "chooses a model too when you do not. Runs nothing and sends nothing."
        ),
        epilog=(
            "Exit code 1: your code asks for a model that is off or goes in the next days, by its "
            "name or by leaving the choice to a package. A package that only could ask for one "
            "does not change it. Exit code 2: it found none, and some packages that the project "
            "needs are not installed where it can read them."
        ),
    )
    parser.add_argument(
        "path",
        nargs="?",
        type=Path,
        default=Path(),
        help="the project (default: this directory)",
    )
    parser.add_argument(
        "--within",
        type=int,
        default=aimodels.WITHIN,
        metavar="DAYS",
        help="how far to look ahead (default: %(default)s days; 0: only what is off today)",
    )
    parser.add_argument(
        "--env",
        type=Path,
        metavar="DIR",
        help="the virtual environment to read (default: .venv, or the active one)",
    )
    parser.add_argument(
        "--exclude",
        action="append",
        default=[],
        metavar="GLOB",
        help="leave out files of yours, such as 'docs/*' (can be repeated)",
    )
    parser.add_argument(
        "--all",
        action="store_true",
        help="show every place, also in modules that your code does not load at the start",
    )
    parser.add_argument("--json", action="store_true", help="print machine-readable JSON")
    args = parser.parse_args(argv)
    if not args.path.is_dir():
        print(f"depquiet models: {args.path} is not a directory", file=sys.stderr)
        return 2
    if args.env is not None and not aimodels.packages_in(args.env):
        print(f"depquiet models: {args.env} is not a virtual environment", file=sys.stderr)
        return 2
    report = aimodels.read(
        args.path, within=args.within, environment=args.env, exclude=args.exclude
    )
    if args.json:
        json.dump(report.to_dict(), sys.stdout, indent=2)
        print()
    else:
        print("\n".join(aimodels.lines(report, everything=args.all)))
    return 1 if report.sure else 2 if report.not_installed else 0


def services_main(argv: list[str]) -> int:
    """``depquiet services``: exit 1 when the project calls a service that shuts down."""
    from depquiet import aimodels, services

    parser = argparse.ArgumentParser(
        prog="depquiet services",
        description=(
            "Which online services that are shut down, or soon will be, does this project call? "
            "Reads your files and the npm and Python packages you installed. Runs nothing and "
            "sends nothing."
        ),
        epilog=(
            "Exit code 1: your code calls a service that is off or goes in the next days. A "
            "package that has code for one, and a line that may go to another service, do not "
            "change it."
        ),
    )
    parser.add_argument(
        "path",
        nargs="?",
        type=Path,
        default=Path(),
        help="the project (default: this directory)",
    )
    parser.add_argument(
        "--within",
        type=int,
        default=services.WITHIN,
        metavar="DAYS",
        help="how far to look ahead (default: %(default)s days; 0: only what is off today)",
    )
    parser.add_argument(
        "--env",
        type=Path,
        metavar="DIR",
        help="the virtual environment to read (default: .venv, or the active one)",
    )
    parser.add_argument(
        "--exclude",
        action="append",
        default=[],
        metavar="GLOB",
        help="leave out files of yours, such as 'docs/*' (can be repeated)",
    )
    parser.add_argument(
        "--all",
        action="store_true",
        help="show every place, also in modules that your code does not load at the start",
    )
    parser.add_argument(
        "--list", action="store_true", help="show the services that it knows, and stop"
    )
    parser.add_argument("--json", action="store_true", help="print machine-readable JSON")
    args = parser.parse_args(argv)
    if args.list:
        print("\n".join(services.listed(date.today())))
        return 0
    if not args.path.is_dir():
        print(f"depquiet services: {args.path} is not a directory", file=sys.stderr)
        return 2
    if args.env is not None and not aimodels.packages_in(args.env):
        print(f"depquiet services: {args.env} is not a virtual environment", file=sys.stderr)
        return 2
    report = services.read(
        args.path, within=args.within, environment=args.env, exclude=args.exclude
    )
    if args.json:
        json.dump(report.to_dict(), sys.stdout, indent=2)
        print()
    else:
        print("\n".join(services.lines(report, everything=args.all)))
    return 1 if report.found else 0


def _tell(text: str) -> None:
    """Something that somebody who waits wants to know. Not in a log or a pipe."""
    if sys.stderr.isatty():
        print(text, file=sys.stderr)


def names_main(argv: list[str]) -> int:
    """``depquiet names``: 1 for a name that is not safe, 2 when it could not tell, or 0."""
    from depquiet import catalogs, installed, names, newaddress, shortnames
    from depquiet.scanners import ScanError

    parser = argparse.ArgumentParser(
        prog="depquiet names",
        description=(
            "Does this project ask PyPI or npm for a name that nobody has there, or that somebody "
            "else holds with an almost empty package, or took after your files had it, or that npm "
            "took away because it was malware? Whoever has a name decides what you install next. "
            "Or for a range that gets a release that is listed as malware today? "
            "Reads your requirements, what the newest release of each dependency asks for, your "
            "package.json files, the install commands in your files, the messages of your code "
            "that say to install something and the MCP servers of your configurations. Also lists "
            "the packages that your project makes and that are not published yet, whose names "
            "anybody can take, the addresses of GitHub whose account is not there, or is newer "
            "than the file, and the domains that your files take code from, or that your program "
            "asks, and that nobody has registered. Sends the names to PyPI and npm, the ones that "
            "they have, and those of the report, to OSV.dev, the addresses to GitHub, and the "
            "domains to DNS and to their registries. Installs nothing and runs nothing."
        ),
        epilog=(
            "Exit code 1: your project asks for one that is not safe. Exit code 2: there is none "
            "among the names that it could check, and PyPI, npm, GitHub, OSV.dev, DNS, the "
            "registry of a domain or git did not answer about some, a file could not be read, or "
            "the project has no requirements."
        ),
    )
    parser.add_argument(
        "path",
        nargs="?",
        type=Path,
        default=Path(),
        help="the project (default: this directory)",
    )
    parser.add_argument(
        "--exclude",
        action="append",
        default=[],
        metavar="GLOB",
        help="leave out the install commands of some files, such as 'docs/*' (can be repeated)",
    )
    parser.add_argument(
        "--scope",
        metavar="@SCOPE",
        help="look at the packages of a scope of npm, and not at a project: who has the name of "
        "@scope/tool without the scope, or the name of one of its programs",
    )
    parser.add_argument(
        "--catalog",
        type=Path,
        metavar="PATH",
        help="look at a list of repositories of GitHub, such as the plugins of your program, and "
        "not at a project: is every account still there, and older than its entry? A file, or a "
        "folder with files. With a token in GITHUB_TOKEN it asks about many at once",
    )
    parser.add_argument(
        "--installed",
        action="store_true",
        help="look at the code of the packages that are installed in the project (node_modules "
        "and .venv), and not at its files: is every account of GitHub that they take something "
        "from still there",
    )
    parser.add_argument(
        "--accept",
        action="append",
        default=[],
        metavar="NAME",
        help="a package, an owner/repository of GitHub or a domain that is fine, because you know "
        "whose it is (can be repeated)",
    )
    parser.add_argument(
        "--fix",
        action="store_true",
        help="write the new address of each repository whose old account is not there, or is newer "
        "than the file: the one where GitHub sends the old address today. In the files of the "
        "project, or with --catalog in the list",
    )
    parser.add_argument("--json", action="store_true", help="print machine-readable JSON")
    args = parser.parse_args(argv)
    if not args.path.is_dir():
        print(f"depquiet names: {args.path} is not a directory", file=sys.stderr)
        return 2
    report: names.Report | shortnames.Report | catalogs.Report | installed.Report
    try:
        asked = [args.scope is not None, args.catalog is not None, args.installed]
        if sum(asked) > 1:
            raise ScanError("--scope, --catalog and --installed are different questions")
        if args.fix and (args.scope is not None or args.installed):
            raise ScanError("--fix writes in the files of the project, or in the list of --catalog")
        if args.scope is not None:  # "" is a variable of a CI that has nothing in it
            report = shortnames.read(args.scope, accept=args.accept, tell=_tell)
            said = shortnames.lines(report)
        elif args.catalog is not None:
            report = catalogs.read(args.catalog, accept=args.accept, tell=_tell)
            said = catalogs.lines(report)
        elif args.installed:
            report = installed.read(args.path, accept=args.accept, tell=_tell)
            said = installed.lines(report)
        else:
            report = names.read(args.path, exclude=args.exclude, accept=args.accept)
            said = names.lines(report)
    except ScanError as exc:
        print(f"depquiet names: {exc}", file=sys.stderr)
        return 2
    text, data = list(said), report.to_dict()
    if args.fix and isinstance(report, catalogs.Report | names.Report):
        if isinstance(report, catalogs.Report):
            written = catalogs.fix(report)
        else:
            written = newaddress.in_project(args.path, (*report.hub.nobodys, *report.hub.later))
            report.hub.nobodys = [n for n in report.hub.nobodys if n.name not in written.done]
            report.hub.later = [n for n in report.hub.later if n.name not in written.done]
        data["fix"] = written.to_dict()
        text += ["", *newaddress.lines(written)]
    elif isinstance(report, catalogs.Report):
        text += newaddress.offer((*report.nobodys, *report.later), " --catalog PATH")
    elif isinstance(report, names.Report):
        text += newaddress.offer((*report.hub.nobodys, *report.hub.later))
    if args.json:
        json.dump(data, sys.stdout, indent=2)
        print()
    else:
        print("\n".join(text))
    if report.found:
        return 1
    return 0 if report.complete else 2


def rehearse_main(argv: list[str]) -> int:
    """``depquiet rehearse``: run a program as if it were another day. Exits as the program does."""
    from datetime import date, timedelta

    from depquiet import rehearsal

    parser = argparse.ArgumentParser(
        prog="depquiet rehearse",
        usage="depquiet rehearse [--day DAY] [--gone MODEL] -- COMMAND ...",
        description=(
            "Runs your program as if it were another day: the AI models of OpenAI, Anthropic and "
            "Google that are switched off by then answer 'not found', as their APIs do. The other "
            "calls go on to the real API, with your key and at your cost. If your program has a "
            "guard, give it a text that the guard has to refuse, and see whether it still does."
        ),
        epilog=(
            "The program is reached through the variables that the makers' libraries read: "
            "OPENAI_BASE_URL, ANTHROPIC_BASE_URL and GOOGLE_GEMINI_BASE_URL. A model that is not "
            "in the list at the end did not come this way, and nothing was rehearsed for it."
        ),
    )
    parser.add_argument(
        "--day", metavar="DAY", help="for example 2027-01-14 (default: 30 days from today)"
    )
    parser.add_argument(
        "--gone",
        action="append",
        default=[],
        metavar="MODEL",
        help="one more model to switch off, whatever its day (can be repeated)",
    )
    parser.add_argument("command", nargs=argparse.REMAINDER, help="your program, after --")
    args = parser.parse_args(argv)
    command = args.command[1:] if args.command[:1] == ["--"] else args.command
    if not command:
        parser.error("which program? depquiet rehearse --day 2027-01-14 -- python my_app.py")
    try:
        day = date.fromisoformat(args.day) if args.day else date.today() + timedelta(days=30)
    except ValueError:
        parser.error(f"{args.day} is not a day like 2027-01-14")
    rehearsal.say(f"your program runs as if it were {day.day} {day:%B %Y}")
    try:
        code, seen = rehearsal.run(command, day, args.gone)
    except FileNotFoundError:
        parser.error(f"{command[0]} was not found")
    rehearsal.say(f"the program ended with {code}")
    for line in rehearsal.lines(seen):
        rehearsal.say(line)
    return code


def baseline_main(argv: list[str]) -> int:
    """Create an explicit v2 acceptance document from a completed saved scan."""
    from depquiet.baseline import create_baseline

    parser = argparse.ArgumentParser(prog="depquiet baseline")
    commands = parser.add_subparsers(dest="command", required=True)
    create = commands.add_parser("create", help="Create a scoped instance baseline v2")
    create.add_argument("scan", type=Path, help="Completed depquiet JSON report")
    create.add_argument("--output", "-o", type=Path, required=True)
    create.add_argument("--project-id", help="Explicit stable scope if missing from the report")
    create.add_argument("--reason", default="", help="Reason supplied by the baseline author")
    create.add_argument("--author", default="", help="Author metadata supplied by the caller")
    args = parser.parse_args(argv)
    try:
        if args.scan.resolve() == args.output.resolve():
            raise ValueError("baseline output must differ from its source scan")
        raw = args.scan.read_bytes()
        report = parse_report(raw)
        document = create_baseline(
            report,
            project_id=args.project_id,
            reason=args.reason,
            author=args.author,
            source_scan_sha256=hashlib.sha256(raw).hexdigest(),
            source_scan_hash_kind="file_bytes",
        )
        _write_diff_summary(args.output, json.dumps(document, indent=2, sort_keys=True) + "\n")
    except (OSError, ValueError, TypeError) as exc:
        print(f"Error: cannot create baseline v2: {exc}", file=sys.stderr)
        return 2
    print(
        f"Baseline v2 written to {args.output}: {len(document['accepted'])} accepted contexts, "
        f"{len(document['unaccepted'])} contexts remain unaccepted.",
        file=sys.stderr,
    )
    if not document["accepted"] and document["unaccepted"]:
        # Creation succeeds with nothing accepted: say why, or it reads as done.
        print(
            "Nothing was accepted: baseline v2 accepts npm component evidence only, so this "
            "baseline suppresses no alert. For other scanners, pass the saved scan itself: "
            f"depquiet --baseline {args.scan}",
            file=sys.stderr,
        )
    return 0


def explain_main(argv: list[str]) -> int:
    """Run the `depquiet explain` subcommand. Returns exit code."""
    from depquiet.explain import (
        explain_triage,
        find_cve,
        find_cve_in_json,
        format_explanation,
        format_explanation_json,
    )

    parser = argparse.ArgumentParser(
        prog="depquiet explain",
        description="Explain why a CVE received its verdict.",
    )
    parser.add_argument(
        "cve",
        help="CVE ID to explain (e.g. CVE-2021-44228)",
    )
    parser.add_argument(
        "--from-json",
        type=Path,
        metavar="FILE",
        dest="from_json",
        help="Read from a previous depquiet --json output instead of scanning",
    )
    parser.add_argument(
        "--path",
        type=Path,
        default=Path("."),
        help="Project directory to scan (default: current directory)",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="json_output",
        help="Print machine-readable JSON explanation",
    )
    parser.add_argument(
        "--config",
        type=Path,
        metavar="FILE",
        help="Path to config file (default: .depquiet.yaml in project root)",
    )
    args = parser.parse_args(argv)

    tr = None
    kev_checked: bool | None = False

    if args.from_json:
        # Load from a saved JSON scan
        if not args.from_json.is_file():
            print(f"Error: file not found: {args.from_json}", file=sys.stderr)
            return 1
        try:
            data = json.loads(args.from_json.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            print(f"Error: invalid JSON in {args.from_json}", file=sys.stderr)
            return 1
        try:
            tr = find_cve_in_json(data, args.cve)
            saved = data.get("kev_checked") if isinstance(data, dict) else None
            kev_checked = saved if isinstance(saved, bool) else None
        except (ValueError, TypeError) as exc:
            print(f"Error: invalid saved scan evidence: {exc}", file=sys.stderr)
            return 2
    else:
        # Run a live scan
        config = load_config(args.path, config_path=args.config)
        merged = config.merge_cli()
        result = scan(
            project=args.path,
            epss_threshold=merged.epss_threshold,
            skip_epss=merged.offline,
            template_dirs=merged.template_dirs or None,
            always_flag=merged.always_flag or None,
        )
        if not result.scanned:
            print(f"depquiet: nothing scanned: {result.note}", file=sys.stderr)
            return 2
        # KEV as the project's config asks for it, so explain agrees with the scan.
        if merged.kev or merged.kev_file:
            try:
                catalog = (
                    load_kev_from_file(merged.kev_file)
                    if merged.kev_file
                    else fetch_kev_catalog(offline=merged.offline)
                )
            except (OSError, ValueError) as exc:
                print(f"Error: cannot read KEV file {merged.kev_file}: {exc}", file=sys.stderr)
                return 2
            if catalog is not None:
                apply_kev(result, catalog)
                kev_checked = True
        tr = find_cve(result, args.cve)

    if tr is None:
        print(f"CVE not found: {args.cve}", file=sys.stderr)
        print(
            "Hint: the CVE must appear in your project's vulnerability scan.",
            file=sys.stderr,
        )
        return 1

    exp = explain_triage(tr, kev_checked)

    if args.json_output:
        print(format_explanation_json(exp))
    else:
        print(format_explanation(exp))

    return 0


def stats_main(argv: list[str]) -> int:
    """Run the `depquiet stats` subcommand. Returns exit code."""
    from depquiet.stats import (
        compute_stats,
        format_stats,
        format_stats_json,
        stats_from_json,
    )

    parser = argparse.ArgumentParser(
        prog="depquiet stats",
        description="Show aggregate scan statistics.",
    )
    parser.add_argument(
        "--from-json",
        type=Path,
        metavar="FILE",
        dest="from_json",
        help="Read from a previous depquiet --json output instead of scanning",
    )
    parser.add_argument(
        "--path",
        type=Path,
        default=Path("."),
        help="Project directory to scan (default: current directory)",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="json_output",
        help="Print machine-readable JSON statistics",
    )
    parser.add_argument(
        "--top",
        type=int,
        default=10,
        metavar="N",
        help="Number of top packages to show (default: 10)",
    )
    parser.add_argument(
        "--config",
        type=Path,
        metavar="FILE",
        help="Path to config file (default: .depquiet.yaml in project root)",
    )
    args = parser.parse_args(argv)

    if args.from_json:
        if not args.from_json.is_file():
            print(f"Error: file not found: {args.from_json}", file=sys.stderr)
            return 1
        try:
            data = json.loads(args.from_json.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            print(f"Error: invalid JSON in {args.from_json}", file=sys.stderr)
            return 1
        stats = stats_from_json(data, top_n=args.top)
    else:
        config = load_config(args.path, config_path=args.config)
        merged = config.merge_cli()
        result = scan(
            project=args.path,
            epss_threshold=merged.epss_threshold,
            skip_epss=merged.offline,
            template_dirs=merged.template_dirs or None,
            always_flag=merged.always_flag or None,
        )
        if not result.scanned:
            print(f"depquiet: nothing scanned: {result.note}", file=sys.stderr)
            return 2
        stats = compute_stats(
            result.results,
            result.total_dependencies,
            top_n=args.top,
        )

    if args.json_output:
        print(format_stats_json(stats))
    else:
        print(format_stats(stats))

    return 0


def advisory_main(argv: list[str]) -> int:
    """Run the `depquiet advisory` subcommand. Returns exit code."""
    from depquiet.advisorycheck import check, format_report, load

    parser = argparse.ArgumentParser(
        prog="depquiet advisory",
        description=(
            "Say which published versions a security advisory really flags, and what is wrong "
            "with its range: a fixed version that was never published, a range no version is "
            "in, a Go version no commit has. For maintainers, before or after publishing."
        ),
        epilog=(
            "Exit code: 0 nothing wrong, 1 a problem was found, 2 something could not be "
            "checked. It looks at versions, not at whether the code is vulnerable."
        ),
    )
    parser.add_argument(
        "advisory", nargs="+", help="advisory ID (GHSA-..., GO-..., PYSEC-...) or OSV JSON file"
    )
    parser.add_argument(
        "--json", action="store_true", dest="json_output", help="Print machine-readable JSON"
    )
    args = parser.parse_args(argv)

    reports, failed = [], False
    for source in args.advisory:
        try:
            reports.append(check(load(source)))
        except ValueError as err:
            print(f"Error: {err}", file=sys.stderr)
            failed = True
    if args.json_output:
        print(json.dumps([r.to_dict() for r in reports], indent=2))
    else:
        print("\n\n".join(format_report(r) for r in reports))
    if any(r.problems for r in reports):
        return 1
    return 2 if failed or any(r.unread for r in reports) else 0


def init_main(argv: list[str]) -> int:
    """Run the `depquiet init` subcommand. Returns exit code."""
    from depquiet.init import init_command

    parser = argparse.ArgumentParser(
        prog="depquiet init",
        description="Generate a .depquiet.yaml config for this project, or with --github the "
        "GitHub Actions workflow that opens the fix pull request.",
    )
    parser.add_argument(
        "--path",
        type=Path,
        default=Path("."),
        help="Project directory (default: current directory)",
    )
    parser.add_argument(
        "-y",
        "--yes",
        action="store_true",
        help="Non-interactive mode — accept all defaults",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Overwrite existing .depquiet.yaml",
    )
    parser.add_argument(
        "-o",
        "--output",
        type=Path,
        metavar="FILE",
        help="Write config to FILE instead of <project>/.depquiet.yaml",
    )
    parser.add_argument(
        "--github",
        action="store_true",
        help="Write .github/workflows/depquiet.yml instead: every Monday, one pull request with "
        "the fixes that resolve together (uv, Poetry, npm) and a dashboard issue; on a uv "
        "project with pytest or mypy set up, a fix that breaks them stays out (fix-pr-test)",
    )
    args = parser.parse_args(argv)
    if args.github:
        from depquiet.workflow import write_workflow

        return write_workflow(args.path, force=args.force)
    return init_command(args.path, yes=args.yes, force=args.force, output=args.output)


def _utf8_streams() -> None:
    """Never crash on output encoding.

    Output uses symbols (✅, ⚠️, →) that Windows code pages such as cp1252
    can't encode; with stdout redirected (``depquiet > report.txt``, CI logs)
    Python falls back to that code page and printing raised
    UnicodeEncodeError. Switch non-UTF-8 streams to UTF-8.
    """
    for stream in (sys.stdout, sys.stderr):
        enc = (getattr(stream, "encoding", None) or "").lower().replace("-", "")
        if enc != "utf8" and hasattr(stream, "reconfigure"):
            with contextlib.suppress(ValueError, OSError):
                stream.reconfigure(encoding="utf-8", errors="replace")


ISSUES_URL = "https://github.com/samuelrojas-dev/depquiet/issues/new"
TEST_UV_ONLY = (
    "depquiet: --test works on uv projects for now: this plan was not run against your command."
)


def main(argv: list[str] | None = None) -> int:
    """Run the depquiet CLI. Returns exit code.

    An unexpected error is a bug: it gets one plain message and exit code 3,
    not a traceback (a linked pyproject.toml crashed --fix-plan with a raw
    ValueError, end-to-end review, 2026-11-27). DEPQUIET_DEBUG=1 shows the
    traceback.
    """
    try:
        with outside_a_hook():
            code = _main(argv)
        sys.stdout.flush()
        return code
    except KeyboardInterrupt:
        print("\ndepquiet: interrupted.", file=sys.stderr)
        return 130
    except BrokenPipeError:
        # "depquiet ... | head" closes the output early. Python writes what is left when it ends,
        # and would complain again, so that goes nowhere. 141 is what a shell gives for this.
        with contextlib.suppress(OSError, ValueError):
            os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return 141
    except Exception as exc:
        if os.environ.get("DEPQUIET_DEBUG"):
            raise
        print(
            f"depquiet {__version__}: unexpected error: {type(exc).__name__}: {exc}\n"
            "This is a bug in depquiet, not in your project. Please report it with the "
            f"command you ran: {ISSUES_URL}\n"
            "Run it again with DEPQUIET_DEBUG=1 to see the full traceback.",
            file=sys.stderr,
        )
        return 3


_COMMANDS = (
    *("advisory", "baseline", "diff", "explain", "history", "init", "mcp", "models", "names"),
    *("org", "rehearse", "services", "stats"),
)


def _no_command(word: str) -> int:
    """``depquiet name`` or ``depquiet ./typo``: one line, and not every option there is."""
    near = difflib.get_close_matches(word.lower(), _COMMANDS, 1)
    if Path(word).is_file():
        said = f"{word} is a file. To read the report of a scanner: depquiet --stdin < {word}"
    elif near:
        said = f"there is no command {word}. Did you mean depquiet {near[0]}?"
    else:
        said = f"{word} is not a command and not a directory. See depquiet --help"
    print(f"depquiet: {said}", file=sys.stderr)
    return 2


def _main(argv: list[str] | None = None) -> int:
    _utf8_streams()
    # Dispatch to subcommands before argparse sees them
    effective = argv if argv is not None else sys.argv[1:]
    if effective and effective[0] == "diff":
        return diff_main(effective[1:])
    if effective and effective[0] == "baseline":
        return baseline_main(effective[1:])
    if effective and effective[0] == "init":
        return init_main(effective[1:])
    if effective and effective[0] == "explain":
        return explain_main(effective[1:])
    if effective and effective[0] == "stats":
        return stats_main(effective[1:])
    if effective and effective[0] == "advisory":
        return advisory_main(effective[1:])
    if effective and effective[0] == "org":
        return org_main(effective[1:])
    if effective and effective[0] == "history":
        return history_main(effective[1:])
    if effective and effective[0] == "models":
        return models_main(effective[1:])
    if effective and effective[0] == "services":
        return services_main(effective[1:])
    if effective and effective[0] == "rehearse":
        return rehearse_main(effective[1:])
    if effective and effective[0] == "names":
        return names_main(effective[1:])
    if effective and effective[0] == "mcp":
        # The MCP server (depquiet-mcp), as a subcommand too: registries run a
        # PyPI server as `uvx <package> ...`, which is the `depquiet` script.
        from depquiet.mcp_server import main as mcp_main

        mcp_main()
        return 0

    if effective and not effective[0].startswith("-") and not Path(effective[0]).is_dir():
        return _no_command(effective[0])

    parser = argparse.ArgumentParser(
        prog="depquiet",
        usage="depquiet [options] [directory]\n       depquiet COMMAND ... (see depquiet --help)",
        description=(
            "Tells you what to change to close your dependency alerts, verified with your "
            "project's own resolver (uv, Poetry or npm), and which alerts never reach production."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""common runs:
  depquiet                          scan the project in this directory
  depquiet --json                   machine-readable report
  depquiet --check-fixes            uv: can each fix be installed, and what blocks it
  depquiet --fix-plan plan.diff     uv, Poetry, npm: one verified change for all fixes
  depquiet --fix-plan --apply       uv, Poetry, npm: apply it and relock (undone on failure)
  depquiet --fix-plan --raise-python-floor  uv, Poetry: raise requires-python if a fix needs it
  depquiet --fail-on high           fail CI on high or critical ACTION alerts

other commands:
  depquiet explain <ID>             why one alert got its verdict
  depquiet diff OLD.json NEW.json   new, fixed and changed findings between two scans
  depquiet baseline ...             record accepted findings (see depquiet baseline -h)
  depquiet stats --from-json F      counts by verdict, reason and severity
  depquiet org OWNER                what scanners miss across a GitHub organization's repos
  depquiet history                  did this project ever depend on malware? reads all of git
  depquiet names                    names you ask PyPI or npm for that nobody has there
  depquiet names --scope @SCOPE     who has the names of your npm packages without the scope
  depquiet names --catalog PATH     accounts in your list of plugins that are not on GitHub
  depquiet names --installed        accounts that the code of your packages uses and are not there
  depquiet names --fix              write where GitHub sends the addresses of the accounts not there
  depquiet models                   AI models you ask for that are switched off, or soon will be
  depquiet services                 online services your code calls that shut down, or soon will
  depquiet rehearse -- COMMAND      run your program as if those models were off already
  depquiet advisory <ID|FILE>       which published versions an advisory really flags
  depquiet init                     write a .depquiet.yaml for this project
  depquiet init --github            write the GitHub workflow that opens the fix PR

Python projects need pip-audit (pip install pip-audit) or uv; npm projects need npm.""",
    )
    parser.add_argument("--version", action="version", version=f"depquiet {__version__}")
    parser.add_argument(
        "--project-id", help="Stable project scope for instance baselines and diffs"
    )
    parser.add_argument(
        "--path",
        type=Path,
        default=Path("."),
        help="Project directory to scan (default: current directory)",
    )
    parser.add_argument("directory", nargs="?", type=Path, help="The same as --path")
    parser.add_argument(
        "--offline",
        action="store_true",
        help="Skip EPSS API lookup (fully offline mode)",
    )
    parser.add_argument(
        "--scanner",
        choices=["npm", "pnpm", "pip", "uv"],
        help="Scanner to run when the project has both npm and Python dependencies "
        "(default: every ecosystem the project declares, one run each, merged into one report)",
    )
    parser.add_argument(
        "--sarif",
        type=Path,
        metavar="FILE",
        help="Write SARIF output to FILE",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="json_output",
        help="Print machine-readable JSON to stdout",
    )
    parser.add_argument(
        "--stdin",
        action="store_true",
        help="Read audit JSON from stdin instead of running a scanner",
    )
    parser.add_argument(
        "--from-sbom",
        type=Path,
        metavar="FILE",
        dest="from_sbom",
        help=(
            "Read a CycloneDX or SPDX JSON SBOM as input. "
            "Extracts vulnerabilities or queries OSV.dev for advisories."
        ),
    )
    parser.add_argument(
        "--epss-threshold",
        type=float,
        default=None,
        metavar="N",
        help="Filter alerts whose EPSS score is below N (0-1, e.g. 0.05). Off by default: "
        "EPSS only orders the report, since a low score is about the internet, not your app",
    )
    parser.add_argument(
        "--templates",
        type=Path,
        action="append",
        metavar="DIR",
        help="Extra directory of community templates (can be repeated)",
    )
    parser.add_argument(
        "--sbom",
        type=Path,
        metavar="FILE",
        help="Write CycloneDX 1.5 SBOM to FILE (.json or .xml)",
    )
    parser.add_argument(
        "--sbom-format",
        choices=["json", "xml", "spdx"],
        default=None,
        metavar="FMT",
        help=(
            "SBOM format: json (CycloneDX, default), xml (CycloneDX), "
            "or spdx (SPDX 2.3 JSON). Inferred from --sbom extension if omitted."
        ),
    )
    parser.add_argument(
        "--policy",
        type=Path,
        metavar="FILE",
        help="Path to policy file (default: .depquiet-policy.yaml in project root)",
    )
    parser.add_argument(
        "--config",
        type=Path,
        metavar="FILE",
        help="Path to config file (default: .depquiet.yaml in project root)",
    )
    parser.add_argument(
        "--fix",
        action="store_true",
        help=(
            "Fix the ACTION alerts: in uv, Poetry and npm projects, apply the verified fix "
            "plan (the same as --fix-plan --apply: one version per package, checked together, "
            "no direct dependency moved back). In other projects, list the requirement to "
            "change. Trusted code only, like --fix-plan"
        ),
    )
    parser.add_argument(
        "--check-fixes",
        action="store_true",
        help="For uv projects: ask uv's resolver (uv lock --dry-run) whether each suggested "
        "fix can be installed, and what blocks it if not. Needs uv and network access. "
        "Like uv lock, it may run build hooks: use on trusted code only",
    )
    parser.add_argument(
        "--fix-evidence",
        action="store_true",
        help="Python alerts: read the files each advisory's fix commit changed and say whether "
        "your imports load that code (in the project's .venv). Evidence only: no alert is "
        "filtered. Needs network access (OSV.dev, GitHub; GITHUB_TOKEN raises GitHub's limit)",
    )
    parser.add_argument(
        "--dependabot-check",
        action="store_true",
        help="Say which fixable alerts already have an open Dependabot pull request, which have "
        "none, and whether Dependabot's version updates look stalled (scheduled, yet no pull "
        "request for weeks). Reads .github/dependabot.yml and the repository's pull requests "
        "through GitHub's API, read-only (GITHUB_TOKEN raises the limit)",
    )
    parser.add_argument(
        "--no-corrections",
        action="store_true",
        help="Do not check the lockfiles against the advisory ranges depquiet found wrong "
        "(corrections proposed to GitHub and checked by hand), the Go advisories that name "
        "a module path their major was never published under, and the npm and PyPI packages that "
        "install a program whose advisories name another registry. The check is offline",
    )
    parser.add_argument(
        "--open-ranges",
        action="store_true",
        help="Also list locked releases from the year after an advisory range that names no fix "
        "ended. Scanners report them clean, but nothing shows the fix is in; often it shipped in "
        "the next release and the advisory was never updated, so this is a lead to check, not "
        "a finding. The check is offline",
    )
    parser.add_argument(
        "--range-check",
        action="store_true",
        help="Python projects: find installed releases that an advisory's range leaves out "
        "(it names no patched release and ends below yours) but whose files still have the "
        "code the advisory's fix commit removes. Scanners report those releases clean. Reads "
        "the project's .venv; needs network access (OSV.dev, GitHub)",
    )
    parser.add_argument(
        "--fix-plan",
        nargs="?",
        const="-",
        default=None,
        metavar="FILE",
        help="For uv, Poetry and npm projects: compute the requirement changes that let the "
        "suggested fixes install together, verify them with the project's own resolver on a "
        "copy of the project, and print the diff (or write it to FILE, for git apply) and the "
        "lock command. Changes nothing in the project. Trusted code only, like --check-fixes",
    )
    parser.add_argument(
        "--apply",
        action="store_true",
        help="With --fix-plan: apply the verified plan to the project (edit the requirement "
        "files, then relock with uv, Poetry or npm). If relocking fails, every file is put back "
        "as it was",
    )
    parser.add_argument(
        "--test",
        default=None,
        metavar="COMMAND",
        help="With --fix-plan or --fix, on a uv project: run COMMAND (your tests, a type "
        "check) on a copy of the project, without the plan and with it. If the plan breaks "
        "it, depquiet finds the fix that does, leaves it out with the failing output, and "
        "keeps the rest; --fix applies only a plan COMMAND passes. Runs your project's code, "
        "like your test suite does",
    )
    parser.add_argument(
        "--test-timeout",
        type=int,
        default=1800,
        metavar="SECONDS",
        help="With --test: the longest one run may take (default 1800)",
    )
    parser.add_argument(
        "--fix-filtered",
        action="store_true",
        help="With --check-fixes or --fix-plan: also check and plan the fixes of filtered "
        "alerts (development-only, test-only, ...). depquiet says they need no action, but "
        "Dependabot and other scanners keep them open until the package moves",
    )
    parser.add_argument(
        "--raise-python-floor",
        action="store_true",
        help="With --fix-plan: when a fix needs a newer Python than the project's "
        "requires-python, raise requires-python in the plan to what the fix needs (verified "
        "with uv's or Poetry's resolver). Without it, the plan only reports that option. "
        "Drops support for the older Python versions",
    )
    parser.add_argument(
        "--dashboard",
        type=Path,
        default=None,
        metavar="FILE",
        help="Write every vulnerable package's state as Markdown (the Action's dashboard "
        "issue): fixed by the plan, held back by another package, needs a change in your "
        "project, no fixed release yet, or deprioritized. Uses the --fix-plan result when "
        "there is one",
    )
    parser.add_argument(
        "--fix-plan-report",
        type=Path,
        default=None,
        metavar="FILE",
        help="With --fix-plan: write the plan as Markdown (a pull request description)",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Show what --fix would do (the verified plan) without changing anything",
    )
    parser.add_argument(
        "--license",
        action="store_true",
        dest="license_scan",
        help="Run license compliance analysis on all dependencies",
    )
    parser.add_argument(
        "--ignore",
        type=Path,
        metavar="FILE",
        help="Path to ignore file (default: .depquiet-ignore in project root)",
    )
    parser.add_argument(
        "--summary",
        type=Path,
        metavar="FILE",
        help="Write GitHub-flavored Markdown summary to FILE (for $GITHUB_STEP_SUMMARY)",
    )
    parser.add_argument(
        "--baseline",
        type=Path,
        metavar="FILE",
        help=(
            "Path to a previous depquiet --json output. "
            "Only NEW findings not in the baseline trigger ACTION/REVIEW verdicts."
        ),
    )
    parser.add_argument(
        "--kev",
        action="store_true",
        help=(
            "Check vulnerabilities against the CISA Known Exploited Vulnerabilities "
            "(KEV) catalog. KEV-listed CVEs are auto-escalated to ACTION."
        ),
    )
    parser.add_argument(
        "--kev-file",
        type=Path,
        metavar="FILE",
        help="Path to a local KEV catalog JSON file (for air-gapped environments)",
    )
    parser.add_argument(
        "--html",
        type=Path,
        metavar="FILE",
        help="Write a self-contained interactive HTML report to FILE",
    )
    parser.add_argument(
        "--annotations",
        type=Path,
        metavar="FILE",
        help="Write GitHub Check Run annotations JSON to FILE",
    )
    parser.add_argument(
        "--vex",
        type=Path,
        metavar="FILE",
        help="Write an OpenVEX document to FILE (vulnerability exploitability exchange)",
    )
    parser.add_argument(
        "--fail-on",
        choices=["critical", "high", "moderate", "low", "none"],
        default=None,
        metavar="SEVERITY",
        help=(
            "Exit 1 only when ACTION items at or above SEVERITY exist "
            "(critical, high, moderate, low, none). Default: low (any ACTION fails)."
        ),
    )

    args = parser.parse_args(argv)

    # Flag combinations that cannot work are refused before any scan runs.
    for flag, given in (
        ("--apply", args.apply),
        ("--fix-plan-report", args.fix_plan_report),
        ("--raise-python-floor", args.raise_python_floor),
    ):
        if given and args.fix_plan is None:
            print(f"Error: {flag} needs --fix-plan.", file=sys.stderr)
            return 2
    if args.test is not None and args.fix_plan is None and not (args.fix or args.dry_run):
        print("Error: --test needs --fix-plan or --fix.", file=sys.stderr)
        return 2
    if args.fix_filtered and not (args.check_fixes or args.fix_plan is not None):
        print("Error: --fix-filtered needs --check-fixes or --fix-plan.", file=sys.stderr)
        return 2
    if args.directory is None and args.fix_plan and Path(args.fix_plan).is_dir():
        args.directory, args.fix_plan = Path(args.fix_plan), "-"  # --fix-plan ./my-app
    if args.directory is not None:
        if args.path != Path("."):
            print(f"Error: two directories: {args.path} and {args.directory}.", file=sys.stderr)
            return 2
        args.path = args.directory
    if not args.path.exists():
        print(f"Error: {args.path}: no such directory.", file=sys.stderr)
        return 2
    # --fix applies the verified plan where the project has one: one version per
    # package, the fixes checked together, never a direct dependency moved back.
    # One upgrade per alert moved semgrep back 51 releases, and soupsieve below
    # a fix it then reported as done (depquiet-floor-test, 2026-11-27).
    fix_via_plan = bool(
        (args.fix or args.dry_run) and args.fix_plan is None and _has_planned_lock(args.path)
    )
    if fix_via_plan:
        args.fix_plan = "-"
        args.apply = args.fix and not args.dry_run

    # Load project config file
    try:
        config = load_config(args.path, config_path=args.config)
    except ValueError as exc:
        print(f"Error: invalid project configuration: {exc}", file=sys.stderr)
        return 2

    # CLI flags override config; None means not passed (EPSS filtering off
    # unless the config turns it on).
    cli_threshold: float | None = args.epss_threshold
    if cli_threshold is not None and not 0.0 <= cli_threshold <= 1.0:
        # EPSS is a probability: 5 would filter every scored alert as low.
        parser.error(
            f"--epss-threshold {cli_threshold:g}: EPSS is a probability between 0 and 1 "
            "(0.05 for 5%%)"
        )

    # Detect which CLI flags were explicitly passed (vs argparse defaults)
    _raw = argv if argv is not None else sys.argv[1:]

    def _has(flag: str) -> bool:
        return flag in _raw or any(arg.startswith(flag + "=") for arg in _raw)

    merged = config.merge_cli(
        project_id=args.project_id,
        epss_threshold=cli_threshold,
        template_dirs=args.templates,
        offline=args.offline,
        fail_on=args.fail_on if _has("--fail-on") else None,
        kev=args.kev if _has("--kev") else False,
        kev_file=args.kev_file if _has("--kev-file") else None,
        license_scan=args.license_scan if _has("--license") else False,
        policy=args.policy if _has("--policy") else None,
        ignore=args.ignore if _has("--ignore") else None,
        baseline=args.baseline if _has("--baseline") else None,
        sarif=args.sarif if _has("--sarif") else None,
        html=args.html if _has("--html") else None,
        summary=args.summary if _has("--summary") else None,
        sbom=args.sbom if _has("--sbom") else None,
        sbom_format=args.sbom_format if _has("--sbom-format") else None,
        vex=args.vex if _has("--vex") else None,
        annotations=args.annotations if _has("--annotations") else None,
    )
    try:
        if merged.project_id or args.project_id is not None:
            validate_project_id(merged.project_id)
    except ValueError as exc:
        print(f"Error: invalid project scope: {exc}", file=sys.stderr)
        return 2

    # Read piped input or SBOM file
    audit_json: dict[str, Any] | None = None
    # Unreadable input is exit 2, never 1: 1 means "findings", and a CI step
    # that tolerates findings would pass a scan that never happened.
    if args.from_sbom:
        if not args.from_sbom.is_file():
            print(f"Error: file not found: {args.from_sbom}", file=sys.stderr)
            return 2
        try:
            audit_json = json.loads(args.from_sbom.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError):
            print(f"Error: invalid JSON in {args.from_sbom}", file=sys.stderr)
            return 2
        if not isinstance(audit_json, dict):
            print(
                f"Error: {args.from_sbom} is not an SBOM (expected a JSON object)", file=sys.stderr
            )
            return 2
    elif args.stdin:
        try:
            raw = _read_stdin_report(sys.stdin.read())
        except json.JSONDecodeError:
            print("Error: invalid JSON on stdin", file=sys.stderr)
            return 2
        if not isinstance(raw, (dict, list)):
            print("Error: stdin is not a scanner report (expected a JSON object)", file=sys.stderr)
            return 2
        if isinstance(raw, list):
            wrapped = _wrap_report_list(raw)
            if wrapped is None:
                print(
                    "Error: stdin is a JSON array that is neither Dependabot alerts nor "
                    "snyk test --all-projects output",
                    file=sys.stderr,
                )
                return 2
            audit_json = wrapped
        else:
            audit_json = raw

    # Load policy (from CLI, config, or project default)
    policy = load_policy(args.path, policy_path=merged.policy)

    # Run scan
    result = scan(
        project=args.path,
        epss_threshold=merged.epss_threshold,
        skip_epss=merged.offline,
        template_dirs=merged.template_dirs or None,
        audit_json=audit_json,
        always_flag=merged.always_flag or None,
        policy=policy,
        scanner=args.scanner,
    )
    result.project_id = merged.project_id
    if not result.scanned:
        print(f"depquiet: nothing scanned: {result.note}", file=sys.stderr)
        return 2

    # Notes about the scan are printed after the report, so the report's
    # header comes first: notices to stdout (text output only), warnings to
    # stderr (seen with --json too). Errors that stop the run print at once.
    notices: list[str] = []
    warnings: list[str] = []

    # Which Pythons each vulnerable copy serves, in a lock forked by Python version.
    if apply_python_scopes(result, args.path):
        notices.append(scope_summary(result))

    # Apply suppressions (from CLI, config, or project default)
    ignore_file = load_ignore(args.path, ignore_path=merged.ignore)
    if ignore_file is not None:
        apply_ignores(result, ignore_file)

    # Apply baseline — demote known findings to FILTERED
    if merged.baseline:
        try:
            baseline_keys = load_baseline(merged.baseline)
            bl = apply_baseline(result, baseline_keys, source_path=str(merged.baseline))
        except (OSError, ValueError, TypeError) as exc:
            print(f"Error: cannot apply baseline: {exc}", file=sys.stderr)
            return 2
        known = (
            "1 known finding" if bl.known_findings == 1 else f"{bl.known_findings} known findings"
        )
        new = (
            "1 new finding remains"
            if bl.new_findings == 1
            else f"{bl.new_findings} new findings remain"
        )
        notices.append(f"📊 Baseline: {known} suppressed, {new}")

    # Apply KEV escalation — auto-escalate actively exploited CVEs
    if merged.kev or merged.kev_file:
        kev_catalog: KevCatalog | None
        if merged.kev_file:
            try:
                kev_catalog = load_kev_from_file(merged.kev_file)
            except (OSError, ValueError) as exc:
                print(f"Error: cannot read KEV file {merged.kev_file}: {exc}", file=sys.stderr)
                return 2
        else:
            kev_catalog = fetch_kev_catalog(offline=merged.offline)
        if kev_catalog is not None:
            kev_result = apply_kev(result, kev_catalog)
            result.kev_checked = True
            parts = [f"🛡️  KEV: {kev_result.kev_matches} of {kev_result.total_checked}"]
            parts[0] += " CVEs on the CISA KEV catalog"
            if kev_result.escalated > 0:
                parts.append(f"{kev_result.escalated} escalated to ACTION")
            notices.append(" — ".join(parts))
            if kev_result.unchecked:
                n = kev_result.unchecked
                one = n == 1
                warnings.append(
                    f"⚠️  KEV: {n} {_plural(n, 'advisory')} {'has' if one else 'have'} no CVE id, "
                    f"and KEV lists CVE ids only: {'it was' if one else 'they were'} not checked "
                    "against it."
                )
        else:
            why = "offline with no cache" if merged.offline else "download failed, no cache"
            warnings.append(f"⚠️  KEV catalog unavailable ({why}); KEV was not checked")

    # A per-package cut-off older than the project's own cooldown holds that
    # package back, possibly on a vulnerable release. Checked on every scan:
    # it only reads the project's config.
    for package, entry, cutoff in stale_exemptions(args.path):
        warnings.append(
            f"⚠️  exclude-newer-package holds {package} at releases before {entry}, older "
            f"than your cooldown's cut-off ({cutoff}): uv keeps {package} on old releases. "
            "Remove the entry."
        )

    if result.cve_lookups_failed:
        n = result.cve_lookups_failed
        they, them = ("it has", "it") if n == 1 else ("they have", "them")
        warnings.append(
            f"⚠️  Could not look up the CVE id of {n} {_plural(n, 'advisory')} "
            f"(OSV.dev unreachable): {they} no EPSS score and KEV cannot match {them}."
        )
    if result.epss_lookups_failed:
        n = result.epss_lookups_failed
        warnings.append(
            f"⚠️  EPSS unavailable for {n} {_plural(n, 'CVE')} (api.first.org unreachable or "
            "answered with an error): the report is not ordered by their EPSS score."
        )

    fix_plan = None
    applied = False
    if args.check_fixes or args.fix_plan is not None:
        flag = (
            "--fix"
            if fix_via_plan
            else "--fix-plan"
            if args.fix_plan is not None
            else "--check-fixes"
        )
        own = _alerts_of(result, "npm" if is_npm_project(args.path) else "uv")
        if merged.offline:
            warnings.append(f"depquiet: {flag} needs network access; skipped (--offline).")
        elif is_npm_project(args.path):
            # npm: the plan is the check, verified with npm on a copy.
            if args.fix_plan is not None:
                fix_plan = build_npm_plan(own, args.path, include_filtered=args.fix_filtered)
                if args.test is not None:
                    warnings.append(TEST_UV_ONLY)
            else:
                warnings.append(
                    "depquiet: --check-fixes works on uv projects; for an npm project use "
                    "--fix-plan, which verifies the fixes with npm on a copy."
                )
        elif is_poetry_project(args.path):
            # Poetry has no per-fix dry run to report on: the plan is the check.
            if args.fix_plan is not None:
                fix_plan = build_poetry_plan(
                    own,
                    args.path,
                    include_filtered=args.fix_filtered,
                    raise_python_floor=args.raise_python_floor,
                )
                if args.test is not None:
                    warnings.append(TEST_UV_ONLY)
            else:
                warnings.append(
                    "depquiet: --check-fixes works on uv projects; for a Poetry project use "
                    "--fix-plan, which verifies the fixes with Poetry's resolver."
                )
        else:
            checks, check_note = check_fixes(own, args.path, include_filtered=args.fix_filtered)
            if check_note and args.fix_plan is not None and not (args.path / "uv.lock").exists():
                check_note = FIX_PLAN_UNSUPPORTED  # --fix-plan also covers Poetry
            if check_note:
                warnings.append(f"depquiet: {check_note.replace('--check-fixes', flag)}")
            elif args.fix_plan is not None:
                fix_plan = build_fix_plan(
                    own,
                    args.path,
                    checks,
                    raise_python_floor=args.raise_python_floor,
                    include_filtered=args.fix_filtered,
                    test_command=args.test,
                    test_timeout=args.test_timeout,
                )

    if args.fix_evidence:
        if _offline_blocks_fix_evidence(merged):
            warnings.append("depquiet: --fix-evidence needs network access; skipped (--offline).")
        else:
            found = collect_fix_evidence(result, args.path)
            for tr in result.results:
                tr.fix_evidence = found.get(id(tr))
            line = fix_evidence_summary(found.values())
            if line:
                notices.append(line)
            elif not found:
                warnings.append("depquiet: --fix-evidence reads Python alerts; there are none.")

    in_sbom: list[tuple[str, str, str]] = []
    if isinstance(audit_json, dict) and (is_cyclonedx(audit_json) or is_spdx(audit_json)):
        in_sbom = SbomParser.extract_packages(audit_json)
    in_lockfiles = parse_lockfiles(args.path)
    apps = applications.among(in_sbom or in_lockfiles)
    if not in_sbom:
        apps += applications.at(args.path)
    apps = applications.distinct(apps)
    checked = bool(in_sbom) or (audit_json is None and "osv" in result.package_manager.split("+"))
    counts = Counter(tr.vuln.application for tr in result.results if tr.vuln.application)
    if checked:
        notices.extend(applications.lines(apps, counts))
    elif audit_json is not None:
        notices.extend(applications.not_in_report(apps))
    if audit_json is None and (line := applications.unread(args.path)):
        notices.append(line)

    corrections: list[Correction] | None = None
    if not args.no_corrections:
        locked = in_lockfiles + parse_runtimes(args.path) + in_sbom
        corrections = without_test_browsers(check_corrections(locked), args.path, locked)
        corrections = without_alerts(corrections, (tr.vuln for tr in result.results), locked)
        corrections = with_go_imports(corrections, args.path)
        notices.extend(correction_lines(corrections))
        result.alerted |= {package_key(c.package, c.ecosystem) for c in corrections}

    open_ranges: list[OpenRange] | None = None
    if args.open_ranges:
        open_ranges = check_open_ranges(in_lockfiles)
        notices.extend(open_range_lines(open_ranges))

    range_check: list[Missed] | None = None
    if args.range_check:
        python = {"pip", "uv", "poetry"} & set(result.package_manager.split("+"))
        lockfiles = [n for n in LOCK_ECOSYSTEMS if (args.path / n).is_file()]
        if _offline_blocks_fix_evidence(merged):
            warnings.append("depquiet: --range-check needs network access; skipped (--offline).")
        elif not python and not lockfiles:
            warnings.append(
                "depquiet: --range-check reads Python environments, Cargo.lock, go.mod and "
                "composer.lock; this project has none of them."
            )
        else:
            range_check = []
            if python:
                python_found = collect_range_check(args.path)
                if python_found is None:
                    warnings.append(
                        "depquiet: --range-check could not read the project's Python "
                        "releases; the Python part was skipped."
                    )
                else:
                    range_check += python_found
            if lockfiles:
                range_check += collect_lock_range_check(args.path)
            notices.extend(range_check_lines(range_check))

    dependabot: DependabotStatus | None = None
    if args.dependabot_check:
        if _offline_blocks_fix_evidence(merged):
            warnings.append(
                "depquiet: --dependabot-check needs network access; skipped (--offline)."
            )
        else:
            fixable = [
                tr.vuln.fix_package or tr.vuln.package
                for tr in result.results
                if tr.verdict.value == "action" and tr.vuln.fix_version
            ]
            dependabot = check_dependabot(args.path, result.package_manager, fixable)
            notices.extend(dependabot.lines())

    # Compute license data before serializing so --json emits one document.
    license_report = None
    if merged.license or args.license_scan:
        license_report = scan_licenses(
            args.path, package_manager=result.package_manager, offline=merged.offline
        )

    # Output
    if args.json_output:
        _print_json(
            result,
            license_report=license_report,
            fix_plan=fix_plan,
            range_check=range_check,
            corrections=corrections,
            open_ranges=open_ranges,
            dependabot=dependabot,
            apps=apps if checked else None,
        )
    else:
        print_scan_result(result, plan_follows=fix_plan is not None, missed=len(corrections or []))
        if fix_plan is None and not args.check_fixes and not (args.fix or args.dry_run):
            hint = _plan_hint(result, args.path)
            if hint:
                notices.append(hint)
        # The report ends with a blank line: one note per line after it.
        for notice in notices:
            print(notice)
    if warnings:
        print("", file=sys.stderr)
        for warning in warnings:
            print(warning, file=sys.stderr)
    if ignore_file is not None:
        print_ignore_warnings(ignore_file)
    if fix_plan is not None:
        # The scan report goes to stdout, the plan to stderr: flush first, so a
        # run saved with 2>&1 keeps the report above the plan.
        sys.stdout.flush()
        # "Running:" only for a plan that runs: --test can stop it (Not applied, below).
        applying = bool(args.apply and fix_plan.included) and not (
            fix_plan.tested is not None and not fix_plan.tested.confirms
        )
        print_fix_plan(fix_plan, sys.stderr, applying=applying)
        if fix_plan.diff and args.fix_plan != "-":
            Path(args.fix_plan).write_text(fix_plan.diff, encoding="utf-8")
            print(
                f"   Diff written to {args.fix_plan} (apply with: git apply {args.fix_plan})",
                file=sys.stderr,
            )
        elif fix_plan.diff and not args.json_output and not fix_via_plan:
            print(fix_plan.diff)
        elif fix_plan.included and args.fix_plan != "-":
            print(
                f"   No requirement changes: only the lockfile moves, so {args.fix_plan} was "
                "not written. The command above makes the whole change.",
                file=sys.stderr,
            )
        unconfirmed = bool(fix_plan.tested and not fix_plan.tested.confirms)
        # A plan that will not be applied gets no pull request description: the
        # Action opens its pull request from that file.
        if (
            args.fix_plan_report is not None
            and fix_plan.included
            and not (args.apply and unconfirmed)
        ):
            args.fix_plan_report.write_text(
                fix_plan_markdown(fix_plan, _alerts_of(result, fix_plan.tool), __version__),
                encoding="utf-8",
            )
        if not fix_plan.included:
            # Asked for files, got none: say so, instead of leaving the user to look
            # for a plan.md that was never written.
            unwritten = [
                str(f)
                for f in (
                    args.fix_plan if args.fix_plan != "-" else None,
                    args.fix_plan_report,
                )
                if f is not None
            ]
            if unwritten:
                files = " and ".join(unwritten)
                verb = "were" if len(unwritten) > 1 else "was"
                print(
                    f"   Nothing in the plan yet, so {files} {verb} not written.", file=sys.stderr
                )
        if args.apply and fix_plan.included and unconfirmed:
            print(
                "   Not applied: your command did not confirm the plan (see above). Run without "
                "--test to apply it anyway.",
                file=sys.stderr,
            )
        elif args.apply and fix_plan.included:
            lockfile = lockfile_name(fix_plan.tool)
            problem = apply_fix_plan(fix_plan, args.path)
            if problem:
                print(
                    f"Error: {'--fix' if fix_via_plan else '--apply'}: {problem}", file=sys.stderr
                )
                return 2
            applied = True
            changed = (
                f"the files above are edited and {lockfile} is updated"
                if fix_plan.edits
                else (f"{lockfile} is updated")
            )
            if fix_plan.tested is not None:
                print(
                    f"   Applied: {changed}. `{fix_plan.tested.command}` passed with it on a copy.",
                    file=sys.stderr,
                )
            else:
                print(f"   Applied: {changed}. Run your tests before you commit.", file=sys.stderr)
            if fix_via_plan:
                left = _still_open(result, fix_plan)
                print(
                    f"   Still open: {len(left)} {_plural(len(left), 'alert')} the plan does not "
                    "fix (left out above). Scan again to confirm what is closed."
                    if left
                    else "   Every ACTION alert is in the applied plan. Scan again to confirm.",
                    file=sys.stderr,
                )
            else:
                print(
                    "   The exit code reports the alerts found before the plan was applied; "
                    "scan again to see what is left.",
                    file=sys.stderr,
                )
    if merged.sarif:
        write_sarif(result, merged.sarif, range_check)

    if merged.sbom:
        sbom_fmt = merged.sbom_format
        if sbom_fmt is None:
            name_lower = merged.sbom.name.lower()
            if name_lower.endswith(".spdx.json") or name_lower.endswith(".spdx"):
                sbom_fmt = "spdx"
            elif merged.sbom.suffix.lower() == ".xml":
                sbom_fmt = "xml"
            else:
                sbom_fmt = "json"
        # The inventory comes from the input: the SBOM read with --from-sbom, or
        # the project's lockfiles. Without either, only the packages with an
        # alert are known, and the warning says so.
        unreadable: list[str] = []
        if args.from_sbom and isinstance(audit_json, dict):
            inventory = SbomParser.extract_packages(audit_json)
        else:
            inventory = parse_lockfiles(args.path, unreadable)
        write_sbom(result, merged.sbom, fmt=sbom_fmt, packages=inventory or None)
        if not inventory or unreadable:
            why = (
                f"could not read {', '.join(unreadable)}"
                if unreadable
                else "no lockfile depquiet can read was found"
            )
            print(
                f"⚠️  {merged.sbom}: {why}, so the SBOM lists only the packages with an "
                "alert, not a full inventory.",
                file=sys.stderr,
            )

    if args.dashboard is not None:
        import datetime
        import os

        from depquiet.dashboard import dashboard_markdown

        # The Action fills in the fix pull request's link once it exists.
        keep = os.environ.get("DEPQUIET_DASHBOARD_PR_PLACEHOLDER") == "1"
        npm_versions: dict[str, str] = {}
        if (args.path / "package-lock.json").is_file():
            from depquiet.npmplan import _packages as npm_lock_packages

            try:
                npm_versions = {
                    key.removeprefix("node_modules/").lower(): str(info.get("version", ""))
                    for key, info in npm_lock_packages(args.path).items()
                    if key.startswith("node_modules/") and "/node_modules/" not in key
                }
            except (OSError, ValueError):
                npm_versions = {}
        args.dashboard.write_text(
            dashboard_markdown(
                result,
                fix_plan,
                __version__,
                datetime.date.today().isoformat(),
                pr_line=None
                if keep
                else "Apply it with `depquiet --fix-plan --apply`, or let the Action's "
                "`fix-pr` open the pull request.",
                installed=npm_versions,
            ),
            encoding="utf-8",
        )

    if merged.summary:
        write_summary(
            result,
            merged.summary,
            range_check,
            dependabot.lines() if dependabot is not None else None,
            corrections,
        )

    if merged.html:
        write_html(result, merged.html)

    if merged.annotations:
        ann_report = build_annotations(result)
        write_annotations(ann_report, merged.annotations)

    if merged.vex:
        vex_doc = build_vex(result)
        write_vex(vex_doc, merged.vex)

    # License compliance (from CLI or config)
    if license_report is not None:
        if not args.json_output:
            print_license_report(license_report)
        if license_report.has_issues:
            return 1

    # Auto-fix
    if fix_via_plan:
        if applied and fix_plan is not None:
            return 1 if _fails(_still_open(result, fix_plan), merged.fail_on) else 0
        # A dry run, or nothing applied: the alerts found are all still there.
        return 1 if _should_fail(result, merged.fail_on) else 0
    if args.fix or args.dry_run:
        fix_report = apply_fixes(result, args.path, dry_run=args.dry_run)
        print_fix_report(fix_report, dry_run=args.dry_run)
        if args.dry_run:
            # A dry run changes nothing: the alerts found are all still there.
            return 1 if _should_fail(result, merged.fail_on) else 0
        # After fixing, only fail if there are still unfixed ACTION items
        remaining = len(fix_report.failed) + len(fix_report.skipped) + len(fix_report.manual)
        if remaining > 0:
            return 1
        return 0

    # Exit code: 1 if ACTION items meet the severity threshold
    # --fail-on / config fail_on controls the minimum severity that triggers failure
    if _should_fail(result, merged.fail_on):
        return 1
    return 0


# Scanners whose report says whether a package is a direct dependency. The
# others (pip-audit, uv audit, OSV, Grype, Dependabot) leave a placeholder.
_SCANNERS_KNOWING_DIRECT = frozenset({"npm", "pnpm"})


def _is_direct(tr: Any, package_manager: str) -> bool | None:
    """Direct dependency or not, from the dependency graph first; None when unknown."""
    if tr.dependency_type in ("direct", "transitive"):
        return bool(tr.dependency_type == "direct")
    if (tr.vuln.package_manager or package_manager) in _SCANNERS_KNOWING_DIRECT:
        return bool(tr.vuln.is_direct)
    return None


def _wrap_report_list(items: list[Any]) -> dict[str, Any] | None:
    """The report a JSON array on stdin stands for, or None when it is not one.

    Two scanners print arrays: the Dependabot alerts API (one alert per item)
    and ``snyk test --all-projects --json`` (one report per project).
    """
    rows = [item for item in items if isinstance(item, dict)]
    if len(rows) != len(items):
        return None
    if all("security_advisory" in row or "dependency" in row for row in rows):
        return {"alerts": rows}
    if rows and all(isinstance(row.get("vulnerabilities"), list) for row in rows):
        managers = {str(row.get("packageManager", "")) for row in rows} - {""}
        return {
            "packageManager": managers.pop() if len(managers) == 1 else "multiple",
            "vulnerabilities": [v for row in rows for v in row["vulnerabilities"]],
        }
    return None


def _read_stdin_report(text: str) -> Any:
    """One JSON report from stdin, including paginated API output.

    ``gh api --paginate`` prints each page as its own JSON array, back to back,
    and ``--slurp`` wraps the pages in one array: both become a single list.
    """
    try:
        value = json.loads(text)
    except json.JSONDecodeError:
        decoder = json.JSONDecoder()
        pages: list[Any] = []
        at = 0
        while True:
            while at < len(text) and text[at].isspace():
                at += 1
            if at == len(text):
                break
            page, at = decoder.raw_decode(text, at)
            pages.append(page)
        # govulncheck -format json prints one object per message.
        stream = wrap_messages(pages)
        if stream is not None:
            return stream
        if len(pages) < 2 or not all(isinstance(p, list) for p in pages):
            raise
        return [item for page in pages for item in page]
    if isinstance(value, list) and value and all(isinstance(p, list) for p in value):
        return [item for page in value for item in page]
    if isinstance(value, dict) and "config" in value:
        return wrap_messages([value]) or value
    return value


def _plural(n: int, word: str) -> str:
    """``word`` or its plural for a count: 1 advisory, 2 advisories."""
    if n == 1:
        return word
    return word[:-1] + "ies" if word.endswith("y") else word + "s"


# Severity ordering: critical > high > moderate > low > info
_SEVERITY_RANK: dict[str, int] = {
    "critical": 4,
    "high": 3,
    "moderate": 2,
    "low": 1,
    "info": 0,
}


_PLAN_RESOLVERS = (("uv.lock", "uv"), ("poetry.lock", "Poetry"), ("package-lock.json", "npm"))


def _plan_resolver(project: Path) -> str:
    """The resolver a verified plan uses here ("uv", "Poetry", "npm"), or "" if none."""
    return next((name for lock, name in _PLAN_RESOLVERS if (project / lock).is_file()), "")


def _has_planned_lock(project: Path) -> bool:
    """Whether --fix can apply a verified plan here: uv, Poetry or npm."""
    return bool(_plan_resolver(project))


def _alerts_of(result: ScanResult, tool: str) -> ScanResult:
    """``result`` with only the alerts of the lockfile that ``tool`` changes: a crate or a gem
    can have the name of a Python or npm package."""
    if "+" not in result.package_manager:
        registry = "npm" if tool == "npm" else "PyPI"
        own = [r for r in result.results if r.vuln.registry in ("", registry)]
        return result if len(own) == len(result.results) else replace(result, results=own)
    managers = {"npm"} if tool == "npm" else {"pip", "uv", "poetry"}
    own = [r for r in result.results if r.vuln.package_manager in managers]
    return replace(result, results=own)


def _still_open(result: ScanResult, plan: FixPlan) -> list[TriageResult]:
    """ACTION alerts the plan does not fully fix."""
    names = {_pep503(i.package) for i in plan.included if not (i.partial or i.forked_below)}
    own = _alerts_of(result, plan.tool).action
    fixed = {id(r) for r in own if _pep503(r.vuln.package) in names}
    return [r for r in result.action if id(r) not in fixed]


def _plan_hint(result: ScanResult, project: Path) -> str:
    """The next step after a scan with fixable alerts: the verified plan.

    A first scan ended on the alert list, and nothing said that depquiet can
    work out the change that closes them (end-to-end review, 2026-11-27).
    """
    resolver = _plan_resolver(project)
    if not resolver or not any(r.vuln.fix_version for r in _alerts_of(result, resolver).action):
        return ""
    # In a report on several ecosystems the plan covers one lockfile.
    which = "these" if "+" not in result.package_manager else "the npm"
    if resolver != "npm" and which != "these":
        which = "the Python"
    return (
        f"➡️  Next: depquiet --fix-plan works out one change for {which} alerts and checks it "
        f"with {resolver} on a copy of the project. It changes nothing; depquiet --fix applies it."
    )


def _should_fail(result: ScanResult, fail_on: str | None) -> bool:
    """Check whether any ACTION items meet the severity threshold.

    When fail_on is None (default), any ACTION item triggers failure.
    When fail_on is "none", the build never fails on findings.
    Otherwise, only ACTION items at or above the specified severity count.
    """
    return _fails(result.action, fail_on)


def _fails(action: list[TriageResult], fail_on: str | None) -> bool:
    """Whether these ACTION alerts meet the --fail-on threshold."""
    if fail_on == "none":
        return False

    if not action:
        return False

    if fail_on is None:
        # Default: any ACTION item triggers failure
        return True

    threshold = _SEVERITY_RANK.get(fail_on, 1)
    unknown = 0
    for tr in action:
        if tr.vuln.malware:
            return True
        if not tr.vuln.severity_known:
            # pip-audit and uv audit give no severity: a placeholder must not
            # let a critical advisory through a "high" gate.
            unknown += 1
            continue
        rank = _SEVERITY_RANK.get(tr.vuln.severity.value, 0)
        if rank >= threshold:
            return True
    if unknown:
        alerts = "1 ACTION alert comes" if unknown == 1 else f"{unknown} ACTION alerts come"
        print(
            f"depquiet: --fail-on {fail_on}: {alerts} without a severity from the scanner "
            "(pip-audit and uv audit report none), so they count as meeting the threshold.",
            file=sys.stderr,
        )
        return True
    return False


def _offline_blocks_fix_evidence(merged: Any) -> bool:
    """--offline: the evidence needs OSV.dev and GitHub."""
    return bool(merged.offline)


def _print_json(
    result: ScanResult,
    *,
    license_report: LicenseReport | None = None,
    fix_plan: FixPlan | None = None,
    range_check: list[Missed] | None = None,
    corrections: list[Correction] | None = None,
    open_ranges: list[OpenRange] | None = None,
    dependabot: DependabotStatus | None = None,
    apps: list[applications.Application] | None = None,
) -> None:
    """Print machine-readable JSON output."""
    results_list: list[dict[str, Any]] = []
    out: dict[str, Any] = {
        "project": result.project_path,
        "project_id": result.project_id,
        "package_manager": result.package_manager,
        "total_dependencies": result.total_dependencies,
        "scanned": result.scanned,
        "partial": result.partial,
        "note": result.note,
        # Whether KEV was checked: without it, no "kev" entry means unknown.
        "kev_checked": result.kev_checked,
        # Null when the input does not list the packages (a piped npm, Trivy or SARIF report).
        "packages": result.counts,
        "not_checked": [one.to_dict() for one in result.not_checked],
        "checked_in_code": [one.to_dict() for one in result.checked_in_code],
        "summary": {
            "total": len(result.results),
            "action": len(result.action),
            "review": len(result.review),
            "filtered": len(result.filtered),
            "filter_rate": round(result.filter_rate, 1),
            "malware": len(result.malware),
        },
        "results": results_list,
    }
    for tr in result.results:
        entry: dict[str, Any] = {
            # Only in a report that merges ecosystems ("npm+pip"): who reported it.
            **({"package_manager": tr.vuln.package_manager} if tr.vuln.package_manager else {}),
            **({"ecosystem": tr.vuln.ecosystem} if tr.vuln.ecosystem else {}),
            "cve": tr.vuln.cve,
            "package": tr.vuln.package,
            "version": tr.vuln.version,
            "version_kind": tr.vuln.version_kind,
            "advisory_range": tr.vuln.advisory_range,
            "components": [component.to_dict() for component in tr.vuln.components],
            "component_notes": list(tr.vuln.component_notes),
            "component_resolution_complete": tr.vuln.component_resolution_complete,
            "severity": tr.vuln.severity_label,
            **({} if tr.vuln.severity_known else {"severity_known": False}),
            **({"aliases": tr.vuln.aliases} if tr.vuln.aliases else {}),
            **({"outside_range": tr.vuln.outside_range} if tr.vuln.outside_range else {}),
            **({"wrong_package": tr.vuln.wrong_package} if tr.vuln.wrong_package else {}),
            **({"application": tr.vuln.application} if tr.vuln.application else {}),
            **({"advisory_name": tr.vuln.advisory_name} if tr.vuln.advisory_name else {}),
            **({"manifest": tr.vuln.manifest} if tr.vuln.manifest else {}),
            **({"malware": True} if tr.vuln.malware else {}),
            **({"malware_doubt": tr.vuln.malware_doubt} if tr.vuln.malware_doubt else {}),
            **({"locked_from": tr.vuln.locked_from} if tr.vuln.locked_from else {}),
            **({"from_fork": True} if tr.vuln.from_fork else {}),
            **({"by_code": True} if tr.vuln.by_code else {}),
            **({"fix_reading": tr.vuln.fix_reading.to_dict()} if tr.vuln.fix_reading else {}),
            "title": tr.vuln.title,
            "url": tr.vuln.url,
            "verdict": tr.verdict.value,
            "reasons": [r.value for r in tr.reasons],
            "epss_score": tr.epss_score,
            "epss_percentile": tr.epss_percentile,
            "is_dev": tr.vuln.is_dev,
            "is_direct": _is_direct(tr, result.package_manager),
            "fix_version": tr.vuln.fix_version,
            **({"upgrade_to": tr.vuln.upgrade_to} if tr.vuln.upgrade_to else {}),
            **({"upgrade_leaves": tr.vuln.upgrade_leaves} if tr.vuln.upgrade_leaves else {}),
            "fix_package": tr.vuln.fix_package,
            "reachable_imports": tr.reachable_imports,
            "dependency_type": tr.dependency_type,
            "introduced_by": tr.introduced_by,
            "own_parents": tr.own_parents,
            "python_scope": f"<{tr.python_scope}" if tr.python_scope else None,
            "template_id": tr.template_id,
            "template_reason": tr.template_reason,
            "assessment": assess_finding(tr).to_dict(),
            "evidence": asdict(tr.evidence),
            "decision_trace": decision_trace_to_json(tr),
            **({"fix_check": tr.fix_check.to_dict()} if tr.fix_check is not None else {}),
            **({"fix_evidence": tr.fix_evidence.to_dict()} if tr.fix_evidence is not None else {}),
        }
        if tr.kev_entry is not None:
            entry["kev"] = {
                "vendor": tr.kev_entry.vendor,
                "product": tr.kev_entry.product,
                "name": tr.kev_entry.name,
                "description": tr.kev_entry.description,
                "date_added": tr.kev_entry.date_added,
                "due_date": tr.kev_entry.due_date,
                "required_action": tr.kev_entry.required_action,
                "ransomware_use": tr.kev_entry.ransomware_use,
            }
        results_list.append(entry)

    if license_report is not None:
        out["license"] = _license_json(license_report)
    if fix_plan is not None:
        out["fix_plan"] = fix_plan.to_dict()
    if range_check is not None:
        out["range_check"] = [m.to_dict() for m in range_check]
    if apps:
        alerts = Counter(tr.vuln.application for tr in result.results)
        out["applications"] = [app.to_dict(alerts[app.title]) for app in apps]
    if corrections is not None:
        out["advisory_corrections"] = [c.to_dict() for c in corrections]
    if open_ranges is not None:
        out["open_ranges"] = [o.to_dict() for o in open_ranges]
    if dependabot is not None:
        out["dependabot"] = dependabot.to_dict()

    json.dump(out, sys.stdout, indent=2)
    print()  # trailing newline


def _license_json(report: LicenseReport) -> dict[str, Any]:
    """Build the license section of a machine-readable scan report."""
    return {
        "project": report.project_path,
        "package_manager": report.package_manager,
        "total": len(report.packages),
        "summary": {
            "low": len(report.low),
            "medium": len(report.medium),
            "high": len(report.high),
            "critical": len(report.critical),
            "unknown": len(report.unknown),
        },
        "issues": [
            {
                "package": p.package,
                "version": p.version,
                "license": p.license_id,
                "license_raw": p.license_raw,
                "risk": p.risk.value,
            }
            for p in report.packages
            if p.risk.value in ("high", "critical", "unknown")
        ],
    }
