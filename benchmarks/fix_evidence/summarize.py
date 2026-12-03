"""Count ``--fix-evidence`` verdicts in one ``depquiet --json`` report.

Used by the fix-evidence benchmark workflow: one report per project, a
Markdown row for the job summary and a JSON file kept as the artifact.
One advisory counts once per package, the way a maintainer reads them.

    python benchmarks/fix_evidence/summarize.py report.json --project mitmproxy
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

VERDICTS = ["imported", "loaded", "on_demand", "not_loaded", "unknown", "no_commit", "unavailable"]
FUNCTIONS = ["referenced", "not_referenced", "unknown"]


def summarize(report: dict) -> dict:
    seen: dict[tuple[str, str], dict] = {}
    for entry in report.get("results", []):
        evidence = entry.get("fix_evidence")
        if evidence is None:
            continue
        seen.setdefault((entry.get("package", ""), entry.get("cve", "")), {**entry})
    counts = Counter(e["fix_evidence"]["verdict"] for e in seen.values())
    functions = Counter(
        (e["fix_evidence"].get("functions") or {}).get("verdict")
        for e in seen.values()
        if e["fix_evidence"].get("functions")
    )
    # With DEPQUIET_SYMBOL_PROBE: how many a type-aware analysis could clear at best.
    probes = [
        e["fix_evidence"]["functions"]["probe"]
        for e in seen.values()
        if (e["fix_evidence"].get("functions") or {}).get("probe")
    ]
    ceiling = {
        "probed": len(probes),
        "typed_not_referenced": sum(p.get("typed") == "not_referenced" for p in probes),
        "typed_static_not_referenced": sum(
            p.get("typed_static") == "not_referenced" for p in probes
        ),
    }
    return {
        "ceiling": ceiling,
        "scan": {
            "package_manager": report.get("package_manager"),
            "scanned": report.get("scanned"),
            "note": report.get("note"),
            "results": len(report.get("results", [])),
            "by_manager": dict(
                Counter(e.get("package_manager") or "-" for e in report.get("results", []))
            ),
        },
        "alerts": len(seen),
        "verdicts": {v: counts.get(v, 0) for v in VERDICTS},
        # For loaded or loadable fixes: do the changed functions run?
        "functions": {v: functions.get(v, 0) for v in FUNCTIONS},
        "rows": [
            {
                "package": e.get("package"),
                "version": e.get("version"),
                "advisory": e.get("cve"),
                "alert_verdict": e.get("verdict"),
                **e["fix_evidence"],
            }
            for e in seen.values()
        ],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("report", type=Path)
    parser.add_argument("--project", required=True)
    parser.add_argument("--output", type=Path)
    parser.add_argument(
        "--log", type=Path, help="also write the scan and one line per alert, for the job log"
    )
    args = parser.parse_args(argv)
    summary = summarize(json.loads(args.report.read_text(encoding="utf-8")))
    summary["project"] = args.project
    if args.output:
        args.output.write_text(json.dumps(summary, indent=1), encoding="utf-8")
    v = summary["verdicts"]
    if args.log:
        lines = [f"scan: {json.dumps(summary['scan'])}"]
        for row in summary["rows"]:
            files = ", ".join(row.get("files", [])[:3])
            lines.append(
                f"{row['verdict']:<11} {row['package']} {row['version']} {row['advisory']} "
                f"[{files}] {row.get('detail', '')}"
            )
            if row.get("functions"):
                fn = row["functions"]
                changed = ", ".join(fn.get("changed", [])[:4])
                lines.append(f"    functions {fn['verdict']}: [{changed}] {fn.get('detail', '')}")
                probe = fn.get("probe")
                if probe:
                    lines.append(
                        f"    ceiling typed={probe.get('typed')} "
                        f"typed+static={probe.get('typed_static')} "
                        f"index={probe.get('index_seconds')}s judge={probe.get('judge_seconds')}s"
                        f" | {probe.get('typed_static_detail', '')}"
                    )
        lines.append(f"ceiling: {json.dumps(summary['ceiling'])}")
        args.log.write_text("\n".join(lines) + "\n", encoding="utf-8")
    cells = " | ".join(str(v[k]) for k in VERDICTS)
    f = summary["functions"]
    functions = " | ".join(str(f[k]) for k in FUNCTIONS)
    print(f"| {args.project} | {summary['alerts']} | {cells} | {functions} |")
    return 0


if __name__ == "__main__":
    sys.exit(main())
