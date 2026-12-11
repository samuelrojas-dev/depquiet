"""Build the advisory corrections feed from corrections.json.

corrections.json is the curated source: one entry per advisory whose range was checked by
hand and found wrong, with the corrected ``affected`` list proposed to GitHub, the pull
request, a one-line note and the evidence. From it this script writes:

- ``osv/DEPQUIET-<GHSA id>.json``: one OSV record per correction. ``upstream`` names the
  GitHub advisory it corrects; ``affected`` is the corrected list; ``database_specific``
  holds the status, the pull request and GitHub's range at the last check.
- ``osv/all.zip``: the same records, in the layout OSV.dev uses for its exports.
- ``../src/depquiet/data/advisory_corrections.json``: what ``depquiet scan`` checks
  lockfiles against, offline.

``--refresh`` first re-reads each advisory from GitHub's database (its main branch) and, when
``GITHUB_TOKEN`` is set, each pull request's state, so that merged or closed corrections stop
being reported. Without a token a correction counts as merged only when GitHub's range now
equals the proposed one.

Usage: python corrections/build.py [--refresh]
"""

from __future__ import annotations

import io
import json
import os
import sys
import urllib.request
import zipfile
from datetime import UTC, datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
SOURCE = HERE / "corrections.json"
OSV_DIR = HERE / "osv"
PACKAGE_DATA = HERE.parent / "src" / "depquiet" / "data" / "advisory_corrections.json"
RAW = "https://raw.githubusercontent.com/github/advisory-database/main/advisories/github-reviewed"
API = "https://api.github.com/repos/github/advisory-database/pulls"
SCHEMA = "1.7.0"
LICENSE = (
    "CC-BY-4.0: depquiet advisory corrections by Samuel Rojas. Includes data from the "
    "GitHub Advisory Database (CC-BY-4.0). See corrections/LICENSE.md."
)


def _get(url: str, token: str | None = None) -> dict:
    headers = {"User-Agent": "depquiet-corrections"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=60) as r:
        return json.load(r)


def _affected(record: dict) -> list[dict]:
    """The parts of each affected entry that decide coverage."""
    out = []
    for a in record["affected"]:
        entry = {k: a[k] for k in ("package", "ranges", "versions") if k in a}
        bound = (a.get("database_specific") or {}).get("last_known_affected_version_range")
        if bound:
            entry["last_known_affected_version_range"] = bound
        out.append(entry)
    return out


def refresh(data: dict) -> None:
    token = os.environ.get("GITHUB_TOKEN")
    for c in data["corrections"]:
        upstream = _get(f"{RAW}/{c['path']}")
        c["upstream"] = {"modified": upstream["modified"], "affected": _affected(upstream)}
        if c["status"] != "open":
            continue
        number = c["correction"].rsplit("/", 1)[1]
        state = None
        if token:
            try:
                pr = _get(f"{API}/{number}", token)
                state = "merged" if pr.get("merged_at") else pr.get("state")
            except OSError as exc:
                print(f"{c['id']}: could not read #{number} ({exc})", file=sys.stderr)
        if state == "merged" or (state is None and _equal(c)):
            c["status"] = "merged"
            c["merged"] = datetime.now(UTC).date().isoformat()
        elif state == "closed":
            c["status"] = "closed"
            c["closed"] = datetime.now(UTC).date().isoformat()
    data["checked"] = datetime.now(UTC).date().isoformat()


def _ranges(affected: list[dict]) -> set[tuple[str, str, str]]:
    """Each range as (ecosystem, name, events), however the entries group them."""
    return {
        (a["package"]["ecosystem"], a["package"]["name"], json.dumps(r["events"]))
        for a in affected
        for r in a.get("ranges", [])
    }


def _equal(c: dict) -> bool:
    """Whether GitHub's range now matches the proposed one (``versions`` lists aside)."""
    upstream = c["upstream"]["affected"]
    bounds = any("last_known_affected_version_range" in a for a in upstream)
    return not bounds and _ranges(upstream) == _ranges(c["affected"])


def osv_record(c: dict, checked: str) -> dict:
    refs = [
        {"type": "ADVISORY", "url": f"https://github.com/advisories/{c['id']}"},
        {"type": "REPORT", "url": c["correction"]},
        *({"type": "FIX", "url": u} for u in c["fix_commits"]),
    ]
    record = {
        "schema_version": SCHEMA,
        "id": f"DEPQUIET-{c['id']}",
        "modified": f"{checked}T00:00:00Z",
        "published": f"{c['found']}T00:00:00Z",
        "upstream": [c["id"]],
        "summary": f"Corrected affected versions for {c['id']}",
        "details": (
            f"{c['summary']}\n\n{c['note']}\n\nChecked by hand against the advisory's fix "
            f"commit and the published releases. Correction proposed to GitHub: "
            f"{c['correction']}."
        ),
        "affected": c["affected"],
        "references": refs,
        "database_specific": {
            "status": c["status"],
            "merged": c.get("merged"),
            "confirmed_by_maintainer": c["confirmed_by_maintainer"],
            "severity": c.get("severity"),
            "upstream_affected": c["upstream"]["affected"],
            "upstream_modified": c["upstream"]["modified"],
        },
    }
    # A merged correction is in GitHub's advisory now, and a closed one was wrong or added
    # nothing installable: neither should make a scanner reading this feed raise an alert.
    ended = c.get("merged") or c.get("closed")
    if c["status"] != "open":
        record["withdrawn"] = f"{ended or checked}T00:00:00Z"
        record["database_specific"]["closed"] = c.get("closed")
    return record


def package_data(data: dict) -> dict:
    keep = ("id", "status", "severity", "note", "correction", "confirmed_by_maintainer")
    return {
        "license": LICENSE,
        "checked": data["checked"],
        "corrections": [
            {
                **{k: c.get(k) for k in keep},
                "affected": c["affected"],
                "upstream_affected": c["upstream"]["affected"],
            }
            for c in data["corrections"]
        ],
    }


def dumps(obj: object) -> str:
    return json.dumps(obj, indent=1, ensure_ascii=False) + "\n"


def build(data: dict) -> dict[Path, bytes]:
    """Every generated file and its content."""
    out: dict[Path, bytes] = {}
    zbuf = io.BytesIO()
    with zipfile.ZipFile(zbuf, "w", zipfile.ZIP_DEFLATED) as zf:
        for c in sorted(data["corrections"], key=lambda c: c["id"]):
            record = osv_record(c, data["checked"])
            text = dumps(record)
            out[OSV_DIR / f"{record['id']}.json"] = text.encode()
            info = zipfile.ZipInfo(f"{record['id']}.json", date_time=(2026, 1, 1, 0, 0, 0))
            zf.writestr(info, text)
    out[OSV_DIR / "all.zip"] = zbuf.getvalue()
    out[PACKAGE_DATA] = dumps(package_data(data)).encode()
    return out


def main() -> None:
    data = json.loads(SOURCE.read_text("utf-8"))
    if "--refresh" in sys.argv:
        refresh(data)
        SOURCE.write_text(dumps(data), "utf-8")
    OSV_DIR.mkdir(exist_ok=True)
    for path, content in build(data).items():
        path.write_bytes(content)
    counts: dict[str, int] = {}
    for c in data["corrections"]:
        counts[c["status"]] = counts.get(c["status"], 0) + 1
    print(f"{len(data['corrections'])} corrections:", counts)


if __name__ == "__main__":
    main()
