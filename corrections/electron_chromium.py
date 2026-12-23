"""Build the list of Chromium bugs used in real attacks that reached Electron releases.

CISA's Known Exploited Vulnerabilities catalog (KEV) lists the Chromium bugs attackers have used.
Electron ships Chromium, and backports the fixes to the release lines it supports, but GitHub's
advisories name npm's ``electron`` for only three of them, so ``npm audit`` says nothing.

For every Chromium entry of the catalog this finds, in each Electron release line, the first
release with the fix. The evidence is Electron's published source, not release notes:

- every stable tag's ``patches/`` directory is read (blobs only, nothing is built or run), and a
  patch counts when it names the bug's number in Chromium's tracker, taken from the CVE record;
- a release whose Chromium is at or past the version Chrome fixed it in has the fix. Electron's
  Chromium versions come from the ``electron-to-chromium`` npm package.

The Brotli bug (``BROTLI``) is listed under Google Brotli, whose decoder Chromium uses for every
compressed web page. Electron builds its Node.js with that same copy instead of Node.js's own, so
the bug is looked for in the source of the Chromium each release was built from.

A line is listed only when it is known to have had the bug: Electron added the patch to that line,
or the line runs the same Chrome milestone the fix went to. ``NOTED`` holds the lines whose patch
does not carry the bug number and whose pull request says what it fixes, and ``UNFIXED`` a line
that ended before the fix, between two lines that needed it. Older lines may well be affected, but
there is no proof here, so they are left out. A line that an advisory for ``electron`` already
covers (asked to OSV.dev) is left to ``npm audit``.

It writes ``../src/depquiet/data/electron_chromium.json``, which ``depquiet scan`` checks
lockfiles against with no network.

Usage: python corrections/electron_chromium.py [--clone DIR]
"""

from __future__ import annotations

import argparse
import io
import json
import re
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import defaultdict
from collections.abc import Iterator
from datetime import UTC, datetime
from functools import cache
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "src"))

from depquiet.rangecheck_locks import covered  # noqa: E402

OUT = HERE.parent / "src" / "depquiet" / "data" / "electron_chromium.json"
UA = {"User-Agent": "depquiet-corrections (https://github.com/samuelrojas-dev/depquiet)"}
REPO = "https://github.com/electron/electron"
RAW = "https://raw.githubusercontent.com"
KEV = f"{RAW}/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"
BROTLI = "CVE-2026-111497"
DECODER = "third_party/brotli/dec/decode.c"
# An invalid block switch reported as "more input needed": the bug itself.
VULNERABLE = re.compile(r"if \(max_block_type <= 1\) \{\s*return BROTLI_FALSE;")
BROTLI_FIXED = "148.0.7750.0"  # the source of 148.0.7728.0 still has it
FIRST_LINE = 8  # before it, the Chromium patches lived in another repository
LICENSE = "CVE records (CVE Program terms of use) and CISA's KEV catalog (CC0 1.0)."

# Pull requests that say they fix the bug, whose patch does not carry its number.
NOTED: dict[str, dict[int, tuple[str, int]]] = {
    "CVE-2020-16013": {10: ("10.1.6", 26455)},
    "CVE-2022-0609": {14: ("14.2.7", 32959), 15: ("15.4.0", 32901), 16: ("16.0.10", 32900)},
    "CVE-2022-3075": {20: ("20.1.2", 35544)},
    "CVE-2023-6345": {27: ("27.1.3", 40643)},
}
# Electron 23's last release is from August 16, 2023, before Chrome fixed these.
UNFIXED = {"CVE-2023-4762": [23], "CVE-2023-4863": [23], "CVE-2023-5217": [23]}


def fetch(url: str, body: bytes | None = None) -> bytes:
    last = ""
    for attempt in range(4):
        try:
            request = urllib.request.Request(url, data=body, headers=UA)
            with urllib.request.urlopen(request, timeout=90) as r:
                return bytes(r.read())
        except urllib.error.HTTPError as e:
            if e.code == 404:
                raise
            last = f"HTTP {e.code}"
        except OSError as e:
            last = repr(e)
        time.sleep(2**attempt)
    raise RuntimeError(f"{url}: {last}")


def key(version: str) -> tuple[int, ...]:
    return tuple(int(p) for p in version.split("."))


def is_chromium(entry: dict[str, str]) -> bool:
    return entry["vendorProject"].lower() in ("google", "webm project") and bool(
        re.search(
            r"chrom(e|ium)|\bv8\b|libvpx|libwebp|skia|dawn|angle",
            f"{entry['product']} {entry['vulnerabilityName']}".lower(),
        )
    )


def bug_record(entry: dict[str, str]) -> dict[str, Any] | None:
    """The version Chrome fixed it in and its bug numbers, from the CVE record."""
    cve = entry["cveID"]
    _, year, number = cve.split("-")
    url = f"{RAW}/CVEProject/cvelistV5/main/cves/{year}/{number[:-3]}xxx/{cve}.json"
    data = json.loads(fetch(url))["containers"]
    text = next(
        (d["value"] for d in data["cna"].get("descriptions", []) if d["lang"][:2] == "en"), ""
    )
    fixed = re.search(r"prior to (\d+\.\d+\.\d+\.\d+)", text)
    if not fixed:
        return None
    links = [r["url"] for c in (data["cna"], *data.get("adp", [])) for r in c.get("references", [])]
    bugs = {
        m
        for link in links
        for m in re.findall(
            r"(?:crbug\.com/|issues\.chromium\.org/issues/|chromium/issues/detail\?id=)(\d{6,})",
            link,
        )
    }
    severity = re.search(r"Chromium security severity: (\w+)", text)
    summary = re.split(r" in Google Chrome| allowed ", text)[0].strip()
    return {
        "id": cve,
        "summary": f"{summary} ({entry['vulnerabilityName'].removeprefix('Google ')})"
        if len(summary) < 12
        else summary,
        "severity": {"Critical": "CRITICAL", "High": "HIGH", "Medium": "MODERATE"}.get(
            severity.group(1) if severity else "", ""
        ),
        "exploited": entry["dateAdded"],
        "chrome": fixed.group(1),
        "bugs": sorted(bugs),
    }


class Electron:
    """Electron's stable tags and the patches each one carries."""

    def __init__(self, clone: Path) -> None:
        self.clone = clone
        latest = json.loads(fetch("https://registry.npmjs.org/electron-to-chromium/latest"))
        with tarfile.open(fileobj=io.BytesIO(fetch(latest["dist"]["tarball"]))) as package:
            table = package.extractfile("package/full-versions.js")
            text = table.read().decode() if table else ""
        found = re.findall(r'"(\d+\.\d+\.\d+)":\s*"([\d.]+)"', text)
        self.chromium = {v: c for v, c in found if key(v)[0] >= FIRST_LINE}
        if not (clone / "HEAD").exists():
            subprocess.run(["git", "init", "-q", "--bare", str(clone)], check=True)
            self.git("remote", "add", "origin", REPO)
            self.git("config", "remote.origin.promisor", "true")
            self.git("config", "remote.origin.partialclonefilter", "blob:none")
        listed = self.git("ls-remote", "--tags", "origin")
        self.releases = sorted(
            {v for v in re.findall(r"refs/tags/v([\d.]+)$", listed, re.M) if v in self.chromium},
            key=key,
        )

    def git(self, *args: str, text: str | None = None) -> str:
        done = subprocess.run(
            ["git", "-C", str(self.clone), *args],
            input=text,
            capture_output=True,
            text=True,
            errors="replace",
        )
        if done.returncode:
            raise RuntimeError(f"git {args[0]}: {done.stderr[-300:]}")
        return done.stdout

    def contents(self, blobs: list[str]) -> Iterator[tuple[str, bytes]]:
        """Each blob and its text, from one ``git cat-file``."""
        data = subprocess.run(
            ["git", "-C", str(self.clone), "cat-file", "--batch"],
            input="".join(f"{b}\n" for b in blobs).encode(),
            capture_output=True,
            check=True,
        ).stdout
        at = 0
        for blob in blobs:
            end = data.index(b"\n", at)
            name, kind, size = data[at:end].decode().split()
            if (name, kind) != (blob, "blob"):
                raise RuntimeError(f"git cat-file: {data[at:end]!r}")
            yield blob, data[end + 1 : end + 1 + int(size)]
            at = end + 2 + int(size)

    def brotli(self) -> dict[str, str | None]:
        """Release line -> its first release without the Brotli bug, for the lines that had it."""

        @cache
        def has_bug(chromium: str) -> bool:
            source = fetch(f"{RAW}/chromium/chromium/{chromium}/{DECODER}")
            return bool(VULNERABLE.search(source.decode("utf-8", "replace")))

        lines: dict[int, list[str]] = defaultdict(list)
        for v in self.releases:
            lines[key(v)[0]].append(v)
        fixed: dict[str, str | None] = {}
        for line, versions in lines.items():
            if has_bug(self.chromium[versions[-1]]):
                fixed[str(line)] = None
            elif has_bug(self.chromium[versions[0]]):
                fixed[str(line)] = next(v for v in versions if not has_bug(self.chromium[v]))
        return fixed

    def patched(self, bugs: dict[str, str]) -> dict[str, set[str]]:
        """Release -> the CVEs its patches name by bug number."""
        have = set(self.git("tag").split())
        todo = [v for v in self.releases if f"v{v}" not in have]
        shallow = ("fetch", "-q", "--depth", "1", "--filter=blob:none", "--no-tags", "origin")
        for i in range(0, len(todo), 60):
            self.git(*shallow, *(f"refs/tags/v{v}:refs/tags/v{v}" for v in todo[i : i + 60]))
        trees = {}
        for v in self.releases:
            rows = self.git("ls-tree", "-r", f"v{v}", "patches/").splitlines()
            trees[v] = {r.split()[2] for r in rows if r.endswith(".patch")}
        blobs = sorted(set().union(*trees.values()))
        for i in range(0, len(blobs), 2000):
            self.git(
                "-c",
                "fetch.negotiationAlgorithm=noop",
                "fetch",
                "-q",
                "--no-tags",
                "--no-write-fetch-head",
                "--filter=blob:none",
                "--stdin",
                "origin",
                text="\n".join(blobs[i : i + 2000]) + "\n",
            )
        number = re.compile(rb"\b(" + "|".join(sorted(bugs)).encode() + rb")\b")
        fixes = {}
        for i in range(0, len(blobs), 500):
            for blob, data in self.contents(blobs[i : i + 500]):
                if hits := {bugs[m.decode()] for m in number.findall(data)}:
                    fixes[blob] = hits
        print(f"{len(self.releases)} releases, {len(blobs)} patches, {len(fixes)} fix one")
        return {v: set().union(*(fixes.get(b, ()) for b in t)) for v, t in trees.items()}


def first_fixed(
    cve: str,
    chrome: str,
    releases: list[str],
    chromium: dict[str, str],
    patched: dict[str, set[str]],
) -> dict[str, str | None]:
    """Release line -> its first release with the fix, for lines known to have had the bug."""
    lines: dict[int, list[str]] = defaultdict(list)
    for v in releases:
        lines[key(v)[0]].append(v)
    fixed: dict[str, str | None] = {}
    for line, versions in lines.items():
        for i, v in enumerate(versions):
            has_patch, new = cve in patched[v], key(chromium[v]) >= key(chrome)
            if not has_patch and not new:
                continue
            before = versions[i - 1]
            same = key(chromium[before])[0] == key(chromium[v])[0] == key(chrome)[0]
            if i and (has_patch or same):
                fixed[str(line)] = v
            break
    for line, (v, _) in NOTED.get(cve, {}).items():
        if str(line) not in fixed or key(v) < key(str(fixed[str(line)])):
            fixed[str(line)] = v
    for line in UNFIXED.get(cve, []):
        fixed[str(line)] = None
    return dict(sorted(fixed.items(), key=lambda x: int(x[0])))


def advisories() -> dict[str, list[dict[str, Any]]]:
    """CVE -> what the advisories that name npm's electron say is affected."""
    found: dict[str, list[dict[str, Any]]] = defaultdict(list)
    query: dict[str, Any] = {"package": {"name": "electron", "ecosystem": "npm"}}
    while True:
        page = json.loads(fetch("https://api.osv.dev/v1/query", json.dumps(query).encode()))
        for record in page.get("vulns", []):
            mine = [
                e
                for e in record.get("affected", [])
                if e.get("package", {}).get("name") == "electron"
            ]
            for name in {record["id"], *record.get("aliases", [])}:
                found[name] += mine
        if not page.get("next_page_token"):
            return found
        query["page_token"] = page["next_page_token"]


def unreported(
    fixed: dict[str, str | None], releases: list[str], entries: list[dict[str, Any]]
) -> dict[str, str | None]:
    """The lines whose last release without the fix is in no advisory for electron."""
    kept = {}
    for line, first in fixed.items():
        mine = [v for v in releases if v.split(".")[0] == line]
        last = [v for v in mine if first is None or key(v) < key(first)][-1]
        if not entries or not covered(entries, last):
            kept[line] = first
    return kept


def main() -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n\n")[0])
    parser.add_argument("--clone", type=Path, help="reuse this bare clone of electron")
    args = parser.parse_args()
    catalog = json.loads(fetch(KEV))
    records = [b for e in catalog["vulnerabilities"] if is_chromium(e) and (b := bug_record(e))]
    with tempfile.TemporaryDirectory() as tmp:
        electron = Electron(args.clone or Path(tmp) / "electron.git")
        patched = electron.patched({n: b["id"] for b in records for n in b["bugs"]})
        brotli = electron.brotli()
    known = advisories()
    bugs = []
    reached = named = 0
    listed = {e["cveID"]: e["dateAdded"] for e in catalog["vulnerabilities"]}
    records.append(
        {
            "id": BROTLI,
            "summary": "Out of bounds write in the Brotli decoder",
            "severity": "CRITICAL",
            "exploited": listed[BROTLI],
            "chrome": BROTLI_FIXED,
        }
    )
    for bug in records:
        lines = first_fixed(bug["id"], bug["chrome"], electron.releases, electron.chromium, patched)
        lines = brotli if bug["id"] == BROTLI else lines
        reached += bool(lines)
        named += bool(lines and known.get(bug["id"]))
        lines = unreported(lines, electron.releases, known.get(bug["id"], []))
        if lines:
            bugs.append({**{k: v for k, v in bug.items() if k != "bugs"}, "fixed": lines})
    bugs.sort(key=lambda b: (b["exploited"], b["id"]))
    print(
        f"{len(records)} exploited Chromium bugs, {reached} reached Electron {FIRST_LINE}+, "
        f"{named} have an advisory that names electron"
    )
    out = {
        "built": datetime.now(UTC).date().isoformat(),
        "license": LICENSE,
        "catalog": catalog["catalogVersion"],
        "newest": electron.releases[-1],
        "reached": reached,
        "named": named,
        "bugs": bugs,
    }
    OUT.write_text(json.dumps(out, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
