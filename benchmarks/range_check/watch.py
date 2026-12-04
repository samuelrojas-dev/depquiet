"""Weekly watch: new PyPI advisories whose range leaves out releases that lack the fix.

For each GitHub-reviewed PyPI advisory published in the last N days that links a
GitHub fix commit, the releases its ranges leave out are the same candidates as
``depquiet --range-check``: published on PyPI before the advisory, and above an
open-ended range's last affected release or at or above a named patched release.
Each candidate's wheel is downloaded and compared with the fix commit's diff the
same way (``rangecheck.compare``): at least 80% of the lines the fix removes (3 or
more) and at most 20% of those it adds. A finding also needs a control: a later
release whose wheel has the fix (its added lines, or most of them with the removed
lines gone), tried on the newest release and the three after the candidates.

Nothing is filed anywhere: the output is a Markdown report of findings to check
by hand and, if they hold, to propose as corrections to the advisory.

    python benchmarks/range_check/watch.py --days 30 --out report.md
    python benchmarks/range_check/watch.py --adb path/to/advisory-database ...
"""

from __future__ import annotations

import argparse
import io
import json
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request
import zipfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from depquiet.fixevidence import Dist, fix_commits  # noqa: E402
from depquiet.pynames import pep503  # noqa: E402
from depquiet.rangecheck import (  # noqa: E402
    Sources,
    _key,
    compare,
    covered,
    has_fix,
    still_has,
)

MAX_WHEEL = 60 * 1024 * 1024


def _get_json(url: str) -> Any:
    request = urllib.request.Request(url, headers={"User-Agent": "depquiet-watch"})
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            return json.load(response)
    except Exception:
        return None


def advisories_from_api(days: int) -> list[dict[str, Any]]:
    """GitHub-reviewed pip advisories published in the last ``days`` days (needs gh)."""
    since = (datetime.now(UTC) - timedelta(days=days)).strftime("%Y-%m-%d")
    done = subprocess.run(
        [
            "gh",
            "api",
            "--paginate",
            "--slurp",
            f"/advisories?type=reviewed&ecosystem=pip&published=>={since}&per_page=100",
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    # --slurp: one JSON array of pages. Splitting the raw output on "][" broke on
    # advisory descriptions that contain Markdown reference links.
    pages = json.loads(done.stdout or "[]")
    return [_osv_from_api(a) for page in pages for a in page]


def _osv_from_api(a: dict[str, Any]) -> dict[str, Any]:
    """The REST advisory shape, turned into the OSV fields the check reads."""
    affected = []
    for v in a.get("vulnerabilities") or []:
        pkg = (v.get("package") or {}).get("name")
        if not pkg:
            continue
        events: list[dict[str, str]] = []
        for part in (v.get("vulnerable_version_range") or "").split(","):
            part = part.strip()
            if part.startswith(">="):
                events.append({"introduced": part[2:].strip()})
            elif part.startswith("<="):
                events.append({"last_affected": part[2:].strip()})
            elif part.startswith("<"):
                events.append({"fixed": part[1:].strip()})
            elif part.startswith("="):
                events.append({"introduced": part.lstrip("= ")})
                events.append({"last_affected": part.lstrip("= ")})
        if not any("introduced" in e for e in events):
            events.insert(0, {"introduced": "0"})
        affected.append(
            {
                "package": {"ecosystem": "PyPI", "name": pkg},
                "ranges": [{"type": "ECOSYSTEM", "events": events}],
            }
        )
    return {
        "id": a.get("ghsa_id"),
        "summary": a.get("summary", ""),
        "published": a.get("published_at", ""),
        "database_specific": {"severity": (a.get("severity") or "").upper()},
        "affected": affected,
        "references": [{"url": u} for u in a.get("references") or []],
    }


def advisories_from_clone(adb: Path, days: int) -> list[dict[str, Any]]:
    since = (datetime.now(UTC) - timedelta(days=days)).strftime("%Y-%m-%d")
    out = []
    for f in (adb / "advisories" / "github-reviewed").glob("*/*/*/*.json"):
        v = json.loads(f.read_text())
        if v.get("withdrawn") or str(v.get("published", ""))[:10] < since:
            continue
        if any((a.get("package") or {}).get("ecosystem") == "PyPI" for a in v.get("affected", [])):
            out.append(v)
    return out


def candidates(affected: list[dict[str, Any]], published: str, releases: dict) -> list[str]:
    bounds = []
    for entry in affected:
        for rng in entry.get("ranges", []):
            for e in rng.get("events", []):
                if "fixed" in e and _key(e["fixed"]):
                    bounds.append(("fixed", _key(e["fixed"])))
                if "last_affected" in e and _key(e["last_affected"]):
                    bounds.append(("last", _key(e["last_affected"])))
    out = []
    for version, files in releases.items():
        k = _key(version)
        times = [f.get("upload_time_iso_8601", "")[:10] for f in files if not f.get("yanked")]
        if k is None or not times or min(times) >= published:
            continue
        if covered(affected, version):
            continue
        if any((kind == "fixed" and k >= b) or (kind == "last" and k > b) for kind, b in bounds):
            out.append(version)
    return sorted(out, key=lambda v: _key(v) or ())


def wheel_dist(package: str, version: str, files: list[dict], scratch: Path) -> Dist | None:
    """The release's wheel unpacked under ``scratch``, as a Dist; pure Python first."""
    wheels = [f for f in files if f.get("filename", "").endswith(".whl") and not f.get("yanked")]
    wheels.sort(key=lambda f: (not f["filename"].endswith("-none-any.whl"), f.get("size") or 0))
    if not wheels or (wheels[0].get("size") or 0) > MAX_WHEEL:
        return None
    request = urllib.request.Request(wheels[0]["url"], headers={"User-Agent": "depquiet-watch"})
    try:
        with urllib.request.urlopen(request, timeout=120) as response:
            data = response.read(MAX_WHEEL + 1)
        archive = zipfile.ZipFile(io.BytesIO(data))
    except Exception:
        return None
    target = scratch / f"{pep503(package)}-{version}"
    names = [n for n in archive.namelist() if not n.endswith("/") and ".." not in n]
    for name in names:
        if name.endswith((".py", ".pyi", ".txt", ".html", ".js", ".json", ".toml", ".cfg")):
            path = target / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(archive.read(name))
    return Dist(package, version, target, names)


def _drop(dist: Dist | None) -> None:
    """Delete an unpacked wheel once read: a month of advisories fills a disk otherwise."""
    if dist is not None:
        shutil.rmtree(dist.site, ignore_errors=True)


def _fixed(removed: tuple[int, int], added: tuple[int, int]) -> bool:
    """A control release: it has the fix's added lines, or most of them with the
    removed ones gone (code edited since, as nltk's internals.py was by 3.10.4)."""
    if has_fix(added):
        return True
    return bool(added[1]) and removed[0] <= 0.2 * removed[1] and added[0] >= 0.5 * added[1]


def check(advisory: dict[str, Any], sources: Sources, scratch: Path) -> list[dict[str, Any]]:
    refs = [r.get("url", "") for r in advisory.get("references", [])]
    commits = fix_commits(refs)
    if not commits:
        return []
    published = str(advisory.get("published", ""))[:10]
    by_pkg: dict[str, list[dict]] = {}
    for entry in advisory.get("affected", []):
        if (entry.get("package") or {}).get("ecosystem") == "PyPI":
            by_pkg.setdefault(entry["package"]["name"], []).append(entry)
    findings = []
    for package, affected in by_pkg.items():
        meta = _get_json(f"https://pypi.org/pypi/{pep503(package)}/json")
        releases = (meta or {}).get("releases") or {}
        cands = candidates(affected, published, releases)
        if not cands:
            continue
        later = sorted(
            (v for v in releases if _key(v) and _key(v) > _key(cands[-1])),
            key=lambda v: _key(v) or (),
        )
        diffs = [(c, sources.diff(c)) for c in commits]
        diffs = [(c, d) for c, d in diffs if d]
        if not diffs:
            continue
        control = None
        # The newest release first: the fix can ship several releases after the
        # advisory (nltk's shipped four releases after the one it names).
        for version in dict.fromkeys([*later[-1:], *later[:3]]):
            dist = wheel_dist(package, version, releases[version], scratch)
            fixed = bool(dist) and any(
                (r := compare(d, dist)) and _fixed(r[1], r[2])
                for _, d in diffs  # type: ignore[arg-type]
            )
            _drop(dist)
            if fixed:
                control = version
                break
        if control is None:
            continue
        for version in sorted({cands[0], cands[-1]}, key=lambda v: _key(v) or ()):
            dist = wheel_dist(package, version, releases[version], scratch)
            if dist is None:
                continue
            results = [(c, compare(d, dist)) for c, d in diffs]
            results = [(c, r) for c, r in results if r]
            _drop(dist)
            if any(has_fix(r[2]) for _, r in results):
                continue
            hit = next(((c, r) for c, r in results if still_has(r[1], r[2])), None)
            if hit:
                commit, (files, removed, added) = hit
                findings.append(
                    dict(
                        advisory=advisory.get("id"),
                        summary=advisory.get("summary", ""),
                        severity=(advisory.get("database_specific") or {}).get("severity"),
                        published=published,
                        package=package,
                        version=version,
                        candidates=cands,
                        with_fix=control,
                        commit=commit.url,
                        files=files,
                        removed=removed,
                        added=added,
                    )
                )
    return findings


def report(findings: list[dict[str, Any]], checked: int, days: int) -> str:
    lines = [
        f"# Advisory watch: {checked} PyPI advisories from the last {days} days",
        "",
        "Releases an advisory leaves out whose wheel still has the code its fix removes. "
        "Check each by hand before proposing a correction.",
        "",
    ]
    if not findings:
        return "\n".join([*lines, "No findings."]) + "\n"
    lines += [
        "| Advisory | Package | Left out | Release checked | Removed lines found | "
        "Added lines found | A later release with the fix |",
        "|:--|:--|:--|:--|--:|--:|:--|",
    ]
    for f in findings:
        left_out = f["candidates"][0] + (
            f" to {f['candidates'][-1]}" if len(f["candidates"]) > 1 else ""
        )
        lines.append(
            f"| [{f['advisory']}](https://github.com/advisories/{f['advisory']}) | {f['package']} "
            f"| {left_out} | {f['version']} | {f['removed'][0]}/{f['removed'][1]} "
            f"| {f['added'][0]}/{f['added'][1]} | {f['with_fix']} |"
        )
    lines += ["", "Fix commits:", ""]
    lines += [
        f"- {f['advisory']} {f['version']}: {f['commit']} ({', '.join(f['files'][:2])})"
        for f in findings
    ]
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--days", type=int, default=30)
    parser.add_argument("--adb", type=Path, help="a clone of github/advisory-database")
    parser.add_argument("--out", type=Path, default=Path("advisory-watch.md"))
    parser.add_argument("--json", type=Path)
    args = parser.parse_args()
    advisories = (
        advisories_from_clone(args.adb, args.days) if args.adb else advisories_from_api(args.days)
    )
    sources = Sources()
    findings: list[dict[str, Any]] = []
    started = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="depquiet-watch-") as tmp:
        for n, advisory in enumerate(advisories, 1):
            try:
                findings += check(advisory, sources, Path(tmp))
            except Exception as error:
                print(f"{advisory.get('id')}: {error}", file=sys.stderr)
            if n % 25 == 0:
                print(f"{n}/{len(advisories)} ({time.monotonic() - started:.0f}s)", flush=True)
    args.out.write_text(report(findings, len(advisories), args.days), encoding="utf-8")
    if args.json:
        args.json.write_text(json.dumps(findings, indent=1), encoding="utf-8")
    print(f"{len(advisories)} advisories, {len(findings)} findings -> {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
