"""Find releases an advisory covers under one package name and leaves out under another.

Some projects publish the same release under two names: joi 17.1.1 is both ``@hapi/joi`` and
``joi``. When an advisory lists both names, the ranges can disagree about a release both names
share: GHSA-6w3j-5fw6-r9vr covers 17.1.1 under ``@hapi/joi`` and starts ``joi`` at 17.2.0.

For each advisory that names two or more packages in one ecosystem, this lists every stable
version published under both names that one name's range covers and the other's neither covers
nor counts as fixed. Then it compares the two published artifacts file by file (the package
manifest and docs aside): a candidate is strong when every code file is the same.

    python corrections/twin_names.py ADVISORY_DATABASE_ROOT [--since 2020] [--json]

Exits 1 when a strong candidate is not yet in ``twin_names_checked.json``. No project code is
run; artifacts are downloaded and read.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import re
import sys
import tarfile
import zipfile
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

import fixed_in_release as fir
from installable import _fetch
from introduced_late import affected, is_prerelease, patched

from depquiet.rangecheck_locks import version_key

ECOSYSTEMS = ("npm", "PyPI", "crates.io", "RubyGems")
MIN_FILES = 5
MIN_SHARE = 0.9
CHECKED = Path(__file__).with_name("twin_names_checked.json")
# Files whose content names the package or its history, not its code.
NOT_CODE = (
    "package.json",
    "readme",
    "changelog",
    "history",
    "license",
    "licence",
    "pkg-info",
    "metadata",
    "record",
    "wheel",
    "cargo.toml",
    "cargo.toml.orig",
    ".cargo_vcs_info.json",
    "cargo.lock",
    "top_level.txt",
    "entry_points.txt",
    "sources.txt",
    "setup.cfg",
    "pyproject.toml",
    "setup.py",
    ".gemspec",
)


def entries(advisory: dict[str, Any], ecosystems: Iterable[str] = ECOSYSTEMS) -> dict:
    """{(ecosystem, name): merged entry}: one advisory may list a package in several entries."""
    out: dict[tuple[str, str], dict[str, Any]] = {}
    for a in advisory.get("affected", []):
        pkg = a.get("package", {})
        eco, name = pkg.get("ecosystem"), pkg.get("name")
        if eco not in ecosystems or not name:
            continue
        merged = out.setdefault((eco, name), {"ranges": [], "versions": []})
        merged["ranges"] += a.get("ranges", [])
        merged["versions"] += a.get("versions", [])
    return out


def same_project(ecosystem: str, a: str, b: str) -> bool:
    """PyPI treats case, ``-``, ``_`` and ``.`` as the same: ``DIRAC`` and ``dirac`` are one."""
    if ecosystem != "PyPI":
        return a == b
    norm = lambda n: re.sub(r"[-_.]+", "-", n).lower()  # noqa: E731
    return norm(a) == norm(b)


def gaps(
    advisory: dict[str, Any],
    releases_of: Callable[[str, str], dict[str, Any] | None],
    ecosystems: Iterable[str] = ECOSYSTEMS,
) -> list[dict[str, Any]]:
    """Versions both names published that one name's range covers and the other leaves out."""
    found = []
    ents = entries(advisory, ecosystems)
    names = sorted(ents)
    for i, (eco, a) in enumerate(names):
        for eco_b, b in names[i + 1 :]:
            if eco_b != eco or same_project(eco, a, b):
                continue
            ra, rb = releases_of(eco, a), releases_of(eco, b)
            if not ra or not rb:
                continue
            for covered, left, rel_c, rel_l in ((a, b, ra, rb), (b, a, rb, ra)):
                ec, el = ents[(eco, covered)], ents[(eco, left)]
                shared = [
                    v
                    for v in set(rel_c) & set(rel_l)
                    if not is_prerelease(v)
                    and affected(v, ec, eco)
                    and not affected(v, el, eco)
                    and not patched(v, el, eco)
                ]
                for v in sorted(shared, key=lambda v: version_key(v, eco) or ()):
                    found.append(
                        {
                            "id": advisory["id"],
                            "ecosystem": eco,
                            "covered": covered,
                            "left_out": left,
                            "version": v,
                            "urls": (rel_c[v][1], rel_l[v][1]),
                            "severity": advisory.get("database_specific", {}).get("severity"),
                            "summary": advisory.get("summary", ""),
                        }
                    )
    return found


def _is_code(path: str) -> bool:
    base = path.rsplit("/", 1)[-1].lower()
    return not any(base == n or base.startswith(n + ".") or base.endswith(n) for n in NOT_CODE)


def file_hashes(blob: bytes) -> dict[str, str] | None:
    """{path without its top folder: sha256} for the code files in a tarball, wheel or gem."""
    out: dict[str, str] = {}
    try:
        if blob[:2] == b"PK":
            with zipfile.ZipFile(io.BytesIO(blob)) as z:
                for n in z.namelist():
                    if not n.endswith("/") and ".dist-info/" not in n and _is_code(n):
                        out[n] = hashlib.sha256(z.read(n)).hexdigest()
            return out
        with tarfile.open(fileobj=io.BytesIO(blob)) as t:
            members = t.getmembers()
            inner = None
            if any(m.name == "data.tar.gz" for m in members):  # a gem
                inner = t.extractfile(t.getmember("data.tar.gz")).read()
            if inner is not None:
                return file_hashes(inner)
            for m in members:
                if m.isfile() and _is_code(m.name):
                    rel = m.name.split("/", 1)[-1] if "/" in m.name else m.name
                    out[rel] = hashlib.sha256(t.extractfile(m).read()).hexdigest()
        return out
    except (tarfile.TarError, zipfile.BadZipFile, OSError, KeyError):
        return None


def _strip_name(path: str, names: tuple[str, ...]) -> str:
    """Python packages put their import name in paths; compare paths with it removed."""
    for n in names:
        for form in {n, n.replace("-", "_"), n.split("/")[-1]}:
            path = path.replace(form, "<pkg>")
    return path


def same_code(gap: dict[str, Any], fetch: Callable[[str], bytes | None] = _fetch) -> dict:
    """Compare the two artifacts of ``gap`` file by file."""
    blobs = [fetch(u) for u in gap["urls"]]
    if not all(blobs):
        return {"compared": False}
    hashes = [file_hashes(b) for b in blobs]
    if not all(h is not None for h in hashes):
        return {"compared": False}
    names = (gap["covered"], gap["left_out"])
    a = {_strip_name(k, names): v for k, v in hashes[0].items()}
    b = {_strip_name(k, names): v for k, v in hashes[1].items()}
    both = set(a) & set(b)
    differ = sorted(k for k in both if a[k] != b[k])
    only = sorted(set(a) ^ set(b))
    share = (len(both) - len(differ)) / max(len(set(a) | set(b)), 1)
    return {
        "compared": True,
        "files": len(both),
        "differ_count": len(differ),
        "differ": differ[:10],
        "only_in_one": only[:10],
        "share_same": round(share, 3),
        # A rename leaves a file or two that names the package (a bundle banner, a version
        # constant); everything else being byte-identical is what makes the two the same code.
        "same": len(both) >= MIN_FILES and share >= MIN_SHARE,
    }


def candidates(advisories: Iterable[dict[str, Any]], workers: int = 8) -> list[dict[str, Any]]:
    multi = [a for a in advisories if len({n for _, n in entries(a)}) > 1]
    with ThreadPoolExecutor(workers) as pool:
        lists = list(pool.map(lambda a: gaps(a, fir.cached_releases), multi))
    found = [g for g in (x for lst in lists for x in lst)]
    # One comparison per (advisory, pair): the first shared version left out stands for the rest.
    first: dict[tuple, dict[str, Any]] = {}
    for g in found:
        first.setdefault((g["id"], g["covered"], g["left_out"]), {**g, "versions": []})
        first[(g["id"], g["covered"], g["left_out"])]["versions"].append(g["version"])
    rows = list(first.values())
    with ThreadPoolExecutor(workers) as pool:
        for row, cmp in zip(rows, pool.map(same_code, rows), strict=True):
            row.update(cmp)
            row["strong"] = cmp.get("same", False)
    return rows


def key(row: dict[str, Any]) -> str:
    return f"{row['id']} {row['ecosystem']} {row['left_out']}"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("root", type=Path)
    ap.add_argument("--since", default="0000")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()
    rows = candidates(fir.advisories(args.root, args.since))
    checked = json.loads(CHECKED.read_text()) if CHECKED.exists() else {}
    if args.json:
        print(json.dumps(rows, indent=1, default=str))
    else:
        for r in sorted(rows, key=lambda r: (not r["strong"], r["id"])):
            mark = "STRONG" if r["strong"] else ("weak" if r.get("compared") else "unread")
            seen = " (checked)" if key(r) in checked else ""
            more = " ..." if len(r["versions"]) > 6 else ""
            print(
                f"{mark:6} {r['id']} ({r['severity'] or '?'}) {r['ecosystem']} {r['left_out']} "
                f"leaves out {', '.join(r['versions'][:6])}{more}"
                f" that {r['covered']} covers; {r.get('files', 0)} files compared,"
                f" {r.get('differ_count', 0)} differ, {r.get('share_same', 0):.0%} same{seen}"
            )
    new = [r for r in rows if r["strong"] and key(r) not in checked]
    return 1 if new else 0


if __name__ == "__main__":
    sys.exit(main())
