"""Popular PyPI packages whose cap keeps users on a vulnerable release of what they cap.

For each of the most-downloaded PyPI projects (hugovk/top-pypi-packages):

1. Its newest release's requirements. A requirement is a cap when it has an
   upper bound (``<``, ``<=``, ``==``, ``~=``, ``===``) and its marker can hold
   on a supported Python (3.10 to 3.14) on Linux, macOS or Windows, with no
   extra or with the extra it names (kept, and labeled).
2. The newest release of the capped package that the cap allows, from PyPI's
   release list (no pre-releases, nothing yanked). Only caps that keep users
   below the package's newest release go on.
3. PyPI's vulnerability data for that allowed release (what pip-audit uses):
   advisories whose fixed versions the cap excludes, every one of them. Anyone
   who installs the popular package gets a vulnerable copy and cannot upgrade.
4. depquiet's ``imports_package`` on the popular package's wheel: does it
   import the package it caps?

HTTP reads from PyPI only (JSON and wheels): nothing is installed, built or
run. Needs ``packaging``.

    python benchmarks/unused_caps/pypi_index.py --top 15000 --out benchmarks/unused_caps
"""

from __future__ import annotations

import argparse
import json
import sys
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from packaging.requirements import InvalidRequirement, Requirement  # noqa: E402
from packaging.specifiers import SpecifierSet  # noqa: E402
from packaging.version import InvalidVersion, Version  # noqa: E402

from depquiet.depgraph import _is_dev_group  # noqa: E402
from depquiet.pynames import pep503  # noqa: E402
from depquiet.unusedcap import imports_package, wheel_requirements  # noqa: E402

TOP = "https://raw.githubusercontent.com/hugovk/top-pypi-packages/main/top-pypi-packages.min.json"
CAPPING = {"<", "<=", "==", "~=", "==="}
PYTHONS = ["3.10", "3.11", "3.12", "3.13", "3.14"]
PLATFORM_WORDS = {
    "sys_platform",
    "platform_machine",
    "platform_system",
    "os_name",
    "implementation_name",
    "platform_python_implementation",
}


def intentional(req: Requirement, pins_everything: bool) -> str:
    marker = str(req.marker or "").replace('"', " ").replace("'", " ").split()
    if PLATFORM_WORDS & set(marker):
        return "platform"
    if {"python_version", "python_full_version"} & set(marker):
        return "python"
    return "pins_everything" if pins_everything else ""


PLATFORMS = {"linux": ("Linux", "posix"), "darwin": ("Darwin", "posix"), "win32": ("Windows", "nt")}


def slim(data: dict) -> dict:
    """Only what the study reads: PyPI's JSON for 15,000 projects is gigabytes."""
    info = data.get("info") or {}
    out: dict = {
        "info": {"version": info.get("version"), "requires_dist": info.get("requires_dist")}
    }
    if "releases" in data:
        out["releases"] = {
            version: [{"yanked": False}] if any(not f.get("yanked") for f in files or []) else []
            for version, files in (data.get("releases") or {}).items()
        }
    if "vulnerabilities" in data:
        out["vulnerabilities"] = data["vulnerabilities"]
    return out


def fetch_json(url: str, cache: Path) -> dict | None:
    if cache.exists():
        text = cache.read_text(encoding="utf-8")
        return json.loads(text) if text else None
    try:
        with urllib.request.urlopen(url, timeout=30) as response:
            data = slim(json.load(response))
    except (OSError, ValueError):
        data = None
    cache.parent.mkdir(parents=True, exist_ok=True)
    cache.write_text(json.dumps(data) if data is not None else "", encoding="utf-8")
    return data


def marker_holds(req: Requirement) -> tuple[bool, str]:
    """Whether the marker can hold on a supported setup; and the extra it needs, if any."""
    if req.marker is None:
        return True, ""
    text = str(req.marker)
    extras = [""]
    if "extra" in text:
        extras += [part.split('"')[1] for part in text.split("extra ==")[1:] if '"' in part]
    for extra in extras:
        for python in PYTHONS:
            for platform, (system, os_name) in PLATFORMS.items():
                env = {
                    "python_version": python,
                    "python_full_version": f"{python}.5",
                    "sys_platform": platform,
                    "platform_system": system,
                    "os_name": os_name,
                    "extra": extra,
                }
                try:
                    if req.marker.evaluate(env):
                        return True, extra
                except Exception:  # malformed markers exist on PyPI
                    return False, ""
    return False, ""


def top_list(cache: Path) -> dict:
    if not cache.exists():
        with urllib.request.urlopen(TOP, timeout=60) as response:
            cache.parent.mkdir(parents=True, exist_ok=True)
            cache.write_bytes(response.read())
    return json.loads(cache.read_text(encoding="utf-8"))


def caps(spec: SpecifierSet) -> bool:
    return any(s.operator in CAPPING for s in spec)


def releases(data: dict) -> list[Version]:
    """Final releases with at least one file not yanked."""
    found = []
    for raw, files in (data.get("releases") or {}).items():
        if not files or all(f.get("yanked") for f in files):
            continue
        try:
            version = Version(raw)
        except InvalidVersion:
            continue
        if not version.is_prerelease and not version.is_devrelease:
            found.append(version)
    return sorted(found)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--top", type=int, default=15000)
    parser.add_argument("--out", type=Path, default=ROOT / "benchmarks" / "unused_caps")
    parser.add_argument("--cache", type=Path, default=Path.home() / ".cache" / "depquiet-index")
    args = parser.parse_args()
    cache = args.cache

    top = top_list(cache / "top.json")
    rows = top.get("rows", [])[: args.top]
    downloads = {pep503(r["project"]): r["download_count"] for r in rows}
    names = list(downloads)

    def project(name: str) -> dict | None:
        return fetch_json(f"https://pypi.org/pypi/{name}/json", cache / "projects" / f"{name}.json")

    with ThreadPoolExecutor(max_workers=16) as pool:
        meta = dict(zip(names, pool.map(project, names), strict=True))
    print(
        f"{len(rows)} top projects ({top.get('last_update')}), "
        f"{sum(m is not None for m in meta.values())} read"
    )

    # Step 1: caps in each popular package's newest release.
    found_caps = []  # (popular, newest, requirement, extra)
    pins_everything = set()
    for name, data in meta.items():
        if not data:
            continue
        info = data.get("info") or {}
        parsed = []
        for text in info.get("requires_dist") or []:
            try:
                parsed.append(Requirement(text))
            except InvalidRequirement:
                continue
        base = [r for r in parsed if r.marker is None or "extra" not in str(r.marker)]
        exact = [r for r in base if any(s.operator in ("==", "===") for s in r.specifier)]
        # aider-chat, kater-cli: a whole environment pinned in the requirements, on purpose.
        if len(base) >= 10 and len(exact) >= 0.8 * len(base):
            pins_everything.add(name)
        for text in info.get("requires_dist") or []:
            try:
                req = Requirement(text)
            except InvalidRequirement:
                continue
            if not caps(req.specifier):
                continue
            holds, extra = marker_holds(req)
            if holds:
                found_caps.append((name, info.get("version", ""), req, extra))
    capped = sorted({pep503(req.name) for _, _, req, _ in found_caps})
    print(f"{len(found_caps)} capping requirements on {len(capped)} packages")

    # Step 2: the newest release each cap allows, when it is not the package's newest.
    with ThreadPoolExecutor(max_workers=16) as pool:
        capped_meta = dict(zip(capped, pool.map(project, capped), strict=True))
    held = []  # (popular, newest, req, extra, package, allowed, latest)
    for name, newest, req, extra in found_caps:
        data = capped_meta.get(pep503(req.name))
        if not data:
            continue
        versions = releases(data)
        allowed = [v for v in versions if req.specifier.contains(v, prereleases=False)]
        if not versions or not allowed or allowed[-1] == versions[-1]:
            continue
        held.append((name, newest, req, extra, pep503(req.name), allowed[-1], versions[-1]))
    print(f"{len(held)} caps keep users below the capped package's newest release")

    # Step 3: advisories on the allowed release whose every fix the cap excludes.
    pairs = sorted({(pkg, str(allowed)) for *_, pkg, allowed, _ in held})

    def release(pair: tuple[str, str]) -> dict | None:
        pkg, version = pair
        return fetch_json(
            f"https://pypi.org/pypi/{pkg}/{version}/json",
            cache / "releases" / f"{pkg}=={version}.json",
        )

    with ThreadPoolExecutor(max_workers=16) as pool:
        vulns = dict(zip(pairs, pool.map(release, pairs), strict=True))
    findings = []
    for name, newest, req, extra, pkg, allowed, latest in held:
        data = vulns.get((pkg, str(allowed))) or {}
        blocked = []
        for vuln in data.get("vulnerabilities") or []:
            if vuln.get("withdrawn"):
                continue
            fixes = []
            for raw in vuln.get("fixed_in") or []:
                try:
                    fixes.append(Version(raw))
                except InvalidVersion:
                    continue
            fixes = [f for f in fixes if f > allowed]
            if fixes and not any(req.specifier.contains(f, prereleases=True) for f in fixes):
                aliases = [a for a in vuln.get("aliases") or [] if a.startswith("CVE-")]
                blocked.append(
                    {
                        "id": vuln["id"],
                        "cve": aliases[0] if aliases else "",
                        "fixed_in": [str(f) for f in fixes],
                    }
                )
        if blocked:
            findings.append(
                {
                    "popular": name,
                    "downloads_30d": downloads[name],
                    "release": newest,
                    "requirement": str(req),
                    "extra": extra,
                    # Who gets the cap: everyone, those who ask for a feature
                    # extra, or the package's own developers (dev, test, docs).
                    "reaches": "developers"
                    if extra and _is_dev_group(extra)
                    else "extra"
                    if extra
                    else "everyone",
                    # Why the cap may be there on purpose, whatever the code imports:
                    # a platform (cryptography<49 on Intel macOS: no wheel), old
                    # Pythons only, or a package that pins its whole environment.
                    "intentional": intentional(req, name in pins_everything),
                    "package": pkg,
                    "allowed": str(allowed),
                    "latest": str(latest),
                    "advisories": blocked,
                }
            )
    print(f"{len(findings)} caps keep users on a release with an advisory whose fix they exclude")

    # Step 3b: the requirement as the wheel a Python 3 install picks declares it.
    # PyPI's JSON gives one file's requirements: cos-python-sdk-v5's py2 wheel
    # caps certifi at 2021.10.8, its py3 wheel does not.
    def declared(pair: tuple[str, str]) -> list[str] | None:
        path = cache / "metadata" / f"{pair[0]}=={pair[1]}.json"
        if path.exists():
            return json.loads(path.read_text(encoding="utf-8"))
        found = wheel_requirements(*pair)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(found), encoding="utf-8")
        return found

    def same(text: str, other: str) -> bool:
        try:
            a, b = Requirement(text), Requirement(other)
        except InvalidRequirement:
            return False
        return (pep503(a.name), sorted(map(str, a.specifier)), str(a.marker or "")) == (
            pep503(b.name),
            sorted(map(str, b.specifier)),
            str(b.marker or ""),
        )

    pops = sorted({(f["popular"], f["release"]) for f in findings})
    with ThreadPoolExecutor(max_workers=16) as pool:
        metadata = dict(zip(pops, pool.map(declared, pops), strict=True))
    kept, dropped = [], []
    for finding in findings:
        reqs = metadata[(finding["popular"], finding["release"])]
        if reqs is None:
            finding["source"] = "pypi_json"  # no wheel metadata to check against
            kept.append(finding)
        elif any(same(r, finding["requirement"]) for r in reqs):
            finding["source"] = "wheel_metadata"
            kept.append(finding)
        else:
            dropped.append(f"{finding['popular']} {finding['release']}: {finding['requirement']}")
    findings = kept
    print(f"{len(dropped)} dropped: the Python 3 wheel does not declare them")

    # Step 4: does the popular package import what it caps? Not asked for the
    # package's own development extras (dev, test, docs): users do not install them.
    def check(finding: dict) -> str:
        if finding["reaches"] == "developers":
            return "not_checked"
        verdict = imports_package(finding["popular"], finding["release"], finding["package"])
        return {True: "yes", False: "never", None: "unknown"}[verdict]

    with ThreadPoolExecutor(max_workers=8) as pool:
        for finding, verdict in zip(findings, pool.map(check, findings), strict=True):
            finding["imports"] = verdict

    order = {"everyone": 0, "extra": 1, "developers": 2}
    findings.sort(
        key=lambda f: (
            order[f["reaches"]],
            f["imports"] != "never",
            bool(f["intentional"]),
            -f["downloads_30d"],
        )
    )
    counts: dict = {
        reach: {
            k: sum(f["imports"] == k and f["reaches"] == reach for f in findings)
            for k in ("never", "yes", "unknown", "not_checked")
        }
        for reach in order
    }
    counts["never_and_not_intentional"] = {
        reach: sum(
            f["imports"] == "never" and not f["intentional"] and f["reaches"] == reach
            for f in findings
        )
        for reach in ("everyone", "extra")
    }
    args.out.mkdir(parents=True, exist_ok=True)
    report = {
        "top": len(rows),
        "top_list_date": top.get("last_update"),
        "capping_requirements": len(found_caps),
        "held_below_newest": len(held),
        "findings": findings,
        "dropped_not_in_python3_wheel": dropped,
        "counts": counts,
    }
    (args.out / "pypi_index.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(counts))
    return 0


if __name__ == "__main__":
    sys.exit(main())
