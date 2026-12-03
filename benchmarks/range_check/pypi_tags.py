"""Advisory ranges against fix commits, for every PyPI advisory that links one.

For each (advisory, package) with a GitHub commit link, and each PyPI release of
the package that has a git tag:

- contains: the tag contains the fix commit, or a commit whose message has the
  fix's subject or "cherry picked from commit <sha>" (a backport);
- flagged: some range of the advisory covers the release.

Candidates:
- missed: not flagged, lacks the fix, with a flagged release below it and a
  release containing the fix above it;
- wrong_fixed: a range says "fixed: F" and F lacks the fix.

Candidates are then checked on the code (verify_lines.py).
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import urllib.request
from collections import defaultdict
from concurrent.futures import ProcessPoolExecutor, as_completed
from pathlib import Path

from packaging.version import InvalidVersion, Version

S = Path(sys.argv[1])

ENV = {**os.environ, "GIT_NO_LAZY_FETCH": "1", "GIT_TERMINAL_PROMPT": "0"}
REPOS = S / "stale" / "repos"
COMMIT = re.compile(r"github\.com/([^/]+/[^/#?]+)/commit/([0-9a-f]{7,40})", re.I)


def V(s: str | None) -> Version | None:
    try:
        return Version(s) if s else None
    except InvalidVersion:
        return None


def git(d: Path, *args: str, timeout: int = 900) -> tuple[int, str]:
    try:
        p = subprocess.run(
            ["git", "-C", str(d), *args], capture_output=True, text=True, timeout=timeout, env=ENV
        )
    except subprocess.TimeoutExpired:
        return 1, ""
    return p.returncode, p.stdout


def tagver(tag: str, pkg: str) -> Version | None:
    t = tag.split("/")[-1]
    names = {pkg, pkg.replace("-", "_"), pkg.replace("_", "-"), pkg.split(".")[-1]}
    t = re.sub(r"^(?:" + "|".join(re.escape(n) for n in names) + r")[-_]?", "", t, flags=re.I)
    t = re.sub(r"^(?:release|rel|version|ver|v)[-_.]?", "", t, flags=re.I)
    return V(t)


def releases(pkg: str) -> dict[Version, str]:
    cache = S / "stale" / "pypi" / f"{pkg.lower()}.json"
    if not cache.exists():
        cache.parent.mkdir(parents=True, exist_ok=True)
        try:
            with urllib.request.urlopen(f"https://pypi.org/pypi/{pkg}/json", timeout=30) as r:
                data = json.load(r)
            rel = {
                k: min(f["upload_time"] for f in fs)
                for k, fs in data["releases"].items()
                if fs and not all(f.get("yanked") for f in fs)
            }
        except Exception:
            rel = {}
        cache.write_text(json.dumps(rel))
    out = {}
    for k, t in json.loads(cache.read_text()).items():
        v = V(k)
        if v is not None and not v.is_prerelease and not v.is_devrelease:
            out[v] = t
    return out


def flagged(affected: list[dict], v: Version) -> bool:
    for a in affected:
        if str(v) in a.get("versions", []):
            return True
        for rg in a.get("ranges", []):
            lo = None
            for e in rg.get("events", []):
                if "introduced" in e:
                    lo = V(e["introduced"]) or Version("0")
                elif lo is not None and ("fixed" in e or "last_affected" in e):
                    hi = V(e.get("fixed") or e.get("last_affected"))
                    if hi is not None and (lo <= v < hi if "fixed" in e else lo <= v <= hi):
                        return True
                    lo = None
            if lo is not None and v >= lo:
                return True
    return False


def _subject(raw: str) -> str:
    """The first message line of a raw commit object."""
    _, _, message = raw.partition("\n\n")
    return message.strip().splitlines()[0] if message.strip() else ""


def one_repo(repo: str, entries: list[dict]) -> list[dict]:
    done = S / "stale" / "done" / (repo.replace("/", "__") + ".json")
    if done.exists():
        return json.loads(done.read_text())
    out = _one_repo(repo, entries)
    done.parent.mkdir(parents=True, exist_ok=True)
    done.write_text(json.dumps(out))
    return out


def _one_repo(repo: str, entries: list[dict]) -> list[dict]:
    d = REPOS / repo.replace("/", "__")
    if not d.exists():
        return [dict(e, state="no-repo") for e in entries]
    tags = git(d, "tag")[1].split()
    contains_cache: dict[str, set[str]] = {}
    out = []
    for e in entries:
        shas = []
        for short in e["shas"]:
            rc, full = git(d, "rev-parse", "--verify", "-q", short + "^{commit}")
            if rc == 0:
                shas.append(full.strip())
        if not shas:
            out.append(dict(e, state="missing-commit"))
            continue
        rel = releases(e["pkg"])
        bytag = {}
        for t in tags:
            v = tagver(t, e["pkg"])
            if v in rel:
                bytag.setdefault(v, t)
        if not bytag:
            out.append(dict(e, state="no-tags"))
            continue
        having: set[str] = set()
        for sha in shas:
            if sha not in contains_cache:
                contains_cache[sha] = set(git(d, "tag", "--contains", sha)[1].split())
            having |= contains_cache[sha]
        subjects = [_subject(git(d, "cat-file", "commit", sha)[1]) for sha in shas]

        def contains(
            v: Version,
            bytag: dict = bytag,
            having: set = having,
            shas: list = shas,
            subjects: list = subjects,
        ) -> bool:
            t = bytag[v]
            if t in having:
                return True
            for sha, subject in zip(shas, subjects, strict=True):
                for pattern in ([subject] if len(subject) >= 20 else []) + [sha[:10]]:
                    _, found = git(d, "log", "-F", "--grep", pattern, "-n", "1", "--format=%H", t)
                    if found.strip():
                        return True
            return False

        versions = sorted(bytag)
        has = {v: bytag[v] in having for v in versions}
        fix_rel = [v for v in versions if has[v]]
        flag = {v: flagged(e["affected"], v) for v in versions}
        missed = []
        if fix_rel:
            for v in versions:
                if flag[v] or has[v]:
                    continue
                below = any(flag[u] for u in versions if u < v)
                if below and any(f > v for f in fix_rel) and not contains(v):
                    missed.append(str(v))
        wrong = []
        for a in e["affected"]:
            for rg in a.get("ranges", []):
                for ev in rg.get("events", []):
                    f = V(ev.get("fixed"))
                    if f in bytag and not has[f] and not contains(f):
                        wrong.append(str(f))
        out.append(
            dict(
                e,
                state="ok",
                fix_releases=[str(v) for v in fix_rel[:3]],
                missed=missed,
                wrong_fixed=sorted(set(wrong)),
                tags=len(bytag),
            )
        )
    return out


def main() -> None:
    advisories = {}
    for f in (S / "adb" / "advisories" / "github-reviewed").glob("*/*/*/*.json"):
        v = json.loads(f.read_text())
        if not v.get("withdrawn"):
            advisories[v["id"]] = v
    by_repo: dict[str, list[dict]] = defaultdict(list)
    for adv in advisories.values():
        commits = defaultdict(list)
        for ref in adv.get("references", []):
            m = COMMIT.search(ref.get("url", ""))
            if m:
                commits[m.group(1).lower()].append(m.group(2).lower())
        if not commits:
            continue
        pkgs = defaultdict(list)
        for a in adv.get("affected", []):
            if (a.get("package") or {}).get("ecosystem") == "PyPI":
                pkgs[a["package"]["name"]].append(a)
        for pkg, affected in pkgs.items():
            for repo, shas in commits.items():
                by_repo[repo].append(
                    dict(
                        id=adv["id"],
                        pkg=pkg,
                        repo=repo,
                        shas=sorted(set(shas)),
                        severity=(adv.get("database_specific") or {}).get("severity"),
                        published=adv.get("published", "")[:10],
                        affected=affected,
                    )
                )
    # TensorFlow: 4,695 entries for three package names, fixes in C++ that the
    # line check cannot read, and the slowest repository by far. Left out.
    skipped = by_repo.pop("tensorflow/tensorflow", [])
    print("left out: tensorflow/tensorflow", len(skipped), "entries", flush=True)
    results = []
    with ProcessPoolExecutor(4) as ex:
        futures = {ex.submit(one_repo, repo, entries): repo for repo, entries in by_repo.items()}
        for n, f in enumerate(as_completed(futures), 1):
            try:
                results.extend(f.result())
            except Exception as exc:
                print("error", futures[f], exc, flush=True)
            if n % 50 == 0:
                print(f"{n}/{len(futures)} repos", flush=True)
    for r in results:
        r.pop("affected", None)
    (S / "stale" / "all.json").write_text(json.dumps(results, indent=1))
    states = defaultdict(int)
    for r in results:
        states[r["state"]] += 1
    print(dict(states))
    print("entries with missed releases:", sum(1 for r in results if r.get("missed")))
    print("entries with a wrong fixed version:", sum(1 for r in results if r.get("wrong_fixed")))


if __name__ == "__main__":
    main()
