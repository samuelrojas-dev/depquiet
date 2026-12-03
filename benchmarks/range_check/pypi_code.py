"""Check candidates on the code: are the lines the fix adds in the release?

For each candidate release (a missed one, or a "fixed" version that lacks the
fix commit), read the files the fix changes at that release's tag and count the
fix's added lines found there (stripped, at least 12 characters, outside tests,
docs and changelogs). The first release that contains the fix commit is the
control: it must have at least 80% of them.

- lacks: the control has >= 80% and the candidate <= 20%, with the files there;
- has: the candidate has >= 80% (patched another way, e.g. a backport);
- unclear: anything else (files moved, partial changes).
"""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from packaging.version import InvalidVersion, Version

S = Path(sys.argv[1])
REPOS = S / "stale" / "repos"
SKIP = re.compile(
    r"(^|/)(tests?|testing|docs?|changelog[^/]*|news|releasenotes|\.github)(/|$)|(^|/)test_[^/]*$|_test\.[a-z]+$|\.(md|rst|txt|ya?ml|json|toml|cfg|lock)$",
    re.I,
)


def git(d: Path, *args: str) -> tuple[int, str]:
    try:
        p = subprocess.run(
            ["git", "-C", str(d), *args], capture_output=True, text=True, timeout=600
        )
    except subprocess.TimeoutExpired:
        return 1, ""
    return p.returncode, p.stdout


def tagver(tag: str, pkg: str):
    t = tag.split("/")[-1]
    names = {pkg, pkg.replace("-", "_"), pkg.replace("_", "-"), pkg.split(".")[-1]}
    t = re.sub(r"^(?:" + "|".join(re.escape(n) for n in names) + r")[-_]?", "", t, flags=re.I)
    t = re.sub(r"^(?:release|rel|version|ver|v)[-_.]?", "", t, flags=re.I)
    try:
        return Version(t)
    except InvalidVersion:
        return None


HTTP = S / "stale" / "http"


def fetch(url: str) -> str | None:
    path = HTTP / hashlib.sha1(url.encode()).hexdigest()
    if path.exists():
        text = path.read_text()
        return None if text == "\0missing" else text
    try:
        with urllib.request.urlopen(
            urllib.request.Request(url, headers={"User-Agent": "depquiet-study"}), timeout=60
        ) as r:
            text = r.read(30 * 1024 * 1024).decode("utf-8", "replace")
    except Exception as exc:
        if "404" not in str(exc):
            return None  # not cached: a network error may pass
        text = "\0missing"
    HTTP.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return None if text == "\0missing" else text


def git_diff_cached(repo: str, sha: str) -> str:
    path = HTTP / f"diff-{sha}"
    if path.exists():
        return path.read_text()
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))
    from depquiet.fixevidence import Commit
    from depquiet.rangecheck import _git_diff

    owner, name = repo.split("/", 1)
    text = _git_diff(Commit(owner, name, sha)) or ""
    if text:
        HTTP.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    return text


def changed_lines(d: Path, sha: str, sign: str) -> dict[str, list[str]]:
    """Lines the fix adds (sign "+") or removes ("-"), by file, minus lines in both."""
    repo = d.name.replace("__", "/")
    diff = git_diff_cached(repo, sha)
    plus: dict[str, list[str]] = {}
    minus: dict[str, list[str]] = {}
    cur = None
    for line in diff.splitlines():
        if line.startswith("--- "):
            continue
        if line.startswith("+++ "):
            cur = line[6:] if line.startswith("+++ b/") else None
            if cur and SKIP.search(cur):
                cur = None
            if cur:
                plus.setdefault(cur, [])
                minus.setdefault(cur, [])
        elif cur and line[:1] in "+-" and len(line[1:].strip()) >= 12:
            (plus if line[0] == "+" else minus)[cur].append(line[1:].strip())
    out = {}
    for f in plus:
        both = set(plus[f]) & set(minus.get(f, []))
        chosen = [x for x in (plus if sign == "+" else minus)[f] if x not in both]
        if chosen:
            out[f] = chosen
    return out


def added_lines(d: Path, sha: str) -> dict[str, list[str]]:
    return changed_lines(d, sha, "+")


def share(d: Path, tag: str, files: dict[str, list[str]]) -> tuple[float, bool]:
    have = total = 0
    present = True
    for path, lines in files.items():
        repo = d.name.replace("__", "/")
        text = fetch(
            f"https://raw.githubusercontent.com/{repo}/{urllib.parse.quote(tag)}/{urllib.parse.quote(path)}"
        )
        if text is None:
            present = False
            text = ""
        total += len(lines)
        have += sum(1 for line in lines if line in text)
    return (have / total if total else 0.0), present


def check(entry: dict) -> dict:
    d = REPOS / entry["repo"].replace("/", "__")
    bytag = {}
    for t in git(d, "tag")[1].split():
        v = tagver(t, entry["pkg"])
        if v is not None:
            bytag.setdefault(str(v), t)
    results = []
    for sha in entry["shas"]:
        rc, full = git(d, "rev-parse", "--verify", "-q", sha + "^{commit}")
        if rc:
            continue
        files = added_lines(d, full.strip())
        if not files:
            continue
        control = next((v for v in entry["fix_releases"] if v in bytag), None)
        if control is None:
            continue
        c_share, _ = share(d, bytag[control], files)
        removed = changed_lines(d, full.strip(), "-")
        picks = []
        if entry.get("missed"):
            m = entry["missed"]
            picks += sorted({m[0], m[len(m) // 2], m[-1]}, key=Version)
        picks += entry.get("wrong_fixed", [])
        for v in picks:
            if v not in bytag:
                continue
            s, present = share(d, bytag[v], files)
            r_share = share(d, bytag[v], removed)[0] if removed else None
            n_removed = sum(len(x) for x in removed.values())
            if s >= 0.8:
                verdict = "has"
            elif n_removed < 3:
                verdict = "only_adds"  # nothing shows the old code is still there
            elif c_share >= 0.8 and s <= 0.2 and present and r_share is not None and r_share >= 0.8:
                verdict = "lacks"
            else:
                verdict = "unclear"
            results.append(
                dict(
                    sha=full.strip()[:12],
                    version=v,
                    kind="wrong_fixed" if v in entry.get("wrong_fixed", []) else "missed",
                    share=round(s, 2),
                    removed_share=r_share if r_share is None else round(r_share, 2),
                    control=control,
                    control_share=round(c_share, 2),
                    verdict=verdict,
                    files=list(files)[:3],
                    lines=sum(len(x) for x in files.values()),
                )
            )
    return dict(entry, checks=results)


def main() -> None:
    entries = [
        e
        for e in json.loads((S / "stale" / "all.json").read_text())
        if e.get("missed") or e.get("wrong_fixed")
    ]
    with ThreadPoolExecutor(12) as ex:
        out = list(ex.map(check, entries))
    (S / "stale" / "verified.json").write_text(json.dumps(out, indent=1))
    summary: dict[str, dict[str, int]] = {}
    for e in out:
        for kind in ("missed", "wrong_fixed"):
            verdicts = {c["verdict"] for c in e["checks"] if c["kind"] == kind}
            if not verdicts:
                continue
            v = (
                "lacks"
                if verdicts == {"lacks"}
                else "has"
                if "has" in verdicts
                else "only_adds"
                if verdicts == {"only_adds"}
                else "mixed/unclear"
            )
            summary.setdefault(kind, {}).setdefault(v, 0)
            summary[kind][v] += 1
    print(json.dumps(summary, indent=1))


if __name__ == "__main__":
    main()
