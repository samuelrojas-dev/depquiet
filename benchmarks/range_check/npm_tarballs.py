"""npm releases an advisory leaves out that still have the code its fix removes.

Same rule as depquiet --range-check, on the published tarballs:
1. candidates: releases no range covers, published before the advisory, and
   either above an open-ended range's last_affected or at/above a named patched
   release;
2. the fix commit's diff (shallow git fetch), lines >= 12 chars, outside
   tests/docs, minus lines both added and removed;
3. each candidate's tarball: files matched by path suffix (package/<path>).
   Reported when >= 80% of removed lines (>= 3) are present and <= 20% of the
   added ones. The newest release that a range calls patched, or the first
   release after, must have >= 80% of the added lines (control), so code that is
   not shipped as-is (built bundles) says nothing.
"""

from __future__ import annotations

import hashlib
import io
import json
import re
import sys
import tarfile
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))
from depquiet.fixevidence import Commit, _repo_only
from depquiet.rangecheck import _git_diff

S = Path(sys.argv[1])
OUT = S / "npmgap"
CACHE = OUT / "cache"
CACHE.mkdir(parents=True, exist_ok=True)
COMMIT = re.compile(r"github\.com/([^/]+)/([^/#?]+)/commit/([0-9a-f]{40})", re.I)
SEMVER = re.compile(r"^(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+.*)?$")


def key(v: str):
    m = SEMVER.match(v.strip().lstrip("v="))
    if not m:
        return None
    pre = m[4]
    return (int(m[1]), int(m[2]), int(m[3]), 0 if pre else 1, pre or "")


def get(url: str, binary: bool = False):
    path = CACHE / hashlib.sha1(url.encode()).hexdigest()
    if path.exists():
        data = path.read_bytes()
        return None if data == b"\0" else (data if binary else data.decode("utf-8", "replace"))
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "depquiet-study"})
        with urllib.request.urlopen(req, timeout=90) as r:
            data = r.read(30 * 1024 * 1024)
    except Exception as exc:
        if "404" in str(exc):
            path.write_bytes(b"\0")
        return None
    path.write_bytes(data)
    return data if binary else data.decode("utf-8", "replace")


def packument(pkg: str):
    text = get("https://registry.npmjs.org/" + urllib.parse.quote(pkg, safe="@"))
    try:
        return json.loads(text) if text else None
    except ValueError:
        return None


def covered(affected: dict, k) -> bool:
    if k is None:
        return False
    for rng in affected.get("ranges", []):
        low = None
        for e in rng.get("events", []):
            if "introduced" in e:
                low = key(e["introduced"]) or (0, 0, 0, 0, "")
            elif low is not None and ("fixed" in e or "last_affected" in e):
                high = key(e.get("fixed") or e.get("last_affected"))
                if high is not None and low <= k and (k < high if "fixed" in e else k <= high):
                    return True
                low = None
        if low is not None and k >= low:
            return True
    return False


def candidates(affected: dict, published: str, times: dict) -> list[str]:
    bounds = []  # (kind, key)
    for rng in affected.get("ranges", []):
        for e in rng.get("events", []):
            if "fixed" in e and key(e["fixed"]):
                bounds.append(("fixed", key(e["fixed"])))
            if "last_affected" in e and key(e["last_affected"]):
                bounds.append(("last", key(e["last_affected"])))
    out = []
    for v, t in times.items():
        k = key(v)
        if k is None or k[3] == 0 or not isinstance(t, str) or t[:10] >= published:
            continue  # pre-releases and releases after the advisory are left alone
        if covered(affected, k):
            continue
        if any((kind == "fixed" and k >= b) or (kind == "last" and k > b) for kind, b in bounds):
            out.append(v)
    return sorted(out, key=key)


def changed(diff: str):
    files, cur = {}, None
    for line in diff.splitlines():
        if line.startswith("+++ "):
            cur = line[6:] if line.startswith("+++ b/") else None
            if cur and (
                _repo_only(cur)
                or re.search(
                    r"(^|/)(__tests__|test|tests|spec|e2e)(/|$)|\.(test|spec)\.[jt]sx?$|\.d\.ts$|\.map$",
                    cur,
                )
            ):
                cur = None
            if cur:
                files.setdefault(cur, ([], []))
        elif line.startswith("--- "):
            continue
        elif cur and line[:1] in "+-" and len(line[1:].strip()) >= 12:
            files[cur][0 if line[0] == "-" else 1].append(line[1:].strip())
    out = {}
    for f, (rem, add) in files.items():
        both = set(rem) & set(add)
        rem = [x for x in rem if x not in both]
        add = [x for x in add if x not in both]
        if rem or add:
            out[f] = (rem, add)
    return out


def tarball(pkg: str, version: str, doc: dict):
    url = ((doc.get("versions") or {}).get(version) or {}).get("dist", {}).get("tarball")
    data = get(url, binary=True) if url else None
    if not data:
        return None
    files = {}
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
            for m in tar.getmembers():
                if m.isfile() and m.size < 5_000_000:
                    f = tar.extractfile(m)
                    if f:
                        name = m.name.split("/", 1)[1] if "/" in m.name else m.name
                        files[name] = f.read().decode("utf-8", "replace")
    except (tarfile.TarError, OSError, EOFError):
        return None
    return files


def share(files: dict, lines_by_path: dict, which: int):
    found = total = 0
    matched = []
    for path, pair in lines_by_path.items():
        hit = max((r for r in files if path == r or path.endswith("/" + r)), key=len, default=None)
        if hit is None:
            continue
        text = {ln.strip() for ln in files[hit].splitlines()}
        matched.append(hit)
        total += len(pair[which])
        found += sum(1 for ln in pair[which] if ln in text)
    return found, total, matched


def check(row: dict) -> dict | None:
    done = OUT / "done" / hashlib.sha1((row["id"] + row["pkg"]).encode()).hexdigest()
    if done.exists():
        return json.loads(done.read_text())
    result = _check(row)
    done.parent.mkdir(parents=True, exist_ok=True)
    done.write_text(json.dumps(result))
    return result


def _check(row: dict) -> dict | None:
    doc = packument(row["pkg"])
    if not doc:
        return None
    times = {k: v for k, v in (doc.get("time") or {}).items() if k not in ("created", "modified")}
    cands = candidates(row["affected"], row["published"], times)
    if not cands:
        return None
    result = dict(
        id=row["id"],
        pkg=row["pkg"],
        sev=row["sev"],
        published=row["published"],
        candidates=len(cands),
        checks=[],
    )
    for url in row["commits"]:
        m = COMMIT.search(url)
        if not m:
            continue
        commit = Commit(m[1], m[2].removesuffix(".git"), m[3].lower())
        dpath = CACHE / f"diff-{commit.sha}"
        diff = dpath.read_text() if dpath.exists() else (_git_diff(commit) or "")
        if not dpath.exists():
            dpath.write_text(diff)
        lines = changed(diff)
        if not lines:
            continue
        # control: the first release after the newest candidate
        after = sorted(
            (v for v in times if key(v) and key(v)[3] == 1 and key(v) > key(cands[-1])), key=key
        )
        control = None
        for v in after[:3]:
            files = tarball(row["pkg"], v, doc)
            if files is None:
                continue
            a = share(files, lines, 1)
            if a[1] and a[0] >= 0.8 * a[1]:
                control = v
                break
        for v in sorted({cands[0], cands[len(cands) // 2], cands[-1]}, key=key):
            files = tarball(row["pkg"], v, doc)
            if files is None:
                continue
            rem = share(files, lines, 0)
            add = share(files, lines, 1)
            lacks = (
                control is not None
                and rem[1] >= 3
                and rem[0] >= 0.8 * rem[1]
                and (add[1] == 0 or add[0] <= 0.2 * add[1])
            )
            has = add[1] >= 3 and add[0] >= 0.8 * add[1]
            result["checks"].append(
                dict(
                    version=v,
                    commit=commit.url,
                    removed=rem[:2],
                    added=add[:2],
                    files=rem[2][:2],
                    control=control,
                    verdict="lacks" if lacks else "has" if has else "unclear",
                )
            )
    result["all_candidates"] = cands
    return result


def npm_rows() -> list[dict]:
    """One row per (advisory, npm package) of GitHub's reviewed advisories in S/adb."""
    rows = []
    for f in (S / "adb" / "advisories" / "github-reviewed").glob("*/*/*/*.json"):
        v = json.loads(f.read_text())
        if v.get("withdrawn"):
            continue
        commits = [r["url"] for r in v.get("references", []) if COMMIT.search(r.get("url", ""))]
        by_pkg: dict[str, dict] = {}
        for a in v.get("affected", []):
            if (a.get("package") or {}).get("ecosystem") != "npm":
                continue
            # Every range of the package together: remark-html's advisory lists 14.0.0 in
            # a second entry, and reading one entry alone called 14.0.0 left out.
            merged = by_pkg.setdefault(a["package"]["name"], {"ranges": []})
            merged["ranges"] += a.get("ranges", [])
        for pkg, affected in by_pkg.items():
            rows.append(
                dict(
                    id=v["id"],
                    pkg=pkg,
                    published=v.get("published", "")[:10],
                    sev=(v.get("database_specific") or {}).get("severity"),
                    commits=commits,
                    affected=affected,
                )
            )
    return rows


def main() -> None:
    rows = [r for r in npm_rows() if r["commits"]]
    out = []
    with ThreadPoolExecutor(6) as ex:
        futures = [ex.submit(check, r) for r in rows]
        for n, f in enumerate(as_completed(futures), 1):
            try:
                r = f.result()
            except Exception as exc:
                print("error", exc, flush=True)
                continue
            if r:
                out.append(r)
            if n % 250 == 0:
                print(f"{n}/{len(rows)}", flush=True)
    (OUT / "results.json").write_text(json.dumps(out, indent=1))
    confirmed = [
        r for r in out if r["checks"] and all(c["verdict"] == "lacks" for c in r["checks"])
    ]
    print("entries with candidates", len(out), "| confirmed", len(confirmed))
    for r in confirmed:
        c = r["checks"][-1]
        print(
            r["id"],
            r["pkg"],
            r["sev"],
            r["published"],
            len(r["all_candidates"]),
            r["all_candidates"][0],
            "..",
            r["all_candidates"][-1],
            "rm",
            c["removed"],
            "add",
            c["added"],
            "control",
            c["control"],
            c["files"][:1],
        )


if __name__ == "__main__":
    main()
