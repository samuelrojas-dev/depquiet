"""How many public repositories lock a release that every scanner calls clean.

GitHub code search finds candidate lockfiles; each file is then fetched and
parsed, and counted only when it pins exactly the package and release
(`sentence-transformers==5.13.1` is not transformers 5.13.1). Forks are left
out. Code search is an index, not a census: counts are a floor.
"""

import json
import re
import subprocess
import sys
import time
import tomllib
import urllib.request
from pathlib import Path

OUT = Path(sys.argv[1])
TARGETS = {
    "transformers": [
        "5.9.0",
        "5.10.1",
        "5.10.2",
        "5.11.0",
        "5.12.0",
        "5.12.1",
        "5.13.0",
        "5.13.1",
        "5.14.0",
        "5.14.1",
        "5.15.0",
        "5.15.1",
        "5.16.0",
        "5.16.1",
    ],
    "nltk": ["3.9.4", "3.10.0", "3.10.1", "3.10.2"],
    "lightrag-hku": ["1.3.8", "1.3.9"],
    "django": [
        "5.0",
        "5.0.1",
        "5.0.2",
        "5.0.3",
        "5.0.4",
        "5.0.6",
        "5.0.7",
        "5.0.8",
        "5.0.9",
        "5.0.10",
        "5.0.11",
        "5.0.12",
        "5.0.13",
        "5.0.14",
    ],
    "streamlit": ["1.53.1", "1.54.0", "1.55.0", "1.56.0", "1.57.0", "1.58.0"],
}
ADVISORY = {
    "transformers": "GHSA-x9r9-c232-4q39",
    "nltk": "GHSA-9r6g-266r-89x4",
    "lightrag-hku": "GHSA-v9w6-9hq9-33ch",
    "django": "GHSA-vrcr-9hj9-jcg6",
    "streamlit": "GHSA-vqwp-45wm-r9r5",
}


def search(q: str) -> tuple[int, list[dict]]:
    for attempt in range(3):
        p = subprocess.run(
            ["gh", "api", "-X", "GET", "search/code", "-f", f"q={q}", "-f", "per_page=100"],
            capture_output=True,
            text=True,
        )
        if p.returncode == 0:
            data = json.loads(p.stdout)
            return data.get("total_count", 0), data.get("items", [])
        time.sleep(30 * (attempt + 1))
    print("search failed:", q, p.stderr[:200], flush=True)
    return -1, []


def norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def pins(path: str, text: str) -> set[tuple[str, str]]:
    out = set()
    if path.endswith(".lock"):
        try:
            for p in tomllib.loads(text).get("package", []):
                if "name" in p and "version" in p:
                    out.add((norm(p["name"]), p["version"]))
        except Exception:
            pass
    else:
        for m in re.finditer(
            r"^\s*([A-Za-z0-9_.\-]+)(?:\[[^\]]*\])?\s*==\s*([A-Za-z0-9_.+\-]+)", text, re.M
        ):
            out.add((norm(m[1]), m[2]))
    return out


def raw(item: dict) -> str | None:
    url = (
        item["html_url"]
        .replace("https://github.com/", "https://raw.githubusercontent.com/")
        .replace("/blob/", "/", 1)
    )
    try:
        with urllib.request.urlopen(
            urllib.request.Request(url, headers={"User-Agent": "depquiet-study"}), timeout=60
        ) as r:
            return r.read(40 * 1024 * 1024).decode("utf-8", "replace")
    except Exception:
        return None


def main() -> None:
    found: dict[str, dict] = {}
    totals = []
    for pkg, versions in TARGETS.items():
        for v in versions:
            queries = [
                (f'"name = \\"{pkg}\\"" "version = \\"{v}\\"" filename:uv.lock', "uv.lock"),
                (f'"name = \\"{pkg}\\"" "version = \\"{v}\\"" filename:poetry.lock', "poetry.lock"),
                (f'"{pkg}=={v}" extension:txt', "requirements"),
            ]
            for q, kind in queries:
                total, items = search(q)
                totals.append(dict(pkg=pkg, version=v, kind=kind, total=total, fetched=len(items)))
                for it in items:
                    repo = it["repository"]
                    if repo.get("fork"):
                        continue
                    key = it["html_url"]
                    if key in found:
                        continue
                    text = raw(it)
                    if text is None:
                        continue
                    if (norm(pkg), v) in pins(it["path"], text):
                        found[key] = dict(
                            repo=repo["full_name"], path=it["path"], pkg=pkg, version=v, kind=kind
                        )
                print(
                    pkg, v, kind, "total", total, "| confirmed files so far", len(found), flush=True
                )
                time.sleep(7)
    (OUT / "found.json").write_text(
        json.dumps(dict(found=list(found.values()), totals=totals), indent=1)
    )
    repos = {}
    for f in found.values():
        repos.setdefault(f["repo"], set()).add(f"{f['pkg']} {f['version']}")
    print("files", len(found), "repos", len(repos))
    by_pkg = {}
    for f in found.values():
        by_pkg.setdefault(f["pkg"], set()).add(f["repo"])
    for p, rs in by_pkg.items():
        print(p, ADVISORY[p], len(rs), "repos")


if __name__ == "__main__":
    main()
