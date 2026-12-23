"""Build the list of browsers that Playwright and Puppeteer install, and their exploited bugs.

``pip install playwright==1.43.0`` and ``playwright install`` bring Chromium 124.0.6367.29, from
April 2024, and Playwright starts it without its sandbox. Bugs in that Chromium have been used in
real attacks, and no advisory for ``playwright`` says so, so a scanner reports nothing. It matters
when the browser opens pages someone else wrote: a scraper, a PDF or screenshot service, an AI agent.

- The browser of each release is what the package itself asks for: ``browsers.json`` in
  Playwright's driver, ``revisions.js`` in ``puppeteer-core``. Nothing is run or installed.
- The bugs are the ones of ``electron_chromium.json``, on CISA's list of vulnerabilities used in
  real attacks. A Chromium has a bug when it is older than the fix and not older than the oldest
  Chromium known to have had it, the one of an Electron release that needed the patch. A browser
  older than that may have it too, but there is no proof here, so it is left out.

It writes ``../src/depquiet/data/browsers.json``, which ``depquiet scan`` checks lockfiles against
with no network. What was read is kept there, so a second run only reads new releases.

Usage: python corrections/browsers.py [--all]
"""

from __future__ import annotations

import argparse
import io
import json
import re
import sys
import tarfile
import urllib.parse
import zipfile
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "src"))
sys.path.insert(0, str(HERE))

from unnamed_packages import Archive, fetch  # noqa: E402

DATA = HERE.parent / "src" / "depquiet" / "data"
OUT = DATA / "browsers.json"
LICENSE = "CVE records (CVE Program terms of use) and CISA's KEV catalog (CC0 1.0)."
STABLE = re.compile(r"\d+\.\d+\.\d+(\.post\d+)?")
PUPPETEER = 20  # before it, a release names a build number and not a version


def key(version: str) -> tuple[int, ...]:
    return tuple(int(p) for p in version.split("."))


def from_browsers_json(data: bytes) -> str:
    """The Chromium in a driver's browsers.json; "" before 1.22, which gives a build number."""
    listed = json.loads(data)["browsers"]
    return next((str(b.get("browserVersion") or "") for b in listed if b["name"] == "chromium"), "")


def from_revisions(source: str) -> str:
    found = re.search(r"\bchrome: ['\"]([\d.]+)['\"]", source)
    return found[1] if found else ""


def tarball_file(url: str, path: str) -> bytes:
    with tarfile.open(fileobj=io.BytesIO(fetch(url)[0])) as tar:
        for member in tar:
            if re.search(path, member.name) and (f := tar.extractfile(member)):
                return f.read()
    return b""


def pypi(name: str) -> dict[str, Callable[[], str]]:
    def read(url: str) -> str:
        with zipfile.ZipFile(io.BufferedReader(Archive(url, 4_000_000), 1 << 15)) as z:
            path = next(n for n in z.namelist() if n.endswith("driver/package/browsers.json"))
            return from_browsers_json(z.read(path))

    listed = json.loads(fetch(f"https://pypi.org/pypi/{name}/json")[0])["releases"]
    smallest = {}
    for v, uploads in listed.items():
        wheels = [f for f in uploads if f["filename"].endswith(".whl") and f["size"] > 1_000_000]
        if wheels and STABLE.fullmatch(v):
            smallest[v] = min(wheels, key=lambda f: f["size"])["url"]
    return {v: lambda url=url: read(url) for v, url in smallest.items()}


def npm(name: str) -> dict[str, Callable[[], str]]:
    holder = "puppeteer-core" if name == "puppeteer" else name
    listed = json.loads(
        fetch(f"https://registry.npmjs.org/{urllib.parse.quote(holder, safe='@')}")[0]
    )["versions"]

    def read(url: str) -> str:
        if name == "puppeteer":
            return from_revisions(tarball_file(url, r"/revisions\.js$").decode())
        data = tarball_file(url, r"^package/browsers\.json$")
        return from_browsers_json(data) if data else ""

    return {
        v: lambda url=r["dist"]["tarball"]: read(url)
        for v, r in listed.items()
        if STABLE.fullmatch(v) and (name != "puppeteer" or key(v)[0] >= PUPPETEER)
    }


# Playwright starts Chromium with --no-sandbox unless told otherwise; Puppeteer does not.
PACKAGES: list[tuple[str, str, bool, Callable[[str], dict[str, Callable[[], str]]]]] = [
    ("PyPI", "playwright", False, pypi),
    ("PyPI", "patchright", False, pypi),
    ("npm", "playwright-core", False, npm),
    ("npm", "patchright-core", False, npm),
    ("npm", "puppeteer", True, npm),
]


def windows(bugs: list[dict[str, Any]], chromium: dict[str, str]) -> list[dict[str, Any]]:
    """Each bug with ``since``, the oldest Chromium milestone proved to have had it."""
    out = []
    for bug in bugs:
        had = []
        for line, fixed in bug["fixed"].items():
            before = [
                v
                for v in chromium
                if v.split(".")[0] == line and (fixed is None or key(v) < key(fixed))
            ]
            if before:
                had.append(key(chromium[max(before, key=key)])[0])
        if had:
            kept = {k: bug[k] for k in ("id", "summary", "severity", "exploited", "chrome")}
            out.append({**kept, "since": min(had)})
    return out


def electrons() -> dict[str, str]:
    """Electron release -> its Chromium."""
    latest = json.loads(fetch("https://registry.npmjs.org/electron-to-chromium/latest")[0])
    text = tarball_file(latest["dist"]["tarball"], r"^package/full-versions\.js$").decode()
    return dict(re.findall(r'"(\d+\.\d+\.\d+)":\s*"([\d.]+)"', text))


def main() -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n\n")[0])
    parser.add_argument("--all", action="store_true", help="read every release again")
    args = parser.parse_args()
    before: dict[tuple[str, str], dict[str, str]] = {}
    if OUT.exists() and not args.all:
        for row in json.loads(OUT.read_text("utf-8"))["packages"]:
            before[row["package"]["ecosystem"], row["package"]["name"]] = row["releases"]
    packages = []
    for ecosystem, name, sandbox, listing in PACKAGES:
        have = before.get((ecosystem, name), {})
        listed = listing(name)
        todo = [v for v in listed if v not in have]
        with ThreadPoolExecutor(4) as pool:
            read = dict(
                zip(todo, pool.map(lambda v, listed=listed: listed[v](), todo), strict=True)
            )
        # "" is kept too: that release names no version, and is not read again.
        releases = {v: have.get(v, read.get(v, "")) for v in sorted(listed, key=_order)}
        named = [v for v, browser in releases.items() if browser]
        print(f"{ecosystem} {name}: {len(releases)} releases, {len(named)} name a version")
        packages.append(
            {
                "package": {"ecosystem": ecosystem, "name": name},
                "sandbox": sandbox,
                "releases": releases,
            }
        )
    exploited = json.loads((DATA / "electron_chromium.json").read_text("utf-8"))["bugs"]
    bugs = windows(exploited, electrons())
    out = {
        "built": datetime.now(UTC).date().isoformat(),
        "license": LICENSE,
        "bugs": bugs,
        "packages": packages,
    }
    OUT.write_text(json.dumps(out, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"{len(bugs)} bugs used in real attacks")
    return 0


def _order(version: str) -> tuple[int, ...]:
    return tuple(int(p) for p in re.findall(r"\d+", version))


if __name__ == "__main__":
    sys.exit(main())
