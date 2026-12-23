"""Check the records in ``src/depquiet/data/wrong_packages.json`` against the published packages.

Each row says a PyPI record is about another product: PYSEC-2022-43167 names ``selenium``, but
the bug is in Selenium Server (Grid), which is Java. depquiet filters those alerts, so a row is
kept only while this holds:

- ``absent``: no file name or Python source line in the sampled releases of ``package`` matches it.
- ``present``: when the right product is on PyPI too, the release in ``control`` does match, which
  shows the pattern finds the code when it is there.

Reads wheels (what pip installs), or the sdist when a release has no wheel. Nothing is run.

    python corrections/wrong_packages.py [--samples 12] [PACKAGE ...]
"""

from __future__ import annotations

import argparse
import io
import json
import re
import sys
import tarfile
import urllib.request
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from depquiet.rangecheck_locks import covered, version_key

DATA = Path(__file__).resolve().parent.parent / "src/depquiet/data/wrong_packages.json"


def get(url: str) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": "depquiet-corrections"})
    with urllib.request.urlopen(request, timeout=120) as response:
        return response.read()


def contents(files: list[dict]) -> dict[str, bytes]:
    """The files of a release's smallest wheel, or of its sdist."""
    kinds = {"bdist_wheel": 0, "sdist": 1}
    usable = [
        f
        for f in files
        if f["packagetype"] in kinds and f["filename"].endswith((".whl", ".zip", ".tar.gz"))
    ]
    if not usable:
        return {}
    best = min(usable, key=lambda f: (kinds[f["packagetype"]], f["size"]))
    raw = io.BytesIO(get(best["url"]))
    if best["filename"].endswith(".tar.gz"):
        with tarfile.open(fileobj=raw) as tar:
            members = [m for m in tar.getmembers() if m.isfile()]
            return {m.name: tar.extractfile(m).read() for m in members}
    with zipfile.ZipFile(raw) as archive:
        return {n: archive.read(n) for n in archive.namelist() if not n.endswith("/")}


def matches(files: dict[str, bytes], pattern: str) -> list[str]:
    """Files whose name matches, or that have a Python line matching, ``pattern``."""
    regex = re.compile(pattern)
    return [
        name
        for name, data in files.items()
        if regex.search(name)
        or (
            name.endswith(".py")
            and any(regex.search(line) for line in data.decode("utf-8", "replace").splitlines())
        )
    ]


def sample(versions: list[str], count: int) -> list[str]:
    """Up to ``count`` versions spread over the list, the first and the last included."""
    if len(versions) <= count:
        return versions
    return [versions[round(i * (len(versions) - 1) / (count - 1))] for i in range(count)]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("packages", nargs="*")
    parser.add_argument("--samples", type=int, default=12)
    args = parser.parse_args()
    failed = 0
    for row in json.loads(DATA.read_text("utf-8"))["records"]:
        package = row["package"]["name"]
        if args.packages and package not in args.packages:
            continue
        releases = json.loads(get(f"https://pypi.org/pypi/{package}/json"))["releases"]
        flagged = sorted(
            (
                v
                for v, files in releases.items()
                if files and version_key(v, "PyPI") and covered([row], v)
            ),
            key=lambda v: version_key(v, "PyPI"),
        )
        read, found = [], {}
        for version in sample(flagged, args.samples):
            files = contents(releases[version])
            if files:
                read.append(version)
                if hits := matches(files, row["absent"]):
                    found[version] = hits[:3]
        control = ""
        if row.get("control"):
            name, _, version = row["control"].partition("==")
            release = json.loads(get(f"https://pypi.org/pypi/{name}/{version}/json"))["urls"]
            hits = matches(contents(release), row["absent"])
            control = f"; control {row['control']}: {hits[0] if hits else 'NOT FOUND'}"
            failed += not hits
        failed += bool(found) or not read
        print(
            f"{'FAIL' if found or not read else 'ok  '} {row['id']} {package}: "
            f"{len(flagged)} releases flagged, {len(read)} read ({', '.join(read)})"
            f"{'; found in ' + str(found) if found else ''}{control}"
        )
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
