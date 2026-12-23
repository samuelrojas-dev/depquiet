"""Build the list of npm and PyPI packages that install a program whose advisories never name them.

``npm install deno`` downloads the Deno runtime. GitHub's advisories for Deno name the ``deno``
crate and nothing else, so ``npm audit`` reports every release of the npm package clean, the ones
with a critical vulnerability included. The same happens with mise, Microsoft Kiota and others:
the program is published in one registry, installed from another, and the advisory names only the
first.

``PROGRAMS`` lists the packages, each found by looking for npm and PyPI packages that share a
repository with an advisory that does not name them, and then read by hand to see what they
install. This script checks each release again, since a package can start (or stop) shipping the
program at any point: npm's ``deno`` 0.1.1 and ``mise`` 3.0.0 are other people's old projects.
A release counts only when everything its entry lists holds:

- ``platform``: the package that carries the executable for Linux has a release with the same
  number;
- ``wheel``: the wheel holds the executable;
- ``text``: a file of the release has this text: the program version it downloads, or the GitHub
  release it downloads it from;
- ``tag``: the program's repository has a tag with this number;
- ``since``: the release is this one or a later one. PyPI's ``deno`` 0.0.2 holds a Deno too, but
  it is Deno 2.3.5.

An advisory is kept when it names the program, neither it nor another with a shared alias names
the package, OSV.dev has no record of it for the package either, and its range covers one of
those releases. Ranges are read as Dependabot does, with GitHub's
``last_known_affected_version_range`` (see ``program_covered`` in ``depquiet.corrections``).

It writes ``../src/depquiet/data/bundled_programs.json``, which ``depquiet scan`` checks
lockfiles against with no network. Nothing it downloads is run.

Usage: python corrections/bundled_programs.py ADVISORY_DATABASE_DIR
"""

from __future__ import annotations

import argparse
import io
import json
import re
import subprocess
import sys
import tarfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from functools import cache
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "src"))

from depquiet.corrections import normalize, program_covered  # noqa: E402
from depquiet.rangecheck_locks import version_key  # noqa: E402

OUT = HERE.parent / "src" / "depquiet" / "data" / "bundled_programs.json"
UA = {"User-Agent": "depquiet-corrections (https://github.com/samuelrojas-dev/depquiet)"}
LICENSE = (
    "CC-BY-4.0: includes data from the GitHub Advisory Database (CC-BY-4.0). "
    "See corrections/LICENSE.md."
)
DOWNLOADS = "releases/download"  # the script takes the program from its GitHub release

# (ecosystem, package, program, names the advisories use, how a release is checked)
PROGRAMS: list[tuple[str, str, str, list[str], dict[str, str]]] = [
    ("npm", "deno", "Deno", ["crates.io:deno"], {"platform": "@deno/linux-x64-glibc"}),
    (
        "PyPI",
        "deno",
        "Deno",
        ["crates.io:deno"],
        {"wheel": r"/scripts/deno(\.exe)?$", "tag": "denoland/deno", "since": "2.4.5"},
    ),
    (
        "npm",
        "@microsoft/kiota",
        "Microsoft Kiota",
        ["NuGet:Microsoft.OpenApi.Kiota"],
        {"text": r'"kiotaVersion":\s*"{version}"'},
    ),
    ("npm", "@jdxcode/mise", "mise", ["crates.io:mise"], {"platform": "@jdxcode/mise-linux-x64"}),
    ("npm", "mise", "mise", ["crates.io:mise"], {"platform": "@jdxcode/mise-linux-x64"}),
    (
        "npm",
        "pinchtab",
        "PinchTab",
        ["Go:github.com/pinchtab/pinchtab", "Go:github.com/pinchtab/pinchtab/cmd/pinchtab"],
        {"tag": "pinchtab/pinchtab", "text": DOWNLOADS},
    ),
    *(
        (
            "npm",
            name,
            "Dagu",
            ["Go:github.com/dagu-org/dagu", "Go:github.com/dagu-org/dagu/v2"],
            {"platform": platform},
        )
        for name, platform in (
            ("dagu", "@dagu-org/dagu-linux-x64"),
            ("@dagu-org/dagu", "@dagu-org/dagu-linux-x64"),
            ("@dagucloud/dagu", "@dagucloud/dagu-linux-x64"),
        )
    ),
    (
        "npm",
        "devspace",
        "DevSpace",
        ["Go:github.com/loft-sh/devspace"],
        {"tag": "loft-sh/devspace", "text": DOWNLOADS},
    ),
    (
        "npm",
        "deepseek-tui",
        "DeepSeek TUI",
        ["crates.io:deepseek-tui"],
        {"tag": "Hmbown/CodeWhale", "text": DOWNLOADS},
    ),
    (
        "npm",
        "@eat-pray-ai/yutu",
        "yutu",
        ["Go:github.com/eat-pray-ai/yutu"],
        {"platform": "@eat-pray-ai/yutu-linux-x64"},
    ),
    (
        "npm",
        "genieacs-mcp",
        "genieacs-mcp",
        ["Go:github.com/geiserx/genieacs-mcp"],
        {"tag": "GeiserX/genieacs-mcp", "text": DOWNLOADS},
    ),
    (
        "npm",
        "@safedep/gryph",
        "Gryph",
        ["Go:github.com/safedep/gryph"],
        {"tag": "safedep/gryph", "text": DOWNLOADS},
    ),
    (
        "npm",
        "microsandbox",
        "microsandbox",
        ["crates.io:microsandbox"],
        {"platform": "@superradcompany/microsandbox-linux-x64-gnu"},
    ),
    (
        "PyPI",
        "microsandbox",
        "microsandbox",
        ["crates.io:microsandbox"],
        {"wheel": r"/bin/msb$", "tag": "superradcompany/microsandbox"},
    ),
    (
        "PyPI",
        "sccache",
        "sccache",
        ["crates.io:sccache"],
        {"wheel": r"/scripts/sccache(\.exe)?$", "tag": "mozilla/sccache"},
    ),
]


class Unavailable(RuntimeError):
    """A registry kept failing: the list would have holes, so the build stops."""


def fetch(url: str, headers: dict[str, str] | None = None, data: bytes | None = None) -> bytes:
    last = ""
    for attempt in range(4):
        try:
            request = urllib.request.Request(url, headers={**UA, **(headers or {})}, data=data)
            with urllib.request.urlopen(request, timeout=90) as r:
                return bytes(r.read())
        except urllib.error.HTTPError as e:
            if e.code in (404, 410):
                raise
            last = f"HTTP {e.code}"
        except OSError as e:
            last = repr(e)
        time.sleep(2**attempt)
    raise Unavailable(f"{url}: {last}")


@cache
def npm_releases(name: str) -> dict[str, Any]:
    quoted = urllib.parse.quote(name, safe="@")
    return dict(json.loads(fetch(f"https://registry.npmjs.org/{quoted}"))["versions"])


@cache
def pypi_releases(name: str) -> dict[str, Any]:
    found = json.loads(fetch(f"https://pypi.org/pypi/{name}/json"))["releases"]
    return {v: f for v, f in found.items() if f}


@cache
def tags(repository: str) -> frozenset[str]:
    out = subprocess.run(
        ["git", "ls-remote", "--tags", f"https://github.com/{repository}"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    return frozenset(re.findall(r"refs/tags/([^\s^]+)", out))


class RemoteFile(io.RawIOBase):
    """A file read by HTTP ranges, to list a wheel without downloading 40 MB of it."""

    def __init__(self, url: str, size: int) -> None:
        self.url, self.size, self.at = url, size, 0

    def seekable(self) -> bool:
        return True

    def readable(self) -> bool:
        return True

    def tell(self) -> int:
        return self.at

    def seek(self, offset: int, whence: int = 0) -> int:
        self.at = {0: 0, 1: self.at, 2: self.size}[whence] + offset
        return self.at

    def readinto(self, buffer: Any) -> int:
        end = min(self.size, self.at + len(buffer))
        if end <= self.at:
            return 0
        data = fetch(self.url, {"Range": f"bytes={self.at}-{end - 1}"})
        buffer[: len(data)] = data
        self.at += len(data)
        return len(data)


def _texts(release: dict[str, Any]) -> list[str]:
    with tarfile.open(fileobj=io.BytesIO(fetch(release["dist"]["tarball"]))) as tar:
        members = [m for m in tar.getmembers() if m.isfile() and m.size < 1_000_000]
        return [f.read().decode("utf-8", "replace") for m in members if (f := tar.extractfile(m))]


def installs(ecosystem: str, name: str, version: str, how: dict[str, str]) -> bool:
    """Whether this release installs the release of the program with the same number."""
    if "since" in how:
        first, this = version_key(how["since"], ecosystem), version_key(version, ecosystem)
        if first is None or this is None or this < first:
            return False
    if "tag" in how and f"v{version}" not in tags(how["tag"]):
        return False
    if "platform" in how and version not in npm_releases(how["platform"]):
        return False
    if "text" in how:
        pattern = re.compile(how["text"].replace("{version}", re.escape(version)))
        if not any(pattern.search(t) for t in _texts(npm_releases(name)[version])):
            return False
    if "wheel" in how:
        wheels = [f for f in pypi_releases(name)[version] if f["filename"].endswith(".whl")]
        if not wheels:
            return False
        wheel = min(wheels, key=lambda f: "manylinux" not in f["filename"])
        remote = io.BufferedReader(RemoteFile(wheel["url"], wheel["size"]), 65536)
        with zipfile.ZipFile(remote) as z:
            return any(re.search(how["wheel"], n) for n in z.namelist())
    return True


def on_osv(ecosystem: str, name: str) -> set[str]:
    body = json.dumps({"package": {"ecosystem": ecosystem, "name": name}}).encode()
    vulns = json.loads(fetch("https://api.osv.dev/v1/query", data=body)).get("vulns", [])
    return {i for v in vulns for i in (v["id"], *v.get("aliases", []))}


def _key(package: dict[str, str]) -> str:
    return f"{package['ecosystem']}:{package['name']}".lower()


def _entry(entry: dict[str, Any]) -> dict[str, Any]:
    """What ``github_covers`` reads, and no more."""
    package = {k: entry["package"][k] for k in ("ecosystem", "name")}
    out = {"package": package, "ranges": [{"events": r["events"]} for r in entry["ranges"]]}
    bound = (entry.get("database_specific") or {}).get("last_known_affected_version_range")
    return {**out, "last_known_affected_version_range": bound} if bound else out


def first_fixed(fixed: str, releases: list[str], ecosystem: str) -> str:
    """The release of this package to move to: ``fixed``, or the next one it published."""
    if fixed in releases:
        return fixed
    want = version_key(fixed, ecosystem)
    later = [
        (k, v)
        for v in releases
        if not re.search(r"-|[a-z]", v)
        and (k := version_key(v, ecosystem)) is not None
        and want is not None
        and k >= want
    ]
    return min(later)[1] if later else ""


def rows_for(
    ecosystem: str,
    name: str,
    program: str,
    named: list[str],
    how: dict[str, str],
    advisories: list[dict[str, Any]],
) -> dict[str, Any] | None:
    published = list(npm_releases(name) if ecosystem == "npm" else pypi_releases(name))
    published = [v for v in published if version_key(v, ecosystem) is not None]
    me, wanted = f"{ecosystem}:{name}".lower(), {n.lower() for n in named}
    known = on_osv(ecosystem, name)
    for a in advisories:
        if any(_key(e["package"]) == me for e in a["affected"]):
            known |= {a["id"], *a.get("aliases", [])}
    kept = []
    flagged: set[str] = set()
    for a in advisories:
        entries = [_entry(e) for e in a["affected"] if _key(e["package"]) in wanted]
        if not entries or known & {a["id"], *a.get("aliases", [])}:
            continue
        hit = {v for v in published if program_covered(entries, v)}
        if hit:
            kept.append((a, entries, hit))
            flagged |= hit
    order = sorted(flagged, key=lambda v: published.index(v))
    with ThreadPoolExecutor(8) as pool:
        checked = pool.map(lambda v: installs(ecosystem, name, v, how), order)
        releases = [v for v, ok in zip(order, checked, strict=True) if ok]
    out = []
    for a, entries, hit in kept:
        if not hit & set(releases):
            continue
        events = [e for entry in entries for r in entry["ranges"] for e in r["events"]]
        fixes = {e["fixed"] for e in events if "fixed" in e}
        out.append(
            {
                "id": a["id"],
                "aliases": a.get("aliases", []),
                "severity": a["database_specific"].get("severity") or "",
                "summary": a["summary"],
                "affected": entries,
                "upgrade": {f: first_fixed(f, published, ecosystem) for f in sorted(fixes)},
            }
        )
    if not out:
        return None
    return {
        "package": {"ecosystem": ecosystem, "name": normalize(ecosystem, name)},
        "program": program,
        "releases": releases,
        "advisories": sorted(out, key=lambda r: str(r["id"])),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n\n")[0])
    parser.add_argument("advisory_db", type=Path)
    args = parser.parse_args()
    names = {n.lower() for p in PROGRAMS for n in (*p[3], f"{p[0]}:{p[1]}")}
    advisories = []
    for path in sorted((args.advisory_db / "advisories" / "github-reviewed").rglob("*.json")):
        record = json.loads(path.read_text("utf-8"))
        if not record.get("withdrawn") and any(
            _key(e["package"]) in names for e in record.get("affected", [])
        ):
            advisories.append(record)
    if not advisories:
        print(f"No reviewed advisory under {args.advisory_db}", file=sys.stderr)
        return 2
    programs = []
    for spec in PROGRAMS:
        row = rows_for(*spec, advisories)
        if row is None:
            print(f"- {spec[0]} {spec[1]}: nothing left to report")
            continue
        programs.append(row)
        severe = sum(a["severity"] == "CRITICAL" for a in row["advisories"])
        print(
            f"- {spec[0]} `{spec[1]}`: {len(row['advisories'])} advisories ({severe} critical), "
            f"{len(row['releases'])} releases, newest {row['releases'][-1]}"
        )
    unique = {a["id"] for p in programs for a in p["advisories"]}
    print(f"\n{len(programs)} packages, {len(unique)} advisories")
    out = {"built": datetime.now(UTC).date().isoformat(), "license": LICENSE, "programs": programs}
    OUT.write_text(json.dumps(out, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
