"""Build the list of packages that carry the Node.js runtime, and of its known vulnerabilities.

Scanners say they cannot see Node.js: it is a program, not a package, so its vulnerabilities are
in no advisory for npm or PyPI. But a project can lock it. ``npm install node@22.10.0`` installs
Node.js 22.10.0, PyPI's ``nodejs-wheel-binaries`` does the same for Python, and every release of
PyPI's ``playwright`` carries one to run its driver. ``npm audit`` and ``pip-audit`` report all of
them clean.

Node.js publishes its vulnerabilities as data, one file each (``vuln/core`` in
nodejs/security-wg; its ``index.json`` can be weeks behind them, so it is not used), and GitHub
has one advisory that names npm's ``node``. This crosses both with the Node.js that each release
of those packages carries:

- npm's ``node`` and the packages it takes the executable from are numbered like Node.js. A
  release counts when ``node-linux-x64`` has it too;
- for PyPI, the executable inside the Linux wheel is read (not run) for its version. The number
  is not enough: ``nodejs-wheel-binaries`` 24.17.0 carries Node.js 24.19.0.

An entry only covers the lines supported when it was written. For CVE-2026-111497, the
Brotli bug used in real attacks, the older lines are added when their own source has the bug
(``VULNERABLE`` in ``deps/brotli/c/dec/decode.c``), which no release of theirs fixes.

Playwright runs its own code on that Node.js, not the project's, so only the bugs that code can
reach are listed: it decompresses the answers of ``page.request`` and ``route.fetch`` with it.

It writes ``../src/depquiet/data/node_runtime.json``, which ``depquiet scan`` checks lockfiles
against with no network. The versions read are kept in ``node_runtime_checked.json``.

Usage: python corrections/node_runtime.py
"""

from __future__ import annotations

import io
import json
import re
import struct
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
import zlib
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "src"))

from depquiet.rangecheck_locks import covered  # noqa: E402

OUT = HERE.parent / "src" / "depquiet" / "data" / "node_runtime.json"
CHECKED = HERE / "node_runtime_checked.json"
UA = {"User-Agent": "depquiet-corrections (https://github.com/samuelrojas-dev/depquiet)"}
RAW = "https://raw.githubusercontent.com"
ENTRY = f"{RAW}/nodejs/security-wg/main/vuln/core/{{}}.json"
KEV = f"{RAW}/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"
LICENSE = (
    "MIT: vulnerabilities published by the Node.js Security Working Group "
    "(https://github.com/nodejs/security-wg). Entries with a GHSA id: GitHub Advisory Database, "
    "CC-BY-4.0. CISA's KEV catalog is CC0 1.0."
)
NPM = [
    "node",
    "node-linux-x64",
    "node-linux-arm64",
    "node-linux-armv7l",
    "node-linux-ppc64le",
    "node-linux-s390x",
    "node-bin-darwin-arm64",
    "node-darwin-x64",
    "node-win-x64",
    "node-win-x86",
    "node-win-arm64",
]
BROTLI = "CVE-2026-111497"
DECODER = "deps/brotli/c/dec/decode.c"
# An invalid block switch reported as "more input needed": the bug itself.
VULNERABLE = re.compile(r"if \(max_block_type <= 1\) \{\s*return BROTLI_FALSE;")
DRIVER = "Playwright decompresses web answers with it (page.request, route.fetch)"
# (project, the vulnerabilities its own code reaches, how); none: it installs Node.js for you
PYPI: list[tuple[str, list[str], str]] = [
    ("nodejs-wheel-binaries", [], ""),
    ("nodejs-wheel", [], ""),
    ("nodejs-bin", [], ""),
    ("comfy-agent-node", [], ""),
    ("playwright", [BROTLI], DRIVER),
    ("patchright", [BROTLI], DRIVER),
    ("rebrowser-playwright", [BROTLI], DRIVER),
]
RELEASE = re.compile(r"\d+\.\d+\.\d+")
SYSTEM = re.compile(r"node-(?:bin-)?(linux|darwin|win)-")
SYSTEMS = {"linux": "linux", "darwin": "darwin", "win": "win32"}


def request(url: str, part: str = "") -> Any:
    last = ""
    for attempt in range(5):
        try:
            headers = {**UA, **({"Range": part} if part else {})}
            return urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=120)
        except urllib.error.HTTPError as e:
            if e.code == 404:
                raise
            last = f"HTTP {e.code}"
        except OSError as e:
            last = repr(e)
        time.sleep(2**attempt)
    raise RuntimeError(f"{url}: {last}")


def fetch(url: str, part: str = "") -> bytes:
    return bytes(request(url, part).read())


def key(version: str) -> tuple[int, ...]:
    return tuple(int(p) for p in version.split("."))


def line_of(version: str) -> str:
    """The release line: 22 for 22.10.0, and 0.12 for 0.12.7."""
    major, minor = version.split(".")[:2]
    return f"0.{minor}" if major == "0" else major


def satisfies(version: str, wanted: str) -> bool:
    """The part of npm's range syntax the index uses."""
    this = key(version)
    for option in wanted.split("||"):
        ok = bool(option.strip())
        for op, number in re.findall(r"(\^|<=|>=|<|>|)\s*([\dx.]+)", option):
            parts = number.split(".")
            exact = [int(p) for p in parts if p != "x"]
            if op == "^":
                ok &= this >= tuple(exact) and line_of(version) == line_of(number)
            elif op == "<=" and len(exact) < 3:
                ok &= this[: len(exact)] <= tuple(exact)
            elif op:
                ok &= {
                    "<=": this <= tuple(exact),
                    ">=": this >= tuple(exact),
                    "<": this < tuple(exact),
                    ">": this > tuple(exact),
                }[op]
            else:
                ok &= this[: len(exact)] == tuple(exact)
        if ok:
            return True
    return False


def intervals(affected: set[str], releases: list[str]) -> dict[str, list[str]]:
    """Line -> [first affected release, first one after them], each "" when there is none."""
    lines: dict[str, list[str]] = defaultdict(list)
    for v in releases:
        lines[line_of(v)].append(v)
    out = {}
    for line, versions in lines.items():
        hit = [i for i, v in enumerate(versions) if v in affected]
        if not hit:
            continue
        if hit != list(range(hit[0], hit[-1] + 1)):
            raise RuntimeError(f"line {line} is affected in two pieces")
        after = versions[hit[-1] + 1 : hit[-1] + 2]
        out[line] = [versions[hit[0]] if hit[0] else "", after[0] if after else ""]
    return out


def brotli_lines(releases: list[str], known: set[str]) -> set[str]:
    """The releases of lines the index leaves out whose source has the Brotli bug."""

    def has_bug(version: str) -> bool:
        try:
            source = fetch(f"{RAW}/nodejs/node/v{version}/{DECODER}").decode("utf-8", "replace")
        except urllib.error.HTTPError:
            return False  # no Brotli in this release
        return bool(VULNERABLE.search(source))

    todo = [v for v in releases if line_of(v) not in known and key(v) >= (10,)]
    with ThreadPoolExecutor(8) as pool:
        return {v for v, bad in zip(todo, pool.map(has_bug, todo), strict=True) if bad}


def entries() -> dict[str, dict[str, Any]]:
    """Every vulnerability Node.js has published, by its number."""

    def read(number: int) -> dict[str, Any] | None:
        try:
            return dict(json.loads(fetch(ENTRY.format(number))))
        except urllib.error.HTTPError:
            return None

    found: dict[str, dict[str, Any]] = {}
    with ThreadPoolExecutor(8) as pool:
        for start in range(1, 10_000, 40):
            numbers = range(start, start + 40)
            some = {str(n): e for n, e in zip(numbers, pool.map(read, numbers), strict=True) if e}
            if not some:
                return found
            found |= some
    return found


def github(releases: list[str]) -> list[dict[str, Any]]:
    """The advisories that name npm's node, with the releases they cover."""
    query = json.dumps({"package": {"ecosystem": "npm", "name": "node"}}).encode()
    call = urllib.request.Request("https://api.osv.dev/v1/query", data=query, headers=UA)
    with urllib.request.urlopen(call, timeout=60) as answer:
        records = json.load(answer).get("vulns", [])
    found = []
    for r in records:
        mine = [e for e in r["affected"] if e["package"]["name"] == "node"]
        found.append(
            {
                "id": next((a for a in r.get("aliases", []) if a.startswith("CVE")), r["id"]),
                "severity": r["database_specific"].get("severity") or "",
                "summary": r["summary"].removeprefix("Node.js: "),
                "releases": {v for v in releases if covered(mine, v)},
            }
        )
    return found


def npm_releases(name: str) -> list[str]:
    quoted = urllib.parse.quote(name, safe="@")
    found = json.loads(fetch(f"https://registry.npmjs.org/{quoted}"))["versions"]
    return sorted((v for v in found if RELEASE.fullmatch(v)), key=key)


class Wheel(io.RawIOBase):
    """A wheel read by HTTP ranges, to find its Node.js without keeping 50 MB of it."""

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
        data = fetch(self.url, f"bytes={self.at}-{end - 1}")
        buffer[: len(data)] = data
        self.at += len(data)
        return len(data)


def carried(files: list[dict[str, Any]]) -> str:
    """The version of the Node.js executable inside a release, or "" when it has none."""
    wheels = [f for f in files if f["filename"].endswith(".whl")]
    if not wheels:
        return ""
    wheel = min(
        wheels,
        key=lambda f: ("manylinux" not in f["filename"], "x86_64" not in f["filename"]),
    )
    url, size = wheel["url"], wheel["size"]
    with zipfile.ZipFile(io.BufferedReader(Wheel(url, size), 1 << 17)) as z:
        found = [
            i
            for i in z.infolist()
            if re.search(r"(^|/)node(\.exe)?$", i.filename) and i.file_size > 10_000_000
        ]
    if not found:
        return ""
    start, packed = found[0].header_offset, found[0].compress_size
    header = fetch(url, f"bytes={start}-{start + 29}")
    start += 30 + sum(struct.unpack("<HH", header[26:30]))
    body = request(url, f"bytes={start}-{start + packed - 1}")
    stored = found[0].compress_type == zipfile.ZIP_STORED
    stream, tail = zlib.decompressobj(-15), b""
    names: Counter[str] = Counter()
    while chunk := body.read(1 << 20):
        data = tail + (chunk if stored else stream.decompress(chunk))
        for match in re.finditer(rb"node-v(\d+\.\d+\.\d+)|/v(\d+\.\d+\.\d+)/(?:node|win)", data):
            names[(match.group(1) or match.group(2)).decode()] += 1
        tail = data[-64:]
    if len(names) != 1:
        raise RuntimeError(f"{wheel['filename']}: which Node.js? {dict(names)}")
    return next(iter(names))


def pypi_releases(name: str, seen: dict[str, str]) -> dict[str, str]:
    """Release -> the Node.js it carries, oldest first; reads only what ``seen`` lacks."""
    found = json.loads(fetch(f"https://pypi.org/pypi/{name}/json"))["releases"]
    order = sorted((v for v in found if found[v]), key=lambda v: found[v][0]["upload_time"])
    for version in order:
        if version not in seen:
            seen[version] = carried(found[version])
    return {v: seen[v] for v in order if seen[v]}


def main() -> int:
    index = entries()
    exploited = {e["cveID"]: e["dateAdded"] for e in json.loads(fetch(KEV))["vulnerabilities"]}
    listed = {name: npm_releases(name) for name in NPM}
    carriers: list[tuple[str, str, dict[str, str], list[str], str]] = []
    for name in NPM:
        real = set(listed["node-linux-x64"]) if name == "node" else set(listed[name])
        carriers.append(("npm", name, {v: v for v in listed[name] if v in real}, [], ""))
    checked = json.loads(CHECKED.read_text("utf-8")) if CHECKED.exists() else {}
    for name, only, how in PYPI:
        seen = checked.setdefault(name, {})
        try:
            carriers.append(("PyPI", name, pypi_releases(name, seen), only, how))
        finally:
            CHECKED.write_text(json.dumps(checked, indent=1) + "\n", encoding="utf-8")
    # Every Node.js in use, so that the first fixed release of a line is one of them.
    releases = sorted({n for c in carriers for n in c[2].values()}, key=key)
    affected: dict[str, set[str]] = {}
    about: dict[str, dict[str, Any]] = {}
    for number, entry in index.items():
        name = (entry.get("cve") or [f"nodejs-core-{number}"])[0]
        # "15.2.1" for a fix means from 15.2.1 on, like the "^14.15.1" written next to it.
        patched = re.sub(r"(^|\|)\s*(\d+\.\d+\.\d+)", r"\1 ^\2", entry.get("patched") or "")
        hit = {
            v for v in releases if satisfies(v, entry["vulnerable"]) and not satisfies(v, patched)
        }
        affected.setdefault(name, set()).update(hit)
        text = (entry.get("description") or entry.get("overview") or "").strip()
        systems = entry.get("affectedEnvironments") or ["all"]
        severity = {"medium": "MODERATE", "unknown": ""}.get(
            entry.get("severity") or "unknown", (entry.get("severity") or "").upper()
        )
        about.setdefault(
            name,
            {
                "id": name,
                "severity": severity,
                "summary": re.split(r"(?<=[^\d])\.(?:\s|$)|\n", text)[0].strip()[:160],
                "exploited": exploited.get(name, ""),
                "systems": [] if "all" in systems else systems,
            },
        )
    named = github(releases)
    for r in named:
        affected.setdefault(r["id"], set()).update(r["releases"])
        about.setdefault(
            r["id"],
            {
                **{k: r[k] for k in ("id", "severity", "summary")},
                "exploited": exploited.get(r["id"], ""),
                "systems": [],
            },
        )
        about[r["id"]]["github"] = True  # npm audit reports it for npm's node, and only there
    affected[BROTLI] |= brotli_lines(releases, {line_of(v) for v in affected[BROTLI]})
    newest = list(index.values())[-1]["ref"]  # the last security releases, and the lines they cover
    lately = " || ".join(e["vulnerable"] for e in index.values() if e.get("ref") == newest)
    supported = {line_of(v) for v in releases if satisfies(v, lately)}
    vulnerabilities = [
        {**about[n], "lines": lines} for n in about if (lines := intervals(affected[n], releases))
    ]
    vulnerabilities.sort(key=lambda v: str(v["id"]))

    def wrong(node: str, only: list[str]) -> bool:
        for v in vulnerabilities:
            bounds = v["lines"].get(line_of(node))
            if (
                bounds is not None
                and (not only or v["id"] in only)
                and (not bounds[0] or key(node) >= key(bounds[0]))
                and (not bounds[1] or key(node) < key(bounds[1]))
            ):
                return True
        return False

    packages = []
    for ecosystem, name, nodes, only, how in carriers:
        bad = {v: n for v, n in nodes.items() if wrong(n, only)}
        clean = [v for v, n in nodes.items() if v not in bad and RELEASE.fullmatch(v)]
        first: dict[str, str] = {}
        for v in sorted(clean, key=key):  # a line without support is not clean, only unwatched
            if line_of(nodes[v]) in supported:
                first.setdefault("" if only else line_of(nodes[v]), v)
        same = all(v == n for v, n in bad.items())
        packages.append(
            {
                "package": {"ecosystem": ecosystem, "name": name},
                "releases": list(bad) if same else bad,
                "clean": sorted(first.values(), key=key),
                **({"only": only, "how": how} if only else {}),
                **({"system": SYSTEMS[system[1]]} if (system := SYSTEM.match(name)) else {}),
            }
        )
        print(
            f"- {ecosystem} `{name}`: {len(bad)} of {len(nodes)} releases, "
            f"first clean: {', '.join(first.values()) or 'none published'}"
        )
    out = {
        "built": datetime.now(UTC).date().isoformat(),
        "license": LICENSE,
        "supported": sorted(supported, key=key),
        "vulnerabilities": vulnerabilities,
        "packages": packages,
    }
    OUT.write_text(json.dumps(out, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"\n{len(vulnerabilities)} vulnerabilities, {len(packages)} packages")
    return 0


if __name__ == "__main__":
    sys.exit(main())
