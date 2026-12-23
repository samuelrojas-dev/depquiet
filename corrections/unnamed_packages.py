"""Build the list of packages that hold an advisory's vulnerable code without being named in it.

A scanner matches names. GitHub's advisory for the code injection in Spring Cloud Gateway
(CVE-2022-22947, used in real attacks) names ``spring-cloud-gateway``, a parent POM with no code
that no build depends on, so a project locking ``spring-cloud-gateway-server`` 3.1.0 gets no
alert. The same happens when the code is also in a second package (``activemq-all`` carries the
classes of ``activemq-client``) or was in another one for older releases.

``unnamed_packages.json`` lists such packages, each found by comparing the package a fix landed
in with the ones its advisory names, and then read by hand. This script checks every release
again, in the package its registry serves: it is reported only when it has the vulnerable code
(``code``) and not the fix (``fix``). In each release line it reads from the oldest release up to
the first one without the code. Nothing it downloads is run.

The code can be compiled. PyPI's ``pyarrow`` carries the Brotli decoder in ``libarrow.so``, and
Maven's ``brotli4j`` installs it from other packages (``holds``). There, ``code`` and ``fix`` are
texts the compiler keeps: the names of the decoder's errors, one of which the fix added.

A package is left out when the advisory, or any other record with the same CVE on OSV.dev,
already covers it: once GitHub names the package, the entry has nothing to add.

It writes ``../src/depquiet/data/unnamed_packages.json``, which ``depquiet scan`` checks
lockfiles against with no network. What was read is kept in ``unnamed_packages_checked.json``, so
a second run only reads what is new.

Usage: python corrections/unnamed_packages.py ADVISORY_DATABASE_DIR
"""

from __future__ import annotations

import argparse
import hashlib
import io
import itertools
import json
import re
import sys
import tarfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from collections import defaultdict
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "src"))

from depquiet.corrections import github_covers, normalize  # noqa: E402
from depquiet.rangecheck_locks import version_key  # noqa: E402

LIST = HERE / "unnamed_packages.json"
CHECKED = HERE / "unnamed_packages_checked.json"
OUT = HERE.parent / "src" / "depquiet" / "data" / "unnamed_packages.json"
UA = {"User-Agent": "depquiet-corrections (https://github.com/samuelrojas-dev/depquiet)"}
KEV = (
    "https://raw.githubusercontent.com/cisagov/kev-data/develop/"
    "known_exploited_vulnerabilities.json"
)
MAVEN = "https://repo1.maven.org/maven2"
LICENSE = (
    "CC-BY-4.0: includes data from the GitHub Advisory Database (CC-BY-4.0). "
    "See corrections/LICENSE.md."
)
PRERELEASE = re.compile(
    r"(?i)alpha|beta|[-.]?rc|[-.]M\d|snapshot|preview|dev|nightly|canary|\d[ab]\d"
)
TAIL = 1_500_000  # of a jar: its index, and often the class


class Unavailable(RuntimeError):
    """A registry kept failing: the list would have holes, so the build stops."""


def fetch(
    url: str, part: str = "", body: bytes | None = None, tries: int = 12
) -> tuple[bytes, dict[str, str]]:
    last = ""
    for attempt in range(tries):
        try:
            headers = {**UA, **({"Range": part} if part else {})}
            request = urllib.request.Request(url, data=body, headers=headers)
            with urllib.request.urlopen(request, timeout=120) as r:
                return bytes(r.read()), {k.title(): v for k, v in r.headers.items()}
        except urllib.error.HTTPError as e:
            if e.code in (404, 410, 416):
                raise
            last = f"HTTP {e.code}"
            time.sleep(min(float(e.headers.get("Retry-After") or 0) or 2 * (attempt + 1), 60))
        except OSError as e:
            last = repr(e)
            time.sleep(2 * (attempt + 1))
    raise Unavailable(f"{url}: {last}")


class Archive(io.RawIOBase):
    """A jar or a wheel read by HTTP ranges: the end first, where its index is."""

    def __init__(self, url: str, step: int = 200_000) -> None:
        self.step = step
        data, headers = fetch(url, f"bytes=-{TAIL}")
        total = headers.get("Content-Range", "").rpartition("/")[2]
        self.url, self.size, self.at = url, int(total) if total else len(data), 0
        self.parts = [(self.size - len(data), data)]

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
        for start, data in self.parts:
            if start <= self.at < start + len(data):
                break
        else:
            start = self.at
            data, _ = fetch(self.url, f"bytes={start}-{min(self.size, start + self.step) - 1}")
            self.parts = [*self.parts[-3:], (start, data)]
        piece = data[self.at - start : end - start]
        buffer[: len(piece)] = piece
        self.at += len(piece)
        return len(piece)


def releases(ecosystem: str, name: str, artifact: str, wheel: str = "") -> dict[str, str]:
    """Release -> where its package is. ``wheel`` chooses the PyPI file: some have no such code."""
    if ecosystem == "Maven":
        group, _, item = name.partition(":")
        base = f"{MAVEN}/{group.replace('.', '/')}/{item}"
        listed = fetch(f"{base}/maven-metadata.xml")[0].decode()
        return {
            v: f"{base}/{v}/{item}-{v}.{artifact}"
            for v in re.findall(r"<version>([^<]+)</version>", listed)
        }
    if ecosystem == "npm":
        quoted = urllib.parse.quote(name, safe="@")
        found = json.loads(fetch(f"https://registry.npmjs.org/{quoted}")[0])["versions"]
        return {v: r["dist"]["tarball"] for v, r in found.items()}
    if ecosystem == "PyPI":
        found = json.loads(fetch(f"https://pypi.org/pypi/{name}/json")[0])["releases"]
        size = {".whl": 0, "ar.gz": 1}
        return {
            v: min(mine, key=lambda f: (size.get(f["filename"][-5:], 0), f["size"]))["url"]
            for v, files in found.items()
            if (mine := [f for f in files if re.search(wheel, f["filename"])])
        }
    if ecosystem == "RubyGems":
        found = json.loads(fetch(f"https://rubygems.org/api/v1/versions/{name}.json")[0])
        return {
            r["number"]: f"https://rubygems.org/downloads/{name}-{r['number']}.gem"
            for r in found
            if r["platform"] == "ruby"
        }
    if ecosystem == "Packagist":
        rows = json.loads(fetch(f"https://repo.packagist.org/p2/{name}.json")[0])["packages"][name]
        out, row = {}, {}
        for change in rows:  # each row lists only what changed from the one before
            row = {k: v for k, v in {**row, **change}.items() if v != "__unset"}
            if row.get("dist"):
                out[row["version"].removeprefix("v")] = row["dist"]["url"]
        return out
    raise ValueError(ecosystem)


def contents(url: str, wanted: re.Pattern[str]) -> list[bytes]:
    """The files of a package whose path matches."""
    if url.startswith(MAVEN) or url.endswith(".whl"):
        archive = Archive(url, 4_000_000 if url.endswith(".whl") else 200_000)
        with zipfile.ZipFile(io.BufferedReader(archive, 1 << 15)) as z:
            return [z.read(n) for n in z.namelist() if wanted.search(f"/{n}")]
    data, _ = fetch(url)
    if data[:2] == b"PK":
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            return [z.read(n) for n in z.namelist() if wanted.search(f"/{n}")]
    with tarfile.open(fileobj=io.BytesIO(data)) as tar:
        if url.endswith(".gem") and (inner := tar.extractfile("data.tar.gz")):
            return _matching(inner.read(), wanted)
    return _matching(data, wanted)


def _matching(data: bytes, wanted: re.Pattern[str]) -> list[bytes]:
    with tarfile.open(fileobj=io.BytesIO(data)) as tar:
        members = [m for m in tar.getmembers() if m.isfile() and wanted.search(f"/{m.name}")]
        return [f.read() for m in members if (f := tar.extractfile(m))]


def has_code(url: str, spec: dict[str, str]) -> bool | None:
    """Whether a release has the vulnerable code; None when it does not have the file at all.

    A missing file proves nothing (it may have moved), unless removing it was the fix.
    """
    found = contents(url, re.compile(spec["file"]))
    if not found:
        return False if spec.get("removed") else None
    fixed = spec["fix"] and any(re.search(spec["fix"].encode(), d) for d in found)
    return not fixed and any(re.search(spec["code"].encode(), d) for d in found)


def read(
    spec: dict[str, str],
    ecosystem: str,
    name: str,
    skip: list[dict[str, Any]],
    seen: dict[str, bool | None],
    save: Callable[[], None],
) -> dict[str, bool | None]:
    """Release -> whether it has the vulnerable code, line by line from the oldest one."""
    listed: dict[str, str] = {}
    for holder in spec.get("holds", name).split():
        listed |= releases(ecosystem, holder, spec.get("artifact", "jar"), spec.get("wheel", ""))
    since = version_key(spec.get("since", ""), ecosystem) if spec.get("since") else None
    lines: dict[str, list[str]] = defaultdict(list)
    for v in listed:
        key = version_key(v, ecosystem)
        if key is not None and not PRERELEASE.search(v) and (since is None or key >= since):
            lines[".".join(re.split(r"[.-]", v)[:2])].append(v)
    verdicts: dict[str, bool | None] = {}
    for line in lines.values():
        line.sort(key=lambda v: version_key(v, ecosystem) or ())
        clean = 0
        for v in line:
            if skip and github_covers(skip, v):
                continue  # the advisory names this release already
            if v not in seen:
                try:
                    seen[v] = has_code(listed[v], spec)
                except urllib.error.HTTPError:
                    continue  # listed, but this file was never published
                save()
            verdicts[v] = seen[v]
            clean = 0 if seen[v] else clean + 1
            if clean == 2 or (seen[v] is False and any(verdicts.get(x) for x in line)):
                break  # one release without the file is not the end: pycurl 7.45.4
    return verdicts


def on_osv(ecosystem: str, name: str, version: str) -> set[str]:
    query = {"package": {"ecosystem": ecosystem, "name": name}, "version": version}
    found = json.loads(fetch("https://api.osv.dev/v1/query", body=json.dumps(query).encode())[0])
    return {i for v in found.get("vulns", []) for i in (v["id"], *v.get("aliases", []))}


def _entry(entry: dict[str, Any]) -> dict[str, Any]:
    out = {
        "package": entry["package"],
        "ranges": [{"events": r["events"]} for r in entry["ranges"]],
    }
    bound = (entry.get("database_specific") or {}).get("last_known_affected_version_range")
    return {**out, "last_known_affected_version_range": bound} if bound else out


def main() -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n\n")[0])
    parser.add_argument("advisory_db", type=Path)
    args = parser.parse_args()
    specs = json.loads(LIST.read_text("utf-8"))["packages"]
    checked = json.loads(CHECKED.read_text("utf-8")) if CHECKED.exists() else {}
    wanted = {s["id"] for s in specs}
    advisories = {
        p.stem: json.loads(p.read_text("utf-8"))
        for p in (args.advisory_db / "advisories" / "github-reviewed").rglob("*.json")
        if p.stem in wanted
    }
    exploited = {e["cveID"]: e["dateAdded"] for e in json.loads(fetch(KEV)[0])["vulnerabilities"]}
    records = []
    for spec in specs:
        ecosystem, _, name = spec["package"].partition(":")
        advisory = advisories.get(spec["id"])
        label = f"- {spec['id']} {spec['package']}"
        if advisory is None or advisory.get("withdrawn"):
            print(f"{label}: the advisory is gone")
            continue
        mine, others = [], []
        for entry in advisory["affected"]:
            eco, other = entry["package"]["ecosystem"], entry["package"]["name"]
            same = eco == ecosystem and normalize(eco, other) == normalize(ecosystem, name)
            (mine if same else others).append(entry)
        how = hashlib.sha256(f"{spec['file']}\0{spec['code']}\0{spec['fix']}".encode()).hexdigest()
        slot = checked.setdefault(f"{spec['id']} {spec['package']}", {})
        if slot.get("how") != how[:12]:
            slot.clear()
            slot["how"] = how[:12]
        known = {"has": True, "clean": False, "absent": None}
        seen = {v: verdict for k, verdict in known.items() for v in slot.get(k, [])}

        def save(slot: dict[str, Any] = slot, seen: dict[str, bool | None] = seen) -> None:
            for k, verdict in {"has": True, "clean": False, "absent": None}.items():
                slot[k] = [v for v in seen if seen[v] is verdict]
            CHECKED.write_text(json.dumps(checked, indent=1) + "\n", encoding="utf-8")

        verdicts = read(spec, ecosystem, name, [_entry(e) for e in mine], seen, save)
        order = sorted(verdicts, key=lambda v: version_key(v, ecosystem) or ())
        has = [v for v in order if verdicts[v]]
        ids = {advisory["id"], *advisory.get("aliases", [])}
        if not has:
            print(f"{label}: no release has the code")
            continue
        if any(ids & on_osv(ecosystem, name, v) for v in {has[0], has[len(has) // 2], has[-1]}):
            print(f"{label}: already reported")
            continue
        fixed = [v for u, v in itertools.pairwise(order) if verdicts[u] and verdicts[v] is False]
        same = {e["package"]["name"] for e in others if e["package"]["ecosystem"] == ecosystem}
        named = sorted(same or {"{name} ({ecosystem})".format(**e["package"]) for e in others})
        records.append(
            {
                "id": advisory["id"],
                "aliases": advisory.get("aliases", []),
                "severity": advisory["database_specific"].get("severity") or "",
                "summary": advisory["summary"],
                "exploited": min((exploited[i] for i in ids if i in exploited), default=""),
                "package": {"ecosystem": ecosystem, "name": normalize(ecosystem, name)},
                "named": named,
                "other_releases": bool(mine),
                "releases": has,
                "fixed": fixed,
                "note": spec.get("note", ""),
            }
        )
        print(f"{label}: {len(has)} releases, {has[0]} to {has[-1]}, fixed in {fixed or 'none'}")
        sys.stdout.flush()
    out = {"built": datetime.now(UTC).date().isoformat(), "license": LICENSE, "records": records}
    OUT.write_text(json.dumps(out, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"\n{len(records)} packages, {len({r['id'] for r in records})} advisories")
    return 0


if __name__ == "__main__":
    sys.exit(main())
