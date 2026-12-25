"""Installed releases an advisory's range leaves out, that still have the code its fix removes.

An advisory without a patched release ends its range at the newest release its
authors knew of (``last_affected``). Releases published later, before the fix,
fall outside it, and every scanner that reads the range calls them clean.

Real case (December 3, 2026): GHSA-x9r9-c232-4q39 says transformers from 4.49.0
to 5.8.1 downloads custom generation code before the user agrees to run it,
and names no patched release. Its fix, commit cbc1651, shipped in 5.17.0 on
2026-09-09. The fifteen releases from 5.9.0 to 5.16.1 still have every line
that commit removes from ``generation/utils.py`` and one of the ten it adds;
pip-audit and Dependabot report them clean.

For each installed distribution, depquiet asks OSV.dev for every advisory of
the package and keeps those that leave the installed release out while either
ending below it with ``last_affected`` (no patched release named), or naming a
patched release at or below it although the installed release came out before
the advisory was published (LightRAG 1.3.9 and GHSA-v9w6-9hq9-33ch, which says
1.3.8 is patched; the fix shipped in 1.4.0). For each fix commit it links on
GitHub, it reads the commit's diff and the installed files it changes:

- missed: the installed files have at least 80% of the lines the fix removes,
  and at most 20% of the lines it adds (lines of 12 characters or more,
  outside tests and docs; at least 3 removed lines);
- anything else says nothing: a fix that only adds lines cannot show that the
  code it replaces is still there (litellm's CVE-2024-6825 commit only adds a
  check), and code that moved or was rewritten cannot be compared.

A release can have the fix without the commit (a backport): its files then
have the added lines, and it is not reported.
"""

from __future__ import annotations

import io
import json
import re
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import zipfile
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from depquiet.fixevidence import (
    Commit,
    Dist,
    _dists,
    _installed_as,
    _repo_only,
    fix_commits,
    project_site_dirs,
)
from depquiet.gitenv import git_env
from depquiet.parsers.osv import parse_lockfiles, requirement_variants
from depquiet.pynames import pep503

CACHE_DIR = Path.home() / ".cache" / "depquiet" / "range-check"
ADVISORY_TTL = 24 * 3600
MIN_LINE = 12
MIN_REMOVED = 3
STILL_HAS = 0.8
LACKS = 0.2
MAX_WHEEL = 60 * 1024 * 1024
# A larger wheel is read with HTTP range requests: its zip index, then only the files
# the fix commit changes. At most this much is fetched from one wheel.
MAX_RANGED = 32 * 1024 * 1024
RANGE_BLOCK = 256 * 1024

PostJson = Callable[[str, dict[str, Any]], Any]
GetText = Callable[[str], str | None]
GitDiff = Callable[[Commit], str | None]
GetBytes = Callable[[str], bytes | None]
GetRange = Callable[[str, int, int], bytes | None]


@dataclass
class Missed:
    """An installed release outside an advisory's range that still has the code its fix removes."""

    advisory: str
    package: str
    version: str
    summary: str
    severity: str
    range: str
    commit: str
    files: list[str]
    removed: tuple[int, int]  # (found, total)
    added: tuple[int, int]
    aliases: list[str] = field(default_factory=list)
    # When the advisory was published and last modified, as read: a later change to its
    # range shows up as a newer ``modified``, so a result can be checked again.
    published: str = ""
    modified: str = ""
    # The lockfile the release was read from (Cargo.lock, go.mod...); empty for a Python
    # environment, whose files vary.
    lockfile: str = ""
    # The lowest regular release above ``version`` whose files have the fix (never a
    # pre-release); empty when not looked up.
    upgrade_to: str = ""
    # Other records of the same vulnerability that do cover the release (RUSTSEC, PYSEC,
    # GO): tools reading those report it, those reading only GitHub's record miss it.
    covered_by: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "advisory": self.advisory,
            "aliases": self.aliases,
            "advisory_published": self.published,
            "advisory_modified": self.modified,
            "package": self.package,
            "version": self.version,
            "summary": self.summary,
            "severity": self.severity,
            "range": self.range,
            "commit": self.commit,
            "files": self.files,
            "removed_lines_found": list(self.removed),
            "added_lines_found": list(self.added),
            "upgrade_to": self.upgrade_to,
            "covered_by": list(self.covered_by),
        }

    def line(self) -> str:
        files = ", ".join(self.files[:2]) + (
            f" and {len(self.files) - 2} more" if len(self.files) > 2 else ""
        )
        return (
            f"{self.package} {self.version}: {self.advisory} ({self.range}) leaves it out, "
            f"but {files} still has {self.removed[0]} of the {self.removed[1]} lines its fix "
            f"removes and {self.added[0]} of the {self.added[1]} it adds ({self.commit})."
            + (f" {self.upgrade_to} has the fix." if self.upgrade_to else "")
            + (
                f" {', '.join(self.covered_by)} does cover it: tools that read only "
                "GitHub's advisories (Dependabot) miss it."
                if self.covered_by
                else ""
            )
        )


# --------------------------------------------------------------------- network


def _post_json(url: str, body: dict[str, Any]) -> Any:
    request = urllib.request.Request(
        url,
        data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json", "User-Agent": "depquiet"},
    )
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return json.load(response)
    except (urllib.error.URLError, OSError, ValueError, TimeoutError):
        return None


def _get_text(url: str) -> str | None:
    request = urllib.request.Request(url, headers={"User-Agent": "depquiet"})
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            data: bytes = response.read(20 * 1024 * 1024)
            return data.decode("utf-8", "replace")
    except (urllib.error.URLError, OSError, ValueError, TimeoutError):
        return None


def _get_bytes(url: str) -> bytes | None:
    """A file of at most MAX_WHEEL bytes; None when it is larger or does not download."""
    request = urllib.request.Request(url, headers={"User-Agent": "depquiet"})
    try:
        with urllib.request.urlopen(request, timeout=120) as response:
            data: bytes = response.read(MAX_WHEEL + 1)
    except (urllib.error.URLError, OSError, ValueError, TimeoutError):
        return None
    return data if len(data) <= MAX_WHEEL else None


def _get_range(url: str, start: int, end: int) -> bytes | None:
    """Bytes ``start`` to ``end`` (inclusive) of a file; None unless the server sends
    exactly that range (a 206 with the right length)."""
    request = urllib.request.Request(
        url, headers={"User-Agent": "depquiet", "Range": f"bytes={start}-{end}"}
    )
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            if response.status != 206:
                return None
            data: bytes = response.read(end - start + 2)
    except (urllib.error.URLError, OSError, ValueError, TimeoutError):
        return None
    return data if len(data) == end - start + 1 else None


class _RangeFile(io.RawIOBase):
    """A remote file read in blocks through range requests, for ``zipfile``."""

    def __init__(self, url: str, size: int, get_range: GetRange) -> None:
        self.url, self.size, self.get_range = url, size, get_range
        self.pos = 0
        self.blocks: dict[int, bytes] = {}

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return True

    def tell(self) -> int:
        return self.pos

    def seek(self, offset: int, whence: int = io.SEEK_SET) -> int:
        base = {io.SEEK_SET: 0, io.SEEK_CUR: self.pos, io.SEEK_END: self.size}[whence]
        self.pos = max(0, min(self.size, base + offset))
        return self.pos

    def _block(self, index: int) -> bytes:
        if index not in self.blocks:
            if (len(self.blocks) + 1) * RANGE_BLOCK > MAX_RANGED:
                raise OSError("too much of the wheel would be fetched")
            start = index * RANGE_BLOCK
            end = min(self.size, start + RANGE_BLOCK) - 1
            data = self.get_range(self.url, start, end)
            if data is None:
                raise OSError("range request refused")
            self.blocks[index] = data
        return self.blocks[index]

    def readinto(self, buffer: Any) -> int:
        want = min(len(buffer), self.size - self.pos)
        done = 0
        while done < want:
            index, offset = divmod(self.pos, RANGE_BLOCK)
            chunk = self._block(index)[offset : offset + want - done]
            if not chunk:
                break
            buffer[done : done + len(chunk)] = chunk
            done += len(chunk)
            self.pos += len(chunk)
        return done


def _git_diff(commit: Commit) -> str | None:
    """The commit's diff against its first parent, from a shallow ``git fetch``."""
    if not re.fullmatch(r"[0-9a-f]{40}", commit.sha):
        return None
    with tempfile.TemporaryDirectory(prefix="depquiet-range-") as tmp:
        env = git_env()

        def git(*args: str) -> subprocess.CompletedProcess[str]:
            return subprocess.run(
                ["git", "-C", tmp, *args],
                capture_output=True,
                text=True,
                timeout=180,
                env=env,
                check=False,
            )

        try:
            if git("init", "-q").returncode:
                return None
            url = f"https://github.com/{commit.owner}/{commit.repo}"
            if git("fetch", "-q", "--depth=2", url, commit.sha).returncode:
                return None
            # Not "git diff", which obeys the user's settings: another program can write it.
            show = ("diff-tree", "-p", "--unified=0", "--no-renames")
            done = git(*show, "FETCH_HEAD^1", "FETCH_HEAD")
        except (OSError, subprocess.TimeoutExpired):
            return None
        return done.stdout if done.returncode == 0 else None


class Sources:
    """Advisories by package and commit diffs, with a disk cache."""

    def __init__(
        self,
        cache_dir: Path | None = None,
        *,
        post: PostJson = _post_json,
        get_text: GetText = _get_text,
        git_diff: GitDiff = _git_diff,
        get_bytes: GetBytes = _get_bytes,
        get_range: GetRange = _get_range,
    ) -> None:
        self.cache_dir = cache_dir or CACHE_DIR
        self.post = post
        self.get_text = get_text
        self.git_diff = git_diff
        self.get_bytes = get_bytes
        self.get_range = get_range

    def _path(self, *parts: str) -> Path:
        return self.cache_dir.joinpath(*[re.sub(r"[^A-Za-z0-9_.-]", "_", p) for p in parts])

    def _read(self, path: Path, ttl: float | None) -> Any:
        try:
            if ttl is not None and time.time() - path.stat().st_mtime > ttl:
                return None
            return json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None

    def _write(self, path: Path, data: Any) -> None:
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(data), encoding="utf-8")
        except OSError:
            pass

    def advisories(self, package: str) -> list[dict[str, Any]] | None:
        """Every OSV record of a PyPI package; None when OSV.dev did not answer."""
        path = self._path("packages", f"{pep503(package)}.json")
        cached = self._read(path, ADVISORY_TTL)
        if isinstance(cached, list):
            return cached
        records: list[dict[str, Any]] = []
        token = None
        for _ in range(20):
            body: dict[str, Any] = {"package": {"name": package, "ecosystem": "PyPI"}}
            if token:
                body["page_token"] = token
            answer = self.post("https://api.osv.dev/v1/query", body)
            if not isinstance(answer, dict):
                return None
            records += [v for v in answer.get("vulns", []) if isinstance(v, dict)]
            token = answer.get("next_page_token")
            if not token:
                break
        self._write(path, records)
        return records

    def released(self, package: str, version: str) -> str | None:
        """The day a release was first uploaded to PyPI (YYYY-MM-DD), or None."""
        path = self._path("releases", f"{pep503(package)}-{version}.json")
        cached = self._read(path, None)
        if isinstance(cached, str):
            return cached
        text = self.get_text(f"https://pypi.org/pypi/{pep503(package)}/{version}/json")
        try:
            data = json.loads(text or "")
        except ValueError:
            return None
        files = data.get("urls") if isinstance(data, dict) else None
        times = [
            f.get("upload_time_iso_8601") or f.get("upload_time")
            for f in files or []
            if isinstance(f, dict)
        ]
        days = sorted(t[:10] for t in times if isinstance(t, str) and len(t) >= 10)
        if not days:
            return None
        self._write(path, days[0])
        return days[0]

    def pypi_releases(self, package: str) -> dict[str, list[dict[str, Any]]]:
        """PyPI's files for each release of the package; empty when PyPI does not answer."""
        path = self._path("pypi", f"{pep503(package)}.json")
        cached = self._read(path, ADVISORY_TTL)
        if isinstance(cached, dict):
            return cached
        try:
            data = json.loads(self.get_text(f"https://pypi.org/pypi/{pep503(package)}/json") or "")
        except ValueError:
            return {}
        releases = data.get("releases") if isinstance(data, dict) else None
        if not isinstance(releases, dict):
            return {}
        out = {
            str(v): [f for f in files if isinstance(f, dict)]
            for v, files in releases.items()
            if isinstance(files, list)
        }
        self._write(path, out)
        return out

    def diff(self, commit: Commit) -> str | None:
        """The commit's diff; a commit never changes, so it is cached for good."""
        path = self._path("diffs", commit.owner, commit.repo, f"{commit.sha}.json")
        cached = self._read(path, None)
        if isinstance(cached, str):
            return cached
        text = self.get_text(
            f"https://github.com/{commit.owner}/{commit.repo}/commit/{commit.sha}.diff"
        )
        if not text or not text.startswith("diff --git"):
            text = self.git_diff(commit)
        if text:
            self._write(path, text)
        return text or None


# ------------------------------------------------------------------- versions


def _key(version: str) -> tuple[Any, ...] | None:
    """A sort key for a PEP 440 release; None for pre-releases and what does not parse.

    A local label (``2.7.0+cpu``) is the release it was built from.
    """
    match = re.fullmatch(r"v?(\d+(?:\.\d+)*)(?:\.?post\d+)?", version.strip().split("+")[0], re.I)
    if not match:
        return None
    parts = [int(p) for p in match[1].split(".")]
    while len(parts) > 1 and parts[-1] == 0:
        parts.pop()
    return tuple(parts)


def _loose_key(version: str) -> tuple[Any, ...] | None:
    """Like ``_key``, but a pre-release counts as its release (bounds in advisories)."""
    match = re.match(r"v?(\d+(?:\.\d+)*)", version.strip(), re.I)
    if not match:
        return None
    parts = [int(p) for p in match[1].split(".")]
    while len(parts) > 1 and parts[-1] == 0:
        parts.pop()
    return tuple(parts)


def covered(affected: list[dict[str, Any]], version: str) -> bool:
    """True when a range or the version list of the advisory covers ``version``."""
    key = _key(version)
    for entry in affected:
        if version in entry.get("versions", []):
            return True
        if key is None:
            continue
        for rng in entry.get("ranges", []):
            if rng.get("type") not in ("ECOSYSTEM", "SEMVER"):
                continue
            low = None
            for event in rng.get("events", []):
                if "introduced" in event:
                    low = _loose_key(event["introduced"]) or (0,)
                elif low is not None and ("fixed" in event or "last_affected" in event):
                    high = _loose_key(event.get("fixed") or event.get("last_affected"))
                    if (
                        high is not None
                        and low <= key
                        and (key < high if "fixed" in event else key <= high)
                    ):
                        return True
                    low = None
            if low is not None and key >= low:
                return True
    return False


def open_ended_below(affected: list[dict[str, Any]], version: str) -> str | None:
    """The range text when a range without a patched release ends below ``version``."""
    key = _key(version)
    if key is None:
        return None
    for entry in affected:
        for rng in entry.get("ranges", []):
            events = rng.get("events", [])
            if any("fixed" in e for e in events):
                continue
            introduced = next((e["introduced"] for e in events if "introduced" in e), "0")
            last = next((e["last_affected"] for e in events if "last_affected" in e), None)
            last_key = _loose_key(last) if last else None
            low = _loose_key(introduced) or (0,)
            if last_key is not None and low <= last_key < key:
                return f"affected from {introduced} to {last}, no patched release named"
    return None


def fixed_below(affected: list[dict[str, Any]], version: str) -> list[str]:
    """The patched releases the advisory names at or below ``version``."""
    key = _key(version)
    if key is None:
        return []
    out = []
    for entry in affected:
        for rng in entry.get("ranges", []):
            for event in rng.get("events", []):
                fixed = event.get("fixed")
                fixed_key = _loose_key(fixed) if isinstance(fixed, str) else None
                if fixed_key is not None and fixed_key <= key and fixed not in out:
                    out.append(fixed)
    return sorted(out, key=lambda v: _loose_key(v) or (0,))


# ------------------------------------------------------------------- the diff


def changed_lines(diff: str) -> dict[str, tuple[list[str], list[str]]]:
    """path -> (removed lines, added lines), stripped, for files a package ships.

    A line both removed and added (moved) is dropped from both: it says nothing
    about which side the installed file is on.
    """
    out: dict[str, tuple[list[str], list[str]]] = {}
    path: str | None = None
    for line in diff.splitlines():
        if line.startswith("diff --git "):
            path = None
        elif line.startswith("+++ "):
            path = line[6:] if line.startswith("+++ b/") else None
            if path and _repo_only(path):
                path = None
            if path:
                out.setdefault(path, ([], []))
        elif line.startswith("--- "):
            continue
        elif path and line[:1] in "+-" and len(line[1:].strip()) >= MIN_LINE:
            out[path][0 if line[0] == "-" else 1].append(line[1:].strip())
    cleaned = {}
    for file, (removed, added) in out.items():
        both = set(removed) & set(added)
        removed = [x for x in removed if x not in both]
        added = [x for x in added if x not in both]
        if removed or added:
            cleaned[file] = (removed, added)
    return cleaned


def compare(diff: str, dist: Dist) -> tuple[list[str], tuple[int, int], tuple[int, int]] | None:
    """(installed files, removed found/total, added found/total), or None when nothing compares."""
    files: list[str] = []
    removed_found = removed_total = added_found = added_total = 0
    for path, (removed, added) in changed_lines(diff).items():
        record = _installed_as(path, dist)
        if record is None:
            continue
        try:
            text = (dist.site / record).read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        lines = {line.strip() for line in text.splitlines()}
        files.append(record)
        removed_total += len(removed)
        removed_found += sum(1 for line in removed if line in lines)
        added_total += len(added)
        added_found += sum(1 for line in added if line in lines)
    if not files:
        return None
    return files, (removed_found, removed_total), (added_found, added_total)


def fix_shipped(removed: tuple[int, int], added: tuple[int, int]) -> bool:
    """A later release has the fix: its added lines, or most of them with the removed
    ones gone (code edited since, as nltk's internals.py was by 3.10.4)."""
    if has_fix(added):
        return True
    return bool(added[1]) and removed[0] <= LACKS * removed[1] and added[0] >= 0.5 * added[1]


TEXT_SUFFIXES = (".py", ".pyi", ".txt", ".html", ".js", ".json", ".toml", ".cfg")


def wheel_dist(
    package: str,
    version: str,
    files: list[dict[str, Any]],
    scratch: Path,
    get_bytes: GetBytes = _get_bytes,
    *,
    diffs: list[str] | None = None,
    get_range: GetRange = _get_range,
) -> Dist | None:
    """The release's wheel unpacked under ``scratch``, as a Dist; pure Python first.

    Only text files are written: what a fix commit changes and ``compare`` reads. A wheel
    over MAX_WHEEL (torch, tensorflow) is not downloaded: given the fix commits' ``diffs``,
    its zip index and the files they change are read with range requests instead.
    """
    wheels = [
        f for f in files if str(f.get("filename", "")).endswith(".whl") and not f.get("yanked")
    ]
    wheels.sort(key=lambda f: (not f["filename"].endswith("-none-any.whl"), f.get("size") or 0))
    if not wheels:
        return None
    url, size = str(wheels[0].get("url", "")), int(wheels[0].get("size") or 0)
    target = scratch / re.sub(r"[^A-Za-z0-9_.-]", "_", f"{pep503(package)}-{version}")
    try:
        if size > MAX_WHEEL:
            if not diffs or size <= 0:
                return None
            archive = zipfile.ZipFile(io.BufferedReader(_RangeFile(url, size, get_range)))
        else:
            data = get_bytes(url)
            if not data:
                return None
            archive = zipfile.ZipFile(io.BytesIO(data))
        names = [n for n in archive.namelist() if not n.endswith("/") and ".." not in n]
        if size > MAX_WHEEL:
            listed = Dist(package, version, target, names)
            wanted = {
                record
                for diff in diffs or []
                for path in changed_lines(diff)
                if (record := _installed_as(path, listed))
            }
        else:
            wanted = set(names)
        for name in names:
            if name in wanted and name.endswith(TEXT_SUFFIXES):
                path = target / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(archive.read(name))
    except (zipfile.BadZipFile, OSError, ValueError, EOFError, KeyError):
        return None
    return Dist(package, version, target, names)


def first_wheel_with_fix(package: str, version: str, diffs: list[str], sources: Sources) -> str:
    """The lowest regular release above ``version`` whose wheel has the fix, bisecting
    up to the newest; empty when the newest lacks it or cannot be read. Pre-releases are
    never named, and a release whose wheel cannot be read counts as lacking the fix, so
    the answer can only err toward a newer release."""
    low = _key(version)
    releases = sources.pypi_releases(package)
    candidates = sorted(
        (
            v
            for v, files in releases.items()
            if (k := _key(v)) is not None
            and low is not None
            and k > low
            and files
            and not all(f.get("yanked") for f in files)
        ),
        key=lambda v: _key(v) or (),
    )
    if not candidates or not diffs:
        return ""
    with tempfile.TemporaryDirectory(prefix="depquiet-wheels-") as tmp:

        def fixed(v: str) -> bool:
            dist = wheel_dist(
                package,
                v,
                releases[v],
                Path(tmp),
                sources.get_bytes,
                diffs=diffs,
                get_range=sources.get_range,
            )
            if dist is None:
                return False
            return any((r := compare(d, dist)) and fix_shipped(r[1], r[2]) for d in diffs)

        if not fixed(candidates[-1]):
            return ""
        lo, hi = 0, len(candidates) - 1
        while lo < hi:
            mid = (lo + hi) // 2
            if fixed(candidates[mid]):
                hi = mid
            else:
                lo = mid + 1
        return candidates[hi]


def has_fix(added: tuple[int, int]) -> bool:
    return added[1] >= MIN_REMOVED and added[0] >= STILL_HAS * added[1]


def still_has(removed: tuple[int, int], added: tuple[int, int]) -> bool:
    found, total = removed
    if total < MIN_REMOVED or found < STILL_HAS * total:
        return False
    return added[1] == 0 or added[0] <= LACKS * added[1]


# --------------------------------------------------------------------- checking


def _pypi_affected(record: dict[str, Any], name: str) -> list[dict[str, Any]]:
    return [
        a
        for a in record.get("affected", [])
        if (a.get("package") or {}).get("ecosystem") == "PyPI"
        and pep503((a.get("package") or {}).get("name", "")) == pep503(name)
    ]


def covering_records(name: str, version: str, sources: Sources) -> dict[str, str]:
    """Each id or alias of a record whose range covers ``version`` -> that record's id.
    Such a record makes scanners report the release, whatever its aliases say."""
    out: dict[str, str] = {}
    for record in sources.advisories(name) or []:
        affected = _pypi_affected(record, name)
        if record.get("withdrawn") or not affected or not covered(affected, version):
            continue
        rid = str(record.get("id", ""))
        for key in [rid, *record.get("aliases", [])]:
            out.setdefault(str(key), rid)
    return out


def ghsa_alias_rule(record: dict[str, Any], covering: dict[str, str]) -> list[str] | None:
    """What another record that covers the release means for this one: None to skip it,
    else the covering records to name (empty when there are none).

    GitHub's record is the one Dependabot reads, so when it leaves the release out the
    miss is real even if RUSTSEC-2026-0021 covers wasmtime 41.0.3: it is reported, naming
    the record that covers it. Any other record is skipped when an alias covers the
    release: PYSEC-2026-4304 leaves twisted 26.4.0 out, but GHSA-8pqf-f4m5-798g covers it
    and PyPI, OSV and Dependabot all report it.
    """
    names = {str(record.get("id", "")), *map(str, record.get("aliases", []))}
    others = sorted({covering[k] for k in names if k in covering})
    if not others:
        return []
    if str(record.get("id", "")).startswith("GHSA-") and not any(
        o.startswith("GHSA-") for o in others
    ):
        return others
    return None


def _candidates(
    name: str, version: str, sources: Sources
) -> list[tuple[dict[str, Any], str, list[str]]]:
    """(advisory, range text, covering aliases) for every advisory whose range leaves
    ``version`` out in a way worth reading the files for. Asks OSV.dev and PyPI, never
    the files."""
    records = sources.advisories(name) or []
    # GitHub's record first: it carries the severity, and the PyPA alias is then skipped.
    records = sorted(records, key=lambda r: not str(r.get("id", "")).startswith("GHSA-"))
    covering = covering_records(name, version, sources)
    out: list[tuple[dict[str, Any], str, list[str]]] = []
    for record in records:
        if record.get("withdrawn"):
            continue
        others = ghsa_alias_rule(record, covering)
        if others is None:
            continue
        affected = _pypi_affected(record, name)
        if not affected or covered(affected, version):
            continue
        text = open_ended_below(affected, version)
        if text is None:
            text = _released_before(record, affected, name, version, sources)
        if text is not None:
            out.append((record, text, others))
    return out


def check_dist(dist: Dist, sources: Sources) -> list[Missed]:
    out: list[Missed] = []
    for record, text, others in _candidates(dist.name, dist.version, sources):
        refs = [r.get("url", "") for r in record.get("references", []) if isinstance(r, dict)]
        found = None
        diffs: list[str] = []
        for commit in fix_commits(refs):
            diff = sources.diff(commit)
            if not diff:
                continue
            diffs.append(diff)
            compared = compare(diff, dist)
            if compared is None:
                continue
            files, removed, added = compared
            if has_fix(added):
                found = None  # this commit's change is there (a backport): say nothing
                break
            if not still_has(removed, added):
                continue  # a commit that only adds, or code that moved: no evidence either way
            found = found or Missed(
                advisory=record.get("id", ""),
                aliases=[a for a in record.get("aliases", []) if isinstance(a, str)],
                published=str(record.get("published", "")),
                modified=str(record.get("modified", "")),
                package=dist.name,
                version=dist.version,
                summary=str(record.get("summary", "")),
                severity=_severity(record),
                range=text,
                commit=commit.url,
                files=files,
                removed=removed,
                added=added,
                covered_by=others,
            )
        names = {found.advisory, *found.aliases} if found is not None else set()
        # GHSA-x9r9-c232-4q39 and PYSEC-2026-4174 are one advisory: report it once.
        if found is not None and not any(names & {m.advisory, *m.aliases} for m in out):
            found.upgrade_to = first_wheel_with_fix(dist.name, dist.version, diffs, sources)
            out.append(found)
    return out


def _released_before(
    record: dict[str, Any],
    affected: list[dict[str, Any]],
    name: str,
    version: str,
    sources: Sources,
) -> str | None:
    """The range text when the advisory names a patched release at or below the installed
    one, and the installed one came out before the advisory was published.

    A release that came out after the fix was known is left alone. One that came out
    before can be on a branch the advisory does not list (Django 5.0.x for
    GHSA-vrcr-9hj9-jcg6), or the named patched release can lack the fix (LightRAG
    1.3.8 for GHSA-v9w6-9hq9-33ch): the files decide.
    """
    fixes = fixed_below(affected, version)
    published = str(record.get("published", ""))[:10]
    if not fixes or len(published) < 10:
        return None
    released = sources.released(name, version)
    if released is None or released >= published:
        return None
    return (
        f"the advisory names {', '.join(fixes)} as patched; {version} came out on "
        f"{released}, before the advisory was published on {published}"
    )


def _severity(record: dict[str, Any]) -> str:
    specific = record.get("database_specific") or {}
    value = specific.get("severity") if isinstance(specific, dict) else None
    return str(value).lower() if value else "unknown"


def check_sites(sites: Iterable[Path], sources: Sources | None = None) -> list[Missed]:
    sources = sources or Sources()
    dists: dict[str, Dist] = {}
    for site in sites:
        for key, dist in _dists(site).items():
            dists.setdefault(key, dist)
    with ThreadPoolExecutor(max_workers=8) as pool:
        found = list(pool.map(lambda d: check_dist(d, sources), dists.values()))
    return sorted(
        (m for group in found for m in group), key=lambda m: (m.package.lower(), m.advisory)
    )


def check_locked(
    packages: Iterable[tuple[str, str]],
    sources: Sources | None = None,
    unread: list[str] | None = None,
) -> list[Missed]:
    """Missed releases among locked (name, version) pairs, read from PyPI's wheels.

    Nothing is installed or run: a release's wheel is downloaded only when an advisory
    leaves it out, and only its text files are unpacked. A release with no readable
    wheel (sdist only, too large, not on PyPI) is appended to ``unread``.
    """
    sources = sources or Sources()
    pairs = list(dict.fromkeys((name, version) for name, version in packages))
    with tempfile.TemporaryDirectory(prefix="depquiet-locked-") as tmp:

        def one(pair: tuple[str, str]) -> list[Missed]:
            name, version = pair
            candidates = _candidates(name, version, sources)
            if not candidates:
                return []
            refs = [
                r.get("url", "")
                for record, _, _ in candidates
                for r in record.get("references", [])
                if isinstance(r, dict)
            ]
            diffs = [d for c in fix_commits(refs) if (d := sources.diff(c))]
            releases = sources.pypi_releases(name)
            # torch 2.10.0+cpu comes from PyTorch's own index; its Python files are those
            # of the 2.10.0 wheel on PyPI, built from the same tag.
            files = releases.get(version) or releases.get(version.split("+")[0]) or []
            dist = wheel_dist(
                name,
                version,
                files,
                Path(tmp),
                sources.get_bytes,
                diffs=diffs,
                get_range=sources.get_range,
            )
            if dist is None:
                if unread is not None:
                    unread.append(f"{name} {version}")
                return []
            return check_dist(dist, sources)

        with ThreadPoolExecutor(max_workers=8) as pool:
            found = list(pool.map(one, pairs))
    return sorted(
        (m for group in found for m in group), key=lambda m: (m.package.lower(), m.advisory)
    )


PYTHON_LOCKFILES = ("uv.lock", "poetry.lock", "Pipfile.lock", "requirements.txt")


def collect(
    project: Path, *, sources: Sources | None = None, sites: list[Path] | None = None
) -> list[Missed] | None:
    """Missed releases in the project's .venv when it has one; otherwise in the releases its
    lockfile pins, read from PyPI's wheels without installing anything. None when neither
    can be read: that is not a clean result."""
    if sites is not None:
        return check_sites(sites, sources)
    if project_site_dirs(project):
        return check_sites(project_site_dirs(project), sources)
    if not any((project / name).is_file() for name in PYTHON_LOCKFILES) and not (
        requirement_variants(project)
    ):
        print(
            "depquiet: --range-check found no .venv and no Python lockfile "
            f"({', '.join(PYTHON_LOCKFILES)}); the Python part was skipped.",
            file=sys.stderr,
        )
        return None
    unreadable: list[str] = []
    locked = [
        (name, version)
        for name, version, eco in parse_lockfiles(project, unreadable, released=True)
        if eco == "PyPI"
    ]
    if unreadable:
        print(f"depquiet: could not read {', '.join(unreadable)}.", file=sys.stderr)
        return None
    if not locked:
        print(
            "depquiet: --range-check found no pinned Python release in the lockfile; "
            "the Python part was skipped.",
            file=sys.stderr,
        )
        return None
    unread: list[str] = []
    found = check_locked(locked, sources, unread)
    if unread:
        print(
            f"depquiet: --range-check could not read the wheel of {len(unread)} locked "
            f"release(s) an advisory leaves out: {', '.join(sorted(unread))}.",
            file=sys.stderr,
        )
    return found


def range_check_lines(found: list[Missed]) -> list[str]:
    """The terminal report: one line per missed release, or one saying there is none."""
    if not found:
        return [
            "🔍 Range check: no installed or locked release outside an advisory's range still "
            "has the "
            "code its fix removes."
        ]
    head = (
        f"🔍 Range check: {len(found)} installed or locked release(s) that an advisory's range "
        "leaves out "
        "still have the code its fix removes (scanners report them clean):"
    )
    return [head, *(f"   🔴 {m.line()}" for m in found)]
