"""The range study beyond PyPI: Rust (crates.io), Go, PHP (Packagist), Ruby, npm and Maven.

Same question as ``pypi_code.py``: does a release that an advisory's range leaves out
still have the code its fix commit removes? Same rule (``rangecheck.compare``): at
least 80% of the lines the fix removes (3 or more), at most 20% of those it adds,
and a later release that has the fix (the control).

What is read as "the release":

- crates.io: the published ``.crate`` (source), placed at its folder in the repository
  by ``.cargo_vcs_info.json`` so a workspace's many ``src/lib.rs`` are not confused;
- Go, Packagist and RubyGems: the git tag. A Go module version and a Composer release
  are the tag itself (Composer may drop files through ``.gitattributes``, never change
  them); a gem is built from the tag's files, the ones its gemspec lists. For Packagist
  only the tags Packagist lists count, since a package can stop updating it;
- npm: the published tarball, placed at the package's ``repository.directory``;
- Maven: the release's ``-sources.jar`` from Maven Central, compared by path suffix
  (``org/x/Y.java``), and only when the POM's ``scm`` names the fix's repository.

Candidates, as in the PyPI study: releases no range covers, published before the
advisory, above an open-ended range's last affected release or at or above a named
patched release. Up to three are read: the first, the middle and the last.

    python benchmarks/range_check/ecosystems.py --adb <clone> --ecosystem crates.io \\
        --work <dir> --out results.json
"""

from __future__ import annotations

import argparse
import io
import json
import re
import shutil
import subprocess
import sys
import tarfile
import threading
import time
import urllib.parse
import urllib.request
import zipfile
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from email.utils import parsedate_to_datetime
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from depquiet.fixevidence import Dist, fix_commits  # noqa: E402
from depquiet.rangecheck import Sources, compare, has_fix, still_has  # noqa: E402
from depquiet.rangecheck_locks import LockSources, is_regular  # noqa: E402

UA = {"User-Agent": "depquiet-range-study (https://github.com/samuelrojas-dev/depquiet)"}
ECOSYSTEMS = ("crates.io", "Go", "Packagist", "RubyGems", "npm", "Maven", "NuGet")
_TEST_PATH = re.compile(
    r"(^|/)(tests?|Tests?|spec|testdata|fixtures|benches|examples|docs?)/|_test\.go$"
)
_SEMVER = re.compile(r"^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:\.(\d+))?(?:[-.]?([0-9A-Za-z.-]+))?$")


# ----------------------------------------------------------------- versions


_MAVEN_RELEASE = re.compile(r"[.-](?:RELEASE|Final|GA)$", re.I)


def vkey(version: str) -> tuple | None:
    """A sort key for semver-like versions (v1.2.3, 1.2.3-rc.1); None for others.

    Maven's release qualifiers (5.3.10.RELEASE, 4.1.100.Final) name the release itself."""
    if version in ("", "0"):
        return ((0, 0, 0, 0), 1, ())
    m = _SEMVER.match(_MAVEN_RELEASE.sub("", version.strip()))
    if not m:
        return None
    nums = tuple(int(x or 0) for x in m.group(1, 2, 3, 4))
    pre = m.group(5)
    if pre and re.fullmatch(r"\d{14}-[0-9a-f]{12}", pre.split(".")[-1]):
        return None  # a Go pseudo-version
    if not pre:
        return (nums, 1, ())
    parts = tuple((0, int(p), "") if p.isdigit() else (1, 0, p.lower()) for p in pre.split("."))
    # "p1"/"patch"-style suffixes sort after the release; everything else before it.
    after = re.match(r"(post|patch|pl|p\d)", pre.lower()) is not None
    return (nums, 2 if after else 0, parts)


def covered(entries: list[dict[str, Any]], version: str) -> bool:
    k = vkey(version)
    if k is None:
        return True  # unknown: never a candidate
    for entry in entries:
        if version in (entry.get("versions") or []):
            return True
        for rng in entry.get("ranges", []):
            lo = None
            for e in rng.get("events", []):
                if "introduced" in e:
                    lo = vkey(e["introduced"])
                elif lo is not None and "fixed" in e:
                    hi = vkey(e["fixed"])
                    if hi and lo <= k < hi:
                        return True
                    lo = None
                elif lo is not None and "last_affected" in e:
                    hi = vkey(e["last_affected"])
                    if hi and lo <= k <= hi:
                        return True
                    lo = None
            if lo is not None and lo <= k:
                return True
    return False


def bounds(entries: list[dict[str, Any]]) -> list[tuple[str, tuple]]:
    out = []
    for entry in entries:
        for rng in entry.get("ranges", []):
            for e in rng.get("events", []):
                for kind in ("fixed", "last_affected"):
                    if kind in e and (k := vkey(e[kind])):
                        out.append((kind, k))
    return out


def candidates(
    entries: list[dict[str, Any]], released: dict[str, str], published: str
) -> list[str]:
    bs = bounds(entries)
    out = []
    for version, day in released.items():
        k = vkey(version)
        if k is None or not day or day >= published or covered(entries, version):
            continue
        if any(
            (kind == "fixed" and k >= b) or (kind == "last_affected" and k > b) for kind, b in bs
        ):
            out.append(version)
    return sorted(out, key=vkey)  # type: ignore[arg-type]


# ----------------------------------------------------------------- sources


def _get(url: str, binary: bool = False, tries: int = 3) -> Any:
    request = urllib.request.Request(url, headers=UA)
    for attempt in range(tries):
        try:
            with urllib.request.urlopen(request, timeout=60) as response:
                data = response.read(80 * 1024 * 1024)
                return data if binary else json.loads(data)
        except Exception:
            time.sleep(1 + attempt * 2)
    return None


def _modified(url: str) -> str:
    """The day a file was last changed, from a HEAD request's Last-Modified, or ""."""
    request = urllib.request.Request(url, headers=UA, method="HEAD")
    for attempt in range(2):
        try:
            with urllib.request.urlopen(request, timeout=60) as response:
                stamp = response.headers.get("Last-Modified")
                if not stamp:
                    return ""
                return parsedate_to_datetime(stamp).astimezone(UTC).strftime("%Y-%m-%d")
        except Exception:
            time.sleep(1 + attempt * 2)
    return ""


class Crates:
    """crates.io: release days from the API, files from the published .crate."""

    def __init__(self, scratch: Path) -> None:
        self.scratch = scratch
        self._lock = threading.Lock()
        self._last = 0.0

    def _polite(self) -> None:  # crates.io asks for at most one request a second
        with self._lock:
            wait = self._last + 1.0 - time.monotonic()
            if wait > 0:
                time.sleep(wait)
            self._last = time.monotonic()

    def released(self, package: str, commit: Any) -> dict[str, str]:
        self._polite()
        data = _get(f"https://crates.io/api/v1/crates/{package}/versions?per_page=100") or {}
        out = {}
        while True:
            for v in data.get("versions", []):
                if not v.get("yanked"):
                    out[v["num"]] = (v.get("created_at") or "")[:10]
            nxt = (data.get("meta") or {}).get("next_page")
            if not nxt:
                return out
            self._polite()
            data = _get(f"https://crates.io/api/v1/crates/{package}/versions{nxt}") or {}

    def dist(self, package: str, version: str, commit: Any) -> Dist | None:
        data = _get(f"https://static.crates.io/crates/{package}/{package}-{version}.crate", True)
        if not data:
            return None
        try:
            archive = tarfile.open(fileobj=io.BytesIO(data), mode="r:gz")  # noqa: SIM115
            members = [m for m in archive.getmembers() if m.isfile()]
        except Exception:
            return None
        prefix = ""
        for m in members:
            if m.name.endswith("/.cargo_vcs_info.json"):
                info = json.loads(archive.extractfile(m).read() or b"{}")  # type: ignore[union-attr]
                prefix = (info.get("path_in_vcs") or "").strip("/")
        target = self.scratch / f"crate-{package}-{version}-{threading.get_ident()}"
        files = []
        for m in members:
            rel = m.name.split("/", 1)[1] if "/" in m.name else m.name
            if ".." in rel or not rel.endswith((".rs", ".toml")):
                continue
            path = f"{prefix}/{rel}" if prefix else rel
            out = target / path
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_bytes(archive.extractfile(m).read())  # type: ignore[union-attr]
            files.append(path)
        dist = Dist(package, version, target, files)
        # Without path_in_vcs the crate's folder is unknown: match only exact paths,
        # or a workspace's crates/a/src/lib.rs would be read as this crate's src/lib.rs.
        dist.exact = not prefix  # type: ignore[attr-defined]
        return dist


class GitTags:
    """Go, Packagist, RubyGems and NuGet: a release is the fix repository's tag."""

    def __init__(self, scratch: Path, ecosystem: str) -> None:
        self.scratch = scratch
        self.ecosystem = ecosystem
        self._repos: dict[str, Path] = {}
        self._lock = threading.Lock()

    def _git(self, repo: Path, *args: str, timeout: int = 300) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["git", "-C", str(repo), *args],
            capture_output=True,
            text=True,
            timeout=timeout,
            env={"GIT_TERMINAL_PROMPT": "0", "PATH": "/usr/bin:/bin:/usr/local/bin"},
            check=False,
            encoding="utf-8",
            errors="replace",
        )

    def _repo(self, commit: Any) -> Path:
        key = f"{commit.owner}__{commit.repo}".lower()
        with self._lock:
            if key not in self._repos:
                path = self.scratch / key
                if not path.exists():
                    path.mkdir(parents=True)
                    self._git(path, "init", "-q", "--bare")
                    self._git(path, "config", "core.repositoryformatversion", "1")
                    self._git(path, "config", "extensions.partialClone", "origin")
                    self._git(
                        path,
                        "remote",
                        "add",
                        "origin",
                        f"https://github.com/{commit.owner}/{commit.repo}",
                    )
                    self._git(path, "config", "remote.origin.promisor", "true")
                    self._git(path, "config", "remote.origin.partialclonefilter", "blob:none")
                self._repos[key] = path
            return self._repos[key]

    def _prefix(self, package: str, commit: Any) -> str:
        if self.ecosystem != "Go":
            return ""
        base = f"github.com/{commit.owner}/{commit.repo}".lower()
        sub = (
            package.lower().removeprefix(base).strip("/")
            if package.lower().startswith(base)
            else ""
        )
        sub = re.sub(r"(^|/)v\d+$", "", sub)
        return f"{sub}/" if sub else ""

    def released(self, package: str, commit: Any) -> dict[str, str]:
        repo = self._repo(commit)
        done = self._git(repo, "ls-remote", "--tags", "origin", timeout=120)
        prefix = self._prefix(package, commit)
        tags = {}
        for line in done.stdout.splitlines():
            ref = line.split("\t")[-1].removeprefix("refs/tags/")
            if ref.endswith("^{}") or not ref.startswith(prefix):
                continue
            version = ref[len(prefix) :].removeprefix("v")
            k = vkey(version)
            if k is None:
                continue
            if self.ecosystem == "Go":
                # github.com/x/y/v3 is its own module: only its major's tags belong to it.
                major = re.search(r"/v(\d+)$", package)
                want = int(major.group(1)) if major else None
                if (want is None and k[0][0] > 1) or (want is not None and k[0][0] != want):
                    continue
            tags[version] = ref
        if self.ecosystem == "Packagist":
            # A Composer user can only lock what Packagist lists. Most packages list every
            # tag, but some stopped updating Packagist: nukeviet lists 4.4.01 and 4.6.00 and
            # none of the 4.5 tags between them, so those tags are not releases here.
            listed = self.packagist(package)
            tags = {v: ref for v, ref in tags.items() if v in listed}
        if self.ecosystem == "NuGet":
            # Same for nuget.org, which names versions normalized: 1.2.3.0 is 1.2.3.
            listed = self.nuget(package)
            tags = {nuget_version(v): ref for v, ref in tags.items() if nuget_version(v) in listed}
        self._tags = getattr(self, "_tags", {})
        self._tags[(package, repo)] = tags
        # Days are filled in lazily (``day``): a tag's date needs a fetch.
        return {v: "?" for v in tags}

    @staticmethod
    def packagist(package: str) -> set[str]:
        """The versions Packagist lists for ``package``, without a leading ``v``."""
        data = _get(f"https://repo.packagist.org/p2/{package.lower()}.json") or {}
        entries = (data.get("packages") or {}).get(package.lower()) or []
        return {str(e.get("version", "")).removeprefix("v") for e in entries} - {""}

    @staticmethod
    def nuget(package: str) -> set[str]:
        """The versions nuget.org lists for ``package``, normalized and lowercased."""
        data = _get(f"https://api.nuget.org/v3-flatcontainer/{package.lower()}/index.json") or {}
        return {nuget_version(v) for v in data.get("versions") or []}

    def day(self, package: str, commit: Any, versions: list[str]) -> dict[str, str]:
        repo = self._repo(commit)
        tags = self._tags[(package, repo)]
        refs = [f"+refs/tags/{tags[v]}:refs/tags/{tags[v]}" for v in versions if v in tags]
        for i in range(0, len(refs), 50):
            self._git(
                repo, "fetch", "-q", "--depth=1", "--filter=blob:none", "origin", *refs[i : i + 50]
            )
        out = {}
        for v in versions:
            if v in tags:
                done = self._git(repo, "log", "-1", "--format=%cI", f"refs/tags/{tags[v]}")
                out[v] = done.stdout.strip()[:10]
        return out

    def dist(self, package: str, version: str, commit: Any, paths: list[str]) -> Dist | None:
        repo = self._repo(commit)
        tag = self._tags[(package, repo)].get(version)
        if not tag:
            return None
        target = self.scratch / f"tree-{repo.name}-{tag.replace('/', '_')}-{threading.get_ident()}"
        files = []
        for path in paths:
            # raw.githubusercontent.com serves a file at a tag without a git round trip.
            url = f"https://raw.githubusercontent.com/{commit.owner}/{commit.repo}/{tag}/{path}"
            data = _get(url, binary=True, tries=1)
            if data is None:
                continue
            out = target / path
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_bytes(data)
            files.append(path)
        return Dist(package, version, target, files) if files else None


def _drop(dist: Dist | None) -> None:
    if dist is not None:
        shutil.rmtree(dist.site, ignore_errors=True)


def _code_only(diff: str) -> str:
    """The diff without the sections for tests, fixtures, docs and examples."""
    out, keep = [], True
    for line in diff.splitlines():
        if line.startswith("diff --git "):
            path = line.split(" b/", 1)[-1]
            keep = not _TEST_PATH.search(path)
        if keep:
            out.append(line)
    return "\n".join(out)


def _cmp(diff: str, dist: Dist) -> tuple | None:
    if getattr(dist, "exact", False):
        keep, out = True, []
        for line in diff.splitlines():
            if line.startswith("diff --git "):
                keep = line.split(" b/", 1)[-1] in dist.files
            if keep:
                out.append(line)
        diff = "\n".join(out)
    return compare(diff, dist)


def _paths(diff: str) -> list[str]:
    return [line[6:] for line in diff.splitlines() if line.startswith("+++ b/")]


def _fixed(r: tuple) -> bool:
    _, removed, added = r
    if has_fix(added):
        return True
    return bool(added[1]) and removed[0] <= 0.2 * removed[1] and added[0] >= 0.5 * added[1]


# ----------------------------------------------------------------- the study


def nuget_version(version: str) -> str:
    """NuGet's normalized form: no "v", no build metadata, no fourth part when it is 0, and
    no leading zeros (1.02.0.0 is 1.2.0), lowercased."""
    version = version.removeprefix("v").split("+")[0].lower()
    core, dash, pre = version.partition("-")
    parts = core.split(".")
    if not all(p.isdigit() for p in parts):
        return version
    nums = [str(int(p)) for p in parts] + ["0"] * (3 - len(parts))
    if len(nums) == 4 and nums[3] == "0":
        nums = nums[:3]
    return ".".join(nums) + (dash + pre if dash else "")


def entries_of(adb: Path, ecosystem: str) -> list[dict[str, Any]]:
    out = []
    for f in sorted((adb / "advisories" / "github-reviewed").glob("*/*/*/*.json")):
        v = json.loads(f.read_text())
        if v.get("withdrawn"):
            continue
        commits = fix_commits([r.get("url", "") for r in v.get("references", [])])
        if not commits:
            continue
        by_pkg: dict[str, list] = {}
        for a in v.get("affected", []):
            pkg = a.get("package") or {}
            if pkg.get("ecosystem") == ecosystem:
                by_pkg.setdefault(pkg["name"], []).append(a)
        for package, affected in by_pkg.items():
            out.append(
                dict(
                    id=v["id"],
                    published=str(v.get("published", ""))[:10],
                    severity=(v.get("database_specific") or {}).get("severity"),
                    summary=v.get("summary", ""),
                    package=package,
                    affected=affected,
                    commits=commits,
                )
            )
    return out


_MERGES: dict[str, bool] = {}
_MERGE_LOCK = threading.Lock()


def is_merge(commit: Any, scratch: Path) -> bool:
    """Whether a linked fix commit is a merge. Its diff against the first parent is
    the whole merged branch, not the fix (Symfony's YAML advisory links three)."""
    key = f"{commit.owner}/{commit.repo}@{commit.sha}"
    with _MERGE_LOCK:
        if key in _MERGES:
            return _MERGES[key]
    repo = scratch / "parents" / f"{commit.owner}__{commit.repo}".lower()
    env = {"GIT_TERMINAL_PROMPT": "0", "PATH": "/usr/bin:/bin:/usr/local/bin"}

    def git(*args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["git", "-C", str(repo), *args],
            capture_output=True,
            text=True,
            timeout=180,
            env=env,
            check=False,
        )

    if not repo.exists():
        repo.mkdir(parents=True)
        git("init", "-q", "--bare")
        git("remote", "add", "origin", f"https://github.com/{commit.owner}/{commit.repo}")
    git("fetch", "-q", "--depth=1", "--filter=tree:0", "origin", commit.sha)
    body = git("cat-file", "-p", commit.sha).stdout
    merge = sum(1 for line in body.splitlines() if line.startswith("parent ")) > 1
    with _MERGE_LOCK:
        _MERGES[key] = merge
    return merge


class Npm:
    """npm through depquiet's own registry reader: release days from the package
    document, files from the tarball placed at ``repository.directory``."""

    ecosystem = "npm"
    needs_paths = True

    def __init__(self, scratch: Path) -> None:
        self.scratch = scratch
        self.src = _NPM

    def released(self, package: str, commit: Any) -> dict[str, str]:
        _trim_npm()
        times = self.src._npm(package).get("time") or {}
        return {v: str(d)[:10] for v, d in times.items() if v not in ("created", "modified")}

    def dist(self, package: str, version: str, commit: Any, paths: list[str]) -> Dist | None:
        return self.src.dist("npm", package, version, commit, paths, self.scratch)


def _xml_tag(xml: str, tag: str) -> str:
    m = re.search(rf"<{tag}>\s*([^<\s]+)\s*</{tag}>", xml)
    return m.group(1) if m else ""


def _interpolate(text: str, props: dict[str, str]) -> str:
    """Fill ``${name}`` from the POM chain's properties, a few rounds deep
    (``<gitHubRepo>jenkinsci/${project.artifactId}-plugin</gitHubRepo>``)."""
    for _ in range(5):
        new = re.sub(r"\$\{([\w.-]+)\}", lambda m: props.get(m.group(1), m.group(0)), text)
        if new == text:
            break
        text = new
    return text


def _pom_properties(pom: str) -> dict[str, str]:
    block = re.search(r"<properties>(.*?)</properties>", pom, re.S)
    if not block:
        return {}
    return {k: v.strip() for k, v in re.findall(r"<([\w.-]+)>([^<]*)</\1>", block.group(1))}


def _scm_repository(scm: str) -> str:
    """``owner/repo`` on GitHub for a POM's ``<scm>`` block, or "".

    Apache projects name their gitbox (or older git-wip-us) repository; each of
    those is mirrored on GitHub as apache/<name>.
    """
    hit = re.search(r"github\.com[/:]([\w.-]+)/([\w.-]+?)(?:\.git)?(?:[/<\s;?#]|$)", scm)
    if hit:
        return f"{hit.group(1)}/{hit.group(2)}".lower()
    hit = re.search(
        r"(?:gitbox|git-wip-us)\.apache\.org/repos/asf(?:\?p=|/)([\w.-]+?)(?:\.git)?(?:[/<\s;?#]|$)",
        scm,
    )
    return f"apache/{hit.group(1)}".lower() if hit else ""


class Maven:
    """Maven Central: release days from its search index, files from the release's
    ``-sources.jar``. A sources jar holds ``org/x/Y.java``; a fix diff names
    ``module/src/main/java/org/x/Y.java``, which matches by suffix, so the sources are
    read where they are. Artifacts without a sources jar are unreadable.

    Jenkins, XWiki and GeoServer publish to their own repositories, not to Central.
    A package Central does not have is looked up there: its versions come from
    ``maven-metadata.xml`` and each release day from the POM's Last-Modified header,
    since those repositories have no search index. A repository that rewrote its
    files later gives later days, which drops releases from the candidates; it can
    hide a finding but not make one."""

    ecosystem = "Maven"
    needs_paths = True
    BASE = "https://repo1.maven.org/maven2"
    OTHERS = (
        "https://repo.jenkins-ci.org/releases",
        "https://maven.xwiki.org/releases",
        "https://repo.osgeo.org/repository/release",
    )
    SUFFIXES = (".java", ".kt", ".scala", ".groovy", ".clj")

    def __init__(self, scratch: Path) -> None:
        self.scratch = scratch
        self._scm: dict[str, str] = {}
        self.why: dict[str, str] = {}  # what the POM named, for skipped entries
        self._base: dict[str, tuple[str, bytes]] = {}
        self._lock = threading.Lock()

    def _where(self, group: str, artifact: str) -> tuple[str, bytes]:
        """The repository that has the artifact (Central first), and its metadata."""
        key = f"{group}:{artifact}"
        with self._lock:
            if key in self._base:
                return self._base[key]
        found = (self.BASE, b"")
        for base in (self.BASE, *self.OTHERS):
            url = f"{base}/{group.replace('.', '/')}/{artifact}/maven-metadata.xml"
            if meta := _get(url, True):
                found = (base, meta)
                break
        with self._lock:
            self._base[key] = found
        return found

    def _path(self, package: str) -> str:
        group, _, artifact = package.partition(":")
        base = self._where(group, artifact)[0]
        return f"{base}/{group.replace('.', '/')}/{artifact}"

    def released(self, package: str, commit: Any) -> dict[str, str]:
        group, _, artifact = package.partition(":")
        base, meta = self._where(group, artifact)
        if base != self.BASE:
            versions = re.findall(rb"<version>([^<]+)</version>", meta)
            path = self._path(package)
            names = [v.decode() for v in dict.fromkeys(versions)]
            with ThreadPoolExecutor(8) as pool:
                days = pool.map(lambda v: _modified(f"{path}/{v}/{artifact}-{v}.pom"), names)
            return {v: d for v, d in zip(names, days, strict=True) if d}
        out: dict[str, str] = {}
        start = 0
        while True:
            q = urllib.parse.quote(f'g:"{group}" AND a:"{artifact}"')
            data = _get(
                "https://search.maven.org/solrsearch/select"
                f"?q={q}&core=gav&rows=200&start={start}&wt=json"
            )
            docs = ((data or {}).get("response") or {}).get("docs") or []
            for d in docs:
                ms = d.get("timestamp")
                if d.get("v") and ms:
                    out[d["v"]] = datetime.fromtimestamp(ms / 1000, UTC).strftime("%Y-%m-%d")
            total = ((data or {}).get("response") or {}).get("numFound") or 0
            start += len(docs)
            if not docs or start >= total:
                return out

    def scm(self, package: str) -> str:
        """``owner/repo`` of the GitHub repository the POM names, or ""."""
        with self._lock:
            if package in self._scm:
                return self._scm[package]
        found = ""
        why = "no POM"
        pending = ""
        group, _, artifact = package.partition(":")
        meta = self._where(group, artifact)[1]
        latest = re.search(rb"<release>([^<]+)</release>", meta) or re.search(
            rb"<latest>([^<]+)</latest>", meta
        )
        coords = (group, artifact, latest.group(1).decode() if latest else "")
        # ${project.*} names the artifact itself even in a parent POM's <scm>;
        # a child's properties override its parents'.
        props = {
            "project.groupId": group,
            "project.artifactId": artifact,
            "artifactId": artifact,
            "project.version": coords[2],
        }
        for _ in range(8):  # the scm block, or what fills it, is often several parents up
            g, a, v = coords
            if not v:
                break
            base = self._where(g, a)[0]
            pom = _get(f"{base}/{g.replace('.', '/')}/{a}/{v}/{a}-{v}.pom", True) or b""
            text = pom.decode("utf-8", "replace")
            for k, val in _pom_properties(text).items():
                props.setdefault(k, val)
            # Jenkins writes <scm child.scm.url.inherit.append.path="false">.
            scm = re.search(r"<scm\b[^>]*>(.*?)</scm>", text, re.S)
            if pending:  # a child's <scm> wins, once a parent defines its ${...}
                found = _scm_repository(_interpolate(pending, props))
                if found:
                    break
            if scm and not pending:
                filled = _interpolate(scm.group(1), props)
                found = _scm_repository(filled)
                if found:
                    break
                why = "unresolved ${...}" if "${" in filled else "not on GitHub"
                if "${" in filled:
                    pending = filled
            elif why == "no POM" and text:
                why = "no <scm>"
            parent = re.search(r"<parent>(.*?)</parent>", text, re.S)
            if not parent:
                break
            coords = tuple(
                _xml_tag(parent.group(1), t) for t in ("groupId", "artifactId", "version")
            )
        with self._lock:
            self._scm[package] = found
            self.why[package] = found or why
        return found

    def dist(self, package: str, version: str, commit: Any, paths: list[str]) -> Dist | None:
        artifact = package.partition(":")[2]
        url = f"{self._path(package)}/{version}/{artifact}-{version}-sources.jar"
        data = _get(url, True)
        if not data:
            return None
        try:
            archive = zipfile.ZipFile(io.BytesIO(data))
        except zipfile.BadZipFile:
            return None
        target = self.scratch / f"maven-{artifact}-{version}-{threading.get_ident()}"
        files = []
        for name in archive.namelist():
            if ".." in name or name.startswith("/") or not name.endswith(self.SUFFIXES):
                continue
            if not any(p == name or p.endswith("/" + name) for p in paths):
                continue
            out = target / name
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_bytes(archive.read(name))
            files.append(name)
        return Dist(package, version, target, files) if files else None


_NPM = LockSources()
_NPM_LOCK = threading.Lock()
_MAVEN: Maven | None = None


def _trim_npm(keep: int = 64) -> None:
    """Package documents run to tens of megabytes (every version's metadata): keep only
    the latest few, or a backfill over thousands of packages runs out of memory."""
    with _NPM_LOCK:
        meta = _NPM._meta
        while len(meta) > keep:
            meta.pop(next(iter(meta)))


def same_project(ecosystem: str, package: str, commit: Any) -> bool:
    """Whether the fix commit's repository is the one the package's tags come from.

    An advisory can link a fix in another repository (wasmvm's advisories link
    cosmwasm commits); that repository's tags are other versions of other code.
    """
    owner, repo, pkg = commit.owner.lower(), commit.repo.lower(), package.lower()
    if ecosystem == "Go":
        base = f"github.com/{owner}/{repo}"
        if pkg.startswith("github.com/"):
            return pkg == base or pkg.startswith(base + "/")
        parts = re.sub(r"/v\d+$", "", pkg).split("/")
        host_labels = parts[0].split(".")
        last = parts[-1]
        # Vanity paths: google.golang.org/grpc (grpc-go), go.temporal.io/server
        # (temporal), golang.org/x/net (net), k8s.io/client-go. Sub-modules of a
        # vanity path (cosmossdk.io/x/tx) have tag prefixes this cannot know.
        if len(parts) > 2 and not (parts[0] == "golang.org" and parts[1] == "x"):
            return False
        return repo in {last, f"{last}-go"} or (len(parts) == 2 and repo in host_labels)
    if ecosystem == "Packagist":
        vendor, _, name = pkg.partition("/")
        return (owner, repo) == (vendor, name) or repo == name or (owner == vendor == repo)
    if ecosystem == "npm":
        return _NPM.npm_repository(package) == f"{owner}/{repo}"
    if ecosystem == "Maven":
        if _MAVEN is None:
            return False
        if _MAVEN.scm(package) == f"{owner}/{repo}":
            return True
        # Apache POMs without <scm> (Tomcat, Camel, Kafka): org.apache.<project>[...]
        # names the apache/<project> repository.
        return (
            _MAVEN.why.get(package) == "no <scm>"
            and owner == "apache"
            and pkg.startswith("org.apache.")
            and repo in pkg.partition(":")[0].split(".")[2:]
        )
    if ecosystem == "NuGet":
        # Newtonsoft.Json is JamesNK/Newtonsoft.Json; Umbraco.Cms.Core is umbraco/Umbraco-CMS;
        # Microsoft.AspNetCore.Http is dotnet/aspnetcore. Compare letters and digits only.
        def flat(text: str) -> str:
            return re.sub(r"[^a-z0-9]", "", text)

        name, parts = flat(repo), [flat(p) for p in pkg.split(".")]
        joined = [flat("".join(pkg.split(".")[: i + 1])) for i in range(len(parts))]
        if name in joined or (parts[0] == "microsoft" and name in joined[1:3] + parts[1:3]):
            return True
        # SixLabors.ImageSharp is SixLabors/ImageSharp: the organization is the first part and
        # the repository a later one. Umbraco.Cms.Core is not umbraco/Umbraco.Forms.
        return flat(owner) == parts[0] and name in parts[1:]
    if ecosystem == "RubyGems":
        # A gem's own repository, or a monorepo whose tags version every gem in it
        # (rails/rails tags v7.1.3 for actionpack, activerecord and the rest).
        return repo in {pkg, pkg.replace("_", "-"), pkg.replace("-", "_")} or owner == repo
    return True


def study(entry: dict[str, Any], source: Any, sources: Sources) -> dict[str, Any]:
    commits = entry["commits"]
    row: dict[str, Any] = dict(id=entry["id"], package=entry["package"])
    eco = getattr(source, "ecosystem", "crates.io")
    if not same_project(eco, entry["package"], commits[0]):
        row["result"] = "fix in another repository"
        if _MAVEN is not None:
            row["pom"] = _MAVEN.why.get(entry["package"], "")
            row["fix_repository"] = f"{commits[0].owner}/{commits[0].repo}".lower()
        return row
    released = source.released(entry["package"], commits[0])
    pre = [
        v
        for v in released
        if vkey(v) is not None
        and not covered(entry["affected"], v)
        and any(
            (kind == "fixed" and vkey(v) >= b) or (kind == "last_affected" and vkey(v) > b)  # type: ignore[operator]
            for kind, b in bounds(entry["affected"])
        )
    ]
    if isinstance(source, GitTags) and pre:
        later_all = sorted((v for v in released if vkey(v)), key=vkey)  # type: ignore[arg-type]
        released = source.day(entry["package"], commits[0], sorted(set(pre) | set(later_all[-1:])))
    # Pre-releases are left out, as depquiet's --range-check leaves them out: ranges seldom
    # list them, and the npm backfill found mostly alphas and release candidates.
    cands = [
        v
        for v in candidates(entry["affected"], released, entry["published"])
        if is_regular(_MAVEN_RELEASE.sub("", v.split("+")[0]))
    ]
    row["candidates"] = cands
    if not cands:
        row["result"] = "no candidates"
        return row
    scratch = getattr(source, "scratch", Path("."))
    commits = [c for c in commits if not is_merge(c, scratch)]
    diffs = [(c, _code_only(d)) for c in commits if (d := sources.diff(c))]
    diffs = [(c, d) for c, d in diffs if _paths(d)]
    if not diffs:
        row["result"] = "no diff"
        return row
    paths = sorted({p for _, d in diffs for p in _paths(d)})

    def dist(version: str) -> Dist | None:
        if isinstance(source, GitTags) or getattr(source, "needs_paths", False):
            return source.dist(entry["package"], version, commits[0], paths)
        return source.dist(entry["package"], version, commits[0])

    every = sorted((v for v in released if vkey(v)), key=vkey)  # type: ignore[arg-type]
    later = [v for v in every if vkey(v) > vkey(cands[-1])]  # type: ignore[operator]
    if isinstance(source, GitTags) and later:
        source.day(entry["package"], commits[0], list(dict.fromkeys([later[-1], *later[:3]])))
    control = None
    for version in dict.fromkeys([*later[-1:], *later[:3]]):
        d = dist(version)
        ok = bool(d) and any((r := _cmp(df, d)) and _fixed(r) for _, df in diffs)  # type: ignore[arg-type]
        _drop(d)
        if ok:
            control = version
            break
    row["control"] = control
    picks = list(dict.fromkeys([cands[0], cands[len(cands) // 2], cands[-1]]))
    checks = []
    for version in picks:
        d = dist(version)
        if d is None:
            checks.append(dict(version=version, result="unreadable"))
            continue
        results = [(c, r) for c, df in diffs if (r := _cmp(df, d))]
        _drop(d)
        if not results:
            checks.append(dict(version=version, result="nothing compares"))
        elif any(has_fix(r[2]) for _, r in results):
            checks.append(dict(version=version, result="has the fix"))
        elif hit := next(((c, r) for c, r in results if still_has(r[1], r[2])), None):
            c, (files, removed, added) = hit
            checks.append(
                dict(
                    version=version,
                    result="lacks the fix",
                    commit=c.url,
                    files=files,
                    removed=removed,
                    added=added,
                )
            )
        else:
            checks.append(dict(version=version, result="unclear"))
    row["checks"] = checks
    lacking = [c for c in checks if c["result"] == "lacks the fix"]
    if lacking and control:
        row["result"] = "confirmed"
    elif lacking:
        row["result"] = "lacks the fix, no control"
    else:
        row["result"] = "clean" if any(c["result"] == "has the fix" for c in checks) else "unclear"
    return row


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--adb", type=Path, required=True)
    parser.add_argument("--ecosystem", choices=ECOSYSTEMS, required=True)
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument(
        "--since", default="", help="only advisories published on or after this day"
    )
    parser.add_argument("--days", type=int, help="only advisories of the last N days")
    parser.add_argument("--report", type=Path, help="Markdown list of findings to check")
    parser.add_argument("--threads", type=int, default=4)
    parser.add_argument(
        "--retry",
        action="append",
        default=[],
        metavar="RESULT",
        help="study again the entries a resumed run recorded with this result",
    )
    args = parser.parse_args()
    if args.days:
        args.since = (datetime.now(UTC) - timedelta(days=args.days)).strftime("%Y-%m-%d")
    args.work.mkdir(parents=True, exist_ok=True)
    entries = [e for e in entries_of(args.adb, args.ecosystem) if e["published"] >= args.since]
    global _MAVEN
    source: Any = (
        Crates(args.work)
        if args.ecosystem == "crates.io"
        else Npm(args.work)
        if args.ecosystem == "npm"
        else (_MAVEN := Maven(args.work))
        if args.ecosystem == "Maven"
        else GitTags(args.work, args.ecosystem)
    )
    sources = Sources(cache_dir=args.work / "diffs")
    done_file = args.out.with_suffix(".partial.jsonl")
    done = {}
    if done_file.exists():
        for line in done_file.read_text().splitlines():
            r = json.loads(line)
            if r.get("result") not in args.retry:
                done[(r["id"], r["package"])] = r
    todo = [e for e in entries if (e["id"], e["package"]) not in done]
    print(f"{len(entries)} entries, {len(todo)} to do", flush=True)
    lock = threading.Lock()
    started = time.monotonic()

    def one(entry: dict[str, Any]) -> None:
        try:
            row = study(entry, source, sources)
        except Exception as error:  # one bad entry must not stop the study
            row = dict(id=entry["id"], package=entry["package"], result=f"error: {error}"[:200])
        with lock:
            done[(row["id"], row["package"])] = row
            with done_file.open("a") as f:
                f.write(json.dumps(row) + "\n")
            if len(done) % 50 == 0:
                print(f"{len(done)}/{len(entries)} ({time.monotonic() - started:.0f}s)", flush=True)

    with ThreadPoolExecutor(args.threads) as pool:
        list(pool.map(one, todo))
    keys = {(e["id"], e["package"]) for e in entries}
    rows = [r for k, r in done.items() if k in keys]
    counts: dict[str, int] = {}
    for r in rows:
        key = r["result"].split(":")[0]
        counts[key] = counts.get(key, 0) + 1
    args.out.write_text(json.dumps(dict(counts=counts, rows=rows), indent=1))
    print(json.dumps(counts, indent=1))
    skipped = [r for r in rows if "pom" in r]
    if skipped:
        print(why_skipped(skipped))
    if args.report:
        args.report.write_text(report(args.ecosystem, entries, rows), encoding="utf-8")
    return 0


def why_skipped(rows: list[dict[str, Any]]) -> str:
    """What the POM named for entries whose fix is in another repository: the
    categories, then the most common repository pairs."""
    kinds: dict[str, int] = {}
    pairs: dict[tuple[str, str], int] = {}
    for r in rows:
        pom = r["pom"] or "unknown"
        kind = pom if " " in pom or pom == "unknown" else "another GitHub repository"
        kinds[kind] = kinds.get(kind, 0) + 1
        key = (pom, r["fix_repository"])
        pairs[key] = pairs.get(key, 0) + 1
    lines = ["Fix in another repository, by what the POM names:"]
    lines += [f"  {n:5} {k}" for k, n in sorted(kinds.items(), key=lambda x: -x[1])]
    lines.append("Most common (POM, fix commit) pairs:")
    top = sorted(pairs.items(), key=lambda x: -x[1])[:40]
    lines += [f"  {n:5} {pom or 'unknown'} -> {fix}" for (pom, fix), n in top]
    return "\n".join(lines)


def report(ecosystem: str, entries: list[dict[str, Any]], rows: list[dict[str, Any]]) -> str:
    """Findings on regular releases, for checking by hand: prereleases are left out."""
    info = {(e["id"], e["package"]): e for e in entries}
    lines = [f"## {ecosystem}: {len(entries)} advisory entries with a fix commit", ""]
    found = []
    for r in rows:
        if r["result"] != "confirmed":
            continue
        lacking = [
            c
            for c in r.get("checks", [])
            if c["result"] == "lacks the fix" and (k := vkey(c["version"])) and k[1] == 1
        ]
        if lacking:
            found.append((info[(r["id"], r["package"])], r, lacking))
    if not found:
        return "\n".join([*lines, "No findings."]) + "\n"
    lines += [
        "| Advisory | Package | Severity | Lacks the fix (removed, added lines found) "
        "| A later release with the fix | Fix commit |",
        "|:--|:--|:--|:--|:--|:--|",
    ]
    for e, r, lacking in found:
        checks = ", ".join(
            f"{c['version']} ({c['removed'][0]}/{c['removed'][1]}, {c['added'][0]}/{c['added'][1]})"
            for c in lacking
        )
        lines.append(
            f"| [{e['id']}](https://github.com/advisories/{e['id']}) | {e['package']} "
            f"| {e.get('severity') or ''} | {checks} | {r.get('control')} "
            f"| {lacking[0]['commit']} |"
        )
    lines += [
        "",
        "Check each by hand (the vendor's text, branches, where the code moved) "
        "before proposing a correction.",
        "",
    ]
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    sys.exit(main())
