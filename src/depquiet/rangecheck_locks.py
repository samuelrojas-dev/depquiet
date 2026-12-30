"""The range check for Rust, Go, PHP, Ruby and npm projects: Cargo.lock, go.mod,
composer.lock, Gemfile.lock and package-lock.json.

Same question as ``rangecheck`` asks of a Python environment: does a locked release
that an advisory's range leaves out still have the code its fix commit removes?
Found on GitHub's reviewed advisories (December 4, 2026), among others:

- kyverno GHSA-f9g8-6ppc-pqq4 says fixed in 1.17.0; the fix (April 9) shipped in
  1.17.2, and the report itself was tested on 1.17.1;
- nornicdb GHSA-2hp7-65r3-wv54 says fixed in ``1.0.42-hotfix``, a pre-release that
  semver orders before 1.0.42, so 1.0.42, which lacks the fix, counts as patched;
- wasmtime GHSA-243v-98vx-264h names 41.0.4 as patched in its text, but no range
  covers 41.0.0 to 41.0.3.

What is read as the locked release, since nothing is installed:

- Rust: the published ``.crate`` from crates.io, placed at its folder in the
  repository by ``.cargo_vcs_info.json`` (a workspace has many ``src/lib.rs``);
- Go: the file at the release's tag on GitHub (a module version is its tag);
- PHP: the file at the commit Packagist records for the release;
- Ruby: the file at the release's tag on GitHub (``v1.2.3``, else ``1.2.3``); a gem is
  built from the files at its tag.

Stricter than the Python check, because these ecosystems showed more ways for a
linked commit to mislead (benchmarks/range_check/README.md, "Rejected by hand"):
a fix commit in another repository than the package's is skipped, so is a merge
commit (its diff is the whole merged branch), and a report needs a control: the
newest release has the fix.
"""

from __future__ import annotations

import io
import json
import re
import subprocess
import tarfile
import tempfile
import tomllib
import urllib.error
import urllib.request
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from depquiet.fixevidence import Commit, Dist, fix_commits
from depquiet.gitenv import git_env
from depquiet.mavenversion import MavenVersion
from depquiet.rangecheck import Missed, Sources, compare, ghsa_alias_rule, has_fix, still_has

ECOSYSTEMS = {
    "Cargo.lock": "crates.io",
    "go.mod": "Go",
    "composer.lock": "Packagist",
    "Gemfile.lock": "RubyGems",
    "package-lock.json": "npm",
}

MAX_ARCHIVE = 80 * 1024 * 1024

GetJson = Callable[[str], Any]
GetBytes = Callable[[str], bytes | None]
IsMerge = Callable[[Commit], bool | None]

_SEMVER = re.compile(r"^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:\.(\d+))?(?:[-.]?([0-9A-Za-z.-]+))?$")

_PSEUDO = re.compile(r"[-.]\d{14}-[0-9a-f]{12}$")

# ------------------------------------------------------------------- versions


def vkey(version: str) -> tuple[Any, ...] | None:
    """A semver-like sort key (``v1.2.3``, ``1.2.3-rc.1``); None for Go pseudo-versions
    and what does not parse. A pre-release sorts before its release, as semver says."""
    if _PSEUDO.search(version.strip()):
        return None
    return _semver_key(version)


def go_key(version: str) -> tuple[Any, ...] | None:
    """Go's order: ``vkey`` plus pseudo-versions, with ``+incompatible`` ignored.

    ``v1.9.2-0.20240724181030-49c756d77483`` is a commit after v1.9.1, so it sorts before
    v1.9.2 and after every ``v0.0.0-`` pseudo-version, whatever their dates.
    """
    if version.strip() in ("", "0"):
        return ((0, 0, 0, 0), -1, ())  # OSV's "from the start", before v0.0.0-DATE-COMMIT
    return semver_key(version)


_STRICT = re.compile(r"v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?")


def semver_key(version: str) -> tuple[Any, ...] | None:
    """Semver's own order, as npm, Cargo and Go have it: ``rc10`` sorts before ``rc9``,
    ``2.2.7-patch.1`` before ``2.2.7``, and build metadata is ignored. What is not strictly
    semver (``2.0``) falls back to ``vkey``'s looser reading."""
    match = _STRICT.fullmatch(version.strip())
    if not match:
        return _semver_key(version.strip().partition("+")[0])
    nums = (*(int(x) for x in match.group(1, 2, 3)), 0)
    if not match.group(4):
        return (nums, 1, ())
    parts = ((0, int(p), 0) if p.isdigit() else (1, p, 0) for p in match.group(4).split("."))
    return (nums, 0, tuple(parts))


def gem_key(version: str) -> tuple[Any, ...]:
    """``Gem::Version``'s order: ``7.0.0-rc3`` is ``7.0.0.pre.rc3``, letters sort before
    numbers, and a missing part counts as zero."""
    out: list[tuple[int, int, str]] = []
    for part in re.findall(r"\d+|[A-Za-z]+", version.replace("-", ".pre.")):
        if not part.isdigit():
            while out and out[-1] == (1, 0, ""):
                out.pop()  # "7.0.0.pre" is "7.pre"
        out.append((1, int(part), "") if part.isdigit() else (0, 0, part))
    while out and out[-1] == (1, 0, ""):
        out.pop()
    return (*out, (1, 0, ""))


def _semver_key(version: str) -> tuple[Any, ...] | None:
    if version in ("", "0"):
        return ((0, 0, 0, 0), 1, ())
    match = _SEMVER.match(version.strip())
    if not match:
        return None
    nums = tuple(int(x or 0) for x in match.group(1, 2, 3, 4))
    pre = match.group(5)
    # Maven: "3.0.0.Final", "1.0.GA" and "2.0.RELEASE" are the release itself.
    if not pre or pre.lower() in ("final", "ga", "release"):
        return (nums, 1, ())
    # Letters first, then the number after them: "rc3" sorts after "beta4", as semver's
    # string order has it, and "M19" after "M2", which semver's would not.
    parts = tuple(
        (0, int(p), 0)
        if p.isdigit()
        else (1, m.group(1).lower(), int(m.group(2)))
        if (m := re.fullmatch(r"([A-Za-z]+)(\d+)", p))
        else (1, p.lower(), 0)
        for p in pre.split(".")
    )
    # Composer's "p1"/"patch" suffixes come after the release; anything else before it.
    after = re.match(r"(post|patch|pl|p\d)", pre.lower()) is not None
    return (nums, 2 if after else 0, parts)


_PEP440 = re.compile(
    r"v?(?:(?P<epoch>\d+)!)?(?P<release>\d+(?:\.\d+)*)"
    r"(?:[-_.]?(?P<pre_l>a|b|c|rc|alpha|beta|pre|preview)[-_.]?(?P<pre_n>\d+)?)?"
    r"(?:-(?P<post_n1>\d+)|[-_.]?(?P<post_l>post|rev|r)[-_.]?(?P<post_n2>\d+)?)?"
    r"(?:[-_.]?(?P<dev_l>dev)[-_.]?(?P<dev_n>\d+)?)?"
    r"(?:\+[a-z0-9]+(?:[-_.][a-z0-9]+)*)?",
    re.IGNORECASE,
)
_PRE_RANK = {"a": 0, "alpha": 0, "b": 1, "beta": 1, "c": 2, "rc": 2, "pre": 2, "preview": 2}


def pep440_key(version: str) -> tuple[Any, ...] | None:
    """PEP 440's order, as pip compares PyPI versions; None for what does not parse.

    ``2.0.0-beta.23`` and ``2.0.0b23`` are one version, ``1.0`` equals ``1.0.0``,
    ``1.0.dev5`` sorts before ``1.0a1``, and a post-release after its release. A local
    label (``+cpu``) is ignored. ``vkey``'s semver order gets the first and third wrong.
    """
    version = version.strip()
    if version in ("", "0"):
        return (-1,)
    m = _PEP440.fullmatch(version)
    if not m:
        return None
    nums = [int(x) for x in m["release"].split(".")]
    while len(nums) > 1 and nums[-1] == 0:
        nums.pop()
    has_post = m["post_n1"] is not None or m["post_l"] is not None
    post = int(m["post_n1"] or m["post_n2"] or 0) if has_post else -1
    if m["pre_l"]:
        pre: tuple[int, int] = (_PRE_RANK[m["pre_l"].lower()], int(m["pre_n"] or 0))
    elif m["dev_l"] and not has_post:
        pre = (-1, 0)  # a dev release of the release itself comes before its alphas
    else:
        pre = (3, 0)
    dev = (0, int(m["dev_n"] or 0)) if m["dev_l"] else (1, 0)
    return (int(m["epoch"] or 0), tuple(nums), pre, post, dev)


def version_key(version: str, ecosystem: str = "") -> tuple[Any, ...] | None:
    """The sort key for ``version`` in ``ecosystem``, in the order its own tools use;
    ``vkey`` where no ecosystem is given. ``0`` is OSV's "from the start", before every
    version."""
    if ecosystem == "PyPI":
        return pep440_key(version)
    if ecosystem == "Go":
        return go_key(version)
    if ecosystem and version.strip() in ("", "0"):
        return ()
    if ecosystem == "Maven":
        return (MavenVersion(version),)
    if ecosystem == "RubyGems":
        return gem_key(version)
    if ecosystem in ("crates.io", "npm"):
        return semver_key(version)
    return vkey(version)


def is_regular(version: str) -> bool:
    key = vkey(version)
    return key is not None and key[1] == 1


def _past_limits(rng: dict[str, Any], key: tuple[Any, ...], ecosystem: str) -> bool:
    """Whether a version is at or above every ``limit`` of a range, as OSV evaluates it.

    ``limit: 4.0.0`` ends a range without saying that 4.0.0 is a fix. No limit, ``*`` or one
    that cannot be read leaves nothing out.
    """
    limits = [str(e["limit"]) for e in rng.get("events", []) if "limit" in e]
    keys = [None if limit == "*" else version_key(limit, ecosystem) for limit in limits]
    return bool(keys) and all(k is not None and key >= k for k in keys)


def covered(affected: list[dict[str, Any]], version: str) -> bool:
    for entry in affected:
        eco = (entry.get("package") or {}).get("ecosystem", "")
        key = version_key(version, eco)
        if key is None:
            return True  # unknown: never reported
        if version in (entry.get("versions") or []):
            return True
        for rng in entry.get("ranges", []):
            if rng.get("type") == "GIT" or _past_limits(rng, key, eco):
                continue  # a commit is no version: "9f86d08" is not release 9
            low = None
            for event in rng.get("events", []):
                if "introduced" in event:
                    low = version_key(event["introduced"], eco)
                elif low is not None and "fixed" in event:
                    high = version_key(event["fixed"], eco)
                    if high and low <= key < high:
                        return True
                    low = None
                elif low is not None and "last_affected" in event:
                    high = version_key(event["last_affected"], eco)
                    if high and low <= key <= high:
                        return True
                    low = None
            if low is not None and low <= key:
                return True
    return False


def _bounds(affected: list[dict[str, Any]], kind: str) -> list[str]:
    return [
        event[kind]
        for entry in affected
        for rng in entry.get("ranges", [])
        for event in rng.get("events", [])
        if kind in event and vkey(event[kind])
    ]


def range_text(
    affected: list[dict[str, Any]], version: str, released: str | None, published: str
) -> str | None:
    """Why the range leaves ``version`` out in a way worth checking, or None.

    Either a range ends below it with ``last_affected`` (no patched release named),
    or the advisory names a patched release at or below it while the release came
    out before the advisory was published.
    """
    key = vkey(version)
    if key is None or covered(affected, version):
        return None
    last = [b for b in _bounds(affected, "last_affected") if vkey(b) < key]  # type: ignore[operator]
    if last:
        return f"affected up to {max(last, key=vkey)}, no patched release named"  # type: ignore[arg-type]
    fixed = [b for b in _bounds(affected, "fixed") if vkey(b) <= key]  # type: ignore[operator]
    if fixed and released and len(published) >= 10 and released < published:
        return (
            f"the advisory names {', '.join(sorted(set(fixed), key=vkey))} as patched; "  # type: ignore[arg-type]
            f"{version} came out on {released}, before the advisory was published on {published}"
        )
    return None


# ------------------------------------------------------------------- lockfiles


def locked(project: Path) -> list[tuple[str, str, str]]:
    """(ecosystem, name, version) for each registry package the project's lockfiles pin."""
    out: list[tuple[str, str, str]] = []
    cargo = project / "Cargo.lock"
    if cargo.is_file():
        try:
            data = tomllib.loads(cargo.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            data = {}
        for pkg in data.get("package", []):
            if str(pkg.get("source", "")).startswith(("registry+", "sparse+")):
                out.append(("crates.io", str(pkg.get("name")), str(pkg.get("version"))))
    composer = project / "composer.lock"
    if composer.is_file():
        try:
            data = json.loads(composer.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            data = {}
        for pkg in [*data.get("packages", []), *data.get("packages-dev", [])]:
            version = str(pkg.get("version", "")).removeprefix("v")
            if pkg.get("name") and vkey(version):
                out.append(("Packagist", str(pkg["name"]), version))
    gomod = project / "go.mod"
    if gomod.is_file():
        try:
            text = gomod.read_text(encoding="utf-8")
        except OSError:
            text = ""
        block = False
        for raw in text.splitlines():
            line = raw.split("//")[0].strip()
            if line.startswith("require ("):
                block = True
                continue
            if block and line == ")":
                block = False
                continue
            if line.startswith("require "):
                line = line[len("require ") :].strip()
            elif not block:
                continue
            parts = line.split()
            if len(parts) >= 2 and vkey(parts[1]):
                out.append(("Go", parts[0], parts[1].removeprefix("v")))
    out += gemfile_lock(project / "Gemfile.lock")
    out += package_lock(project / "package-lock.json")
    return sorted(set(out))


def package_lock(path: Path) -> list[tuple[str, str, str]]:
    """Registry packages a package-lock.json (lockfile v2 or v3) pins, nested copies too.
    Links (workspaces) and packages not from the npm registry are left out."""
    if not path.is_file():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    out: list[tuple[str, str, str]] = []
    for key, entry in (data.get("packages") or {}).items():
        if "node_modules/" not in key or not isinstance(entry, dict) or entry.get("link"):
            continue
        resolved = str(entry.get("resolved") or "")
        if resolved and not resolved.startswith("https://registry.npmjs.org/"):
            continue
        name = str(entry.get("name") or key.rsplit("node_modules/", 1)[1])
        version = str(entry.get("version") or "")
        if name and vkey(version):
            out.append(("npm", name, version))
    return out


def gemfile_lock(path: Path) -> list[tuple[str, str, str]]:
    """The gems a Gemfile.lock takes from a gem server (its GEM sections, not GIT or
    PATH), without the platform suffix: ``nokogiri (1.16.2-x86_64-linux)`` is 1.16.2."""
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return []
    out: list[tuple[str, str, str]] = []
    section = ""
    for line in text.splitlines():
        if line and not line.startswith(" "):
            section = line.strip()
            continue
        if section != "GEM":
            continue
        match = re.match(r"^ {4}([A-Za-z0-9_.-]+) \(([^)\s]+)\)$", line)
        if match:
            out.append(("RubyGems", match[1], gem_version(match[2])))
    return out


def gem_version(raw: str) -> str:
    """A Gemfile.lock version without its platform: RubyGems marks pre-releases with
    a dot (``1.0.0.rc1``), so a dash starts the platform (``-x86_64-linux``, ``-java``)."""
    return raw.split("-", 1)[0]


# ------------------------------------------------------------------- sources


def _get_json(url: str) -> Any:
    request = urllib.request.Request(url, headers={"User-Agent": "depquiet"})
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return json.load(response)
    except (urllib.error.URLError, OSError, ValueError, TimeoutError):
        return None


def _get_bytes(url: str) -> bytes | None:
    request = urllib.request.Request(url, headers={"User-Agent": "depquiet"})
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            data: bytes = response.read(MAX_ARCHIVE + 1)
    except (urllib.error.URLError, OSError, ValueError, TimeoutError):
        return None
    # A cut-off archive would read as truncated, so a larger one is not read at all.
    return data if len(data) <= MAX_ARCHIVE else None


def _is_merge(commit: Commit) -> bool | None:
    """Whether a commit has more than one parent; None when neither GitHub's API nor
    git could say (the commit is then not compared)."""
    if not re.fullmatch(r"[0-9a-f]{40}", commit.sha):
        return None
    data = _get_json(
        f"https://api.github.com/repos/{commit.owner}/{commit.repo}/commits/{commit.sha}"
    )
    if isinstance(data, dict) and isinstance(data.get("parents"), list):
        return len(data["parents"]) > 1
    # The API allows 60 unauthenticated requests an hour; git has no such limit.
    with tempfile.TemporaryDirectory(prefix="depquiet-parents-") as tmp:

        def git(*args: str) -> subprocess.CompletedProcess[str]:
            return subprocess.run(
                ["git", "-C", tmp, *args],
                capture_output=True,
                text=True,
                timeout=120,
                env=git_env(),
                check=False,
            )

        try:
            git("init", "-q", "--bare")
            url = f"https://github.com/{commit.owner}/{commit.repo}"
            git("fetch", "-q", "--depth=1", "--filter=tree:0", url, commit.sha)
            body = git("cat-file", "-p", commit.sha)
        except (OSError, subprocess.SubprocessError):
            return None
        if body.returncode:
            return None
        return sum(1 for line in body.stdout.splitlines() if line.startswith("parent ")) > 1


def _go_escape(module: str) -> str:
    return re.sub(r"[A-Z]", lambda m: "!" + m.group(0).lower(), module)


def _unminify(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Packagist's p2 metadata lists each release as changes to the previous one."""
    out: list[dict[str, Any]] = []
    current: dict[str, Any] = {}
    for entry in entries:
        current = {**current, **entry}
        current = {k: v for k, v in current.items() if v != "__unset"}
        out.append(dict(current))
    return out


class LockSources:
    """Registry metadata and release files; every fetcher can be replaced in tests."""

    def __init__(
        self,
        sources: Sources | None = None,
        *,
        get_json: GetJson = _get_json,
        get_bytes: GetBytes = _get_bytes,
        is_merge: IsMerge = _is_merge,
    ) -> None:
        self.sources = sources or Sources()
        self.get_json = get_json
        self.get_bytes = get_bytes
        self.is_merge = is_merge
        self._meta: dict[tuple[str, str], Any] = {}

    def advisories(self, ecosystem: str, name: str) -> list[dict[str, Any]]:
        records: list[dict[str, Any]] = []
        token = None
        for _ in range(20):
            body: dict[str, Any] = {"package": {"name": name, "ecosystem": ecosystem}}
            if token:
                body["page_token"] = token
            answer = self.sources.post("https://api.osv.dev/v1/query", body)
            if not isinstance(answer, dict):
                break
            records += [v for v in answer.get("vulns", []) if isinstance(v, dict)]
            token = answer.get("next_page_token")
            if not token:
                break
        return records

    def _gems(self, name: str) -> list[dict[str, Any]]:
        key = ("RubyGems", name)
        if key not in self._meta:
            data = self.get_json(f"https://rubygems.org/api/v1/versions/{name}.json")
            self._meta[key] = [v for v in data or [] if isinstance(v, dict)]
        return self._meta[key]  # type: ignore[no-any-return]

    def _packagist(self, name: str) -> list[dict[str, Any]]:
        key = ("Packagist", name)
        if key not in self._meta:
            data = self.get_json(f"https://repo.packagist.org/p2/{name}.json") or {}
            entries = (data.get("packages") or {}).get(name) or []
            self._meta[key] = _unminify([e for e in entries if isinstance(e, dict)])
        return self._meta[key]  # type: ignore[no-any-return]

    def _npm(self, name: str) -> dict[str, Any]:
        """The package document from the npm registry (versions, times, dist-tags)."""
        key = ("npm", name)
        doc = self._meta.get(key)
        if doc is None:
            data = self.get_json(f"https://registry.npmjs.org/{name.replace('/', '%2f')}")
            doc = self._meta[key] = data if isinstance(data, dict) else {}
        return doc

    def npm_repository(self, name: str) -> str:
        """``owner/repo`` of the package's GitHub repository, lowercased; empty if none."""
        repo = self._npm(name).get("repository")
        url = str(repo.get("url", "") if isinstance(repo, dict) else repo or "")
        match = re.search(r"github\.com[/:]([^/]+)/([^/#?]+?)(?:\.git)?(?:[#?/].*)?$", url)
        return f"{match.group(1)}/{match.group(2)}".lower() if match else ""

    def released(self, ecosystem: str, name: str, version: str) -> str | None:
        """The release day (YYYY-MM-DD) from the registry, or None."""
        if ecosystem == "npm":
            day = str((self._npm(name).get("time") or {}).get(version) or "")[:10]
            return day if len(day) == 10 else None
        if ecosystem == "crates.io":
            data = self.get_json(f"https://crates.io/api/v1/crates/{name}/{version}") or {}
            day = str((data.get("version") or {}).get("created_at") or "")[:10]
        elif ecosystem == "Go":
            data = self.get_json(f"https://proxy.golang.org/{_go_escape(name)}/@v/v{version}.info")
            day = str((data or {}).get("Time") or "")[:10]
        elif ecosystem == "RubyGems":
            day = next(
                (
                    str(v.get("created_at", ""))[:10]
                    for v in self._gems(name)
                    if v.get("number") == version
                ),
                "",
            )
        else:
            day = next(
                (
                    str(e.get("time", ""))[:10]
                    for e in self._packagist(name)
                    if str(e.get("version", "")).removeprefix("v") == version
                ),
                "",
            )
        return day if len(day) == 10 else None

    def newest(self, ecosystem: str, name: str) -> str | None:
        """The newest regular release, for the control."""
        if ecosystem == "npm":
            latest = str((self._npm(name).get("dist-tags") or {}).get("latest") or "")
            return latest if is_regular(latest) else None
        if ecosystem == "crates.io":
            data = self.get_json(f"https://crates.io/api/v1/crates/{name}") or {}
            return (data.get("crate") or {}).get("max_stable_version")
        if ecosystem == "Go":
            data = self.get_json(f"https://proxy.golang.org/{_go_escape(name)}/@latest") or {}
            version = str(data.get("Version") or "").removeprefix("v")
            return version if is_regular(version) else None
        if ecosystem == "RubyGems":
            gems = [str(v.get("number", "")) for v in self._gems(name) if not v.get("prerelease")]
            regular = [v for v in gems if is_regular(v)]
            return max(regular, key=vkey) if regular else None  # type: ignore[arg-type]
        versions = [str(e.get("version", "")).removeprefix("v") for e in self._packagist(name)]
        regular = [v for v in versions if is_regular(v)]
        return max(regular, key=vkey) if regular else None  # type: ignore[arg-type]

    def releases(self, ecosystem: str, name: str) -> list[str]:
        """Every regular release, oldest first (yanked crates left out); empty when the
        registry does not answer."""
        if ecosystem == "crates.io":
            data = self.get_json(f"https://crates.io/api/v1/crates/{name}") or {}
            versions = [
                str(v.get("num", ""))
                for v in data.get("versions") or []
                if isinstance(v, dict) and not v.get("yanked")
            ]
        elif ecosystem == "Go":
            raw = self.get_bytes(f"https://proxy.golang.org/{_go_escape(name)}/@v/list") or b""
            versions = [v.strip().removeprefix("v") for v in raw.decode(errors="replace").split()]
        elif ecosystem == "RubyGems":
            versions = [
                str(v.get("number", "")) for v in self._gems(name) if not v.get("prerelease")
            ]
        elif ecosystem == "npm":
            versions = [
                v
                for v, meta in (self._npm(name).get("versions") or {}).items()
                if isinstance(meta, dict) and not meta.get("deprecated")
            ]
        else:
            versions = [str(e.get("version", "")).removeprefix("v") for e in self._packagist(name)]
        return sorted({v for v in versions if is_regular(v)}, key=vkey)  # type: ignore[arg-type]

    def dist(
        self,
        ecosystem: str,
        name: str,
        version: str,
        commit: Commit,
        paths: list[str],
        scratch: Path,
    ) -> Dist | None:
        target = scratch / re.sub(r"[^A-Za-z0-9_.-]", "_", f"{ecosystem}-{name}-{version}")
        files: list[str] = []
        if ecosystem == "npm":
            meta = (self._npm(name).get("versions") or {}).get(version) or {}
            tarball = str((meta.get("dist") or {}).get("tarball") or "")
            repo = meta.get("repository")
            # A package in a monorepo says where it lives: "directory": "packages/qs".
            prefix = str(repo.get("directory") or "").strip("/") if isinstance(repo, dict) else ""
            data = self.get_bytes(tarball) if tarball.startswith("https://") else None
            if not data:
                return None
            try:
                with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
                    for m in archive.getmembers():
                        if not m.isfile() or "/" not in m.name:
                            continue
                        rel = m.name.split("/", 1)[1]
                        path = f"{prefix}/{rel}" if prefix else rel
                        if ".." in rel or path not in paths:
                            continue
                        out = target / path
                        out.parent.mkdir(parents=True, exist_ok=True)
                        out.write_bytes(archive.extractfile(m).read())  # type: ignore[union-attr]
                        files.append(path)
            except (tarfile.TarError, OSError, ValueError, EOFError):
                return None
        elif ecosystem == "crates.io":
            data = self.get_bytes(f"https://static.crates.io/crates/{name}/{name}-{version}.crate")
            if not data:
                return None
            try:
                with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
                    members = [m for m in archive.getmembers() if m.isfile()]
                    prefix = None
                    for m in members:
                        if m.name.endswith("/.cargo_vcs_info.json"):
                            info = json.loads(archive.extractfile(m).read() or b"{}")  # type: ignore[union-attr]
                            prefix = str(info.get("path_in_vcs") or "").strip("/")
                    if prefix is None:
                        return None  # no record of the crate's folder in the repository
                    for m in members:
                        rel = m.name.split("/", 1)[1] if "/" in m.name else m.name
                        path = f"{prefix}/{rel}" if prefix else rel
                        if ".." in rel or path not in paths:
                            continue
                        out = target / path
                        out.parent.mkdir(parents=True, exist_ok=True)
                        out.write_bytes(archive.extractfile(m).read())  # type: ignore[union-attr]
                        files.append(path)
            except (tarfile.TarError, OSError, ValueError, EOFError):
                return None
        else:
            refs = (
                [f"v{version}", version]
                if ecosystem == "RubyGems"
                else [r for r in [self._ref(ecosystem, name, version, commit)] if r]
            )
            for ref in refs:
                for path in paths:
                    data = self.get_bytes(
                        f"https://raw.githubusercontent.com/{commit.owner}/{commit.repo}/{ref}/{path}"
                    )
                    if data is None:
                        continue
                    out = target / path
                    out.parent.mkdir(parents=True, exist_ok=True)
                    out.write_bytes(data)
                    files.append(path)
                if files:
                    break
        return Dist(name, version, target, files) if files else None

    def _ref(self, ecosystem: str, name: str, version: str, commit: Commit) -> str | None:
        if ecosystem == "Go":
            base = f"github.com/{commit.owner}/{commit.repo}".lower()
            sub = (
                name.lower().removeprefix(base).strip("/") if name.lower().startswith(base) else ""
            )
            sub = re.sub(r"(^|/)v\d+$", "", sub)
            return f"{sub}/v{version}" if sub else f"v{version}"
        for entry in self._packagist(name):
            if str(entry.get("version", "")).removeprefix("v") == version:
                ref = (entry.get("source") or {}).get("reference")
                return str(ref) if ref else None
        return None


def same_project(ecosystem: str, package: str, commit: Commit) -> bool:
    """Whether the fix commit's repository is the one the package's releases come from."""
    owner, repo, pkg = commit.owner.lower(), commit.repo.lower(), package.lower()
    if ecosystem == "Go":
        base = f"github.com/{owner}/{repo}"
        if pkg.startswith("github.com/"):
            return pkg == base or pkg.startswith(base + "/")
        parts = re.sub(r"/v\d+$", "", pkg).split("/")
        if len(parts) > 2 and not (parts[0] == "golang.org" and parts[1] == "x"):
            return False
        return repo in {parts[-1], f"{parts[-1]}-go"} or (
            len(parts) == 2 and repo in parts[0].split(".")
        )
    if ecosystem == "Packagist":
        vendor, _, name = pkg.partition("/")
        return (owner, repo) == (vendor, name) or repo == name or owner == vendor == repo
    if ecosystem == "RubyGems":
        # The gem's own repository, or a monorepo whose tags version every gem in it
        # (rails/rails tags v7.1.3 for actionpack, activerecord and the rest).
        return repo in {pkg, pkg.replace("_", "-"), pkg.replace("-", "_")} or owner == repo
    return True  # crates are placed by path_in_vcs, which settles it


# ------------------------------------------------------------------- checking


def _severity(record: dict[str, Any]) -> str:
    specific = record.get("database_specific") or {}
    value = specific.get("severity") if isinstance(specific, dict) else None
    return str(value).lower() if value else "unknown"


def _diff_paths(diff: str) -> list[str]:
    return [line[6:] for line in diff.splitlines() if line.startswith("+++ b/")]


def check_package(
    ecosystem: str, name: str, version: str, src: LockSources, scratch: Path
) -> list[Missed]:
    if not is_regular(version):
        return []
    records = src.advisories(ecosystem, name)
    out: list[Missed] = []
    covering = _covering(ecosystem, name, version, records)
    released: str | None = None
    fetched = False  # the release day is fetched once, when an advisory needs it
    for record in sorted(records, key=lambda r: not str(r.get("id", "")).startswith("GHSA-")):
        if record.get("withdrawn"):
            continue
        others = ghsa_alias_rule(record, covering)
        if others is None:
            continue
        affected = [
            a
            for a in record.get("affected", [])
            if (a.get("package") or {}).get("ecosystem") == ecosystem
            and str((a.get("package") or {}).get("name", "")).lower() == name.lower()
        ]
        if not affected or covered(affected, version):
            continue
        published = str(record.get("published", ""))[:10]
        if not fetched and _bounds(affected, "fixed"):
            released, fetched = src.released(ecosystem, name, version), True
        text = range_text(affected, version, released, published)
        if text is None:
            continue
        refs = [r.get("url", "") for r in record.get("references", []) if isinstance(r, dict)]
        commits = [
            c
            for c in fix_commits(refs)
            if (
                src.npm_repository(name) == f"{c.owner}/{c.repo}".lower()
                if ecosystem == "npm"
                else same_project(ecosystem, name, c)
            )
            and src.is_merge(c) is False
        ]
        diffs = [(c, d) for c in commits if (d := src.sources.diff(c))]
        if not diffs:
            continue
        found = _evidence(ecosystem, name, version, diffs, src, scratch)
        if found is None or not _control(ecosystem, name, version, diffs, src, scratch):
            continue
        upgrade = _first_with_fix(ecosystem, name, version, diffs, src, scratch)
        commit, (files, removed, added) = found
        names = {record.get("id"), *record.get("aliases", [])}
        if any(names & {m.advisory, *m.aliases} for m in out):
            continue
        out.append(
            Missed(
                advisory=str(record.get("id", "")),
                aliases=[a for a in record.get("aliases", []) if isinstance(a, str)],
                published=str(record.get("published", "")),
                modified=str(record.get("modified", "")),
                lockfile=next(f for f, e in ECOSYSTEMS.items() if e == ecosystem),
                package=name,
                version=version,
                summary=str(record.get("summary", "")),
                severity=_severity(record),
                range=text,
                commit=commit.url,
                files=files,
                removed=removed,
                added=added,
                upgrade_to=upgrade,
                covered_by=others,
            )
        )
    return out


def _covering(
    ecosystem: str, name: str, version: str, records: list[dict[str, Any]]
) -> dict[str, str]:
    """Each id or alias of a record whose range covers ``version`` -> that record's id
    (RUSTSEC and GO records are aliases of GitHub's, and can disagree with them)."""
    out: dict[str, str] = {}
    for record in records:
        affected = [
            a
            for a in record.get("affected", [])
            if (a.get("package") or {}).get("ecosystem") == ecosystem
            and str((a.get("package") or {}).get("name", "")).lower() == name.lower()
        ]
        if record.get("withdrawn") or not affected or not covered(affected, version):
            continue
        rid = str(record.get("id", ""))
        for key in [rid, *record.get("aliases", [])]:
            out.setdefault(str(key), rid)
    return out


def _evidence(
    ecosystem: str,
    name: str,
    version: str,
    diffs: list[tuple[Commit, str]],
    src: LockSources,
    scratch: Path,
) -> tuple[Commit, tuple[list[str], tuple[int, int], tuple[int, int]]] | None:
    hit = None
    for commit, diff in diffs:
        dist = src.dist(ecosystem, name, version, commit, _diff_paths(diff), scratch)
        compared = compare(diff, dist) if dist else None
        if compared is None:
            continue
        if has_fix(compared[2]):
            return None  # this release has the change (a backport): say nothing
        if hit is None and still_has(compared[1], compared[2]):
            hit = (commit, compared)
    return hit


def _control(
    ecosystem: str,
    name: str,
    version: str,
    diffs: list[tuple[Commit, str]],
    src: LockSources,
    scratch: Path,
) -> bool:
    """The newest release has the fix: the commit's lines do tell fixed from unfixed here."""
    newest = src.newest(ecosystem, name)
    if not newest or vkey(newest) <= vkey(version):  # type: ignore[operator]
        return False
    return _has_fix(ecosystem, name, newest, diffs, src, scratch)


def _first_with_fix(
    ecosystem: str,
    name: str,
    version: str,
    diffs: list[tuple[Commit, str]],
    src: LockSources,
    scratch: Path,
) -> str:
    """The lowest regular release above ``version`` that has the fix, found by bisecting
    the releases up to the newest (which the control showed has it). Pre-releases are
    never suggested: a fix first shipped in 4.21.0.rc1 is suggested as 4.21.0, once out.
    A release whose files cannot be read counts as lacking the fix, so the answer errs
    toward a newer release, never an older one."""
    newest = src.newest(ecosystem, name) or ""
    low, high = vkey(version), vkey(newest)
    if low is None or high is None:
        return ""
    candidates = [v for v in src.releases(ecosystem, name) if low < vkey(v) <= high]  # type: ignore[operator]
    if not candidates or candidates[-1] != newest:
        candidates.append(newest)
    lo, hi = 0, len(candidates) - 1
    while lo < hi:
        mid = (lo + hi) // 2
        if _has_fix(ecosystem, name, candidates[mid], diffs, src, scratch):
            hi = mid
        else:
            lo = mid + 1
    return candidates[hi]


def _has_fix(
    ecosystem: str,
    name: str,
    version: str,
    diffs: list[tuple[Commit, str]],
    src: LockSources,
    scratch: Path,
) -> bool:
    for commit, diff in diffs:
        dist = src.dist(ecosystem, name, version, commit, _diff_paths(diff), scratch)
        compared = compare(diff, dist) if dist else None
        if compared is None:
            continue
        _, removed, added = compared
        if has_fix(added) or (
            added[1] and removed[0] <= 0.2 * removed[1] and added[0] >= 0.5 * added[1]
        ):
            return True
    return False


def collect(project: Path, *, src: LockSources | None = None) -> list[Missed]:
    """Missed releases among the packages the project's Cargo.lock, go.mod, composer.lock,
    Gemfile.lock and package-lock.json pin."""
    src = src or LockSources()
    packages = locked(project)
    with tempfile.TemporaryDirectory(prefix="depquiet-range-") as tmp:
        scratch = Path(tmp)
        with ThreadPoolExecutor(max_workers=8) as pool:
            found = list(
                pool.map(lambda p: check_package(p[0], p[1], p[2], src, scratch), packages)
            )
    return sorted((m for g in found for m in g), key=lambda m: (m.package.lower(), m.advisory))
