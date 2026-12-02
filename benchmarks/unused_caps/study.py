"""Caps that hold a fix back without the package being used, across real uv.lock files.

For each project's ``uv.lock`` (at a pinned commit):

1. Every locked PyPI release is checked against PyPI's vulnerability data (the
   source pip-audit uses), keeping advisories with a fixed version newer than the
   locked one.
2. For each such package, every package in the lock that depends on it is a
   possible blocker. A blocker caps the fix when a requirement in its newest
   release on PyPI excludes every fixed version (depquiet's ``_caps``) and its
   marker can hold for the project: some Python its ``requires-python`` allows,
   on Linux, macOS or Windows, with no extra or an extra the lock asks for.
   Without that check, codeflash 0.20.6 (``filelock<3.20.3; python_version <
   "3.10"``) looked like it held back langflow, which needs Python 3.10+.
3. For each blocker that caps, depquiet's ``imports_package`` reads the wheel of
   that newest release: imports it, never imports it, or cannot tell.

Only HTTP reads from GitHub (the lock files) and PyPI (JSON and wheels): nothing
is installed, built or run. Results are written as JSON and Markdown. Needs
``packaging`` for markers (a study script, not part of depquiet).

    python benchmarks/unused_caps/study.py --out benchmarks/unused_caps
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tomllib
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from packaging.markers import Marker  # noqa: E402
from packaging.requirements import InvalidRequirement, Requirement  # noqa: E402
from packaging.specifiers import SpecifierSet  # noqa: E402

from depquiet import fixplan  # noqa: E402
from depquiet.models import version_key  # noqa: E402
from depquiet.pynames import pep503  # noqa: E402
from depquiet.unusedcap import imports_package  # noqa: E402

PROJECTS = [
    "saleor/saleor",
    "zulip/zulip",
    "mlflow/mlflow",
    "langflow-ai/langflow",
    "pallets/flask",
    "getredash/redash",
    "ArchiveBox/ArchiveBox",
    "Chainlit/chainlit",
    "wger-project/wger",
    "crewAIInc/crewAI",
    "goauthentik/authentik",
    "BerriAI/litellm",
    "pydantic/pydantic-ai",
    "open-webui/open-webui",
    "mitmproxy/mitmproxy",
    "run-llama/llama_index",
    "PrefectHQ/prefect",
    "PostHog/posthog",
    "mealie-recipes/mealie",
    "paperless-ngx/paperless-ngx",
]
PYPI = "https://pypi.org/simple"


def head(repo: str) -> str:
    out = subprocess.run(
        ["git", "ls-remote", f"https://github.com/{repo}", "HEAD"],
        capture_output=True,
        text=True,
        check=True,
        timeout=60,
    ).stdout
    return out.split()[0]


def fetch(url: str, cache: Path) -> bytes | None:
    if cache.exists():
        return cache.read_bytes() or None
    try:
        with urllib.request.urlopen(url, timeout=30) as response:
            data = response.read()
    except OSError:
        data = b""
    cache.parent.mkdir(parents=True, exist_ok=True)
    cache.write_bytes(data)
    return data or None


class Lock:
    """What the study needs from a uv.lock."""

    def __init__(self, text: str) -> None:
        lock = tomllib.loads(text)
        self.versions: dict[str, set[str]] = {}  # locked PyPI versions
        self.parents: dict[str, set[str]] = {}  # package -> packages depending on it
        self.extras: dict[str, set[str]] = {}  # package -> extras the lock asks for
        spec = SpecifierSet(lock.get("requires-python", ""))
        self.pythons = [f"3.{m}" for m in range(8, 16) if spec.contains(f"3.{m}.99")]
        for package in lock.get("package", []):
            name = pep503(package["name"])
            if (package.get("source") or {}).get("registry") == PYPI and "version" in package:
                self.versions.setdefault(name, set()).add(package["version"])
            groups = [package.get("dependencies", [])]
            groups += list((package.get("optional-dependencies") or {}).values())
            groups += list((package.get("dev-dependencies") or {}).values())
            for group in groups:
                for dep in group:
                    key = pep503(dep["name"])
                    self.parents.setdefault(key, set()).add(name)
                    self.extras.setdefault(key, set()).update(dep.get("extra", []))

    def applies(self, marker: Marker | None, blocker: str) -> bool:
        """Whether a requirement's marker can hold for this project."""
        if marker is None:
            return True
        for python in self.pythons:
            for platform in ("linux", "darwin", "win32"):
                for extra in {""} | self.extras.get(blocker, set()):
                    env = {
                        "python_version": python,
                        "python_full_version": f"{python}.99",
                        "sys_platform": platform,
                        "platform_system": {"linux": "Linux", "darwin": "Darwin"}.get(
                            platform, "Windows"
                        ),
                        "os_name": "nt" if platform == "win32" else "posix",
                        "extra": extra,
                    }
                    if marker.evaluate(env):
                        return True
        return False


def newest_requirements(blocker: str, package: str, cache: Path) -> tuple[str, list[Requirement]]:
    """The blocker's newest release on PyPI, and its requirements on ``package``, markers kept."""
    data = fetch(f"https://pypi.org/pypi/{blocker}/json", cache / f"{blocker}.json")
    if not data:
        return "", []
    info = json.loads(data).get("info") or {}
    found = []
    for text in info.get("requires_dist") or []:
        try:
            req = Requirement(text)
        except InvalidRequirement:
            continue
        if pep503(req.name) == package:
            found.append(req)
    return info.get("version") or "", found


def advisories(name: str, version: str, cache: Path) -> list[dict]:
    data = fetch(f"https://pypi.org/pypi/{name}/{version}/json", cache / f"{name}=={version}.json")
    if not data:
        return []
    found = []
    for vuln in json.loads(data).get("vulnerabilities") or []:
        if vuln.get("withdrawn"):
            continue
        fixes = [f for f in vuln.get("fixed_in") or [] if version_key(f) > version_key(version)]
        if fixes:
            found.append({"id": vuln["id"], "aliases": vuln.get("aliases") or [], "fixes": fixes})
    return found


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path, default=ROOT / "benchmarks" / "unused_caps")
    parser.add_argument("--cache", type=Path, default=Path.home() / ".cache" / "depquiet-study")
    args = parser.parse_args()

    projects = []
    caps: dict[tuple[str, str, str], dict] = {}  # (blocker, release, package) -> finding
    for repo in PROJECTS:
        sha = head(repo)
        text = fetch(
            f"https://raw.githubusercontent.com/{repo}/{sha}/uv.lock",
            args.cache / "locks" / f"{repo.replace('/', '__')}@{sha}.lock",
        )
        if not text:
            projects.append({"repo": repo, "commit": sha[:9], "lock": False})
            continue
        lock = Lock(text.decode())
        pairs = [(n, v) for n, vs in lock.versions.items() for v in vs]
        with ThreadPoolExecutor(max_workers=16) as pool:
            found = list(pool.map(lambda p: advisories(*p, args.cache / "pypi"), pairs))
        vulnerable = {(n, v): a for (n, v), a in zip(pairs, found, strict=True) if a}
        # Only packages from PyPI: the project itself and its workspace members are its own pins.
        upstream = {
            n: {b for b in lock.parents.get(n, set()) if b in lock.versions} for n, _ in vulnerable
        }
        candidates = sorted({(b, n) for n in upstream for b in upstream[n]})
        with ThreadPoolExecutor(max_workers=16) as pool:
            newest = dict(
                zip(
                    candidates,
                    pool.map(lambda c: newest_requirements(*c, args.cache / "newest"), candidates),
                    strict=True,
                )
            )
        blocked = 0
        for (name, version), advs in vulnerable.items():
            for blocker in sorted(upstream[name]):
                release, requirements = newest[(blocker, name)]
                live = [r for r in requirements if lock.applies(r.marker, blocker)]
                for adv in advs:
                    capping = [
                        r
                        for r in live
                        if all(fixplan._caps(f"{r.name}{r.specifier}", f) for f in adv["fixes"])
                    ]
                    if not capping:
                        continue
                    blocked += 1
                    entry = caps.setdefault(
                        (blocker, release, name),
                        {
                            "blocker": blocker,
                            "release": release,
                            "package": name,
                            "requirement": "; ".join(sorted({str(r) for r in capping})),
                            "advisories": set(),
                            "projects": {},
                        },
                    )
                    entry["advisories"].add(adv["id"])
                    entry["projects"].setdefault(repo, set()).add(version)
        projects.append(
            {
                "repo": repo,
                "commit": sha[:9],
                "lock": True,
                "packages": len(pairs),
                "vulnerable": len(vulnerable),
                "blocked_advisories": blocked,
            }
        )
        print(f"{repo}@{sha[:9]}: {len(pairs)} locked, {len(vulnerable)} with a fixable advisory")

    findings = list(caps.values())
    with ThreadPoolExecutor(max_workers=8) as pool:
        uses = list(
            pool.map(lambda e: imports_package(e["blocker"], e["release"], e["package"]), findings)
        )
    for entry, verdict in zip(findings, uses, strict=True):
        entry["imports"] = {True: "yes", False: "never", None: "unknown"}[verdict]
        entry["advisories"] = sorted(entry["advisories"])
        entry["projects"] = {r: sorted(v) for r, v in sorted(entry["projects"].items())}

    findings.sort(key=lambda e: (e["imports"] != "never", e["blocker"], e["package"]))
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "results.json").write_text(
        json.dumps({"projects": projects, "caps": findings}, indent=2) + "\n", encoding="utf-8"
    )
    counts = {k: sum(e["imports"] == k for e in findings) for k in ("never", "yes", "unknown")}
    lines = [
        "| Blocker (newest) | Caps | Requirement | Advisories | Imports it | Projects |",
        "|:--|:--|:--|--:|:--|:--|",
    ]
    for e in findings:
        lines.append(
            f"| {e['blocker']} {e['release']} | {e['package']} | `{e['requirement']}` | "
            f"{len(e['advisories'])} | {e['imports']} | {', '.join(e['projects'])} |"
        )
    summary = (
        f"{len(findings)} blocker/package pairs hold a fix back in the blocker's newest release: "
        f"{counts['never']} never import the package, {counts['yes']} do, "
        f"{counts['unknown']} could not be told.\n\n"
    )
    (args.out / "summary.md").write_text(summary + "\n".join(lines) + "\n", encoding="utf-8")
    print(summary)
    return 0


if __name__ == "__main__":
    sys.exit(main())
