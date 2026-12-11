"""Check that every open correction adds releases people can actually install.

The study reads tags and source archives, and a tag is not always a release. Packagist lists
none of nukeviet's 4.5 tags, so a correction that added them covered nothing anyone could lock
(GitHub closed it, rightly). This script asks each registry which versions it publishes and
counts, for every open correction, the published versions it reports that GitHub's range
leaves out, using the same check ``depquiet scan`` runs.

A correction that adds no published version is a mistake to withdraw; one whose registry
could not be read is listed as unknown, not as fine.

Usage: python corrections/installable.py [--out report.md]   (exit 1 if any adds none)
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
import urllib.parse
import urllib.request
from collections.abc import Callable, Iterable
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "src"))

from depquiet import corrections as corr  # noqa: E402

UA = {"User-Agent": "depquiet-corrections"}
MAVEN = (
    "https://repo1.maven.org/maven2",
    "https://repo.jenkins-ci.org/releases",
    "https://maven.xwiki.org/releases",
    "https://repo.osgeo.org/repository/release",
)


def _fetch(url: str) -> bytes | None:
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=60) as r:
            return r.read()
    except Exception as err:
        if "/@v/v" in url:  # a tag the proxy refused: say why, so "none" can be checked
            print(f"{url}: {err}", file=sys.stderr)
        return None


def _json(url: str) -> dict | None:
    body = _fetch(url)
    return json.loads(body) if body else None


def _go_escape(path: str) -> str:
    return re.sub(r"[A-Z]", lambda m: "!" + m.group(0).lower(), path)


def published(
    ecosystem: str, name: str, fetch: Callable[[str], bytes | None] = _fetch
) -> set[str] | None:
    """Versions the registry publishes for ``name``, or None when it could not be read."""

    def js(url: str) -> dict | None:
        body = fetch(url)
        return json.loads(body) if body else None

    if ecosystem == "PyPI":
        data = js(f"https://pypi.org/pypi/{urllib.parse.quote(name)}/json")
        if data is None:
            return None
        # A release whose every file is yanked cannot be installed by a resolver.
        return {
            v
            for v, files in data.get("releases", {}).items()
            if files and not all(f.get("yanked") for f in files)
        }
    if ecosystem == "npm":
        data = js(f"https://registry.npmjs.org/{name.replace('/', '%2F')}")
        return None if data is None else set(data.get("versions", {}))
    if ecosystem == "Go":
        body = fetch(f"https://proxy.golang.org/{_go_escape(name)}/@v/list")
        return None if body is None else {v.removeprefix("v") for v in body.decode().split()}
    if ecosystem == "Packagist":
        data = js(f"https://repo.packagist.org/p2/{name.lower()}.json")
        if data is None:
            return None
        entries = (data.get("packages") or {}).get(name.lower()) or []
        return {str(e.get("version", "")).removeprefix("v") for e in entries} - {""}
    if ecosystem == "RubyGems":
        body = fetch(f"https://rubygems.org/api/v1/versions/{name}.json")
        return None if body is None else {e["number"] for e in json.loads(body)}
    if ecosystem == "Maven":
        group, _, artifact = name.partition(":")
        found: set[str] = set()
        read = False
        for base in MAVEN:
            body = fetch(f"{base}/{group.replace('.', '/')}/{artifact}/maven-metadata.xml")
            if body:
                read = True
                found |= {v.decode() for v in re.findall(rb"<version>([^<]+)</version>", body)}
        return found if read else None
    return None


def _ls_remote(url: str) -> list[str]:
    try:
        out = subprocess.run(
            ["git", "ls-remote", "--tags", "--refs", url],
            capture_output=True,
            text=True,
            timeout=120,
            check=True,
        ).stdout
    except Exception:
        return []
    return [line.rpartition("refs/tags/")[2] for line in out.splitlines()]


def repo_tags(record: dict, tags_of: Callable[[str], list[str]] = _ls_remote) -> list[str]:
    """Tags of the GitHub repositories the correction's fix commits are in."""
    repos = {
        m.group(1)
        for url in record.get("fix_commits", [])
        if (m := re.match(r"https://github\.com/([^/]+/[^/]+)/", url))
    }
    return [t for r in sorted(repos) for t in tags_of(f"https://github.com/{r}")]


def audit(
    records: Iterable[dict],
    fetch: Callable[[str], bytes | None] = _fetch,
    tags_of: Callable[[str], list[str]] = _ls_remote,
) -> list[dict]:
    """One row per open correction and package: the published versions it reports."""
    rows = []
    for record in records:
        if record["status"] != "open":
            continue
        packages = sorted(
            {(a["package"]["ecosystem"], a["package"]["name"]) for a in record["affected"]}
        )
        for ecosystem, name in packages:
            versions = published(ecosystem, name, fetch)
            if versions is None:
                rows.append(
                    {"id": record["id"], "package": name, "ecosystem": ecosystem, "versions": None}
                )
                continue
            hits = corr.check((name, v, ecosystem) for v in versions)
            if ecosystem == "Go" and not any(c.id == record["id"] for c in hits):
                # The proxy's list holds only versions someone has asked it for; ask it for
                # each tag of the fix's repository that the correction would report.
                tags = {t.removeprefix("v") for t in repo_tags(record, tags_of)}
                wanted = {c.version for c in corr.check((name, t, ecosystem) for t in tags)}
                escaped = _go_escape(name)
                on_proxy = {
                    v for v in wanted if fetch(f"https://proxy.golang.org/{escaped}/@v/v{v}.info")
                }
                hits = corr.check((name, v, ecosystem) for v in versions | on_proxy)
            mine = sorted(
                {c.version for c in hits if c.id == record["id"]}, key=lambda v: corr.vkey(v) or ()
            )
            rows.append(
                {"id": record["id"], "package": name, "ecosystem": ecosystem, "versions": mine}
            )
    return rows


def report(rows: list[dict]) -> str:
    lines = [
        "## Do the open corrections add installable releases?\n",
        "| Correction | Package | Published versions it adds |",
        "|:--|:--|:--|",
    ]
    for r in rows:
        if r["versions"] is None:
            cell = "unknown: the registry could not be read"
        elif not r["versions"]:
            cell = "**none**: withdraw it"
        else:
            v = r["versions"]
            cell = f"{len(v)}: {v[0]}" + (f" to {v[-1]}" if len(v) > 1 else "")
        lines.append(f"| {r['id']} | {r['package']} ({r['ecosystem']}) | {cell} |")
    return "\n".join(lines) + "\n"


def main() -> int:
    # corrections.json, not the shipped copy: it names the fix commits.
    rows = audit(json.loads((HERE / "corrections.json").read_text())["corrections"])
    text = report(rows)
    if "--out" in sys.argv:
        Path(sys.argv[sys.argv.index("--out") + 1]).write_text(text)
    print(text)
    # A correction fails only if every package it names adds nothing.
    by_id: dict[str, list] = {}
    for r in rows:
        by_id.setdefault(r["id"], []).append(r["versions"])
    empty = [i for i, vs in by_id.items() if all(v == [] for v in vs)]
    for i in empty:
        print(f"{i}: adds no published release", file=sys.stderr)
    return 1 if empty else 0


if __name__ == "__main__":
    raise SystemExit(main())
