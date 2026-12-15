"""Build the list of Go advisories naming a module path their major was never published under.

A Go module at major version 2 or above has its own path: release 2.0.3 of
``github.com/foo/bar`` is published as ``github.com/foo/bar/v2``, and ``github.com/foo/bar``
itself never has a 2.0.3 (unless it has no ``go.mod``, the ``+incompatible`` case). Matching is
by exact path, so an advisory that names ``github.com/foo/bar`` with "fixed in 2.0.3" reaches
nobody: no lockfile holds ``github.com/foo/bar`` at a 2.x release, and the projects that do lock
``github.com/foo/bar/v2`` below 2.0.3 are reported clean. The range study found this in GitHub's
advisories for Dgraph 24 (December 2026); a scan of every reviewed Go advisory found it in more.

This script reads GitHub's reviewed advisories (a clone of github/advisory-database) and keeps a
package entry when all of these hold:

- it names a path with no ``/vN`` suffix, and a bound of one of its ranges (introduced, fixed or
  last_affected) is a release of major version N >= 2;
- the module proxy has no release of that major on the named path (not even ``+incompatible``),
  so the bound cannot mean the named path;
- the proxy serves ``PATH/vN`` releases inside the range, and the ``go.mod`` of the newest one
  declares ``module PATH/vN`` (releases a repository tagged before it moved to ``/vN`` are not
  installable under that path, and are left out: OpenBao's 2.0 to 2.6, December 2026; so is a
  path whose ``go.mod`` declares another one, as a renamed or taken-over repository does:
  ``github.com/lxc/lxd`` now serves Incus, a fork, not the LXD an advisory is about);
- neither this advisory nor another with a shared alias names ``PATH/vN``;
- ``module_paths_checked.json`` does not record it as read by hand and right as it is.

It writes ``../src/depquiet/data/module_paths.json``, which ``depquiet scan`` checks lockfiles
against with no network. For each entry it also records the Go vulnerability database ids that
name ``PATH/vN`` (govulncheck and OSV.dev report those releases; tools that read GitHub's
advisory, such as Dependabot, do not).

Usage: python corrections/module_paths.py ADVISORY_DATABASE_DIR [--workers N]
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "src"))

from depquiet.corrections import github_covers  # noqa: E402
from depquiet.rangecheck_locks import vkey  # noqa: E402

OUT = HERE.parent / "src" / "depquiet" / "data" / "module_paths.json"
CHECKED = HERE / "module_paths_checked.json"
SENT = HERE / "module_paths_sent.json"
UA = {"User-Agent": "depquiet-module-paths (https://github.com/samuelrojas-dev/depquiet)"}
PROXY = "https://proxy.golang.org"
LICENSE = (
    "CC-BY-4.0: includes data from the GitHub Advisory Database (CC-BY-4.0). "
    "See corrections/LICENSE.md."
)
_SUFFIX = re.compile(r"/v\d+(/|$)")
_PSEUDO = re.compile(r"\d{14}-[0-9a-f]{12}$")


class Unavailable(RuntimeError):
    """The proxy or OSV.dev kept failing: the list would be wrong, so the build stops."""


def _get(url: str, strict: bool = True) -> str | None:
    """The body, or None for "not found". Network errors and server errors that persist
    raise: dropping an entry because a service was briefly down would ship a list with holes.
    The proxy answers "not found: temporarily unavailable" both for a brief failure and, for
    good, for a path or release it cannot fetch, so without ``strict`` that answer is read as
    not found once the retries are spent."""
    last = ""
    for attempt in range(4):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=60) as r:
                return r.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            body = e.read().decode("utf-8", "replace")
            temporary = "temporarily unavailable" in body
            if e.code in (404, 410) and not temporary:
                return None
            if temporary and not strict and attempt == 3:
                return None
            last = f"HTTP {e.code}: {body[:80]}"
        except Exception as e:  # network errors, timeouts
            last = repr(e)
        time.sleep(2**attempt)
    raise Unavailable(f"{url}: {last}")


def _escape(path: str) -> str:
    """The proxy's case encoding: an upper-case letter becomes ``!`` and its lower case."""
    return re.sub(r"[A-Z]", lambda m: "!" + m.group(0).lower(), path)


def _versions(module: str) -> list[str]:
    text = _get(f"{PROXY}/{_escape(module)}/@v/list", strict=False) or ""
    return [v for v in text.split() if v]


def _declared(module: str, version: str) -> str:
    """The module path the ``go.mod`` of ``module`` at ``version`` declares, or ""."""
    text = _get(f"{PROXY}/{_escape(module)}/@v/{version}.mod", strict=False) or ""
    for line in text.splitlines():
        line = line.split("//")[0].strip()
        if line.startswith("module "):
            return line.split()[1].strip('"')
    return ""


def _major(version: str) -> int | None:
    m = re.match(r"v?(\d+)\.", version)
    return int(m.group(1)) if m else None


def _bound(entry: dict[str, Any]) -> str:
    """GitHub's ``last_known_affected_version_range`` ("< 2.5.2"), which Dependabot also reads."""
    return str(
        (entry.get("database_specific") or {}).get("last_known_affected_version_range") or ""
    )


def _majors(entry: dict[str, Any]) -> set[int]:
    """Majors >= 2 that the entry's range bounds name (pseudo-versions left out)."""
    values = [
        value
        for rng in entry.get("ranges", [])
        for event in rng.get("events", [])
        for value in event.values()
        if isinstance(value, str)
    ]
    # "< 3.0.0" only says "everything before 3": it names no 3.x release.
    values += [
        v
        for op, v in re.findall(r"(<=|>=|<|>|=)?\s*(v?\d+\.\d+[^\s,]*)", _bound(entry))
        if not (op == "<" and re.fullmatch(r"v?\d+\.0\.0", v))
    ]
    out: set[int] = set()
    for value in values:
        if value == "0" or _PSEUDO.search(value):
            continue
        major = _major(value)
        if major is not None and major >= 2:
            out.add(major)
    return out


def candidates(db: Path) -> list[dict[str, Any]]:
    """Go package entries that name a bare path with a range bound of major >= 2."""
    names_by_alias: dict[str, set[str]] = {}
    rows: list[dict[str, Any]] = []
    for path in sorted((db / "advisories" / "github-reviewed").glob("**/GHSA-*.json")):
        adv = json.loads(path.read_text("utf-8"))
        if adv.get("withdrawn"):
            continue
        go = [e for e in adv.get("affected", []) if e["package"]["ecosystem"] == "Go"]
        if not go:
            continue
        names = {e["package"]["name"] for e in go}
        for alias in [adv["id"], *adv.get("aliases", [])]:
            names_by_alias.setdefault(alias, set()).update(names)
        for entry in go:
            name = entry["package"]["name"]
            if _SUFFIX.search(name) or "." not in name.split("/")[0]:
                continue  # a major path already, or not a module path ("sftpgo")
            for major in sorted(_majors(entry)):
                rows.append(
                    {
                        "id": adv["id"],
                        "aliases": adv.get("aliases", []),
                        "severity": (adv.get("database_specific") or {}).get("severity") or "",
                        "summary": adv.get("summary") or "",
                        "published": adv.get("published", "")[:10],
                        "named": name,
                        "module": f"{name}/v{major}",
                        "major": major,
                        "names": sorted(names),
                        "ranges": entry.get("ranges", []),
                        "bound": _bound(entry),
                    }
                )
    for row in rows:
        row["alias_names"] = sorted(
            set().union(*(names_by_alias.get(a, set()) for a in [row["id"], *row["aliases"]]))
        )
    return rows


def verify(row: dict[str, Any]) -> dict[str, Any] | None:
    """The row with its in-range releases, or None when the named path is right after all."""
    module, major = row["module"], row["major"]
    if module in row["alias_names"]:
        return None  # this advisory, or another with a shared alias, names it
    if any(_major(v) == major for v in _versions(row["named"])):
        return None  # the named path has releases of this major (+incompatible): it is right
    inside = _inside(module, major, row["ranges"], row["bound"])
    # The proxy lists releases it cannot serve ("temporarily unavailable" for good), so the
    # newest in-range release whose go.mod loads decides. A go.mod that declares another path
    # is left out too: the repository may have been renamed or taken over
    # (github.com/lxc/lxd now serves Incus, a fork of LXD).
    declared = ""
    for version in reversed(inside[-8:]):
        declared = _declared(module, version)
        if declared:
            break
    if declared != module:
        return None
    return {k: row[k] for k in ("id", "aliases", "severity", "summary", "published", "named")} | {
        "module": module,
        "ranges": row["ranges"],
        "bound": row["bound"],
        "releases_in_range": len(inside),
        "newest_in_range": inside[-1],
    }


def entry_for(module: str, ranges: list[dict[str, Any]], bound: str) -> dict[str, Any]:
    """An OSV package entry for ``module``, with GitHub's bound beside the ranges."""
    entry: dict[str, Any] = {"package": {"ecosystem": "Go", "name": module}, "ranges": ranges}
    if bound:
        entry["last_known_affected_version_range"] = bound
    return entry


def _inside(module: str, major: int, ranges: list[dict[str, Any]], bound: str = "") -> list[str]:
    """Releases of ``module`` at ``major`` the advisory covers as GitHub reads it, oldest first."""
    entry = entry_for(module, ranges, bound)
    return sorted(
        (
            v
            for v in _versions(module)
            if vkey(v.removeprefix("v")) is not None
            and _major(v) == major
            and github_covers([entry], v.removeprefix("v"))
        ),
        key=lambda v: vkey(v.removeprefix("v")) or (),
    )


def package_candidates(db: Path) -> list[dict[str, Any]]:
    """Every Go package entry, for the check that its name is a module at all."""
    names_by_alias: dict[str, set[str]] = {}
    rows: list[dict[str, Any]] = []
    for path in sorted((db / "advisories" / "github-reviewed").glob("**/GHSA-*.json")):
        adv = json.loads(path.read_text("utf-8"))
        if adv.get("withdrawn"):
            continue
        go = [e for e in adv.get("affected", []) if e["package"]["ecosystem"] == "Go"]
        names = {e["package"]["name"] for e in go}
        for alias in [adv["id"], *adv.get("aliases", [])]:
            names_by_alias.setdefault(alias, set()).update(names)
        for entry in go:
            name = entry["package"]["name"]
            if "." not in name.split("/")[0] or len(name.split("/")) < 3:
                continue
            rows.append(
                {
                    "id": adv["id"],
                    "aliases": adv.get("aliases", []),
                    "severity": (adv.get("database_specific") or {}).get("severity") or "",
                    "summary": adv.get("summary") or "",
                    "published": adv.get("published", "")[:10],
                    "named": name,
                    "ranges": entry.get("ranges", []),
                    "bound": _bound(entry),
                }
            )
    for row in rows:
        row["alias_names"] = sorted(
            set().union(*(names_by_alias.get(a, set()) for a in [row["id"], *row["aliases"]]))
        )
    return rows


def _is_module(path: str) -> bool:
    """Whether the proxy knows ``path`` as a module: tagged releases, or a pseudo-version
    for a module nested in its repository with no tags of its own."""
    if _versions(path):
        return True
    return bool(_get(f"{PROXY}/{_escape(path)}/@latest", strict=False))


_COMMAND = re.compile(r"/cmd(/|$)")


def package_module(name: str) -> str:
    """The module ``name`` is a package of, when ``name`` is no module itself; else ""."""
    if _COMMAND.search(name):
        # A command (``cmd/incusd``) is a ``package main``: nothing can import it, so no
        # project that locks the module has its code, and naming the module would alert every
        # user of the module's library packages (an Incus client) for a daemon's flaw.
        return ""
    if _is_module(name):
        return ""
    parts = name.split("/")
    for k in range(len(parts) - 1, 1, -1):
        prefix = "/".join(parts[:k])
        if re.fullmatch(r"v\d+", parts[k]) and k == len(parts) - 1:
            return ""  # a major path that does not exist (zitadel/v2): not a package
        if _versions(prefix):
            return prefix
    return ""


def verify_package(row: dict[str, Any], module: str) -> dict[str, Any] | None:
    """The row for ``module``, when its releases are in the range and nothing names it."""
    if not module or module in row["alias_names"]:
        return None
    inside = _inside_any(module, row["ranges"], row["bound"])
    if not inside:
        return None
    declared = ""
    for version in reversed(inside[-8:]):
        declared = _declared(module, version)
        if declared:
            break
    if declared != module:
        return None
    return {k: row[k] for k in ("id", "aliases", "severity", "summary", "published", "named")} | {
        "kind": "package_path",
        "module": module,
        "ranges": row["ranges"],
        "bound": row["bound"],
        "releases_in_range": len(inside),
        "newest_in_range": inside[-1],
    }


def _inside_any(module: str, ranges: list[dict[str, Any]], bound: str) -> list[str]:
    """Releases of ``module`` (any major) the advisory covers as GitHub reads it."""
    entry = entry_for(module, ranges, bound)
    return sorted(
        (
            v
            for v in _versions(module)
            if vkey(v.removeprefix("v")) is not None and github_covers([entry], v.removeprefix("v"))
        ),
        key=lambda v: vkey(v.removeprefix("v")) or (),
    )


def go_ids(row: dict[str, Any]) -> list[str]:
    """Go vulnerability database ids (via OSV.dev) whose record names the row's module."""
    out = []
    for alias in row["aliases"] + [row["id"]]:
        rec = _get(f"https://api.osv.dev/v1/vulns/{alias}")
        if not rec:
            continue
        for gid in json.loads(rec).get("aliases", []) + json.loads(rec).get("related", []):
            if not gid.startswith("GO-") or gid in out:
                continue
            go = _get(f"https://api.osv.dev/v1/vulns/{gid}")
            if go and any(
                a["package"]["name"] == row["module"] for a in json.loads(go).get("affected", [])
            ):
                out.append(gid)
        break  # the GHSA record's own aliases are enough
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("db", type=Path)
    ap.add_argument("--workers", type=int, default=16)
    args = ap.parse_args()
    checked = json.loads(CHECKED.read_text("utf-8"))["right_as_is"]
    rows = [r for r in candidates(args.db) if r["id"] not in checked]
    packages = [r for r in package_candidates(args.db) if r["id"] not in checked]
    with ThreadPoolExecutor(args.workers) as ex:
        kept = [r | {"kind": "module_path"} for r in ex.map(verify, rows) if r]
        names = sorted({r["named"] for r in packages})
        module_of = dict(zip(names, ex.map(package_module, names), strict=True))
        kept += [
            r
            for r in ex.map(lambda row: verify_package(row, module_of[row["named"]]), packages)
            if r
        ]
        for row, ids in zip(kept, ex.map(go_ids, kept), strict=True):
            row["go_vulndb"] = ids
    sent = json.loads(SENT.read_text("utf-8"))["sent"]
    confirmed = json.loads(SENT.read_text("utf-8")).get("confirmed_by_maintainer", {})
    for row in kept:
        row["correction"] = sent.get(row["id"], "")
        row["confirmed_by_maintainer"] = row["id"] in confirmed
    kept.sort(key=lambda r: (r["module"].lower(), r["id"]))
    OUT.write_text(
        json.dumps(
            {
                "built": datetime.now(UTC).strftime("%Y-%m-%d"),
                "license": LICENSE,
                "module_paths": kept,
            },
            indent=1,
            ensure_ascii=False,
        )
        + "\n",
        "utf-8",
    )
    for kind in ("module_path", "package_path"):
        mine = [r for r in kept if r["kind"] == kind]
        ids, modules = len({r["id"] for r in mine}), len({r["module"] for r in mine})
        print(f"{kind}: {len(mine)} entries kept ({ids} advisories, {modules} modules)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
