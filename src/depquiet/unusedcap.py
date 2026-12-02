"""Whether a package that caps a fix ever imports the package it caps.

A fix is blocked when a dependency's newest release keeps the vulnerable
package below the fixed version. Sometimes that dependency never uses it:
cleanlab-tlm 1.1.39 requires ``semver>=2.13.0,<3.0.0``, and no file in its
wheel imports semver. That kept langflow on semver 2.13.0 (CVE-2026-140095).
langflow could not override the cap either: its Mend scan installs without
uv's overrides and fails on the conflict, which it had just fixed for
cryptography (langflow #16749, 2026-12-02). Dropping the requirement upstream
was the fix (cleanlab-tlm #137).

So for a blocker, depquiet reads the wheel of the release that caps the fix:

- an ``import`` of one of the package's module names, or a string naming one
  (``importlib.import_module("semver")``) in any ``.py`` file: it uses it;
- the name anywhere else in the wheel (a compiled module, a data file, entry
  points): unknown, since code can load it in ways a reading does not see;
- the name nowhere: it never imports it, and the cap guards nothing.

Only "never imports" adds anything to the plan, and only as a sentence about
where the fix belongs. A wheel is read, never installed or run.
"""

from __future__ import annotations

import ast
import io
import json
import re
import urllib.request
import zipfile
from pathlib import Path

from depquiet.pynames import import_candidates, pep503

CACHE = Path.home() / ".cache" / "depquiet" / "unused-caps.json"
MAX_WHEEL_BYTES = 50 * 1024 * 1024
MAX_UNPACKED_BYTES = 200 * 1024 * 1024
# The requirement itself is in METADATA, and RECORD and the license text say
# nothing about imports.
_SKIP = re.compile(r"\.dist-info/(METADATA|RECORD|WHEEL|LICENSE[^/]*|licenses/.*)$", re.I)


def imports_package(dist: str, version: str, package: str) -> bool | None:
    """Whether ``dist`` ``version`` imports ``package``: True, False, or None (unknown)."""
    key = f"{pep503(dist)}=={version}->{pep503(package)}"
    cache = _read_cache()
    if key in cache:
        return cache[key]
    wheel = _download_wheel(dist, version)
    if wheel is None:
        return None
    verdict = read_wheel(wheel, {m.lower() for m in import_candidates(package)})
    if verdict is not None:
        cache[key] = verdict
        _write_cache(cache)
    return verdict


def read_wheel(wheel: bytes, modules: set[str]) -> bool | None:
    """True when a ``.py`` file imports or names one of ``modules``; False when none appear."""
    if not modules:
        return None
    word = re.compile(
        rb"(?:(?<![A-Za-z0-9_])|(?<=-m))("  # "-mvirtualenv" too
        + b"|".join(re.escape(m.encode()) for m in modules)
        + rb")(?![A-Za-z0-9_])",
        re.I,
    )
    unknown = False
    unpacked = 0
    try:
        archive = zipfile.ZipFile(io.BytesIO(wheel))
        for info in archive.infolist():
            if info.is_dir() or _SKIP.search(info.filename):
                continue
            unpacked += info.file_size
            if unpacked > MAX_UNPACKED_BYTES:
                return None
            data = archive.read(info)
            if not word.search(data):
                continue
            if not info.filename.endswith(".py"):
                unknown = True  # a compiled module, a data file, entry points
                continue
            found = _names_module(data, modules)
            if found is None:
                unknown = True
            elif found:
                return True
    except (zipfile.BadZipFile, OSError, RuntimeError):
        return None
    if not any(i.filename.endswith(".py") for i in archive.infolist()):
        return None  # nothing to read: a compiled-only wheel
    return None if unknown else False


def _names_module(source: bytes, modules: set[str]) -> bool | None:
    """Whether Python ``source`` imports a module or names one in a string; None if unparsable."""
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError):
        return None
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            if any(a.name.split(".")[0].lower() in modules for a in node.names):
                return True
        elif isinstance(node, ast.ImportFrom):
            if node.level == 0 and (node.module or "").split(".")[0].lower() in modules:
                return True
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            # "semver" for importlib, "-mvirtualenv" for a subprocess (pre-commit).
            text = re.sub(r"^-m\s*", "", node.value.strip().lower())
            if text.split(".")[0] in modules and re.fullmatch(r"[\w.]+", text):
                return True
    return False


def _download_wheel(dist: str, version: str) -> bytes | None:
    """The release's wheel from PyPI: a pure-Python one when there is one, else the smallest."""
    try:
        with urllib.request.urlopen(
            f"https://pypi.org/pypi/{pep503(dist)}/{version}/json", timeout=15
        ) as response:
            files = json.load(response).get("urls") or []
        wheels = [f for f in files if str(f.get("filename", "")).endswith(".whl")]
        # Pure Python first, then the smallest: any wheel of a release ships the same code.
        wheels.sort(key=lambda f: (not f["filename"].endswith("-none-any.whl"), f.get("size") or 0))
        if not wheels or int(wheels[0].get("size") or 0) > MAX_WHEEL_BYTES:
            return None
        with urllib.request.urlopen(wheels[0]["url"], timeout=60) as response:
            data = response.read(MAX_WHEEL_BYTES + 1)
    except (OSError, ValueError, KeyError, TypeError):
        return None
    return data if len(data) <= MAX_WHEEL_BYTES else None


def _read_cache() -> dict[str, bool]:
    try:
        data = json.loads(CACHE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return {k: v for k, v in data.items() if isinstance(v, bool)} if isinstance(data, dict) else {}


def _write_cache(cache: dict[str, bool]) -> None:
    try:
        CACHE.parent.mkdir(parents=True, exist_ok=True)
        CACHE.write_text(json.dumps(cache, sort_keys=True), encoding="utf-8")
    except OSError:
        pass
