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
  (``importlib.import_module("semver")``) in any ``.py`` file: it uses it.
  The module names come from the capped package's own wheel as well as its
  name: protobuf is imported as ``google.protobuf``, and reading the name alone
  said "never imports" for a package that does (top-15,000 PyPI study);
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
from typing import Any

from depquiet.pynames import import_candidates, pep503

# v3: the capped package's module names from its wheel, and the Python 3 wheel
# of the release before a Python-2-only one.
CACHE = Path.home() / ".cache" / "depquiet" / "unused-caps-v3.json"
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
    modules = {m.lower() for m in import_candidates(package)}
    provided = _package_modules(package)
    if provided is None:
        return None  # its module names are unknown: a name-only reading can miss them
    verdict = read_wheel(wheel, modules | provided)
    if verdict is not None:
        cache[key] = verdict
        _write_cache(cache)
    return verdict


def wheel_modules(wheel: bytes) -> set[str] | None:
    """The modules a wheel installs, lower-cased: ``yaml``, ``google.protobuf``, ``six``.

    A top-level directory without ``__init__.py`` is a namespace (``google``),
    so its subpackages are the names. None when the wheel cannot be read.
    """
    try:
        names = zipfile.ZipFile(io.BytesIO(wheel)).namelist()
    except (zipfile.BadZipFile, OSError, RuntimeError):
        return None
    files = [n for n in names if not n.split("/", 1)[0].endswith((".dist-info", ".data"))]
    found: set[str] = set()
    for name in files:
        parts = name.split("/")
        if len(parts) == 1:
            if name.endswith((".py", ".so", ".pyd")):
                found.add(name.split(".", 1)[0].lower())
            continue
        top = parts[0]
        if f"{top}/__init__.py" in names or (len(parts) == 2 and not name.endswith(".py")):
            found.add(top.lower())
        elif len(parts) >= 2:
            sub = parts[1].split(".", 1)[0] if len(parts) == 2 else parts[1]
            found.add(f"{top}.{sub}".lower())
    return found


def read_wheel(wheel: bytes, modules: set[str]) -> bool | None:
    """True when a ``.py`` file imports or names one of ``modules``; False when none appear.

    ``modules`` may be dotted (``google.protobuf``): an import of it or of
    something inside it counts.
    """
    if not modules:
        return None
    # Any file with the last part of a name in it is read: "from google import protobuf".
    words = {m.rsplit(".", 1)[-1] for m in modules}
    word = re.compile(
        rb"(?:(?<![A-Za-z0-9_])|(?<=-m))("  # "-mvirtualenv" too
        + b"|".join(re.escape(w.encode()) for w in sorted(words))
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

    def named(dotted: str) -> bool:
        dotted = dotted.lower()
        return any(dotted == m or dotted.startswith(m + ".") for m in modules)

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            if any(named(a.name) for a in node.names):
                return True
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            module = node.module
            if named(module) or any(named(f"{module}.{a.name}") for a in node.names):
                return True
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            # "semver" for importlib, "-mvirtualenv" for a subprocess (pre-commit).
            text = re.sub(r"^-m\s*", "", node.value.strip().lower())
            if re.fullmatch(r"[\w.]+", text) and named(text):
                return True
    return False


def _package_modules(package: str) -> set[str] | None:
    """The module names the capped package's newest wheel installs; None when unknown."""
    key = f"modules:{pep503(package)}"
    cache = _read_modules()
    if key in cache:
        return set(cache[key])
    try:
        with urllib.request.urlopen(
            f"https://pypi.org/pypi/{pep503(package)}/json", timeout=15
        ) as r:
            version = (json.load(r).get("info") or {}).get("version")
    except (OSError, ValueError):
        return None
    if not isinstance(version, str) or not version:
        return None
    wheel = _download_wheel(package, version)
    modules = wheel_modules(wheel) if wheel is not None else None
    if not modules:
        return None  # no wheel to read, or nothing in it
    cache[key] = sorted(modules)
    _write_modules(cache)
    return modules


MODULES = Path.home() / ".cache" / "depquiet" / "package-modules.json"


def _read_modules() -> dict[str, list[str]]:
    try:
        data = json.loads(MODULES.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _write_modules(cache: dict[str, list[str]]) -> None:
    try:
        MODULES.parent.mkdir(parents=True, exist_ok=True)
        MODULES.write_text(json.dumps(cache, sort_keys=True), encoding="utf-8")
    except OSError:
        pass


def _release_wheels(dist: str, version: str) -> list[dict[str, Any]]:
    """The release's wheels on PyPI, the one a Python 3 install picks first.

    Python 3 before a Python-2-only wheel: cos-python-sdk-v5 1.9.46 ships a py2
    wheel that requires ``certifi<=2021.10.8`` and a py3 wheel that does not
    (its setup.py decides at build time). Then pure Python, then the smallest:
    the wheels of one release ship the same code.
    """
    with urllib.request.urlopen(
        f"https://pypi.org/pypi/{pep503(dist)}/{version}/json", timeout=15
    ) as response:
        files = json.load(response).get("urls") or []
    wheels = [f for f in files if str(f.get("filename", "")).endswith(".whl")]
    wheels.sort(
        key=lambda f: (
            _python2_only(f["filename"]),
            not f["filename"].endswith("-none-any.whl"),
            f.get("size") or 0,
        )
    )
    return wheels


def _python2_only(filename: str) -> bool:
    """``x-1.0-py2-none-any.whl``: yes. ``py2.py3``, ``py3``, ``cp312``: no."""
    tags = filename[: -len(".whl")].split("-")
    python = tags[-3] if len(tags) >= 5 else ""
    return bool(python) and all(t.startswith(("py2", "cp2")) for t in python.split("."))


def _download_wheel(dist: str, version: str) -> bytes | None:
    """The release's wheel from PyPI (see ``_release_wheels``), at most 50 MB."""
    try:
        wheels = _release_wheels(dist, version)
        if not wheels or int(wheels[0].get("size") or 0) > MAX_WHEEL_BYTES:
            return None
        with urllib.request.urlopen(wheels[0]["url"], timeout=60) as response:
            data = response.read(MAX_WHEEL_BYTES + 1)
    except (OSError, ValueError, KeyError, TypeError):
        return None
    return data if len(data) <= MAX_WHEEL_BYTES else None


def wheel_requirements(dist: str, version: str) -> list[str] | None:
    """``Requires-Dist`` of the wheel a Python 3 install picks, from its PEP 658 metadata.

    PyPI's JSON gives one file's requirements for the whole release, and for
    cos-python-sdk-v5 that file is the Python 2 wheel. None when unknown.
    """
    try:
        wheels = _release_wheels(dist, version)
        if not wheels:
            return None
        with urllib.request.urlopen(wheels[0]["url"] + ".metadata", timeout=30) as response:
            text = response.read(5 * 1024 * 1024).decode("utf-8", "replace")
    except (OSError, ValueError, KeyError, TypeError):
        return None
    return [
        line.split(":", 1)[1].strip()
        for line in text.splitlines()
        if line.startswith("Requires-Dist:")
    ]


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
