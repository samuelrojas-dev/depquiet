"""``depquiet names`` against invented packages on an invented PyPI."""

from __future__ import annotations

import gzip
import http.client
import io
import json
import subprocess
import sys
import threading
import zipfile
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, ClassVar

import pytest

from depquiet import installcommands, names, pypi, pyrequirements, repositories
from depquiet.cli import main
from depquiet.scanners import ScanError


class Index:
    """A PyPI with the packages that a test gives it."""

    def __init__(self) -> None:
        self.packages: dict[str, dict[str, Any]] = {}
        self.metadata: dict[str, str] = {}
        self.files: dict[str, bytes] = {}
        self.empty: set[str] = set()
        self.quarantined: set[str] = set()
        self.down: set[str] = set()  # it does not answer about these

    def add(
        self, name: str, version: str = "1.0", *asks: str, extras: str = "", **more: Any
    ) -> None:
        """A release. The last one that is added is the newest."""
        file = {
            "filename": more.get("file", f"{name.replace('-', '_')}-{version}-py3-none-any.whl"),
            "url": f"https://files.example/{name}-{version}.whl",
            "upload_time": more.get("day", "2026-01-01") + "T10:00:00",
            "yanked": more.get("yanked", False),
            "requires_python": more.get("python"),
            "size": more.get("size", 90_000),
        }
        info = {
            "version": version,
            "requires_dist": None if more.get("says_nothing") else list(asks),
            "provides_extra": extras.split() or None,
            "project_urls": {"Source": more.get("page", "https://example.com")},
        }
        package = self.packages.setdefault(name, {"releases": {}, "each": {}})
        package["releases"][version] = [file]
        package["each"][version] = {"info": info, "urls": [file]}
        package["info"], package["urls"] = info, [file]
        users = [{"role": "Owner", "user": user} for user in more.get("who", "acme-inc").split()]
        package["ownership"] = {"organization": more.get("organization"), "roles": users}

    def hold(
        self, name: str, version: str = "0.1.0", code: str = "", brings: str = "", **more: Any
    ) -> None:
        """A release with only that code in it, and that asks for another package."""
        needs = f"Requires-Dist: {brings}\n" if brings else ""
        packed = io.BytesIO()
        with zipfile.ZipFile(packed, "w") as z:
            z.writestr("acme/__init__.py", code)
            z.writestr(f"{name}-{version}.dist-info/METADATA", f"Name: {name}\n{needs}")
        size = len(packed.getvalue())
        self.add(name, version, **{"who": "acme-bot", "size": size, "day": "2024-06-03", **more})
        self.files[f"https://files.example/{name}-{version}.whl"] = packed.getvalue()

    def fetch(self, url: str, accept: str = "", method: str = "GET") -> bytes | None:
        if url in self.files:
            return self.files[url]
        if url.endswith(".metadata"):
            text = self.metadata.get(url.removesuffix(".metadata"))
            return None if text is None else text.encode()
        kind, name, *version = (
            url.removeprefix("https://pypi.org/").removesuffix("/json").split("/")
        )
        if name in self.down:
            raise pypi.Unanswered("it answered 503")
        if kind == "simple":
            if name in self.quarantined:
                return json.dumps(
                    {"files": [], "project-status": {"status": "quarantined"}}
                ).encode()
            return json.dumps({"files": []}).encode() if name in self.empty else None
        if name not in self.packages:
            return None
        found = self.packages[name]
        if version and version[0]:
            found = found["each"].get(version[0])
        return None if found is None else json.dumps(found).encode()


@pytest.fixture
def index(monkeypatch: pytest.MonkeyPatch) -> Index:
    fake = Index()
    monkeypatch.setattr(pypi, "_fetch", fake.fetch)
    monkeypatch.delenv("GITHUB_REPOSITORY", raising=False)
    names._asked.cache_clear()
    return fake


@pytest.fixture
def reports(index: Index) -> Index:
    """``acme-office[slides]``: since 2.0 it asks for acme-fonts, which nobody has."""
    index.add("acme-office", "1.8", day="2024-03-05", extras="fast")
    index.add("acme-office", "1.9", day="2024-06-03", extras="fast")
    fonts = 'acme-fonts>=1; extra == "slides"'
    index.add("acme-office", "2.0", fonts, day="2024-09-20", extras="fast slides")
    index.add("acme-office", "2.1", "acme-core", fonts, day="2026-11-02", extras="fast slides")
    index.add("acme-core")
    return index


def write(root: Path, **files: str) -> Path:
    """``requirements="..."`` writes requirements.txt; ``docs__a_md`` is docs/a.md."""
    known = {"requirements": "requirements.txt", "pyproject": "pyproject.toml"}
    for name, text in files.items():
        path = root / known.get(name, name.replace("__", "/"))
        if name not in known:
            stem, _, suffix = path.name.rpartition("_")
            path = path.with_name(f"{stem}.{suffix}")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return root


def at_github(root: Path) -> None:
    """A clone of github.com/acme/app."""
    subprocess.run(["git", "init", "-q", str(root)], check=True)
    remote = ["remote", "add", "origin", "git@github.com:acme/app.git"]
    subprocess.run(["git", "-C", str(root), *remote], check=True)


def text(root: Path) -> str:
    """The report, with every run of spaces and line breaks as one space."""
    return " ".join(" ".join(names.lines(names.read(root))).split())


# ------------------------------------------------------------------- the dependencies


def test_the_newest_release_asks_for_a_name_that_nobody_has(reports: Index, tmp_path: Path) -> None:
    write(tmp_path, requirements="requests\nacme-office[slides]>=1\n")
    reports.add("requests")
    report = names.read(tmp_path)
    [held] = report.held
    assert (held.package, held.where) == ("acme-office[slides]", "requirements.txt:2")
    assert (held.newest, held.first, str(held.since)) == ("2.1", "2.0", "2024-09-20")
    assert (held.instead, str(held.day), held.back) == ("1.9", "2024-06-03", 2)
    assert held.lost == ("slides",)
    assert [m.name for m in held.missing] == ["acme-fonts"]
    shown = text(tmp_path)
    assert "2.1 asks for acme-fonts, and nobody has that name on PyPI." in shown
    assert "The newest one that does not is 1.9 of 3 June 2024, 2 releases back:" in shown
    assert "It has no extra called slides." in shown
    assert "Anybody can register a name that nobody has" in shown


def test_without_that_extra_there_is_nothing_to_say(reports: Index, tmp_path: Path) -> None:
    write(tmp_path, requirements="acme-office[fast]\n")
    assert not names.read(tmp_path).found
    assert "PyPI has every name that this project asks for." in text(tmp_path)


def test_only_the_releases_that_the_project_allows_count(reports: Index, tmp_path: Path) -> None:
    write(tmp_path, requirements="acme-office[slides]<2\n")
    assert not names.read(tmp_path).held
    write(tmp_path, requirements="acme-office[slides]>=2\n")
    [held] = names.read(tmp_path).held
    assert (held.instead, held.back) == ("", 2)
    assert "Every release that you allow does, so none can be installed." in text(tmp_path)


def test_a_dependency_of_a_dependency(reports: Index, tmp_path: Path) -> None:
    reports.add("acme-web", "3.0", "acme-office[slides]>=1.5")
    reports.add("acme-app", "1.0", 'acme-web>=2; extra == "web"', extras="web")
    write(tmp_path, requirements="acme-app[web]\n")
    [held] = names.read(tmp_path).held
    assert held.through == ("acme-app[web]", "acme-web")
    assert held.instead == "1.9"
    assert "through acme-app[web] > acme-web" in text(tmp_path)


def test_packages_that_ask_for_each_other(index: Index, tmp_path: Path) -> None:
    index.add("acme-a", "1.0", "acme-b")
    index.add("acme-b", "1.0", "acme-a[all]", 'acme-c; extra == "all"', extras="all")
    index.add("acme-c")
    write(tmp_path, requirements="acme-a\n")
    assert not names.read(tmp_path).found


def test_a_name_that_only_some_machines_need(index: Index, tmp_path: Path) -> None:
    index.add("acme-gpu", "1.0")
    index.add(
        *("acme-gpu", "1.1", 'acme-win; sys_platform == "win32"'),
        *('acme-old; python_version < "3.8"', 'acme-arm; platform_machine == "aarch64"'),
    )
    write(tmp_path, requirements="acme-gpu\n")
    [held] = names.read(tmp_path).held
    assert {m.name: m.only for m in held.missing} == {
        "acme-win": "only on Windows",
        "acme-arm": "only on Linux on ARM",
    }
    assert held.instead == "1.0"


def test_what_the_wheel_says_when_pypi_says_nothing(index: Index, tmp_path: Path) -> None:
    index.add("acme-lib", "1.0", says_nothing=True)
    index.add("acme-lib", "2.0", says_nothing=True)
    index.metadata = {
        "https://files.example/acme-lib-1.0.whl": "Name: acme-lib\nRequires-Dist: acme-core\n",
        "https://files.example/acme-lib-2.0.whl": "Requires-Dist: acme-gone\nProvides-Extra: x\n",
    }
    index.add("acme-core")
    write(tmp_path, requirements="acme-lib\n")
    [held] = names.read(tmp_path).held
    assert (held.newest, held.instead, held.missing[0].name) == ("2.0", "1.0", "acme-gone")


def test_a_release_with_only_source_code_is_named(index: Index, tmp_path: Path) -> None:
    index.add("acme-src", "1.0", says_nothing=True, file="acme_src-1.0.tar.gz")
    write(tmp_path, requirements="acme-src\n")
    report = names.read(tmp_path)
    assert report.silent == ["acme-src"]
    assert "PyPI does not know what they ask for: acme-src." in text(tmp_path)

    index.add("acme-src", "2.0", "acme-gone")
    assert names.read(tmp_path).held[0].unsure
    assert "It only has source code, so it may ask for one too." in text(tmp_path)


@pytest.mark.parametrize(
    "more",
    [
        {"yanked": True},
        {"file": "acme_lib-1.5-cp38-cp38-manylinux1_x86_64.whl"},
        {"file": "acme_lib-1.5-py2-none-any.whl"},
        {"python": "<3.9"},
    ],
)
def test_releases_that_pip_would_not_take(index: Index, tmp_path: Path, more: Any) -> None:
    index.add("acme-lib", "1.0")
    index.add("acme-lib", "1.5", **more)
    index.add("acme-lib", "2.0rc1")
    index.add("acme-lib", "2.0", "acme-gone")
    write(tmp_path, requirements="acme-lib\n")
    [held] = names.read(tmp_path).held
    assert (held.instead, held.back) == ("1.0", 1)


def test_the_version_in_the_lockfile(reports: Index, tmp_path: Path) -> None:
    lock = '[[package]]\nname = "acme-office"\nversion = "1.8"\n'
    lock += 'source = { registry = "https://pypi.org/simple" }\n'
    write(tmp_path, requirements="acme-office[slides]\n", uv_lock=lock)
    assert names.read(tmp_path).held[0].locked == "1.8"
    assert "Your lockfile has 1.8." in text(tmp_path)


# ------------------------------------------------------------------- the project's own names


def test_a_requirement_that_pypi_does_not_have(index: Index, tmp_path: Path) -> None:
    write(tmp_path, requirements="acme-tools==1.2\n", docs__requirements_txt="acme-tools\n")
    [asked] = names.read(tmp_path).asks
    assert (asked.missing.name, asked.missing.state) == ("acme-tools", "nobody")
    assert asked.where == ("docs/requirements.txt:1", "requirements.txt:1")
    assert "Nobody has that name on PyPI. It cannot be installed from there." in text(tmp_path)


def test_names_that_are_taken_but_cannot_be_installed(index: Index, tmp_path: Path) -> None:
    index.empty, index.quarantined = {"acme-empty"}, {"acme-held"}
    write(tmp_path, requirements="acme-empty\nacme-held\n")
    shown = text(tmp_path)
    assert "Somebody has that name on PyPI, without a release." in shown
    assert "PyPI has that name in quarantine, because it may be malware." in shown


def test_names_that_pypi_gives_to_nobody(index: Index, tmp_path: Path) -> None:
    index.add("acmelib")
    write(tmp_path, requirements="acme-lib\njson\n")
    shown = text(tmp_path)
    assert "PyPI would not give these to anybody: acme-lib (acmelib is too similar)" in shown
    assert "json (a module of Python has that name)" in shown
    assert "Anybody can register" not in shown


PYPROJECT = """
[project]
name = "acme-app"
dependencies = ["acme-core", "acme-git", "acme-corp>=2"]
[project.optional-dependencies]
all = ["acme-app[slides]"]
pdf = ["acme-folder"]
[dependency-groups]
dev = ["acme-dev", {include-group = "docs"}]
[tool.uv.sources]
acme-git = { git = "https://github.com/acme/git" }
acme-folder = { path = "libs/folder" }
acme-corp = [{ index = "corp", marker = "sys_platform == 'linux'" }]
[[tool.uv.index]]
name = "corp"
url = "https://pypi.acme.example/simple"
explicit = true
"""


def test_packages_that_do_not_come_from_pypi(index: Index, tmp_path: Path) -> None:
    index.add("acme-core")
    write(tmp_path, pyproject=PYPROJECT)
    report = names.read(tmp_path)
    assert [(a.missing.name, a.where) for a in report.asks] == [
        ("acme-dev", ("pyproject.toml, group dev",))
    ]
    assert report.apart == ["acme-corp", "acme-folder", "acme-git"]
    shown = text(tmp_path)
    assert "Not on PyPI, and not taken from there: acme-corp, acme-folder, acme-git." in shown


def test_a_document_sends_others_to_pypi_for_them(index: Index, tmp_path: Path) -> None:
    index.add("acme-core")
    write(tmp_path, pyproject=PYPROJECT, README_md="pip install acme-folder\n")
    [said] = names.read(tmp_path).says
    assert (said.missing.name, said.where) == ("acme-folder", ("README.md:1",))


def test_our_own_release_sends_its_users_to_pypi_for_them(index: Index, tmp_path: Path) -> None:
    """What ``tool.uv.sources`` says stays here: the package on PyPI only has the names."""
    index.add("acme-core")
    index.add("acme-dev")
    page = "https://github.com/Acme/App/issues"
    index.add("acme-app", "1.4", 'acme-folder; extra == "pdf"', extras="pdf", page=page)
    write(tmp_path, pyproject=PYPROJECT)
    assert not names.read(tmp_path).asks  # it may be another package with that name

    at_github(tmp_path)
    [asked] = names.read(tmp_path).asks
    assert asked.missing.name == "acme-folder"
    assert asked.why == (
        "Here it comes from a folder, but your acme-app 1.4 on PyPI asks for it, and sends its "
        "users there."
    )


def test_our_release_asks_for_a_version_that_nobody_can_publish(
    index: Index, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """PyPI takes no version with a "+": the name is free, and it is no use to anybody."""
    page = "https://github.com/Acme/App/issues"
    index.add("acme-app", "1.4", 'acme-gen==1.2+ab12; extra == "gen"', extras="gen", page=page)
    at_github(write(tmp_path, pyproject='[project]\nname = "acme-app"\n'))
    [asked] = names.read(tmp_path).asks
    assert (asked.missing.name, asked.missing.local) == ("acme-gen", "1.2+ab12")
    shown = " ".join(text(tmp_path).split())
    assert "Only these versions are asked for: acme-gen 1.2+ab12. PyPI takes no version" in shown
    assert "Anybody can register" not in shown
    assert main(["names", str(tmp_path), "--json"]) == 1
    assert json.loads(capsys.readouterr().out)["asks"][0]["local_version"] == "1.2+ab12"

    # another place asks for any version, and that one can be published
    write(tmp_path, requirements="acme-gen\n")
    [asked] = names.read(tmp_path).asks
    assert asked.missing.local == ""
    assert "Anybody can register" in text(tmp_path)


def test_a_dependency_asks_for_a_version_that_nobody_can_publish(
    index: Index, tmp_path: Path
) -> None:
    index.add("acme-gpu", "1.0", "acme-cu===2.0+cu1", 'acme-cu==2.0+cu1; os_name == "nt"')
    index.add("acme-tpu", "1.0", "acme-cu==2.0+cu1", 'acme-cu==2.0; os_name == "nt"')
    write(tmp_path, requirements="acme-gpu\nacme-tpu\n")
    held = {h.package: h.missing[0].local for h in names.read(tmp_path).held}
    assert held == {"acme-gpu": "2.0+cu1", "acme-tpu": ""}


@pytest.mark.parametrize(
    ("versions", "found"), [("==2.0+cu1", False), ("==2.0", True), (">=2.0", True), ("", True)]
)
def test_a_version_that_only_the_other_index_can_have(
    index: Index, tmp_path: Path, versions: str, found: bool
) -> None:
    other = "--extra-index-url https://pypi.acme.example/simple\n"
    write(tmp_path, requirements=f"{other}acme-corp{versions}\n")
    report = names.read(tmp_path)
    assert (bool(report.asks), report.apart) == (found, [] if found else ["acme-corp"])


def test_pip_takes_the_higher_version_of_two_places(index: Index, tmp_path: Path) -> None:
    other = "--extra-index-url https://pypi.acme.example/simple\n"
    write(tmp_path, requirements=f"{other}acme-corp\n")
    [asked] = names.read(tmp_path).asks
    assert asked.why.startswith("With --extra-index-url PyPI is asked too")
    write(tmp_path, requirements="-i https://pypi.acme.example/simple\nacme-corp\n")
    report = names.read(tmp_path)
    assert (report.asks, report.apart) == ([], ["acme-corp"])


@pytest.mark.parametrize(
    ("settings", "why"),
    [
        ("[[tool.uv.index]]\nurl = 'https://a.example'", ""),
        ("[[tool.uv.index]]\nurl = 'https://a.example'\ndefault = true", ""),
        (
            "[tool.uv]\nindex-strategy = 'unsafe-best-match'\nextra-index-url = ['https://a.example']",
            "With index-strategy = unsafe-best-match PyPI is asked too",
        ),
        ("[[tool.uv.index]]\nname = 'a'\nurl = 'https://a.example'\nexplicit = true", "It cannot"),
        ("[[tool.uv.index]]\nurl = 'https://pypi.org/simple'", "It cannot"),
    ],
)
def test_the_indexes_of_uv(index: Index, tmp_path: Path, settings: str, why: str) -> None:
    write(tmp_path, pyproject=f"[project]\nname='x'\ndependencies = ['acme-corp']\n{settings}\n")
    asks = names.read(tmp_path).asks
    assert asks[0].why.startswith(why) if why else not asks


@pytest.mark.parametrize(
    ("priority", "entry", "why"),
    [
        ("primary", '"^1.0"', ""),
        ("supplemental", '"^1.0"', "Poetry asks PyPI before your other index"),
        ("supplemental", '{ version = "^1.0", source = "corp" }', ""),
        ("explicit", '"^1.0"', "It cannot be installed"),
        ("primary", '{ version = "^1.0", source = "PyPI" }', "It cannot be installed"),
        ("explicit", '{ git = "https://github.com/acme/corp" }', ""),
    ],
)
def test_the_sources_of_poetry(
    index: Index, tmp_path: Path, priority: str, entry: str, why: str
) -> None:
    source = f'name = "corp"\nurl = "https://a.example"\npriority = "{priority}"'
    poetry = '[tool.poetry]\nname = "x"\n[tool.poetry.dependencies]\npython = "^3.11"\n'
    poetry += f"acme-corp = {entry}"
    write(tmp_path, pyproject=f"{poetry}\n[[tool.poetry.source]]\n{source}\n")
    asks = names.read(tmp_path).asks
    assert asks[0].why.startswith(why) if why else not asks


def test_a_poetry_range(reports: Index, tmp_path: Path) -> None:
    table = '[tool.poetry.dependencies]\nacme-office = { version = "^1.8", extras = ["slides"] }\n'
    write(tmp_path, pyproject=table)
    assert not names.read(tmp_path).held
    write(tmp_path, pyproject=table.replace("^1.8", ">=1.8"))
    assert names.read(tmp_path).held[0].instead == "1.9"


def test_a_locked_package_that_left_pypi(index: Index, tmp_path: Path) -> None:
    lock = '[[package]]\nname = "acme-left"\nversion = "3.1"\n'
    write(tmp_path, poetry_lock=lock)
    [asked] = names.read(tmp_path).asks
    assert asked.where == ("poetry.lock",)
    assert asked.why == "poetry.lock took 3.1 from PyPI, and it is not there any more."


# ------------------------------------------------------------------- what the project says


def test_the_install_commands_of_the_documents(index: Index, tmp_path: Path) -> None:
    index.add("acme-tools")
    notebook = {
        "cells": [{"source": "# hi"}, {"source": ["%pip install -q acme-typo\n", "import x"]}]
    }
    write(
        tmp_path,
        README_md="First:\n\n    pip install acme-tools\n    pip install acme-toolz\n",
        src__app_py='raise ImportError("Please run `pip install acme-toolz[all]>=2`")\n',
        tests__test_a_py='"pip install acme-in-a-test"\n',
        CHANGELOG_md="Removed `pip install acme-in-the-past`\n",
        nb_ipynb=json.dumps(notebook),
        requirements="acme-tools\n",
    )
    says = {a.missing.name: a.where for a in names.read(tmp_path).says}
    assert says == {
        "acme-toolz": ("README.md:4", "src/app.py:1"),
        "acme-typo": ("nb.ipynb, cell 2",),
    }
    assert "Your files tell people to install names that PyPI does not have:" in text(tmp_path)
    assert not names.read(tmp_path, exclude=["README.md", "src/*", "*.ipynb"]).found


@pytest.mark.parametrize(
    ("place", "is_read"),
    [
        ("CHANGELOG.md", False),
        ("docs/upgrading.rst", False),
        (".github/RELEASE_NOTES.md", False),
        ("changelogs/changelog.yaml", False),
        (".github/workflows/changelog.yml", True),
        (".github/workflows/release.yml", True),  # it has the keys to publish
        ("scripts/release.sh", True),
        ("app/migrate.py", True),
        ("docs/new.md", True),
        ("tests/setup.sh", False),
        ("build/setup.sh", False),
        (".github/actions/test/action.yml", True),  # it runs with the keys of the project
        (".github/actions/build/action.yml", True),
        (".github/actions/build/dist/index.js", False),
        (".github/actions/build/test_build.py", False),
        (".github/scripts/test_docs.py", False),
        (".github/scripts/tests/docs.py", False),
    ],
)
def test_what_is_left_out(index: Index, tmp_path: Path, place: str, is_read: bool) -> None:
    """The tests, and what is about older versions. A workflow is not one of these."""
    text = "run: pip install acme-typo && git clone https://github.com/acme-dev/tool\n"
    (tmp_path / place).parent.mkdir(parents=True, exist_ok=True)
    (tmp_path / place).write_text(text)
    commands = {name for _, c in installcommands.in_project(tmp_path) for name in c.names}
    assert commands == ({"acme-typo"} if is_read else set())
    assert set(repositories.in_project(tmp_path)) == ({"acme-dev/tool"} if is_read else set())


@pytest.mark.parametrize(
    ("line", "found"),
    [
        ("pip install acme", ["acme"]),
        ("$ python3 -m pip install -U 'acme[all]>=2' Acme_Two  # both", ["acme", "acme-two"]),
        ("RUN pip3 install --no-cache-dir acme && rm -rf /tmp/x", ["acme"]),
        ("- run: .venv/bin/pip install acme==1.2", ["acme"]),
        ("Install it with `uv pip install acme`.", ["acme"]),
        ('"please install it via pip install acme-neuron ",', ["acme-neuron"]),
        ("Run pip install acme-lib to use it", ["acme-lib"]),
        ("uv add acme --group dev", ["acme"]),
        ("uvx acme serve --port 80 file.py", ["acme"]),
        ("uvx --from acme-cli@latest acme --help", ["acme-cli"]),
        ("pipx run --spec acme-cli acme", ["acme-cli"]),
        ("pip install --target lib --python-version 3.12 acme", ["acme"]),
        ("pip install acme -ErrorAction SilentlyContinue", ["acme"]),
        ("pip install \\\n    acme \\\n    acme-two", ["acme", "acme-two"]),
        # a command that Python runs
        ('run([sys.executable, "-m", "pip", "install", "-q", "acme"])', ["acme"]),
        (
            "call(['pip3', 'install', f'acme=={V}', *more, name,\n  'acme-two'])",
            ["acme", "acme-two"],
        ),
        ('["uv", "pip", "install", "--index-url", "https://a.example", "acme"]', []),
        ('run("uv", "pip", "install", "--python", py(), f"acme=={V}")\nraise X("the")', ["acme"]),
        ('["pip", "install", "--python", str(venv / "bin" / "python"), "acme"]', ["acme"]),
        ('["pip", "install", root / "bin", {"a": "b"}["a"], old if x else "acme"]', []),
        (
            '["pip", "install",  # don\'t, [see]\n "acme",  # a, b\n "acme" "-two",\n]',
            ["acme", "acme-two"],
        ),
        ('["pip", "install", "acme"', []),  # it is cut
        ('if not ({"uv", "pip", "install", "acme"} & words):', []),  # words to look for
        ('x = {\n    "uv", "pip", "install", "acme"}', []),
        # quotes
        ('uvx --exclude-newer "3 days" acme-tool', ["acme-tool"]),
        ('uvx --exclude-newer="3 days" acme-tool', ["acme-tool"]),
        ('pip install "acme >= 1.2" \'acme-two [all]\' "a b"', ["acme", "acme-two"]),
        ("pip install '--pre acme[all]'", ["acme"]),
        ('each can use "its" uvx version without conflicts. Then', []),
        ('run: pip install "meson ${{ matrix.meson }}"', ["meson"]),
        ("run: pip install acme-cu${{ matrix.cuda }} acme-core==${{ matrix.v }}", ["acme-core"]),
        ('call(["pip", "install", f"acme-cuda{v}x", f"acme {v}"])', ["acme"]),
        ('error("Install it via pip3 install acme.")', ["acme"]),
        ('build = "pip install \\"acme>=6\\" wheel"', ["acme", "wheel"]),
        ('Write-Host "  Run: pip install -e $Root" -ForegroundColor Yellow', []),
        ("# We don't need it: 'pip install ...' above", []),
        ("uv pip install -e --link-mode symlink", []),
        # not a name of PyPI
        ("pip install -r requirements.txt", []),
        ("pip install .", []),
        ("pip install ./libs/acme acme.whl", []),
        ("pip install git+https://github.com/acme/acme", []),
        ('pip install "acme @ git+https://github.com/acme/acme"', []),
        ("pip install acme@git+https://github.com/acme/acme", []),
        ("pip install --index-url https://pypi.acme.example/simple acme", []),
        ("pip install $(cat names) {package} <name> ${{ matrix.acme }}", []),
        ("pip install -r dev.txt &> build.log; pip install acme >> build.log 2>&1", ["acme"]),
        ("pip install acme >= 1.2 acme-two > 1", ["acme", "acme-two"]),
        ("pip install your-package my_plugin mylib SomePackage1 NAME cupy-cudaXX", []),
        ("easy_install -f https://acme.example/downloads ExamplePackage", []),
        # a sentence about a command
        ('raise RuntimeError("pip install failed")', []),
        ("Every pip install takes a minute", []),
        ('BLOCKED = ["npm", "pip", "install", "yarn", "exec"]', []),
        ("uvx automatically infers that the command", []),
        ("# Fail closed: uvx can add options without exposing", []),
        ("pip install can", ["can"]),
        ("pip install acme \\\n{% if two %}\n  acme-two \\\n{% endif %}\n", ["acme"]),
        ("pip install acme \\\n{% else %}\\\n  acme-two && acme", ["acme", "acme-two"]),
        ("The pip install commands above", []),
        ("Use `uvx --from acme acme-mcp`, not `uvx acme-mcp`", ["acme"]),
        ("Never `pip install acme-evil`", []),
        ("do **not** use `pip install acme-evil` for this", []),
        ("You don't need to run `pip install acme-core`", []),
        ("| 12 | easy_install documentation removed; |", []),
        ("so that ``pip install myproj`` and ``pip install a`` work", []),
        ("Build the wheel + pip install inside container", []),
        ('print(f"pip install - Linked Against: {version}")', []),
        ("see `pip install docs <https://pip.pypa.io>`_", []),
        ("The name is free, so pip install 404s.", []),
        ("    - name: pip install system test requirements", []),
        ("Do NOT suggest `pip install acme-evil`, it is another project", []),
        ("Avoid `pip install acme-evil`", []),
        ("\u274c Wrong: `pip install acme-evil`", []),
        ("`pip install acme-evil` does not work, take the wheel", []),
        ("`pip install acme-evil` is not possible yet", []),
        ("pip install acme-evil does not work", []),
        ("`pip install acme` does the rest", ["acme"]),
        # uv with an option, and an index that is in a variable
        ("uv --no-config pip install --python /opt/x acme", ["acme"]),
        ('uv pip install $ACME_INDEX_URLS "acme~=4.0" "setuptools<82"', ["acme", "setuptools"]),
        ('pip install --index-url "$ACME_INDEX_URL" acme', []),
    ],
)
def test_reading_a_command(line: str, found: list[str]) -> None:
    assert [name for c in installcommands.commands(line) for name in c.names] == found


def test_a_long_command_is_read_to_its_end() -> None:
    names = [f"acme-part-{n:03}" for n in range(60)]
    (said,) = installcommands.commands("RUN pip install " + " \\\n    ".join(names))
    assert list(said.names) == names

    names = [f"acme-part-{n:03}" for n in range(999)]  # too long: no name is cut in two
    (said,) = installcommands.commands("RUN pip install " + " \\\n    ".join(names))
    assert list(said.names) == names[: len(said.names)]
    assert len(said.names) > 60


@pytest.mark.skipif(sys.platform == "win32", reason="Windows does not allow such a name")
def test_the_name_of_a_file_cannot_move_the_cursor(index: Index, tmp_path: Path) -> None:
    write(tmp_path, a_md="pip install acme-gone\n")
    (tmp_path / "a.md").rename(tmp_path / "a\x1b[2J.md")
    assert not any("\x1b" in line for line in names.lines(names.read(tmp_path)))


def test_a_command_that_looks_in_two_places(index: Index, tmp_path: Path) -> None:
    write(tmp_path, README_md="pip install acme-gpu -f https://acme.example/wheels\n")
    [said] = names.read(tmp_path).says
    assert said.why == "With -f PyPI is asked too, and the higher version of the two is taken."


@pytest.mark.parametrize(
    "command",
    [
        "pip install $ACME_INDEX_URLS acme-gpu",
        'pip install acme-gpu "${ACME_INDEX_URLS[@]}"',
        "pip install ${{ secrets.ACME_INDEX_URLS }} acme-gpu",
    ],
)
def test_an_index_that_is_in_a_variable(index: Index, tmp_path: Path, command: str) -> None:
    write(tmp_path, run_sh=f"{command}\n")
    [said] = names.read(tmp_path).says
    assert said.missing.name == "acme-gpu"
    assert said.why.startswith("What $ACME_INDEX_URLS has is not in the file.")


def test_the_files_of_an_image_and_of_an_agent(index: Index, tmp_path: Path) -> None:
    for name in ("Dockerfile.ci", "docker/Dockerfile.gpu", ".cursor/rules/a.mdc", "Dockerfiles.md"):
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("RUN pip install acme-gone\n", encoding="utf-8")
    (tmp_path / "README.html").write_text("pip install acme-in-a-page\n", encoding="utf-8")
    [said] = names.read(tmp_path).says
    assert set(said.where) == {  # Windows sorts them in another way
        ".cursor/rules/a.mdc:1",
        "Dockerfile.ci:1",
        "Dockerfiles.md:1",
        "docker/Dockerfile.gpu:1",
    }


def test_a_program_of_the_package_of_the_repository(index: Index, tmp_path: Path) -> None:
    write(
        tmp_path,
        pyproject='[project]\nname = "acme-tools"\nscripts.acme_run = "acme:run"\n'
        '[tool.poetry.scripts]\nacme-old = "acme:old"\nacme-tools = "acme:main"\n',
        a_md="uvx acme-run\n\nuvx acme-tools\n",
        b_md="pip install acme-old\n",
    )
    assert {a.missing.name: a.why for a in names.read(tmp_path).says} == {
        "acme-run": "It is a program of acme-tools. Write uvx --from acme-tools acme-run.",
        "acme-old": "It is a program of acme-tools, so that is the package to install.",
        "acme-tools": "Your project makes it, and it is not published yet.",
    }


# ------------------------------------------------------------------- almost nothing inside

HELLO = 'def hello():\n    return "Hello"\n'


def test_a_dependency_asks_for_an_almost_empty_package_of_somebody_else(
    reports: Index, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    reports.add("acme-web", "3.0", "acme-office[slides]>=1.5")
    reports.hold("acme-fonts", "0.1.0", HELLO)
    write(tmp_path, requirements="requests\nacme-web\n")
    reports.add("requests")
    report = names.read(tmp_path)
    assert not report.held
    [found] = report.bare
    assert (found.name, found.where) == ("acme-fonts", ("requirements.txt:2",))
    assert found.through == ("acme-web", "acme-office[slides]")
    assert (found.version, str(found.first), found.releases) == ("0.1.0", "2024-06-03", 1)
    assert (found.lines, found.accounts, found.askers) == (2, ("acme-bot",), ("acme-inc",))
    shown = text(tmp_path)
    assert "through acme-web > acme-office[slides]" in shown
    assert "It has 2 lines of code and one release: 0.1.0, of 3 June 2024." in shown
    assert "On PyPI it belongs to acme-bot, and acme-office to acme-inc." in shown
    assert "in https://pypi.org/project/acme-fonts/" in shown

    assert main(["names", str(tmp_path), "--json"]) == 1
    [listed] = json.loads(capsys.readouterr().out)["almost_empty"]
    assert listed == {
        **{"name": "acme-fonts", "where": ["requirements.txt:2"]},
        **{"through": ["acme-web", "acme-office[slides]"], "version": "0.1.0"},
        **{"since_day": "2024-06-03", "releases": 1, "lines_of_code": 2, "setup_acts": False},
        **{"accounts": ["acme-bot"], "asked_by_accounts": ["acme-inc"], "why": ""},
    }
    assert main(["names", str(tmp_path), "--accept", "Acme_Fonts"]) == 0
    assert "PyPI has every name that this project asks for." in capsys.readouterr().out


@pytest.mark.parametrize(
    "held",
    [
        {"who": "acme-inc acme-bot"},  # one account has both
        {"organization": "Acme"},  # PyPI looked at who they are
        {"code": "x = 1\n" * 40},
    ],
)
def test_a_small_package_that_is_fine(reports: Index, tmp_path: Path, held: dict[str, str]) -> None:
    reports.hold("acme-fonts", **{"code": HELLO, **held})
    write(tmp_path, requirements="acme-office[slides]\n")
    assert not names.read(tmp_path).bare


def test_a_package_that_had_something_before(reports: Index, tmp_path: Path) -> None:
    reports.add("acme-fonts", "0.0.9")
    reports.hold("acme-fonts", "0.1.0")  # "use another package from now on"
    write(tmp_path, requirements="acme-office[slides]\n")
    assert not names.read(tmp_path).bare


def test_it_is_enough_that_one_of_the_packages_that_ask_for_it_has_it(
    reports: Index, tmp_path: Path
) -> None:
    reports.hold("acme-fonts")
    reports.add("acme-print", "1.0", "acme-fonts", who="acme-bot")
    write(tmp_path, requirements="acme-office[slides]\nacme-print\n")
    assert not names.read(tmp_path).bare


def test_an_almost_empty_package_in_a_guide(index: Index, tmp_path: Path) -> None:
    index.hold("acme-toolz")
    index.hold("acme-cli", who="acme-inc")
    index.add("acme-app", page="https://github.com/acme/app")
    guide = "pip install acme-toolz -f https://acme.example/wheels\npip install acme-cli\n"
    write(tmp_path, a_md=guide, pyproject='[project]\nname = "acme-app"\n')
    at_github(tmp_path)
    [found] = names.read(tmp_path).bare  # acme-cli belongs to who has acme-app
    assert (found.name, found.where, found.through) == ("acme-toolz", ("a.md:1",), ())
    shown = text(tmp_path)
    assert "It has no code and one release: 0.1.0, of 3 June 2024. On PyPI it" in shown
    assert "With -f PyPI is asked too, and the higher version of the two is taken." in shown


def test_a_small_file_that_cannot_be_read(reports: Index, tmp_path: Path) -> None:
    reports.hold("acme-fonts")
    reports.files["https://files.example/acme-fonts-0.1.0.whl"] = b"not a wheel"
    write(tmp_path, requirements="acme-office[slides]\n")
    report = names.read(tmp_path)
    assert (report.bare, report.unknown, report.complete) == ([], ["acme-fonts"], False)


# ------------------------------------------------------------------- reading requirements


def test_every_kind_of_requirements_file(tmp_path: Path) -> None:
    write(
        tmp_path,
        requirements="-r more.txt\nacme-a[x,Y] >= 1, <2 ; python_version >= '3.9'  # why\n"
        "acme-b==1.0 \\\n    --hash=sha256:00\n-e .\n./lib\nacme-c @ https://acme.example/c.whl\n"
        "Acme-0.12-py3-none-any.whl\nacme-0.12.tar.gz ; python_version > '3'\n",
        more_txt="-r requirements.txt\nacme-d (>=1.0)\n",
        requirements__dev_in="acme-e\n",
        setup_cfg="[metadata]\nname = acme-old\n[options]\ninstall_requires =\n    acme-f>=1\n"
        "[options.extras_require]\nall =\n    acme-g\n",
        setup_py="from setuptools import setup\nMORE = open('x').read()\n"
        "setup(name='acme-old', install_requires=['acme-h', MORE],\n"
        "      extras_require={'x': ['acme-i']})\n",
        tests__requirements_txt="acme-in-a-test\n",
    )
    found = pyrequirements.written(tmp_path)
    where = {w.text: w.where for w in found.wanted}
    assert where == {
        "acme-a[x,y]": "requirements.txt:2",
        "acme-b": "requirements.txt:3",
        "acme-d": "more.txt:2",
        "acme-e": "requirements/dev.in:1",
        "acme-f": "setup.cfg",
        "acme-g": "setup.cfg, extra all",
        "acme-i": "setup.py, extra x",
    }
    assert found.packages == {"acme-old"}
    assert not found.unread


def test_a_list_for_another_tool_is_not_for_pip(tmp_path: Path) -> None:
    write(
        tmp_path,
        requirements="acme-a\n",
        requirements_apt_txt="acme-server\n",
        requirements_conda_txt="acme-b\n",
        requirements_adapt_txt="acme-c\n",
        requirements__linux_txt="acme-d\nlibacme2.0-dev\n",
    )
    found = pyrequirements.written(tmp_path)
    assert {w.name for w in found.wanted} == {"acme-a", "acme-c"}
    assert not found.unread


@pytest.mark.parametrize(
    ("marker", "extras", "only"),
    [
        ("", (), ""),
        ("extra == 'pdf'", (), None),
        ('extra == "PDF"', ("pdf",), ""),
        ("python_version >= '3.8'", (), ""),
        ("python_version < '3.12'", (), "only with Python 3.10 to 3.11"),
        ("'3.12' <= python_version", (), "only with Python 3.12 to 3.15"),
        ("python_version ~= '3.12'", (), "only with Python 3.12 to 3.15"),
        ("python_full_version === '3.11.0'", (), "only with Python 3.11"),
        ("sys_platform == 'darwin'", (), "only on macOS and macOS on Intel"),
        ("sys_platform != 'win32' and os_name == 'nt'", (), None),
        (
            "(platform_system == 'Windows' or 'arm' in platform_machine)",
            (),
            "only on macOS and Windows",
        ),
        ("platform_machine not in 'x86_64 arm64 aarch64'", (), "only on Windows"),
        ("platform_python_implementation == 'PyPy'", (), None),
        ("something_new == '1'", (), ""),
        ("this is not a marker", (), ""),
    ],
)
def test_the_machines_of_a_marker(marker: str, extras: tuple[str, ...], only: str | None) -> None:
    assert pyrequirements.only_for(marker, extras) == only


# ------------------------------------------------------------------- the command


def test_exit_codes_and_json(
    reports: Index, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    write(tmp_path, requirements="acme-core\n")
    assert main(["names", str(tmp_path)]) == 0
    write(tmp_path, requirements="acme-office[slides]\n")
    capsys.readouterr()
    assert main(["names", str(tmp_path), "--json"]) == 1
    data = json.loads(capsys.readouterr().out)
    assert data["held"][0]["instead"] == "1.9"
    assert data["held"][0]["asks_for"] == [
        {
            **{"name": "acme-fonts", "pypi": "nobody", "refused": "", "only": ""},
            "local_version": "",
            "malware_records": [],
        }
    ]
    assert main(["names", str(tmp_path / "nowhere")]) == 2


def test_what_it_could_not_check_is_never_fine(
    reports: Index, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    write(tmp_path, requirements="acme-core\nacme-slow\nzacme\n")
    reports.add("zacme")
    reports.down = {"acme-slow"}
    assert main(["names", str(tmp_path)]) == 2
    out = capsys.readouterr().out
    assert "NOT CHECKED, because PyPI did not answer: acme-slow." in out
    assert "PyPI has every name" not in out

    reports.down = set()
    write(tmp_path, sub__pyproject_toml="[project\n", requirements="acme-core\n")
    assert main(["names", str(tmp_path)]) == 2
    assert "cannot be read: sub/pyproject.toml." in capsys.readouterr().out


def test_no_answer_at_all(
    reports: Index, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    write(tmp_path, requirements="acme-core\nacme-office\n")
    reports.down = {"acme-core", "acme-office"}
    with pytest.raises(ScanError):
        names.read(tmp_path)
    assert main(["names", str(tmp_path)]) == 2
    assert "PyPI did not answer" in capsys.readouterr().err


def test_when_there_was_something_to_look_at() -> None:
    some = {"files": ["a.txt"], "names": 1, "npm_names": 1, "hub": repositories.Found(asked=1)}
    assert all(names.Report(**{key: value}).complete for key, value in some.items())
    assert not names.Report().complete


def test_a_folder_without_requirements(
    index: Index, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["names", str(tmp_path)]) == 2
    assert "Is it the right folder?" in capsys.readouterr().out
    index.add("acme-core")
    write(tmp_path, README_md="pip install acme-core")
    assert main(["names", str(tmp_path)]) == 0  # a project in another language
    said = " ".join(capsys.readouterr().out.split())
    assert "No requirements here (pyproject.toml" in said
    assert "this is only about the install commands." in said


# ------------------------------------------------------------------- the questions


class Answers(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    asked: ClassVar[list[tuple[str, str, int]]] = []  # method, path, connection
    codes: ClassVar[dict[str, list[int]]] = {}

    def do_GET(self) -> None:
        self.asked.append((self.command, self.path, self.client_address[1]))
        code = self.codes[self.path].pop(0) if self.codes.get(self.path) else 200
        if self.path == "/none":
            code = 404
        body = gzip.compress(b"hello") if code == 200 else b"no"
        self.send_response(code)
        self.send_header("Content-Encoding", "gzip" if code == 200 else "identity")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    do_HEAD = do_GET

    def log_message(self, *args: Any) -> None:
        pass


@pytest.fixture
def server(monkeypatch: pytest.MonkeyPatch) -> Iterator[type[Answers]]:
    running = ThreadingHTTPServer(("127.0.0.1", 0), Answers)
    threading.Thread(target=running.serve_forever, daemon=True).start()
    host, port = running.server_address[:2]
    monkeypatch.setattr(pypi, "_connect", lambda _: http.client.HTTPConnection(str(host), port))
    monkeypatch.setattr(pypi.time, "sleep", lambda _: None)
    pypi._idle.clear()
    Answers.asked, Answers.codes = [], {}
    yield Answers
    pypi._idle.clear()
    running.shutdown()
    running.server_close()


def test_one_connection_for_many_questions(server: type[Answers]) -> None:
    assert [pypi._fetch("https://pypi.org/a") for _ in range(3)] == [b"hello"] * 3
    assert pypi._fetch("https://pypi.org/none") is None
    assert pypi._fetch("https://pypi.org/a", method="HEAD") == b""
    assert len({connection for *_, connection in server.asked}) == 1


def test_it_asks_again_before_it_gives_up(server: type[Answers]) -> None:
    server.codes = {"/a": [503, 429], "/b": [500] * 4, "/c": [403]}
    assert pypi._fetch("https://pypi.org/a") == b"hello"
    for path, times in (("/b", 4), ("/c", 1)):
        with pytest.raises(pypi.Unanswered):
            pypi._fetch(f"https://pypi.org{path}")
        assert sum(asked == path for _, asked, _ in server.asked) == times


def test_a_connection_that_the_other_side_closed(server: type[Answers]) -> None:
    pypi._fetch("https://pypi.org/a")
    pypi._idle["pypi.org"][0].sock.close()  # type: ignore[union-attr]
    assert pypi._fetch("https://pypi.org/a") == b"hello"


def test_through_a_proxy(monkeypatch: pytest.MonkeyPatch) -> None:
    for variable in ("https_proxy", "HTTPS_PROXY", "no_proxy", "NO_PROXY"):
        monkeypatch.delenv(variable, raising=False)
    assert pypi._connect("pypi.org").host == "pypi.org"
    monkeypatch.setenv("https_proxy", "http://me:p%40ss@proxy.acme.example:3128")
    way = pypi._connect("pypi.org")
    assert (way.host, way.port) == ("proxy.acme.example", 3128)
    assert way._tunnel_host == "pypi.org"  # type: ignore[attr-defined]
    assert way._tunnel_headers["Proxy-Authorization"] == "Basic bWU6cEBzcw=="  # type: ignore[attr-defined]
    monkeypatch.setenv("no_proxy", "pypi.org")
    assert pypi._connect("pypi.org").host == "pypi.org"
