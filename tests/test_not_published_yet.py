"""``depquiet names``: the packages that a project makes and that are not on PyPI or npm yet."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from depquiet import names, notyet
from depquiet.cli import main
from tests.test_names import Index, at_github, index, text, write  # noqa: F401
from tests.test_npm_names import Registries, package, registries  # noqa: F401

HERE = "https://github.com/acme/app"
NEW = """
[build-system]
requires = ["hatchling"]
[project]
name = "acme-new"
version = "0.1.0"
classifiers = ["Development Status :: 4 - Beta"]
[project.urls]
Source = "https://github.com/acme/app/tree/main/packages/new"
"""
CORE = """
[build-system]
requires = ["hatchling"]
[project]
name = "acme-core"
version = "1.0"
dependencies = ["acme-base"]
"""


@pytest.fixture
def python(index: Index, tmp_path: Path) -> Path:  # noqa: F811
    """A repository with acme-core, which is on PyPI, and acme-new, which is not."""
    index.add("acme-base")
    index.add("acme-core", page=HERE)
    at_github(tmp_path)
    return write(tmp_path, core__pyproject_toml=CORE, new__pyproject_toml=NEW)


def new(root: Path) -> list[tuple[str, str, tuple[str, ...]]]:
    return [(a.missing.name, a.missing.on, a.where) for a in names.read(root).new]


# ------------------------------------------------------------------- PyPI


def test_a_new_package_of_a_project_that_publishes_on_pypi(
    python: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert new(python) == [("acme-new", "PyPI", ("new/pyproject.toml",))]
    shown = text(python)
    assert "Your project makes these packages, and they are not on PyPI yet:" in shown
    assert "acme-new new/pyproject.toml Nobody has that name on PyPI. Whoever reads" in shown
    assert "a pending publisher of PyPI does not keep it" in shown
    assert '"Private :: Do Not Upload"' in shown
    assert "PyPI has every other name that this project asks for." in shown

    assert main(["names", str(python), "--json"]) == 0  # nobody asks for it yet
    [found] = json.loads(capsys.readouterr().out)["not_published_yet"]
    assert (found["name"], found["pypi"], found["why"]) == ("acme-new", "nobody", "")
    assert main(["names", str(python), "--accept", "Acme_New"]) == 0
    assert "PyPI has every name that this project asks for." in capsys.readouterr().out


@pytest.mark.parametrize(
    ("before", "after"),
    [
        ("Development Status :: 4 - Beta", "Private :: Do Not Upload"),
        ('classifiers = ["Development Status :: 4 - Beta"]', ""),
        ("github.com/acme/app", "github.com/acme/application"),
        ('[build-system]\nrequires = ["hatchling"]', ""),
        ("[project.urls]", "[tool.uv]\npackage = false\n[project.urls]"),
        ("[project.urls]", "[tool.poetry]\npackage-mode = false\n[project.urls]"),
    ],
)
def test_a_package_that_does_not_look_like_one_for_pypi(
    python: Path, before: str, after: str
) -> None:
    assert before in NEW
    write(python, new__pyproject_toml=NEW.replace(before, after))
    assert not new(python)


@pytest.mark.parametrize(
    "folder", ["examples", "docs", "tests", "lib/test-goldens", "my_templates"]
)
def test_a_package_that_is_only_there_to_be_seen(python: Path, folder: str) -> None:
    where = python / folder / "other" / "pyproject.toml"
    where.parent.mkdir(parents=True)
    where.write_text(NEW.replace("acme-new", "acme-shown"), encoding="utf-8")
    assert [name for name, *_ in new(python)] == ["acme-new"]


def test_a_part_of_another_package(python: Path) -> None:
    write(python, new__client__pyproject_toml=NEW.replace("new", "client"))
    assert [name for name, *_ in new(python)] == ["acme-client", "acme-new"]
    (python / "new" / "__init__.py").touch()
    assert [name for name, *_ in new(python)] == ["acme-new"]


def test_a_project_that_does_not_publish(index: Index, tmp_path: Path) -> None:  # noqa: F811
    index.add("acme-core", page="https://github.com/somebody/else")  # another one, with that name
    at_github(tmp_path)
    write(tmp_path, core__pyproject_toml=CORE, new__pyproject_toml=NEW)
    assert not new(tmp_path)


def test_a_package_on_pypi_that_will_ask_for_it(python: Path, index: Index) -> None:  # noqa: F811
    """It does not have to look like one for PyPI: the next release of acme-core sends people."""
    extra = '[project.optional-dependencies]\nfast = ["acme-new>=0.1"]\n'
    source = "[tool.uv.sources]\nacme-new = { workspace = true }\n"
    write(python, core__pyproject_toml=CORE + extra + source, new__pyproject_toml=CORE_LIKE_NEW)
    assert new(python) == [("acme-new", "PyPI", ("core/pyproject.toml, extra fast",))]
    shown = text(python)
    assert "acme-core asks for it, so its next release sends people there." in shown
    assert "Not on PyPI, and not taken from there" not in shown

    group = '[dependency-groups]\ndev = ["acme-new"]\n'  # nobody gets these with the package
    write(python, core__pyproject_toml=CORE + group + source)
    assert not new(python)
    assert "Not on PyPI, and not taken from there: acme-new." in text(python)


CORE_LIKE_NEW = CORE.replace("acme-core", "acme-new")


def test_a_guide_that_already_asks_for_it(python: Path) -> None:
    write(python, README_md="    pip install acme-new\n")
    report = names.read(python)
    assert not report.new
    [said] = report.says
    assert (said.missing.name, said.why) == ("acme-new", names._MINE)
    assert main(["names", str(python)]) == 1


def test_a_name_that_somebody_has_without_a_release(
    python: Path,
    index: Index,  # noqa: F811
) -> None:
    index.empty.add("acme-new")
    shown = text(python)
    assert "Somebody has that name on PyPI, without a release. Look whether that is you." in shown


# ------------------------------------------------------------------- npm

LIB: dict[str, Any] = {"version": "1.0.0", "repository": f"git+{HERE}.git"}


@pytest.fixture
def monorepo(registries: Registries, tmp_path: Path) -> Path:  # noqa: F811
    """A repository with acme-core, which is on npm, and acme-new, which is not."""
    registries.has["acme-core"] = {"repository": {"type": "git", "url": f"git+{HERE}.git"}}
    at_github(tmp_path)
    package(tmp_path, name="acme-root", private=True)
    package(tmp_path, "packages/core/package.json", name="acme-core", **LIB)
    package(tmp_path, "packages/new/package.json", name="acme-new", **LIB)
    return tmp_path


def test_a_new_package_of_a_project_that_publishes_on_npm(monorepo: Path) -> None:
    assert new(monorepo) == [("acme-new", "npm", ("packages/new/package.json",))]
    shown = text(monorepo)
    assert "Your project makes these packages, and they are not on npm yet:" in shown
    assert "publish a first version by hand, and soon" in shown
    assert '"private": true' in shown
    assert "PyPI and npm have every other name that this project asks for." in shown
    assert main(["names", str(monorepo)]) == 0


@pytest.mark.parametrize(
    "more",
    [
        {"private": True},
        {"version": None},
        {"repository": "https://github.com/acme/other"},
        {"repository": None},
        {"engines": {"vscode": "^1.90.0"}},
        {"publishConfig": {"registry": "https://npm.acme.example"}},
        {"name": "@acme/new"},  # nobody else can publish in that scope
    ],
)
def test_a_package_that_does_not_look_like_one_for_npm(
    monorepo: Path, more: dict[str, Any]
) -> None:
    package(monorepo, "packages/new/package.json", **{"name": "acme-new", **LIB, **more})
    assert not new(monorepo)


def test_a_package_that_says_how_to_publish_it(monorepo: Path) -> None:
    short = {"name": "acme-new", "version": "1.0.0", "repository": "git@github.com:acme/app.git"}
    package(monorepo, "packages/new/package.json", **short)
    assert [name for name, *_ in new(monorepo)] == ["acme-new"]
    there = {"name": "acme-new", "version": "0.0.0", "publishConfig": {"access": "public"}}
    package(monorepo, "packages/new/package.json", **there)
    assert [name for name, *_ in new(monorepo)] == ["acme-new"]
    (monorepo / ".npmrc").write_text("registry=https://npm.acme.example\n", encoding="utf-8")
    assert not new(monorepo)


def test_a_scope_that_nobody_has(monorepo: Path, registries: Registries) -> None:  # noqa: F811
    for name in ("@acme-labs/one", "@acme-labs/two"):
        package(monorepo, f"packages/{name[1:]}/package.json", name=name, **LIB)
    assert [name for name, *_ in new(monorepo)] == ["@acme-labs/one", "@acme-labs/two", "acme-new"]
    registries.scopes.add("acme-labs")
    assert [name for name, *_ in new(monorepo)] == ["acme-new"]


def test_a_project_that_has_nothing_on_npm(
    monorepo: Path,
    registries: Registries,  # noqa: F811
) -> None:
    registries.has["acme-core"] = {"repository": "https://github.com/somebody/else"}
    assert not new(monorepo)


def test_npm_does_not_answer(monorepo: Path, registries: Registries) -> None:  # noqa: F811
    registries.down.add("acme-new")
    report = names.read(monorepo)
    assert (report.new, report.unknown) == ([], ["acme-new"])
    assert main(["names", str(monorepo)]) == 2


def test_a_guide_that_already_runs_it(monorepo: Path) -> None:
    (monorepo / "README.md").write_text("    npx acme-new\n", encoding="utf-8")
    report = names.read(monorepo)
    assert [(a.missing.name, a.why) for a in report.says] == [("acme-new", names._MINE)]
    assert not report.new


def test_a_folder_that_is_not_a_clone(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("GITHUB_REPOSITORY", raising=False)
    assert not notyet.here(tmp_path)(["https://github.com/", "https://github.com/acme/app"])
