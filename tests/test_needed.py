"""The messages that say to install a module, without a command. Everything is invented."""

from __future__ import annotations

from pathlib import Path

import pytest

from depquiet import names
from depquiet.cli import main
from depquiet.needed import modules
from tests.test_names import Index, index, text, write  # noqa: F401

CODE = """
try:
    import acme_auth
except {error}:
    acme_auth = None

def connect():
    if acme_auth is None:
        raise RuntimeError({said})
"""


def found(said: str, error: str = "ImportError") -> list[tuple[str, int]]:
    return list(modules(CODE.format(said=said, error=error)))


@pytest.mark.parametrize(
    "said",
    [
        '"You must install acme_auth to be able to use this endpoint"',
        '"This option requires acme_auth to be installed"',
        '"Please install acme-auth."',
        '"The acme_auth package is not installed"',
        "\"Install the 'acme_auth' package first\"",
        'f"{connect} needs you to install acme_auth"',
        '"Sorry. " "acme_auth must be installed"',
        '"acme_auth or requests is not installed"',
    ],
)
def test_it_says_to_install_the_module(said: str) -> None:
    assert found(said) == [("acme_auth", 9)]


@pytest.mark.parametrize(
    "said",
    [
        '"Acme_Auth is not installed"',  # the name of a project, in prose
        '"Install it with pip install acme-auth-python (acme_auth is not installed)"',
        '"Install acme_auth with conda"',
        '"Install acme_auth from https://acme.example/downloads"',
        '"acme_auth is installed, but it is too old"',
        '"Install the rest. See acme_auth.connect"',
        '"Install acme_auth_extras"',
        '"acme_auth failed"',
    ],
)
def test_it_says_something_else(said: str) -> None:
    assert found(said) == []


@pytest.mark.parametrize(
    ("error", "expected"),
    [
        ("(ModuleNotFoundError, OSError)", 1),
        ("Exception", 1),
        ("KeyError", 0),  # without the module the program ends there, and nobody reads the text
    ],
)
def test_only_a_module_that_can_be_absent(error: str, expected: int) -> None:
    assert len(found('"Please install acme_auth"', error)) == expected


@pytest.mark.parametrize(
    "code",
    [
        "try:\n    import tkinter, imp\nexcept ImportError:\n    exit('Install tkinter, imp')\n",
        'try:\n    import acme_auth\nexcept ImportError:\n    """Please install acme_auth."""\n',
        "try:\n    from . import acme_auth\nexcept ImportError:\n    exit('Install acme_auth')\n",
        "try:\n    import acme_auth\nexcept ImportError\n    exit('Install acme_auth')\n",
    ],
)
def test_what_is_left_out(code: str) -> None:
    """Python's own modules, documentation, one of the package, and code that does not parse."""
    assert list(modules(code)) == []


def test_the_report(index: Index, tmp_path: Path) -> None:  # noqa: F811
    write(tmp_path, app__client_py=CODE.format(said='"Install acme_auth"', error="ImportError"))
    [asked] = names.read(tmp_path).says
    assert (asked.missing.name, asked.where) == ("acme-auth", ("app/client.py:9",))
    assert (
        "acme-auth app/client.py:9 Nobody has that name on PyPI. The code imports it, and says to "
        "install it. If its package has another name, say that one."
    ) in text(tmp_path)
    assert main(["names", str(tmp_path)]) == 1

    index.add("acme-auth")
    assert not names.read(tmp_path).says


def test_a_command_says_more_than_a_message(index: Index, tmp_path: Path) -> None:  # noqa: F811
    code = CODE.format(said='"Install acme_auth"', error="ImportError")
    write(tmp_path, app_py=code, README_md="```\npip install acme-auth\n```\n")
    [asked] = names.read(tmp_path).says
    assert (set(asked.where), asked.why) == ({"README.md:2", "app.py:9"}, "")


def test_a_module_of_the_project_is_not_a_package(index: Index, tmp_path: Path) -> None:  # noqa: F811
    code = CODE.format(said='"Install acme_auth"', error="ImportError")
    write(tmp_path, app_py=code, plugins__acme_auth__core_py="")
    assert not names.read(tmp_path).says
