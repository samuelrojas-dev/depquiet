"""How much there is in a wheel or a source file, without unpacking it on the disk."""

from __future__ import annotations

import io
import tarfile
import zipfile

import pytest

from depquiet.inside import Bare, bare

ABOUT = "Metadata-Version: 2.1\nName: acme-fonts\nVersion: 0.1.0\n"
SETUP = '''"""Acme."""
from pathlib import Path
from subprocess import check_call
from setuptools import find_packages, setup

long = (Path(__file__).parent / "README.md").read_text()
setup(name="acme-fonts", version="0.1.0", long_description=long, packages=find_packages())
'''


def wheel(**files: str) -> bytes:
    """``init="..."`` is acme_fonts/__init__.py; the other names are written with their dots."""
    packed = io.BytesIO()
    with zipfile.ZipFile(packed, "w") as z:
        z.writestr("acme_fonts-0.1.0.dist-info/METADATA", files.pop("about", ABOUT))
        z.writestr("acme_fonts-0.1.0.dist-info/RECORD", "a,b,c\n" * 40)
        if "init" in files:
            z.writestr("acme_fonts/__init__.py", files.pop("init"))
        for path, content in files.items():
            z.writestr(path, content)
    return packed.getvalue()


def source(**files: str) -> bytes:
    packed = io.BytesIO()
    with tarfile.open(fileobj=packed, mode="w:gz") as archive:
        for path, content in {"PKG-INFO": ABOUT, "README.md": "text\n" * 50, **files}.items():
            info = tarfile.TarInfo(f"acme_fonts-0.1.0/{path}")
            info.size = len(content.encode())
            archive.addfile(info, io.BytesIO(content.encode()))
    return packed.getvalue()


def in_wheel(**files: str) -> Bare | None:
    return bare("acme_fonts-0.1.0-py3-none-any.whl", wheel(**files))


def in_source(**files: str) -> Bare | None:
    return bare("acme-fonts-0.1.0.tar.gz", source(**files))


def test_almost_nothing_in_a_wheel() -> None:
    assert in_wheel() == Bare(0)
    assert in_wheel(init='# Acme\n\ndef hello():\n    return "Hello"\n') == Bare(2)
    assert in_wheel(**{"tests/test_a.py": "import acme\n" * 30, "docs/a.py": "x = 1\n" * 30})


@pytest.mark.parametrize(
    "files",
    [
        {"init": "x = 1\n" * 11},
        {"init": f"DATA = '{'a' * 1200}'\n"},  # one line can be a lot
        {"acme_fonts/font.bin": "\x00" * 1200},
        {"acme-stubs/__init__.pyi": "def hello() -> str: ...\n"},
    ],
)
def test_something_in_a_wheel(files: dict[str, str]) -> None:
    assert in_wheel(**files) is None


def test_a_setup_that_only_says_what_the_package_is() -> None:
    assert in_source(**{"setup.py": SETUP}) == Bare(0)
    guarded = SETUP.replace("setup(name", 'if __name__ == "__main__":\n    setup(name')
    assert in_source(**{"setup.py": guarded}) == Bare(0)


@pytest.mark.parametrize(
    "does",
    [
        "import urllib.request\nurllib.request.urlopen('https://acme.example')",
        "import urllib.request as web\nweb.urlopen('https://acme.example')",
        "from subprocess import run as go\ngo(['acme'])",
        "import os\nos.system('acme')",
        "class Later(object):\n    def run(self):\n        __import__('acme').go()",
    ],
)
def test_a_setup_that_does_something_outside(does: str) -> None:
    found = in_source(**{"setup.py": f"{SETUP}\n{does}\n"})
    assert found is not None
    assert found.acts


def test_a_setup_that_decides_something_is_code() -> None:
    old = "import sys\nif sys.version_info < (3, 4):\n" + "    print('old')\n" * 9
    assert in_source(**{"setup.py": f"{SETUP}\n{old}"}) is None
    short = "raise SystemExit('use acme-core')\n"
    assert in_source(**{"setup.py": short}) == Bare(1)
    assert in_source(**{"setup.py": "print 'Python 2'\n"}) == Bare(1)


@pytest.mark.parametrize("after", ["", ">=2", '; extra == "all"'])
def test_a_wheel_that_brings_others(after: str) -> None:
    found = in_wheel(about=f"{ABOUT}Requires-Dist: Acme.Core{after}\n")
    assert found == Bare(0, brings=frozenset({"acme-core"}))


def test_a_source_file_that_brings_others() -> None:
    needs = {"acme_fonts.egg-info/requires.txt": "acme_core>=2\n\n[all]\nzorbly[fast]\n"}
    found = in_source(**{"setup.py": SETUP, **needs})
    assert found == Bare(0, brings=frozenset({"acme-core", "zorbly"}))


def test_another_name_of_a_package() -> None:
    assert Bare(0, brings=frozenset({"zorbly", "acme-core"})).alias("Acme_Fonts")
    assert not Bare(0, brings=frozenset({"zorbly", "quimbo-core"})).alias("acme-fonts")
    assert not Bare(0).alias("acme-fonts")


def test_the_escapes_of_somebody_else_are_not_our_warning(recwarn: pytest.WarningsRecorder) -> None:
    assert in_source(**{"setup.py": f"{SETUP}\nPATTERN = '\\d'\n"}) == Bare(0)
    assert not recwarn


@pytest.mark.parametrize("name", ["acme-1.0-py3-none-any.whl", "acme-1.0.tar.gz", "acme-1.0.zip"])
def test_a_file_that_cannot_be_read_is_not_an_empty_one(name: str) -> None:
    with pytest.raises(ValueError, match="cannot be read"):
        bare(name, b"not what it says")
