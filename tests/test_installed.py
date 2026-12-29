"""What the code of the installed packages takes from GitHub. Every name is invented."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from depquiet import installed, repositories
from depquiet.cli import names_main
from depquiet.pypi import Unanswered

GET = 'get("https://github.com/{}/releases/latest/download/a.zip")'


class Hub:
    """GitHub: the accounts that are there, and where the addresses of the others lead."""

    def __init__(self) -> None:
        self.there = {"acme", "acme-labs"}
        self.leads = {"acme-dev/tool": "acme/tool"}
        self.down: set[str] = set()


@pytest.fixture
def hub(monkeypatch: pytest.MonkeyPatch) -> Hub:
    said = Hub()

    def there(self: repositories.GitHub, owner: str, *repos: str) -> bool:
        def ask() -> bool:
            if owner in said.down:
                raise Unanswered("it did not answer")
            return owner in said.there

        answer: bool = self._ask(f"{owner} @", ask)
        return answer

    monkeypatch.setattr(repositories, "token", lambda: "")
    monkeypatch.setattr(repositories.GitHub, "there", there)
    monkeypatch.setattr(
        repositories.GitHub, "where", lambda self, name: said.leads.get(name.lower(), "")
    )
    return said


def npm(
    folder: Path, name: str, files: dict[str, str], version: str = "1.0.0", **more: object
) -> Path:
    """A package in a node_modules."""
    root = folder / name
    root.mkdir(parents=True)
    (root / "package.json").write_text(json.dumps({"name": name, "version": version, **more}))
    for file, text in files.items():
        (root / file).parent.mkdir(parents=True, exist_ok=True)
        (root / file).write_text(text)
    return root


def python(project: Path, name: str, files: dict[str, str], site: str = "") -> Path:
    """A package in a virtual environment."""
    root = project / (site or ".venv/lib/python3.13/site-packages")
    info = root / f"{name}-2.0.0.dist-info"
    info.mkdir(parents=True)
    (info / "RECORD").write_text("".join(f"{file},,\n" for file in (*files, "../../bin/get.py")))
    for file, text in files.items():
        (root / file).parent.mkdir(parents=True, exist_ok=True)
        (root / file).write_text(text)
    return root


def seen(project: Path) -> dict[str, dict[str, list[str]]]:
    return {p.said: at for p in installed.packages(project) if (at := installed.addresses(p))}


# ------------------------------------------------------------------- where the packages are


def test_the_packages_of_npm(tmp_path: Path) -> None:
    code = {"lib/get.js": GET.format("acme-dev/tool")}
    modules = tmp_path / "node_modules"
    npm(modules, "one", code)
    npm(modules, "@acme/two", code)
    npm(modules / "one" / "node_modules", "two", code, "0.1.0")
    npm(tmp_path / "apps" / "web" / "node_modules", "three", code)
    npm(modules / ".pnpm" / "four@1.0.0" / "node_modules", "four", code)
    (modules / "four").symlink_to(modules / ".pnpm" / "four@1.0.0" / "node_modules" / "four")
    npm(tmp_path / "packages", "ours", code)  # of the project
    (modules / "ours").symlink_to(tmp_path / "packages" / "ours")
    (modules / ".bin").mkdir()
    (modules / "no-package").mkdir()
    at = {"acme-dev/tool": ["lib/get.js:1"]}
    names = ["@acme/two 1.0.0", "four 1.0.0", "one 1.0.0", "three 1.0.0", "two 0.1.0"]
    assert seen(tmp_path) == dict.fromkeys(names, at)
    assert len(seen(modules)) == 4  # the folder itself


def test_the_same_release_twice(tmp_path: Path) -> None:
    code = {"a.js": GET.format("acme-dev/tool")}
    npm(tmp_path / "node_modules", "one", code)
    npm(tmp_path / "apps" / "web" / "node_modules", "one", code)
    npm(tmp_path / "apps" / "api" / "node_modules", "one", code, "2.0.0")
    assert sorted(p.said for p in installed.packages(tmp_path)) == ["one 1.0.0", "one 2.0.0"]


@pytest.mark.parametrize(
    "site", [".venv/lib/python3.13/site-packages", "venv/Lib/site-packages", "site-packages"]
)
def test_the_packages_of_python(tmp_path: Path, site: str) -> None:
    root = python(tmp_path, "acme_tool", {"acme_tool/get.py": GET.format("acme-dev/tool")}, site)
    (root / "../../bin").mkdir(parents=True, exist_ok=True)
    (root / "../../bin/get.py").write_text(GET.format("acme-labs/kit"))
    where = root if site == "site-packages" else tmp_path
    assert seen(where) == {"acme-tool 2.0.0": {"acme-dev/tool": ["acme_tool/get.py:1"]}}


# ------------------------------------------------------------------- what is read


def test_what_only_the_authors_use(tmp_path: Path) -> None:
    npm(
        tmp_path / "node_modules",
        "one",
        {},
        repository="github:acme-dev/about",
        devDependencies={"a": "github:acme-dev/for-tests"},
        dependencies={"b": "github:acme-dev/used"},
        scripts={
            "build": "git clone https://github.com/acme-dev/built",
            "postinstall": "git clone https://github.com/acme-dev/run",
        },
    )
    assert set(seen(tmp_path)["one 1.0.0"]) == {"acme-dev/used", "acme-dev/run"}


@pytest.mark.parametrize(
    "file",
    ["README.md", "index.d.ts", "a.js.map", "test/a.js", "a.test.js", "npm-shrinkwrap.json"],
)
def test_the_files_that_do_nothing(tmp_path: Path, file: str) -> None:
    npm(tmp_path / "node_modules", "one", {file: GET.format("acme-dev/tool")})
    assert seen(tmp_path) == {}


def test_the_list_of_what_is_inside_a_package_of_python(tmp_path: Path) -> None:
    text = '{"url": "https://github.com/acme-dev/tool/archive/main.zip"}'
    python(tmp_path, "one", {"one-2.0.0.dist-info/sboms/a.json": text})
    assert seen(tmp_path) == {}


@pytest.mark.parametrize(
    ("file", "comment", "code"),
    [
        ("a.js", "// git clone https://github.com/acme-dev/tool", "# git clone {}"),
        ("a.js", " * pip install git+https://github.com/acme-dev/tool", "x = 'git+{}'"),
        ("a.py", "    # pip install git+https://github.com/acme-dev/tool", "x = 'git+{}'"),
        ("a.ps1", "# git clone https://github.com/acme-dev/tool", "git clone {}"),
    ],
)
def test_the_comments(tmp_path: Path, file: str, comment: str, code: str) -> None:
    code = code.format("https://github.com/acme-dev/tool")
    npm(tmp_path / "node_modules", "one", {file: f"{comment}\n\n{code}\n"})
    assert seen(tmp_path) == {"one 1.0.0": {"acme-dev/tool": [f"{file}:3"]}}


def test_a_file_that_is_one_line(tmp_path: Path) -> None:
    text = "x=1;" * 3_000 + GET.format("acme-dev/tool") + ";y=2" * 3_000
    npm(tmp_path / "node_modules", "one", {"dist/one.min.js": text})
    assert seen(tmp_path) == {"one 1.0.0": {"acme-dev/tool": ["dist/one.min.js:1"]}}


def test_a_variable_in_a_package(tmp_path: Path) -> None:
    text = 'const REPO = "acme-dev/tool"\nget(`https://github.com/${REPO}/archive/main.zip`)'
    npm(tmp_path / "node_modules", "one", {"a.js": text})
    assert seen(tmp_path) == {"one 1.0.0": {"acme-dev/tool": ["a.js:1"]}}


def test_an_address_in_many_files(tmp_path: Path) -> None:
    files = {f"{n}.js": GET.format("acme-dev/tool") for n in range(20)}
    npm(tmp_path / "node_modules", "one", files)
    assert len(seen(tmp_path)["one 1.0.0"]["acme-dev/tool"]) == 6


# ------------------------------------------------------------------- the report


def test_the_command(hub: Hub, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    npm(tmp_path / "node_modules", "one", {"a.js": GET.format("acme-dev/tool")})
    npm(tmp_path / "node_modules", "two", {"a.js": GET.format("Acme-Dev/tool")})
    npm(tmp_path / "node_modules", "three", {"a.js": GET.format("acme/kit")})
    python(tmp_path, "four", {"four.py": GET.format("acme-gone/kit")})
    assert names_main(["--installed", str(tmp_path)]) == 1
    said = " ".join(capsys.readouterr().out.split())
    for part in (
        "acme-dev/tool one 1.0.0: a.js:1, two 1.0.0: a.js:1 GitHub sends it to acme/tool today, "
        "until somebody registers acme-dev.",
        "acme-gone/kit four 2.0.0: four.py:1 There is no account acme-gone, and no such",
        "This does not say whether your project runs those lines",
        "Read the code of 4 packages (3 of npm and 1 of PyPI): 3 addresses of GitHub, and asked "
        "it about 3 accounts. Nothing was installed or run.",
    ):
        assert part in said
    assert "acme/kit" not in said
    assert names_main(["--installed", str(tmp_path), "--json"]) == 1
    found = json.loads(capsys.readouterr().out)
    assert found["github_accounts_not_there"][0] == {
        "name": "acme-dev/tool",
        "where": ["one 1.0.0: a.js:1", "two 1.0.0: a.js:1"],
        "leads_to": "acme/tool",
    }
    assert (found["npm_packages"], found["python_packages"]) == (3, 1)


def test_what_is_accepted(hub: Hub, tmp_path: Path) -> None:
    npm(tmp_path / "node_modules", "one", {"a.js": GET.format("acme-dev/tool")})
    npm(tmp_path / "node_modules", "two", {"a.js": GET.format("acme-gone/kit")})
    accept = ["--accept", "ACME-dev/tool", "--accept", "two"]
    assert names_main(["--installed", str(tmp_path), *accept]) == 0


def test_when_everything_is_there(
    hub: Hub, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    npm(tmp_path / "node_modules", "one", {"a.js": GET.format("acme/tool")})
    assert names_main(["--installed", str(tmp_path)]) == 0
    assert (
        "Every account of GitHub in the code of your packages is there." in capsys.readouterr().out
    )
    hub.down = {"acme"}
    assert names_main(["--installed", str(tmp_path)]) == 2
    said = capsys.readouterr().out
    assert "NOT CHECKED, because GitHub did not answer: acme." in said
    assert "Every account" not in said


def test_packages_without_addresses(
    hub: Hub, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    npm(tmp_path / "node_modules", "one", {"a.js": "x = 1"})
    assert names_main(["--installed", str(tmp_path)]) == 0
    said = " ".join(capsys.readouterr().out.split())
    assert said.startswith("Read the code of 1 package (1 of npm): 0 addresses of GitHub")


def test_nothing_is_installed(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / "node_modules").mkdir()
    assert names_main(["--installed", str(tmp_path)]) == 2
    assert "there are no installed packages" in capsys.readouterr().err
