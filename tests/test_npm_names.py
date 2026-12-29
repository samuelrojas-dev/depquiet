"""``depquiet names`` for npm: package.json, ``npx`` and MCP servers, on an invented registry."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from depquiet import installcommands, names, npmnames, pypi
from depquiet.cli import main


class Registries:
    """npm and PyPI, with the names that a test gives them."""

    def __init__(self) -> None:
        self.npm = {"acme-core", "@acme/core"}
        self.has: dict[str, dict[str, Any]] = {}  # what the newest release of each declares
        self.removed: set[str] = set()  # npm had them
        self.whole: dict[str, dict[str, Any]] = {}  # what npm says of all its releases
        self.scopes = {"acme"}
        self.packages: dict[str, list[str]] = {}  # of each scope
        self.pypi: set[str] = set()
        self.down: set[str] = set()
        self.asked: list[str] = []

    def fetch(self, url: str, accept: str = "", method: str = "GET", most: int = 0) -> bytes | None:
        self.asked.append(url)
        host, _, path = url.removeprefix("https://").partition("/")
        if host == "registry.npmjs.org":
            if path.startswith("-/org/"):
                scope = path.split("/")[2]
                packages = self.packages.get(scope, [] if scope in self.scopes else None)
                return None if packages is None else json.dumps(dict.fromkeys(packages)).encode()
            name, _, latest = path.replace("%2f", "\0").partition("/")
            name = name.replace("\0", "/")
            if name in self.down:
                raise pypi.Unanswered("it answered 503")
            if name in self.npm:
                newest = {"version": "1.0.0", **self.has.get(name, {})}
                whole = {"versions": {"1.0.0": {}}, **self.whole.get(name, {})}
                return json.dumps(newest if latest else whole).encode()
            return b'{"time": {}}' if name in self.removed and not latest else None
        kind, name = path.split("/")[:2]
        if name not in self.pypi:
            return None
        info = {"version": "1.0", "requires_dist": [], "provides_extra": None}
        found = {"info": info, "releases": {"1.0": []}, "urls": []}
        return json.dumps({"files": [1]} if kind == "simple" else found).encode()


@pytest.fixture
def registries(monkeypatch: pytest.MonkeyPatch) -> Registries:
    fake = Registries()
    monkeypatch.setattr(pypi, "_fetch", fake.fetch)
    monkeypatch.setattr(npmnames, "_fetch", fake.fetch)
    monkeypatch.delenv("GITHUB_REPOSITORY", raising=False)
    names._asked.cache_clear()
    return fake


def package(root: Path, where: str = "package.json", **parts: Any) -> None:
    path = root / where
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(parts), encoding="utf-8")


def text(root: Path) -> str:
    return " ".join(" ".join(names.lines(names.read(root))).split())


# ------------------------------------------------------------------- the commands


def test_a_document_that_runs_a_name_that_nobody_has(
    registries: Registries, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    registries.removed = {"acme-gone"}
    guide = "Start:\n\n    npx acme-core init\n    npx acme-tool serve\n    npm i -g acme-gone\n"
    (tmp_path / "README.md").write_text(guide, encoding="utf-8")
    package(tmp_path, name="acme-app", dependencies={"acme-core": "^1"})
    shown = text(tmp_path)
    assert "Your files tell people to install names that npm does not have:" in shown
    assert "acme-tool README.md:4 Nobody has that name on npm." in shown
    assert "acme-gone README.md:5 Npm had it, it was removed, and anybody can take the name." in (
        shown.replace("npm had it", "Npm had it")
    )
    assert "Asked PyPI about 0 names and npm about 3." in shown

    assert main(["names", str(tmp_path), "--json"]) == 1
    data = json.loads(capsys.readouterr().out)
    assert [(x["name"], x["npm"]) for x in data["says"]] == [
        ("acme-gone", "removed"),
        ("acme-tool", "nobody"),
    ]
    assert main(["names", str(tmp_path), "--exclude", "README.md"]) == 0
    assert "PyPI and npm have every name" in capsys.readouterr().out


SERVERS = """{"mcpServers": {
  "one": {"command": "npx", "args": ["-y", "acme-mcp@latest", "--stdio"], "env": {"KEY": "x"}},
  "two": {"command": "uvx", "args": ["--from", "acme-py-mcp>=1", "acme"]},
  "three": {"command": "node", "args": ["server.js"]}
}}"""


@pytest.mark.parametrize("name", [".mcp.json", ".cursor/mcp.json", "docs/mcp.md"])
def test_the_servers_of_an_mcp_configuration(
    registries: Registries, tmp_path: Path, name: str
) -> None:
    path = tmp_path / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(SERVERS, encoding="utf-8")
    says = names.read(tmp_path).says
    found = {(a.missing.on, a.missing.name): a.where for a in says}
    assert found == {
        ("npm", "acme-mcp"): (f"{name}:2",),
        ("PyPI", "acme-py-mcp"): (f"{name}:3",),
    }


def test_a_scope_that_somebody_has(registries: Registries, tmp_path: Path) -> None:
    guide = "npm install @acme/later @free/tool\n"
    (tmp_path / "README.md").write_text(guide, encoding="utf-8")
    report = names.read(tmp_path)
    assert [a.missing.name for a in report.says] == ["@free/tool"]
    assert report.owned == ["@acme/later"]
    shown = text(tmp_path)
    assert "because their scope has an owner: @acme/later." in shown


def test_a_name_that_npm_would_refuse(registries: Registries, tmp_path: Path) -> None:
    registries.npm.add("acme-tool")
    (tmp_path / "README.md").write_text("npx acmetool\n", encoding="utf-8")
    [found] = names.read(tmp_path).says
    assert found.missing.refused == "acme-tool is too similar"
    shown = text(tmp_path)
    assert "npm would not give these to anybody: acmetool (acme-tool is too similar)." in shown
    assert "Anybody can register" not in shown
    assert "npm about 1." in shown  # the similar names are not names of the project


def test_npm_takes_no_new_name_with_a_capital_letter(
    registries: Registries, tmp_path: Path
) -> None:
    registries.npm.add("AcmeStream")
    (tmp_path / "README.md").write_text("npm install AcmeStream AcmeTool @free/Tool acme-tool\n")
    refused = {a.missing.name: a.missing.refused for a in names.read(tmp_path).says}
    why = "it has a capital letter"
    assert refused == {"@free/Tool": why, "AcmeTool": why, "acme-tool": ""}


def test_a_name_that_is_the_one_of_a_package_with_a_scope(
    registries: Registries, tmp_path: Path
) -> None:
    """npm refused commitlint-config-conventional because of @commitlint/config-conventional."""
    registries.npm.add("@acme/config-base")
    (tmp_path / "README.md").write_text("npx acme-config-base\nnpx config-base\n")
    refused = {a.missing.name: a.missing.refused for a in names.read(tmp_path).says}
    # Only the first one has the same letters: whoever forgets the scope is not protected.
    assert refused == {"acme-config-base": "@acme/config-base is too similar", "config-base": ""}


@pytest.mark.parametrize(
    ("line", "found"),
    [
        ("npm install acme-a @acme/core@latest --save-dev", ["acme-a", "@acme/core"]),
        ("Run `npx create-acme my-app` to start", ["create-acme"]),
        ("$ npx -y @acme/cli@latest init --name z", ["@acme/cli"]),
        ("npx --package=acme-cli acme go", ["acme-cli"]),
        ("npx -p acme-cli@2 acme go", ["acme-cli"]),
        ("npm i -g acme-a && acme-a login", ["acme-a"]),
        ("yarn global add acme-a", ["acme-a"]),
        ("yarn workspace web add acme-a", ["acme-a"]),
        ("pnpm --filter web add -D acme-a", ["acme-a"]),
        ("pnpm dlx acme-a add button", ["acme-a"]),
        ("bunx acme-a", ["acme-a"]),
        ("npm create acme@latest my-app -- --template react", ["create-acme"]),
        ("npm init @acme/app", ["@acme/create-app"]),
        ("npm install @acme/create-app", ["@acme/create-app"]),
        ("pnpm create @acme/create-app", ["@acme/create-app"]),
        ("npm install -g acme-a --unsafe-perm true", ["acme-a"]),
        ("npm install --cpu x64 --os linux acme-a", ["acme-a"]),
        ("bun install --linker hoisted", []),
        ("bunx --env-file ci.env acme-a", ["acme-a"]),
        ("ACME_KEY=1 npx acme-a", ["acme-a"]),
        ("claude mcp add acme -- npx -y acme-mcp", ["acme-mcp"]),
        ('"command": "npx -y acme-mcp"', ["acme-mcp"]),
        ('command = "npx"\nargs = ["-y", "acme-mcp"]', ["acme-mcp"]),
        ("command: npx\nargs:\n  - -y\n  - 'acme-mcp'  # why\n  - --stdio\n", ["acme-mcp"]),
        ("spawn('npx', ['acme-a', 'server.ts'])", ["acme-a"]),
        ('subprocess.run(["npx", "acme-a", str(path)])', ["acme-a"]),
        # not a name that npm would be asked for
        ("npm install", []),
        ("npm init -y", []),
        ("bun init acme-folder", []),
        ("npx --no-install acme-a build", []),
        ("npx --no acme-a build", []),
        ('"command": "npx", "args": ["--offline", "acme-a"]', []),
        ("npm run build", []),
        ("npm install ./acme acme.tgz acme/acme github:acme/acme", []),
        ("npm install --registry https://npm.acme.example acme-a", []),
        ("pnpm install --prod --store-dir .acme-store", []),
        ("npm install @your-org/acme @scope/acme my-lib", []),
        ("npx {{ tool }} ${NAME} $(cat name)", []),
        ("npm install acme-a@npm:acme-b@1", []),
        ("npx.exe or npx.cmd", []),
        ('ALLOWED = {"npx", "uvx", "python", "node"}', []),
        ('ALLOWED = ["npx", "uvx", "python", "node"]', []),
        # a sentence about a command
        ("The npm install command fails", []),
        ("use npx to run the tool", []),
        ("Then run npm install finishes", []),
        ("# bun install cross-compilation flags", []),
        ("# pnpm install unexpectedly modified pnpm-workspace.yaml", []),
        ("Never run `npx acme-evil`", []),
        ("Do not call `npx acme-evil`", []),
        ("`npx acme-evil` won't work here", []),
        ("npx: command not found", []),
    ],
)
def test_reading_a_command_of_npm(line: str, found: list[str]) -> None:
    said = [name for c in installcommands.commands(line) if c.npm for name in c.names]
    assert list(dict.fromkeys(said)) == found


def test_the_code_for_tests_is_left_out(registries: Registries, tmp_path: Path) -> None:
    for name in ("a.test.ts", "mcp.test-utils.ts", "lock.fixture.js"):
        (tmp_path / name).write_text('run("npx acme-in-a-test")\n', encoding="utf-8")
    (tmp_path / "cli.ts").write_text('throw new Error("Run npx acme-tool")\n', encoding="utf-8")
    assert [a.missing.name for a in names.read(tmp_path).says] == ["acme-tool"]


def test_a_program_of_another_package(registries: Registries, tmp_path: Path) -> None:
    """The instructions of an agent say ``npx acme-run``, and the package is acme-core."""
    registries.has = {"acme-core": {"bin": {"acme-run": "cli.js", "acme-core": "cli.js"}}}
    package(tmp_path, devDependencies={"acme-core": "^1"})
    package(tmp_path, "cli/package.json", name="@acme/cli", bin="cli.js")
    skill = tmp_path / ".claude" / "skills" / "use-acme" / "SKILL.md"
    skill.parent.mkdir(parents=True)
    skill.write_text("1. `npx acme-run guide`\n2. `npx acme-core x`\n", encoding="utf-8")
    (tmp_path / "README.md").write_text("npm i -g cli\n\nnpx acme-other\n", encoding="utf-8")
    says = {a.missing.name: a for a in names.read(tmp_path).says}
    assert set(says) == {"acme-run", "cli", "acme-other"}
    assert says["acme-run"].where == (".claude/skills/use-acme/SKILL.md:1",)
    assert says["acme-run"].why == (
        "It is a program of acme-core. Where that one is not installed, npx asks npm for acme-run, "
        "and with an agent or in CI it does not ask you first. Write npx --package=acme-core "
        "acme-run."
    )
    assert says["cli"].why == "It is a program of @acme/cli, so that is the package to install."
    assert says["acme-other"].why == ""


# ------------------------------------------------------------------- package.json


def test_what_a_package_json_asks_for(registries: Registries, tmp_path: Path) -> None:
    package(
        tmp_path,
        name="acme-app",
        dependencies={"acme-core": "^1", "acme-a": "^2", "acme-web": "*", "alias": "npm:acme-b@1"},
        devDependencies={"acme-c": "catalog:", "acme-git": "git+https://acme.example/x.git"},
        optionalDependencies={"acme-fast": "1.0.0", "acme-a": "^2"},
        peerDependencies={"acme-peer": "*"},
    )
    package(tmp_path, "web/package.json", name="acme-web", dependencies={"acme-a": "workspace:*"})
    package(tmp_path, "docs/package.json", dependencies={"acme-a": "^2", "acme-dir": "file:../x"})
    package(tmp_path, "tests/package.json", dependencies={"acme-in-a-test": "1"})
    report = names.read(tmp_path)
    assert {a.missing.name: a.where for a in report.asks} == {
        "acme-a": ("docs/package.json", "package.json"),
        "acme-b": ("package.json",),
        "acme-c": ("package.json",),
        "acme-fast": ("package.json",),
    }
    assert report.files == ["docs/package.json", "package.json", "web/package.json"]
    shown = text(tmp_path)
    assert "Your project asks for names that npm does not have:" in shown
    assert "acme-fast package.json Nobody has that name on npm. npm goes on without it" in shown


PARTS = {"acme-core-linux": "1.0.0", "acme-core-mac": "1.0.0", "@acme/core-win": "1.0.0"}


def test_the_parts_that_npm_installs_by_itself(
    registries: Registries, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    registries.npm |= {"acme-core-linux"}
    registries.has = {"acme-core": {"optionalDependencies": PARTS}}
    package(tmp_path, dependencies={"acme-core": "^1"})
    report = names.read(tmp_path)
    assert [(a.missing.name, a.where) for a in report.parts] == [
        ("acme-core-mac", ("acme-core 1.0.0 (package.json)",))
    ]
    assert report.owned == ["@acme/core-win"]  # nobody else can take it
    shown = text(tmp_path)
    assert "npm installs these by itself with your packages, and it does not have them:" in shown
    assert "acme-core-mac asked by acme-core 1.0.0 (package.json) Nobody has that name" in shown
    assert "Anybody can register a name that nobody has" in shown

    assert main(["names", str(tmp_path), "--json"]) == 1
    [part] = json.loads(capsys.readouterr().out)["optional_parts"]
    assert (part["name"], part["npm"]) == ("acme-core-mac", "nobody")


def test_the_parts_of_the_packages_in_a_lockfile(registries: Registries, tmp_path: Path) -> None:
    registries.npm |= {"acme-real"}
    registry = "https://registry.npmjs.org/x.tgz"
    parts = {"acme-deep-linux": "2.0.0", "acme-deep-mac": "2.0.0", "acme-alias": "npm:acme-real@1"}
    lock = {
        "": {"name": "acme-app", "dependencies": {"acme-core": "^1"}},
        "node_modules/acme-core/node_modules/acme-deep": {
            **{"version": "2.0.0", "resolved": registry},
            "optionalDependencies": {
                **parts,
                "acme-git": "github:acme/git",
                "acme-gone": "npm:g@1",
            },
        },
        "node_modules/acme-deep-linux": {"version": "2.0.0", "resolved": registry},
        "node_modules/acme-corp": {
            **{"version": "3.0.0", "resolved": "https://npm.corp.example/x.tgz"},
            "optionalDependencies": {"acme-corp-linux": "3.0.0"},
        },
        "node_modules/acme-old": "not what it should be",
    }
    package(tmp_path, dependencies={"acme-core": "^1"})
    package(tmp_path, "package-lock.json", lockfileVersion=3, packages=lock)
    package(tmp_path, "old/package-lock.json", dependencies={"acme-x": {"version": "1.0.0"}})
    package(tmp_path, "tests/package-lock.json", packages=lock)
    assert {a.missing.name: a.where for a in names.read(tmp_path).parts} == {
        "acme-deep-mac": ("acme-deep 2.0.0 (package-lock.json)",),
        "g": ("acme-deep 2.0.0 (package-lock.json)",),
    }


@pytest.mark.parametrize(
    ("file", "content"),
    [
        (".npmrc", "@corp:registry=https://npm.corp.example/\n"),
        (".npmrc", "registry = https://npm.corp.example/\n"),
        (".yarnrc.yml", 'npmScopes:\n  corp:\n    npmRegistryServer: "https://corp.example"\n'),
        (".yarnrc.yml", 'npmRegistryServer: "https://npm.corp.example"\n'),
    ],
)
def test_another_registry(registries: Registries, tmp_path: Path, file: str, content: str) -> None:
    package(tmp_path, dependencies={"@corp/a": "^1"})
    assert [a.missing.name for a in names.read(tmp_path).asks] == ["@corp/a"]
    (tmp_path / file).write_text(content, encoding="utf-8")
    report = names.read(tmp_path)
    assert (report.asks, report.apart_npm) == ([], ["@corp/a"])
    assert "Taken from another registry than npm: @corp/a." in text(tmp_path)


def test_npm_itself_is_not_another_registry(registries: Registries, tmp_path: Path) -> None:
    package(tmp_path, dependencies={"acme-a": "^1"})
    (tmp_path / ".npmrc").write_text("registry=https://registry.npmjs.org/\n", encoding="utf-8")
    assert [a.missing.name for a in names.read(tmp_path).asks] == ["acme-a"]


def test_npm_does_not_answer(
    registries: Registries, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    registries.down = {"acme-slow"}
    package(tmp_path, dependencies={"acme-core": "^1", "acme-slow": "^1"})
    assert main(["names", str(tmp_path)]) == 2
    out = capsys.readouterr().out
    assert "NOT CHECKED, because PyPI or npm did not answer: acme-slow." in out
    assert "have every name" not in out


def test_a_package_json_that_cannot_be_read(
    registries: Registries, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "package.json").write_text("{", encoding="utf-8")
    assert main(["names", str(tmp_path)]) == 2
    assert "cannot be read: package.json." in capsys.readouterr().out
