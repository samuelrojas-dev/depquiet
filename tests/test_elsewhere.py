"""Packages from git, a file, a branch or a fork are compared, or reported as not checked.

Up to 0.116.1 a project with rack 2.2.3 from GitHub in its Gemfile.lock got "No vulnerabilities
found" and exit code 0, and so did jinja2 3.1.3 from git in poetry.lock. A fork in go.mod has no
number that an advisory names, so it is listed, with the advisories whose fix it may lack.
"""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from depquiet import elsewhere, engine, scanners
from depquiet.cli import main
from depquiet.corrections import Correction
from depquiet.elsewhere import Elsewhere, name_them, numbered, place, read
from depquiet.engine import scan
from depquiet.html_report import render_html
from depquiet.models import (
    FixReading,
    NotChecked,
    ScanResult,
    Severity,
    TriageResult,
    Verdict,
    Vulnerability,
)
from depquiet.parsers import osv
from depquiet.parsers.osv import go_mod_replaced, parse_lockfiles
from depquiet.scanners import ScanError, lock_pins, run_pip_audit
from depquiet.summary import render_summary


def unknown(*args: Any, **more: Any) -> list[NotChecked]:
    """What is not checked when nobody reads the code (tests/test_forkcheck.py does)."""
    return elsewhere.unnumbered(*args, **more).not_checked


SHA = "d9de4bb215fd1cc8092a410fb834c7c4060b1fc1"
GIT = f"git, github.com/pallets/jinja at {SHA[:12]}"


@pytest.mark.parametrize(
    "url",
    [
        "https://github.com/pallets/jinja",
        "https://github.com/pallets/jinja.git",
        "https://github.com/pallets/jinja/",
        "https://user:secret@github.com/pallets/jinja.git",
        "git+https://github.com/pallets/jinja.git",
        "git+ssh://git@github.com/pallets/jinja.git",
        "ssh://git@github.com/pallets/jinja.git",
        "git@github.com:pallets/jinja.git",
        "git://github.com/pallets/jinja.git",
        "github:pallets/jinja",
        f"https://codeload.github.com/pallets/jinja/tar.gz/{SHA}",
    ],
)
def test_one_address_for_each_way_to_write_it(url: str) -> None:
    assert place(url) == "github.com/pallets/jinja"


# -- one lockfile each -------------------------------------------------------

UV = f"""
version = 1
[manifest]
members = ["app", "shared"]
[[package]]
name = "app"
version = "1.0"
source = {{ virtual = "." }}
[[package]]
name = "shared"
version = "1.0"
source = {{ editable = "packages/shared" }}
[[package]]
name = "jinja2"
version = "3.1.3"
source = {{ git = "https://github.com/pallets/jinja?tag=3.1.3#{SHA}" }}
[[package]]
name = "certifi"
version = "2021.5.30"
source = {{ path = "vendor/certifi-2021.5.30-py2.py3-none-any.whl" }}
[[package]]
name = "forked"
version = "2.0"
source = {{ directory = "third_party/forked" }}
[[package]]
name = "sibling-with-a-dynamic-version"
source = {{ editable = "../sibling" }}
[[package]]
name = "six"
version = "1.16.0"
source = {{ registry = "https://pypi.org/simple" }}
"""

POETRY = f"""
[[package]]
name = "jinja2"
version = "3.1.3"
[package.source]
type = "git"
url = "https://github.com/pallets/jinja"
reference = "3.1.3"
resolved_reference = "{SHA}"
[[package]]
name = "wheel-from-a-url"
version = "1.0"
[package.source]
type = "url"
url = "https://example.com/w-1.0-py3-none-any.whl"
[[package]]
name = "mirrored"
version = "1.0"
[package.source]
type = "legacy"
url = "https://mirror.example.com/simple"
[[package]]
name = "six"
version = "1.16.0"
"""

PIPFILE = json.dumps(
    {
        "default": {
            "Jinja2": {"git": "https://github.com/pallets/jinja.git", "ref": "3.1.3"},
            "flask": {"git": "https://github.com/pallets/flask.git", "ref": SHA},
            "six": {"version": "==1.16.0"},
            "app": {"path": ".", "editable": True},
            "torch": {"file": "https://example.com/torch-2.3.1%2Bcpu-cp312-cp312-linux_x86_64.whl"},
            "vendored": {"path": "./vendor/vendored-1.2.tar.gz"},
            "nightly": {"file": "https://example.com/nightly.zip"},
        },
        "develop": {"click": {"git": "https://github.com/pallets/click.git"}},
    }
)

NPM = json.dumps(
    {
        "lockfileVersion": 3,
        "packages": {
            "": {"name": "app"},
            "packages/own": {"name": "own", "version": "1.0.0"},
            "node_modules/own": {"resolved": "packages/own", "link": True},
            "node_modules/minimist": {
                "version": "1.2.5",
                "resolved": f"git+ssh://git@github.com/minimistjs/minimist.git#{SHA}",
            },
            "node_modules/alias": {
                "name": "packed",
                "version": "1.0.0",
                "resolved": "file:vendor/packed-1.0.0.tgz",
            },
            "node_modules/ms": {
                "version": "2.1.3",
                "resolved": "https://registry.npmjs.org/ms/-/ms-2.1.3.tgz",
            },
        },
    }
)

YARN = f"""# yarn lockfile v1


"@acme/tools@git+https://github.com/acme/tools.git":
  version "0.3.0"
  resolved "git+https://github.com/acme/tools.git#{SHA}"

"minimist@github:minimistjs/minimist#v1.2.5":
  version "1.2.5"
  resolved "https://codeload.github.com/minimistjs/minimist/tar.gz/{SHA}"

short@owner/short#v2:
  version "2.0.0"
  resolved "https://codeload.github.com/owner/short/tar.gz/{SHA}"

"tarball@https://example.com/tarball-1.0.0.tgz":
  version "1.0.0"
  resolved "https://example.com/tarball-1.0.0.tgz#574c8138ce1d2b5861f0b44579dbadd60c6615b2"

"linked@link:../linked":
  version "0.0.0"
  uid ""

ms@2.1.3, ms@^2.1.1:
  version "2.1.3"
  resolved "https://registry.yarnpkg.com/ms/-/ms-2.1.3.tgz#574c8138ce1d2b5861f0b44579dbadd60c6615b2"
"""

BERRY = f"""__metadata:
  version: 8

"app@workspace:.":
  version: 0.0.0-use.local
  resolution: "app@workspace:."
  languageName: unknown

"minimist@https://github.com/minimistjs/minimist.git#commit=v1.2.5":
  version: 1.2.5
  resolution: "minimist@https://github.com/minimistjs/minimist.git#commit={SHA}"
  languageName: node

"ms@npm:2.1.3":
  version: 2.1.3
  resolution: "ms@npm:2.1.3"
  languageName: node
"""

PNPM = f"""lockfileVersion: '9.0'

importers:

  .:
    dependencies:
      minimist:
        specifier: github:minimistjs/minimist#v1.2.5
        version: git+ssh://git@github.com/minimistjs/minimist.git#{SHA}

packages:

  minimist@git+ssh://git@github.com/minimistjs/minimist.git#{SHA}:
    resolution: {{commit: {SHA}, repo: git@github.com:minimistjs/minimist.git, type: git}}
    version: 1.2.5

  '@acme/tools@https://codeload.github.com/acme/tools/tar.gz/{SHA}':
    resolution: {{tarball: https://codeload.github.com/acme/tools/tar.gz/{SHA}}}
    version: 0.3.0

  ms@2.1.3:
    resolution: {{integrity: sha512-6FlzubTLZG3J2a==}}

snapshots:

  ms@2.1.3: {{}}
"""

GEMFILE = f"""GIT
  remote: https://github.com/rack/rack.git
  revision: {SHA}
  tag: v2.2.3
  specs:
    rack (2.2.3)
      base64 (>= 0.1)

PATH
  remote: .
  specs:
    app (1.0.0)

PATH
  remote: vendor/gems/nokogiri
  specs:
    nokogiri (1.10.0-x86_64-linux)

GEM
  remote: https://rubygems.org/
  specs:
    rake (13.0.6)
"""

CARGO = f"""version = 4

[[package]]
name = "app"
version = "0.1.0"

[[package]]
name = "wasmtime"
version = "32.0.0"
source = "git+https://github.com/bytecodealliance/wasmtime?rev=d9de4bb#{SHA}"

[[package]]
name = "time"
version = "0.1.43"
source = "registry+https://github.com/rust-lang/crates.io-index"
"""


@pytest.mark.parametrize(
    ("name", "text", "expected"),
    [
        (
            "uv.lock",
            UV,
            [
                ("jinja2", "3.1.3", GIT),
                ("certifi", "2021.5.30", "the file vendor/certifi-2021.5.30-py2.py3-none-any.whl"),
                ("forked", "2.0", "the folder third_party/forked"),
            ],
        ),
        (
            "poetry.lock",
            POETRY,
            [
                ("jinja2", "3.1.3", GIT),
                ("wheel-from-a-url", "1.0", "example.com/w-1.0-py3-none-any.whl"),
            ],
        ),
        (
            "Pipfile.lock",
            PIPFILE,
            [
                ("jinja2", "3.1.3", "git, github.com/pallets/jinja at 3.1.3"),
                ("flask", "", f"git, github.com/pallets/flask at {SHA[:12]}"),
                (
                    "torch",
                    "2.3.1+cpu",
                    "example.com/torch-2.3.1%2Bcpu-cp312-cp312-linux_x86_64.whl",
                ),
                ("vendored", "1.2", "the file ./vendor/vendored-1.2.tar.gz"),
                ("nightly", "", "example.com/nightly.zip"),
                ("click", "", "git, github.com/pallets/click"),
            ],
        ),
        (
            "package-lock.json",
            NPM,
            [
                ("minimist", "1.2.5", f"git, github.com/minimistjs/minimist at {SHA[:12]}"),
                ("packed", "1.0.0", "the file vendor/packed-1.0.0.tgz"),
            ],
        ),
        (
            "yarn.lock",
            YARN,
            [
                ("@acme/tools", "0.3.0", f"git, github.com/acme/tools at {SHA[:12]}"),
                ("minimist", "1.2.5", f"git, github.com/minimistjs/minimist at {SHA[:12]}"),
                ("short", "2.0.0", f"git, github.com/owner/short at {SHA[:12]}"),
                ("tarball", "1.0.0", "example.com/tarball-1.0.0.tgz"),
            ],
        ),
        (
            "yarn.lock",
            BERRY,
            [("minimist", "1.2.5", f"git, github.com/minimistjs/minimist at {SHA[:12]}")],
        ),
        (
            "pnpm-lock.yaml",
            PNPM,
            [
                ("minimist", "1.2.5", f"git, github.com/minimistjs/minimist at {SHA[:12]}"),
                ("@acme/tools", "0.3.0", f"git, github.com/acme/tools at {SHA[:12]}"),
            ],
        ),
        (
            "Gemfile.lock",
            GEMFILE,
            [
                ("rack", "2.2.3", f"git, github.com/rack/rack at {SHA[:12]}"),
                ("nokogiri", "1.10.0", "the folder vendor/gems/nokogiri"),
            ],
        ),
        (
            "Cargo.lock",
            CARGO,
            [("wasmtime", "32.0.0", f"git, github.com/bytecodealliance/wasmtime at {SHA[:12]}")],
        ),
    ],
)
def test_what_each_lockfile_takes_from_elsewhere(
    tmp_path: Path, name: str, text: str, expected: list[tuple[str, str, str]]
) -> None:
    (tmp_path / name).write_text(text, encoding="utf-8")
    found = read(tmp_path)
    assert [(e.package, e.version, e.source) for e in found] == expected
    assert {e.lockfile for e in found} == {name}

    # Each one is in the project's inventory once, and not as a release of a registry.
    everything = parse_lockfiles(tmp_path)
    released = parse_lockfiles(tmp_path, released=True)
    assert len(everything) == len(set(everything))
    assert set(everything) == set(released) | set(numbered(found))
    assert not set(released) & set(numbered(found))


def test_a_password_in_an_address_is_never_shown(tmp_path: Path) -> None:
    (tmp_path / "requirements.txt").write_text(
        "six==1.16.0  # via app\n"
        "jinja2 @ git+https://robot:hunter2@github.com/pallets/jinja.git@3.1.3\n"
        "flask @ git+https://robot:hunter2@github.com/pallets/flask.git\n",
        encoding="utf-8",
    )
    assert "hunter2" not in repr(read(tmp_path))
    assert [(e.package, e.version, e.source) for e in read(tmp_path)] == [
        ("jinja2", "3.1.3", "git, github.com/pallets/jinja at 3.1.3"),
        ("flask", "", "git, github.com/pallets/flask"),
    ]


@pytest.mark.parametrize(
    ("line", "package", "version", "moving"),
    [
        ("Jinja2 @ git+https://github.com/pallets/jinja@3.1.3", "jinja2", "3.1.3", False),
        ("jinja2[i18n] @ git+https://github.com/pallets/jinja@v3.1.3", "jinja2", "3.1.3", False),
        (f"jinja2 @ git+https://github.com/pallets/jinja@{SHA}", "jinja2", "", False),
        ("jinja2 @ git+https://github.com/pallets/jinja@main", "jinja2", "", True),
        ("jinja2 @ git+https://github.com/pallets/jinja", "jinja2", "", True),
        ("-e git+https://github.com/pallets/jinja@main#egg=Jinja2", "jinja2", "", True),
        ("git+ssh://git@github.com/acme/private.git@v2.0", "github.com/acme/private", "2.0",
         False),
        ("git+https://github.com/acme/private", "github.com/acme/private", "", True),
        ('https://example.com/xformers-0.0.33-cp39-abi3-win_amd64.whl; sys_platform == "win32"',
         "xformers", "0.0.33", False),
        (
            "pip @ https://files.example.com/pip-24.0-py3-none-any.whl#sha256=ab ; python_version>'3'",  # noqa: E501
            "pip",
            "24.0",
            False,
        ),
        ("https://example.com/flash_attn-2.7.4+cu12-cp311-cp311-linux_x86_64.whl", "flash-attn",
         "2.7.4+cu12", False),
        ("jinja2 @ https://github.com/pallets/jinja/archive/refs/tags/3.1.3.tar.gz", "jinja2",
         "3.1.3", False),
    ],
)  # fmt: skip
def test_a_line_of_a_requirements_file(
    tmp_path: Path, line: str, package: str, version: str, moving: bool
) -> None:
    (tmp_path / "requirements.txt").write_text(line + "\n", encoding="utf-8")
    [one] = read(tmp_path)
    assert (one.package, one.version) == (package, version)
    if not version:
        assert one.moving is moving
    assert one.ecosystem == ("" if "/" in package else "PyPI")


@pytest.mark.parametrize(
    "line", ["-e .", "./local", "six==1.16.0", "-r other.txt", "x @ file:///x"]
)
def test_the_projects_own_folder_and_releases_are_not_elsewhere(tmp_path: Path, line: str) -> None:
    (tmp_path / "requirements.txt").write_text(line + "\n", encoding="utf-8")
    assert read(tmp_path) == []


COMPOSER = {
    "packages": [
        {"name": "a/released", "version": "v1.2.3", "time": "2024-01-01T00:00:00+00:00"},
        {
            "name": "a/main",
            "version": "dev-main",
            "source": {"url": "https://github.com/a/main.git", "reference": SHA},
            "time": "2025-02-03T10:32:03+00:00",
            "extra": {"branch-alias": {"dev-main": "6.4.x-dev"}},
        },
        {
            "name": "a/line",
            "version": "2.x-dev",
            "source": {"url": "https://github.com/a/line.git", "reference": SHA},
        },
        {
            "name": "own/folder",
            "version": "dev-main",
            "dist": {"type": "path", "url": "packages/x"},
        },
    ],
    "packages-dev": [
        {
            "name": "a/plain",
            "version": "dev-master",
            "source": {"url": "https://github.com/a/plain.git", "reference": SHA},
        }
    ],
}


def test_the_branches_of_a_composer_lock(tmp_path: Path) -> None:
    (tmp_path / "composer.lock").write_text(json.dumps(COMPOSER), encoding="utf-8")
    assert [(e.package, e.version, e.branch, e.line, e.when) for e in read(tmp_path)] == [
        ("a/main", "", "dev-main", "6.4", "2025-02-03"),
        ("a/line", "", "2.x-dev", "2", ""),
        ("a/plain", "", "dev-master", "", ""),
    ]


def test_a_lockfile_cannot_write_to_the_terminal(tmp_path: Path) -> None:
    source = {"url": "https://github.com/a/b\x07.git"}
    lock = {"packages": [{"name": "a/b", "version": "dev-\x1b[31mx\ny", "source": source}]}
    (tmp_path / "composer.lock").write_text(json.dumps(lock), encoding="utf-8")
    [one] = read(tmp_path)
    assert (one.branch, one.source) == ("dev-[31mx y", "git, github.com/a/b")


GO_MOD = """module github.com/me/app

go 1.24

require (
	github.com/redis/go-redis/v9 v9.21.0
	github.com/cloudflare/circl v1.6.3 // indirect
	github.com/crewjam/saml v0.0.0-00010101000000-000000000000
	github.com/vendored/lib v1.2.3
	github.com/me/library v1.0.0
	github.com/me/app/api v0.0.0
	github.com/around/this v1.0.0
	github.com/same/path v1.0.0
	github.com/plain/dep v1.0.0
)

replace (
	github.com/redis/go-redis/v9 => github.com/fork/redis/v9 v9.6.1-fork.1
	github.com/cloudflare/circl => codeberg.org/fork/circl v0.0.0-20230904120000-0123456789ab
	github.com/crewjam/saml => github.com/fork/saml v0.0.0-20230904120000-0123456789ab
	github.com/vendored/lib => ./third_party/lib
	github.com/me/library => ../library
	github.com/me/app/api => ./api
	github.com/around/this => ../..
	github.com/same/path => github.com/same/path v1.1.0
	github.com/not/required => github.com/fork/unused v1.0.0
)
"""


def test_the_forks_and_folders_of_a_go_mod(tmp_path: Path) -> None:
    (tmp_path / "go.mod").write_text(GO_MOD, encoding="utf-8")
    (tmp_path / "go.sum").write_text("", encoding="utf-8")
    assert [(e.package, e.fork, e.built, e.near, e.when) for e in read(tmp_path)] == [
        (
            "github.com/redis/go-redis/v9",
            "github.com/fork/redis/v9",
            "v9.6.1-fork.1",
            "9.6.1",  # what the fork was made from, and not the 9.21.0 that go.mod asks for
            "",
        ),
        (
            "github.com/cloudflare/circl",
            "codeberg.org/fork/circl",
            "v0.0.0-20230904120000-0123456789ab",
            "1.6.3",
            "2023-09-04",
        ),
        (
            "github.com/crewjam/saml",
            "github.com/fork/saml",
            "v0.0.0-20230904120000-0123456789ab",
            "",
            "2023-09-04",
        ),
        ("github.com/vendored/lib", ".", "", "1.2.3", ""),
    ]


def test_a_host_of_ones_own_has_one_owner() -> None:
    text = (
        "module go.etcd.io/etcd/v3\n"
        "require go.etcd.io/etcd/client/v3 v3.8.0\n"
        "replace go.etcd.io/etcd/client/v3 => ./client/v3\n"
    )
    assert go_mod_replaced(text) == []


def test_a_lockfile_that_cannot_be_read_is_named(tmp_path: Path) -> None:
    (tmp_path / "Cargo.lock").write_text('[[package]]\nsource = "git+https://x/y"\n', "utf-8")
    unread: list[str] = []
    assert read(tmp_path, unreadable=unread) == []
    assert unread == ["Cargo.lock"]


# -- they are looked up like any other package ---------------------------------


def _alert(package: str, version: str, ecosystem: str, fixed: str = "99", **more: Any) -> dict:
    return {
        "id": "GHSA-aaaa-bbbb-cccc",
        "summary": f"A bug in {package}",
        "database_specific": {"severity": "HIGH"},
        "affected": [
            {
                "package": {"name": package, "ecosystem": ecosystem},
                "ranges": [
                    {"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": fixed}]},
                ],
            }
        ],
        **more,
    }


@pytest.fixture
def osv_dev(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    """OSV.dev, with the records of each package; ``asked`` has every (name, version)."""
    known: dict[str, Any] = {"asked": []}

    def batch(packages: list, timeout: int = 30, prefix: str = "") -> dict[str, Any]:
        known["asked"] += [p[:2] for p in packages]
        return {"results": [{"vulns": known.get(name, [])} for name, _, _ in packages]}

    monkeypatch.setattr(osv, "query_osv_batch", batch)
    return known


@pytest.mark.parametrize(
    ("name", "text", "package", "version", "ecosystem"),
    [
        ("Gemfile.lock", GEMFILE, "rack", "2.2.3", "RubyGems"),
        ("yarn.lock", YARN, "minimist", "1.2.5", "npm"),
        ("yarn.lock", BERRY, "minimist", "1.2.5", "npm"),
        ("Cargo.lock", CARGO, "wasmtime", "32.0.0", "crates.io"),
        ("Pipfile.lock", PIPFILE, "jinja2", "3.1.3", "PyPI"),
    ],
)
def test_a_vulnerable_package_from_git_gets_its_alert(
    tmp_path: Path, osv_dev: dict, name: str, text: str, package: str, version: str, ecosystem: str
) -> None:
    (tmp_path / name).write_text(text, encoding="utf-8")
    osv_dev[package] = [_alert(package, version, ecosystem)]
    result = scan(tmp_path)
    assert (package, version) in osv_dev["asked"]
    [found] = result.results
    assert (found.vuln.package, found.vuln.version) == (package, version)
    assert found.vuln.locked_from.startswith("git, github.com/")
    assert (result.counts or {})["with_alerts"] == 1


@pytest.mark.parametrize(("name", "text"), [("uv.lock", UV), ("poetry.lock", POETRY)])
def test_pip_audit_is_asked_about_every_locked_version(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str, text: str
) -> None:
    """The case that gave "No vulnerabilities found": pip-audit never heard of jinja2 3.1.3."""
    (tmp_path / name).write_text(text, encoding="utf-8")
    seen: list[str] = []

    class Done:
        returncode, stderr = 0, ""

    def run(cmd: list[str], **_: Any) -> Done:
        seen.extend(Path(cmd[cmd.index("-r") + 1]).read_text(encoding="utf-8").split())
        Path(cmd[cmd.index("-o") + 1]).write_text('{"dependencies": []}', encoding="utf-8")
        return Done()

    monkeypatch.setattr(scanners.shutil, "which", lambda _: "/usr/bin/pip-audit")
    monkeypatch.setattr(scanners.subprocess, "run", run)
    run_pip_audit(tmp_path)
    assert "jinja2==3.1.3" in seen and "six==1.16.0" in seen
    assert not {"app==1.0", "shared==1.0"} & set(seen)
    assert "jinja2==3.1.3" not in lock_pins(tmp_path / name)[0], "it is no release of PyPI"


RACK = "https://github.com/rack/rack"


@pytest.mark.elsewhere_lookups
@pytest.mark.parametrize(
    ("ecosystem", "answer", "fork"),
    [
        # A gem's own "info" is its description.
        ("RubyGems", {"source_code_uri": RACK, "info": "Rack provides a web server"}, False),
        ("RubyGems", {"source_code_uri": f"{RACK}/tree/main/lib", "homepage_uri": "x"}, False),
        ("RubyGems", {"homepage_uri": "https://github.com/someone/else"}, True),
        ("RubyGems", {"homepage_uri": "https://rack.example.com/docs/a/b"}, False),
        ("RubyGems", {}, False),
        ("RubyGems", None, False),  # the registry did not answer
        ("npm", "Not Found", False),
        ("npm", {"repository": {"url": "git+https://github.com/Rack/Rack.git"}}, False),
        ("npm", {"repository": "github:other/rack"}, True),
        ("PyPI", {"info": {"home_page": "", "project_urls": {"Source": f"{RACK}/"}}}, False),
        ("PyPI", {"info": {"home_page": "https://github.com/x/rack", "project_urls": None}}, True),
        ("crates.io", {"crate": {"repository": RACK}}, False),
        ("crates.io", {"crate": {"repository": "https://github.com/x/y"}}, True),
        ("Go", {"repository": "https://github.com/x/y"}, False),
    ],
)  # fmt: skip
def test_a_fork_is_another_repository_than_the_registry_names(
    ecosystem: str, answer: Any, fork: bool
) -> None:
    one = Elsewhere(
        "rack", ecosystem, "x.lock", f"git, github.com/rack/rack at {SHA[:12]}", "2.2.3"
    )
    assert elsewhere.is_fork(one, lambda _: answer) is fork


@pytest.mark.elsewhere_lookups
def test_pypi_names_what_a_requirements_file_gives_as_an_address(tmp_path: Path) -> None:
    (tmp_path / "requirements.txt").write_text(
        "git+https://github.com/HuggingFace/PEFT\n"
        "git+https://github.com/openai/swarm\n"  # PyPI's swarm is another project
        "git+https://git.example.com/a/peft\n"
        "https://example.com/theme.zip\n"
        "jinja2 @ git+https://github.com/pallets/jinja\n",
        encoding="utf-8",
    )
    asked = []

    def pypi(url: str) -> dict[str, Any]:
        asked.append(url)
        return {"info": {"project_urls": {"Source": "https://github.com/huggingface/peft"}}}

    found = name_them(read(tmp_path), get=pypi)
    assert [(e.package, e.ecosystem) for e in found] == [
        ("peft", "PyPI"),
        ("github.com/openai/swarm", ""),
        ("git.example.com/a/peft", ""),
        ("example.com/theme.zip", ""),
        ("jinja2", "PyPI"),
    ]
    assert asked == ["https://pypi.org/pypi/peft/json", "https://pypi.org/pypi/swarm/json"]

    asked.clear()
    audited = {("PyPI", "swarm")}  # pip-audit's report has it, so that is its name here
    found = name_them(read(tmp_path), audited, pypi, offline=True)
    assert [e.package for e in found if e.ecosystem] == ["swarm", "jinja2"]
    assert asked == []


@pytest.mark.elsewhere_lookups
@pytest.mark.parametrize("pip", ["resolves it", "is not asked", "fails"])
def test_an_address_that_pip_resolved_was_checked_under_its_name(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, records: dict, pip: str
) -> None:
    """pip-audit reports PyPI's ``timm``, and the file has no such word."""
    (tmp_path / "requirements.txt").write_text(
        f"six==1.16.0{'  # via app' if pip == 'is not asked' else ''}\n"
        "git+https://github.com/rwightman/pytorch-image-models\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(scanners.shutil, "which", lambda _: "/bin/pip-audit")
    monkeypatch.setattr(elsewhere, "_homes", lambda *_: set())  # PyPI does not answer

    class Done:
        returncode, stdout, stderr = 0, "", ""

    def run(cmd: list[str], **_: Any) -> Done:
        names = ["six"] if "--disable-pip" in cmd else ["six", "timm"]
        if pip == "fails" and "--disable-pip" not in cmd:
            return Done()  # and no report
        report = {"dependencies": [{"name": n, "version": "1.0", "vulns": []} for n in names]}
        Path(cmd[cmd.index("-o") + 1]).write_text(json.dumps(report), encoding="utf-8")
        return Done()

    monkeypatch.setattr(scanners.subprocess, "run", run)
    result = scan(tmp_path)
    left = [] if pip == "resolves it" else ["github.com/rwightman/pytorch-image-models"]
    assert [n.package for n in result.not_checked] == left
    assert (result.counts or {})["locked"] == 2


@pytest.mark.elsewhere_lookups
def test_what_is_not_from_git_is_not_a_fork() -> None:
    one = Elsewhere("xlsx", "npm", "yarn.lock", "cdn.sheetjs.com/xlsx-0.19.3/xlsx.tgz", "0.19.3")
    assert not elsewhere.is_fork(one, lambda _: {"repository": "https://github.com/x/y"})


@pytest.mark.parametrize(("fork", "verdict"), [(False, "action"), (True, "review")])
def test_a_fork_may_have_the_fix_so_its_alert_is_for_review(
    tmp_path: Path,
    osv_dev: dict,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    fork: bool,
    verdict: str,
) -> None:
    (tmp_path / "Gemfile.lock").write_text(GEMFILE, encoding="utf-8")
    (tmp_path / "Gemfile").write_text('gem "rack"\n', encoding="utf-8")
    (tmp_path / "config.ru").write_text('require "rack"\n', encoding="utf-8")
    osv_dev["rack"] = [_alert("rack", "2.2.3", "RubyGems")]
    monkeypatch.setattr(elsewhere, "is_fork", lambda _: fork)
    assert main(["--path", str(tmp_path), "--json"]) == (1 if verdict == "action" else 0)
    [one] = json.loads(capsys.readouterr().out)["results"]
    assert one["verdict"] == verdict
    assert one["locked_from"] == f"git, github.com/rack/rack at {SHA[:12]}"
    assert ("from_fork" in one) is fork
    assert "The project takes it from git" in one["evidence"]["observations"][0]
    main(["--path", str(tmp_path)])
    where = f"git, github.com/rack/rack at {SHA[:12]}"
    assert f"from {where}" in capsys.readouterr().out
    result = scan(tmp_path)
    more = (" A fork may have the fix: look there.", ": a fork, which may have the fix")
    summary, page = render_summary(result), render_html(result)
    assert f"`rack` is taken from {where}.{more[0] if fork else ''}\n" in summary
    assert f"from {where}{more[1] if fork else ''}</td>" in page


def test_the_summary_says_where_each_package_is_from() -> None:
    def alert(cve: str, package: str, where: str) -> TriageResult:
        read = FixReading("lacks", "https://github.com/me/x/commit/1", ("x.py",), "1.0")
        vuln = Vulnerability(cve, package, "1.0", Severity.HIGH)
        return TriageResult(replace(vuln, locked_from=where, fix_reading=read), Verdict.ACTION)

    result = _result()
    result.results = [
        alert("CVE-1", "one", "git, github.com/me/one"),
        alert("CVE-2", "two", "git, github.com/me/two"),
        alert("CVE-3", "one", "git, github.com/me/one"),
        TriageResult(Vulnerability("CVE-4", "npm", "1.0", Severity.HIGH), Verdict.ACTION),
    ]
    summary, page = render_summary(result), render_html(result)
    shown = "its code lacks the fix: x.py is still as in 1.0"
    assert summary.count(" is taken from ") == 2
    first, second = summary.split("`one` is taken from git, github.com/me/one.")[1].split("`two`")
    assert f"- CVE-1: {shown}\n- CVE-3: {shown}\n" in first
    assert "CVE-2" not in first and "CVE-1" not in second
    assert page.count(f": {shown}</td>") == 3
    assert page.count('<td class="reason-cell">—</td>') == 1


def test_an_alert_about_one_copy_of_a_package_is_not_about_the_other() -> None:
    """The range of an advisory can hold both, and says where neither of them is from."""
    copy = Elsewhere("lib", "npm", "package-lock.json", "git, github.com/me/lib", "1.1.0")
    alert = Vulnerability("CVE-2026-1", "lib", "", Severity.HIGH, advisory_range="<1.1.1")
    assert engine._origin(alert, [copy]) == copy
    assert engine._origin(replace(alert, version="1.0.0"), [copy]) is None


@pytest.mark.parametrize(("affected", "known"), [("<1.2.6", True), (">=2.0.0", False)])
def test_pnpm_gives_the_range_of_an_advisory_and_not_the_version(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, affected: str, known: bool
) -> None:
    (tmp_path / "package.json").write_text("{}", encoding="utf-8")
    (tmp_path / "pnpm-lock.yaml").write_text(
        "lockfileVersion: '9.0'\n\npackages:\n\n"
        f"  minimist@https://codeload.github.com/minimistjs/minimist/tar.gz/{SHA}:\n"
        "    resolution: {tarball: x}\n    version: 1.2.5\n",
        encoding="utf-8",
    )
    alert = {
        "module_name": "minimist",
        "github_advisory_id": "GHSA-xvch-5gv4-984h",
        "vulnerable_versions": affected,
        "severity": "critical",
        "findings": [{"version": "", "paths": ["minimist"], "dev": False}],
    }
    monkeypatch.setattr(engine, "run_pnpm_audit", lambda _: {"advisories": {"1": alert}})
    [found] = scan(tmp_path).results
    where = f"git, github.com/minimistjs/minimist at {SHA[:12]}"
    assert found.vuln.locked_from == (where if known else "")


def test_malware_of_that_name_in_the_registry_is_not_the_repository(
    tmp_path: Path, osv_dev: dict
) -> None:
    (tmp_path / "Gemfile.lock").write_text(GEMFILE, encoding="utf-8")
    bad = {"id": "MAL-2026-1", "summary": "Malicious code in", "affected": []}
    osv_dev["rack"] = [bad, _alert("rack", "2.2.3", "RubyGems")]
    osv_dev["rake"] = [{**bad, "id": "MAL-2026-2"}]
    found = {(r.vuln.package, r.vuln.malware) for r in scan(tmp_path).results}
    assert found == {("rack", False), ("rake", True)}


def test_pypi_need_not_have_what_comes_from_git(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, osv_dev: dict
) -> None:
    (tmp_path / "poetry.lock").write_text(POETRY, encoding="utf-8")
    why = "Dependency not found on PyPI and could not be audited: {} ({})"
    skipped = [("jinja2", "3.1.3"), ("removed", "6.6.6")]
    report = {
        "dependencies": [{"name": n, "skip_reason": why.format(n, v)} for n, v in skipped]
        + [{"name": "six", "version": "1.16.0", "vulns": []}]
    }
    monkeypatch.setattr(engine, "run_pip_audit", lambda _: report)
    osv_dev["jinja2"] = [_alert("jinja2", "3.1.3", "PyPI"), {"id": "MAL-1", "affected": []}]
    result = scan(tmp_path)
    assert [(r.vuln.package, r.vuln.cve) for r in result.results] == [
        ("jinja2", "GHSA-aaaa-bbbb-cccc")
    ]
    assert "PyPI does not have removed 6.6.6" in result.note
    assert "jinja2" not in result.note


COMPILED = """six==1.16.0  # via app
jinja2 @ git+https://github.com/pallets/jinja@3.1.3
"""


def test_a_compiled_requirements_file_with_an_address(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, osv_dev: dict
) -> None:
    """pip-audit reads a compiled file as written, and cannot take an address there."""
    (tmp_path / "requirements.txt").write_text(COMPILED, encoding="utf-8")
    report = {"dependencies": [{"name": "six", "version": "1.16.0", "vulns": []}]}
    monkeypatch.setattr(engine, "run_pip_audit", lambda _: report)
    osv_dev["jinja2"] = [_alert("jinja2", "3.1.3", "PyPI")]
    result = scan(tmp_path)
    assert [r.vuln.package for r in result.results] == ["jinja2"]
    assert result.counts == {"locked": 2, "with_alerts": 1, "without_alerts": 1, "not_checked": 0}

    # When pip resolved the file, its report has the package, and nobody asks again.
    osv_dev["asked"].clear()
    report["dependencies"].append({"name": "Jinja2", "version": "3.1.3", "vulns": []})
    assert scan(tmp_path).results == []
    assert osv_dev["asked"] == []


def test_when_osv_dev_does_not_answer_the_address_is_named(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "requirements.txt").write_text(COMPILED, encoding="utf-8")
    report = {"dependencies": [{"name": "six", "version": "1.16.0", "vulns": []}]}
    monkeypatch.setattr(engine, "run_pip_audit", lambda _: report)

    def down(*_: Any, **__: Any) -> None:
        raise ScanError("could not reach OSV.dev (timed out).")

    monkeypatch.setattr(engine, "osv_alerts", down)
    result = scan(tmp_path)
    assert result.partial
    assert "Not checked, as they do not come from a registry: jinja2" in result.note
    offline = scan(tmp_path, skip_epss=True)
    assert offline.partial and "--offline" in offline.note


# -- what has no number to compare ---------------------------------------------


@pytest.fixture
def records(monkeypatch: pytest.MonkeyPatch) -> dict[str, list[dict[str, Any]]]:
    """OSV.dev's records by package, and no registry that knows a release's day."""
    known: dict[str, list[dict[str, Any]]] = {}
    monkeypatch.setattr(
        osv, "osv_ids", lambda asked: [[r["id"] for r in known.get(n, [])] for n, _, _ in asked]
    )
    monkeypatch.setattr(osv, "osv_records", lambda name, _ecosystem: known[name])
    monkeypatch.setattr(
        "depquiet.rangecheck_locks.LockSources.released", lambda *_: known.get("days", [None])[0]
    )
    return known


def _advisory(
    n: int, package: str, *events: dict[str, str], published: str = "2024-06-01", **more: Any
) -> dict[str, Any]:
    return {
        "id": f"GHSA-{n:04d}-xxxx-xxxx",
        "published": f"{published}T00:00:00Z",
        "database_specific": {"severity": more.pop("severity", "HIGH")},
        "affected": [
            {
                "package": {"name": package, "ecosystem": more.pop("ecosystem", "Go")},
                "ranges": [{"type": "SEMVER", "events": list(events)}],
            }
        ],
        **more,
    }


FROM_THE_START = {"introduced": "0"}
FIXED_LATER = [FROM_THE_START, {"fixed": "1.5.0"}]


def _fork(built: str = "", near: str = "", when: str = "") -> Elsewhere:
    return Elsewhere(
        "g/lib", "Go", "go.mod", "the fork g/fork", fork="g/fork", built=built, near=near, when=when
    )


@pytest.mark.elsewhere_lookups
@pytest.mark.parametrize(
    ("fork", "events", "listed"),
    [
        # A tag says which release the fork was made from.
        (_fork("v1.4.0-x.1", near="1.4.0"), FIXED_LATER, True),
        (_fork("v1.5.0-x.1", near="1.5.0"), FIXED_LATER, False),
        (_fork("v1.4.0-x.1", near="1.4.0"), [{"introduced": "2.0.0"}], False),
        # A commit has a day: a fix that came out later cannot be in it.
        (_fork("v0-c", near="1.6.0", when="2024-01-01"), FIXED_LATER, True),
        (_fork("v0-c", near="1.6.0", when="2025-01-01"), FIXED_LATER, False),
        # Unless the release that go.mod asks for lacks it too.
        (_fork("v0-c", near="1.4.0", when="2025-01-01"), FIXED_LATER, True),
        # A bug that came with a later release is not in the fork.
        (_fork("v0-c", near="1.6.0", when="2024-01-01"), [{"introduced": "2.0.0"}], False),
        # No fix at all.
        (_fork("v0-c", near="1.6.0", when="2025-01-01"), [FROM_THE_START], True),
    ],
)  # fmt: skip
def test_which_advisories_a_fork_may_be_open_to(
    records: dict, fork: Elsewhere, events: list[dict[str, str]], listed: bool
) -> None:
    records["g/lib"] = [_advisory(1, "g/lib", *events)]
    records["days"] = ["2024-06-01"]  # when the fix was released
    assert [n.advisories for n in unknown([fork])] == ([("GHSA-0001-xxxx-xxxx",)] if listed else [])


@pytest.mark.elsewhere_lookups
def test_the_day_of_the_fix_counts_and_not_the_day_of_the_advisory(records: dict) -> None:
    """GitHub published many old advisories years after their fix."""
    fixed = [FROM_THE_START, {"fixed": "1.5.0"}]
    records["g/lib"] = [_advisory(1, "g/lib", *fixed, published="2025-12-01")]
    records["days"] = ["2023-01-01"]
    fork = _fork("v0-c", near="1.6.0", when="2024-01-01")
    assert unknown([fork]) == []
    records["days"] = [None]  # the registry did not say: the advisory's own day is all there is
    assert len(unknown([fork])) == 1


@pytest.mark.elsewhere_lookups
def test_what_is_not_listed_for_a_fork(records: dict) -> None:
    fork = _fork("v1.4.0-x.1", near="1.4.0")
    open_ = [FROM_THE_START, {"fixed": "1.5.0"}]
    about_the_fork = _advisory(1, "g/lib", *open_)
    about_the_fork["affected"].append({"package": {"name": "g/fork", "ecosystem": "Go"}})
    records["g/lib"] = [
        about_the_fork,  # compared with the fork's own version, in the ordinary scan
        _advisory(2, "g/lib", *open_, withdrawn="2025-01-01T00:00:00Z"),
        {**_advisory(3, "g/lib", *open_), "id": "MAL-2026-3"},
        _advisory(4, "g/lib", *open_),
        _advisory(5, "g/lib", *open_, aliases=["CVE-2026-5"]),
    ]
    [one] = unknown([fork], {"CVE-2026-5"})  # that one has an alert already
    assert one.advisories == ("GHSA-0004-xxxx-xxxx",)
    assert "the fix of 1 more advisory:" in one.why
    assert one.key == ("Go", "g/fork")


@pytest.mark.elsewhere_lookups
def test_one_vulnerability_with_two_records_counts_once(records: dict) -> None:
    ghsa = _advisory(1, "g/lib", FROM_THE_START, aliases=["CVE-2026-1", "GO-2026-1"])
    records["g/lib"] = [{**ghsa, "id": "GO-2026-1", "aliases": ["CVE-2026-1"]}, ghsa]
    [one] = unknown([_fork("v1.4.0", near="1.4.0")])
    assert one.advisories == ("GHSA-0001-xxxx-xxxx",)
    assert "the fix of 1 advisory:" in one.why


def test_one_vulnerability_with_two_records_has_the_links_of_both() -> None:
    """GitHub's record of golang.org/x/net often lacks the change that fixes it. Go's has it."""
    links = [{"type": "FIX", "url": "https://go.dev/cl/1"}]
    ghsa = _advisory(1, "g/lib", FROM_THE_START, aliases=["CVE-2026-1"], references=[])
    go = {**ghsa, "id": "GO-2026-1", "references": links}
    other = _advisory(2, "g/lib", FROM_THE_START)
    [first, second] = sorted(elsewhere.distinct([go, other, ghsa]), key=lambda r: r["id"])
    assert (first["id"], first["references"]) == (ghsa["id"], links)
    assert (second["references"], ghsa["references"]) == ([], [])


@pytest.mark.elsewhere_lookups
@pytest.mark.parametrize(
    ("branch", "fixed", "listed"),
    [
        # 6.4.x-dev leads to 6.4's next release, which is after every fix of 6.4.
        ({"line": "6.4", "when": "2025-01-01"}, "6.4.29", False),
        ({"line": "6.4", "when": "2024-01-01"}, "6.4.29", True),
        # A fix that only came out in 7.0 never reached that branch.
        ({"line": "6.4", "when": "2025-01-01"}, "7.0.0", True),
        ({"when": "2025-01-01"}, "6.4.29", False),
        ({"when": "2024-01-01"}, "6.4.29", True),
        ({}, "6.4.29", False),
        ({}, "", True),
    ],
)
def test_which_advisories_a_branch_may_be_open_to(
    records: dict, branch: dict[str, str], fixed: str, listed: bool
) -> None:
    events = [FROM_THE_START, {"fixed": fixed}] if fixed else [FROM_THE_START]
    records["a/b"] = [_advisory(1, "a/b", *events, ecosystem="Packagist")]
    records["days"] = ["2024-06-01"]
    one = Elsewhere("a/b", "Packagist", "composer.lock", "git, x", branch="dev-main", **branch)
    assert bool(unknown([one])) is listed


@pytest.mark.elsewhere_lookups
def test_a_commit_without_a_day_is_open_to_every_advisory_and_a_moving_one_to_the_unfixed(
    records: dict,
) -> None:
    records["jinja2"] = [
        _advisory(1, "jinja2", FROM_THE_START, {"fixed": "3.1.6"}, ecosystem="PyPI"),
        _advisory(2, "jinja2", FROM_THE_START, ecosystem="PyPI", severity="CRITICAL"),
    ]
    commit = Elsewhere("jinja2", "PyPI", "requirements.txt", GIT)
    [one] = unknown([commit])
    assert set(one.advisories) == {"GHSA-0001-xxxx-xxxx", "GHSA-0002-xxxx-xxxx"}
    assert one.severity == "critical"
    [one] = unknown([Elsewhere("jinja2", "PyPI", "requirements.txt", "git, x", moving=True)])
    assert one.advisories == ("GHSA-0002-xxxx-xxxx",)
    assert "No release fixes 1 advisory" in one.why


@pytest.mark.elsewhere_lookups
def test_what_is_worst_comes_first_and_what_nobody_names_is_left_out(records: dict) -> None:
    for name, severity in (("g/low", "LOW"), ("g/worst", "CRITICAL"), ("g/a", None)):
        records[name] = [_advisory(1, name, FROM_THE_START, severity=severity)]
    found = [
        Elsewhere(name, "Go", "go.mod", "the fork x", fork="x", near="1.0.0")
        for name in ("g/a", "g/low", "g/unknown", "g/worst")
    ]
    assert [(n.package, n.severity) for n in unknown(found)] == [
        ("g/worst", "critical"),
        ("g/low", "low"),
        ("g/a", ""),
    ]


@pytest.mark.elsewhere_lookups
def test_a_package_with_a_number_is_not_asked_about(records: dict) -> None:
    records["jinja2"] = [_advisory(1, "jinja2", FROM_THE_START, ecosystem="PyPI")]
    assert unknown([Elsewhere("jinja2", "PyPI", "uv.lock", GIT, "3.1.3")]) == []


@pytest.mark.elsewhere_lookups
def test_offline_and_without_a_name_it_is_still_listed() -> None:
    named = Elsewhere("jinja2", "PyPI", "requirements.txt", GIT)
    nameless = Elsewhere("github.com/x/y", "", "requirements.txt", "git, github.com/x/y", "1.0")
    assert numbered([nameless]) == []
    assert [(n.package, n.advisories) for n in unknown([named, nameless], offline=True)] == [
        ("jinja2", ()),
        ("github.com/x/y", ()),
    ]
    assert "--offline" in unknown([named], offline=True)[0].why
    assert "does not give its name" in unknown([nameless])[0].why


# -- the reports ---------------------------------------------------------------

LISTED = NotChecked(
    "github.com/cloudflare/circl",
    "v0.0.0-20230904120000-0123456789ab",
    "Go",
    "go.mod",
    "go.mod builds the fork codeberg.org/fork/circl instead. It may lack the fix of 2 advisories:",
    ("GHSA-0001-xxxx-xxxx", "GO-2026-2"),
    "high",
    fork="g/3",
)


def _result(**more: Any) -> ScanResult:
    packages = {("Go", f"g/{i}") for i in range(4)}
    return ScanResult("p", "osv", 0, [], packages=packages, **more)


def test_the_three_counts() -> None:
    assert ScanResult("p", "npm", 0, []).counts is None
    assert _result().counts == {
        "locked": 4,
        "with_alerts": 0,
        "without_alerts": 4,
        "not_checked": 0,
    }
    # One can have an alert and lack other fixes. An alert of something else is not ours.
    both = NotChecked("g/1", "", "Go", "go.mod", "")
    counts = _result(alerted={("Go", "g/1"), ("npm", "g/2")}, not_checked=[LISTED, both]).counts
    assert counts == {"locked": 4, "with_alerts": 1, "without_alerts": 2, "not_checked": 2}
    only_in_go_mod = NotChecked("g/new", "", "Go", "go.mod", "")
    assert (_result(not_checked=[only_in_go_mod]).counts or {})["locked"] == 5


def test_a_clean_project_says_how_many_packages_it_has(
    tmp_path: Path, osv_dev: dict, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "Gemfile.lock").write_text(GEMFILE, encoding="utf-8")
    assert main(["--path", str(tmp_path)]) == 0
    assert "No vulnerabilities found in 3 locked packages." in capsys.readouterr().out


def test_what_only_depquiet_reports_is_not_counted_as_without_alerts(
    tmp_path: Path,
    osv_dev: dict,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    (tmp_path / "Gemfile.lock").write_text(GEMFILE, encoding="utf-8")
    missed = Correction("GHSA-x", "RubyGems", "rake", "13.0.6", "HIGH", "", "", "", False)
    monkeypatch.setattr("depquiet.cli.check_corrections", lambda _: [missed])
    main(["--path", str(tmp_path), "--json"])
    counts = json.loads(capsys.readouterr().out)["packages"]
    assert (counts["with_alerts"], counts["without_alerts"]) == (1, 2)


@pytest.mark.elsewhere_lookups
def test_a_fork_keeps_a_project_from_being_called_clean(
    tmp_path: Path,
    osv_dev: dict,
    records: dict,
    capsys: pytest.CaptureFixture[str],
) -> None:
    (tmp_path / "go.mod").write_text(GO_MOD, encoding="utf-8")
    (tmp_path / "go.sum").write_text("", encoding="utf-8")
    name = "github.com/redis/go-redis/v9"
    records[name] = [_advisory(1, name, {"introduced": "9.6.0"}, {"fixed": "9.6.3"})]
    assert main(["--path", str(tmp_path)]) == 0
    text = capsys.readouterr().out
    assert "No vulnerabilities found" not in text
    assert "No alerts in the 5 packages that could be compared." in text
    assert "NOT CHECKED: 1 package" in text
    assert "GHSA-0001-xxxx-xxxx" in text

    assert main(["--path", str(tmp_path), "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["partial"] is True
    assert data["packages"] == {
        "locked": 6,  # not the two folders of the project's own
        "with_alerts": 0,
        "without_alerts": 5,
        "not_checked": 1,
    }
    [one] = data["not_checked"]
    assert (one["package"], one["version"], one["severity"]) == (name, "v9.6.1-fork.1", "high")
    assert one["advisories"] == ["GHSA-0001-xxxx-xxxx"]


def test_the_summary_and_the_html_report_name_them() -> None:
    result = _result(not_checked=[LISTED], partial=True)
    summary = render_summary(result)
    assert "All clear" not in summary and "No vulnerabilities found" not in summary
    assert "4 locked packages: 0 with alerts, 3 without, 1 not checked." in summary
    assert "| `github.com/cloudflare/circl` (high) |" in summary
    assert "[GHSA-0001-xxxx-xxxx](https://github.com/advisories/GHSA-0001-xxxx-xxxx)" in summary
    page = render_html(result)
    assert "All clear" not in page
    assert "1 not checked" in page
    assert '<a href="https://osv.dev/vulnerability/GO-2026-2">GO-2026-2</a>' in page
    assert "Not checked" not in render_html(_result())


def test_the_module_reads_what_the_scan_reads() -> None:
    assert set(elsewhere._READERS) <= {name for name, _ in osv._LOCKFILE_PARSERS}
