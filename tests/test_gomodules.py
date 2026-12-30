"""The domains of Go modules. Every name here is invented."""

from __future__ import annotations

import json
from datetime import UTC, date, datetime
from pathlib import Path

import pytest

from depquiet import domains, gomodules, names, pypi
from depquiet.cli import names_main
from depquiet.gomodules import Module, in_project, made, needs

SETTINGS = gomodules._settings  # the real one, before tests/conftest.py takes its place

GO_MOD = """module zorbly.dev/app

go 1.24

require go.quimbo.dev/print v1.2.0 // indirect
require (
	go.zorbly.dev/ink v0.0.0-20230525184311-b8eac61e914a
	"go.quimbo.dev/paper" v1.0.0-rc.1+incompatible //indirect
	// old.quimbo.dev/print v0.9.0
	local.quimbo.dev/a v1.0.0
	go.moved.dev/b v1.0.0
	one.moved.dev/c v1.1.0
	github.com/quimbo/x v1.0.0
)

exclude no.quimbo.dev/print v1.0.0

replace go.moved.dev/b => github.com/quimbo/b v1.0.1

replace (
	local.quimbo.dev/a v1.0.0 => ../a
	one.moved.dev/c v1.0.0 => github.com/quimbo/c v1.0.0
	unused.dev/d => other.dev/d v1.0.0
)
"""


class World:
    """What the registries and the mirror of Go answer."""

    def __init__(self) -> None:
        self.had: dict[str, dict] = {}
        self.made: dict[str, str | Exception] = {}
        self.asked: list[str] = []

    def fetch(self, url: str, accept: str = "") -> bytes | None:
        self.asked.append(url)
        if url == domains._IANA:
            ends = [[["dev", "io"], ["https://rdap.test/"]]]
            return json.dumps({"services": ends}).encode()
        if url.startswith(gomodules._MIRROR):
            said = self.made.get(url.removeprefix(gomodules._MIRROR).removesuffix(".info"))
            if isinstance(said, Exception):
                raise said
            return None if said is None else json.dumps({"Time": said}).encode()
        name = url.rpartition("/")[2]
        return json.dumps(self.had[name]).encode() if name in self.had else None

    def has(self, name: str, *states: str, **days: str) -> None:
        events = [{"eventAction": what, "eventDate": when} for what, when in days.items()]
        self.had[name] = {"status": list(states or ("active",)), "events": events}


@pytest.fixture
def world(monkeypatch):
    world = World()
    monkeypatch.setattr(domains, "_fetch", world.fetch)
    monkeypatch.setattr(domains, "_absent", lambda name: name not in world.had)
    monkeypatch.setattr(gomodules, "_fetch", world.fetch)
    return world


def _go_mod(path: Path, *needed: str, more: str = "") -> Path:
    path.mkdir(parents=True, exist_ok=True)
    lines = "\n".join(f"\t{one}" for one in needed)
    text = f"module zorbly.dev/app\n\nrequire (\n{lines}\n)\n{more}"
    (path / "go.mod").write_text(text)
    return path


# ------------------------------------------------------------------- what go.mod says


def test_what_go_takes_for_a_go_mod():
    assert list(needs(GO_MOD)) == [
        ("go.quimbo.dev/print", "v1.2.0", 5),
        ("go.zorbly.dev/ink", "v0.0.0-20230525184311-b8eac61e914a", 7),
        ("go.quimbo.dev/paper", "v1.0.0-rc.1+incompatible", 8),
        ("github.com/quimbo/b", "v1.0.1", 18),  # what takes its place
        ("one.moved.dev/c", "v1.1.0", 12),  # and here it was for another release
        ("github.com/quimbo/x", "v1.0.0", 13),
    ]


@pytest.mark.parametrize(
    "path",
    [
        *("github.com/quimbo/x", "gitlab.com/quimbo/x", "gopkg.in/yaml.v3", "golang.org/x/net"),
        *("google.golang.org/grpc", "k8s.io/api", "sigs.k8s.io/yaml", "cloud.google.com/go"),
        "go.googlesource.com/tools",
    ],
)
def test_the_places_where_many_have_their_code(tmp_path, path):
    _go_mod(tmp_path, f"{path} v1.0.0", "github.com.quimbo.dev/x v1.0.0")
    assert [m.path for m in in_project(tmp_path)] == ["github.com.quimbo.dev/x"]


def test_which_files_it_reads(tmp_path):
    for folder in ("", "tools", "testdata", "vendor/quimbo.dev/x", "node_modules/x", "skipped"):
        _go_mod(tmp_path / folder, "quimbo.dev/x v1.0.0")
    (tmp_path / "other.mod").write_text("require quimbo.dev/y v1.0.0\n")
    found = [m.where for m in in_project(tmp_path, ["skipped/*"])]
    assert found == ["go.mod:4", "tools/go.mod:4"]


@pytest.mark.parametrize("name", ["GOPRIVATE", "GONOPROXY", "GONOSUMDB"])
def test_private_modules_are_told_to_nobody(tmp_path, monkeypatch, name):
    said = {name: "*.quimbo.dev, zorbly.dev/secret"}
    monkeypatch.setattr(gomodules, "_settings", lambda: said)
    _go_mod(
        tmp_path,
        *("go.quimbo.dev/a/b v1.0.0", "zorbly.dev/secret/x v1.0.0"),
        *("quimbo.dev/a v1.0.0", "zorbly.dev/secrets v1.0.0", "zorbly.dev v1.0.0"),
    )
    paths = [m.path for m in in_project(tmp_path)]
    assert paths == ["quimbo.dev/a", "zorbly.dev/secrets", "zorbly.dev"]


@pytest.mark.parametrize(
    ("platform", "variable", "file"),
    [
        ("linux", "XDG_CONFIG_HOME", "go/env"),
        ("win32", "APPDATA", "go/env"),
        ("linux", "HOME", ".config/go/env"),
        ("darwin", "HOME", "Library/Application Support/go/env"),
    ],
)
def test_the_settings_that_go_env_wrote(tmp_path, monkeypatch, platform, variable, file):
    for name in ("XDG_CONFIG_HOME", "APPDATA", "GOENV", "GOPRIVATE", "GOPROXY"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(gomodules.sys, "platform", platform)
    monkeypatch.setenv(variable, str(tmp_path))
    if variable == "HOME":
        monkeypatch.setenv("USERPROFILE", str(tmp_path))
    assert "GOPRIVATE" not in SETTINGS()
    (tmp_path / file).parent.mkdir(parents=True)
    (tmp_path / file).write_text("GOPRIVATE=*.quimbo.dev\nGOPROXY=direct\n")
    assert (SETTINGS()["GOPRIVATE"], SETTINGS()["GOPROXY"]) == ("*.quimbo.dev", "direct")
    monkeypatch.setenv("GOPRIVATE", "zorbly.dev")
    monkeypatch.setenv("GOPROXY", "")  # for go, an empty one is not set
    assert (SETTINGS()["GOPRIVATE"], SETTINGS()["GOPROXY"]) == ("zorbly.dev", "direct")
    monkeypatch.setenv("GOENV", "off")
    assert "GOPROXY" not in {k for k, v in SETTINGS().items() if v}


# ------------------------------------------------------------------- when a release was made


def test_the_day_that_the_name_of_a_release_says(world):
    for version in (
        *("v0.0.0-20230525184311-b8eac61e914a", "v1.2.1-0.20230525184311-b8eac61e914a"),
        *("v1.2.0-rc.1.0.20230525184311-b8eac61e914a", "v2.0.0-20230525184311-b8eac61e914a"),
        "v2.0.0-20230525184311-b8eac61e914a+incompatible",
    ):
        day = made(Module("quimbo.dev/x", version))
        assert day == datetime(2023, 5, 25, 18, 43, 11, tzinfo=UTC)
    assert made(Module("quimbo.dev/x", "v0.0.0-00010101000000-000000000000")) is None
    assert made(Module("quimbo.dev/x", "v0.0.0-20239925184311-b8eac61e914a")) is None
    assert world.asked == []


def test_the_day_that_the_mirror_says(world):
    world.made["quimbo.dev/!big!print/@v/v1.0.0-!r!c1"] = "2023-05-25T18:43:11Z"
    day = datetime(2023, 5, 25, 18, 43, 11, tzinfo=UTC)
    assert made(Module("quimbo.dev/BigPrint", "v1.0.0-RC1")) == day
    world.made["quimbo.dev/x/@v/v1.0.0"] = "0001-01-01T00:00:00Z"
    assert made(Module("quimbo.dev/x", "v1.0.0")) is None
    assert made(Module("quimbo.dev/not-there", "v1.0.0")) is None
    world.made["quimbo.dev/x/@v/v1.0.0"] = pypi.Unanswered("it answered 410")
    assert made(Module("quimbo.dev/x", "v1.0.0")) is None
    world.made["quimbo.dev/x/@v/v1.0.0"] = pypi.Unanswered("it answered 503")
    with pytest.raises(pypi.Unanswered):
        made(Module("quimbo.dev/x", "v1.0.0"))


@pytest.mark.parametrize(
    ("proxy", "asks"),
    [
        *((None, True), ("https://proxy.golang.org,direct", True)),
        *(("direct", False), ("off", False), ("https://go.zorbly.dev", False)),
    ],
)
def test_somebody_who_does_not_use_the_mirror(world, monkeypatch, proxy, asks):
    monkeypatch.setattr(gomodules, "_settings", lambda: {"GOPROXY": proxy} if proxy else {})
    world.made["quimbo.dev/x/@v/v1.0.0"] = "2023-05-25T18:43:11Z"
    if asks:
        assert made(Module("quimbo.dev/x", "v1.0.0"))
    else:
        with pytest.raises(pypi.Unanswered):
            made(Module("quimbo.dev/x", "v1.0.0"))
    assert bool(world.asked) is asks


# ------------------------------------------------------------------- who has the domain


def test_a_domain_that_is_newer_than_the_release(tmp_path, world):
    _go_mod(tmp_path, "go.quimbo.dev/print v1.2.0", "go.quimbo.dev/ink v1.9.0")
    world.has("quimbo.dev", registration="2025-03-14T10:00:00Z")
    world.made["go.quimbo.dev/print/@v/v1.2.0"] = "2020-02-10T00:00:00Z"
    world.made["go.quimbo.dev/ink/@v/v1.9.0"] = "2026-07-01T00:00:00Z"
    (one,) = domains.find(tmp_path).of_modules
    assert (one.name, one.made) == ("quimbo.dev", date(2020, 2, 10))
    assert [(m.path, m.where) for m in one.modules] == [("go.quimbo.dev/print", "go.mod:4")]


@pytest.mark.parametrize(
    ("registered", "release", "found"),
    [
        ("2025-03-14T10:00:00Z", "2025-03-13T09:00:00Z", True),
        ("2025-03-14T10:00:00Z", "2025-03-13T11:00:00Z", False),  # the same day
        ("2025-03-14T10:00:00Z", "2025-03-15T00:00:00Z", False),
        ("2019-08-31T10:00:00Z", "2017-01-01T00:00:00Z", False),  # before Go had a mirror
        ("2019-09-02T10:00:00Z", "2017-01-01T00:00:00Z", True),
    ],
)
def test_the_days(tmp_path, world, registered, release, found):
    _go_mod(tmp_path, "quimbo.dev/print v1.2.0")
    world.has("quimbo.dev", registration=registered)
    world.made["quimbo.dev/print/@v/v1.2.0"] = release
    report = domains.find(tmp_path)
    assert bool(report.of_modules) is found
    assert (report.asked, report.not_told, report.unknown) == (1, [], [])


def test_a_domain_that_nobody_has_or_that_expired(tmp_path, world):
    _go_mod(tmp_path, "go.quimbo.dev/print v1.2.0", "zorbly-ink.dev/x v1.0.0", "fine.dev/x v1.0.0")
    world.has("zorbly-ink.dev", "pending delete", expiration="2026-06-05T09:00:00Z")
    world.has("fine.dev")
    report = domains.find(tmp_path)
    states = [(one.name, one.to_dict()["state"]) for one in report.of_modules]
    assert states == [("quimbo.dev", "nobody"), ("zorbly-ink.dev", "expired")]
    assert report.nobodys == []  # each one is said once
    assert not any(url.startswith(gomodules._MIRROR) for url in world.asked)


def test_a_domain_that_a_script_uses_too(tmp_path, world):
    _go_mod(tmp_path, "go.quimbo.dev/print v1.2.0")
    (tmp_path / "install.sh").write_text("curl https://get.quimbo.dev | sh\n")
    report = domains.find(tmp_path)
    assert [one.where for one in report.nobodys] == [("install.sh:1",)]
    assert [one.name for one in report.of_modules] == ["quimbo.dev"]
    assert report.asked == 1


@pytest.mark.parametrize("name", ["quimbo.dev", "go.quimbo.dev", "go.quimbo.dev/print"])
def test_a_domain_that_somebody_looked_at(tmp_path, world, name):
    _go_mod(tmp_path, "go.quimbo.dev/print v1.2.0")
    assert domains.find(tmp_path, accepted=[name]).asked == 0
    assert domains.find(tmp_path, accepted=["go.quimbo.dev/ink"]).asked == 1


def test_names_that_only_show_where_the_real_one_goes(tmp_path, world):
    _go_mod(tmp_path, "example.com/x v1.0.0", "go.your-company.com/x v1.0.0", "acme.dev/x v1.0.0")
    assert domains.find(tmp_path).asked == 0


def test_the_mirror_that_does_not_answer(tmp_path, world, capsys):
    _go_mod(tmp_path, "quimbo.dev/print v1.2.0")
    _go_mod(tmp_path / "tools", "quimbo.dev/print v1.2.0")
    world.has("quimbo.dev", registration="2025-03-14T10:00:00Z")
    world.made["quimbo.dev/print/@v/v1.2.0"] = pypi.Unanswered("it answered 503")
    assert domains.find(tmp_path).not_told == ["quimbo.dev/print"]
    assert names_main([str(tmp_path)]) == 2
    said = " ".join(capsys.readouterr().out.split())
    assert "NOT CHECKED, because proxy.golang.org was not asked or did not answer" in said
    assert "older than their domain: quimbo.dev/print." in said


def test_the_registry_that_does_not_answer(tmp_path, world, monkeypatch):
    _go_mod(tmp_path, "quimbo.dev/print v1.2.0", "quimbo.cn/print v1.2.0", "zorbly.jp/x v1.0.0")
    fetch = world.fetch

    def down(url, accept=""):
        if "/domain/" in url:
            raise pypi.Unanswered("it answered 503")
        return fetch(url)

    monkeypatch.setattr(domains, "_fetch", down)
    monkeypatch.setattr(domains, "_lookup", lambda host: not host.endswith(".cn"))
    report = domains.find(tmp_path)
    assert (report.unknown, report.doubt) == (["quimbo.dev"], ["quimbo.cn"])
    assert (report.modules, report.modules_are_fine) == (3, False)


# ------------------------------------------------------------------- the command


def test_the_command_says_it(tmp_path, world, capsys):
    _go_mod(tmp_path, "quimbo.dev/print v1.2.0", "quimbo.dev/ink v1.4.0", "zorbly-ink.dev/x v1.0.0")
    _go_mod(tmp_path / "tools", "quimbo.dev/print v1.2.0")
    world.has("quimbo.dev", registration="2025-03-14T10:00:00Z")
    world.made["quimbo.dev/print/@v/v1.2.0"] = "2020-02-10T00:00:00Z"
    world.made["quimbo.dev/ink/@v/v1.4.0"] = "2021-02-01T00:00:00Z"
    assert names_main([str(tmp_path)]) == 1
    said = " ".join(capsys.readouterr().out.split())
    assert "These modules of Go have a domain that is free, that expired, or that is newer" in said
    assert "quimbo.dev/print v1.2.0 go.mod:4, tools/go.mod:4 quimbo.dev/ink v1.4.0 go.mod:5" in said
    assert (
        "Somebody registered quimbo.dev on 14 March 2025, and the releases that you use are" in said
    )
    assert "older (1 February 2021 the last one). It can be the same people" in said
    assert "zorbly-ink.dev/x v1.0.0 go.mod:6 The registry of .dev says that nobody has it." in said
    assert "`go get -u`" in said
    assert "about 2 domains. Nothing was installed or run." in said


def test_one_release_in_the_command_and_in_json(tmp_path, world, capsys):
    _go_mod(tmp_path, "quimbo.dev/print v1.2.0")
    world.has("quimbo.dev", registration="2025-03-14T10:00:00Z")
    world.made["quimbo.dev/print/@v/v1.2.0"] = "2020-02-10T00:00:00Z"
    said = " ".join(" ".join(names.lines(names.read(tmp_path))).split())
    assert "the release that you use is older (10 February 2020). It can be" in said
    assert names_main([str(tmp_path), "--json"]) == 1
    data = json.loads(capsys.readouterr().out)
    assert data["domains_of_go_modules"] == [
        {
            "name": "quimbo.dev",
            "modules": [{"module": "quimbo.dev/print", "release": "v1.2.0", "where": "go.mod:4"}],
            **{"state": "registered later", "expired": None, "registered": "2025-03-14"},
            "release_made": "2020-02-10",
        }
    ]
    assert data["go_modules_not_checked"] == []


def test_a_go_project_where_everything_is_fine(tmp_path, world, capsys):
    _go_mod(tmp_path, "quimbo.dev/print v1.2.0", "github.com/quimbo/x v1.0.0")
    world.has("quimbo.dev", registration="2020-01-03T10:00:00Z")
    world.made["quimbo.dev/print/@v/v1.2.0"] = "2020-02-10T00:00:00Z"
    _go_mod(tmp_path / "tools", "quimbo.dev/print v1.1.0")
    assert names_main([str(tmp_path)]) == 0
    said = " ".join(capsys.readouterr().out.split())
    assert "this is only about the install commands and the domains of your Go modules." in said
    fine = "None of the domains of your Go modules (1) looks free, expired or taken by somebody"
    assert fine in said
    world.has("quimbo.dev", "redemption period")
    assert names_main([str(tmp_path)]) == 1
    assert "None of the domains" not in capsys.readouterr().out
