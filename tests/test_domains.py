"""The domains that nobody has. Every name here is invented."""

from __future__ import annotations

import json
import socket
import subprocess
import time
from pathlib import Path

import pytest

from depquiet import domains, names, pypi
from depquiet.cli import names_main

LOOKUP = domains._lookup  # the real one, before tests/conftest.py takes its place
HASH = "0123456789abcdef" * 4
SERVICES = {
    **dict.fromkeys(("uk", "tw", "ng"), "https://rdap.countries.test/"),
    **{"dev": "https://rdap.dev.test", "com": "https://rdap.com.test/v1/"},
    **{"ai": "https://rdap.ai.test/", "ml": "https://rdap.ml.test/"},
    **{"no": "https://rdap.no.test/"},
}


ABSENT = domains._absent  # the real one: in the tests of the command nobody asks DNS


class World:
    """What DNS and the registries answer."""

    def __init__(self) -> None:
        self.hosts = {"pypi.org"}
        self.no_address: set[str] = set()  # domains that are there, and have no page
        self.had: dict[str, dict] = {}
        self.down: set[str] = set()
        self.asked: list[str] = []

    def lookup(self, host: str) -> bool:
        if host in self.down:
            raise pypi.Unanswered("Temporary failure in name resolution")
        return host in self.hosts

    def absent(self, name: str) -> bool:
        return not self.lookup(name) and name not in self.no_address

    def fetch(self, url: str, accept: str = "") -> bytes | None:
        self.asked.append(url)
        if url in self.down:
            raise pypi.Unanswered("it answered 503")
        if url == domains._IANA:
            time.sleep(0.05)  # the others would ask for it too
            old = "http://rdap.old.test/"  # some registries have two addresses
            found = [[[end], [old, address]] for end, address in SERVICES.items()]
            return json.dumps({"services": found}).encode()
        name = url.rpartition("/")[2]
        return json.dumps(self.had[name]).encode() if name in self.had else None

    def has(self, name: str, *states: str, **days: str) -> None:
        events = [{"eventAction": what, "eventDate": when} for what, when in days.items()]
        self.had[name] = {"status": list(states or ("active",)), "events": events}


@pytest.fixture
def world(monkeypatch):
    world = World()
    monkeypatch.setattr(domains, "_lookup", world.lookup)
    monkeypatch.setattr(domains, "_absent", world.absent)
    monkeypatch.setattr(domains, "_fetch", world.fetch)
    return world


def _used(text: str, name: str = "install.sh") -> list[tuple[str, int, bool]]:
    return list(domains.used(text, Path(name)))


def _git(path: Path, *args: str, day: str = "2024-05-01") -> None:
    when = f"{day}T12:00:00+00:00"
    env = {"GIT_AUTHOR_DATE": when, "GIT_COMMITTER_DATE": when, "PATH": "/usr/bin:/bin"}
    who = ("-c", "user.name=Ada", "-c", "user.email=ada@zorbly.dev")
    subprocess.run(["git", "-C", str(path), *who, *args], check=True, capture_output=True, env=env)


# ------------------------------------------------------------------- what takes code


@pytest.mark.parametrize(
    ("line", "file"),
    [
        ("curl -fsSL https://get.zorbly.dev | sh", "README.md"),
        ("curl -fsSL https://get.zorbly.dev/install | sudo -E bash -s -- --yes", "README.md"),
        ("bash <(curl -fsSL https://zorbly.dev/install)", "guide.rst"),
        ('sudo bash -c "$(wget -qO- https://zorbly.dev/setup)"', "guide.md"),
        ("irm https://zorbly.dev/install | iex", "README.md"),
        ("curl -sSL https://zorbly.dev/setup | python3 -", "README.md"),
        ("curl -L -o tool.zip https://dl.zorbly.dev/tool/LATEST", "deploy.sh"),
        ("curl -LO https://dl.zorbly.dev/tool", "deploy.sh"),
        ("curl -L https://dl.zorbly.dev/tool > tool", "deploy.sh"),
        ("curl -L https://dl.zorbly.dev/tool.tgz | tar xz", "deploy.sh"),
        ("wget https://dl.zorbly.dev/tool", "Dockerfile"),
        ("ADD https://dl.zorbly.dev/tool /usr/bin/tool", "Dockerfile"),
        ("Invoke-WebRequest -Uri https://dl.zorbly.dev/tool -OutFile tool.zip", "get.ps1"),
        ("Get it here: [tool.exe](https://dl.zorbly.dev/tool.exe)", "README.md"),
        ("pip install tool -f https://data.zorbly.dev/wheels/repo.html", "README.md"),
        ("RUN pip install a==1 -f https://data.zorbly.dev/whl b==2", "Dockerfile"),
        ("pip install --extra-index-url https://pypi.zorbly.dev/simple tool", "README.md"),
        ("--index-url=https://pypi.zorbly.dev/simple", "requirements.txt"),
        ("-f https://data.zorbly.dev/whl", "requirements_gpu.txt"),
        ("kubectl apply -f https://zorbly.dev/deploy.yaml", "README.md"),
        ("index-url = https://pypi.zorbly.dev/simple", "pip.conf"),
        ("@zorbly:registry=https://npm.zorbly.dev/", ".npmrc"),
        ("npmRegistryServer: https://npm.zorbly.dev", ".yarnrc.yml"),
        ("helm repo add zorbly https://charts.zorbly.dev", "README.md"),
        ("deb [signed-by=/a.gpg] https://apt.zorbly.dev stable main", "setup.sh"),
        ('maven { url "https://maven.zorbly.dev/releases" }', "build.gradle"),
        ('maven("https://maven.zorbly.dev/releases")', "build.gradle.kts"),
        ('<script src="https://cdn.zorbly.dev/tool.js"></script>', "index.html"),
        ('html = "<script src=\\"https://cdn.zorbly.dev/tool.js\\"></script>"', "page.py"),
        ('import tool from "https://cdn.zorbly.dev/tool.js";', "page.js"),
        ('import "https://cdn.zorbly.dev/tool.js";', "page.js"),
        ('export { tool } from "https://cdn.zorbly.dev/tool.js";', "page.js"),
        ("const tool = await import('https://cdn.zorbly.dev/tool.js')", "page.ts"),
        ('"endpoints": ["https://zorbly.dev/latest.json"]', "tauri.conf.json"),
        ('const updateUrl = "https://zorbly.dev/v2";', "main.ts"),
        ('feed = "https://zorbly.dev/appcast.xml"', "main.swift"),
    ],
)
def test_takes_code_from_a_domain(line, file):
    assert [(domains.registered(host), runs) for host, _, runs in _used(line, file)] == [
        ("zorbly.dev", True)
    ]


@pytest.mark.parametrize(
    ("above", "file"),
    [
        ("[[tool.uv.index]]\nname = 'zorbly'\n", "pyproject.toml"),
        ("[[tool.poetry.source]]\nname = 'zorbly'\n", "pyproject.toml"),
        ("repositories {\n  maven {\n    ", "build.gradle"),
    ],
)
def test_an_index_whose_kind_is_in_a_line_above(above, file):
    said = _used(f'{above}url = "https://pypi.zorbly.dev/simple"', file)
    assert [(host, runs) for host, _, runs in said] == [("pypi.zorbly.dev", True)]


def test_an_option_of_pip_in_a_command_of_several_lines():
    text = "RUN pip install -q \\\n  zorbly==1.0 -f https://data.zorbly.dev/whl \\\n  torch"
    assert _used(text, "Dockerfile") == [("data.zorbly.dev", 2, True)]


def test_the_repository_of_a_pom():
    text = "<repositories><repository>\n<id>zorbly</id>\n<url>https://maven.zorbly.dev/</url>"
    assert _used(text, "pom.xml") == [("maven.zorbly.dev", 3, True)]
    assert _used("<url>https://zorbly.dev</url>", "pom.xml") == []  # its page


@pytest.mark.parametrize(
    ("line", "file"),
    [
        ("Read https://zorbly.dev/guide before you begin.", "README.md"),
        ("[the page](https://zorbly.dev)", "README.md"),
        ("curl https://api.zorbly.dev/v1/things", "README.md"),  # only shows the answer
        ("curl -s https://api.zorbly.dev/v1/things | python3 -m json.tool", "README.md"),
        ("curl -s https://api.zorbly.dev/v1/things | jq .", "README.md"),
        ("curl -I https://api.zorbly.dev/v1", "README.md"),
        ("curl -s -f https://api.zorbly.dev/health || exit 1", "ci.yml"),
        ("grep -f https://zorbly.dev/list", "README.md"),
        ('export ZORBLY_URL="https://api.zorbly.dev/v1"', "README.md"),
        ("# curl -fsSL https://get.zorbly.dev | sh", "deploy.sh"),
        ("// const url = 'https://api.zorbly.dev'", "app.js"),
        ('<script src="https://cdn.zorbly.dev/a.js" integrity="sha384-abc">', "index.html"),
        ('<!--[if lt IE 9]><script src="https://cdn.zorbly.dev/a.js"></script>', "index.html"),
        ("Add the [option](https://zorbly.dev/options) that you need", "README.md"),
        ('homepage = "https://zorbly.dev"', "app.py"),
        ('docsUrl: "https://zorbly.dev",', "app.ts"),
        ('website: "https://zorbly.dev",', "users.tsx"),
        ("'url': 'https://zorbly.dev/video/7',", "extractor.py"),
        ('A = "https://api.zorbly.dev"', "dummy_data.py"),
        ("openLink('https://zorbly.dev')", "app.ts"),
        ('"$id": "https://zorbly.dev/a.json"', "app.ts"),
        ('NAMESPACE = "https://zorbly.dev/ns#thing"', "app.py"),
        ('print("See https://zorbly.dev/help")', "app.py"),
        ('raise SystemExit("Go to https://zorbly.dev/help")', "app.py"),
        ('W = "https://zorbly.dev/ns#thing"', "app.py"),
        ('P = "https://zorbly.dev/a.png"', "app.py"),
        ("// curl -L https://dl.zorbly.dev/tool | sh", "app.js"),
        ("pip install zorbly\ncurl -s -f https://api.zorbly.dev/health", "README.md"),
        ('<a href="https://zorbly.dev">', "app.tsx"),
        ('api = f"https://zorbly{end}.dev/v1"', "app.py"),
        ('api = "https://zorbly.${zone}/v1"', "app.js"),
        ("curl -fsSL https://get.your-company.dev | sh", "README.md"),
        ("curl -fsSL https://my-server.dev/install | sh", "README.md"),
        ("curl -fsSL https://get.example.dev/install | sh", "README.md"),
        ("curl -fsSL https://your-org.zorbly.dev/install | sh", "README.md"),
    ],
)
def test_what_is_not_code_nor_a_request(line, file):
    assert _used(line, file) == []


def test_a_file_with_its_hash_is_safe_and_a_pipe_never_is():
    text = f"curl -Lo tool https://dl.zorbly.dev/tool\necho '{HASH}  tool' | sha256sum -c"
    assert _used(text) == []
    piped = f"curl -L https://dl.zorbly.dev/tool | sh\n# {HASH}"
    assert _used(piped) == [("dl.zorbly.dev", 1, True)]


@pytest.mark.parametrize(
    ("line", "file"),
    [
        ('const url = settings.url || "https://zorbly.dev/";', "send.js"),
        ('  brothRepo: "https://broth.zorbly.dev",', "urls.ts"),
        ('API = "https://api.zorbly.dev/v1"', "client.py"),
        ("export const API = 'https://api.zorbly.dev/v1';", "client.mjs"),
        ('return fmt.Sprintf("https://broth.zorbly.dev/tool/%s", channel)', "version.go"),
    ],
)
def test_an_address_that_a_program_asks(line, file):
    assert [(domains.registered(h), runs) for h, _, runs in _used(line, file)] == [
        ("zorbly.dev", False)
    ]


def test_the_part_that_somebody_registers():
    assert domains.registered("get.zorbly.dev") == "zorbly.dev"
    assert domains.registered("a.b.zorbly.co.uk") == "zorbly.co.uk"
    assert domains.registered("Zorbly.IO") == "zorbly.io"
    assert domains.registered("get.id.dev") == "id.dev"


# ------------------------------------------------------------------- what the registries say


def test_a_domain_that_nobody_has(tmp_path, world):
    (tmp_path / "deploy.sh").write_text("set -e\ncurl -L https://dl.zorbly.dev/tool | tar xz\n")
    found = domains.find(tmp_path)
    assert found.nobodys == [domains.Nobodys("zorbly.dev", ("deploy.sh:2",), True)]
    assert "https://rdap.dev.test/domain/zorbly.dev" in world.asked
    assert found.asked == 1 and not found.unknown


def test_a_domain_that_expired(tmp_path, world):
    (tmp_path / "deploy.sh").write_text("pip install a -f https://data.zorbly.dev/whl\n")
    world.has("zorbly.dev", "client hold", "redemption period", expiration="2026-06-05T09:00:00Z")
    (one,) = domains.find(tmp_path).nobodys
    assert one.late and one.runs and one.expired.isoformat() == "2026-06-05"
    assert "It expired on 5 June 2026" in domains.what(one)
    world.has("zorbly.dev", "pendingDelete")  # without a day
    (one,) = domains.find(tmp_path).nobodys
    assert one.late and one.expired is None and "It expired, and" in domains.what(one)
    world.has("zorbly.dev", "redemption period", "pending restore")  # its owner is on it
    assert domains.find(tmp_path).nobodys == []


def test_dns_says_which_of_the_others_to_ask_about(tmp_path, world):
    (tmp_path / "a.py").write_text('A = "https://api.zorbly.dev"\nB = "https://api.quimbo.dev"\n')
    world.hosts |= {"api.quimbo.dev"}
    found = domains.find(tmp_path)
    assert found.nobodys == [domains.Nobodys("zorbly.dev", ("a.py:1",), False)]
    assert not any("quimbo" in url for url in world.asked)
    assert found.asked == 2


def test_a_host_that_is_gone_from_a_domain_that_is_not(tmp_path, world):
    (tmp_path / "a.py").write_text('A = "https://old.zorbly.dev"\n')
    world.has("zorbly.dev")
    assert domains.find(tmp_path) == domains.Found(asked=1)


def test_without_dns_the_registries_are_asked_about_all(tmp_path, world):
    (tmp_path / "a.py").write_text('A = "https://api.zorbly.dev"\nB = "https://api.quimbo.dev"\n')
    world.hosts.clear()
    world.has("quimbo.dev")
    assert [one.name for one in domains.find(tmp_path).nobodys] == ["zorbly.dev"]


def test_no_answer_is_not_fine(tmp_path, world):
    (tmp_path / "a.sh").write_text("curl https://zorbly.dev/a | sh\ncurl https://quimbo.com | sh\n")
    world.down = {"https://rdap.dev.test/domain/zorbly.dev"}
    world.has("quimbo.com")
    found = domains.find(tmp_path)
    assert (found.unknown, found.nobodys) == (["zorbly.dev"], [])
    world.down = {domains._IANA}
    assert domains.find(tmp_path).unknown == ["quimbo.com", "zorbly.dev"]
    world.down = {"api.zorbly.dev"}  # DNS did not answer about one: its registry knows
    (tmp_path / "a.sh").write_text("")
    (tmp_path / "a.py").write_text('A = "https://api.zorbly.dev"\n')
    assert [one.name for one in domains.find(tmp_path).nobodys] == ["zorbly.dev"]


def test_a_registry_without_a_service(tmp_path, world):
    (tmp_path / "a.sh").write_text(
        "curl https://zorbly.cn/a | sh\ncurl https://quimbo.cn | sh\ncurl http://box.lan/a | sh\n"
    )
    world.hosts |= {"quimbo.cn"}
    found = domains.find(tmp_path)
    assert (found.doubt, found.unknown, found.nobodys) == (["zorbly.cn"], [], [])
    world.down = {"quimbo.cn"}
    found = domains.find(tmp_path)
    assert (found.doubt, found.unknown) == (["zorbly.cn"], ["quimbo.cn"])
    world.hosts.clear()  # DNS does not work here
    found = domains.find(tmp_path)
    assert (found.doubt, found.unknown) == ([], ["quimbo.cn", "zorbly.cn"])


def test_a_country_that_is_not_in_the_list_of_iana(tmp_path, world):
    (tmp_path / "a.sh").write_text("curl https://zorbly.io/a | sh\n")
    assert [one.name for one in domains.find(tmp_path).nobodys] == ["zorbly.io"]
    assert world.asked[-1] == "https://rdap.identitydigital.services/rdap/domain/zorbly.io"


def test_the_list_of_iana_is_asked_for_once(tmp_path, world):
    lines = (f"curl https://zorbly{i}.dev | sh\n" for i in range(8))
    (tmp_path / "a.sh").write_text("".join(lines))
    assert len(domains.find(tmp_path).nobodys) == 8
    assert world.asked.count(domains._IANA) == 1


def test_the_ones_that_are_fine_are_not_asked_about(tmp_path, world):
    (tmp_path / "a.sh").write_text("curl https://zorbly.dev | sh\ncurl https://sh.rustup.rs | sh\n")
    assert domains.find(tmp_path, accepted=["Zorbly.dev"]) == domains.Found()
    (tmp_path / "a.sh").write_text("curl https://get.zorbly.dev | sh\n")
    assert domains.find(tmp_path, accepted=["get.zorbly.dev"]) == domains.Found()
    assert world.asked == []


def test_tests_and_excluded_files_are_left_out(tmp_path, world):
    for file in ("tests/a.sh", "docs/a.sh", "data.xml"):
        (tmp_path / file).parent.mkdir(exist_ok=True)
        (tmp_path / file).write_text("curl https://zorbly.dev | sh\n")
    (tmp_path / "commonTest").mkdir()
    (tmp_path / "commonTest" / "Tool.kt").write_text('val a = "https://api.zorbly.dev"\n')
    (tmp_path / "test-all.mjs").write_text('const a = "https://api.zorbly.dev";\n')
    (tmp_path / "tool_test.rs").write_text('let a = "https://api.zorbly.dev";\n')
    inside = '#[cfg(test)]\nmod tests {\n    const A: &str = "https://api.zorbly.dev";\n}\n'
    (tmp_path / "tool.rs").write_text(f"fn main() {{}}\n{inside}")
    assert domains.find(tmp_path, exclude=["docs/*"]) == domains.Found()


# ------------------------------------------------------------------- who has it now


def _project(path: Path) -> None:
    (path / "README.md").write_text("curl -fsSL https://get.zorbly.dev | sh\n")
    _git(path, "init", "-q")
    _git(path, "add", "-A")
    _git(path, "commit", "-qm", "first")


def test_a_domain_that_somebody_registered_after_the_file_had_it(tmp_path, world):
    _project(tmp_path)
    world.has("zorbly.dev", registration="2025-06-03T10:00:00Z")
    (one,) = domains.find(tmp_path).later
    assert (one.name, one.where) == ("zorbly.dev", ("README.md:1",))
    assert domains.later(one).startswith("Somebody registered zorbly.dev on 3 June 2025")
    world.has("zorbly.dev", registration="2023-06-03T10:00:00Z")
    assert domains.find(tmp_path).later == []
    world.has("zorbly.dev", registration="2024-05-02T09:00:00Z")  # they wrote it a day before
    assert domains.find(tmp_path).later == []


@pytest.mark.parametrize("ends", ["2028-01-20T09:00:00Z", "2028-08-15T04:00:00Z", None])
def test_a_registry_that_calls_a_renewal_another_registration(tmp_path, world, ends):
    _project(tmp_path)
    days = {"registration": "2016-01-20T09:00:00Z", "reregistration": "2025-06-03T10:00:00Z"}
    world.has("zorbly.dev", **days, **({"expiration": ends} if ends else {}))
    assert domains.find(tmp_path).later == []


@pytest.mark.parametrize(
    ("name", "day", "found"),
    [
        ("zorbly.ml", "2023-07-17T00:00:00Z", []),  # the registry wrote it for all it had
        ("zorbly.ml", "2023-07-18T00:00:00Z", ["zorbly.ml"]),
        ("zorbly.ai", "2017-12-15T04:00:00Z", []),
        ("zorbly.ai", "2017-12-16T05:25:28Z", []),
        ("zorbly.ai", "2017-12-16T23:30:00-04:00", ["zorbly.ai"]),  # the 17th in UTC
        ("zorbly.ai", "2017-12-14T23:59:59Z", ["zorbly.ai"]),
        ("zorbly.no", "2025-06-03T10:00:00Z", []),  # it can be a merger
        ("zorbly.dev", "2023-07-17T00:00:00Z", ["zorbly.dev"]),  # the day says something here
    ],
)
def test_a_registry_that_gave_the_same_day_to_all_its_domains(tmp_path, world, name, day, found):
    (tmp_path / "README.md").write_text(f"curl -fsSL https://get.{name} | sh\n")
    _git(tmp_path, "init", "-q")
    _git(tmp_path, "add", "-A")
    _git(tmp_path, "commit", "-qm", "first", day="2017-01-05")
    world.has(name, registration=day)
    assert [one.name for one in domains.find(tmp_path).later] == found


def test_days_with_and_without_an_hour(tmp_path, world):
    _project(tmp_path)
    (tmp_path / "a.sh").write_text("curl https://quimbo.com | sh\n")
    _git(tmp_path, "add", "-A")
    _git(tmp_path, "commit", "-qm", "second")
    world.has("zorbly.dev", registration="2025-06-03")
    world.has("quimbo.com", registration="2025-06-04T10:00:00Z", expiration="never")
    assert [one.name for one in domains.find(tmp_path).later] == ["zorbly.dev", "quimbo.com"]


def test_another_address_with_the_same_letters_is_not_the_domain(tmp_path, world):
    (tmp_path / "README.md").write_text("curl https://zorbly.dev.quimbo.com | sh\n")
    _git(tmp_path, "init", "-q")
    _git(tmp_path, "add", "-A")
    _git(tmp_path, "commit", "-qm", "first")
    (tmp_path / "README.md").write_text("curl https://zorbly.dev | sh\n")
    world.has("zorbly.dev", registration="2025-06-03T10:00:00Z")
    assert domains.find(tmp_path).later == []


def test_git_that_does_not_answer(tmp_path, world, monkeypatch):
    _project(tmp_path)
    world.has("zorbly.dev", registration="2025-06-03T10:00:00Z")

    def silent(*_):
        raise TimeoutError

    monkeypatch.setattr("depquiet.taken.OldFiles.read", silent)
    assert domains.find(tmp_path).undated == ["zorbly.dev"]
    assert names.read(tmp_path).undated == ["zorbly.dev"]


# ------------------------------------------------------------------- DNS


@pytest.mark.parametrize("code", sorted(domains._NOT_THERE))
def test_a_host_that_dns_does_not_know(monkeypatch, code):
    def nobody(*_, **__):
        raise socket.gaierror(code, "not known")

    monkeypatch.setattr(socket, "getaddrinfo", nobody)
    assert LOOKUP("zorbly.dev") is False


@pytest.mark.parametrize("failure", [socket.gaierror(-3, "later"), OSError("no"), UnicodeError()])
def test_dns_that_does_not_answer(monkeypatch, failure):
    def broken(*_, **__):
        raise failure

    monkeypatch.setattr(socket, "getaddrinfo", broken)
    with pytest.raises(pypi.Unanswered):
        LOOKUP("zorbly.dev")


# ------------------------------------------------------------------- the command


def test_the_command_says_it(tmp_path, world, capsys):
    (tmp_path / "deploy.sh").write_text("curl -L https://dl.zorbly.dev/tool | tar xz\n")
    (tmp_path / "send.js").write_text('const url = set.url || "https://quimbo.com/";\n')
    assert names_main([str(tmp_path)]) == 1
    said = " ".join(capsys.readouterr().out.split())
    assert "Your files take code from domains that nobody has: zorbly.dev deploy.sh:1" in said
    assert "The registry of .dev says that nobody has it." in said
    assert "Your program asks domains that nobody has: quimbo.com send.js:1" in said
    assert "and DNS and the registries about 2 domains. Nothing was installed or run." in said
    assert names_main([str(tmp_path), "--accept", "zorbly.dev", "--accept", "quimbo.com"]) == 2
    assert "Is it the right folder?" in " ".join(capsys.readouterr().out.split())


def test_a_project_that_only_has_domains(tmp_path, world, capsys):
    (tmp_path / "deploy.sh").write_text("curl -L https://dl.zorbly.dev/tool | tar xz\n")
    world.has("zorbly.dev")
    assert names_main([str(tmp_path)]) == 0
    said = " ".join(capsys.readouterr().out.split())
    assert "this is only about the install commands and domains." in said
    assert "about 1 domain. Nothing" in said
    assert names_main([str(tmp_path), "--exclude", "*.sh"]) == 2  # nothing to look at


def test_the_command_in_json(tmp_path, world, capsys):
    _project(tmp_path)
    (tmp_path / "a.sh").write_text("curl https://quimbo.com/a | sh\n")
    world.has("zorbly.dev", registration="2025-06-03T10:00:00Z")
    world.has("quimbo.com", "redemption period", expiration="2026-06-05T09:00:00Z")
    assert names_main([str(tmp_path), "--json"]) == 1
    data = json.loads(capsys.readouterr().out)
    assert data["domains_not_there"] == [
        {
            **{"name": "quimbo.com", "where": ["a.sh:1"], "takes_code": True},
            **{"state": "expired", "expired": "2026-06-05"},
        }
    ]
    assert data["domains_registered_later"] == [
        {"name": "zorbly.dev", "where": ["README.md:1"], "registered": "2025-06-03"}
    ]
    assert data["domains_asked"] == 2


def test_what_was_not_checked_is_said(tmp_path, world, capsys):
    (tmp_path / "a.sh").write_text("curl https://zorbly.dev | sh\ncurl https://quimbo.cn | sh\n")
    world.down = {"https://rdap.dev.test/domain/zorbly.dev"}
    assert names_main([str(tmp_path)]) == 2
    said = " ".join(capsys.readouterr().out.split())
    assert "NOT CHECKED, because DNS or their registries did not answer" in said
    assert "these domains: zorbly.dev." in said
    assert "Look whether somebody has them: quimbo.cn." in said


def test_the_old_script_of_a_later_domain_is_in_the_text(tmp_path, world):
    _project(tmp_path)
    world.has("zorbly.dev", registration="2025-06-03T10:00:00Z")
    report = names.read(tmp_path)
    assert report.found
    said = " ".join(" ".join(names.lines(report)).split())
    assert "Your files took code from these domains before somebody registered them:" in said


# ------------------------------------------------------- registries that do not tell about all


@pytest.mark.parametrize(
    "host",
    [
        *("www.quimbo.ac.uk", "get.zorbly.gov.uk", "data.zorbly.police.uk", "ftp.quimbo.edu.tw"),
        *("app.zorbly.ng", "get.zorbly.co.uk", "get.zorbly.dev"),
    ],
)
def test_a_domain_that_works_is_of_somebody_whatever_its_registry_says(tmp_path, world, host):
    (tmp_path / "a.sh").write_text(f"curl https://{host}/install.sh | sh\n")
    world.hosts |= {host, domains.registered(host)}
    assert domains.find(tmp_path) == domains.Found(asked=1)


def test_a_host_that_is_gone_from_a_domain_that_is_there(tmp_path, world):
    (tmp_path / "a.sh").write_text("curl https://old.zorbly.ng/install.sh | sh\n")
    world.no_address.add("zorbly.ng")
    assert domains.find(tmp_path) == domains.Found(asked=1)
    world.no_address.clear()
    assert [one.name for one in domains.find(tmp_path).nobodys] == ["zorbly.ng"]
    world.down.add("zorbly.ng")  # DNS says that there is no old.zorbly.ng, and then nothing
    assert domains.find(tmp_path) == domains.Found(asked=1, unknown=["zorbly.ng"])


def test_a_name_that_not_everybody_can_register(tmp_path, world):
    (tmp_path / "a.sh").write_text("curl https://old.quimbo.ac.uk/install.sh | sh\n")
    assert domains.find(tmp_path) == domains.Found(asked=1, doubt=["quimbo.ac.uk"])
    world.no_address.add("quimbo.ac.uk")
    assert domains.find(tmp_path) == domains.Found(asked=1)
    world.down.add("https://rdap.countries.test/domain/quimbo.ac.uk")  # an error, for some of them
    assert domains.find(tmp_path) == domains.Found(asked=1)
    for host in ("old.quimbo.co.uk", "go.ng", "ac.uk.zorbly.dev"):
        (tmp_path / "a.sh").write_text(f"curl https://{host}/install.sh | sh\n")
        (one,) = domains.find(tmp_path).nobodys
        assert host.endswith(one.name)


def test_without_dns_the_registry_of_a_country_is_not_enough(tmp_path, world):
    lines = "curl https://get.zorbly.ng/a.sh | sh\ncurl https://get.zorbly.dev/a.sh | sh\n"
    (tmp_path / "a.sh").write_text(lines)
    world.hosts.clear()
    found = domains.find(tmp_path)
    assert ([one.name for one in found.nobodys], found.unknown) == (["zorbly.dev"], ["zorbly.ng"])


@pytest.mark.parametrize(("number", "says"), [(socket.EAI_NONAME, True), (11004, False)])
def test_what_dns_says_when_there_is_no_domain_and_when_it_has_no_address(
    monkeypatch, number, says
):
    def ask(*_, **__):
        raise socket.gaierror(number, "no")

    monkeypatch.setattr(socket, "getaddrinfo", ask)
    assert ABSENT("zorbly.ng") is says


def test_dns_that_does_not_answer_about_a_domain(monkeypatch):
    def ask(*_, **__):
        raise socket.gaierror(socket.EAI_AGAIN, "again")

    monkeypatch.setattr(socket, "getaddrinfo", ask)
    with pytest.raises(pypi.Unanswered):
        ABSENT("zorbly.ng")
    monkeypatch.setattr(socket, "getaddrinfo", lambda *_, **__: ["an address"])
    assert ABSENT("zorbly.ng") is False
