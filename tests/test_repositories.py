"""The repositories of GitHub whose account nobody has. Every name here is invented."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from depquiet import names, pypi, repositories
from depquiet.cli import names_main

HEAD = repositories._head  # the real one, before tests/conftest.py takes its place
COMMIT = "0123456789abcdef0123456789abcdef01234567"


class Hub:
    """What github.com answers: its accounts, its repositories and the old addresses."""

    def __init__(self) -> None:
        self.accounts: set[str] = set()
        self.repositories: set[str] = set()
        self.moved: dict[str, str] = {}
        self.down: set[str] = set()
        self.asked: list[str] = []

    def head(self, path: str) -> tuple[int, str]:
        self.asked.append(path)
        name = path.strip("/")
        if name in self.down or "*" in self.down:
            raise pypi.Unanswered("it answered 503")
        if name in self.moved:
            return 301, f"https://github.com/{self.moved[name]}"
        return (200 if name in self.accounts | self.repositories else 404), ""


@pytest.fixture
def hub(monkeypatch: pytest.MonkeyPatch) -> Hub:
    """acme-dev changed its name to acme, and acme-old gave its repository to acme."""
    fake = Hub()
    fake.accounts = {"acme", "acme-old"}
    fake.repositories = {"acme/tool", "acme/other"}
    fake.moved = {"acme-dev/tool": "acme/tool", "acme-old/other": "acme/other"}
    monkeypatch.setattr(repositories, "_head", fake.head)
    monkeypatch.delenv("GITHUB_REPOSITORY", raising=False)
    monkeypatch.setattr(pypi, "_fetch", lambda *_, **__: None)
    names._asked.cache_clear()
    return fake


def found(text: str, name: str = "README.md") -> list[tuple[str, int]]:
    return list(repositories.used(text, Path(name)))


# ------------------------------------------------------------------- the addresses


@pytest.mark.parametrize(
    ("line", "file"),
    [
        ("pip install git+https://github.com/acme-dev/tool", "README.md"),
        ("pip install git+https://github.com/acme-dev/tool.git@v1.2#egg=tool", "README.md"),
        ("acme-tool @ git+https://github.com/acme-dev/tool.git ; extra == 'x'", "requirements.txt"),
        ("-e git+ssh://git@github.com/acme-dev/tool.git@main#egg=tool", "requirements.txt"),
        ('raise ImportError("Run `pip install git+https://github.com/acme-dev/tool`")', "a.py"),
        ('    "!pip install git+https://github.com/acme-dev/tool.git\\n",', "a.ipynb"),
        ("git clone --depth 1 https://github.com/acme-dev/tool.git && cd tool", "Dockerfile"),
        ("git clone git@github.com:acme-dev/tool.git", "docs.md"),
        ("git -c core.symlinks=true clone https://github.com/acme-dev/tool", "docs.md"),
        ("claude plugin marketplace add https://github.com/acme-dev/tool", "README.md"),
        ("/plugin marketplace add acme-dev/tool", "README.md"),
        ("npx skills add acme-dev/tool --all", "README.md"),
        ("gemini extensions install https://github.com/acme-dev/tool", "README.md"),
        ("Then run git clone https://github.com/acme-dev/tool.", "docs.md"),
        ("curl -fsSL https://raw.githubusercontent.com/acme-dev/tool/main/go.sh | sh", "a.sh"),
        ("RUN wget -q https://github.com/acme-dev/tool/releases/download/v1/tool", "Dockerfile"),
        ("ADD https://github.com/acme-dev/tool/archive/v1.tar.gz /src/", "Dockerfile"),
        ("      - uses: acme-dev/tool@v3", "a.yml"),
        ('        uses: "acme-dev/tool/setup@main"  # the newest', "a.yml"),
        ("  - repo: https://github.com/acme-dev/tool", ".pre-commit-config.yaml"),
        ('tool = { git = "https://github.com/acme-dev/tool", branch = "main" }', "pyproject.toml"),
        ('"tool": "github:acme-dev/tool#v2",', "package.json"),
        ('"args": ["--from", "git+https://github.com/acme-dev/tool", "tool"]', ".mcp.json"),
    ],
)
def test_what_takes_code_from_an_address(line: str, file: str) -> None:
    assert found(f"\n{line}\n", file) == [("acme-dev/tool", 2)]


@pytest.mark.parametrize(
    ("text", "file"),
    [
        (f"pip install git+https://github.com/acme-dev/tool@{COMMIT}", "README.md"),
        (f"git clone https://github.com/acme-dev/tool\ncd tool\ngit checkout {COMMIT}", "a.sh"),
        (f"curl https://raw.githubusercontent.com/acme-dev/tool/{COMMIT}/go.sh | sh", "a.sh"),
        (f"- uses: acme-dev/tool@{COMMIT} # v3", "a.yml"),
        (f"- repo: https://github.com/acme-dev/tool\n  rev: {COMMIT}", ".pre-commit-config.yaml"),
        (f'tool = {{ git = "https://github.com/acme-dev/tool", rev = "{COMMIT}" }}', "a.toml"),
        (f'"resolved": "git+ssh://git@github.com/acme-dev/tool.git#{COMMIT}"', "a.json"),
    ],
)
def test_a_whole_commit_is_safe(text: str, file: str) -> None:
    assert found(text, file) == []


@pytest.mark.parametrize(
    ("first", "second", "file"),
    [
        ("one @ git+https://github.com/acme-dev/tool", "two @ git+{}", "requirements.txt"),
        ("git clone https://github.com/acme-dev/tool", "pip install git+{}", "README.md"),
        ("- repo: https://github.com/acme-dev/tool", "- repo: {}", ".pre-commit-config.yaml"),
        ("- repo: https://github.com/acme-dev/tool", "- repo: local", ".pre-commit-config.yaml"),
    ],
)
def test_the_commit_of_another_one_does_not_count(first: str, second: str, file: str) -> None:
    other = second.format(f"https://github.com/acme/other@{COMMIT}")
    assert found(f"{first}\n{other}\n  rev: {COMMIT}", file) == [("acme-dev/tool", 1)]


@pytest.mark.parametrize(
    ("line", "file"),
    [
        ("See https://github.com/acme-dev/tool for more", "README.md"),  # a link installs nothing
        ("# - uses: acme-dev/tool@v3", "a.yml"),
        ("uses: ./.github/actions/tool", "a.yml"),
        ("uses: docker://acme-dev/tool:3", "a.yml"),
        ("uses: acme-dev/tool@v3", "README.md"),
        ("claude plugin install tool@acme-dev", "README.md"),
        ("skills add more/less value to the company", "README.md"),
        ("git clone https://github.com/<you>/tool", "README.md"),
        ("git clone https://github.com/your-username/tool", "README.md"),
        ("git clone https://github.com/$OWNER/tool", "README.md"),
        ("pip install git+https://github.com/user/repo", "README.md"),
        ("pip install git+https://gitlab.com/acme-dev/tool", "README.md"),
        ("  - repo: https://github.com/acme-dev/tool", "mkdocs.yml"),
        ('tool = { git = "https://github.com/acme-dev/tool" }', "README.md"),
        ('"repository": "github:acme-dev/tool",', "package.json"),
        ('"repository": {"url": "git+https://github.com/acme-dev/tool.git"},', "package.json"),
        (f"{'x' * 3000} git+https://github.com/acme-dev/tool", "data.json"),
    ],
)
def test_what_takes_no_code(line: str, file: str) -> None:
    assert found(line, file) == []


# ------------------------------------------------------------------- the accounts


def test_an_account_that_changed_its_name(hub: Hub, tmp_path: Path) -> None:
    (tmp_path / "README.md").write_text("pip install git+https://github.com/acme-dev/tool\n")
    report = repositories.find(tmp_path)
    assert report.nobodys == [repositories.Nobodys("acme-dev/tool", ("README.md:1",), "acme/tool")]
    assert (report.moved, report.lost, report.unknown) == ({}, [], [])


def test_an_address_that_leads_nowhere(hub: Hub, tmp_path: Path) -> None:
    text = "git clone https://github.com/acme-gone/tool\ngit clone https://github.com/acme/gone\n"
    (tmp_path / "README.md").write_text(text)
    report = repositories.find(tmp_path)
    assert [(n.name, n.now) for n in report.nobodys] == [("acme-gone/tool", "")]
    assert report.lost == ["acme/gone"]  # only acme can make that one


def test_a_repository_that_is_fine(hub: Hub, tmp_path: Path) -> None:
    text = "git clone https://github.com/Acme/tool\n"
    hub.moved["Acme/tool"] = "acme/tool"  # the same account in other letters
    (tmp_path / "README.md").write_text(text)
    report = repositories.find(tmp_path)
    assert (report.nobodys, report.moved, report.lost, report.asked) == ([], {}, [], 1)


def test_a_repository_that_went_to_another_account(hub: Hub, tmp_path: Path) -> None:
    (tmp_path / "README.md").write_text("git clone https://github.com/acme-old/other\n")
    report = repositories.find(tmp_path)
    assert (report.nobodys, report.moved) == ([], {"acme-old/other": "acme/other"})


def test_the_project_itself(hub: Hub, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Its old address is a danger, and the fork of a contributor is only an example."""
    monkeypatch.setenv("GITHUB_REPOSITORY", "acme/tool")
    lines = [f"git clone https://github.com/{x}/tool\n" for x in ("acme", "acme-dev", "ada-gone")]
    (tmp_path / "README.md").write_text("".join(lines))
    report = repositories.find(tmp_path)
    assert [n.name for n in report.nobodys] == ["acme-dev/tool"]
    assert (report.lost, report.asked) == ([], 2)


def test_what_is_left_out(hub: Hub, tmp_path: Path) -> None:
    command = "pip install git+https://github.com/acme-dev/tool\n"
    for place in ("docs/a.md", "tests/a.md", "CHANGELOG.md"):
        (tmp_path / place).parent.mkdir(exist_ok=True)
        (tmp_path / place).write_text(command)
    [one] = repositories.find(tmp_path).nobodys
    assert one.where == ("docs/a.md:1",)
    assert repositories.find(tmp_path, exclude=["docs/*"]).nobodys == []
    assert repositories.find(tmp_path, accepted=["Acme-Dev/tool"]).nobodys == []


def test_github_does_not_answer(hub: Hub, tmp_path: Path) -> None:
    text = "".join(f"git clone https://github.com/acme/r{i}\n" for i in range(9))
    (tmp_path / "README.md").write_text(text)
    hub.down = {"*"}
    report = repositories.find(tmp_path)
    assert len(report.unknown) == 9
    assert len(hub.asked) == 1  # it does not go on asking


def test_no_answer_about_the_account(hub: Hub, tmp_path: Path) -> None:
    (tmp_path / "README.md").write_text("git clone https://github.com/acme-dev/tool\n")
    hub.down = {"acme-dev"}
    report = repositories.find(tmp_path)
    assert (report.nobodys, report.moved, report.unknown) == ([], {}, ["acme-dev"])


def test_an_address_that_goes_round(hub: Hub) -> None:
    hub.moved = {"acme/a": "acme/b", "acme/b": "acme/a", "acme/c": "login?return_to=acme"}
    for name in ("acme/a", "acme/c"):
        with pytest.raises(pypi.Unanswered):
            repositories.GitHub().where(name)


# ------------------------------------------------------------------- the connection


class Answer:
    def __init__(self, status: int, place: str = "") -> None:
        self.status, self.headers = status, {"Location": place} if place else {}


def test_what_github_is_asked(monkeypatch: pytest.MonkeyPatch) -> None:
    said: list[object] = []
    waited: list[float] = []
    answers = [Answer(429), OSError("lost"), Answer(301, "https://github.com/acme/tool")]

    class Way:
        def request(self, method: str, path: str, headers: dict[str, str]) -> None:
            said.append((method, path, headers))

        def getresponse(self) -> Answer:
            answer = answers.pop(0)
            if isinstance(answer, OSError):
                raise answer
            return answer

        def close(self) -> None:
            pass

    monkeypatch.setattr(repositories, "_connect", lambda host: Way())
    monkeypatch.setattr(repositories.time, "sleep", waited.append)
    assert HEAD("/acme-dev/tool") == (301, "https://github.com/acme/tool")
    assert said == [("HEAD", "/acme-dev/tool", {"User-Agent": "depquiet"})] * 3
    assert waited == [0, 30, 5]  # it was asked too fast, and then the connection was lost
    slow, never = Answer(429), Answer(429)
    slow.headers, never.headers = {"Retry-After": "7"}, {"Retry-After": "3600"}
    for given, waits, failure in (
        ([slow, Answer(200)], [0, 7], ""),
        ([Answer(403)], [0], "403"),
        ([Answer(503)] * 3, [0, 2, 5], "503"),
        ([OSError("lost")] * 3, [0, 2, 5], "lost"),
        ([never] * 5, [0, 90, 90, 90, 90], "429"),
    ):
        answers[:], waited[:] = given, []
        if failure:
            with pytest.raises(pypi.Unanswered, match=failure):
                HEAD("/acme/tool")
        else:
            assert HEAD("/acme/tool") == (200, "")
        assert (waited, answers) == (waits, [])


# ------------------------------------------------------------------- the report


def test_the_report(hub: Hub, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    text = "".join(
        f"git clone https://github.com/{name}\n"
        for name in ("acme-dev/tool", "acme-gone/x", "acme-old/other", "acme/gone")
    )
    (tmp_path / "README.md").write_text(text)
    (tmp_path / "requirements.txt").write_text("")
    assert names_main([str(tmp_path)]) == 1
    said = " ".join(capsys.readouterr().out.split())
    for part in (
        "Your files use addresses of GitHub whose account is not there: acme-dev/tool README.md:1",
        "GitHub sends it to acme/tool today, until somebody registers acme-dev. Write acme/tool,",
        "There is no account acme-gone, and no such repository.",
        "Write the new address: acme-old/other to acme/other.",
        "only the owner of the account can make them: acme/gone.",
        "and GitHub about 4 repositories. Nothing was installed or run.",
    ):
        assert part in said
    found = names.read(tmp_path).to_dict()
    assert found["github_accounts_not_there"] == [
        {"name": "acme-dev/tool", "where": ["README.md:1"], "leads_to": "acme/tool"},
        {"name": "acme-gone/x", "where": ["README.md:2"], "leads_to": ""},
    ]
    assert found["github_repositories_moved"] == {"acme-old/other": "acme/other"}
    assert found["github_repositories_not_there"] == ["acme/gone"]


def test_the_exit_code_when_github_does_not_answer(
    hub: Hub, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "README.md").write_text("git clone https://github.com/acme/tool\n")
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    hub.down = {"*"}
    assert names_main([str(tmp_path)]) == 2
    assert "NOT CHECKED, because GitHub did not answer: acme/tool." in capsys.readouterr().out
