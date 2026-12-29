"""The repositories of GitHub whose account nobody has. Every name here is invented."""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

import pytest

from depquiet import names, pypi, repositories
from depquiet.cli import names_main

HEAD = repositories._head  # the real one, before tests/conftest.py takes its place
COMMIT = "0123456789abcdef0123456789abcdef01234567"
HASH = "0123456789abcdef" * 4


class Hub:
    """What GitHub answers: its accounts, its repositories and the old addresses."""

    def __init__(self) -> None:
        self.accounts: set[str] = set()
        self.numbers: dict[str, int] = {}  # of the accounts that are not old
        self.repositories: set[str] = set()
        self.moved: dict[str, str] = {}
        self.down: set[str] = set()
        self.failure: Exception = pypi.Unanswered("it answered 503")
        self.asked: list[str] = []  # the pages
        self.files: list[str] | None = []  # the downloads, None when they cannot be reached
        self.version = "v1-0-g0123456"

    def head(self, path: str, host: str = "github.com") -> tuple[int, str]:
        name = path.strip("/")
        if host != "github.com":
            owner, repo, kind, _ = name.split("/")
            return self.download(f"{owner}/{repo}", kind)
        self.asked.append(path)
        account = name.removesuffix(".png")
        if account in self.down or "*" in self.down:
            raise self.failure
        if name in self.moved:
            return 301, f"https://github.com/{self.moved[name]}"
        if name.endswith(".png") and account in self.accounts:
            picture = f"https://avatars.githubusercontent.com/u/{self.numbers.get(account, 7)}?v=4"
            return 302, picture
        return (200 if name in self.repositories else 404), ""

    def download(self, name: str, kind: str) -> tuple[int, str]:
        if self.files is None:
            raise pypi.Unanswered("it answered 403")
        self.files.append(name)
        now = self.moved.get(name, name)
        if now not in self.repositories:
            return 404, ""
        if kind == "tar.gz":
            return 200, f"attachment; filename={now.partition('/')[2]}-HEAD.tar.gz"
        return 200, f"attachment; filename={now.replace('/', '-')}-{self.version}.tar.gz"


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
        ("git clone https://www.github.com/acme-dev/tool", "docs.md"),
        ("git clone https://github.com/acme-dev/tool.wiki.git", "docs.md"),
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
        ("cargo install --locked --git https://github.com/acme-dev/tool", "README.md"),
        ("asdf plugin add tool https://github.com/acme-dev/tool.git", "README.md"),
        ("asdf plugin-add tool https://github.com/acme-dev/tool", "a.sh"),
        ("helm plugin install https://github.com/acme-dev/tool --version 1.2", "README.md"),
        ("gh extension install acme-dev/tool", "README.md"),
        ("gh ext install https://github.com/acme-dev/tool", "README.md"),
        ("go install github.com/acme-dev/tool/cmd/tool@latest", "README.md"),
        ("RUN go get -u github.com/acme-dev/tool", "Dockerfile"),
        ("go run github.com/acme-dev/tool@main ./...", "Makefile"),
        ("kubectl apply -f https://raw.githubusercontent.com/acme-dev/tool/main/a.yaml", "a.md"),
        ('  source = "github.com/acme-dev/tool"', "main.tf"),
        ('  source = "git::https://github.com/acme-dev/tool.git//modules/a?ref=v1"', "main.tf"),
        ('  source = "git@github.com:acme-dev/tool.git"', "terragrunt.hcl"),
        ('  source  = "git::ssh://git@github.com/acme-dev/tool?ref=main"', "README.md"),
        ("    GIT_REPOSITORY https://github.com/acme-dev/tool.git", "CMakeLists.txt"),
        ("  GIT_REPOSITORY https://github.com/acme-dev/tool\n  GIT_TAG v1.2)", "deps.cmake"),
        ("  - github.com/acme-dev/tool/config/default?ref=v1.2", "kustomization.yaml"),
        ("- https://github.com/acme-dev/tool//deploy?ref=main", "kustomization.yaml"),
    ],
)
def test_what_takes_code_from_an_address(line: str, file: str) -> None:
    assert found(f"\n{line}\n", file) == [("acme-dev/tool", 2)]


@pytest.mark.parametrize(
    "line",
    [
        "brew tap acme-dev/tools",
        "brew tap acme-dev/homebrew-tools && brew install tool",
        "Run `brew tap acme-dev/tools` first",
        "brew install acme-dev/tools/tool",
        "brew install --cask acme-dev/tools/tool@2",
    ],
)
def test_the_repository_of_a_tap(line: str) -> None:
    assert found(line) == [("acme-dev/homebrew-tools", 1)]


@pytest.mark.parametrize(
    ("line", "file"),
    [
        ("helm repo add acme https://acme-dev.github.io/charts", "README.md"),
        ("helm repo add --force-update acme https://acme-dev.github.io/charts/", "a.sh"),
        ("helm install tool tool --repo https://acme-dev.github.io/charts -n tool", "README.md"),
        ("helm upgrade -i tool tool --repo=https://acme-dev.github.io/charts", "Makefile"),
        ("    repository: https://acme-dev.github.io/charts", "Chart.yaml"),
        ("    repoURL: 'https://acme-dev.github.io/charts'", "app.yaml"),
        ('  repository = "https://acme-dev.github.io/charts"', "main.tf"),
        ("curl -fsSL https://acme-dev.github.io/charts/install.sh | sh", "README.md"),
        ("ADD https://acme-dev.github.io/charts/key.gpg /etc/apt/", "Dockerfile"),
        ("kubectl apply -f https://acme-dev.github.io/charts/all.yaml", "README.md"),
        ('echo "deb [signed-by=/k.gpg] https://acme-dev.github.io/charts stable main"', "a.sh"),
        ("baseurl=https://acme-dev.github.io/charts/rpm", "acme.txt"),
        ("pip install acme -f https://acme-dev.github.io/charts/wheels.html", "README.md"),
        ("--extra-index-url https://acme-dev.github.io/charts/simple", "requirements.txt"),
        ('<script defer src="https://acme-dev.github.io/charts/a.js"></script>', "index.html"),
    ],
)
def test_what_takes_code_from_a_page(line: str, file: str) -> None:
    assert found(f"\n{line}\n", file) == [("acme-dev.github.io/charts", 2)]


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
        (f'  source = "github.com/acme-dev/tool?ref={COMMIT}"', "main.tf"),
        (f"GIT_REPOSITORY https://github.com/acme-dev/tool\n GIT_TAG {COMMIT}", "a.cmake"),
        (f"  - github.com/acme-dev/tool/config?ref={COMMIT}", "kustomization.yaml"),
        (f"cargo install --git https://github.com/acme-dev/tool --rev {COMMIT}", "README.md"),
        (f"curl -LO https://github.com/acme-dev/tool/releases/download/1/a\n\n{HASH}", "a.sh"),
        (f"ADD --checksum=sha256:{HASH} https://github.com/acme-dev/tool/archive/1.zip /a",
         "Dockerfile"),
    ],
)  # fmt: skip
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
        ("go install github.com/acme-dev/tool@v1.2.3", "README.md"),  # Go knows what that one is
        ("go get github.com/acme-dev/tool and try it", "README.md"),
        ("brew install acme-dev", "README.md"),
        ("go get github.com/new/dependency", "README.md"),
        ("Fix the git clone tests by [@acme](https://github.com/acme-dev/tool)", "README.md"),
        ("Stop the git clone tests of https://github.com/apps/acme-bot", "README.md"),
        ("See [the example](github:acme-dev/tool/a.scala)", "README.md"),
        ("git clone https://github.com/tu-usuario/tool", "README.md"),
        ("brew tap acme-dev/tools https://acme.example/tools.git", "README.md"),
        ('  source = "acme-dev/tool/aws"', "main.tf"),
        ('  source = "https://github.com/acme-dev/tool"', "a.yml"),
        ("  - github.com/acme-dev/tool", "a.yaml"),
        ("  - https://github.com/acme-dev/tool/issues/12", "a.yaml"),
        ("See the guide of helm in https://acme-dev.github.io/charts", "README.md"),
        ("[docs](https://acme-dev.github.io/charts)", "README.md"),
        ("site_url: https://acme-dev.github.io/charts", "mkdocs.yml"),
        ("helm repo add acme https://your-org.github.io/charts", "README.md"),
        ("helm repo add acme https://acme-dev.example.github.io/charts", "README.md"),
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


@pytest.mark.parametrize(
    ("file", "line"),
    [
        ("main.tf", 'source = "github.com/acme-dev/tool"'),
        ("live/terragrunt.hcl", 'source = "github.com/acme-dev/tool"'),
        ("cmake/deps.cmake", "GIT_REPOSITORY https://github.com/acme-dev/tool"),
        ("web/index.html", '<script src="https://acme-dev.github.io/tool/a.js"></script>'),
    ],
)
def test_the_files_without_commands(tmp_path: Path, file: str, line: str) -> None:
    (tmp_path / file).parent.mkdir(exist_ok=True)
    (tmp_path / file).write_text(line)
    [(name, places)] = repositories.in_project(tmp_path).items()
    assert (name.endswith("/tool"), places) == (True, [f"{file}:1"])


def test_the_page_of_an_account(hub: Hub, tmp_path: Path) -> None:
    """Only the account is asked: GitHub has no redirect for a page, and nobody else can make it."""
    text = "\n".join(f"helm repo add a https://{o}.github.io/a" for o in ("acme", "Acme-Dev"))
    (tmp_path / "README.md").write_text(f"{text}\ncurl https://acme-dev.github.io | sh\n")
    report = repositories.find(tmp_path)
    assert report.nobodys == [
        repositories.Nobodys("acme-dev.github.io", ("README.md:3",), ""),
        repositories.Nobodys("Acme-Dev.github.io/a", ("README.md:2",), ""),
    ]
    assert (report.moved, report.lost, report.unknown, report.asked) == ({}, [], [], 3)
    assert (hub.files, sorted(set(hub.asked))) == (
        [],
        ["/Acme-Dev.png", "/acme-dev.png", "/acme.png"],
    )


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


LOCK = """# This file is machine-generated by `gh actions-lock`.
version: 'v0.0.3'
workflows:
    '.github/workflows/ci.yml':
        - 'acme/checks@v2'
        - 'acme-dev/tool@v1'
    ".github/workflows/docs.yml":
        - 'acme-dev/tool/setup@v2'
dependencies:
    'acme-dev/tool@v1':
        ref: 'v1'
        commit: 'sha1-0123456789012345678901234567890123456789'
        owner_id: 44036562
        repo_id: 197814629
"""


@pytest.mark.parametrize(
    ("workflow", "action", "is_locked"),
    [
        ("ci.yml", "acme-dev/tool@v1", True),
        ("ci.yml", "Acme-Dev/tool/setup@v1", True),
        ("docs.yml", "acme-dev/tool/setup@v2", True),
        ("ci.yml", "acme-dev/tool@v2", False),  # another version
        ("release.yml", "acme-dev/tool@v1", False),  # a workflow that is not in the lock file
        ("ci.yml", "acme-dev/tool/.github/workflows/build.yml@v1", False),  # it is not for these
    ],
)
def test_the_lock_file_of_github_actions(
    hub: Hub, tmp_path: Path, workflow: str, action: str, is_locked: bool
) -> None:
    """It has the number of the repository, and GitHub compares it in every run."""
    folder = tmp_path / ".github/workflows"
    folder.mkdir(parents=True)
    (folder / "actions.lock").write_text(LOCK)
    (folder / workflow).write_text(f"jobs:\n  a:\n    steps:\n      - uses: {action}\n")
    assert bool(repositories.in_project(tmp_path)) != is_locked


def test_a_repository_that_did_not_move_needs_no_page(hub: Hub, tmp_path: Path) -> None:
    """The pages of GitHub stop answering after some tens of questions."""
    text = "git clone https://github.com/acme/tool\ngit clone https://github.com/ACME/Other\n"
    hub.repositories.add("ACME/Other")
    (tmp_path / "README.md").write_text(text)
    report = repositories.find(tmp_path)
    assert (report.nobodys, report.unknown, report.asked) == ([], [], 2)
    assert (sorted(hub.files or []), hub.asked) == (["ACME/Other", "acme/tool"], [])


@pytest.mark.parametrize(
    "version", ["0123456", "v1.2-rc-1-37-g0123456789", "2026.12-0-g0123456", "nightly-0-g0123456"]
)
def test_where_the_downloads_say_that_it_is(hub: Hub, version: str) -> None:
    """Without a page: the name of the account can end like the name of the repository."""
    hub.version = version
    hub.repositories |= {"ada-tool/tool", "ada-x/tool-x", "acme/b"}
    hub.moved |= {
        "ada/tool": "ada-tool/tool",
        "ada/tool-x": "ada-x/tool-x",
        "acme/a": "acme/b",
        "Acme/Tool": "acme/tool",
    }
    github = repositories.GitHub()
    for name in ("acme/tool", *hub.moved):
        assert github.where(name).lower() == hub.moved.get(name, name)
    assert (hub.asked, github.there("Acme", "acme/a")) == ([], True)
    assert not github.there("ada", "ada/tool", "ada/tool-x")
    assert hub.asked == ["/ada.png"]


def test_a_version_called_like_the_repository(hub: Hub) -> None:
    hub.version = "tool-1.2-3-g0123456"  # acme-tool-tool-1.2 is acme/tool, or acme-tool/tool
    assert repositories.GitHub().where("acme/tool") == "acme/tool"
    assert "acme-tool/tool" in (hub.files or [])
    hub.repositories |= {"acme-tool/tool"}  # another project
    assert repositories.GitHub().where("acme/tool") == "acme/tool"
    assert repositories.GitHub().where("acme-tool/tool") == "acme-tool/tool"
    assert hub.asked == []


@pytest.mark.parametrize("said", ["", "attachment", "attachment; filename=other.zip"])
def test_a_download_with_another_name(monkeypatch: pytest.MonkeyPatch, said: str) -> None:
    pages: list[str] = []

    def head(path: str, host: str = "github.com") -> tuple[int, str]:
        if host == "github.com":
            pages.append(path)
        return 200, "" if host == "github.com" else said

    monkeypatch.setattr(repositories, "_head", head)
    assert repositories.GitHub().where("acme/tool") == "acme/tool"
    assert pages == ["/acme/tool"]


def test_the_downloads_cannot_be_reached(hub: Hub, tmp_path: Path) -> None:
    text = "git clone https://github.com/acme/tool\ngit clone https://github.com/acme-dev/tool\n"
    (tmp_path / "README.md").write_text(text)
    hub.files = None
    report = repositories.find(tmp_path)
    assert ([n.name for n in report.nobodys], report.unknown) == (["acme-dev/tool"], [])


@pytest.mark.parametrize("failure", [pypi.Unanswered("lost"), repositories.TooMany("429")])
def test_github_does_not_answer(hub: Hub, tmp_path: Path, failure: Exception) -> None:
    text = "".join(f"git clone https://github.com/acme/r{i}\n" for i in range(60))
    (tmp_path / "README.md").write_text(text)
    hub.down, hub.failure = {"*"}, failure
    report = repositories.find(tmp_path)
    assert len(report.unknown) == 60
    assert len(hub.asked) < 10  # it does not go on asking


def test_one_page_that_does_not_answer_is_only_one(hub: Hub, tmp_path: Path) -> None:
    names = [f"acme/r{i}" for i in range(60)]
    (tmp_path / "README.md").write_text(
        "".join(f"git clone https://github.com/{n}\n" for n in names)
    )
    hub.down = set(names[::6])
    report = repositories.find(tmp_path)
    assert (sorted(report.unknown), len(report.lost)) == (sorted(hub.down), 50)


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
    def __init__(self, status: int, place: str = "", body: bytes = b"") -> None:
        self.status, self.headers, self.body = status, {"Location": place} if place else {}, body

    def read(self) -> bytes:
        return self.body


class Net:
    """The connection: what is asked, how long it waits, and the answers to give."""

    def __init__(self) -> None:
        self.said: list[tuple[object, ...]] = []
        self.waited: list[float] = []
        self.answers: list[Answer | OSError] = []

    def connect(self, host: str) -> Net:
        self.host = host
        return self

    def request(self, method: str, path: str, body: bytes = b"", headers: object = None) -> None:
        self.said.append((self.host, method, path, body, headers))

    def getresponse(self) -> Answer:
        answer = self.answers.pop(0)
        if isinstance(answer, OSError):
            raise answer
        return answer

    def close(self) -> None:
        pass


@pytest.fixture
def net(monkeypatch: pytest.MonkeyPatch) -> Net:
    fake = Net()
    monkeypatch.setattr(repositories, "_connect", fake.connect)
    monkeypatch.setattr(repositories.time, "sleep", fake.waited.append)
    return fake


def test_what_github_is_asked(net: Net) -> None:
    waited, answers = net.waited, net.answers
    answers[:] = [Answer(429), OSError("lost"), Answer(301, "https://github.com/acme/tool")]
    assert HEAD("/acme-dev/tool") == (301, "https://github.com/acme/tool")
    asked = ("github.com", "HEAD", "/acme-dev/tool", b"", {"User-Agent": "depquiet"})
    assert net.said == [asked] * 3
    assert waited == [0, 30, 5]  # it was asked too fast, and then the connection was lost
    slow, never = Answer(429), Answer(429)
    slow.headers, never.headers = {"Retry-After": "7"}, {"Retry-After": "3600"}
    for given, waits, failure in (
        ([slow, Answer(200)], [0, 7], ""),
        ([Answer(403)], [0], "403"),
        ([Answer(503)] * 3, [0, 2, 5], "503"),
        ([OSError("lost")] * 3, [0, 2, 5], "lost"),
        ([slow] * 5, [0, 7, 7, 7, 7], "429"),
        ([never], [0], "429"),  # it does not wait for an hour
    ):
        answers[:], waited[:] = given, []
        if failure:
            with pytest.raises(pypi.Unanswered, match=failure) as error:
                HEAD("/acme/tool")
            assert isinstance(error.value, repositories.TooMany) == (failure == "429")
        else:
            assert HEAD("/acme/tool") == (200, "")
        assert (waited, answers) == (waits, [])


def test_what_the_downloads_are_asked(net: Net) -> None:
    """Only once, because there is still the page."""
    files, path = repositories._FILES, "/acme/tool/legacy.tar.gz/HEAD"
    here = Answer(200)
    here.headers = {"Content-Disposition": "attachment; filename=acme-tool-0123456.tar.gz"}
    net.answers[:] = [here]
    assert HEAD(path, files) == (200, "attachment; filename=acme-tool-0123456.tar.gz")
    for answer in (Answer(503), Answer(403), OSError("lost"), Answer(429)):
        net.answers[:], net.waited[:] = [answer], []
        with pytest.raises(pypi.Unanswered) as error:
            HEAD(path, files)
        assert isinstance(error.value, repositories.TooMany) == ("429" in str(error.value))
        assert (net.waited, net.answers) == ([0], [])


# ------------------------------------------------------------------- the API


def test_many_at_once(hub: Hub, monkeypatch: pytest.MonkeyPatch) -> None:
    asked: list[str] = []
    day = "2026-11-17T09:00:00Z"
    forbidden = {"type": "FORBIDDEN", "path": ["a2"], "message": "the token cannot see it"}
    lost = {"type": "NOT_FOUND", "path": ["a1"], "message": "Could not resolve to a Repository"}
    answers: list[dict[str, object]] = [
        {
            "data": {"a0": {"name": "acme", "number": 7, "made": day}, "a1": None, "a2": None},
            "errors": [forbidden],
        },
        {"data": {"a0": {"name": "acme/tool", "made": day}, "a1": None}, "errors": [lost]},
    ]

    def api(token: str, query: str) -> dict[str, object]:
        asked.append(f"{token} {query}")
        return answers[len(asked) - 1]

    monkeypatch.setattr(repositories, "_api", api)
    github = repositories.GitHub()
    names = ["acme", "acme-dev/tool", "acme-dev", "acme-old", "acme-dev/gone", "acme"]
    github.ask_api("secret", names)
    since = "... on User { number: databaseId made: createdAt } "
    since += "... on Organization { number: databaseId made: createdAt }"
    assert asked == [
        f'secret {{a0: repositoryOwner(login: "acme") {{ name: login {since} }} '
        f'a1: repositoryOwner(login: "acme-dev") {{ name: login {since} }} '
        f'a2: repositoryOwner(login: "acme-old") {{ name: login {since} }}}}',
        'secret {a0: repository(owner: "acme-dev", name: "tool") '
        "{ name: nameWithOwner made: createdAt } "
        'a1: repository(owner: "acme-dev", name: "gone") { name: nameWithOwner made: createdAt }}',
    ]
    assert (github.there("acme"), github.there("acme-dev")) == (True, False)
    assert (github.where("acme-dev/tool"), github.where("acme-dev/gone")) == ("acme/tool", "")
    assert hub.asked == []
    assert github.there("acme-old")  # the API did not say
    assert hub.asked == ["/acme-old.png"]


@pytest.mark.parametrize(
    "said",
    [
        {},
        {"message": "Bad credentials"},
        {"data": None, "errors": [{"message": "Something went wrong"}]},
        {"data": {"a0": None}, "errors": [{"message": "Something went wrong"}]},
    ],
)
def test_the_api_does_not_know(
    hub: Hub, monkeypatch: pytest.MonkeyPatch, said: dict[str, object]
) -> None:
    monkeypatch.setattr(repositories, "_api", lambda token, query: said)
    github = repositories.GitHub()
    github.ask_api("secret", ["acme"] * 500)
    assert github.there("acme")
    assert hub.asked == ["/acme.png"]


def test_how_many_in_a_question(monkeypatch: pytest.MonkeyPatch) -> None:
    asked: list[int] = []

    def api(token: str, query: str) -> dict[str, object]:
        asked.append(query.count("owner: ") or query.count('login: "'))
        return {"data": {}}

    monkeypatch.setattr(repositories, "_api", api)
    names = [f"acme-{i}{repo}" for i in range(250) for repo in ("", "/tool")]
    repositories.GitHub().ask_api("secret", names)
    assert asked == [200, 50, 100, 100, 50]  # more repositories take GitHub too long


def test_the_question_to_the_api(net: Net) -> None:
    good = Answer(200, body=b'{"data": {"a0": null}}')
    net.answers[:] = [good]
    assert repositories._api("secret", "{a}") == {"data": {"a0": None}}
    headers = {"User-Agent": "depquiet", "Authorization": "Bearer secret"}
    assert net.said == [("api.github.com", "POST", "/graphql", b'{"query": "{a}"}', headers)]
    refused = Answer(401, body=b'{"message": "Bad credentials"}')
    lost = [OSError("lost")] * 3
    for answers in ([refused], [Answer(200, body=b"<html>")], lost):
        net.answers[:] = answers
        assert repositories._api("secret", "{a}") is None
        assert net.answers == []
    net.answers[:] = [OSError("lost"), Answer(502), Answer(504)]
    assert repositories._api("secret", "{a}") == {}  # it may answer about less
    net.answers[:] = [Answer(502), OSError("lost"), good]
    assert repositories._api("secret", "{a}") == {"data": {"a0": None}}


def test_the_api_is_asked_too_much(net: Net) -> None:
    much, said = Answer(403, body=b"You have exceeded a secondary rate limit"), {"data": {}}
    net.answers[:] = [much, Answer(200, body=b'{"data": {}}')]
    assert (repositories._api("secret", "{a}"), net.waited) == (said, [0, 60])
    much.headers, net.waited[:] = {"Retry-After": "7"}, []
    net.answers[:] = [much, Answer(200, body=b'{"data": {}}')]
    assert (repositories._api("secret", "{a}"), net.waited) == (said, [0, 7])
    for headers in ({"Retry-After": "3600"}, {"X-RateLimit-Remaining": "0"}):
        much.headers, net.waited[:] = headers, []
        net.answers[:] = [much]
        assert (repositories._api("secret", "{a}"), net.waited) == (None, [0])


def test_a_question_that_is_too_long(monkeypatch: pytest.MonkeyPatch) -> None:
    """The others are asked too, and that one again in two halves."""
    asked: list[int] = []

    def api(token: str, query: str) -> dict[str, object]:
        names = re.findall(r'(a\d+): \w+\(login: "([\w-]+)"', query)
        asked.append(len(names))
        slow = any(name == "acme-3" for _, name in names) and len(names) > 50
        return {} if slow else {"data": {a: {"name": name} for a, name in names}}

    monkeypatch.setattr(repositories, "_api", api)
    github = repositories.GitHub()
    github.ask_api("secret", [f"acme-{i}" for i in range(400)])
    assert asked == [200, 100, 50, 50, 100, 200]
    assert len(github._known) == 400


def test_an_account_that_it_never_answers_about(monkeypatch: pytest.MonkeyPatch) -> None:
    """One in each question. Only the few that are next to it go without an answer."""

    def api(token: str, query: str) -> dict[str, object]:
        names = re.findall(r'(a\d+): \w+\(login: "([\w-]+)"', query)
        slow = any(name in ("acme-1003", "acme-1203", "acme-1403") for _, name in names)
        return {} if slow else {"data": {a: {"name": name} for a, name in names}}

    monkeypatch.setattr(repositories, "_api", api)
    github = repositories.GitHub()
    github.ask_api("secret", [f"acme-{i}" for i in range(1000, 1600)])
    assert len(github._known) == 600 - 3 * 25


@pytest.mark.parametrize(
    ("said", "times"), [({}, 5), (None, 1), ({"errors": [{"type": "RATE_LIMITED"}]}, 1)]
)
def test_the_api_that_never_answers(
    monkeypatch: pytest.MonkeyPatch, said: dict[str, object] | None, times: int
) -> None:
    asked: list[str] = []

    def api(token: str, query: str) -> dict[str, object] | None:
        asked.append(query)
        return said

    monkeypatch.setattr(repositories, "_api", api)
    repositories.GitHub().ask_api("secret", [f"acme-{i}" for i in range(9000)])
    assert len(asked) == times


# ------------------------------------------------------------------- the report


def test_the_report_of_a_page(hub: Hub, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    line = "helm repo add acme https://acme-dev.github.io/charts\n"
    (tmp_path / "README.md").write_text(line)
    assert names_main([str(tmp_path)]) == 1
    said = " ".join(capsys.readouterr().out.split())
    for part in (
        "whose account is not there: acme-dev.github.io/charts README.md:1 There is no account "
        "acme-dev, so nothing is there today. GitHub does not send the pages of an old account to "
        "the new one. Whoever registers the account",
        "GitHub about 1 address.",
    ):
        assert part in said
    assert names_main([str(tmp_path), "--accept", "acme-dev.github.io/charts"]) != 1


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
        "and GitHub about 4 addresses. Nothing was installed or run.",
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
    assert names_main([str(tmp_path)]) == 0
    said = " ".join(capsys.readouterr().out.split())
    assert "this is only about the install commands and addresses of GitHub." in said
    hub.down, hub.files = {"*"}, None
    assert names_main([str(tmp_path)]) == 2
    assert "NOT CHECKED, because GitHub did not answer: acme/tool." in capsys.readouterr().out
