"""The addresses that a program puts together with variables. Every name is invented."""

from __future__ import annotations

from pathlib import Path

import pytest

from depquiet import repositories, variables

COMMIT = "0123456789abcdef0123456789abcdef01234567"
HASH = "0123456789abcdef" * 4
LATEST = "releases/latest/download/a.zip"


def found(text: str, name: str) -> list[tuple[str, variables.Place]]:
    return list(repositories.used(text, Path(name)))


@pytest.mark.parametrize(
    ("setting", "use", "file"),
    [
        ('REPO="acme-dev/tool"', f'curl -fsSL "https://github.com/${{REPO}}/{LATEST}"', "a.sh"),
        ("export REPO=acme-dev/tool", f"curl https://github.com/$REPO/{LATEST}", "a.sh"),
        ("REPO=${REPO:-acme-dev/tool}", f"curl https://github.com/$REPO/{LATEST}", "a.sh"),
        ("REPO=acme-dev/tool # ours", "u=https://api.github.com/repos/$REPO/releases", "a.sh"),
        ("ARG REPO=acme-dev/tool", f"RUN curl https://github.com/${{REPO}}/{LATEST}", "Dockerfile"),
        ("ENV REPO acme-dev/tool", f"RUN curl https://github.com/${{REPO}}/{LATEST}", "Dockerfile"),
        ("REPO := acme-dev/tool", f"\tcurl https://github.com/$(REPO)/{LATEST}", "Makefile"),
        ("  REPO: acme-dev/tool", f"run: curl https://github.com/${{{{ env.REPO }}}}/{LATEST}",
         "a.yml"),
        ("repo: 'acme-dev/tool'", f"url: https://github.com/{{{{ repo }}}}/{LATEST}", "a.yml"),
        ('$Repo = "acme-dev/tool"', f'$u = "https://github.com/$Repo/{LATEST}"', "a.ps1"),
        ('REPO = "acme-dev/tool"', f'u = f"https://github.com/{{REPO}}/{LATEST}"', "a.py"),
        ('REPO: Final[str] = "acme-dev/tool"', f'"https://github.com/" + REPO + "/{LATEST}"',
         "a.py"),
        ('R = os.getenv("ACME_REPO", "acme-dev/tool")', f'f"https://github.com/{{R}}/{LATEST}"',
         "a.py"),
        ("repo = 'acme-dev/tool'", f'"https://github.com/{{}}/{LATEST}".format(self.repo)', "a.py"),
        ("REPO = 'acme-dev/tool'", '"https://github.com/%s/archive/%s.zip" % (REPO, v)', "a.py"),
        ('const REPO = "acme-dev/tool";', f"`https://github.com/${{REPO}}/{LATEST}`", "a.ts"),
        ('const R = process.env.R ?? "acme-dev/tool";', f"`https://github.com/${{R}}/{LATEST}`",
         "a.ts"),
        ('const c = { repo: "acme-dev/tool" }', f"`https://github.com/${{c.repo}}/{LATEST}`",
         "a.js"),
        ('const R: &str = "acme-dev/tool";', f'format!("https://github.com/{{}}/{LATEST}", R)',
         "a.rs"),
        ('const repo = "acme-dev/tool"', f'fmt.Sprintf("https://github.com/%s/{LATEST}", repo)',
         "a.go"),
        ('const repo string = "acme-dev/tool"', f'"https://github.com/" + repo + "/{LATEST}"',
         "a.go"),
        ('REPO = "acme-dev/tool"', f'"https://github.com/#{{REPO}}/{LATEST}"', "a.rb"),
        ("$repo = 'acme-dev/tool';", f"'https://github.com/' . $repo . '/{LATEST}'", "a.php"),
        ('final String REPO = "acme-dev/tool";', f'"https://github.com/" + REPO + "/{LATEST}"',
         "A.java"),
        ('let repo = "acme-dev/tool"', f'"https://github.com/\\(repo)/{LATEST}"', "a.swift"),
        # The variable has the whole address, or a part of it.
        ('URL="https://github.com/acme-dev/tool"', 'git clone "$URL" there', "a.sh"),
        ("URL=https://github.com/acme-dev/tool/", f"curl $URL/{LATEST}", "a.sh"),
        ('const base = "https://github.com/acme-dev"', f"get(`${{base}}/tool/{LATEST}`)", "a.js"),
        ('const base string = "https://github.com/acme-dev/tool"',
         'fmt.Sprintf(\n"%s/releases/download/%s/a", base, v)', "a.go"),
        ('OWNER = "acme-dev"', f'f"https://github.com/{{OWNER}}/tool/{LATEST}"', "a.py"),
        # Commands that are lists, and updates.
        ('REPO = "acme-dev/tool"', 'run(["claude", "plugin", "marketplace", "add", REPO])', "a.py"),
        ('U = "https://github.com/acme-dev/tool"', 'run(["git", "clone", U, there])', "a.py"),
        ('const slug = "acme-dev/tool"', "selfupdate.ParseSlug(slug)", "a.go"),
    ],
)  # fmt: skip
def test_a_variable(setting: str, use: str, file: str) -> None:
    """The place is the one of the text to correct, and the variable can be set after its use."""
    assert found(f"# github\n{setting}\n\n{use}\n", file) == [("acme-dev/tool", 2)]
    assert found(f"{use}\n\n{setting}\n", file) == [("acme-dev/tool", use.count("\n") + 3)]


def test_the_account_and_the_repository_apart() -> None:
    use = "`https://api.github.com/repos/${OWNER}/${REPO}/releases`"
    text = f'const REPO = "tool";\nconst OWNER = "acme-dev";\n{use}'
    assert found(text, "a.ts") == [("acme-dev/tool", 2)]
    text = 'owner := "acme-dev"\nrepo := "tool"\nx.GetLatestRelease(ctx, owner, repo) // github'
    assert found(text, "a.go") == [("acme-dev/tool", 1)]
    text = 'repo=tool\ncurl -L "https://github.com/acme-dev/${repo}/archive/main.zip"'
    assert found(text, "a.sh") == [("acme-dev/tool", 2)]  # the account is in the address


@pytest.mark.parametrize(
    "use",
    [
        'fmt.Sprintf("https://github.com/%s/%s/archive/a.zip", owner, repo)',
        'fmt.Sprintf("https://github.com/%s/%s/archive/a.zip",\n  owner,\n  repo)',
        '"https://github.com/{1}/{0}/archive/a.zip".format(repo, owner)',
        '"https://github.com/{}/{}/archive/a.zip".format(owner, "tool")',
    ],
)
def test_the_places_of_a_text(use: str) -> None:
    text = f'owner = "acme-dev"\nrepo = "tool"\n{use}\n'
    assert found(text, "a.py") == [("acme-dev/tool", 1)]


def test_what_a_variable_is_when_nobody_says_another_thing() -> None:
    text = f"\ncurl https://github.com/${{REPO:-acme-dev/tool}}/{LATEST}"
    assert found(text, "a.sh") == [("acme-dev/tool", 2)]


def test_a_variable_that_is_set_twice() -> None:
    text = 'REPO = "acme-dev/tool"\nrun(["git", "clone", f"https://github.com/{REPO}"])\n'
    assert found(text + text, "a.py") == [("acme-dev/tool", 1)]
    command = 'run(["claude", "plugin", "marketplace", "add", REPO])\n'
    text = f'REPO = "acme-dev/tool"\n{command}'
    assert found(text + 'REPO = "acme-labs/kit"', "a.py") == []  # it can be any of the two


def test_the_lines_around_have_their_own_hash() -> None:
    """The line with a variable is read with the ones around, and those were read before."""
    text = f"""sha256={HASH}




curl -LO https://github.com/acme-labs/kit/archive/a.zip


curl -LO https://github.com/$REPO/archive/a.zip
REPO=acme-dev/tool
"""
    assert found(text, "a.sh") == [("acme-dev/tool", 10)]


def test_the_same_line_is_read_once() -> None:
    text = "REPO=acme-dev/tool\n" + f"curl https://github.com/$REPO/{LATEST}\n" * 9
    assert len(list(variables.filled(text, Path("a.sh")))) == 1


def test_a_list_of_programs() -> None:
    text = f"""TOOLS = [
    {{"name": "one", "repo": "acme-dev/one"}},
    {{"name": "two", "repo": "acme-labs/two"}},
]
for tool in TOOLS:
    get(f"https://github.com/{{tool['repo']}}/{LATEST}")
"""
    assert found(text, "a.py") == [("acme-dev/one", 2), ("acme-labs/two", 3)]
    text = f"""const tools = [
  {{ owner: "acme-dev", repo: "one" }},



  {{ owner: "acme-labs", repo: "two" }},
];
get(`https://github.com/${{tool.owner}}/${{tool.repo}}/{LATEST}`)
"""
    assert found(text, "a.js") == [("acme-dev/one", 2), ("acme-labs/two", 6)]


def test_a_long_list_that_many_steps_use_is_read_whole() -> None:
    """A workflow that tries 300 projects, each one with its own steps."""
    projects = "".join(f"  - git_url: https://github.com/acme-{n}/tool\n" for n in range(300))
    steps = "".join(f"- run: echo ${{{{ matrix.git_url }}}} github.com a{n}\n" for n in range(6))
    last = "- run: git clone ${{ matrix.git_url }}\n"
    said = found(f"matrix:\n{projects}steps:\n{steps}{last}", ".github/workflows/a.yml")
    assert len({name for name, _ in said}) == 300


def test_the_version_can_have_many_values() -> None:
    text = """REPO=acme-dev/tool
V=1.0
V=2.0
curl -L https://github.com/$REPO/releases/download/$V/a
"""
    assert found(text, "a.sh") == [("acme-dev/tool", 1)]


@pytest.mark.parametrize(
    ("text", "file"),
    [
        ('REPO = "acme-dev/tool"\nprint(f"Look at https://github.com/{REPO}")', "a.py"),
        ('REPO = "acme-dev/tool"\nf"https://github.com/{REPO}/issues"', "a.py"),
        ("REPO = read()\nf'https://github.com/{REPO}/archive/main.zip'", "a.py"),
        ("with:\n  repository: acme-dev/tool\nrun: curl -L https://github.com/"
         "${{ github.repository }}/releases/download/v1/a", "a.yml"),
        (f"REPO=acme-dev/tool\ncurl https://github.com/$REPO/{LATEST}\nsum={HASH}", "a.sh"),
        (f"REPO=acme-dev/tool\ngit clone https://github.com/$REPO\ngit checkout {COMMIT}", "a.sh"),
        (f"REPO=acme-dev/tool\n# curl https://github.com/$REPO/{LATEST}", "a.sh"),
        (f'REPO = "your-org/tool"\nf"https://github.com/{{REPO}}/{LATEST}"', "a.py"),
        ('const name = "acme-dev/tool"\nget(`https://github.com/${other}/archive/a.zip`)', "a.js"),
        (f'const c = {{ repo: "acme-dev/tool" }}\nget(`https://github.com/${{repo}}/{LATEST}`)',
         "a.js"),
    ],
)  # fmt: skip
def test_what_is_not_a_download(text: str, file: str) -> None:
    assert found(text, file) == []


def test_the_same_address_is_said_once() -> None:
    text = f"REPO=acme-dev/tool\ncurl https://github.com/$REPO/{LATEST}\n"
    text += "git clone git@github.com:acme-dev/tool"
    assert found(text, "a.sh") == [("acme-dev/tool", 3)]


# ------------------------------------------------------------------- the constants of other files

USE = f"get(`https://github.com/${{ACME_REPO}}/{LATEST}`)"


def test_a_constant_of_another_file(tmp_path: Path) -> None:
    (tmp_path / "constants.ts").write_text('\nexport const ACME_REPO = "acme-dev/tool";\n')
    (tmp_path / "update.ts").write_text(USE)
    assert repositories.in_project(tmp_path) == {"acme-dev/tool": ["constants.ts:2"]}


def test_two_files_that_say_different_things(tmp_path: Path) -> None:
    (tmp_path / "a.ts").write_text('const ACME_REPO = "acme-dev/tool";')
    (tmp_path / "b.ts").write_text('const ACME_REPO = "acme-labs/kit";')
    (tmp_path / "update.ts").write_text(USE)
    assert repositories.in_project(tmp_path) == {}


def test_the_constant_of_the_file_goes_first(tmp_path: Path) -> None:
    (tmp_path / "a.ts").write_text('const ACME_REPO = "acme-dev/tool";')
    (tmp_path / "b.ts").write_text(f'const ACME_REPO = "acme-labs/kit";\n{USE}')
    assert repositories.in_project(tmp_path) == {"acme-labs/kit": ["b.ts:1"]}


def test_a_word_that_is_not_a_constant(tmp_path: Path) -> None:
    """Another file can call something else repo."""
    (tmp_path / "a.ts").write_text('const repo = "acme-dev/tool";')
    (tmp_path / "update.ts").write_text(USE.replace("ACME_REPO", "repo"))
    assert repositories.in_project(tmp_path) == {}


def test_the_constants_that_a_file_needs() -> None:
    text = "`https://github.com/${ACME_ORG}/${ACME_REPO}/archive/${ACME_TAG}.zip`"
    assert variables.constants(text, Path("a.ts")) == {"ACME_ORG", "ACME_REPO"}
    text += '\nconst ACME_ORG = "acme-dev"'
    assert variables.constants(text, Path("a.ts")) == {"ACME_REPO"}


def test_the_constant_of_a_test(tmp_path: Path) -> None:
    (tmp_path / "a.test.ts").write_text('const ACME_REPO = "acme-dev/tool";')
    (tmp_path / "update.ts").write_text(USE)
    assert repositories.in_project(tmp_path) == {}


# ------------------------------------------------------------------- the updates of a program


@pytest.mark.parametrize(
    ("text", "file"),
    [
        ('github::Update::configure()\n.repo_owner("acme-dev")\n.repo_name("tool")', "a.rs"),
        ('selfupdate.UpdateSelf(version, "acme-dev/tool")', "a.go"),
        ('selfupdate.NewRepositorySlug("acme-dev", "tool")', "a.go"),
        (
            "PucFactory::buildUpdateChecker(\n'https://github.com/acme-dev/tool/', __FILE__)",
            "a.php",
        ),
        ('new GithubSource("https://github.com/acme-dev/tool", null, false)', "a.cs"),
        ('updateElectronApp({ repo: "acme-dev/tool" })', "a.js"),
        ('AppUpdater(this).setGitHubUserAndRepo("acme-dev", "tool")', "a.kt"),
        ('octokit.repos.getLatestRelease({ owner: "acme-dev", repo: "tool" })', "a.js"),
        ('client.Repositories.GetLatestRelease(ctx, "acme-dev", "tool")', "a.go"),
        ('hub.get_repo("acme-dev/tool").get_latest_release()', "a.py"),
    ],
)
def test_where_a_program_looks_for_its_updates(text: str, file: str) -> None:
    assert [name for name, _ in found(text, file)] == ["acme-dev/tool"]


@pytest.mark.parametrize(
    "text",
    [
        'hub.get_repo("acme-dev/tool").get_issues()',
        'octokit.issues.create({ owner: "acme-dev", repo: "tool" })',
        "selfupdate.Apply(body, options)",
    ],
)
def test_other_questions_to_github(text: str) -> None:
    assert found(text, "a.js") == []


@pytest.mark.parametrize("call", ["updateElectronApp({ repo:", "x.setGitHubUserAndRepo("])
def test_a_file_that_does_not_say_github(tmp_path: Path, call: str) -> None:
    rest = '"acme-dev/tool" })' if "{" in call else '"acme-dev", "tool")'
    (tmp_path / "main.js").write_text(f"{call} {rest}")
    assert repositories.in_project(tmp_path) == {"acme-dev/tool": ["main.js:1"]}
