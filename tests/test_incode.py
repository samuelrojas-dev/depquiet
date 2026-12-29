"""What a program takes from GitHub, by the way that programs write it. Every name is invented."""

from __future__ import annotations

from pathlib import Path

import pytest

from depquiet import repositories

COMMIT = "0123456789abcdef0123456789abcdef01234567"
HASH = "0123456789abcdef" * 4


def found(text: str, name: str) -> list[tuple[str, int]]:
    return list(repositories.used(text, Path(name)))


# ------------------------------------------------------------------- a command that is a list


@pytest.mark.parametrize(
    ("text", "file", "line"),
    [
        ('run(["plugin", "marketplace", "add", "acme-dev/tool"])', "a.ts", 1),
        ("[\n  'plugin',\n  'marketplace',\n  'add',\n  'acme-dev/tool',\n]", "a.js", 5),
        ('["claude", "plugin", "marketplace", "add", "acme-dev/tool@main"]', "a.py", 1),
        ('["plugin", "install", "https://github.com/acme-dev/tool"]', "a.py", 1),
        ('["npx", "-y", "skills", "add", "acme-dev/tool", "--all"]', "a.py", 1),
        ('"args": ["-y", "skills@latest", "add", "acme-dev/tool"]', "a.json", 1),
        ('exec.Command("gemini", "extensions", "install", "https://github.com/acme-dev/tool")',
         "a.go", 1),
        ('["gh", "extension", "install", "acme-dev/tool"]', "a.py", 1),
        ('["git", "clone", "--template=a/b",\n"https://github.com/acme-dev/tool"]', "a.py", 2),
        ('["gh", "repo", "clone", "acme-dev/tool"]', "a.py", 1),
        ('["git", "clone", "--depth", "1", "https://github.com/acme-dev/tool.git", d]', "a.py", 1),
        ('["git", "clone", "-b", branch, "https://github.com/acme-dev/tool", str(d)]', "a.py", 1),
        ('Command::new("git").args(["clone", "https://github.com/acme-dev/tool"])', "a.rs", 1),
        ('system("git", "clone", "git@github.com:acme-dev/tool.git")', "a.rb", 1),
        ('["npx", "degit", "acme-dev/tool", "my-app"]', "a.mjs", 1),
        ('["cargo", "install", "--git", "https://github.com/acme-dev/tool"]', "a.py", 1),
    ],
)  # fmt: skip
def test_a_command_in_a_list(text: str, file: str, line: int) -> None:
    assert found(text, file) == [("acme-dev/tool", line)]


def test_the_tap_in_a_list() -> None:
    assert found('["brew", "tap", "acme-dev/tools"]', "a.py") == [("acme-dev/homebrew-tools", 1)]


def test_the_rest_of_the_command_of_the_skills() -> None:
    """A function adds the "npx skills", and the list only has what comes after."""
    text = 'const args = ["add", "acme-dev/agent-skills", "--yes"];\nrun("skills", args);\n'
    assert found(text, "a.ts") == [("acme-dev/agent-skills", 1)]
    assert found(text.replace("skills", "tools"), "a.ts") == []  # of git, for example
    assert found(text.replace('run("skills", args)', "run(args)"), "a.ts") == []
    assert found(text.replace("agent-skills", "agent"), "a.ts") == []


@pytest.mark.parametrize(
    "text",
    [
        f'["git", "clone", "https://github.com/acme-dev/tool"]\n["git", "checkout", "{COMMIT}"]',
        f'["plugin", "marketplace", "add", "acme-dev/tool@{COMMIT}"]',
        '["plugin", "marketplace", "add", "your-org/tool"]',
        '["plugin", "marketplace", "add", "attacker/tool"]',
        '["plugin", "marketplace", "add", "contoso/tool"]',
        '["plugin", "marketplace", "add", "o/r"]',
        '["plugin", "marketplace", "add", "./acme-dev/tool"]',
        '["plugin", "marketplace", "list"]',
        '["tap", "image/vnd.acme.tap"]',
        '["add", "docs/skills"]',  # nothing there speaks of the program called skills
        '["clone", "src/tool"]',
        '["install", "acme-dev/tool"]',
        'words = ["plugin", "tool", "acme-dev/tool"]',
    ],
)
def test_other_lists(text: str) -> None:
    assert found(text, "a.py") == []


# ------------------------------------------------------------------- downloads


@pytest.mark.parametrize(
    ("line", "file"),
    [
        ("url = f'https://github.com/acme-dev/tool/releases/download/{v}/a.zip'", "a.py"),
        ("return `https://github.com/acme-dev/tool/releases/latest/download/a.zip`;", "a.ts"),
        ("[Download](https://github.com/acme-dev/tool/releases/latest/download/a.exe)", "a.md"),
        ('const URL: &str = "https://github.com/acme-dev/tool/archive/main.zip";', "a.rs"),
        ('get("https://codeload.github.com/acme-dev/tool/tar.gz/main")', "a.js"),
        ('fetch("https://raw.githubusercontent.com/acme-dev/tool/main/list.json")', "a.js"),
        ('fetch("https://raw.githubusercontent.com/wiki/acme-dev/tool/list.json")', "a.js"),
        ("curl https://raw.githubusercontent.com/wiki/acme-dev/tool/keys.asc", "a.sh"),
        ('u := "https://api.github.com/repos/acme-dev/tool/releases/latest"', "a.go"),
    ],
)
def test_a_download(line: str, file: str) -> None:
    assert found(f"\n{line}\n", file) == [("acme-dev/tool", 2)]


@pytest.mark.parametrize(
    ("text", "file"),
    [
        (f'url "https://github.com/acme-dev/tool/archive/v1.zip"\nsha256 "{HASH}"', "a.rb"),
        (f"https://github.com/acme-dev/tool/archive/{COMMIT}.zip", "a.py"),
        ('x = "https://github.com/acme-dev/tool/archive/v1.zip", hash = "sha256-Ab+/"', "a.py"),
        ("// https://github.com/acme-dev/tool/releases/download/v1/a.zip", "a.js"),
        (" * https://api.github.com/repos/acme-dev/tool/releases", "a.js"),
        ("![a](https://raw.githubusercontent.com/acme-dev/tool/main/a)", "a.md"),
        ('"https://raw.githubusercontent.com/acme-dev/tool/main/logo.svg?raw=true"', "a.js"),
        ('"$schema": "https://raw.githubusercontent.com/acme-dev/tool/main/a.json"', "a.json"),
        ('"https://api.github.com/repos/acme-dev/tool/issues"', "a.js"),
        ('"https://github.com/acme-dev/tool/releases"', "a.js"),
        ("https://github.com/acme-dev/tool/releases/tag/v1", "a.md"),
    ],
)
def test_what_is_not_a_download(text: str, file: str) -> None:
    assert found(text, file) == []


def test_the_commit_of_an_action_is_not_the_one_of_a_download() -> None:
    text = f"""- uses: actions/checkout@{COMMIT}
- env:
    URL: https://github.com/acme-dev/tool/archive/main.zip
"""
    assert found(text, "a.yml") == [("acme-dev/tool", 3)]
    assert found(text.replace("- uses: actions/checkout@", "commit: "), "a.yml") == []


@pytest.mark.parametrize("to", ["sh", "sudo -E bash", "sh -s -- -b /bin", "env A=1 bash"])
def test_what_goes_to_a_shell_is_not_compared(to: str) -> None:
    """The hash near is of another file."""
    text = f"curl -sSfL https://raw.githubusercontent.com/acme-dev/tool/main/go.sh | {to}\n"
    assert found(f"{text}ACME_SHA256={HASH}", "a.sh") == [("acme-dev/tool", 1)]
    text = text.replace(f"| {to}", "> show")
    assert found(f"{text}ACME_SHA256={HASH}", "a.sh") == []


@pytest.mark.parametrize(
    ("place", "real"),
    [
        (f"sha256-{'A' * 43}=", f"sha256-{'AbC1' * 10}abc="),
        ("0" * 64, HASH),
        ("0" * 40, HASH),
    ],
)
def test_a_place_for_the_hash_is_not_a_hash(place: str, real: str) -> None:
    """Nix writes AAAA... or 0000... where it does not know the hash yet."""
    for file, text in (
        ("a.sh", '"https://github.com/acme-dev/tool/archive/v1.zip"\nHASH="{}"'),
        (
            "Dockerfile",
            "ADD https://github.com/acme-dev/tool/releases/download/v1/a.zip /\nENV A={}",
        ),
        ("README.md", "curl -LO https://github.com/acme-dev/tool/archive/v1.zip\n\n{}"),
    ):
        assert found(text.format(place), file) == [("acme-dev/tool", 1)]
        assert found(text.format(real), file) == []


def test_the_hash_of_another_download_is_far() -> None:
    lines = "\n" * 7
    text = f'"https://github.com/acme-dev/tool/archive/v1.zip"{lines}sha256 "{HASH}"'
    assert found(text, "a.rb") == [("acme-dev/tool", 1)]


# ------------------------------------------------------------------- settings


@pytest.mark.parametrize(
    "source",
    [
        '{"source": "github", "repo": "acme-dev/tool"}',
        '{"source": "github", "repo": "acme-dev/tool", "ref": "main"}',
        '{"source": "url", "url": "https://github.com/acme-dev/tool.git"}',
        '{"source": "git-subdir", "url": "https://github.com/acme-dev/tool", "path": "a"}',
        '{\n"source": "github",\n"repo": "acme-dev/tool"}',
    ],
)
def test_the_plugins_of_a_project(source: str) -> None:
    text = f'{{"extraKnownMarketplaces": {{"acme": {{"source": {source}}}}}}}'
    assert [name for name, _ in found(text, "settings.json")] == ["acme-dev/tool"]
    assert found(text.replace('"}}}}', f'", "sha": "{COMMIT}"}}}}}}}}'), "settings.json") == []


@pytest.mark.parametrize(
    ("text", "file", "line"),
    [
        ("publish:\n  provider: github\n  owner: acme-dev\n  repo: tool\n", "builder.yml", 3),
        ("publish:\n  - owner: 'acme-dev'\n    repo: tool\n    provider: github\n", "b.yml", 2),
        ('"publish": [{"provider": "github", "owner": "acme-dev", "repo": "tool"}]', "a.json", 1),
        ("publish: {\n provider: 'github',\n repo: 'tool',\n owner: 'acme-dev' }", "a.js", 4),
        (
            "[{owner: 'b', repo: 'c'}, {provider: 'github', owner: 'acme-dev', repo: 'tool'}]",
            "a.js",
            1,
        ),
    ],
)
def test_the_updates_of_a_program(text: str, file: str, line: int) -> None:
    assert found(text, file) == [("acme-dev/tool", line)]


@pytest.mark.parametrize(
    "text",
    [
        "publish:\n  provider: github\n  repo: tool\n",
        "publish:\n  provider: s3\n  owner: acme-dev\n  repo: tool\n",
        "publish:\n  provider: github\n\nother:\n  owner: acme-dev\n  repo: tool\n",
        '[{"provider": "github"}, {"owner": "acme-dev", "repo": "tool"}]',
    ],
)
def test_other_providers(text: str) -> None:
    assert found(text, "a.yml") == []


# ------------------------------------------------------------------- templates, in a terminal


@pytest.mark.parametrize(
    "line",
    [
        "npx degit acme-dev/tool my-app",
        "npx degit --force github:acme-dev/tool/examples#main my-app",
        "npx tiged@latest https://github.com/acme-dev/tool",
        "npx giget@latest gh:acme-dev/tool my-app",
        "cookiecutter gh:acme-dev/tool",
        "cookiecutter https://github.com/acme-dev/tool.git",
        "copier copy gh:acme-dev/tool my-app",
        "gh repo clone acme-dev/tool",
    ],
)
def test_a_template(line: str) -> None:
    assert found(line, "README.md") == [("acme-dev/tool", 1)]


@pytest.mark.parametrize(
    "line",
    [
        "npx degit user/repo my-app",
        "cookiecutter ./acme-dev/tool",
        "cookiecutter gl:acme-dev/tool",
        f"npx degit acme-dev/tool#{COMMIT} my-app",
    ],
)
def test_other_templates(line: str) -> None:
    assert found(line, "README.md") == []


@pytest.mark.parametrize(
    "call",
    [
        'degit("acme-dev/tool")',
        "degit('github:acme-dev/tool/next#main', { force: true })",
        'tiged("https://github.com/acme-dev/tool")',
        'downloadTemplate("github:acme-dev/tool", { dir })',
        'templates = { next: "gh:acme-dev/tool/next" }',
        "return `acme-dev/tool/template-${e}#${branch}`",
        "'acme-dev/tool#main'",
    ],
)
def test_the_template_of_a_program(call: str) -> None:
    text = f'import degit from "degit";\n{call};\n'
    assert found(text, "a.mjs") == [("acme-dev/tool", 2)]


@pytest.mark.parametrize(
    "text",
    [
        f'import degit from "degit"; degit("acme-dev/tool#{COMMIT}")',
        f'import "giget"; downloadTemplate("gh:acme-dev/tool#{COMMIT}")',
        'import degit from "degit"; const type = "text/html"',
        'import degit from "degit"; degit("./acme-dev/tool")',
        'const link = "acme-dev/tool#main"',
    ],
)
def test_other_texts_of_a_program(text: str) -> None:
    assert found(text, "a.mjs") == []


@pytest.mark.parametrize(
    "name", [".claude/settings.json", ".claude-plugin/marketplace.json", ".github/plugin.json"]
)
def test_the_settings_in_hidden_folders(tmp_path: Path, name: str) -> None:
    (tmp_path / name).parent.mkdir()
    (tmp_path / name).write_text('{"source": "github", "repo": "acme-dev/tool"}')
    assert repositories.in_project(tmp_path) == {"acme-dev/tool": [f"{name}:1"]}


@pytest.mark.parametrize(
    "name",
    ["tests.rs", "add_test.rs", "AddTest.java", "AddTests.cs", "a_test.go", "testdata/a.json",
     "commonTest/a.kt", "Acme.Tests/a.cs", "Tests/a.swift"],
)  # fmt: skip
def test_the_tests_are_left_out(tmp_path: Path, name: str) -> None:
    text = 'get("https://github.com/acme-dev/tool/archive/main.zip")'
    (tmp_path / name).parent.mkdir(exist_ok=True)
    (tmp_path / name).write_text(text)
    (tmp_path / "Latest").mkdir()
    (tmp_path / "Latest" / "Contest.java").write_text(text)
    (tmp_path / "speedTest.js").write_text(text)
    places = ["Latest/Contest.java:1", "speedTest.js:1"]
    assert repositories.in_project(tmp_path) == {"acme-dev/tool": places}


def test_the_tests_inside_a_file_of_rust(tmp_path: Path) -> None:
    text = """fn get() { "https://github.com/acme-dev/tool/archive/main.zip" }
#[cfg(test)]
mod tests {
    fn get() { "https://github.com/acme-labs/kit/archive/main.zip" }
}
"""
    (tmp_path / "a.rs").write_text(text)
    assert repositories.in_project(tmp_path) == {"acme-dev/tool": ["a.rs:1"]}
    (tmp_path / "a.rs").write_text(text.replace("mod tests {", "use tool;"))
    assert len(repositories.in_project(tmp_path)) == 2


def test_a_word_without_quotes_is_a_variable_in_a_program() -> None:
    text = "publish: { provider: 'github', owner: acmeOwner, repo: %s }"
    assert found(text % "acmeRepo", "a.js") == []
    assert found(text % "'tool'", "a.js") == []
    assert found(text.replace("acmeOwner", "'acme-dev'") % "acmeRepo", "a.js") == []


@pytest.mark.parametrize("name", ["main.go", "src/lib.rs", "a.rb", "a.php", "App.swift", "A.java"])
def test_the_programs_that_are_read(tmp_path: Path, name: str) -> None:
    (tmp_path / name).parent.mkdir(exist_ok=True)
    (tmp_path / name).write_text('get("https://github.com/acme-dev/tool/archive/main.zip")')
    assert repositories.in_project(tmp_path) == {"acme-dev/tool": [f"{name}:1"]}
