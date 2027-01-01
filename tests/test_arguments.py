"""What the functions of a program are called with. Every name is invented."""

from __future__ import annotations

from pathlib import Path

import pytest

from depquiet import repositories, variables

HASH = "0123456789ABCDEF" * 4
FILE = "releases/latest/download/a.zip"
SHELL = f'  curl -L "https://github.com/$repo/{FILE}"'


def found(text: str, name: str) -> list[tuple[str, variables.Place]]:
    return list(repositories.used(text, Path(name)))


@pytest.mark.parametrize(
    ("function", "call", "file"),
    [
        (f'def get(repo):\n    f"https://github.com/{{repo}}/{FILE}"', 'get("acme-dev/tool")',
         "a.py"),
        (f'def get(v, repo: str = ""):\n    f"https://github.com/{{repo}}/{FILE}"',
         'get(1, "acme-dev/tool")', "a.py"),
        (f'def get(v, repo: str = ""):\n    f"https://github.com/{{repo}}/{FILE}"',
         'get(v=1, repo="acme-dev/tool")', "a.py"),
        (f'class A:\n    def get(self, repo):\n        f"https://github.com/{{repo}}/{FILE}"',
         'A().get("acme-dev/tool")', "a.py"),
        (f"async function get(repo: string) {{\n  f(`https://github.com/${{repo}}/{FILE}`);\n}}",
         'await get("acme-dev/tool");', "a.ts"),
        (f"export const get = async (repo: string): Promise<void> => {{\n"
         f"  f(`https://github.com/${{repo}}/{FILE}`);\n}}", "get('acme-dev/tool');", "a.ts"),
        (f'func get(ctx context.Context, repo string) {{\n\tSprintf("https://github.com/%s/{FILE}",'
         "repo)\n}", 'get(run(a, b), "acme-dev/tool")', "a.go"),
        (f'func (c *Client) get(repo string) {{\n\tf("https://github.com/" + repo + "/{FILE}")\n}}',
         'c.get("acme-dev/tool")', "a.go"),
        (f'pub fn get(repo: &str) {{\n    format!("https://github.com/{{repo}}/{FILE}")\n}}',
         'get("acme-dev/tool");', "a.rs"),
        (f'private static A get(String repo) {{\n f("https://github.com/" + repo + "/{FILE}");\n}}',
         'get("acme-dev/tool");', "A.java"),
        (f"function get(string $repo) {{\n  f('https://github.com/' . $repo . '/{FILE}');\n}}",
         "get('acme-dev/tool');", "a.php"),
        (f'get() {{\n  local repo="$1"\n{SHELL}\n}}', "get acme-dev/tool v1", "a.sh"),
        (f'function get {{\n  local v="${{1}}" repo="${{2:-x}}"\n{SHELL}\n}}',
         "get v1 'acme-dev/tool'", "a.sh"),
        (f'get() {{\n  curl -L "https://github.com/$1/{FILE}"\n}}', 'if get "acme-dev/tool"; then',
         "a.sh"),
        # The function gets the whole address.
        ('get() {\n  git clone "$1" "$2"\n}', "get https://github.com/acme-dev/tool there", "a.sh"),
        (f'get() {{\n  url=$1\n  curl -L "$url/{FILE}"\n}}', "get https://github.com/acme-dev/tool",
         "a.sh"),
        ('def get(url, to):\n    run(["git", "clone", url, to])',
         'get("https://github.com/acme-dev/tool", 1)', "a.py"),
        ('def add(repo):\n    run(["claude", "plugin", "marketplace", "add", repo])',
         'add("acme-dev/tool")', "a.py"),
    ],
)  # fmt: skip
def test_what_a_function_is_called_with(function: str, call: str, file: str) -> None:
    """The place is the one of the call, before or after the function."""
    text = f"# github\n{function}\n\n{call}\n"
    assert found(text, file) == [("acme-dev/tool", function.count("\n") + 4)]
    assert found(f"{call}\n\n{function}\n", file) == [("acme-dev/tool", 1)]
    assert found(text.replace(call, call.replace("acme-dev/tool", "acme")), file) == []


def test_each_call() -> None:
    text = f"""get() {{
  local repo=$1
{SHELL}
}}
get acme-dev/one
get acme-labs/two && get acme-dev/three
get "$OTHER"
"""
    assert found(text, "a.sh") == [
        ("acme-dev/one", 5),
        ("acme-labs/two", 6),
        ("acme-dev/three", 6),
    ]


@pytest.mark.parametrize("empty", ['""', "''"])
def test_an_empty_argument(empty: str) -> None:
    text = f"""get() {{
  local label=$1 repo=$2
{SHELL}
}}
get {empty} acme-dev/one
get acme {empty}
"""
    assert found(text, "a.sh") == [("acme-dev/one", 5)]


def test_the_account_and_the_repository() -> None:
    text = f"""def get(owner, name):
    return f"https://github.com/{{owner}}/{{name}}/{FILE}"
get("acme-dev", "one")
get("acme-labs", "two")
"""
    assert found(text, "a.py") == [("acme-dev/one", 3), ("acme-labs/two", 4)]


def test_the_names_of_the_arguments() -> None:
    text = f"""def get(repo, other=""):
    return f"https://github.com/{{repo}}/{FILE}"
get(other="acme-labs/kit", repo="acme-dev/one")
get(other="acme-labs/kit")
get("acme-dev/two")
"""
    assert found(text, "a.py") == [("acme-dev/one", 3), ("acme-dev/two", 5)]


def test_the_same_line_in_two_functions() -> None:
    line = f'  curl -L "https://github.com/$1/{FILE}"'
    text = f"one() {{\n{line}\n}}\ntwo() {{\n{line}\n}}\none acme-dev/one\ntwo acme-dev/two\n"
    assert found(text, "a.sh") == [("acme-dev/one", 7), ("acme-dev/two", 8)]


def test_the_key_of_an_object_is_not_a_parameter() -> None:
    text = f"""def get(repo):
    return f"https://github.com/{{config.repo}}/{FILE}"
get("acme-dev/tool")
"""
    assert found(text, "a.py") == []


def test_a_call_with_a_variable() -> None:
    text = f"""REPO = "acme-dev/tool"
def get(repo):
    return f"https://github.com/{{repo}}/{FILE}"
get(REPO)
"""
    assert found(text, "a.py") == [("acme-dev/tool", 4)]


def test_the_parameter_goes_before_a_variable_with_its_name() -> None:
    text = f"""repo = "acme-labs/kit"
def get(repo):
    return f"https://github.com/{{repo}}/{FILE}"
get("acme-dev/tool")
"""
    assert found(text, "a.py") == [("acme-dev/tool", 4)]


def test_another_function_with_the_same_parameter() -> None:
    text = f"""def get(repo):
    return f"https://github.com/{{repo}}/{FILE}"
def show(repo):
    print(repo)
show("acme-dev/tool")
"""
    assert found(text, "a.py") == []
    # What is after a function, and not inside, does not have its parameters.
    text = (
        f'def show(repo):\n    pass\nf"https://github.com/{{repo}}/{FILE}"\nshow("acme-dev/tool")'
    )
    assert found(text, "a.py") == []


def test_a_function_with_a_safe_download() -> None:
    text = f"""get() {{
  curl -L "https://github.com/$1/releases/download/v1/a.zip"
  echo "{HASH}  a.zip" | sha256sum -c
}}
get acme-dev/tool
"""
    assert found(text, "a.sh") == []


def test_a_hash_in_capital_letters() -> None:
    text = f"InstallerUrl: https://github.com/acme-dev/tool/releases/download/1/a.exe\nSha: {HASH}"
    assert found(text, "a.yaml") == []


def test_two_programs_in_lines_that_follow() -> None:
    text = """const tools = [
  { owner: "acme-dev", repo: "one" },
  { owner: "acme-labs", repo: "two" },
];
get(`https://github.com/${tool.owner}/${tool.repo}/archive/a.zip`)
"""
    assert found(text, "a.js") == [("acme-dev/one", 2), ("acme-labs/two", 3)]


def test_a_large_file_does_not_take_long() -> None:
    text = f'def get(repo):\n    f"https://github.com/{{repo}}/{FILE}"\n' + "get(" * 100_000
    assert found(text, "a.py") == []
    text = f'get("acme-dev/tool")\ndef get(repo):\n    f"https://github.com/{{repo}}/{FILE}"\n'
    assert len(found(text + 'get("acme-dev/tool")\n' * 50_000, "a.py")) == 400
