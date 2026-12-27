"""What somebody meets the first time: a folder as an argument, a typo, no lockfile, the README."""

from __future__ import annotations

import argparse
import io
import re
import shlex
from collections.abc import Iterator
from pathlib import Path

import pytest

from depquiet import cli, engine
from depquiet.cli import main

ROOT = Path(__file__).parent.parent


@pytest.mark.parametrize(
    ("word", "said"),
    [
        ("name", "there is no command name. Did you mean depquiet names?"),
        ("Histroy", "there is no command Histroy. Did you mean depquiet history?"),
        ("./nowhere", "./nowhere is not a command and not a directory. See depquiet --help"),
        ("audit.json", "audit.json is a file. To read the report of a scanner: depquiet --stdin <"),
    ],
)
def test_a_word_that_is_not_a_command(
    word: str,
    said: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.chdir(tmp_path)
    (tmp_path / "audit.json").write_text("{}")
    assert main([word]) == 2
    err = capsys.readouterr().err
    assert said in err
    assert err.count("\n") == 1  # it was the list of every option


def test_every_command_is_in_the_list() -> None:
    source = Path(cli.__file__).read_text(encoding="utf-8")
    assert set(re.findall(r'effective\[0\] == "(\w+)"', source)) == set(cli._COMMANDS)


def test_a_folder_is_the_project(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(tmp_path)
    (tmp_path / "app").mkdir()
    for argv in (["app"], ["--path", "app"], ["--json", "app"]):
        assert main(argv) == 2
        assert f"in {tmp_path.resolve() / 'app'}:" in capsys.readouterr().err
    assert main(["app", "--path", "other"]) == 2
    assert "two directories: other and app" in capsys.readouterr().err


# ------------------------------------------------------------------- nothing to scan


def why(project: Path) -> str:
    result = engine.scan(project, skip_epss=True)
    assert not result.scanned
    return result.note


@pytest.mark.parametrize(
    ("file", "text", "said"),
    [
        ("package.json", "{}", '"npm install --package-lock-only --ignore-scripts"'),
        (
            "package.json",
            '{"packageManager": "pnpm@9.1.0"}',
            'only pnpm-lock.yaml says which versions you get. Write it with "pnpm install --lock',
        ),
        ("package.json", '{"name": ', "package.json cannot be read: "),
        ("Cargo.toml", "", "Cargo.toml has no lockfile, and only Cargo.lock says which versions"),
        ("composer.json", "{}", '"composer update --no-install"'),
    ],
)
def test_a_project_without_a_lockfile(file: str, text: str, said: str, tmp_path: Path) -> None:
    (tmp_path / file).write_text(text)
    note = why(tmp_path)
    assert said in note
    assert "no supported manifest" not in note


def test_bun(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text("{}")
    (tmp_path / "bun.lock").write_text("{}")
    assert "does not read bun.lock yet" in why(tmp_path)
    assert '"bun install --yarn --ignore-scripts"' in why(tmp_path)


def test_the_lockfile_is_further_up(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    folder = tmp_path / "packages" / "web"
    folder.mkdir(parents=True)
    (tmp_path / "package-lock.json").write_text("{}")
    (folder / "package.json").write_text("{}")
    monkeypatch.chdir(folder)
    assert "has no lockfile" in why(Path())  # it may be of something else
    (tmp_path / ".git").mkdir()
    up = Path("..") / ".."
    assert f"its lockfile is in {tmp_path.resolve()}" in why(Path())
    assert why(Path()).endswith(f'Run "depquiet --path {up}".')


# ------------------------------------------------------------------- the documentation


class Understood(BaseException):
    """The arguments were fine. Nothing else has to run."""


def commands() -> Iterator[tuple[str, str]]:
    """Every ``depquiet ...`` in a block of commands of the README and the docs."""
    for path in [ROOT / "README.md", *sorted((ROOT / "docs").glob("*.md"))]:
        text = path.read_text(encoding="utf-8")
        for block in re.finditer(r"(?ms)^```(?:bash|sh)\n(.*?)^```", text):
            for line in re.sub(r"\\\n\s*", " ", block[1]).splitlines():
                words = shlex.split(line, comments=True)
                for i, word in enumerate(words):
                    argument = words[max(i - 1, 0)] in ("install", "add", "--with")
                    if re.fullmatch(r"depquiet(@[\d.]+)?", word) and not argument:
                        end = [n for n in range(i, len(words)) if words[n] in ("|", ">", "<", "&&")]
                        yield path.name, shlex.join(words[i + 1 : min(end, default=len(words))])
                        break


@pytest.mark.parametrize(("where", "command"), sorted(set(commands())))
def test_every_command_of_the_documentation(
    where: str, command: str, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("sys.stdin", io.StringIO(""))
    real = argparse.ArgumentParser.parse_args

    def parse(self: argparse.ArgumentParser, *args: object, **more: object) -> None:
        real(self, *args, **more)  # type: ignore[call-overload]
        raise Understood

    monkeypatch.setattr(argparse.ArgumentParser, "parse_args", parse)
    words = shlex.split(command)
    if words and words[0].startswith("./"):
        Path(words[0]).mkdir()  # the project of the reader
    with pytest.raises(Understood):
        main(words)
