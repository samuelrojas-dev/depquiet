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
        ("package.json", '{"packageManager": "yarn@4.9.1"}', "--mode=update-lockfile"),
        ("package.json", '{"packageManager": "yarn@1.22.22+sha1.ac"}', "--ignore-scripts"),
        (
            "package.json",
            '{"packageManager": "pnpm@9.1.0"}',
            'only pnpm-lock.yaml says which versions you get. Write it with "pnpm install --lock',
        ),
        (
            "package.json",
            '{"packageManager": "bun@1.3.0"}',
            'bun.lock says which versions you get. Write it with "bun install --lockfile-only"',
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


def test_the_old_lockfile_of_bun(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text("{}")
    (tmp_path / "bun.lockb").write_bytes(b"\0")
    assert "bun.lockb is the old lockfile of Bun, and it is not text." in why(tmp_path)
    assert '"bun install --save-text-lockfile --frozen-lockfile --lockfile-only"' in why(tmp_path)


@pytest.mark.parametrize("option", ["--fix-plan", "--json"])
def test_a_folder_after_an_option(
    option: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """``--fix-plan ./my-app`` took the folder for the file to write the diff to."""
    (tmp_path / "Cargo.toml").write_text("")
    assert main([option, str(tmp_path)]) == 2
    assert "Cargo.toml has no lockfile" in capsys.readouterr().err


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
    assert why(Path()).endswith(f". Scan it there: depquiet --path {up}")


@pytest.mark.parametrize("folder", ["project", "my project"])
def test_the_lockfile_is_in_another_drive(
    folder: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """On Windows there is no way from D: to C: without its letter."""

    def relpath(*_: object) -> str:
        raise ValueError("path is on mount 'C:', start on mount 'D:'")

    web = tmp_path / folder / "web"
    web.mkdir(parents=True)
    (web / "package.json").write_text("{}")
    (web.parent / "bun.lock").write_text("{}")
    (web.parent / ".git").mkdir()
    monkeypatch.setattr("os.path.relpath", relpath)
    way = f'"{web.parent.resolve()}"' if " " in folder else str(web.parent.resolve())
    assert why(web).endswith(f"depquiet --path {way}")


@pytest.mark.parametrize(
    ("file", "text", "said"),
    [
        ("package.json", '{"dependencies": {"a": "1"}}', "package.json has no lockfile"),
        ("package.json", '{"scripts": {"a": "b"}}', ""),  # it asks for nothing
        ("package.json", '{"dependencies": ', ""),
        (
            "Cargo.toml",
            '[package]\nname = "a"\n[dependencies]\nb = "1"\n',
            "Cargo.toml has no lock",
        ),
        ("Cargo.toml", '[workspace.dependencies]\nb = "1"\n', "Cargo.toml has no lockfile"),
        ("Cargo.toml", '[package]\nname = "dependencies"\n', ""),
        ("composer.json", '{"require": {"acme/b": "^1.0"}}', "composer.json has no lockfile"),
        ("composer.json", '{"require": {"php": "^8.1"}}', ""),
        ("Gemfile", 'source "https://rubygems.org"\ngem "rack"\n', "Gemfile has no lockfile"),
        ("pubspec.yaml", "dependencies:\n  http: ^1.0.0\n", "pubspec.yaml has no lockfile"),
        ("pubspec.yaml", "dependencies:\n", ""),
    ],
)
def test_next_to_a_lockfile_what_has_none_is_not_clean(
    file: str, text: str, said: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A requirements.txt and a package.json without a lockfile: "No vulnerabilities found"."""
    (tmp_path / file).write_text(text)
    (tmp_path / "requirements.txt").write_text("acme==1.0\n")
    monkeypatch.setattr(engine, "_run_scanner", lambda pm, *_, **__: ([], pm, "", True))
    monkeypatch.setattr(engine.malware, "unreported", lambda *_: [])
    result = engine.scan(tmp_path)
    assert result.scanned
    assert result.partial is bool(said)
    assert (f"Not scanned: {said}" in result.note) if said else (result.note == "")
    assert not engine.scan(tmp_path, scanner="pip").partial  # it was asked for that only


@pytest.mark.parametrize(
    ("read", "also"), [("package-lock.json", "bun.lock"), ("pnpm-lock.yaml", "yarn.lock")]
)
def test_two_lockfiles_of_the_same_project(
    read: str, also: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """npm audit reads its own, and the project may install from the other one."""
    monkeypatch.setattr(engine, "_run_scanner", lambda pm, *_, **__: ([], pm, "", True))
    (tmp_path / "package.json").write_text('{"dependencies": {"a": "1"}}')
    for name in (read, also):
        (tmp_path / name).write_text("{}" if name.endswith("json") else "")
    note = engine.scan(tmp_path, skip_epss=True).note
    assert f"Not scanned: {also}. There is a {read} too, and only that one was read." in note
    # Without npm, OSV.dev was asked about every lockfile.
    monkeypatch.setattr(engine, "_run_scanner", lambda pm, *_, **__: ([], "osv", "", True))
    assert "Not scanned" not in engine.scan(tmp_path, skip_epss=True).note


def test_next_to_a_lockfile_the_one_of_a_workspace(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(engine, "_run_scanner", lambda pm, *_, **__: ([], pm, "", True))
    web = tmp_path / "web"
    web.mkdir()
    (web / "requirements.txt").write_text("acme==1.0\n")
    (web / "package.json").write_text('{"dependencies": {"a": "1"}}')
    (tmp_path / "bun.lock").write_text("")
    (tmp_path / ".git").mkdir()
    note = engine.scan(web, skip_epss=True).note
    assert f"package.json is here, and its lockfile is in {tmp_path.resolve()}." in note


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
