"""``depquiet rehearse``: a program runs as if it were another day."""

from __future__ import annotations

import json
import os
import sys
import sysconfig
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from depquiet import rehearsal
from depquiet.cli import main

# Asks each API for a model, as the libraries of its maker do, and prints what comes back.
PROGRAM = """
import json, os, sys, urllib.error, urllib.request

PATHS = {
    "openai": ("OPENAI_BASE_URL", "/chat/completions"),
    "anthropic": ("ANTHROPIC_BASE_URL", "/v1/messages"),
    "google": ("GOOGLE_GEMINI_BASE_URL", "/v1beta/models/{}:generateContent"),
}
for word in sys.argv[2:]:
    api, model = word.split("=")
    url = os.environ[PATHS[api][0]] + PATHS[api][1].format(model)
    body = json.dumps({"model": model, "messages": []}).encode()
    request = urllib.request.Request(url, body, {"Content-Type": "application/json", "X-Key": "k"})
    try:
        print(model, urllib.request.urlopen(request, timeout=60).read().decode())
    except urllib.error.HTTPError as e:
        error = json.loads(e.read())["error"]
        print(model, e.code, error.get("code") or error.get("type"), error.get("status", ""))
sys.exit(int(sys.argv[1]))
"""


ERRORS = ("moved", "busy")


@pytest.fixture
def api(monkeypatch: pytest.MonkeyPatch) -> Iterator[list[tuple[str, str, str]]]:
    """The three APIs, on this computer. All their models answer. Gives the calls that arrive."""
    calls: list[tuple[str, str, str]] = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            pass

        def do_POST(self) -> None:
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            calls.append((self.path, body["model"], self.headers["X-Key"]))
            if body["model"] == "moved":
                self.send_response(307)
                self.send_header("Location", "/elsewhere")
            else:
                self.send_response(429 if body["model"] == "busy" else 200)
            self.end_headers()
            self.wfile.write(
                b'{"error": {"code": "slow_down"}}' if body["model"] in ERRORS else b"hello"
            )

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    where = f"http://127.0.0.1:{server.server_port}"
    for name in [n for n in os.environ if "PROXY" in n.upper()]:
        monkeypatch.delenv(name)
    monkeypatch.delenv("OPENAI_API_BASE", raising=False)
    monkeypatch.setenv("OPENAI_BASE_URL", where + "/v1")
    monkeypatch.setenv("ANTHROPIC_BASE_URL", where + "/")
    monkeypatch.setenv("GOOGLE_GEMINI_BASE_URL", where)
    yield calls
    server.shutdown()
    server.server_close()


def rehearse(
    tmp_path: Path, capfd: pytest.CaptureFixture[str], *options: str, asks: list[str], ends: int = 0
) -> tuple[int, list[str], str]:
    """The exit code, what the program printed, and what depquiet said."""
    program = tmp_path / "program.py"
    program.write_text(PROGRAM, encoding="utf-8")
    code = main(["rehearse", *options, "--", sys.executable, str(program), str(ends), *asks])
    out, err = capfd.readouterr()
    return code, out.splitlines(), err


def test_a_model_answers_until_the_day_before(
    tmp_path: Path, capfd: pytest.CaptureFixture[str], api: list[tuple[str, str, str]]
) -> None:
    asks = ["openai=gpt-4.1-mini", "openai=gpt-6-luna"]
    code, out, said = rehearse(tmp_path, capfd, "--day", "2027-01-13", asks=asks)
    assert (code, out) == (0, ["gpt-4.1-mini hello", "gpt-6-luna hello"])
    assert "as if it were 13 January 2027" in said
    assert "gpt-4.1-mini: 1 call, went on to its API" in said


def test_on_its_day_it_is_gone_and_the_others_go_on(
    tmp_path: Path, capfd: pytest.CaptureFixture[str], api: list[tuple[str, str, str]]
) -> None:
    asks = ["openai=gpt-4.1-mini", "openai=gpt-6-luna", "openai=gpt-4.1-mini"]
    code, out, said = rehearse(tmp_path, capfd, "--day", "2027-01-14", asks=asks, ends=3)
    assert out[0].split() == ["gpt-4.1-mini", "404", "model_not_found"]
    assert out[1] == "gpt-6-luna hello"
    assert code == 3  # what the program ended with
    # The calls to the one that is gone never leave, and the others arrive as they were.
    assert api == [("/v1/chat/completions", "gpt-6-luna", "k")]
    assert said.count("gpt-4.1-mini is gone, its calls get a 404") == 1
    lines = said.splitlines()
    assert lines[-2].endswith("gpt-4.1-mini: 2 calls, 404, off since 14 January 2027")
    assert lines[-1].endswith("gpt-6-luna: 1 call, went on to its API")


def test_each_api_says_it_in_its_own_way(
    tmp_path: Path, capfd: pytest.CaptureFixture[str], api: list[tuple[str, str, str]]
) -> None:
    asks = [
        *("anthropic=claude-opus-4-5", "google=gemini-2.0-flash"),
        *("anthropic=claude-opus-5-6", "google=gemini-3.8-flash"),
    ]
    _, out, _ = rehearse(tmp_path, capfd, "--day", "2027-01-22", asks=asks)
    assert [line.split() for line in out] == [
        ["claude-opus-4-5", "404", "not_found_error"],
        ["gemini-2.0-flash", "404", "404", "NOT_FOUND"],
        ["claude-opus-5-6", "hello"],
        ["gemini-3.8-flash", "hello"],
    ]
    assert [path for path, _, _ in api] == [
        "/v1/messages",
        "/v1beta/models/gemini-3.8-flash:generateContent",
    ]


def test_what_the_api_says_goes_back_as_it_is(
    tmp_path: Path, capfd: pytest.CaptureFixture[str], api: list[tuple[str, str, str]]
) -> None:
    _, out, _ = rehearse(tmp_path, capfd, asks=["openai=busy", "openai=moved"])
    assert [line.split() for line in out] == [
        ["busy", "429", "slow_down"],
        ["moved", "307", "slow_down"],
    ]
    # Nobody took the key to the other address.
    assert [path for path, _, _ in api] == ["/v1/chat/completions"] * 2


def test_one_more_model_can_be_switched_off(
    tmp_path: Path, capfd: pytest.CaptureFixture[str], api: list[tuple[str, str, str]]
) -> None:
    _, out, said = rehearse(tmp_path, capfd, "--gone", "my-model", asks=["openai=my-model"])
    assert out[0].split() == ["my-model", "404", "model_not_found"]
    assert "my-model: 1 call, 404, switched off by hand" in said


def test_it_says_when_it_saw_nothing(tmp_path: Path, capfd: pytest.CaptureFixture[str]) -> None:
    code, _, said = rehearse(tmp_path, capfd, "--day", "2027-01-14", asks=[])
    assert code == 0
    assert "no call to a model came this way, so this says nothing about the program" in said


@pytest.mark.parametrize(
    ("argv", "said"),
    [
        ([], "which program?"),
        (["--day", "soon", "--", sys.executable], "soon is not a day like 2027-01-14"),
        (["--", "no-such-program-here"], "no-such-program-here was not found"),
    ],
)
def test_what_it_cannot_run(argv: list[str], said: str, capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as stop:
        main(["rehearse", *argv])
    assert stop.value.code == 2
    assert said in capsys.readouterr().err


def test_the_model_in_the_address() -> None:
    models = "/google/v1beta/models"
    assert (
        rehearsal.asked_for(f"{models}/gemini-x:streamGenerateContent?alt=sse", b"{}") == "gemini-x"
    )
    assert rehearsal.asked_for("/openai/v1/models/gpt-4o-mini", b"") == "gpt-4o-mini"
    assert rehearsal.asked_for("/openai/v1/models", b"") is None


def test_the_model_of_a_form_with_a_file() -> None:
    form = (
        b'--x\r\nContent-Disposition: form-data; name="file"; filename="a.wav"\r\n\r\n\0\1\r\n'
        b'--x\r\nContent-Disposition: form-data; name="model"\r\n\r\nwhisper-1\r\n--x--\r\n'
    )
    assert rehearsal.asked_for("/openai/v1/audio/transcriptions", form) == "whisper-1"
    assert rehearsal.asked_for("/openai/v1/files", b"\0\1\2") is None
    assert rehearsal.asked_for("/openai/v1/x", b'{"model": 3}') is None


def test_under_uvx_python_is_the_one_of_the_program() -> None:
    own = sysconfig.get_path("scripts")
    path = os.pathsep.join((own, "theirs", "others"))
    without = os.pathsep.join(("theirs", "others"))
    uvx = {"PATH": path, "UV": "uv", "VIRTUAL_ENV": "their-environment"}
    assert rehearsal.path_of(uvx) == without
    assert rehearsal.path_of({"PATH": path, "UV": "uv"}) == without
    # Installed next to the program: with ``uv run``, or in an environment that somebody put there.
    assert rehearsal.path_of({**uvx, "VIRTUAL_ENV": sys.prefix}) == path
    assert rehearsal.path_of({"PATH": path}) == path
    assert rehearsal.path_of({**uvx, "PATH": without}) == without
