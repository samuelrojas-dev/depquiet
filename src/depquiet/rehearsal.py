"""``depquiet rehearse``: run a program as if it were another day, for the AI models it asks for.

    depquiet rehearse --day 2027-01-14 -- python my_app.py
    depquiet rehearse --gone gpt-6-luna -- npm start

A model that is switched off by that day answers what its API answers for a model that is gone,
HTTP 404, and the program shows what it does then: it stops, it uses another one, or it goes on as
if nothing had happened. That matters most for a guard, the second model that says whether a text
is an attack: some of them let everything through when their model does not answer.

It starts a small server on this computer and tells the program to use it in place of the APIs of
OpenAI, Anthropic and Google, with the variables that their libraries read (``OPENAI_BASE_URL``,
``ANTHROPIC_BASE_URL``, ``GOOGLE_GEMINI_BASE_URL``). A call to a model that is still there goes on
to the real API, with the same key and at the same cost, or to the address that those variables
had. It writes nothing down but the names of the models and how many calls each one got.

A program with the address of the API in its own code does not come this way, and neither do the
realtime APIs (WebSocket). For a model that is not in the list at the end, nothing was rehearsed.
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import shutil
import subprocess
import sys
import sysconfig
import threading
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import date
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from depquiet import aimodels


@dataclass(frozen=True)
class Api:
    variables: tuple[str, ...]  # what the libraries of its maker read
    end: str  # the end of the address in those variables
    address: str


APIS = {
    "openai": Api(("OPENAI_BASE_URL", "OPENAI_API_BASE"), "/v1", "https://api.openai.com/v1"),
    "anthropic": Api(("ANTHROPIC_BASE_URL",), "", "https://api.anthropic.com"),
    "google": Api(("GOOGLE_GEMINI_BASE_URL",), "", "https://generativelanguage.googleapis.com"),
}
# What belongs to one connection and not to the message.
_HOP = {
    *("host", "connection", "keep-alive", "transfer-encoding", "te", "trailer", "upgrade"),
    *("proxy-authorization", "proxy-connection"),
}
_JSON = [("Content-Type", "application/json")]


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """The program gets the redirection: following it here would take its key to another address."""

    def redirect_request(self, *args: Any) -> None:
        return None


_api = urllib.request.build_opener(_NoRedirect)


@dataclass
class Rehearsal:
    """What the server knows, and what it saw."""

    day: date
    gone: frozenset[str] = frozenset()  # models switched off by hand
    addresses: dict[str, str] = field(default_factory=dict)  # where the other calls go
    calls: dict[str, int] = field(default_factory=dict)
    lock: threading.Lock = field(default_factory=threading.Lock)

    def off(self, model: str | None) -> bool:
        if model is None:
            return False
        known = aimodels.known().get(model)
        return model in self.gone or (known is not None and known.day <= self.day)

    def count(self, model: str) -> bool:
        """Count a call; whether it is the first one to this model."""
        with self.lock:
            self.calls[model] = self.calls.get(model, 0) + 1
            return self.calls[model] == 1


def not_found(api: str, model: str) -> dict[str, Any]:
    """What each API answers for a model that is gone."""
    if api == "anthropic":
        return {"type": "error", "error": {"type": "not_found_error", "message": f"model: {model}"}}
    if api == "google":
        said = f"models/{model} is not found for API version v1beta, or is not supported for "
        said += "generateContent."
        return {"error": {"code": 404, "message": said, "status": "NOT_FOUND"}}
    said = f"The model `{model}` has been deprecated, learn more here: "
    said += "https://platform.openai.com/docs/deprecations"
    kind = {"type": "invalid_request_error", "param": None, "code": "model_not_found"}
    return {"error": {"message": said, **kind}}


def asked_for(path: str, body: bytes) -> str | None:
    """The model that a call asks for."""
    # Google puts it in the address, and so does a program that looks whether a model is there.
    in_path = re.search(r"/models/([^/:?]+)(?::\w+)?(?:\?|$)", path)
    if in_path:
        return urllib.parse.unquote(in_path[1])
    try:
        given = json.loads(body)
    except ValueError:  # a form with a file, such as an audio to write down
        form = re.search(rb'name="model"\r\n(?:[^\r\n]+\r\n)*\r\n([^\r\n]+)', body)
        return form[1].decode("utf-8", "replace") if form else None
    name = given.get("model") if isinstance(given, dict) else None
    return name if isinstance(name, str) else None


def _handler(rehearsal: Rehearsal) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:
            pass

        def body(self) -> bytes:
            if self.headers.get("Transfer-Encoding", "").lower() != "chunked":
                return self.rfile.read(int(self.headers.get("Content-Length") or 0))
            parts = []
            while size := int(self.rfile.readline().split(b";")[0].strip() or b"0", 16):
                parts.append(self.rfile.read(size))
                self.rfile.readline()
            while self.rfile.readline().strip():
                pass
            return b"".join(parts)

        def handle_call(self) -> None:
            body = self.body()
            name, _, rest = self.path[1:].partition("/")
            if name not in APIS:
                return self.answer(404, [], [])
            model = asked_for(self.path, body)
            off = rehearsal.off(model)
            if model is not None and rehearsal.count(model) and off:
                say(f"{model} is gone, its calls get a 404")
            if model is not None and off:
                return self.answer(404, _JSON, [json.dumps(not_found(name, model)).encode()])
            end = APIS[name].end.strip("/")
            address = rehearsal.addresses[name]
            url = f"{address}/{rest[len(end) :].lstrip('/') if end else rest}"
            headers = {k: v for k, v in self.headers.items() if k.lower() not in _HOP}
            data = body if self.command not in ("GET", "HEAD") else None
            request = urllib.request.Request(url, data, headers, method=self.command)
            try:
                reply = _api.open(request, timeout=900)
            except urllib.error.HTTPError as e:
                reply = e
            except OSError as e:
                said = {"error": {"message": f"depquiet rehearse could not reach {address}: {e}"}}
                return self.answer(502, _JSON, [json.dumps(said).encode()])
            with reply:
                self.answer(
                    reply.status, reply.headers.items(), iter(lambda: reply.read1(65536), b"")
                )

        do_GET = do_HEAD = do_POST = do_PUT = do_PATCH = do_DELETE = handle_call

        def answer(
            self, status: int, headers: Iterable[tuple[str, str]], parts: Iterable[bytes]
        ) -> None:
            self.send_response_only(status)
            for key, value in headers:
                if key.lower() not in _HOP and key.lower() != "content-length":
                    self.send_header(key, value)
            # So that an answer that comes little by little goes on the same way.
            self.send_header("Connection", "close")
            self.end_headers()
            with contextlib.suppress(ConnectionError):
                for part in parts:
                    self.wfile.write(part)
            self.close_connection = True

    return Handler


def say(text: str) -> None:
    print(f"depquiet rehearse: {text}", file=sys.stderr, flush=True)


def _real(folder: str) -> str:
    return os.path.normcase(os.path.realpath(folder))


def path_of(env: Mapping[str, str]) -> str:
    """The PATH that the program would have on its own.

    ``uvx`` puts the environment of depquiet first, and ``python`` would be one that has none of the
    program's packages.
    """
    path = env.get("PATH", "")
    first, _, rest = path.partition(os.pathsep)
    by_uvx = "UV" in env and env.get("VIRTUAL_ENV") != sys.prefix
    return rest if by_uvx and _real(first) == _real(sysconfig.get_path("scripts")) else path


def run(command: Sequence[str], day: date, gone: Iterable[str] = ()) -> tuple[int, Rehearsal]:
    """Run a program with those models off. Its exit code, and what it asked for."""
    env = dict(os.environ)
    env["PATH"] = path_of(env)
    program = shutil.which(command[0], path=env["PATH"])
    if program is None:
        raise FileNotFoundError(command[0])
    rehearsal = Rehearsal(day, frozenset(gone))
    server = ThreadingHTTPServer(("127.0.0.1", 0), _handler(rehearsal))
    for name, api in APIS.items():
        own = next((env[v] for v in api.variables if env.get(v)), api.address)
        rehearsal.addresses[name] = own.rstrip("/")
        for variable in api.variables:
            env[variable] = f"http://127.0.0.1:{server.server_port}/{name}{api.end}"
    # On Windows both are the same variable.
    for variable in ("NO_PROXY",) if os.name == "nt" else ("NO_PROXY", "no_proxy"):
        env[variable] = ",".join(x for x in (env.get(variable), "127.0.0.1") if x)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        child = subprocess.Popen([program, *command[1:]], env=env)
        while True:
            try:
                code = child.wait()
                break
            except KeyboardInterrupt:  # Ctrl+C is for the program, and it gets it too
                continue
    finally:
        server.shutdown()
        server.server_close()
    return (code if code >= 0 else 128 - code), rehearsal


def lines(rehearsal: Rehearsal) -> Iterable[str]:
    """What the program asked for: first what was gone."""
    if not rehearsal.calls:
        yield "no call to a model came this way, so this says nothing about the program"
    for model, count in sorted(rehearsal.calls.items(), key=lambda x: (not rehearsal.off(x[0]), x)):
        known = aimodels.known().get(model)
        if not rehearsal.off(model):
            said = "went on to its API"
        elif known is not None and known.day <= rehearsal.day:
            said = f"404, off since {known.day.day} {known.day:%B %Y}"
        else:
            said = "404, switched off by hand"
        yield f"  {model}: {count} call{'s' * (count != 1)}, {said}"
