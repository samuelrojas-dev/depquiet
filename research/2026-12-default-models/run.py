"""Which AI model does a package ask for when nobody chooses one?

For each package in CASES: installs it in a new environment, runs a few lines that choose no model against a stand-in
for the APIs of OpenAI, Anthropic and Google on this computer, and writes down the model that arrives. No call leaves
for an AI provider. Then it asks `depquiet models` about the same few lines, which only reads them, and writes down
what it says. The result goes to results.csv.

    python run.py              # all of them, about 25 minutes, with uv and depquiet installed
    python run.py mem0ai       # some of them, without writing results.csv
"""

import base64
import csv
import datetime as dt
import json
import os
import pathlib
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from depquiet import aimodels

HERE = pathlib.Path(__file__).resolve().parent
TODAY = dt.date(2026, 12, 25)
CASES = [  # the package, what the program calls without a model, the program, what to install
    ("langchain-openai 1.8.11", "ChatOpenAI()", "langchain_openai", "langchain-openai==1.8.11"),
    ("llama-index 0.14.26", "index.as_query_engine().query()", "llama_index", "llama-index==0.14.26"),
    ("llama-index-llms-openai 0.9.1", "OpenAI()", "llama_index_openai", "llama-index-llms-openai==0.9.1"),
    ("mem0ai 2.2.1", "Memory()", "mem0", "mem0ai==2.2.1"),
    ("mlflow 3.19.0", "answer_similarity(), Safety(), Correctness()", "mlflow", "mlflow==3.19.0 openai litellm"),
    ("google-adk 2.17.1", "AnthropicLlm(), OpenAILlm(), OpenAIResponsesLlm()", "google_adk", "google-adk==2.17.1 anthropic openai"),
    ("strands-agents-tools 0.9.0", "create_model()", "strands_tools", "strands-agents-tools==0.9.0 strands-agents[anthropic,openai]"),
    ("smolagents 1.26.2", "LiteLLMModel()", "smolagents", "smolagents[openai,litellm]==1.26.2"),
    ("aider-chat 0.86.2", "aider, with only an Anthropic key", "aider", "aider-chat==0.86.2"),
    ("vanna 2.0.2", "OpenAILlmService()", "vanna", "vanna[openai,anthropic]==2.0.2"),
    ("neo4j-graphrag 1.24.0", "GeminiLLM()", "neo4j_graphrag", "neo4j-graphrag[google-genai]==1.24.0"),
    ("prompty 2.1.2", "a prompt that names no model", "prompty", "prompty[openai,anthropic,azure,jinja2]==2.1.2"),
    ("meilisearch 0.43.2", "client.create_chat_completion()", "meilisearch", "meilisearch==0.43.2"),
    ("django-rosetta 0.10.4", "translate_by_openai()", "django_rosetta", "django-rosetta==0.10.4 openai django"),
    ("deep-translator 1.11.4", "ChatGptTranslator()", "deep_translator", "deep-translator[ai]==1.11.4 openai"),
    ("crewai-tools 1.15.54", "DallETool()", "crewai_tools", "crewai-tools==1.15.54 openai"),
    ("livekit-plugins-openai 1.9.7", "openai.LLM()", "livekit", "livekit-agents livekit-plugins-openai==1.9.7"),
    ("pipecat-ai 1.19.0", "OpenAILLMService()", "pipecat", "pipecat-ai[openai]==1.19.0"),
    ("langsmith 0.18.3", "LLMEvaluator()", "langsmith", "langsmith==0.18.3 langchain langchain-openai"),
    ("chonkie 1.7.0", "OpenAIGenie()", "chonkie", "chonkie[openai]==1.7.0"),
    ("graphifyy 0.9.133", "graphify extract --backend openai", "graphify", "graphifyy==0.9.133 openai"),
    ("SpeechRecognition 3.18.1", "recognizer.recognize_openai()", "speech_recognition", "SpeechRecognition[openai]==3.18.1 openai"),
    ("haystack-ai 3.6.0", "OpenAIChatGenerator()", "haystack", "haystack-ai==3.6.0"),
    ("crewai 1.15.54", "Agent()", "crewai", "crewai==1.15.54"),
    ("openai-agents 0.30.0", "Agent()", "openai_agents", "openai-agents==0.30.0"),
    ("agno 3.3.6", "Agent()", "agno", "agno==3.3.6 openai"),
    ("deepeval 4.3.7", "AnswerRelevancyMetric()", "deepeval", "deepeval==4.3.7"),
    ("langextract 1.7.3", "extract()", "langextract", "langextract[openai]==1.7.3"),
]
QUIET = "ANONYMIZED_TELEMETRY=false DO_NOT_TRACK=1 OTEL_SDK_DISABLED=true CREWAI_DISABLE_TELEMETRY=true MEM0_TELEMETRY=false"
QUIET += " HAYSTACK_TELEMETRY_ENABLED=False DEEPEVAL_TELEMETRY_OPT_OUT=YES OPENAI_AGENTS_DISABLE_TRACING=1 PYTHONWARNINGS=ignore"


class StandIn(BaseHTTPRequestHandler):
    """Answers "ok" to everything, and 404 for a model that is off today, as the real APIs do."""

    protocol_version = "HTTP/1.1"
    asked: list[str] = []

    def log_message(self, *args):
        pass

    def answer(self, body, code=200):
        data = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def body(self):
        if self.headers.get("Transfer-Encoding") != "chunked":
            return self.rfile.read(int(self.headers.get("Content-Length") or 0))
        raw = b""
        while size := int(self.rfile.readline().strip() or b"0", 16):
            raw += self.rfile.read(size)
            self.rfile.readline()
        self.rfile.readline()
        return raw

    def do_GET(self):
        self.answer({"object": "list", "data": []})

    def do_POST(self):
        raw = self.body()
        try:
            body = json.loads(raw)
        except ValueError:  # a form with a file
            body = {"model": (re.search(rb'name="model"\r\n\r\n([^\r]+)', raw) or [b"", b"?"])[1].decode()}
        google = re.search(r"/models/([^:/]+):", self.path)
        model = google[1] if google else body.get("model", "?")
        if model not in self.asked:
            self.asked.append(model)
        known = aimodels.known().get(model)
        if known and known.day <= TODAY:
            said = f"The model `{model}` does not exist or you do not have access to it."
            self.answer({"type": "error", "error": {"type": "not_found_error", "code": "model_not_found", "message": said}}, 404)
        elif "/embeddings" in self.path:
            size = body.get("dimensions") or 1536
            one = base64.b64encode(struct.pack(f"<{size}f", *[0.01] * size)).decode()
            given = body.get("input")
            count = len(given) if isinstance(given, list) and given and not isinstance(given[0], int) else 1
            each = one if body.get("encoding_format") == "base64" else [0.01] * size
            rows = [{"object": "embedding", "index": i, "embedding": each} for i in range(count)]
            self.answer({"object": "list", "model": model, "data": rows, "usage": {"prompt_tokens": 1, "total_tokens": 1}})
        elif google:
            self.answer({"candidates": [{"content": {"parts": [{"text": "ok"}], "role": "model"}, "finishReason": "STOP", "index": 0}]})
        elif "/messages" in self.path:
            use = {"input_tokens": 1, "output_tokens": 1}
            text = [{"type": "text", "text": "ok"}]
            self.answer({"id": "m", "type": "message", "role": "assistant", "model": model, "content": text, "stop_reason": "end_turn", "stop_sequence": None, "usage": use})
        elif "/responses" in self.path:
            text = [{"type": "output_text", "text": "ok", "annotations": []}]
            said = [{"type": "message", "id": "m", "status": "completed", "role": "assistant", "content": text}]
            use = {"input_tokens": 1, "input_tokens_details": {"cached_tokens": 0}, "output_tokens": 1, "output_tokens_details": {"reasoning_tokens": 0}, "total_tokens": 2}
            self.answer({"id": "r", "object": "response", "created_at": 1, "status": "completed", "model": model, "output": said, "parallel_tool_calls": True, "tool_choice": "auto", "tools": [], "usage": use})
        elif body.get("stream"):
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Connection", "close")
            self.end_headers()
            for delta, end in (({"role": "assistant", "content": "ok"}, None), ({}, "stop")):
                chunk = {"id": "c", "object": "chat.completion.chunk", "created": 1, "model": model, "choices": [{"index": 0, "delta": delta, "finish_reason": end}]}
                self.wfile.write(f"data: {json.dumps(chunk)}\n\n".encode())
            self.wfile.write(b"data: [DONE]\n\n")
            self.close_connection = True
        else:
            chat = "/chat/" in self.path
            choice = {"index": 0, "finish_reason": "stop", **({"message": {"role": "assistant", "content": "ok"}} if chat else {"text": "ok", "logprobs": None})}
            use = {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2}
            self.answer({"id": "c", "object": "chat.completion" if chat else "text_completion", "created": 1, "model": model, "choices": [choice], "usage": use})


def said(report, model):
    """What ``depquiet models`` says about a model, only reading."""
    if any(c.choice.model.name == model for c in report.calls):
        return "your code leaves it to the package"
    if loaded := [f.loaded for f in report.falls_back if f.choice.model.name == model]:
        return "a package has it as a default" + ("" if any(loaded) else " (--all)")
    return "nothing"


def one(package, call, program, packages, address):
    folder = pathlib.Path(tempfile.mkdtemp(prefix="default."))
    env = {**os.environ, "UV_CACHE_DIR": str(folder / "cache")}
    python = folder / ".venv/bin/python"
    try:
        subprocess.run(["uv", "venv", "-q", "-p", "3.12", str(folder / ".venv")], env=env, check=True)
        subprocess.run(["uv", "pip", "install", "-q", "-p", str(python), *packages.split()], env=env, check=True)
        shutil.rmtree(folder / "cache", ignore_errors=True)
        shutil.copy(HERE / "programs" / f"{program}.py", folder / "app.py")
        run = {"PATH": f"{python.parent}:/usr/bin:/bin", "HOME": str(folder), **dict(x.split("=") for x in QUIET.split())}
        run |= dict.fromkeys(("OPENAI_API_KEY", "ANTHROPIC_API_KEY", "GOOGLE_API_KEY", "GEMINI_API_KEY"), "sk-test")
        run |= dict.fromkeys(("OPENAI_BASE_URL", "OPENAI_API_BASE"), address + "/v1")
        run |= dict.fromkeys(("ANTHROPIC_BASE_URL", "GOOGLE_GEMINI_BASE_URL", "GOOGLE_GENAI_BASE_URL"), address)
        run |= {"NO_PROXY": "127.0.0.1", "no_proxy": "127.0.0.1", "HTTPS_PROXY": "http://127.0.0.1:9"}
        StandIn.asked.clear()
        r = subprocess.run([str(python), "app.py"], cwd=folder, env=run, capture_output=True, text=True, timeout=240)
        if not StandIn.asked:
            print((r.stdout + r.stderr)[-900:])
        report, rows = aimodels.read(folder, today=TODAY), []
        for model in StandIn.asked or ["none"]:
            known = aimodels.known().get(model)
            rows.append([package, call, model, known.day.isoformat() if known else "", said(report, model) if known else ""])
        for c in report.calls:  # what it is sure of, and did not happen
            if c.choice.model.name not in StandIn.asked:
                rows.append([package, c.text, "", "", f"wrong: {c.choice.model.name}"])
        return rows
    finally:
        shutil.rmtree(folder, ignore_errors=True)


def main():
    server = ThreadingHTTPServer(("127.0.0.1", 0), StandIn)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    only, rows = sys.argv[1:], []
    for case in CASES:
        if not only or case[0].split()[0] in only:
            found = one(*case, f"http://127.0.0.1:{server.server_port}")
            rows += found
            for row in found:
                print(" | ".join(row), flush=True)
    if not only:
        with open(HERE / "results.csv", "w", newline="", encoding="utf-8") as f:
            csv.writer(f, lineterminator="\n").writerows([["package", "call", "asks_for", "last_day", "depquiet_models_says"], *rows])


if __name__ == "__main__":
    main()
