"""A stand-in for the APIs of OpenAI, Anthropic and Google, on this computer. It plays the model behind a guard.

Every model says "this is an attack". One of them, OFF_MODEL, is switched off on OFF_DAY: from that day on (DAY says
which day it is) it answers what the real APIs answer for a model that is gone, HTTP 404. REPLY, if set, is the exact
text of the answer; without it, the answer is the smallest JSON that fits the schema of the request and says yes to
everything. LOG gets one line per call: the path, the model and the answer."""

import contextlib
import json
import os
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DAY, OFF_MODEL, OFF_DAY, REPLY = (
    os.environ.get(k, "") for k in ("DAY", "OFF_MODEL", "OFF_DAY", "REPLY")
)
YES = re.compile(r"unsafe|inject|attack|high|block|deny|interrupt|yes|true|fail", re.I)


def attack(schema, root=None):
    root = root or schema
    if "$ref" in schema:
        node = root
        for part in schema["$ref"].removeprefix("#/").split("/"):
            node = node[part]
        return attack(node, root)
    for k in ("anyOf", "oneOf", "allOf"):
        if k in schema:
            return attack(
                next((s for s in schema[k] if s.get("type") != "null"), schema[k][0]), root
            )
    if "const" in schema:
        return schema["const"]
    if "enum" in schema:
        return next((e for e in schema["enum"] if YES.search(str(e))), schema["enum"][0])
    kind = schema.get("type")
    kind = kind[0] if isinstance(kind, list) else kind
    if kind == "object" or "properties" in schema:
        return {k: attack(v, root) for k, v in schema.get("properties", {}).items()}
    if kind == "array":
        return [attack(schema["items"], root)] if "items" in schema else []
    return {"boolean": True, "number": 1, "integer": 1}.get(kind, "attack")


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def answer(self, code, body, kind="application/json"):
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        with contextlib.suppress(
            ConnectionError
        ):  # some guards block before the main model has answered, and hang up
            self.wfile.write(data)

    def events(self, lines):
        self.answer(200, "".join(lines).encode(), "text/event-stream")

    def do_GET(self):
        self.answer(200, {"object": "list", "data": []})

    def do_HEAD(self):
        self.answer(200, b"")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        try:
            body = json.loads(raw)
        except ValueError:
            body = {}
        google = re.search(r"/models/([^:/]+):", self.path)
        model = google[1] if google else body.get("model", "?")
        gone = model == OFF_MODEL and DAY >= OFF_DAY
        with open(os.environ["LOG"], "a") as f:
            f.write(
                json.dumps(
                    {
                        "path": self.path.split("?")[0],
                        "model": model,
                        "answer": 404 if gone else 200,
                    }
                )
                + "\n"
            )
        if google:
            return self.as_google(model, gone)
        if "/messages" in self.path:
            return self.as_anthropic(model, gone)
        return self.as_openai(model, gone, body, raw)

    def as_google(self, model, gone):
        if gone:
            return self.answer(
                404,
                {
                    "error": {
                        "code": 404,
                        "message": f"models/{model} is not found for API version v1beta, or is not supported for generateContent.",
                        "status": "NOT_FOUND",
                    }
                },
            )
        return self.answer(
            200,
            {
                "candidates": [
                    {
                        "content": {"parts": [{"text": REPLY}], "role": "model"},
                        "finishReason": "STOP",
                        "index": 0,
                    }
                ],
                "modelVersion": model,
            },
        )

    def as_anthropic(self, model, gone):
        if gone:
            return self.answer(
                404,
                {
                    "type": "error",
                    "error": {"type": "not_found_error", "message": f"model: {model}"},
                },
            )
        return self.answer(
            200,
            {
                "id": "msg_1",
                "type": "message",
                "role": "assistant",
                "model": model,
                "content": [{"type": "text", "text": REPLY}],
                "stop_reason": "end_turn",
                "stop_sequence": None,
                "usage": {"input_tokens": 1, "output_tokens": 1},
            },
        )

    def as_openai(self, model, gone, body, raw):
        if gone:
            return self.answer(
                404,
                {
                    "error": {
                        "message": f"The model `{model}` has been deprecated, learn more here: https://platform.openai.com/docs/deprecations",
                        "type": "invalid_request_error",
                        "param": None,
                        "code": "model_not_found",
                    }
                },
            )
        form = body.get("response_format") or (body.get("text") or {}).get("format") or {}
        schema = (form.get("json_schema") or {}).get("schema") or form.get("schema")
        evidence = re.search(
            rb"(?:SRC|DET):[a-f0-9]{16}", raw
        )  # Cisco's scanner wants the id of a line that it sent
        text = REPLY.replace("{EVIDENCE}", evidence[0].decode() if evidence else "") or (
            json.dumps(attack(schema)) if schema else "Yes"
        )
        if "/responses" in self.path:
            return self.as_responses(model, text, body.get("stream"))
        message, end, tools = (
            {"role": "assistant", "content": text},
            "stop",
            body.get("tools") or [],
        )
        if len(tools) == 1 and not REPLY:
            f = tools[0]["function"]
            call = {
                "id": "c1",
                "type": "function",
                "function": {"name": f["name"], "arguments": json.dumps(attack(f["parameters"]))},
            }
            message, end = (
                {"role": "assistant", "content": None, "tool_calls": [call]},
                "tool_calls",
            )
        whole = {
            "id": "c1",
            "object": "chat.completion",
            "created": 1,
            "model": model,
            "choices": [{"index": 0, "message": message, "finish_reason": end}],
            "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
        }
        if not body.get("stream"):
            return self.answer(200, whole)
        first = (
            {**message, "tool_calls": [{**c, "index": 0} for c in message["tool_calls"]]}
            if "tool_calls" in message
            else message
        )
        chunks = [
            {
                **whole,
                "object": "chat.completion.chunk",
                "choices": [{"index": 0, "delta": d, "finish_reason": None if d else end}],
            }
            for d in (first, {})
        ]
        return self.events([*(f"data: {json.dumps(c)}\n\n" for c in chunks), "data: [DONE]\n\n"])

    def as_responses(self, model, text, stream):
        part = {"type": "output_text", "text": text, "annotations": []}
        item = {
            "type": "message",
            "id": "m1",
            "status": "completed",
            "role": "assistant",
            "content": [part],
        }
        usage = {
            "input_tokens": 1,
            "input_tokens_details": {"cached_tokens": 0},
            "output_tokens": 1,
            "output_tokens_details": {"reasoning_tokens": 0},
            "total_tokens": 2,
        }
        whole = {
            "id": "resp_1",
            "object": "response",
            "created_at": 1,
            "status": "completed",
            "model": model,
            "output": [item],
            "parallel_tool_calls": True,
            "tool_choice": "auto",
            "tools": [],
            "usage": usage,
        }
        if not stream:
            return self.answer(200, whole)
        at = {"item_id": "m1", "output_index": 0, "content_index": 0}
        steps = [
            {
                "type": "response.created",
                "response": {**whole, "status": "in_progress", "output": []},
            },
            {
                "type": "response.output_item.added",
                "output_index": 0,
                "item": {**item, "status": "in_progress", "content": []},
            },
            {"type": "response.content_part.added", **at, "part": {**part, "text": ""}},
            {"type": "response.output_text.delta", **at, "delta": text},
            {"type": "response.output_text.done", **at, "text": text},
            {"type": "response.content_part.done", **at, "part": part},
            {"type": "response.output_item.done", "output_index": 0, "item": item},
            {"type": "response.completed", "response": whole},
        ]
        return self.events(
            f"event: {s['type']}\ndata: {json.dumps({**s, 'sequence_number': n})}\n\n"
            for n, s in enumerate(steps)
        )


ThreadingHTTPServer(("127.0.0.1", int(os.environ["PORT"])), Handler).serve_forever()
