"""Writes the page to a folder: ``python site/build.py --out DIR``

The models come from ``depquiet models``, and the packages from the study in
research/2026-12-default-models. With ``--again`` it reads the newest version of each of those
packages again, so one that is fixed leaves the page. It downloads them and runs nothing from them.
"""

from __future__ import annotations

import argparse
import base64
import concurrent.futures
import csv
import json
import re
import shutil
import sys
import time
from datetime import date
from pathlib import Path
from typing import Any

from depquiet import aimodels

HERE = Path(__file__).resolve().parent
STUDY = HERE.parent / "research" / "2026-12-default-models"
sys.path.insert(0, str(STUDY))
import survey  # noqa: E402

SURVEYED = "2026-12-25"  # the day on which survey.csv was made
CHECKED = json.loads(
    (HERE.parent / "src/depquiet/data/ai_models.json").read_text(encoding="utf-8")
)["checked"]
ADDRESS = "https://samuelrojas-dev.github.io/depquiet/"

# The name is for something else: two count tokens with it, and one is for Google Cloud.
NOT_ASKED = {"abstract-utilities", "bigframes", "ouroboros-ai"}

# What a person writes, where the survey has the class that it inherits from.
CALLS = {
    ("chonkie", "OpenAIGenie"): "OpenAIGenie()",
    ("crewai-tools", "DallETool"): "DallETool()",
    ("google-adk", "AnthropicLlm"): "AnthropicLlm()",
    ("google-adk", "OpenAILlm"): "OpenAILlm()",
    ("google-adk", "OpenAIResponsesLlm"): "OpenAIResponsesLlm()",
    ("langchain-openai", "BaseChatOpenAI"): "ChatOpenAI()",
    ("langchain-openai", "BaseOpenAI"): "OpenAI()",
    ("langsmith", "LLMEvaluator"): "LLMEvaluator()",
    ("livekit-plugins-openai", "LLM"): "openai.LLM()",
    ("livekit-plugins-openai", "TTS"): "openai.TTS()",
    ("llama-index-llms-openai", "OpenAI"): "OpenAI()",
    ("llama-index-llms-openai", "OpenAIResponses"): "OpenAIResponses()",
    ("mem0ai", "LLMRerankerConfig"): "Memory()",
    ("mlflow", "EvaluationModel"): "answer_similarity()",
    ("mlflow", "get_default_model"): "Safety(), Correctness()",
    ("mlflow-skinny", "EvaluationModel"): "answer_similarity()",
    ("mlflow-skinny", "get_default_model"): "Safety(), Correctness()",
    ("neo4j-graphrag", "BaseGeminiLLM"): "GeminiLLM()",
    ("pipecat-ai", "BaseOpenAILLMService"): "OpenAILLMService()",
    ("pipecat-ai", "OpenAITTSService"): "OpenAITTSService()",
    ("smolagents", "LiteLLMModel"): "LiteLLMModel()",
    ("strands-agents-tools", "get_provider_config"): "create_model()",
    ("vanna", "OpenAILlmService"): "OpenAILlmService()",
}


def plain(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def place(package: str, where: str) -> str:
    """The name of a default, or nothing when it is one that only the package uses."""
    called = CALLS.get((package, where))
    if called:
        return called
    last = where.rsplit(".", 1)[-1]
    return "" if last.startswith("_") else where


def module(path: str) -> str:
    """What a program imports to get to a file: ``google/adk/models/x.py`` is ``google.adk``."""
    parts = path.removesuffix(".py").split("/")
    deep = {"google": 2, "livekit": 3, "llama_index": 3}.get(parts[0], 1)
    return ".".join(parts[:deep])


Rows = list[dict[str, str]]


def study() -> Rows:
    with (STUDY / "survey.csv").open(encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f))


def read_again(rows: Rows) -> tuple[Rows, int]:
    """What the newest version of each package says today, and how many could not be read."""
    old: dict[str, Rows] = {}
    for row in rows:
        old.setdefault(row["package"], []).append(row)

    def newest(name: str) -> Rows | None:
        for wait in (0, 5, 20):
            time.sleep(wait)
            try:
                about = json.loads(survey.read(f"https://pypi.org/pypi/{name}/json"))
                if about["info"]["version"] == old[name][0]["version"]:
                    return old[name]
                was_read, found = survey.one(name)
            except Exception as error:
                print(f"{name}: {type(error).__name__}", file=sys.stderr)
                continue
            if was_read:
                return [dict(zip(rows[0], map(str, one), strict=True)) for one in found]
            break
        return None

    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        new = dict(zip(old, pool.map(newest, old), strict=True))
    missed = sum(found is None for found in new.values())
    if missed > len(old) // 10:
        raise SystemExit(f"{missed} of the {len(old)} packages could not be read")
    # One that could not be read stays as it was, with the version that it had.
    return [
        row for name, found in new.items() for row in (old[name] if found is None else found)
    ], missed


def data(again: bool = False) -> dict[str, Any]:
    packages: dict[str, Any] = {}
    modules: dict[str, str] = {}
    models = aimodels.known()
    rows, missed = read_again(study()) if again else (study(), 0)
    for row in rows:
        name = plain(row["package"])
        if name in NOT_ASKED:
            continue
        found = packages.setdefault(name, {"version": row["version"], "asks": []})
        ask = [place(name, row["in"]), row["model"]]
        if ask not in found["asks"]:
            found["asks"].append(ask)
        of = module(row["file"])
        # Two packages can have the same files: the import is of the one with its name.
        if of not in modules or plain(of) == name:
            modules[of] = name
    brings = json.loads((HERE / "brings.json").read_text(encoding="utf-8"))
    return {
        "checked": CHECKED,
        "surveyed": SURVEYED,
        "read": date.today().isoformat() if again else SURVEYED,
        "missed": missed,
        "until": survey.LAST.isoformat(),
        "models": {n: [m.day.isoformat(), m.use, m.maker] for n, m in sorted(models.items())},
        "packages": packages,
        "modules": modules,
        "brings": {k: [x for x in v if x in packages] for k, v in brings.items()},
    }


def calendar(today: date) -> str:
    """The days to come, for a calendar that somebody subscribes to."""
    days: dict[tuple[date, str], list[str]] = {}
    for name, model in aimodels.known().items():
        if model.day >= today:
            days.setdefault((model.day, model.maker), []).append(name)
    lines = [
        "BEGIN:VCALENDAR",
        "VERSION:2.0",
        "PRODID:-//depquiet//AI models//EN",
        "X-WR-CALNAME:AI models switched off",
    ]
    for (day, maker), names in sorted(days.items()):
        text = f"{maker} switches off {', '.join(sorted(names))}"
        lines += [
            "BEGIN:VEVENT",
            f"UID:{day:%Y%m%d}-{maker.lower()}@depquiet",
            f"DTSTAMP:{CHECKED.replace('-', '')}T000000Z",
            f"DTSTART;VALUE=DATE:{day:%Y%m%d}",
            "SUMMARY:" + text.replace(",", "\\,"),
            f"URL:{ADDRESS}",
            "END:VEVENT",
        ]
    lines.append("END:VCALENDAR")
    folded = []
    for line in lines:  # a line of a calendar has 75 characters at most
        while len(line) > 74:
            folded.append(line[:74])
            line = " " + line[74:]
        folded.append(line)
    return "\r\n".join(folded) + "\r\n"


def fonts() -> str:
    """The letters, inside the page: it asks nobody for them."""
    out = "/* Archivo and Doto have the SIL Open Font License 1.1, https://openfontlicense.org */\n"
    for family, file, more in (
        ("Archivo", "archivo.woff2", "font-weight: 400 900; font-stretch: 62% 100%"),
        ("Doto", "doto.woff2", "font-weight: 900"),
    ):
        code = base64.b64encode((HERE / "fonts" / file).read_bytes()).decode()
        source = f'url(data:font/woff2;base64,{code}) format("woff2")'
        out += (
            f"@font-face {{ font-family: {family}; src: {source}; {more}; font-display: swap; }}\n"
        )
    return out


def page(content: dict[str, Any]) -> str:
    text = (HERE / "page.html").read_text(encoding="utf-8")
    small = json.dumps(content, separators=(",", ":")).replace("<", "\\u003c")
    for mark, value in (
        (
            "<!--HEAD-->",
            (HERE / "head.html").read_text(encoding="utf-8").replace("ADDRESS", ADDRESS),
        ),
        ("/*FONTS*/", fonts()),
        ("/*DATA*/", small),
        ("/*SCRIPT*/", (HERE / "page.js").read_text(encoding="utf-8")),
    ):
        assert text.count(mark) == 1, mark
        text = text.replace(mark, value)
    return text


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=HERE / "dist")
    parser.add_argument(
        "--again", action="store_true", help="read the newest version of each package again"
    )
    args = parser.parse_args()
    content = data(args.again)
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "index.html").write_text(page(content), encoding="utf-8")
    (args.out / "ai-models.ics").write_text(calendar(date.today()), encoding="utf-8", newline="")
    (args.out / "data.json").write_text(json.dumps(content, indent=1), encoding="utf-8")
    shutil.copy(HERE / "card.png", args.out / "card.png")
    print(f"{len(content['packages'])} packages and {len(content['models'])} models in {args.out}")


if __name__ == "__main__":
    main()
