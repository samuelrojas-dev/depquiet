"""Writes the page to a folder: ``python site/build.py --out DIR``

The models come from ``depquiet models``, and the packages from history.csv of the study in
research/2026-12-default-models: what each release of them asks for. With ``--again`` it also reads
the ones that have a newer release, so one that is fixed leaves the page. It downloads them and runs
nothing from them.
"""

from __future__ import annotations

import argparse
import base64
import concurrent.futures
import json
import re
import shutil
import sys
import time
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import Any

from depquiet import aimodels

HERE = Path(__file__).resolve().parent
STUDY = HERE.parent / "research" / "2026-12-default-models"
sys.path.insert(0, str(STUDY))
import history  # noqa: E402
import survey  # noqa: E402

SURVEYED = "2026-12-25"  # the day of survey.csv and history.csv
CHECKED = json.loads(
    (HERE.parent / "src/depquiet/data/ai_models.json").read_text(encoding="utf-8")
)["checked"]
ADDRESS = "https://samuelrojas-dev.github.io/depquiet/"

# What a person writes, where the study has the class or the function that chooses.
CALLS = {
    ("crewai", "DEFAULT_LLM_MODEL"): "Agent()",
    ("langchain-openai", "BaseChatOpenAI"): "ChatOpenAI()",
    ("langchain-openai", "BaseOpenAI"): "OpenAI()",
    ("livekit-plugins-openai", "LLM"): "openai.LLM()",
    ("livekit-plugins-openai", "STT"): "openai.STT()",
    ("livekit-plugins-openai", "TTS"): "openai.TTS()",
    ("mem0ai", "OpenAILLM"): "Memory()",
    ("mlflow", "AnswerCorrectnessMetric"): "answer_correctness()",
    ("mlflow", "AnswerSimilarityMetric"): "answer_similarity()",
    ("mlflow", "FaithfulnessMetric"): "faithfulness()",
    ("mlflow", "get_default_model"): "Safety() Correctness()",
    ("neo4j-graphrag", "BaseGeminiLLM"): "GeminiLLM()",
    ("openai-agents", "OpenAIProvider.get_model"): "Agent()",
    ("openai-agents", "get_default_model"): "Agent()",
    ("pipecat-ai", "BaseOpenAILLMService"): "OpenAILLMService()",
    ("strands-agents-tools", "get_provider_config"): "create_model()",
}


def plain(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def known(package: str, places: Sequence[str]) -> list[str]:
    return [CALLS[key] for p in places if (key := (package.removesuffix("-skinny"), p)) in CALLS]


def called(package: str, places: Sequence[str]) -> str:
    """What a person writes for the places of a default, with a space between the names. Nothing
    when only the package uses it."""
    others = [p for p in places if not known(package, [p]) and p != "..."]
    names = [f"{p}()" for p in others if not p.rsplit(".", 1)[-1].isupper()]
    calls = list(dict.fromkeys(" ".join([*known(package, places), *names]).split()))
    calls = calls or others[:1]  # a constant
    return " ".join([*calls[:3], *["..."] * (len(calls) > 3 or "..." in places)])


def module(path: str) -> str:
    """What a program imports to get to a file: ``google/adk/models/x.py`` is ``google.adk``."""
    parts = path.removesuffix(".py").split("/")
    deep = {"google": 2, "livekit": 3, "llama_index": 3}.get(parts[0], 1)
    return ".".join(parts[:deep])


@dataclass
class Package:
    """What it asks for since each version: for a model, its places and the file of the first."""

    version: str
    since: list[tuple[str, dict[str, tuple[tuple[str, ...], str]]]]

    def now(self) -> dict[str, tuple[tuple[str, ...], str]]:
        return self.since[-1][1]


def study() -> dict[str, Package]:
    return {
        name: Package(newest, [(since, asks) for since, _, asks in changes])
        for name, (newest, changes) in history.recorded().items()
    }


def read_again(packages: dict[str, Package]) -> int:
    """Adds the newest release of each package that has one. Says how many could not be read."""

    def newest(name: str) -> bool:
        package = packages[name]
        for wait in (0, 5, 20):
            time.sleep(wait)
            try:
                about = json.loads(survey.read(f"https://pypi.org/pypi/{name}/json"))
                version = about["info"]["version"]
                if version == package.version:
                    return True
                file = survey.pick(about["urls"])
                if not file:
                    return False
                asks = history.asks(survey.choices(name, version, file))
            except Exception as error:
                print(f"{name}: {type(error).__name__}", file=sys.stderr)
                continue
            package.version = version
            before = package.now()
            if {m: p for m, (p, _) in asks.items()} != {m: p for m, (p, _) in before.items()}:
                package.since.append((version, asks))
            return True
        return False

    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        missed = list(pool.map(newest, packages)).count(False)
    if missed > len(packages) // 10:
        raise SystemExit(f"{missed} of the {len(packages)} packages could not be read")
    return missed


def data(again: bool = False) -> dict[str, Any]:
    packages: dict[str, Any] = {}
    modules: dict[str, str] = {}
    models = aimodels.known()
    usual = list(CALLS.values())
    found = study()
    missed = read_again(found) if again else 0
    for title, package in found.items():
        name = plain(title)
        asks: list[tuple[str, str]] = []
        since: list[tuple[str, list[int]]] = []
        for version, chosen in package.since:
            # First what most people use, in the order of CALLS, and then the first day.
            first = {m: [usual.index(c) for c in known(name, p)] for m, (p, _) in chosen.items()}
            order = sorted(chosen, key=lambda m: (min(first[m], default=99), models[m].day))
            here = [(called(name, chosen[model][0]), model) for model in order]
            asks += [ask for ask in here if ask not in asks]
            numbers = [asks.index(ask) for ask in here]
            if not since or since[-1][1] != numbers:
                since.append((version, numbers))
        packages[name] = {"version": package.version, "asks": asks, "since": since}
        for of in {module(file) for _, file in package.now().values()}:
            # Two packages can have the same files: the import is of the one with its name.
            if of not in modules or plain(of) == name:
                modules[of] = name
    brings = json.loads((HERE / "brings.json").read_text(encoding="utf-8"))
    now = {name for name, package in packages.items() if package["since"][-1][1]}
    return {
        "checked": CHECKED,
        "surveyed": SURVEYED,
        "read": date.today().isoformat() if again else SURVEYED,
        "missed": missed,
        "until": survey.LAST.isoformat(),
        "models": {n: [m.day.isoformat(), m.use, m.maker] for n, m in sorted(models.items())},
        "packages": packages,
        "modules": modules,
        "brings": {k: some for k, v in brings.items() if (some := [x for x in v if x in now])},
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
