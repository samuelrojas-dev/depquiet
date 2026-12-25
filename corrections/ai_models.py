"""Are the days in ``data/ai_models.json`` still the ones that the makers publish?

``depquiet models`` tells which AI models go away, and when. OpenAI and Anthropic write those days
in their own Python packages, in a form that a program can read: OpenAI in the documentation of its
calls (``"gpt-4o": Announced shutdown date: 2027-01-14``), Anthropic in a list of the models that
are about to go. This downloads the newest release of both, runs nothing from them, and prints what
the table lacks or has with another day. Google publishes its days only on a web page
(https://ai.google.dev/gemini-api/docs/deprecations), so those are checked by hand.

Usage: python corrections/ai_models.py     (exit code 1 when the table is behind)
"""

from __future__ import annotations

import ast
import io
import json
import re
import sys
import urllib.request
import zipfile
from datetime import datetime
from pathlib import Path

TABLE = Path(__file__).resolve().parent.parent / "src" / "depquiet" / "data" / "ai_models.json"
ANNOUNCED = re.compile(
    r'((?:"[\w.\-]+",? )*"[\w.\-]+"): Announced shutdown date: (\d{4}-\d{2}-\d{2})'
)


def openai_days(text: str) -> dict[str, str]:
    """The models of one of OpenAI's files, with the day each one goes."""
    joined = re.sub(r"\s+", " ", text)
    return {
        name: day
        for names, day in ANNOUNCED.findall(joined)
        for name in re.findall(r'"([\w.\-]+)"', names)
    }


def anthropic_days(text: str) -> dict[str, str]:
    """``DEPRECATED_MODELS = {"claude-opus-4-5": "January 22nd, 2027"}``."""
    listed = re.search(r"DEPRECATED_MODELS[^=]*=\s*(\{.*?\})", text, re.DOTALL)
    out = {}
    for name, words in (ast.literal_eval(listed[1]) if listed else {}).items():
        plain = re.sub(r"(\d)(?:st|nd|rd|th)\b", r"\1", words)
        out[name] = datetime.strptime(plain, "%B %d, %Y").date().isoformat()
    return out


def behind(table: dict[str, str], published: dict[str, str]) -> list[str]:
    """What the table lacks, or has with another day."""
    return [
        f"{name}: {day}, and the table says {table.get(name, 'nothing')}"
        for name, day in sorted(published.items(), key=lambda x: (x[1], x[0]))
        if table.get(name) != day
    ]


def newest(package: str) -> tuple[str, dict[str, str]]:
    """The version of the newest release on PyPI, and its Python files."""
    with urllib.request.urlopen(f"https://pypi.org/pypi/{package}/json", timeout=60) as r:
        data = json.load(r)
    url = next(f["url"] for f in data["urls"] if f["packagetype"] == "bdist_wheel")
    with urllib.request.urlopen(url, timeout=120) as r:
        wheel = zipfile.ZipFile(io.BytesIO(r.read()))
    names = [n for n in wheel.namelist() if n.endswith(".py")]
    return data["info"]["version"], {n: wheel.read(n).decode("utf-8", "replace") for n in names}


def main() -> int:
    makers = json.loads(TABLE.read_text("utf-8"))["makers"]
    late = False
    for maker, package, read in (
        ("OpenAI", "openai", openai_days),
        ("Anthropic", "anthropic", anthropic_days),
    ):
        table = {name: g["day"] for g in makers[maker]["off"] for name in g["models"]}
        version, files = newest(package)
        published: dict[str, str] = {}
        for text in files.values():
            published |= read(text)
        print(f"{package} {version} names {len(published)} models with a last day.")
        if not published:
            print("  None could be read: has the text changed?")
        rows = behind(table, published)
        for row in rows:
            print(f"  {row}")
        late = late or bool(rows) or not published
    print("The table is behind." if late else "The table is current.")
    return 1 if late else 0


if __name__ == "__main__":
    sys.exit(main())
