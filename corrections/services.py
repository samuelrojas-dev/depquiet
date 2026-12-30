"""Do the makers still say what ``data/services.json`` says about their services?

``depquiet services`` tells which online services shut down, and when. A maker can move that day:
Slack and Microsoft moved theirs more than once. Each service of the table has the page where its
maker announced it, and a few words of that page, with the day when the page has it. This reads
the pages and prints the ones that do not have those words any more, so that somebody reads them.

Usage: python corrections/services.py     (exit code 1 when a page changed or did not answer)
"""

from __future__ import annotations

import html
import json
import re
import sys
import time
import urllib.request
from pathlib import Path

TABLE = Path(__file__).resolve().parent.parent / "src" / "depquiet" / "data" / "services.json"
AGENT = "depquiet (+https://github.com/samuelrojas-dev/depquiet)"


def plain(page: str) -> str:
    """The words of a page, without its tags, in lower case."""
    text = re.sub(r"(?is)<(script|style)\b.*?</\1>", " ", page)
    return re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", text))).lower()


def missing(services: list[dict[str, str]], pages: dict[str, str]) -> list[str]:
    """The services whose page does not have the words of the table."""
    return [
        f"{s['name']} ({s['maker']}): {s['source']} does not say {s['says']!r}"
        for s in services
        if s["source"] in pages and plain(s["says"]) not in plain(pages[s["source"]])
    ]


def read(services: list[dict[str, str]]) -> tuple[dict[str, str], list[str]]:
    """The page of each service, and the ones that did not answer."""
    pages, problems = {}, []
    for source in dict.fromkeys(s["source"] for s in services):
        request = urllib.request.Request(source, headers={"User-Agent": AGENT})
        try:
            with urllib.request.urlopen(request, timeout=60) as answer:
                pages[source] = answer.read().decode("utf-8", "replace")
        except OSError as error:
            problems.append(f"{source} did not answer: {error}")
    return pages, problems


def main() -> int:
    services = json.loads(TABLE.read_text("utf-8"))["services"]
    asked, problems = services, []
    for wait in (0, 20, 60):  # some pages come without their text now and then
        time.sleep(wait)
        pages, problems = read(asked)
        problems += missing(asked, pages)
        asked = [s for s in asked if any(s["source"] in p for p in problems)]
        if not asked:
            break
    for line in problems or [f"The {len(services)} services: their pages say the same."]:
        print(line)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
