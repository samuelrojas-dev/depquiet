"""Writes brings.json: which popular packages bring one that chooses an AI model.

Run it with ``python site/brings.py``. It asks PyPI what each of the 15,000 most downloaded packages
needs, and takes about 10 minutes.
"""

from __future__ import annotations

import concurrent.futures
import json
import re
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

from build import data, plain

TOP = "https://raw.githubusercontent.com/hugovk/top-pypi-packages/main/top-pypi-packages.json"
FOR_ITS_AUTHORS = re.compile(r"dev|test|doc|lint|example|bench|typing")


def read(url: str) -> bytes:
    agent = "depquiet-research (https://github.com/samuelrojas-dev/depquiet)"
    with urllib.request.urlopen(
        urllib.request.Request(url, headers={"User-Agent": agent}), timeout=60
    ) as r:
        return bytes(r.read())


def needs(name: str) -> tuple[str, list[str]]:
    for wait in (1, 3, 9):
        try:
            return name, json.loads(read(f"https://pypi.org/pypi/{name}/json"))["info"].get(
                "requires_dist"
            ) or []
        except urllib.error.HTTPError as error:
            if error.code == 404:
                return name, []
        except OSError:
            pass
        time.sleep(wait)
    raise SystemExit(f"{name} could not be read")


def brings(all_needs: dict[str, list[str]]) -> dict[str, list[str]]:
    packages = {}  # what the newest version of each one asks for
    for name, package in data()["packages"].items():
        if numbers := package["since"][-1][1]:
            packages[name] = {package["asks"][n] for n in numbers}
    out: dict[str, set[str]] = {}
    for name, lines in all_needs.items():
        for line in lines:
            of = re.match(r"\s*([A-Za-z0-9][\w.-]*)", line)
            brought = plain(of[1]) if of else ""
            if brought not in packages or brought == plain(name):
                continue
            if packages[brought] <= packages.get(plain(name), set()):
                continue  # mlflow and mlflow-skinny have the same files
            extra = re.search(r"extra\s*==\s*['\"]([\w.-]+)['\"]", line)
            if extra and FOR_ITS_AUTHORS.search(extra[1]):
                continue
            # llama-index is mostly llama-index-llms-openai. What others bring is for a use of it.
            if not extra and not brought.startswith(plain(name) + "-"):
                continue
            out.setdefault(plain(name) + (f"[{plain(extra[1])}]" if extra else ""), set()).add(
                brought
            )
    return {name: sorted(out[name]) for name in sorted(out)}


def main() -> None:
    if sys.argv[1:]:  # what was asked another time
        found = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    else:
        names = [row["project"] for row in json.loads(read(TOP))["rows"]]
        with concurrent.futures.ThreadPoolExecutor(24) as pool:
            found = dict(pool.map(needs, names))
    text = json.dumps(brings(found), indent=1)
    (Path(__file__).resolve().parent / "brings.json").write_text(text + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
