"""How much can GitHub be asked before it says to wait? Prints numbers only."""

from __future__ import annotations

import http.client
import json
import os
import re
import sys
import threading
import time
import urllib.request
from collections import Counter
from concurrent.futures import ThreadPoolExecutor

LIST = "https://raw.githubusercontent.com/vinta/awesome-python/master/README.md"


def names() -> list[tuple[str, str]]:
    text = urllib.request.urlopen(LIST, timeout=60).read().decode()
    one: dict[str, tuple[str, str]] = {}
    for owner, repo in re.findall(r"https://github\.com/([\w-]+)/([\w.-]+)", text):
        one.setdefault(owner.lower(), (owner, repo.removesuffix(".git")))
    return list(one.values())


def http_run(kind: str, at_once: int) -> None:
    all_ = names()
    print(f"{kind}: {len(all_)} accounts, {at_once} at once")
    start, seen, stop, lock = time.time(), Counter(), threading.Event(), threading.Lock()
    same: Counter[str] = Counter()

    def ask(pair: tuple[str, str]) -> None:
        if stop.is_set():
            return
        owner, repo = pair
        host, path, method, extra = "github.com", f"/{owner}", "HEAD", {}
        if kind == "git":
            path, method = f"/{owner}/{repo}/info/refs?service=git-upload-pack", "GET"
            extra = {"Git-Protocol": "version=2"}
        elif kind == "codeload":
            host, path = "codeload.github.com", f"/{owner}/{repo}/legacy.tar.gz/HEAD"
        way = http.client.HTTPSConnection(host, timeout=30)
        try:
            way.request(method, path, headers={"User-Agent": "depquiet", **extra})
            answer = way.getresponse()
            data = answer.read() if method == "GET" else b""
        except OSError as e:
            with lock:
                seen[type(e).__name__] += 1
            return
        finally:
            way.close()
        with lock:
            seen[answer.status] += 1
            if kind == "codeload" and answer.status == 200:
                said = answer.headers.get("Content-Disposition") or ""
                same["same" if f"={owner}-{repo}-".lower() in said.lower() else "other"] += 1
            if kind == "git" and answer.status == 200:
                same["bytes"] += len(data)
            if answer.status == 429 and not stop.is_set():
                stop.set()
                print("429 after", sum(seen.values()), "questions and", round(time.time() - start, 1),
                      "s; Retry-After:", answer.headers.get("Retry-After"),
                      {k: v for k, v in answer.headers.items() if "ratelimit" in k.lower()})

    with ThreadPoolExecutor(at_once) as pool:
        list(pool.map(ask, all_))
    print(dict(seen), dict(same), round(time.time() - start, 1), "s")


def graphql(query: str) -> dict:
    request = urllib.request.Request(
        "https://api.github.com/graphql",
        json.dumps({"query": query}).encode(),
        {"Authorization": f"bearer {os.environ['GITHUB_TOKEN']}", "User-Agent": "depquiet"},
    )
    try:
        with urllib.request.urlopen(request, timeout=60) as answer:
            return json.load(answer)
    except urllib.error.HTTPError as e:
        return {"status": e.code, "body": e.read()[:300].decode("utf-8", "replace")}


def graphql_run() -> None:
    q = json.dumps
    print(json.dumps(graphql(
        "{a:repositoryOwner(login:\"psf\"){__typename login} "
        "b:repositoryOwner(login:\"PSF\"){login} "
        "c:repositoryOwner(login:\"depquiet-test-nobody-has-this-name\"){login} "
        "d:repositoryOwner(login:\"zeit\"){login} "
        "e:repository(owner:\"ambv\",name:\"black\"){nameWithOwner databaseId} "
        "f:repository(owner:\"zeit\",name:\"next.js\"){nameWithOwner} "
        "g:repository(owner:\"psf\",name:\"not-a-repository\"){nameWithOwner} "
        "h:repository(owner:\"depquiet-test-nobody-has-this-name\",name:\"tool\"){nameWithOwner} "
        "rateLimit{limit cost remaining}}"
    ))[:1800])
    print(json.dumps(graphql("{a:repositoryOwner(login:\"-bad-\"){login} b:repositoryOwner(login:\"a--b\"){login} rateLimit{cost}}"))[:600])
    all_, start = names(), time.time()
    for size in (100, 250, 500):
        t = time.time()
        body = " ".join(f"r{i}:repositoryOwner(login:{q(o)}){{login}}" for i, (o, _) in enumerate(all_[:size]))
        got = graphql("{" + body + " rateLimit{cost remaining}}")
        data = got.get("data") or {}
        print(size, "asked:", len([k for k in data if k.startswith("r") and k[1:].isdigit()]), "answers,",
              sum(1 for k, v in data.items() if k[1:].isdigit() and v is None), "null, errors:",
              len(got.get("errors") or []), data.get("rateLimit"), {k: v for k, v in got.items() if k not in ("data", "errors")},
              round(time.time() - t, 1), "s")
    print("all", round(time.time() - start, 1), "s")


if __name__ == "__main__":
    graphql_run() if sys.argv[1] == "graphql" else http_run(sys.argv[1], int(sys.argv[2]))
