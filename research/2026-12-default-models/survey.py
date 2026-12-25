"""Which of the most downloaded packages of PyPI have as a default an AI model that is off or goes soon?

Takes the 15,000 most downloaded packages (https://github.com/hugovk/top-pypi-packages), reads the Python files of the
newest release of each one with the reader of `depquiet models`, and writes to survey.csv the first place of each
package and model. It downloads the packages and runs nothing from them.

    python survey.py                    # all of them, about 15 minutes
    python survey.py mem0ai vanna       # some of them, printed
"""

import concurrent.futures
import csv
import datetime as dt
import gzip
import io
import json
import pathlib
import shutil
import sys
import tarfile
import tempfile
import urllib.request
import zipfile

from depquiet import aimodels
from depquiet.fixevidence import Dist

HERE = pathlib.Path(__file__).resolve().parent
TOP = "https://raw.githubusercontent.com/hugovk/top-pypi-packages/main/top-pypi-packages.json"
LAST = dt.date(2027, 1, 31)
LARGEST = 80_000_000  # bytes to download; the bigger ones are not read


def read(url):
    request = urllib.request.Request(url, headers={"User-Agent": "depquiet-research (https://github.com/samuelrojas-dev/depquiet)"})
    with urllib.request.urlopen(request, timeout=150) as r:
        return r.read()


def python_files(name, data):
    if name.endswith((".whl", ".zip")):
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            for i in z.infolist():
                if i.filename.endswith(".py"):
                    yield i.filename, z.read(i)
    else:
        with tarfile.open(fileobj=io.BytesIO(gzip.decompress(data) if data[:2] == b"\x1f\x8b" else data)) as t:
            for i in t:
                if i.isfile() and i.name.endswith(".py"):
                    yield i.name.split("/", 1)[-1].removeprefix("src/"), t.extractfile(i).read()


def pick(files):
    """The file of a release to read: a wheel for every system, then one for Linux, then the source; the smallest one of its kind."""
    listed = [f for f in files if f["filename"].endswith((".whl", ".tar.gz", ".zip")) and f["size"] <= LARGEST]
    listed.sort(key=lambda f: (not f["filename"].endswith("none-any.whl"), not f["filename"].endswith(".whl"), "x86_64" not in f["filename"], f["size"]))
    return listed[0] if listed else None


def choices(name, version, file):
    """The places where a release has a model as a default, the ones that a program can use first."""
    folder, kept = pathlib.Path(tempfile.mkdtemp(prefix="survey.")), []
    try:
        for path, text in python_files(file["filename"], read(file["url"])):
            if ".." not in path and not path.startswith("/"):
                (folder / path).parent.mkdir(parents=True, exist_ok=True)
                (folder / path).write_bytes(text)
                kept.append(path)
        found = aimodels.Package(Dist(name, version, folder, kept), set()).choices
    finally:
        shutil.rmtree(folder, ignore_errors=True)
    return sorted(found, key=lambda c: (c.kind in ("constant", "other"), c.path, c.line))


def one(name):
    """Whether a package could be read, and a row for each model that it has as a default."""
    data = json.loads(read(f"https://pypi.org/pypi/{name}/json"))
    file, version = pick(data["urls"]), data["info"]["version"]
    if not file:
        return False, []
    rows = {}
    for c in choices(name, version, file):
        if c.model.day <= LAST:
            rows.setdefault(c.model.name, [name, version, c.model.name, c.model.day.isoformat(), c.owner, c.path, c.line])
    return True, list(rows.values())


def main():
    names = sys.argv[1:] or [r["project"] for r in json.loads(read(TOP))["rows"]]
    done, rows = 0, []

    def each(name):
        try:
            return one(name)
        except Exception as error:
            print(f"{name}: {error}", file=sys.stderr)
            return False, []

    with concurrent.futures.ThreadPoolExecutor(16) as pool:
        for was_read, found in pool.map(each, names):
            done += was_read
            rows += found
    head = ["package", "version", "model", "last_day", "in", "file", "line"]
    if sys.argv[1:]:
        csv.writer(sys.stdout).writerows([head, *rows])
    else:
        with open(HERE / "survey.csv", "w", newline="", encoding="utf-8") as f:
            csv.writer(f, lineterminator="\n").writerows([head, *rows])
    print(f"{done} packages read, {len({r[0] for r in rows})} with one", file=sys.stderr)


if __name__ == "__main__":
    main()
