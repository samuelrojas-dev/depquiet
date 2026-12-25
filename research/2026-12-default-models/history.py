"""Since which release does each package ask for which AI model?

survey.py reads the newest release of every package, and many projects have an older one. This reads the older ones too,
for the packages that work with AI models: 12 releases of each one, spread over the ones since January 2024, and then the
ones in between until it has the first release of each change. A default that came and went between two of them can be
missed. It downloads the packages and runs nothing from them.

    python history.py                   # the packages of ai_packages.txt, about 25 minutes, to history.csv
    python history.py crewai mem0ai     # some of them, printed
"""

import concurrent.futures
import csv
import json
import pathlib
import sys
import time

from packaging.version import InvalidVersion, Version
from survey import HERE, choices, pick, read

SINCE = "2024-01-01"
SPREAD = 12
MOST = 90  # releases to read of one package
# In these the name is for something else: two count tokens, one is for Google Cloud, and in two it is in an example or in
# a tool for tests.
NOT_ASKED = {"abstract-utilities", "ouroboros-ai", "bigframes", "apache-airflow-providers-common-ai", "datarobot-genai"}
# And here litellm fills in a report, a log or a copy of a message.
NOT_A_CALL = {"model_metrics", "model_metrics_slow_responses", "HeliconeLogger.log_success"}


def asks(found):
    """For each model, the places that ask for it (four at most, and "..." for more) and the file of the first one."""
    out = {}
    for c in found:
        # A name that starts with "_" is for the package itself.
        place = "" if any(part.startswith("_") for part in c.owner.split(".")) else c.owner
        out.setdefault(c.model.name, ([], c.path))[0].append(place)
    for model, (places, path) in out.items():
        # The default of a method says nothing new when its class has it too.
        some = [p for p in dict.fromkeys(places) if p and not ("." in p and p.rsplit(".", 1)[0] in places)]
        out[model] = (tuple(some[:4] + ["..."] * (len(some) > 4)), path)
    return out


def final(name):
    """The releases since 2024, or the newest one if it is older: version, day and file, the oldest version first."""
    out = []
    for version, files in json.loads(read(f"https://pypi.org/pypi/{name}/json"))["releases"].items():
        file = pick([f for f in files if not f["yanked"]])
        try:
            parsed = Version(version)
        except InvalidVersion:
            continue
        if file:
            out.append((parsed, version, file["upload_time"][:10], file))
    out.sort(key=lambda r: r[0])
    normal = [r for r in out if not r[0].is_prerelease] or out
    return [r for r in normal if r[2] >= SINCE] or normal[-1:]


def history(name):
    """The newest release, and the one of each change, with its day and what it asks for from then on."""
    releases = final(name)
    if not releases:
        return "", []
    seen = {}

    def at(i):
        if i not in seen:
            seen[i] = None
            for wait in (0, 3, 15):
                time.sleep(wait)
                try:
                    seen[i] = asks(choices(name, releases[i][1], releases[i][3]))
                except OSError:
                    continue
                except Exception as error:
                    print(f"{name} {releases[i][1]}: {type(error).__name__}", file=sys.stderr)
                break
        return seen[i]

    def same(a, b):
        return at(a) is not None and at(b) is not None and {m: p for m, (p, _) in at(a).items()} == {m: p for m, (p, _) in at(b).items()}

    def between(low, high):
        """Reads the ones between two that differ."""
        if high - low < 2 or len(seen) >= MOST:
            return
        middle = (low + high) // 2
        if not same(low, middle):
            between(low, middle)
        if not same(middle, high):
            between(middle, high)

    last = len(releases) - 1
    some = sorted({round(last * n / (SPREAD - 1)) for n in range(SPREAD)})
    at(some[0])
    for low, high in zip(some, some[1:]):
        if not same(low, high):
            between(low, high)
    out, before = [], None
    for i in sorted(seen):
        if at(i) is not None and (before is None or not same(before, i)):
            out.append((releases[i][1], releases[i][2], at(i)))
            before = i
    return releases[-1][1], out


def rows(name):
    try:
        newest, found = history(name)
    except Exception as error:
        print(f"{name}: {type(error).__name__} {error}", file=sys.stderr)
        return []
    if not any(models for _, _, models in found):
        return []
    nothing = {"": ((), "")}
    return [[name, newest, version, day, model, " ".join(places), path] for version, day, models in found for model, (places, path) in sorted((models or nothing).items())]


def recorded():
    """history.csv without the ones that do not ask: for each package its newest release, and for each change the
    release, its day, and the models with their places and the file of the first one."""
    out = {}
    with open(HERE / "history.csv", encoding="utf-8", newline="") as f:
        for row in csv.DictReader(f):
            if row["package"] in NOT_ASKED:
                continue
            _, changes = out.setdefault(row["package"], (row["newest"], []))
            if not changes or changes[-1][0] != row["since"]:
                changes.append((row["since"], row["day"], {}))
            places = tuple(p for p in row["in"].split() if p not in NOT_A_CALL)
            copied = row["file"].startswith("litellm/") and row["model"] == "claude-3-5-sonnet-20241022"
            if row["model"] and (places or not row["in"]) and not copied:
                changes[-1][2][row["model"]] = places, row["file"]
    return out


def main():
    names = sys.argv[1:] or (HERE / "ai_packages.txt").read_text(encoding="utf-8").split()
    with concurrent.futures.ProcessPoolExecutor(6) as pool:
        found = [row for some in pool.map(rows, names) for row in some]
    head = ["package", "newest", "since", "day", "model", "in", "file"]
    if sys.argv[1:]:
        csv.writer(sys.stdout).writerows([head, *found])
    else:
        with open(pathlib.Path(HERE / "history.csv"), "w", newline="", encoding="utf-8") as f:
            csv.writer(f, lineterminator="\n").writerows([head, *found])
    print(f"{len(names)} packages, {len({r[0] for r in found})} with one in some release", file=sys.stderr)


if __name__ == "__main__":
    main()
