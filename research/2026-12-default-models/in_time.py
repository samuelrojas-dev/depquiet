"""When a model is switched off, had the packages that chose it changed in time?

For each day on which a model went, from history.csv: the packages whose newest release had it as a default at some
moment of the year before, and how many of their newest releases still had it on that day.

    python in_time.py
"""

import collections
import datetime as dt

from depquiet import aimodels
from history import recorded

TODAY = dt.date(2026, 12, 25)
YEAR = dt.timedelta(365)


def main():
    gone = collections.defaultdict(set)
    for name, model in aimodels.known().items():
        if model.day <= TODAY:
            gone[model.day].add(name)
    packages, total = {}, collections.Counter()
    for name, (_, changes) in recorded().items():
        packages[name] = [(dt.date.fromisoformat(day), set(asks)) for _, day, asks in changes]
    for day, models in sorted(gone.items()):
        still, changed, which = [], [], collections.Counter()
        for name, package in packages.items():
            out = [(since, asks) for since, asks in package if since <= day]
            ends = [since for since, _ in out[1:]] + [day]
            had = set().union(*[asks for (_, asks), end in zip(out, ends) if end >= day - YEAR]) & models if out else set()
            if had:
                which.update(had)
                (still if had & out[-1][1] else changed).append(name)
        if still or changed:
            total.update(still=len(still), all=len(still) + len(changed))
            print(f"| {day} | {', '.join(f'`{m}`' for m, _ in which.most_common(3))} | {len(still)} of {len(still) + len(changed)} |")
    print(f"{total['still']} of {total['all']}, {total['still'] / total['all']:.0%}")


if __name__ == "__main__":
    main()
