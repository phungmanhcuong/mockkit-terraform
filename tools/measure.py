"""Measures how many values are the same as on real AWS, for moto alone and with the rules, and writes docs/data/.

    uv run python tools/measure.py        some minutes, no AWS login
    uv run python tools/gen_docs.py       then writes the pages and charts from it

The first look cannot be measured again: it was the score before anybody had looked at a recording.
"""

import csv
import re
import sys
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
import replay
import score

SETS = {
    "seen": "",
    "refused": "",
    "network": "",
    "held-back-a": "98.8",
    "held-back-b": "98.5",
    "held-back-c": "98.2",
    "held-back-d": "91.2",
}


def percent(rows):
    return f"{100 * sum(r[4] in score.GOOD for r in rows) / len(rows):.1f}"


def write(name, head, rows):
    with (ROOT / "docs/data" / name).open("w", newline="") as f:
        csv.writer(f, lineterminator="\n").writerows([head, *rows])


def refusals():
    """What real AWS refused in the recordings, without "it is busy" and "there is no such thing"."""
    usual = re.compile(
        r"NoSuch|NotFound|DoesNotExist|NonExistent|Throttling|RequestLimit|OperationAborted|InternalError|404"
    )
    found = {}
    for path in sorted(p for s in SETS for p in score.recordings(s)):
        for r in score.load(path)[1]:
            error = r["answer"].get("Error") if isinstance(r["answer"], dict) else None
            if r["status"] >= 300 and error and not usual.search(str(error.get("Code"))):
                service, operation = replay.operation(r)
                found.setdefault((service.service_name, operation, error["Code"]), error.get("Message") or "")
    return [[*k, text] for k, text in sorted(found.items())]


def main():
    write("refusals.csv", ["service", "operation", "code", "message"], refusals())
    jobs = [(kind, s, p) for kind in score.SERVER for s in SETS for p in score.recordings(s)]
    with ThreadPoolExecutor(8) as pool:
        done = list(pool.map(lambda j: (*j[:2], *score.run(j[0], j[2])), jobs))
    by_set, by_service, asked, flows = defaultdict(list), defaultdict(list), defaultdict(int), defaultdict(int)
    for kind, group, _head, rows, calls, _skipped in done:
        by_set[kind, group] += rows
        flows[kind, group] += 1
        for r in rows:
            by_service[kind, r[0].split(":")[0]].append(r)
        if kind == "like-aws":
            for _record, values in calls:
                for operation in {v[0] for v in values}:
                    asked[operation] += 1
    write(
        "scores.csv",
        ["recordings", "flows", "moto_alone", "first_look", "now"],
        [
            [s, flows["plain", s], percent(by_set["plain", s]), first, percent(by_set["like-aws", s])]
            for s, first in SETS.items()
        ],
    )
    names = sorted(s for kind, s in by_service if kind == "like-aws")
    write(
        "services.csv",
        ["service", "moto_alone", "now"],
        [[s, percent(by_service["plain", s]), percent(by_service["like-aws", s])] for s in names],
    )
    write(
        "operations.csv", ["service", "operation", "requests"], [[*o.split(":"), n] for o, n in sorted(asked.items())]
    )


if __name__ == "__main__":
    main()
