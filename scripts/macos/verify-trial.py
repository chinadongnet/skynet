"""Verify the local v0.1.3 trial record without printing client identifiers or endpoints.
Also check the in-app handshake result. A verdict alone cannot prove TCP readiness.
"""
import argparse
from collections import defaultdict
from datetime import datetime
import json
from pathlib import Path
import sqlite3


def verify(records):
    trials = defaultdict(set)
    others = 0
    for raw, in records:
        flow = json.loads(raw)
        trial = flow.get("trialID")
        if trial:
            if flow["port"] != 443 or flow["direction"] != "出站":
                raise ValueError("Wrong test scope")
            trials[trial].add((flow["transport"], flow["outcome"]))
        elif flow["direction"] != "未知":
            others += 1
            if flow["outcome"] != "观察":
                raise ValueError("Non-trial decision in test window")
    expected = [{("TCP", x)} for x in ("允许", "拒绝", "允许", "拒绝")] + [
        {("UDP", "拒绝")}, {("TCP", "超时拒绝"), ("UDP", "超时拒绝")}, {("TCP", "允许")}]
    return list(trials.values()) == expected, list(trials.values()), others


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--since", type=datetime.fromisoformat, required=True)
    parser.add_argument("--until", type=datetime.fromisoformat, required=True)
    parser.add_argument("--db", type=Path, default=Path.home() / "Library/Application Support/Skynet/connections.sqlite")
    args = parser.parse_args()
    start, end = args.since.timestamp(), args.until.timestamp()
    if end <= start:
        parser.error("Invalid interval")
    db = sqlite3.connect(args.db.resolve().as_uri() + "?mode=ro", uri=True)
    try:
        passed, groups, other = verify(db.execute(
            "SELECT payload FROM flows WHERE started >= ? AND started < ? ORDER BY started, id", (start, end)))
    finally:
        db.close()
    print("observed non-trial flows:", other)
    for i, group in enumerate(groups, 1):
        print(i, sorted(group))
    if not passed:
        raise SystemExit("Expected one complete 7-step run. Check timestamps and allow for history flush.")
    print("PASS recorded verdicts. Check the app for successful TCP handshakes.")
