"""Read only aggregate Skynet extension metrics. No endpoint or process data is printed."""
import argparse
from collections import Counter
from datetime import datetime
import json
from pathlib import Path
import sqlite3

DEFAULT_DB = Path.home() / "Library/Application Support/Skynet/connections.sqlite"


def summary(rows):
    stats = Counter()
    for (payload,) in rows:
        flow = json.loads(payload)
        if flow["direction"] == "未知" or flow.get("trialID"):  # snapshots and isolated checks
            continue
        app = flow["app"]
        stats["flows"] += 1
        source = app.get("source", "legacy")
        stats[source] += 1
        if app.get("processOnly"):
            stats["processOnly"] += 1
        elif (app["name"].strip() not in ("", "来源未知")
              and (app.get("path") or source in ("signingID", "legacy"))):
            stats["named"] += 1
        if app.get("relay"):
            stats["delegated"] += 1
        if app["key"]:
            stats["verified"] += 1
    return stats


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", type=Path, default=DEFAULT_DB)
    parser.add_argument("--since", type=datetime.fromisoformat, required=True, help="inclusive ISO 8601 time")
    parser.add_argument("--until", type=datetime.fromisoformat, required=True, help="exclusive ISO 8601 time")
    args = parser.parse_args()
    start, end = args.since.timestamp(), args.until.timestamp()
    if end <= start:
        parser.error("--until must follow --since")
    db = sqlite3.connect(args.db.resolve().as_uri() + "?mode=ro", uri=True)
    try:
        stats = summary(db.execute("SELECT payload FROM flows WHERE started >= ? AND started < ?", (start, end)))
    finally:
        db.close()
    total = stats["flows"]
    if not total:
        raise SystemExit("No retained extension flows in this interval")
    print(f"flows={total} unattributed={total - stats['named']}")
    print(" ".join(f"{key}={stats[key]}" for key in
                   ("legacy", "executable", "signingID", "tokenPath", "hostPath",
                    "unknown", "processOnly", "delegated")))
    for key in ("named", "verified"):
        print(f"{key}={stats[key]}/{total} ({stats[key] / total:.2%})")
    if stats["legacy"]:
        print("baseline only: includes legacy flows")
    else:
        print("coverage >= 99%:", stats["named"] * 100 >= total * 99)


if __name__ == "__main__":
    main()
