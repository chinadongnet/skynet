"""Generate a finite, synthetic, append-only TSV for Skynet's local preview."""
import argparse
import time
from pathlib import Path

HEADER = "timestamp_ms\thost\tmethod\tstatus\tduration_ms\treceived_bytes\tsent_bytes"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="new .tsv file")
    parser.add_argument("--interval", type=float, default=0.5, help="seconds between rows")
    args = parser.parse_args()
    if args.output.suffix.lower() != ".tsv" or not 0 <= args.interval <= 60:
        parser.error("choose a new .tsv file and a 0–60 second interval")
    with args.output.open("x", encoding="ascii", newline="") as stream:
        print(HEADER, file=stream, flush=True)
        for i in range(30):
            host = ("api.example.org", "static.example.org", "other.example.org")[i % 3]
            method = ("GET", "POST")[i % 2]
            status = (200, 201, 200, 404, 503, 200)[i % 6]
            print(time.time_ns() // 1_000_000, host, method, status, 10 + i, 200 + i, 64,
                  sep="\t", file=stream, flush=True)
            if args.interval:
                time.sleep(args.interval)


if __name__ == "__main__":
    main()
