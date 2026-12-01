import argparse
import json

from pathlib import Path
from datetime import datetime, timezone
from collections import Counter


def parse_time(value):
    dt = datetime.fromisoformat(value)

    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)

    return dt.astimezone(timezone.utc)


def main():
    default_path = (
        Path(__file__).resolve().parents[1]
        / "server" / "logs" / "app.jsonl"
    )

    parser = argparse.ArgumentParser()

    parser.add_argument("--file", default=str(default_path))
    parser.add_argument("--event")
    parser.add_argument("--user")
    parser.add_argument("--since", type=parse_time)
    parser.add_argument("--until", type=parse_time)

    args = parser.parse_args()

    events = Counter()
    skipped = 0

    with open(args.file, encoding="utf-8") as file:
        for line in file:
            try:
                record = json.loads(line)
                timestamp = parse_time(record["ts"])
                event = record["event"]
            except (ValueError, KeyError, TypeError):
                skipped += 1
                continue

            if args.event and event != args.event:
                continue

            if args.user and record.get("user") != args.user:
                continue

            if args.since and timestamp < args.since:
                continue

            if args.until and timestamp > args.until:
                continue

            events[event] += 1

            print(json.dumps(record, ensure_ascii=False))

    print("\nEvents:", dict(events))
    print("Total:", sum(events.values()))
    print("Skipped:", skipped)


if __name__ == "__main__":
    main()
