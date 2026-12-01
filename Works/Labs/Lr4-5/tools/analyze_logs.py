import argparse
import json
from collections import Counter
from pathlib import Path

DEFAULT_LOG = Path(__file__).resolve().parents[1] / "logs" / "aes.jsonl"


def main():
    parser = argparse.ArgumentParser(description="Аналіз журналу AES")
    parser.add_argument("--file", type=Path, default=DEFAULT_LOG)
    parser.add_argument("--event")
    parser.add_argument("--mode", choices=("gcm", "cbc", "ctr"))
    parser.add_argument("--level", choices=("INFO", "WARNING"))
    parser.add_argument("--summary", action="store_true")
    args = parser.parse_args()

    events = Counter()
    errors = Counter()
    skipped = 0

    with args.file.open(encoding="utf-8") as fp:
        for line in fp:
            try:
                record = json.loads(line)

                if not isinstance(record, dict):
                    raise ValueError()

                if not isinstance(record.get("event"), str):
                    raise ValueError()

                if record.get("error_code") is not None and not isinstance(
                    record["error_code"], str
                ):
                    raise ValueError()

            except ValueError:
                skipped += 1
                continue

            if args.event and record.get("event") != args.event:
                continue

            if args.mode and record.get("mode") != args.mode:
                continue

            if args.level and record.get("level") != args.level:
                continue

            events[record["event"]] += 1

            if record.get("error_code"):
                errors[record["error_code"]] += 1

            if not args.summary:
                print(json.dumps(record, ensure_ascii=False))

    print("Події:", dict(events))
    print("Помилки:", dict(errors))
    print("Усього:", sum(events.values()))
    print("Пропущено некоректних записів:", skipped)


if __name__ == "__main__":
    try:
        main()
    except OSError as exc:
        raise SystemExit(f"Помилка журналу: {exc}")
