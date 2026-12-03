import argparse
from collections import Counter
import json
from pathlib import Path

from protocol import ROOT


def summarize(path):
    counts = Counter()
    rejected_by_peer = Counter()
    skipped = 0

    print(path.name)
    with path.open(encoding="utf-8") as source:
        for line in source:
            try:
                entry = json.loads(line)
                if not isinstance(entry, dict) or not isinstance(entry.get("event"), str):
                    raise ValueError("Некоректна подія")
            except ValueError:
                skipped += 1
                continue

            event = entry["event"]
            counts[event] += 1
            peer = entry.get("peer")

            if event == "auth.fail" and isinstance(peer, str):
                rejected_by_peer[peer] += 1

            if event in ("tls.fail", "tls.cert_rejected"):
                print(entry.get("ts"), event, entry.get("reason"))

    for event, count in sorted(counts.items()):
        print(f"  {event:<20} {count}")

    for peer, count in rejected_by_peer.most_common():
        if count >= 2:
            print(f"  Повторні відмови автентифікації з {peer}: {count}")

    print("  Некоректних рядків:", skipped)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("logs", nargs="*", type=Path)
    args = parser.parse_args()
    paths = args.logs or sorted((ROOT / "logs").glob("*.jsonl"))

    if not paths:
        parser.exit(1, "Спочатку виконай тестові з’єднання\n")

    for path in paths:
        try:
            summarize(path)
        except OSError as error:
            parser.exit(1, f"Помилка: {error}\n")


if __name__ == "__main__":
    main()
