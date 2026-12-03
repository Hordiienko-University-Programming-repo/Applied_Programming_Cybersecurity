import argparse
from collections import Counter
from datetime import datetime
from ipaddress import IPv4Address, IPv4Network
import json
from pathlib import Path


def time_with_zone(value):
    ts = datetime.fromisoformat(value)
    if ts.tzinfo is None:
        raise ValueError("Зазнач UTC або часовий пояс")
    return ts


def main():
    parser = argparse.ArgumentParser(description="Аналіз блокувань брандмауера")
    parser.add_argument("log", type=Path, nargs="?", default=Path("logs/events.jsonl"))
    parser.add_argument("--direction", choices=("in", "out"))
    parser.add_argument("--proto", type=str.upper)
    parser.add_argument("--src", type=lambda value: IPv4Network(value, strict=False))
    parser.add_argument("--dst", type=lambda value: IPv4Network(value, strict=False))
    parser.add_argument("--src-port", type=int)
    parser.add_argument("--dst-port", type=int)
    parser.add_argument("--rule", type=int)
    parser.add_argument("--reason")
    parser.add_argument("--since", type=time_with_zone)
    parser.add_argument("--until", type=time_with_zone)
    parser.add_argument("--summary", action="store_true")
    args = parser.parse_args()
    if args.since and args.until and args.since > args.until:
        parser.error("--since має передувати --until")

    filters = {
        "direction": args.direction,
        "proto": args.proto,
        "reason": args.reason,
        "src_port": args.src_port,
        "dst_port": args.dst_port,
        "rule_id": args.rule,
    }
    selected = {key: value for key, value in filters.items() if value is not None}
    counts = Counter()
    sources = Counter()
    skipped = 0

    try:
        with args.log.open(encoding="utf-8") as records:
            for line in records:
                try:
                    row = json.loads(line)
                    if not isinstance(row, dict) or "event" not in row:
                        raise ValueError("Некоректна подія")
                    if row["event"] != "packet.blocked":
                        continue
                    ts = time_with_zone(row["ts"])
                    src = IPv4Address(row["src_ip"]) if row.get("src_ip") is not None else None
                    dst = IPv4Address(row["dst_ip"]) if row.get("dst_ip") is not None else None
                    if any(row.get(key) != value for key, value in selected.items()):
                        continue
                    if any(
                        network is not None and (address is None or address not in network)
                        for network, address in ((args.src, src), (args.dst, dst))
                    ):
                        continue
                    if (args.since and ts < args.since) or (args.until and ts > args.until):
                        continue
                    counts[row["direction"], row["proto"], row["reason"]] += 1
                    sources[row["src_ip"]] += 1
                    if not args.summary:
                        print(json.dumps(row, ensure_ascii=False))
                except (KeyError, TypeError, ValueError):
                    skipped += 1
    except OSError as error:
        parser.exit(1, f"Помилка читання журналу: {error}\n")

    print(f"Блокувань за фільтрами: {counts.total()}")
    for (direction, proto, reason), count in counts.most_common():
        print(f"  {direction} {proto} {reason}: {count}")
    print("Джерела:", ", ".join(f"{ip} ({n})" for ip, n in sources.most_common(5)) or "-")
    print(f"Некоректних рядків: {skipped}")


if __name__ == "__main__":
    main()
