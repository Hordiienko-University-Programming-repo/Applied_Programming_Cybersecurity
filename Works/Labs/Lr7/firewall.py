import argparse
from datetime import datetime, timezone
import fcntl
from functools import partial
from ipaddress import IPv4Address
import json
import os
from pathlib import Path
import selectors
import struct
import sys
import tempfile

from rules import PROTOCOLS, RuleSet

TRANSPORT_HEADER_LENGTHS = {6: 20, 17: 8}


def fingerprint(info):
    return info.st_ino, info.st_mtime_ns, info.st_size


def read_policy(path):
    with path.open(encoding="utf-8") as source:
        version = fingerprint(os.fstat(source.fileno()))
        return RuleSet(json.load(source)), version


def file_version(path):
    try:
        info = path.stat()
    except OSError:
        return None
    return fingerprint(info)


def atomic_save(path, data):
    with tempfile.NamedTemporaryFile(
        dir=path.parent, mode="w", encoding="utf-8", delete=False
    ) as output:
        pending = Path(output.name)
        try:
            json.dump(data, output, ensure_ascii=False, indent=2)
            output.write("\n")
            output.flush()
            os.fsync(output.fileno())
            output.close()
            pending.replace(path)
        finally:
            pending.unlink(missing_ok=True)


def manage(args):
    path = args.config
    if args.command == "list":
        policy, _ = read_policy(path)
    else:
        with path.with_suffix(path.suffix + ".lock").open("a", encoding="utf-8") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            policy, _ = read_policy(path)
            data = policy.as_json()
            if args.command in ("add", "update") and (
                not isinstance(args.rule, dict) or "id" in args.rule
            ):
                raise ValueError("Потрібен об’єкт правила без поля id")
            if args.command == "add":
                data["rules"].append({**args.rule, "id": data["next_id"]})
                data["next_id"] += 1
            else:
                entry = next((r for r in data["rules"] if r["id"] == args.id), None)
                if entry is None:
                    raise ValueError(f"Правило {args.id} відсутнє")
                if args.command == "remove":
                    data["rules"].remove(entry)
                else:
                    entry.update(args.rule)
            data["revision"] += 1
            policy = RuleSet(data)
            atomic_save(path, policy.as_json())
    print(json.dumps({**policy.as_json(), "warnings": policy.warnings}, indent=2, ensure_ascii=False))


def ipv4_header(payload):
    fields = dict(proto=None, src_ip=None, dst_ip=None, src_port=None, dst_port=None)
    if len(payload) < 20 or payload[0] >> 4 != 4:
        return fields, "invalid_ipv4_header"

    header_length = (payload[0] & 15) * 4
    total_length = struct.unpack_from("!H", payload, 2)[0]
    fragment = struct.unpack_from("!H", payload, 6)[0]
    proto = payload[9]
    fields.update(
        proto=PROTOCOLS.get(proto, str(proto)),
        src_ip=IPv4Address(payload[12:16]),
        dst_ip=IPv4Address(payload[16:20]),
    )
    if not 20 <= header_length <= min(total_length, len(payload)):
        return fields, "invalid_ipv4_length"
    if fragment & 0x3FFF:
        return fields, "fragmented_ipv4"

    if proto in TRANSPORT_HEADER_LENGTHS:
        if (total_length < header_length + TRANSPORT_HEADER_LENGTHS[proto]
                or len(payload) < header_length + 4):
            return fields, "invalid_transport_header"
        fields["src_port"], fields["dst_port"] = struct.unpack_from("!HH", payload, header_length)
    return fields, None


class Firewall:
    def __init__(self, config, log):
        self.config = config
        self.log = log
        self.policy, self.seen = read_policy(config)

    def audit(self, event, **fields):
        record = dict(ts=datetime.now(timezone.utc).isoformat(), event=event,
                      revision=self.policy.revision, **fields)
        self.log.write(json.dumps(record, default=str, ensure_ascii=False) + "\n")
        self.log.flush()

    def reload(self):
        version = file_version(self.config)
        if version == self.seen:
            return
        self.seen = version
        try:
            candidate, actual_version = read_policy(self.config)
        except (OSError, KeyError, TypeError, ValueError) as error:
            self.audit("config.rejected", reason=str(error), pid=os.getpid())
            return
        self.policy = candidate
        self.seen = actual_version
        self.audit("config.applied", pid=os.getpid(), warnings=candidate.warnings)

    def filter(self, direction, packet):
        fields, error = ipv4_header(packet.get_payload())
        if error:
            action, rule_id, reason = "deny", None, error
        else:
            action, rule_id, reason = self.policy.decide(direction, **fields)

        if action == "allow":
            packet.accept()
            return
        try:
            self.audit("packet.blocked", action="deny", direction=direction,
                       rule_id=rule_id, reason=reason, **fields)
        finally:
            packet.drop()

    def run(self):
        from netfilterqueue import NetfilterQueue

        queues = []
        with selectors.DefaultSelector() as ready:
            try:
                for queue_id, direction in ((70, "in"), (71, "out")):
                    queue = NetfilterQueue()
                    queue.bind(queue_id, partial(self.filter, direction), range=128)
                    queues.append(queue)
                    ready.register(queue.get_fd(), selectors.EVENT_READ, queue)
                self.audit("service.started", pid=os.getpid())
                print(f"Брандмауер працює. PID {os.getpid()}, черги 70 (in) і 71 (out)", flush=True)
                while True:
                    events = ready.select(timeout=0.2)
                    self.reload()
                    for key, _ in events:
                        key.data.run(block=False)
            finally:
                for queue in queues:
                    queue.unbind()


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description="Брандмауер IPv4")
    parser.add_argument("--config", type=Path, default=Path("config.json"))
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("list")
    commands.add_parser("add").add_argument("rule", type=json.loads)
    update = commands.add_parser("update")
    update.add_argument("id", type=int)
    update.add_argument("rule", type=json.loads)
    commands.add_parser("remove").add_argument("id", type=int)
    commands.add_parser("serve").add_argument("--log", type=Path, default=Path("logs/events.jsonl"))

    args = parser.parse_args()
    try:
        if args.command == "serve":
            args.log.parent.mkdir(parents=True, exist_ok=True)
            with args.log.open("a", encoding="utf-8") as log:
                Firewall(args.config, log).run()
        else:
            manage(args)
    except KeyboardInterrupt:
        return 0
    except (OSError, KeyError, TypeError, ValueError, ImportError) as error:
        print(f"Помилка: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
