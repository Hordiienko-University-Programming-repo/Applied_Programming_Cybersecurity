from dataclasses import asdict, dataclass
from ipaddress import IPv4Network
from itertools import combinations

PROTOCOLS = {1: "ICMP", 6: "TCP", 17: "UDP"}
ACTIONS = ("allow", "deny")
DIRECTIONS = ("in", "out")


def check_integer(name, value, minimum, maximum=None):
    if type(value) is not int or value < minimum or (maximum is not None and value > maximum):
        raise ValueError(f"Некоректне поле {name}")


@dataclass(frozen=True)
class Rule:
    id: int
    direction: str
    proto: str
    action: str
    src_ip_cidr: str | IPv4Network = "0.0.0.0/0"
    dst_ip_cidr: str | IPv4Network = "0.0.0.0/0"
    src_port: int = 0
    dst_port: int = 0
    priority: int = 100
    enabled: bool = True

    def __post_init__(self):
        check_integer("id", self.id, 1)
        check_integer("priority", self.priority, 0, 65535)
        check_integer("src_port", self.src_port, 0, 65535)
        check_integer("dst_port", self.dst_port, 0, 65535)
        if self.direction not in DIRECTIONS or self.action not in ACTIONS:
            raise ValueError("direction має бути in/out, action має бути allow/deny")
        if type(self.enabled) is not bool:
            raise ValueError("enabled має бути true або false")
        if not isinstance(self.proto, str) or self.proto.upper() not in PROTOCOLS.values():
            raise ValueError("proto має бути TCP, UDP або ICMP")
        object.__setattr__(self, "proto", self.proto.upper())
        if self.proto == "ICMP" and (self.src_port or self.dst_port):
            raise ValueError("У правилі ICMP порти мають дорівнювати 0")

        for field in ("src_ip_cidr", "dst_ip_cidr"):
            value = getattr(self, field)
            if not isinstance(value, (str, IPv4Network)):
                raise ValueError(f"{field} має містити IPv4-адресу або CIDR")
            object.__setattr__(self, field, IPv4Network(value, strict=False))

    def as_json(self):
        result = asdict(self)
        result["src_ip_cidr"] = str(self.src_ip_cidr)
        result["dst_ip_cidr"] = str(self.dst_ip_cidr)
        return result


class RuleSet:
    def __init__(self, data):
        self.revision = data["revision"]
        self.next_id = data["next_id"]
        self.default = data["default"]
        check_integer("revision", self.revision, 0)
        check_integer("next_id", self.next_id, 1)
        if self.default not in ACTIONS or not isinstance(data["rules"], list):
            raise ValueError("Потрібно вказати default і список rules")

        self.rules = tuple(sorted(
            (Rule(**item) for item in data["rules"]),
            key=lambda rule: (rule.priority, rule.id),
        ))
        ids = {rule.id for rule in self.rules}
        if len(ids) != len(self.rules) or self.next_id <= max(ids, default=0):
            raise ValueError("Повторювані id або некоректне next_id")

        self.warnings = []
        for left, right in combinations(self.rules, 2):
            if (left.direction, left.proto) != (right.direction, right.proto):
                continue
            same_scope = (
                left.src_ip_cidr == right.src_ip_cidr
                and left.dst_ip_cidr == right.dst_ip_cidr
                and (left.src_port, left.dst_port) == (right.src_port, right.dst_port)
            )
            if same_scope and left.action == right.action:
                raise ValueError(f"duplicate_rule: {left.id}, {right.id}")
            if not left.enabled or not right.enabled or left.action == right.action:
                continue
            if not (left.src_ip_cidr.overlaps(right.src_ip_cidr)
                    and left.dst_ip_cidr.overlaps(right.dst_ip_cidr)):
                continue
            ports_match = all(a == b or a == 0 or b == 0 for a, b in (
                (left.src_port, right.src_port), (left.dst_port, right.dst_port)
            ))
            if ports_match:
                if left.priority == right.priority:
                    raise ValueError(f"conflicting_rules: {left.id}, {right.id}")
                self.warnings.append({"type": "overlap", "first": left.id, "later": right.id})

    def as_json(self):
        return {
            "revision": self.revision, "next_id": self.next_id, "default": self.default,
            "rules": [rule.as_json() for rule in self.rules],
        }

    def decide(self, direction, proto, src_ip, dst_ip, src_port, dst_port):
        for rule in self.rules:
            if not rule.enabled or (rule.direction, rule.proto) != (direction, proto):
                continue
            if src_ip not in rule.src_ip_cidr or dst_ip not in rule.dst_ip_cidr:
                continue
            if (rule.src_port and rule.src_port != src_port) or (rule.dst_port and rule.dst_port != dst_port):
                continue
            return rule.action, rule.id, "matched_rule"
        return self.default, None, "default_policy"
