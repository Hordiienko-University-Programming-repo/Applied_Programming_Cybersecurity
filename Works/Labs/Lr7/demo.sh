#!/usr/bin/env bash
set -euo pipefail
umask 077

if [[ $EUID -ne 0 ]]; then
    echo 'Запуск демонстрації: sudo bash demo.sh' >&2
    exit 1
fi

cd "$(dirname "${BASH_SOURCE[0]}")"
mkdir -p runtime
run=$(mktemp -d "$PWD/runtime/demo.XXXXXX")
fw_ns="lr7-fw-$$"
peer_ns="lr7-peer-$$"
namespaces=()
processes=()

cleanup() {
    local pid ns
    for pid in "${processes[@]}"; do
        kill "$pid" 2>/dev/null || true
    done
    for pid in "${processes[@]}"; do
        wait "$pid" 2>/dev/null || true
    done
    for ns in "${namespaces[@]}"; do
        ip netns del "$ns" || true
    done
    echo "Дані демонстрації: $run"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

ip netns add "$fw_ns"
namespaces+=("$fw_ns")
ip netns add "$peer_ns"
namespaces+=("$peer_ns")
ip -n "$fw_ns" link add veth-fw type veth peer name veth-peer netns "$peer_ns"
ip -n "$fw_ns" address add 192.0.2.1/30 dev veth-fw
ip -n "$peer_ns" address add 192.0.2.2/30 dev veth-peer
ip -n "$fw_ns" link set veth-fw up
ip -n "$peer_ns" link set veth-peer up
ip -n "$fw_ns" link set lo up
ip -n "$peer_ns" link set lo up

printf '%s\n' '{"revision":0,"next_id":1,"default":"allow","rules":[]}' > "$run/rules.json"
mkdir "$run/www"
printf 'LR7 TCP OK\n' > "$run/www/index.html"

ip netns exec "$fw_ns" /usr/bin/python3 -u -m http.server 8080 \
    --bind 192.0.2.1 --directory "$run/www" > "$run/http.log" 2>&1 &
processes+=("$!")

ip netns exec "$peer_ns" /usr/bin/python3 - > "$run/udp.log" 2>&1 <<'PY' &
import socketserver


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        sock.sendto(data, self.client_address)


with socketserver.UDPServer(("192.0.2.2", 5353), Echo) as server:
    print("ready", flush=True)
    server.serve_forever()
PY
processes+=("$!")

ip netns exec "$fw_ns" nft -f queues.nft
ip netns exec "$fw_ns" /usr/bin/python3 firewall.py --config "$run/rules.json" \
    serve --log "$run/events.jsonl" > "$run/firewall.log" 2>&1 &
fw_pid=$!
processes+=("$fw_pid")

fwctl() {
    /usr/bin/python3 firewall.py --config "$run/rules.json" "$@"
}

tcp() {
    ip netns exec "$peer_ns" curl -fsS --noproxy '*' --max-time 1.3 http://192.0.2.1:8080/
}

udp() {
    ip netns exec "$fw_ns" /usr/bin/python3 - <<'PY'
import socket

with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    sock.settimeout(1.3)
    sock.connect(("192.0.2.2", 5353))
    sock.send(b"LR7 UDP OK")
    try:
        reply = sock.recv(100)
    except TimeoutError:
        raise SystemExit(28)
    if reply != b"LR7 UDP OK":
        raise SystemExit(1)
    print(reply.decode())
PY
}

await_text() {
    local path=$1 pattern=$2 attempt
    for (( attempt=0; attempt<60; attempt++ )); do
        if [[ -f "$path" ]] && grep -Fq "$pattern" "$path"; then
            return
        fi
        sleep 0.1
    done
    echo "Не отримано очікуваний запис: $pattern" >&2
    if [[ -f "$path" ]]; then tail -n 5 "$path" >&2; fi
    return 1
}

revision() {
    await_text "$run/events.jsonl" "\"event\": \"config.applied\", \"revision\": $1,"
}

expect_timeout() {
    local status=0
    "$1" > "$run/last-client.log" 2>&1 || status=$?
    if [[ $status -ne 28 ]]; then
        echo "Очікувався тайм-аут $1, отримано код $status" >&2
        cat "$run/last-client.log" >&2
        return 1
    fi
    echo "$1: тайм-аут, як очікувалось"
}

expect_rejected_rule() {
    local expected=$1 rule=$2
    if fwctl add "$rule" > "$run/last-rule.log" 2>&1; then
        echo "Правило мало бути відхилене" >&2
        return 1
    fi
    grep -F "$expected" "$run/last-rule.log"
}

await_text "$run/firewall.log" 'Брандмауер працює'
await_text "$run/http.log" 'Serving HTTP'
await_text "$run/udp.log" 'ready'
cat "$run/firewall.log"

echo '1 Початковий стан'
tcp
udp

echo '2 Вхідний TCP, правило 1'
deny_in='{"direction":"in","proto":"TCP","action":"deny","src_ip_cidr":"192.0.2.2/32","dst_ip_cidr":"192.0.2.1/32","dst_port":8080,"priority":10}'
fwctl add "$deny_in" > /dev/null
revision 1
expect_timeout tcp
expect_rejected_rule duplicate_rule "$deny_in"
expect_rejected_rule conflicting_rules '{"direction":"in","proto":"TCP","action":"allow","src_ip_cidr":"192.0.2.0/30","dst_port":8080,"priority":10}'
fwctl update 1 '{"enabled":false}' > /dev/null
revision 2
tcp

echo '3 Вихідний UDP, правило 2'
fwctl add '{"direction":"out","proto":"UDP","action":"deny","dst_ip_cidr":"192.0.2.2/32","dst_port":5353,"priority":10}' > /dev/null
revision 3
expect_timeout udp
tcp
fwctl remove 2 > /dev/null
revision 4
udp

echo '4 Журнал і редакції правил'
await_text "$run/events.jsonl" '"direction": "in", "rule_id": 1'
await_text "$run/events.jsonl" '"direction": "out", "rule_id": 2'
kill -0 "$fw_pid"
grep -F '"event": "config.applied"' "$run/events.jsonl"

echo 'Вхідний TCP 8080'
/usr/bin/python3 analyze_logs.py "$run/events.jsonl" --direction in --proto TCP --dst-port 8080

echo 'Вихідний UDP 5353'
/usr/bin/python3 analyze_logs.py "$run/events.jsonl" --direction out --proto UDP --dst-port 5353
