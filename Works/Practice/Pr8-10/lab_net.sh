#!/usr/bin/env bash
set -euo pipefail

if (( EUID != 0 )); then
    printf '%s\n' 'Запусти через sudo bash lab_net.sh' >&2
    exit 1
fi

nodes=(pr810-src pr810-mon pr810-dst)
created=()

rollback() {
    local status=$?
    if (( status != 0 )); then
        for ns in "${created[@]}"; do
            ip netns del "$ns" || true
        done
    fi
}
trap rollback EXIT

for ns in "${nodes[@]}"; do
    ip netns add "$ns"
    created+=("$ns")
    ip -n "$ns" link set lo up
done

ip -n pr810-src link add src0 type veth peer name mon0 netns pr810-mon
ip -n pr810-mon link add mon1 type veth peer name dst0 netns pr810-dst

configure_link() {
    ip -n "$1" address add "$3" dev "$2"
    ip -n "$1" link set dev "$2" up
}

configure_link pr810-src src0 192.0.2.2/30
configure_link pr810-mon mon0 192.0.2.1/30
configure_link pr810-mon mon1 198.51.100.1/30
configure_link pr810-dst dst0 198.51.100.2/30

ip -n pr810-src route add 198.51.100.0/30 via 192.0.2.1
ip -n pr810-dst route add 192.0.2.0/30 via 198.51.100.1
ip netns exec pr810-mon sysctl -w net.ipv4.ip_forward=1

for ns in "${nodes[@]}"; do
    printf '\n%s\n' "$ns"
    ip -n "$ns" -br -4 address show
    ip -n "$ns" -4 route show
done
