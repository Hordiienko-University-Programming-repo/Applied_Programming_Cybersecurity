#!/usr/bin/env bash
set -euo pipefail

follow=0
if [[ ${1:-} == --follow ]]; then
    follow=1
    shift
fi
if (( $# == 0 )); then
    printf 'Використання: %s [--follow] eve.json [eve.json ...]\n' "$0" >&2
    exit 2
fi

filter='
    select(.event_type == "alert")
    | select(.alert.action == "blocked" or .verdict.action == "drop"
             or .alert.severity == 1 or .alert.severity == 2)
    | {timestamp, flow_id, pcap_cnt, src_ip, src_port, dest_ip, dest_port, proto,
       sid: .alert.signature_id, severity: .alert.severity, action: .alert.action,
       verdict: .verdict.action, signature: .alert.signature}
'

if (( follow )); then
    tail -q -n 0 -F -- "$@" | jq --unbuffered -c "$filter"
else
    jq -c -- "$filter" "$@"
fi
