#!/usr/bin/env bash
set -euo pipefail

mkdir -p artifacts

TARGET=http://nginx

docker compose exec -T zap mkdir -p /zap/wrk

docker compose exec -T zap rm -f \
    /zap/wrk/zap-hardened.html \
    /zap/wrk/zap-hardened.xml

status=0

docker compose exec -T zap zap-full-scan.py \
    -t "$TARGET" \
    -j \
    -m 5 \
    -r zap-hardened.html \
    -x zap-hardened.xml || status=$?

if [ "$status" -gt 2 ]; then
    echo "Scan failed: $status"
    exit "$status"
fi

docker compose cp zap:/zap/wrk/zap-hardened.html artifacts/
docker compose cp zap:/zap/wrk/zap-hardened.xml artifacts/

echo "Scan finished: $status"
