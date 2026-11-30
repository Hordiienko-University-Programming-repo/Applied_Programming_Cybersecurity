#!/usr/bin/env bash
set -euo pipefail

mkdir -p artifacts

TARGET=http://juiceshop:3000

docker compose exec -T zap mkdir -p /zap/wrk

docker compose exec -T zap rm -f \
    /zap/wrk/zap-full.html \
    /zap/wrk/zap-full.xml

status=0

docker compose exec -T zap zap-full-scan.py \
    -t "$TARGET" \
    -j \
    -m 5 \
    -r zap-full.html \
    -x zap-full.xml || status=$?

if [ "$status" -gt 2 ]; then
    echo "Scan failed: $status"
    exit "$status"
fi

docker compose cp zap:/zap/wrk/zap-full.html artifacts/
docker compose cp zap:/zap/wrk/zap-full.xml artifacts/

echo "Scan finished: $status"
