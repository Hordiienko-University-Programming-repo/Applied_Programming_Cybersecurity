#!/usr/bin/env bash
set -euo pipefail

mkdir -p artifacts

TARGET=http://juiceshop:3000

docker compose exec -T zap mkdir -p /zap/wrk

docker compose exec -T zap rm -f \
    /zap/wrk/zap-baseline.html \
    /zap/wrk/zap-baseline.xml \
    /zap/wrk/zap-warn.md

status=0

docker compose exec -T zap zap-baseline.py \
    -t "$TARGET" \
    -r zap-baseline.html \
    -x zap-baseline.xml \
    -w zap-warn.md || status=$?

if [ "$status" -gt 2 ]; then
    echo "Scan failed: $status"
    exit "$status"
fi

docker compose cp zap:/zap/wrk/zap-baseline.html artifacts/
docker compose cp zap:/zap/wrk/zap-baseline.xml artifacts/
docker compose cp zap:/zap/wrk/zap-warn.md artifacts/

echo "Scan finished: $status"
