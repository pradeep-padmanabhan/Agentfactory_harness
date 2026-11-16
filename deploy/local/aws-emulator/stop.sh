#!/usr/bin/env bash
# Stop the local AWS Emulator container (clean stop: per-run files and resources are deleted).
#   deploy/local/aws-emulator/stop.sh [port]
PORT="${1:-9297}"
docker stop --time 10 "panasa-aws-emulator-${PORT}" >/dev/null 2>&1 \
  && echo "stopped panasa-aws-emulator-${PORT}" || echo "panasa-aws-emulator-${PORT} was not running"
