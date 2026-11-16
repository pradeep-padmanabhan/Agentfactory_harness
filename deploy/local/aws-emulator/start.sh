#!/usr/bin/env bash
# Start the local AWS Emulator container (LOCAL integration testing only): 127.0.0.1 only,
# telemetry off, 2 GiB cap, idle timeout. Per-run credentials, config and CA are written to
# ~/.aws/emulator/<port>/ (outside the repository). Nothing here contacts AWS.
#   deploy/local/aws-emulator/start.sh [port] [idle-timeout-seconds]
set -euo pipefail
PORT="${1:-9297}"
IDLE="${2:-3600}"
IMAGE="${PANASA_AWS_EMULATOR_IMAGE:-panasa-aws-emulator:1.0.382}"
NAME="panasa-aws-emulator-${PORT}"
SHARED="${HOME}/.aws/emulator"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
mkdir -p "${SHARED}"
docker image inspect "${IMAGE}" >/dev/null 2>&1 || {
  echo "Image ${IMAGE} not found. Build: docker build -t ${IMAGE} deploy/local/aws-emulator" >&2
  exit 1
}
USER_ARGS=()
if [ "$(uname -s)" = "Linux" ]; then USER_ARGS=(--user "$(id -u):$(id -g)"); fi
docker run -d --rm --name "${NAME}" "${USER_ARGS[@]}" --memory=2g --memory-swap=2g \
  -p "127.0.0.1:${PORT}:${PORT}" \
  -v "${SHARED}:/home/emulator/.aws/emulator" \
  -e EMULATOR_TELEMETRY=off \
  "${IMAGE}" -p "${PORT}" --idle-timeout "${IDLE}" >/dev/null
if ! python3 "${HERE}/check_ready.py" --port "${PORT}" --timeout 60; then
  docker logs "${NAME}" 2>&1 | tail -20
  exit 1
fi
echo "export AWS_TEST_BACKEND=emulator PANASA_AWS_EMULATOR_PORT=${PORT}"
