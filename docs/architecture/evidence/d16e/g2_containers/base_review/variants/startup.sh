#!/usr/bin/env bash
# Throwaway: time-to-healthy and a functional check of runtime image variants (G2 review).
# Same hardening as deploy/containers/smoke.sh; --network none (no DB, no egress).
export MSYS_NO_PATHCONV=1
now_ms() { date +%s%3N; }
for img in "$@"; do
  for engine in local langgraph; do
    times=()
    for run in 1 2 3; do
      docker rm -f g2rev-rt >/dev/null 2>&1
      t0=$(now_ms)
      docker run -d --name g2rev-rt --network none --read-only --tmpfs /tmp:rw,nosuid,nodev,size=64m \
        --cap-drop ALL --security-opt no-new-privileges \
        -e PANASA_ENGINE=$engine -e RUNTIME_ENVIRONMENT=development -e PANASA_DEPLOYMENT_TARGET=local \
        -e PANASA_MODEL_MODE=mock -e PANASA_LOCAL_DATA_DIR=/tmp/data -e PANASA_MODEL_CATALOG_FILE=/tmp/catalog.json \
        -e PANASA_RUNTIME_PORT=8080 \
        --entrypoint python "$img" -c 'import runpy, sys
from pathlib import Path
from panasa_providers_local.runner import write_example
write_example(Path("/tmp/data"), Path("/tmp/catalog.json"))
sys.argv = ["panasa_runtime_api"]
runpy.run_module("panasa_runtime_api", run_name="__main__")' >/dev/null
      ok=""
      for _ in $(seq 1 300); do
        if docker exec g2rev-rt python -I /opt/panasa/healthcheck.py runtime >/dev/null 2>&1; then ok=1; break; fi
        sleep 0.2
      done
      t1=$(now_ms)
      if [ -n "$ok" ]; then times+=($((t1 - t0))); else times+=(FAIL); docker logs g2rev-rt 2>&1 | tail -3; fi
      [ $run = 1 ] && ready=$(docker exec g2rev-rt python -I -c "import urllib.request as u;print(u.build_opener(u.ProxyHandler({})).open('http://127.0.0.1:8080/ready',timeout=3).read().decode())" 2>&1)
      s=$(now_ms); docker stop -t 30 g2rev-rt >/dev/null; e=$(now_ms); stop=$((e - s)); code=$(docker inspect g2rev-rt --format '{{.State.ExitCode}}')
      docker rm g2rev-rt >/dev/null
    done
    echo "$img engine=$engine time_to_healthy_ms=${times[*]} sigterm_ms(last)=$stop exit=$code"
    echo "   ready: ${ready:0:200}"
  done
done
