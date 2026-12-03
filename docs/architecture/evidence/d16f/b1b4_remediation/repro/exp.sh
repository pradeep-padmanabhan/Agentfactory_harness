#!/bin/sh
# Runtime image reproducibility investigation (B1-B4 remediation, AR-20261203-RELEASE-SECURITY-02).
# Runs INSIDE the pinned base image (python:3.12-slim linux/amd64 4a68d316..., via index 191083cd...)
# with --network none. Mounts: /in (the two venv layer blobs, read-only), /out (results).
# Step "extract": unpack both venv layers and compare them.
# Step "compile <mode> <tag>": in a FRESH container, copy build-1's venv to /opt/venv (the real
#   path), delete every __pycache__, recompile, and write a manifest of pyc SHA-256s.
set -eu
step="$1"
case "$step" in
extract)
  mkdir -p /out/v1 /out/v2
  tar -xzf /in/a8b1d0a5753424878ab8c158bdd8489be9b64edc947bc0e208a1793880b0fbb0 -C /out/v1
  tar -xzf /in/d3dbbe6c6179041dfdc4103e16888a44c697e3dbd2a244650e0bcfa4e8cddef0 -C /out/v2
  (cd /out/v1 && find . -type f -print0 | sort -z | xargs -0 sha256sum) > /out/v1.sha
  (cd /out/v2 && find . -type f -print0 | sort -z | xargs -0 sha256sum) > /out/v2.sha
  diff /out/v1.sha /out/v2.sha > /out/layer_diff.txt || true
  ;;
compile)
  mode="$2"; tag="$3"
  cp -a /out/v1/opt/venv /opt/venv
  find /opt/venv -name __pycache__ -type d -prune -exec rm -rf {} +
  export PYTHONHASHSEED=0 SOURCE_DATE_EPOCH=0
  SP=/opt/venv/lib/python3.12/site-packages
  case "$mode" in
    parallel8) /usr/local/bin/python -m compileall -q -j 8 -o 0 "$SP" > /dev/null ;;
    serial)    /usr/local/bin/python -m compileall -q -j 1 -o 0 "$SP" > /dev/null ;;
  esac
  (cd /opt/venv && find . -name '*.pyc' -print0 | sort -z | xargs -0 sha256sum) > "/out/pyc_${mode}_${tag}.sha"
  ;;
history)
  # The same target file compiled after different preceding work in the SAME process.
  cp -a /out/v1/opt/venv /opt/venv
  export PYTHONHASHSEED=0
  /usr/local/bin/python - <<'PY' > /out/history.txt
import hashlib, importlib.util, marshal, pathlib, sys
sp = pathlib.Path("/opt/venv/lib/python3.12/site-packages")
target = sp / "langchain_core/tracers/log_stream.py"
others = sorted((sp / "langchain_core").rglob("*.py"))
def compiled(path):
    src = path.read_bytes()
    code = compile(src, str(path), "exec", dont_inherit=True, optimize=0)
    return marshal.dumps(code)
mode = sys.argv[1] if len(sys.argv) > 1 else ""
results = {}
for label, before in [("alone", []), ("after_sorted_package", others), ("after_reversed_package", list(reversed(others))), ("after_first_half", others[: len(others) // 2])]:
    keep = [compiled(p) for p in before]  # results kept alive, as in a long-lived worker
    results[label] = hashlib.sha256(compiled(target)).hexdigest()
    del keep
for k, v in results.items():
    print(k, v)
print("distinct outputs:", len(set(results.values())))
PY
  ;;
esac
