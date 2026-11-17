#!/bin/sh
# Runs INSIDE a throwaway container on a COPY of decision-authority + two packages.
# Tests whether [tool.uv] build-constraint-dependencies pins hatchling for path packages.
set -eu
for d in packages/runtime-core packages/providers-postgres decision-authority; do mkdir -p /w/$d; for f in pyproject.toml uv.lock README.md src; do [ -e /repo/$d/$f ] && cp -r /repo/$d/$f /w/$d/; done; done; find /w -name __pycache__ -prune -exec rm -rf {} +
cd /w/decision-authority
export UV_PROJECT_ENVIRONMENT=/tmp/venv UV_PYTHON_DOWNLOADS=never UV_NO_CACHE=1
echo "== uv lock --check on the unmodified copy"
uv lock --check 2>&1 | tail -1
echo "== add build-constraint-dependencies (hatchling==1.33.0 + its deps) to the COPY's pyproject"
python3 - <<'EOF'
from pathlib import Path
p = Path("pyproject.toml"); s = p.read_text()
s = s.replace("[tool.uv]\n", '[tool.uv]\nbuild-constraint-dependencies = ["hatchling==1.33.0"]\n', 1)
p.write_text(s)
EOF
echo "== uv lock --check after the change (expect: lock needs update)"
uv lock --check 2>&1 | tail -1 || true
cp uv.lock /tmp/uv.lock.before
uv lock 2>&1 | tail -1
echo "== lock diff"
diff /tmp/uv.lock.before uv.lock || true
echo "== uv sync --frozen: which hatchling is selected?"
uv sync -v --frozen --no-dev --no-editable 2>&1 | grep -E "Selecting: hatchling|constraint" | sort -u | head -5
echo "== negative control: constraint hatchling==1.26.3"
sed -i 's/hatchling==1.33.0/hatchling==1.26.3/' pyproject.toml
uv lock 2>&1 | tail -1
rm -rf /tmp/venv
uv sync -v --frozen --no-dev --no-editable 2>&1 | grep -E "Selecting: hatchling" | sort -u | head -3
