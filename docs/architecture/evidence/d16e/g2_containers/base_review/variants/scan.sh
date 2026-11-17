#!/usr/bin/env bash
# Throwaway: syft + grype (offline, same pinned tools/DB as the G2 baseline) for review candidates.
export MSYS_NO_PATHCONV=1
OUT="$1"; shift
IMG="C:/Users/PANASA~1/AppData/Local/Temp/claude/6be4b4e87ff7031c/adc1099b-b152-4c8a-9fda-3f8e3a4675af/scratchpad/g2rev/img"
mkdir -p "$OUT" "$IMG"
W=$(cygpath -w "$IMG")
G=anchore/grype@sha256:2b09e7458fbaf87354998f0c8e3c66a9583ef46bf6a5f5c8b5f4f73d02a756d1
for pair in "$@"; do
  name="${pair%%=*}"; ref="${pair#*=}"
  docker save -o "$IMG/$name.tar" "$ref" || { echo "$name save failed"; continue; }
  docker run --rm --network none -v "$W:/img:ro" anchore/syft:v1.54.1 docker-archive:/img/$name.tar -o spdx-json -q > "$OUT/sbom_$name.spdx.json"
  docker run --rm --network none --user 0 -e GRYPE_DB_CACHE_DIR=/db -e GRYPE_DB_AUTO_UPDATE=false \
    -e GRYPE_CHECK_FOR_APP_UPDATE=false -v grype-db:/db:ro -v "$W:/img:ro" $G docker-archive:/img/$name.tar -o json -q > "$OUT/grype_$name.json"
  echo "$name rc=$? ref=$ref"
  rm -f "$IMG/$name.tar"
done
