#!/usr/bin/env sh
# G2 (D16-E W8): build the three service images LOCALLY from the repository root.
# Never pushes, never signs (signing is CI-side, R31).
#
#   deploy/containers/build.sh [tag]          # local image store, default tag d16e-local
#   OCI_DIR=out deploy/containers/build.sh    # ALSO write reproducible OCI archives
#
# The OCI archives use BuildKit's rewrite-timestamp with SOURCE_DATE_EPOCH = the commit
# time: two builds of the same tree on the same inputs are byte-identical (verified for all
# three images, g2_container_design.md §5). The local image store cannot use
# rewrite-timestamp ("conflicts with unpack"), so locally tagged image IDs are NOT
# reproducible; CI must build/push from the OCI path and deploy by digest.
set -eu
cd "$(dirname "$0")/../.."
TAG="${1:-d16e-local}"
VCS_REF="$(git rev-parse HEAD 2>/dev/null || echo unknown)"
# A working tree that differs from HEAD in any built path is labelled "-dirty": the image
# then contains uncommitted code and must not be promoted (CI builds from a clean checkout).
if [ -n "$(git status --porcelain -- runtime control-plane decision-authority packages deploy/containers .dockerignore 2>/dev/null)" ]; then
    VCS_REF="${VCS_REF}-dirty"
fi
SOURCE_DATE_EPOCH="$(git log -1 --format=%ct 2>/dev/null || echo 0)"
BUILD_DATE="$(date -u -d "@${SOURCE_DATE_EPOCH}" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || echo 1970-01-01T00:00:00Z)"
export DOCKER_BUILDKIT=1

build() { # <service dir> <image name>
    set -- "$1" "$2" \
        --provenance=false -f "$1/Dockerfile" \
        --build-arg VCS_REF="$VCS_REF" \
        --build-arg SOURCE_DATE_EPOCH="$SOURCE_DATE_EPOCH" \
        --build-arg BUILD_DATE="$BUILD_DATE"
    service="$1" image="$2"
    shift 2
    docker build "$@" -t "$image:$TAG" .
    if [ -n "${OCI_DIR:-}" ]; then
        mkdir -p "$OCI_DIR"
        docker buildx build "$@" \
            --output "type=oci,dest=$OCI_DIR/$service.oci.tar,rewrite-timestamp=true" .
    fi
}

build runtime panasa/agent-runtime
build control-plane panasa/factory-control-plane
build decision-authority panasa/decision-authority
