# Panasa Generic Agent Runtime (panasa-runtime-api) — G2 / D16-E W8.
# ONE modular runtime image: the Harness and every capability module are composed here
# (root CLAUDE.md); no container per capability.
#
# Build from the REPOSITORY ROOT (path dependencies on packages/*):
#   docker build -f runtime/Dockerfile \
#     --build-arg VCS_REF=$(git rev-parse HEAD) \
#     --build-arg SOURCE_DATE_EPOCH=$(git log -1 --format=%ct) \
#     -t panasa/agent-runtime:<tag> .
# Design, pins and limits: docs/architecture/evidence/d16e/g2_containers/g2_container_design.md

# Reviewed base (D16-E G2 re-pin, approved 2026-11-17; D16C2_DEPENDENCY_REVIEW.md §11):
# python:3.12-slim = 3.12.16-slim-trixie, Debian 13. (compose keeps its own older pin.)
ARG PYTHON_IMAGE=python:3.12-slim@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b
# uv 0.12.3 (the version every uv.lock requires, >=0.12.3), linux/amd64 image digest.
ARG UV_IMAGE=ghcr.io/astral-sh/uv:0.12.3@sha256:2d890623d310b57771ce840f0da5eed5fc6d657da05ffaa45d82797b53fa3abc

FROM ${UV_IMAGE} AS uv

# ---------------------------------------------------------------------------------------
FROM ${PYTHON_IMAGE} AS builder
ARG SOURCE_DATE_EPOCH=0
ENV SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH} \
    UV_PROJECT_ENVIRONMENT=/opt/venv \
    UV_PYTHON=/usr/local/bin/python3.12 \
    UV_PYTHON_DOWNLOADS=never \
    UV_LINK_MODE=copy \
    UV_COMPILE_BYTECODE=1 \
    UV_NO_CACHE=1 \
    PYTHONHASHSEED=0
# PYTHONHASHSEED=0: stable set/frozenset order in compiled .pyc files. (Residual: CPython's
# marshal can still emit 1-2 differing langchain_core .pyc files; see g2_container_design.md.)
# hatchling (the PEP 517 backend of the repository path packages) and its closure are
# pinned by version through [tool.uv] build-constraint-dependencies in the service's
# pyproject (recorded in uv.lock [manifest]); see G2_HATCHLING_LOCK.md.
COPY --from=uv /uv /usr/local/bin/uv
# Only the runtime project and the repository packages it resolves through uv.lock.
COPY packages /src/packages
COPY runtime /src/runtime
WORKDIR /src/runtime
# Frozen lock (fails on any drift), no dev group, every package built as a regular wheel
# (no editable links back to /src). Extras: postgres (D16 KB backend) and langgraph
# (PANASA_ENGINE=langgraph) — the set the integration gate runs with.
RUN uv sync --frozen --no-dev --no-editable --all-extras \
    && find /opt/venv -name uv_cache.json -delete \
    && sed -i '\#/uv_cache\.json,#d' /opt/venv/lib/python3.12/site-packages/*.dist-info/RECORD \
    && /opt/venv/bin/python -c "import panasa_runtime_api, agent_harness, panasa_langgraph_adapter, panasa_providers_postgres"

# ---------------------------------------------------------------------------------------
FROM ${PYTHON_IMAGE} AS final
ARG VCS_REF=unknown
ARG VERSION=0.6.0
ARG BUILD_DATE=1970-01-01T00:00:00Z
LABEL org.opencontainers.image.title="panasa-agent-runtime" \
      org.opencontainers.image.description="Panasa Generic Agent Runtime (Harness + capability modules)" \
      org.opencontainers.image.source="panasa-agent-factory/runtime" \
      org.opencontainers.image.revision="${VCS_REF}" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.created="${BUILD_DATE}" \
      org.opencontainers.image.base.name="docker.io/library/python:3.12-slim" \
      org.opencontainers.image.base.digest="sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b"

RUN groupadd --system --gid 10001 panasa \
    && useradd --system --uid 10001 --gid 10001 --no-create-home \
       --home-dir /nonexistent --shell /usr/sbin/nologin panasa

# The base image's own pip/ensurepip are never used at run time (the venv is built by uv
# in the builder stage); removing them drops their advisories from the image (G2).
RUN rm -rf /usr/local/lib/python3.12/site-packages/pip \
           /usr/local/lib/python3.12/site-packages/pip-*.dist-info \
           /usr/local/lib/python3.12/ensurepip \
           /usr/local/bin/pip /usr/local/bin/pip3 /usr/local/bin/pip3.12
COPY --from=builder /opt/venv /opt/venv
COPY deploy/containers/healthcheck.py /opt/panasa/healthcheck.py

# D16F F7-D2 L1 (AR-1124-5): the image profile. "aws" (DEFAULT: every release image) makes the
# shared tenant runtime refuse pin-only activation whatever its environment says; "local" is
# for development builds only (--build-arg PANASA_IMAGE_PROFILE=local). Root-owned and
# read-only, inside the digest-pinned, signature-verified image: no environment variable,
# task-definition setting or runtime user can change it.
ARG PANASA_IMAGE_PROFILE=aws
RUN case "${PANASA_IMAGE_PROFILE}" in aws|local) ;; \
      *) echo "PANASA_IMAGE_PROFILE must be aws or local" >&2; exit 1 ;; esac \
    && mkdir -p /etc/panasa \
    && printf '%s\n' "${PANASA_IMAGE_PROFILE}" > /etc/panasa/image-profile \
    && chmod 0444 /etc/panasa/image-profile && chmod 0555 /etc/panasa
LABEL io.panasa.image-profile="${PANASA_IMAGE_PROFILE}"

ENV PATH=/opt/venv/bin:$PATH \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONSAFEPATH=1 \
    HOME=/tmp \
    TMPDIR=/tmp

WORKDIR /opt/panasa
USER 10001:10001
# The runtime binds loopback only (PANASA_RUNTIME_HOST must be loopback; source behaviour).
# PANASA_RUNTIME_PORT has no default: the service refuses to start without it.
STOPSIGNAL SIGTERM
HEALTHCHECK --interval=30s --timeout=5s --start-period=60s --retries=3 \
    CMD ["python", "-I", "/opt/panasa/healthcheck.py", "runtime"]
ENTRYPOINT ["python", "-m", "panasa_runtime_api"]
