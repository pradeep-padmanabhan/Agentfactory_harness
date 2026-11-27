# Panasa Decision Authority (panasa-decision-authority) — G2 / D16-E W8.
# A separate trust boundary (D16-C D-B): its own decider DB login, mutual TLS, no Harness,
# model, RAG or tool code in its lock. Never co-located in the runtime or Factory image.
# The SAME image provides, by command: the Decision Authority (default), its identity-proxy
# sidecar (panasa_decision_authority.identity_proxy, same task, SP-1) and the one-shot
# relay / version_preflight tools.
#
# Build from the REPOSITORY ROOT (path dependencies on packages/*):
#   docker build -f decision-authority/Dockerfile \
#     --build-arg VCS_REF=$(git rev-parse HEAD) \
#     --build-arg SOURCE_DATE_EPOCH=$(git log -1 --format=%ct) \
#     -t panasa/decision-authority:<tag> .
# Design, pins and limits: docs/architecture/evidence/d16e/g2_containers/g2_container_design.md

# Reviewed base (D16-E G2 re-pin, approved 2026-11-17; D16C2_DEPENDENCY_REVIEW.md §11):
# python:3.12-slim = 3.12.16-slim-trixie, Debian 13. (compose keeps its own older pin.)
ARG PYTHON_IMAGE=python:3.12-slim@sha256:191083cdf6c7bda8c76158983163ead5d5cf7b77cf3033e805bb0f5296f51b4b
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
# Only the repository packages its uv.lock resolves (runtime-core, providers-postgres and,
# for the aws extra, the SLIM providers-aws: D16F-C7, AR-1118-15).
COPY packages/runtime-core /src/packages/runtime-core
COPY packages/providers-postgres /src/packages/providers-postgres
COPY packages/providers-aws /src/packages/providers-aws
COPY decision-authority /src/decision-authority
WORKDIR /src/decision-authority
# Frozen lock (fails on any drift), no dev group, every package built as a regular wheel
# (no editable links back to /src). Only the aws extra (D16F-C7: the separate start-up step);
# never the RAG extra of providers-postgres (PS-1). The Harness and gateway stay absent (R5).
RUN uv sync --frozen --no-dev --no-editable --extra aws \
    && find /opt/venv -name uv_cache.json -delete \
    && sed -i '\#/uv_cache\.json,#d' /opt/venv/lib/python3.12/site-packages/*.dist-info/RECORD \
    && /opt/venv/bin/python -c "import panasa_decision_authority.identity_proxy, panasa_providers_postgres" \
    && ! /opt/venv/bin/python -c "import panasa_model_gateway" 2>/dev/null \
    && ! /opt/venv/bin/python -c "import agent_harness" 2>/dev/null \
    && /opt/venv/bin/python -I -c "import panasa_providers_aws.launch"

# ---------------------------------------------------------------------------------------
FROM ${PYTHON_IMAGE} AS final
ARG VCS_REF=unknown
ARG VERSION=0.1.0
ARG BUILD_DATE=1970-01-01T00:00:00Z
LABEL org.opencontainers.image.title="panasa-decision-authority" \
      org.opencontainers.image.description="Panasa Decision Authority (and its identity-proxy sidecar)" \
      org.opencontainers.image.source="panasa-agent-factory/decision-authority" \
      org.opencontainers.image.revision="${VCS_REF}" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.created="${BUILD_DATE}" \
      org.opencontainers.image.base.name="docker.io/library/python:3.12-slim" \
      org.opencontainers.image.base.digest="sha256:191083cdf6c7bda8c76158983163ead5d5cf7b77cf3033e805bb0f5296f51b4b"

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

ENV PATH=/opt/venv/bin:$PATH \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONSAFEPATH=1 \
    HOME=/tmp \
    TMPDIR=/tmp

WORKDIR /opt/panasa
USER 10001:10001
# The Decision Authority binds loopback only and serves mutual TLS only; it refuses to start
# (status 3) without TLS material, trust files and database settings (all mounted at run
# time, never baked in). Override CMD for the sidecar, e.g. panasa_decision_authority.identity_proxy.
STOPSIGNAL SIGTERM
HEALTHCHECK --interval=30s --timeout=5s --start-period=60s --retries=3 \
    CMD ["python", "-I", "/opt/panasa/healthcheck.py", "decision-authority"]
# D16F-C7: secret delivery to tmpfs (only with PANASA_SECRET_MANIFEST), then exec of the
# service module; the service process never has the AWS SDK loaded (its preflight checks).
ENTRYPOINT ["python", "-I", "-m", "panasa_providers_aws.launch", "--", "python", "-m"]
CMD ["panasa_decision_authority"]
