# syntax=docker/dockerfile:1.7
# AWS Emulator for LOCAL integration testing only (D16-C, 2026-11-15).
# Official Docker path (docs.aws.amazon.com/emulator/latest/userguide/getting-started-docker.html),
# hardened for repeatable builds: pinned base-image digest, pinned emulator version, the
# package's AWS signature verified against the documented publishing-key fingerprint, and the
# package's SHA-256 pinned. Never used by the Factory, the runtimes or any production image.
#
# Build:  docker build -t panasa-aws-emulator:1.0.382 deploy/local/aws-emulator
# Run:    deploy/local/aws-emulator/start.ps1 (or start.sh): binds 127.0.0.1 only, telemetry off.

ARG BASE=public.ecr.aws/amazonlinux/amazonlinux@sha256:158a9044f9dc0777f098b76c8b54346f6ed4560b9a6a416dec7a5ba3bc483af4

FROM ${BASE} AS verify
ARG EMULATOR_VERSION=1.0.382
ARG EMULATOR_RELEASE=1
ARG EMULATOR_SHA256=2654b2fa743ebfc97745ed9d62ca6b705e2915862f50477549321b3125099eb6
# The AWS publishing key fingerprint documented in "To verify the package before you install it".
ARG AWS_PUBLISHING_FPR=98BCF336A3BE53B734E967C52E5BF49BD940F624
ARG BASE_URL=https://downloads.aws.com/aws-emulator/packages/aws-emulator/LTS
RUN dnf install -y gnupg2-minimal && dnf clean all
WORKDIR /verify
ADD --checksum=sha256:${EMULATOR_SHA256} \
    ${BASE_URL}/aws-emulator-${EMULATOR_VERSION}-${EMULATOR_RELEASE}-x86_64.rpm aws-emulator.rpm
ADD ${BASE_URL}/aws-emulator-${EMULATOR_VERSION}-${EMULATOR_RELEASE}-x86_64.rpm.sig aws-emulator.rpm.sig
ADD https://downloads.aws.com/keys/gpg/current.asc aws-publishing.asc
# No gpg-agent (and no gpgv) in the minimal image: read the fingerprint without a keyring, then
# verify against the dearmored key as a standalone keyring; neither step needs an agent.
RUN set -eu; \
    export GNUPGHOME=/verify/gnupg; mkdir -m 700 "$GNUPGHOME"; \
    gpg --batch --no-autostart --with-colons --show-keys aws-publishing.asc \
      | grep -q "^fpr:::::::::${AWS_PUBLISHING_FPR}:" \
      || { echo "AWS publishing key fingerprint mismatch" >&2; exit 1; }; \
    gpg --batch --no-autostart --dearmor < aws-publishing.asc > /verify/aws-publishing.gpg; \
    gpg --batch --no-autostart --no-default-keyring --keyring /verify/aws-publishing.gpg \
      --verify aws-emulator.rpm.sig aws-emulator.rpm; \
    echo "${EMULATOR_SHA256}  aws-emulator.rpm" | sha256sum -c -

FROM ${BASE}
ARG EMULATOR_VERSION=1.0.382
LABEL org.opencontainers.image.title="panasa-aws-emulator" \
      org.opencontainers.image.description="AWS Emulator, local integration testing only" \
      panasa.local-only="true" \
      panasa.emulator.version="${EMULATOR_VERSION}"
COPY --from=verify /verify/aws-emulator.rpm /tmp/aws-emulator.rpm
RUN rpm -i /tmp/aws-emulator.rpm && rm /tmp/aws-emulator.rpm \
    && mkdir -p /home/emulator && chown 1000 /home/emulator
USER 1000
ENV HOME=/home/emulator \
    EMULATOR_TELEMETRY=off
EXPOSE 9297
# -b 0.0.0.0 only INSIDE the container; the port is published on 127.0.0.1 by start.ps1/start.sh.
ENTRYPOINT ["aws-emulator", "-b", "0.0.0.0", "-t", "off"]
