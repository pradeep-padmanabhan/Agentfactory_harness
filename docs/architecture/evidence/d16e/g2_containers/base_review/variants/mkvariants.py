"""Throwaway review variants of runtime/Dockerfile (never written into the repo)."""
import sys
from pathlib import Path

src = Path(sys.argv[1]).read_text(encoding="utf-8")
out = Path(sys.argv[2])
OLD = "COPY --from=builder /opt/venv /opt/venv\n"
assert src.count(OLD) == 1

# Variant A: Debian slim base (digest via --build-arg PYTHON_IMAGE) minus the base's pip.
nopip = (
    "# REVIEW VARIANT: drop the base image's own pip/ensurepip (unused at run time)\n"
    "RUN rm -rf /usr/local/lib/python3.12/site-packages/pip "
    "/usr/local/lib/python3.12/site-packages/pip-*.dist-info "
    "/usr/local/lib/python3.12/ensurepip /usr/local/bin/pip /usr/local/bin/pip3 /usr/local/bin/pip3.12\n"
)
(out / "Dockerfile.slim-nopip").write_text(src.replace(OLD, nopip + OLD), encoding="utf-8", newline="\n")

# Variant B: CPython 3.12 from the slim image onto distroless/cc-debian13, with the
# shared libraries it needs AND their dpkg status stanzas (status.d, the distroless
# convention) so scanners still see those packages.
final_marker = "FROM ${PYTHON_IMAGE} AS final\n"
assert src.count(final_marker) == 1
head, tail = src.split(final_marker)
stage = r'''FROM ${PYTHON_IMAGE} AS pystage
RUN set -eu; mkdir -p /stage/usr/local /stage/var/lib/dpkg/status.d /stage/lib/x86_64-linux-gnu; \
    cp -a /usr/local/bin /usr/local/lib /stage/usr/local/; \
    rm -rf /stage/usr/local/lib/python3.12/site-packages/pip* /stage/usr/local/lib/python3.12/ensurepip \
           /stage/usr/local/bin/pip* /stage/usr/local/bin/idle* /stage/usr/local/lib/python3.12/idlelib \
           /stage/usr/local/lib/python3.12/tkinter /stage/usr/local/lib/python3.12/test; \
    for pkg in libbz2-1.0 libcrypt1 libffi8 liblzma5 libsqlite3-0 libuuid1 libzstd1 zlib1g; do \
      dpkg -L "$pkg" | grep -E '\.so' | while read -r f; do [ -e "$f" ] && cp -a "$f" /stage/lib/x86_64-linux-gnu/; done; \
      dpkg -s "$pkg" > "/stage/var/lib/dpkg/status.d/$pkg"; \
    done; \
    groupadd --system --gid 10001 panasa; useradd --system --uid 10001 --gid 10001 --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin panasa; \
    mkdir -p /stage/etc; grep '^panasa:' /etc/passwd > /stage/etc/passwd.panasa; grep '^panasa:' /etc/group > /stage/etc/group.panasa

'''
final = r'''FROM ${DISTROLESS_IMAGE} AS final
COPY --from=pystage /stage/usr/local /usr/local
COPY --from=pystage /stage/lib/x86_64-linux-gnu/ /lib/x86_64-linux-gnu/
COPY --from=pystage /stage/var/lib/dpkg/status.d/ /var/lib/dpkg/status.d/
COPY --from=builder /opt/venv /opt/venv
COPY deploy/containers/healthcheck.py /opt/panasa/healthcheck.py
ENV PATH=/opt/venv/bin:/usr/local/bin:/usr/bin:/bin \
    LD_LIBRARY_PATH=/usr/local/lib \
    PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PYTHONSAFEPATH=1 HOME=/tmp TMPDIR=/tmp
WORKDIR /opt/panasa
USER 10001:10001
STOPSIGNAL SIGTERM
HEALTHCHECK --interval=30s --timeout=5s --start-period=60s --retries=3 \
    CMD ["python", "-I", "/opt/panasa/healthcheck.py", "runtime"]
ENTRYPOINT ["python", "-m", "panasa_runtime_api"]
'''
hybrid = head.replace(
    "FROM ${UV_IMAGE} AS uv\n",
    "ARG DISTROLESS_IMAGE=gcr.io/distroless/cc-debian13\nFROM ${UV_IMAGE} AS uv\n",
) + stage + final
(out / "Dockerfile.distroless-cc").write_text(hybrid, encoding="utf-8", newline="\n")
print("ok")
