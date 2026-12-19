# papaia-audit: ingest, the store's schema step, chain verification, signed chain
# heads, retention and the SIEM export (docker-compose.yml next to this file, docs/audit.md).
#
# Built by tools/build-images from the files listed for it in compat/own-images.yaml,
# nothing else is in the build context. The build is reproducible: the same inputs give
# the same digest, which the compose file pins.
#
# The Python packages are wheels pinned by hash (requirements.txt). The first stage runs
# on the build platform and only unpacks the wheels of the target platform, without
# compiling or running them, so the amd64 and the arm64 variant are built the same way
# on any host and without emulation. The final stage only copies files.
#
# The final stage starts from scratch and copies the whole file system of the alpine-fixes
# stage: the base with the fixed packages in it. apk removes the files of the version it
# replaces, so no file of an older package stays behind (a library carries its version in
# its name, and a COPY of the new package's files over the base would leave the old one
# next to it). The image has only the files of the package versions its apk database
# lists, apart from the program, the wheels and the notice files; a test reads that back
# from the built image (tools/tests/test_own_images_registry.py). Because it does not start
# from the base image, the final stage sets the base's environment itself.
#
# Alpine security fixes the pinned base does not carry yet:
# - krb5-libs (CVE-2026-107364, CVE-2026-112315 to CVE-2026-112323,
#   CVE-2026-118380, CVE-2026-119079, CVE-2026-40355, CVE-2026-40356, CVE-2026-71199,
#   CVE-2026-71200, fixed from 1.22.3-r0 on), 1.22.5-r0 for amd64 and 1.22.4-r0 for
#   arm64: the repositories of the base serve 1.22.5-r0 for x86_64 and no longer have
#   1.22.4-r0 there;
# - libcrypto3 and libssl3 3.5.10-r0: the base carries 3.5.9-r0 with CVE-2026-124709 (a
#   denial of service in the QUIC server of OpenSSL), fixed from 3.5.9-r2 on; 3.5.10-r0 is
#   the version the repositories of the base serve.
# - busybox, busybox-binsh and ssl_client 1.37.0-r35 for amd64 and 1.37.0-r32 for arm64:
#   the base carries 1.37.0-r31 with CVE-2026-140044, fixed in 1.37.0-r32. The repositories
#   of the base serve 1.37.0-r35, the successor of 1.37.0-r34 (CVE-2026-38754,
#   CVE-2026-38753), for x86_64 only and no longer have 1.37.0-r32 or 1.37.0-r34 there.
# - sqlite-libs 3.54.1-r1 for amd64 and 3.54.1-r0 for arm64: the base carries 3.53.4-r0
#   with CVE-2026-119373, CVE-2026-119374 and CVE-2026-119379, fixed in 3.54.1-r0. The
#   repositories of the base serve 3.54.1-r1 (CVE-2026-119586 in the sqlite3 shell, which
#   the image does not carry) for x86_64 only and no longer have 3.54.1-r0 there.
# Once the repositories serve the newer versions for aarch64 too, both platforms take them
# and the three variables go.
# The alpine-fixes stage runs on the build platform: apk fetches exactly these versions
# for the target architecture from the Alpine repositories of the base, checks them with
# the base's signing keys and installs them into a copy of the target base without
# running any of their programs; that copy, with the apk database, is the file system of
# the final stage. apk writes no log (its time would change the image on every build) and
# leaves no index cache. A version the repositories no longer serve fails the build.
# Remove the alpine-fixes stage and start the final stage from the base once the base
# digest carries these versions.
FROM python:3.12.16-alpine3.24@sha256:c5ba3deef00c7758561a0f03c26f44f10589263d40e732b8748e0d1f38f6dd89 AS alpine-base

FROM --platform=$BUILDPLATFORM python:3.12.16-alpine3.24@sha256:c5ba3deef00c7758561a0f03c26f44f10589263d40e732b8748e0d1f38f6dd89 AS alpine-fixes
ARG TARGETARCH
COPY --from=alpine-base / /target/
RUN set -eu; \
    case "$TARGETARCH" in \
        amd64) arch=x86_64; krb5=1.22.5-r0; busybox=1.37.0-r35; sqlite=3.54.1-r1 ;; \
        arm64) arch=aarch64; krb5=1.22.4-r0; busybox=1.37.0-r32; sqlite=3.54.1-r0 ;; \
        *) echo "unsupported platform $TARGETARCH" >&2; exit 1 ;; \
    esac; \
    test "$(cat /target/etc/apk/arch)" = "$arch"; \
    apk add --root=/target --arch="$arch" --no-scripts --logfile=no --no-cache --no-interactive \
        "krb5-libs=$krb5" "libcrypto3=3.5.10-r0" "libssl3=3.5.10-r0" \
        "busybox=$busybox" "busybox-binsh=$busybox" "ssl_client=$busybox" \
        "sqlite-libs=$sqlite"; \
    rm -f /target/var/cache/apk/APKINDEX.*

FROM --platform=$BUILDPLATFORM python:3.12.16-alpine3.24@sha256:c5ba3deef00c7758561a0f03c26f44f10589263d40e732b8748e0d1f38f6dd89 AS wheels

ARG TARGETARCH
COPY src/infra/audit/requirements.txt /tmp/requirements.txt
RUN set -eu; \
    case "$TARGETARCH" in \
        amd64) arch=x86_64 ;; \
        arm64) arch=aarch64 ;; \
        *) echo "unsupported platform $TARGETARCH" >&2; exit 1 ;; \
    esac; \
    pip install --no-cache-dir --root-user-action=ignore --disable-pip-version-check \
        --require-hashes --only-binary=:all: --no-deps --no-compile \
        --platform "musllinux_1_2_${arch}" --implementation cp --python-version 3.12 \
        --target /opt/wheels -r /tmp/requirements.txt; \
    rm -rf /opt/wheels/bin

FROM scratch

ARG VERSION=0.0.0
LABEL org.opencontainers.image.title="papaia-audit" \
      org.opencontainers.image.description="Audit store of the papAIa stack: ingest over mutual TLS with a hash chain per source" \
      org.opencontainers.image.vendor="Fidonis GmbH" \
      org.opencontainers.image.source="https://github.com/Fidonis/papaia" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.base.name="docker.io/library/python:3.12.16-alpine3.24" \
      org.opencontainers.image.base.digest="sha256:c5ba3deef00c7758561a0f03c26f44f10589263d40e732b8748e0d1f38f6dd89"

# The base with the fixed Alpine packages (the alpine-fixes stage).
COPY --from=alpine-fixes /target/ /

# Notice files (LICENSE, the runtime components and their full license texts).
COPY LICENSE /usr/share/licenses/papaia-audit/LICENSE
COPY src/infra/audit/THIRD_PARTY_LICENSES.md /usr/share/licenses/papaia-audit/THIRD_PARTY_LICENSES.md
COPY --from=python:3.12.16-alpine3.24@sha256:c5ba3deef00c7758561a0f03c26f44f10589263d40e732b8748e0d1f38f6dd89 /usr/local/lib/python3.12/LICENSE.txt /usr/share/licenses/papaia-audit/texts/Python-2.0.txt

# The packages keep their license files in their *.dist-info folders.
COPY --from=wheels /opt/wheels/ /usr/local/lib/python3.12/site-packages/
COPY src/infra/audit/papaia_audit/__init__.py src/infra/audit/papaia_audit/__main__.py src/infra/audit/papaia_audit/access.py src/infra/audit/papaia_audit/person_requests.py src/infra/audit/papaia_audit/core.py src/infra/audit/papaia_audit/idp.py src/infra/audit/papaia_audit/read.py src/infra/audit/papaia_audit/report.py src/infra/audit/papaia_audit/retention.py src/infra/audit/papaia_audit/siem.py src/infra/audit/papaia_audit/watch.py src/infra/audit/papaia_audit/audit.v1.schema.json src/infra/audit/papaia_audit/schema.sql src/infra/audit/papaia_audit/schema_read.sql src/infra/audit/papaia_audit/schema_retention.sql src/infra/audit/papaia_audit/schema_access.sql src/infra/audit/papaia_audit/schema_siem.sql src/infra/audit/papaia_audit/schema_person.sql src/infra/audit/papaia_audit/schema_self_approval.sql /usr/local/lib/python3.12/site-packages/papaia_audit/

# What the base image sets for Python (python:3.12.16-alpine3.24; its GPG_KEY and
# PYTHON_SHA256 only serve the build of Python and are left out). The version follows the
# base's tag: a test keeps the two alike.
ENV PATH=/usr/local/bin:/usr/local/sbin:/usr/sbin:/usr/bin:/sbin:/bin \
    LANG=C.UTF-8 \
    PYTHON_VERSION=3.12.16 \
    PYTHONDONTWRITEBYTECODE=1
# Not root; compose runs it as the user that owns the configuration directory.
USER 65532:65532
EXPOSE 8443
ENTRYPOINT ["python3", "-I", "-m", "papaia_audit"]
CMD ["--help"]
