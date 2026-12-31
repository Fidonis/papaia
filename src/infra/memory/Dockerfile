# papaia-memory: the memory of the company and of each person (docs/adr/0052).
#
# The same image runs the command `gateway`: the memory behind agentgateway, which runs the
# memory hook of the LiteLLM service (src/ai/litellm/papaia_hooks.py, copied next to it)
# as it is.
#
# Built by tools/build-images from the files listed for it in compat/own-images.yaml,
# nothing else is in the build context. The build is reproducible: the same inputs give
# the same digest, which the compose file pins.
#
# The Python packages are wheels pinned by hash (requirements.txt). The first stage runs
# on the build platform and only unpacks the wheels of the target platform, without
# compiling or running them, so the amd64 and the arm64 variant are built the same way
# on any host and without emulation. It drops the root certificates grpcio carries: the
# program opens no TLS channel through gRPC, and the base image has its own. The final
# stage only copies files.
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
# - krb5-libs 1.22.5-r0 (CVE-2026-107364, CVE-2026-112315 to CVE-2026-112323,
#   CVE-2026-118380, CVE-2026-119079, CVE-2026-40355, CVE-2026-40356, CVE-2026-71199,
#   CVE-2026-71200, fixed from 1.22.3-r0 on);
# - libcrypto3 and libssl3 3.5.10-r0: the base carries 3.5.9-r0 with CVE-2026-124709 (a
#   denial of service in the QUIC server of OpenSSL), fixed from 3.5.9-r2 on;
# - busybox, busybox-binsh and ssl_client 1.37.0-r35: the base carries 1.37.0-r31 with
#   CVE-2026-140044, CVE-2026-38753, CVE-2026-38754 and CVE-2026-124747;
# - sqlite-libs 3.54.1-r2: the base carries 3.53.4-r0 with CVE-2026-119373,
#   CVE-2026-119374 and CVE-2026-119379, fixed in 3.54.1-r0; 3.54.1-r1 also fixes
#   CVE-2026-119586, 3.54.1-r2 CVE-2026-154739 and CVE-2026-154740;
# - musl and musl-utils 1.2.6-r5: the base carries 1.2.6-r3, which has only the first part
#   of the fix for CVE-2026-107891; 1.2.6-r5 has the rest and fixes OVE-20261229-0001.
# These are the versions the repositories of the base serve, for both platforms.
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
        amd64) arch=x86_64 ;; \
        arm64) arch=aarch64 ;; \
        *) echo "unsupported platform $TARGETARCH" >&2; exit 1 ;; \
    esac; \
    test "$(cat /target/etc/apk/arch)" = "$arch"; \
    apk add --root=/target --arch="$arch" --no-scripts --logfile=no --no-cache --no-interactive \
        "krb5-libs=1.22.5-r0" "libcrypto3=3.5.10-r0" "libssl3=3.5.10-r0" \
        "busybox=1.37.0-r35" "busybox-binsh=1.37.0-r35" "ssl_client=1.37.0-r35" \
        "sqlite-libs=3.54.1-r2" "musl=1.2.6-r5" "musl-utils=1.2.6-r5"; \
    rm -f /target/var/cache/apk/APKINDEX.*

FROM --platform=$BUILDPLATFORM python:3.12.16-alpine3.24@sha256:c5ba3deef00c7758561a0f03c26f44f10589263d40e732b8748e0d1f38f6dd89 AS wheels

ARG TARGETARCH
COPY src/infra/memory/requirements.txt /tmp/requirements.txt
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
    rm -rf /opt/wheels/bin; \
    rm /opt/wheels/grpc/_cython/_credentials/roots.pem

FROM scratch

ARG VERSION=0.0.0
LABEL org.opencontainers.image.title="papaia-memory" \
      org.opencontainers.image.description="Memory of the papAIa stack: entries of the company and of each person for model requests" \
      org.opencontainers.image.vendor="Fidonis GmbH" \
      org.opencontainers.image.source="https://github.com/Fidonis/papaia" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.base.name="docker.io/library/python:3.12.16-alpine3.24" \
      org.opencontainers.image.base.digest="sha256:c5ba3deef00c7758561a0f03c26f44f10589263d40e732b8748e0d1f38f6dd89"

# The base with the fixed Alpine packages (the alpine-fixes stage).
COPY --from=alpine-fixes /target/ /

# Notice files (LICENSE, the runtime components and their full license texts).
COPY LICENSE /usr/share/licenses/papaia-memory/LICENSE
COPY src/infra/memory/THIRD_PARTY_LICENSES.md /usr/share/licenses/papaia-memory/THIRD_PARTY_LICENSES.md
COPY --from=python:3.12.16-alpine3.24@sha256:c5ba3deef00c7758561a0f03c26f44f10589263d40e732b8748e0d1f38f6dd89 /usr/local/lib/python3.12/LICENSE.txt /usr/share/licenses/papaia-memory/texts/Python-2.0.txt
# What the grpcio wheel is built from carries no license text in the wheel.
COPY src/infra/memory/texts/grpc-abseil.txt src/infra/memory/texts/grpc-address_sorting.txt src/infra/memory/texts/grpc-boringssl-fiat.txt src/infra/memory/texts/grpc-boringssl.txt src/infra/memory/texts/grpc-c-ares.txt src/infra/memory/texts/grpc-gcc-runtime-exception.txt src/infra/memory/texts/grpc-protobuf-upb.txt src/infra/memory/texts/grpc-re2.txt src/infra/memory/texts/grpc-utf8_range.txt src/infra/memory/texts/grpc-xxhash.txt src/infra/memory/texts/grpc-zlib.txt /usr/share/licenses/papaia-memory/texts/

# The packages keep their license files in their *.dist-info folders.
COPY --from=wheels /opt/wheels/ /usr/local/lib/python3.12/site-packages/
COPY src/infra/memory/papaia_memory/__init__.py src/infra/memory/papaia_memory/__main__.py src/infra/memory/papaia_memory/audit.py src/infra/memory/papaia_memory/auth.py src/infra/memory/papaia_memory/context.py src/infra/memory/papaia_memory/delivery.py src/infra/memory/papaia_memory/gather.py src/infra/memory/papaia_memory/journal.py src/infra/memory/papaia_memory/journal.sql src/infra/memory/papaia_memory/judge.py src/infra/memory/papaia_memory/migrations.py src/infra/memory/papaia_memory/schema.sql src/infra/memory/papaia_memory/service.py src/infra/memory/papaia_memory/settings.py src/infra/memory/papaia_memory/shared.py src/infra/memory/papaia_memory/store.py src/infra/memory/papaia_memory/teams.py src/infra/memory/papaia_memory/text.py src/infra/memory/papaia_memory/hook_adapter.py src/infra/memory/papaia_memory/exchange.py src/infra/memory/papaia_memory/extproc.py src/ai/litellm/papaia_hooks.py /usr/local/lib/python3.12/site-packages/papaia_memory/

# What the base image sets for Python (python:3.12.16-alpine3.24; its GPG_KEY and
# PYTHON_SHA256 only serve the build of Python and are left out). The version follows the
# base's tag: a test keeps the two alike.
ENV PATH=/usr/local/bin:/usr/local/sbin:/usr/sbin:/usr/bin:/sbin:/bin \
    LANG=C.UTF-8 \
    PYTHON_VERSION=3.12.16 \
    PYTHONDONTWRITEBYTECODE=1
# Not root; compose runs it as the user that owns the configuration directory.
USER 65532:65532
# 8080: `serve`; 9001: `gateway`.
EXPOSE 8080 9001
ENTRYPOINT ["python3", "-I", "-m", "papaia_memory"]
CMD ["--help"]
