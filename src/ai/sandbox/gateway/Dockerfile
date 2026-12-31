# papaia-sandbox: the gateway of the sandbox, the MCP server and file endpoints a person of
# the workplace reaches (docker-compose.yml one folder up, docs/sandbox.md, ADR 0061). It
# runs no code; the runtime is the image of src/ai/sandbox/executor.
#
# Built by tools/build-images from the files listed for it in compat/own-images.yaml,
# nothing else is in the build context. The build is reproducible: the same inputs give
# the same digest, which the compose file pins. Built like papaia-websearch
# (src/ai/websearch/Dockerfile describes the stages and the Alpine fixes).
FROM python:3.12.16-alpine3.24@sha256:c5ba3deef00c7758561a0f03c26f44f10589263d40e732b8748e0d1f38f6dd89 AS alpine-base

FROM --platform=$BUILDPLATFORM python:3.12.16-alpine3.24@sha256:c5ba3deef00c7758561a0f03c26f44f10589263d40e732b8748e0d1f38f6dd89 AS alpine-fixes
ARG TARGETARCH
COPY --from=alpine-base / /target/
# The last lines make the folders of the audit outbox and of the control socket, owned by
# the image's user: a new volume takes its owner and mode from them.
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
    rm -f /target/var/cache/apk/APKINDEX.*; \
    mkdir -m 0700 /target/var/lib/papaia-sandbox; \
    mkdir -m 0750 -p /target/run/papaia-sandbox; \
    chown 65532:65532 /target/var/lib/papaia-sandbox /target/run/papaia-sandbox; \
    touch -d @0 /target/var/lib/papaia-sandbox /target/run/papaia-sandbox

FROM --platform=$BUILDPLATFORM python:3.12.16-alpine3.24@sha256:c5ba3deef00c7758561a0f03c26f44f10589263d40e732b8748e0d1f38f6dd89 AS wheels

ARG TARGETARCH
COPY src/ai/sandbox/gateway/requirements.txt /tmp/requirements.txt
COPY tools/vendor/papaia-kit/0.6.0/papaia_kit-0.6.0-py3-none-any.whl /tmp/vendor/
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
LABEL org.opencontainers.image.title="papaia-sandbox" \
      org.opencontainers.image.description="Sandbox of the papAIa workplace: MCP server and file endpoints for code execution" \
      org.opencontainers.image.vendor="Fidonis GmbH" \
      org.opencontainers.image.source="https://github.com/Fidonis/papaia" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.base.name="docker.io/library/python:3.12.16-alpine3.24" \
      org.opencontainers.image.base.digest="sha256:c5ba3deef00c7758561a0f03c26f44f10589263d40e732b8748e0d1f38f6dd89"

# The base with the fixed Alpine packages (the alpine-fixes stage).
COPY --from=alpine-fixes /target/ /

# Notice files (LICENSE, the runtime components and their full license texts).
COPY LICENSE /usr/share/licenses/papaia-sandbox/LICENSE
COPY src/ai/sandbox/gateway/THIRD_PARTY_LICENSES.md /usr/share/licenses/papaia-sandbox/THIRD_PARTY_LICENSES.md
COPY --from=python:3.12.16-alpine3.24@sha256:c5ba3deef00c7758561a0f03c26f44f10589263d40e732b8748e0d1f38f6dd89 /usr/local/lib/python3.12/LICENSE.txt /usr/share/licenses/papaia-sandbox/texts/Python-2.0.txt

# The packages keep their license files in their *.dist-info folders.
COPY --from=wheels /opt/wheels/ /usr/local/lib/python3.12/site-packages/
COPY src/ai/sandbox/protocol.py src/ai/sandbox/gateway/gateway.py /opt/papaia-sandbox/

# What the base image sets for Python (python:3.12.16-alpine3.24; its GPG_KEY and
# PYTHON_SHA256 only serve the build of Python and are left out). SANDBOX_VERSION is the
# core's version, which the server names itself with (serverInfo).
ENV PATH=/usr/local/bin:/usr/local/sbin:/usr/sbin:/usr/bin:/sbin:/bin \
    LANG=C.UTF-8 \
    PYTHON_VERSION=3.12.16 \
    PYTHONDONTWRITEBYTECODE=1 \
    SANDBOX_VERSION="${VERSION}"
USER 65532:65532
EXPOSE 8443
ENTRYPOINT ["python3", "-I", "/opt/papaia-sandbox/gateway.py"]
CMD ["serve"]
