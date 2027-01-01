# papaia-websearch: web search for a person of the workplace, an MCP server over the search
# engine of the stack (docker-compose.yml next to this file, docs/web-search.md).
#
# Built by tools/build-images from the files listed for it in compat/own-images.yaml,
# nothing else is in the build context. The build is reproducible: the same inputs give
# the same digest, which the compose file pins.
#
# The Python packages are wheels pinned by hash (requirements.txt), papaia-kit from the
# release wheel vendored in tools/vendor. The first stage runs on the build platform and
# only unpacks the wheels of the target platform, without compiling or running them, so the
# amd64 and the arm64 variant are built the same way on any host and without emulation.
# The final stage only copies files.
#
# The final stage starts from scratch and copies the whole file system of the alpine-fixes
# stage: the base with the fixed Alpine packages in it, the same versions as papaia-audit
# (src/infra/audit/Dockerfile names the advisories). apk removes the files of the version it
# replaces, so no file of an older package stays behind. Because the image does not start
# from the base image, the final stage sets the base's environment itself. Remove the
# alpine-fixes stage and start the final stage from the base once the base digest carries
# these versions.
FROM python:3.12.16-alpine3.24@sha256:c5ba3deef00c7758561a0f03c26f44f10589263d40e732b8748e0d1f38f6dd89 AS alpine-base

FROM --platform=$BUILDPLATFORM python:3.12.16-alpine3.24@sha256:c5ba3deef00c7758561a0f03c26f44f10589263d40e732b8748e0d1f38f6dd89 AS alpine-fixes
ARG TARGETARCH
COPY --from=alpine-base / /target/
# The last lines make the folder of the audit outbox, owned by the image's user: a new
# volume takes its owner and mode from it.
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
    mkdir -m 0700 /target/var/lib/papaia-websearch; \
    chown 65532:65532 /target/var/lib/papaia-websearch; \
    touch -d @0 /target/var/lib/papaia-websearch

FROM --platform=$BUILDPLATFORM python:3.12.16-alpine3.24@sha256:c5ba3deef00c7758561a0f03c26f44f10589263d40e732b8748e0d1f38f6dd89 AS wheels

ARG TARGETARCH
COPY src/ai/websearch/requirements.txt /tmp/requirements.txt
COPY tools/vendor/papaia-kit/0.7.0/papaia_kit-0.7.0-py3-none-any.whl /tmp/vendor/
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
LABEL org.opencontainers.image.title="papaia-websearch" \
      org.opencontainers.image.description="Web search of the papAIa workplace: an MCP server over the search engine of the stack" \
      org.opencontainers.image.vendor="Fidonis GmbH" \
      org.opencontainers.image.source="https://github.com/Fidonis/papaia" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.base.name="docker.io/library/python:3.12.16-alpine3.24" \
      org.opencontainers.image.base.digest="sha256:c5ba3deef00c7758561a0f03c26f44f10589263d40e732b8748e0d1f38f6dd89"

# The base with the fixed Alpine packages (the alpine-fixes stage).
COPY --from=alpine-fixes /target/ /

# Notice files (LICENSE, the runtime components and their full license texts).
COPY LICENSE /usr/share/licenses/papaia-websearch/LICENSE
COPY src/ai/websearch/THIRD_PARTY_LICENSES.md /usr/share/licenses/papaia-websearch/THIRD_PARTY_LICENSES.md
COPY --from=python:3.12.16-alpine3.24@sha256:c5ba3deef00c7758561a0f03c26f44f10589263d40e732b8748e0d1f38f6dd89 /usr/local/lib/python3.12/LICENSE.txt /usr/share/licenses/papaia-websearch/texts/Python-2.0.txt

# The packages keep their license files in their *.dist-info folders.
COPY --from=wheels /opt/wheels/ /usr/local/lib/python3.12/site-packages/
COPY src/ai/websearch/websearch.py /opt/papaia-websearch/websearch.py

# What the base image sets for Python (python:3.12.16-alpine3.24; its GPG_KEY and
# PYTHON_SHA256 only serve the build of Python and are left out). The version follows the
# base's tag: a test keeps the two alike. WEBSEARCH_VERSION is the core's version, which the
# server names itself with (serverInfo).
ENV PATH=/usr/local/bin:/usr/local/sbin:/usr/sbin:/usr/bin:/sbin:/bin \
    LANG=C.UTF-8 \
    PYTHON_VERSION=3.12.16 \
    PYTHONDONTWRITEBYTECODE=1 \
    WEBSEARCH_VERSION="${VERSION}"
USER 65532:65532
EXPOSE 8443
ENTRYPOINT ["python3", "-I", "/opt/papaia-websearch/websearch.py"]
CMD ["serve"]
