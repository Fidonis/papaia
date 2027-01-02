# papaia-sandbox-executor: the runtime of the sandbox, where code written by a model runs
# (docker-compose.yml one folder up, docs/sandbox.md, ADR 0061). The image holds the
# supervisor and the libraries code finds; no secret, no configuration, no platform library.
#
# Built by tools/build-images from the files listed for it in compat/own-images.yaml,
# nothing else is in the build context. The build is reproducible: the same inputs give
# the same digest, which the compose file pins.
#
# Debian, not Alpine: matplotlib has no wheel for musl on arm64. The wheels are pinned by
# hash (requirements.txt). The wheels stage runs on the build platform, unpacks the wheels
# of the target platform and compiles their Python files (bytecode is the same on every
# architecture, and hash-based, so it does not carry a time): each run is a new interpreter
# and would otherwise compile them again. Removed: command line scripts, the test folders
# of pandas and matplotlib, and reportlab's Type 1 fonts, among them DarkGarden (GPL).
#
# The final stage only copies files onto the pinned base image. Debian security fixes the
# pinned base does not carry yet: CVE-2026-124851 (libzstd1), CVE-2026-85091 (zlib1g),
# CVE-2026-107494 and CVE-2026-124709 (OpenSSL), CVE-2026-136270 (glibc) and
# CVE-2026-150246 (shadow); src/infra/extract/Dockerfile describes the debian-fixes stage.
FROM python:3.12.16-slim-trixie@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b AS debian-base

FROM --platform=$BUILDPLATFORM python:3.12.16-slim-trixie@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b AS debian-fixes
ARG TARGETARCH
COPY --from=debian-base / /target/
WORKDIR /debs
RUN set -eu; \
    dpkg --add-architecture "$TARGETARCH"; \
    apt-get update; \
    mkdir /out; \
    chown _apt /debs; \
    apt-get download \
        "libzstd1:$TARGETARCH=1.5.7+dfsg-1+deb13u1" \
        "zlib1g:$TARGETARCH=1:1.3.dfsg+really1.3.1-1+deb13u1" \
        "libssl3t64:$TARGETARCH=3.5.10-1~deb13u1" \
        "openssl:$TARGETARCH=3.5.10-1~deb13u1" \
        "openssl-provider-legacy:$TARGETARCH=3.5.10-1~deb13u1" \
        "libc6:$TARGETARCH=2.41-12+deb13u6" \
        "libc-bin:$TARGETARCH=2.41-12+deb13u6" \
        "passwd:$TARGETARCH=1:4.17.5-0+deb13u1" \
        "login.defs=1:4.17.5-0+deb13u1"; \
    dpkg --root=/target --force-script-chrootless --install /debs/*.deb; \
    for pkg in "libzstd1:$TARGETARCH" "zlib1g:$TARGETARCH" "libssl3t64:$TARGETARCH" \
            "openssl:$TARGETARCH" "openssl-provider-legacy:$TARGETARCH" "libc6:$TARGETARCH" \
            "libc-bin:$TARGETARCH" "passwd:$TARGETARCH" login.defs; do \
        dpkg-query --admindir=/target/var/lib/dpkg --listfiles "$pkg" > "/debs/$pkg.files"; \
        while read -r path; do \
            if [ -L "/target$path" ] || [ -f "/target$path" ]; then cp -a --parents "/target$path" /out/; fi; \
        done < "/debs/$pkg.files"; \
        info=/target/var/lib/dpkg/info/"$pkg"; \
        if [ ! -e "$info.list" ]; then info=/target/var/lib/dpkg/info/"${pkg%%:*}"; fi; \
        cp -a --parents "$info".* /out/; \
    done; \
    cp -a --parents /target/var/lib/dpkg/status /out/; \
    mkdir -p /out/target/run/papaia-sandbox; \
    chmod 0750 /out/target/run/papaia-sandbox; \
    chown 65532:65532 /out/target/run/papaia-sandbox; \
    touch -d @0 /out/target/run/papaia-sandbox; \
    rm -rf /var/lib/apt/lists/*

FROM --platform=$BUILDPLATFORM python:3.12.16-slim-trixie@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b AS wheels

ARG TARGETARCH
COPY src/ai/sandbox/executor/requirements.txt /tmp/requirements.txt
RUN set -eu; \
    case "$TARGETARCH" in \
        amd64) arch=x86_64 ;; \
        arm64) arch=aarch64 ;; \
        *) echo "unsupported platform $TARGETARCH" >&2; exit 1 ;; \
    esac; \
    pip install --no-cache-dir --root-user-action=ignore --disable-pip-version-check \
        --require-hashes --only-binary=:all: --no-deps --no-compile \
        --platform "manylinux_2_28_${arch}" --platform "manylinux_2_27_${arch}" \
        --platform "manylinux_2_24_${arch}" --platform "manylinux2014_${arch}" \
        --implementation cp --python-version 3.12 \
        --target /opt/wheels -r /tmp/requirements.txt; \
    rm -rf /opt/wheels/bin /opt/wheels/pandas/tests /opt/wheels/matplotlib/tests; \
    rm /opt/wheels/reportlab/fonts/*.pfb; \
    rm /opt/wheels/reportlab/fonts/DarkGarden*; \
    PYTHONHASHSEED=0 python -m compileall -q -j 1 --invalidation-mode unchecked-hash \
        -s /opt/wheels -p /usr/local/lib/python3.12/site-packages /opt/wheels

FROM python:3.12.16-slim-trixie@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b

ARG VERSION=0.0.0
LABEL org.opencontainers.image.title="papaia-sandbox-executor" \
      org.opencontainers.image.description="Runtime of the papAIa sandbox: code execution without network and privilege" \
      org.opencontainers.image.vendor="Fidonis GmbH" \
      org.opencontainers.image.source="https://github.com/Fidonis/papaia" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.base.name="docker.io/library/python:3.12.16-slim-trixie" \
      org.opencontainers.image.base.digest="sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b"

# The fixed Debian packages and the folder of the control socket (the debian-fixes stage).
COPY --from=debian-fixes /out/target/ /

# Notice files (LICENSE, the runtime components and their full license texts).
COPY LICENSE /usr/share/licenses/papaia-sandbox-executor/LICENSE
COPY src/ai/sandbox/executor/THIRD_PARTY_LICENSES.md /usr/share/licenses/papaia-sandbox-executor/THIRD_PARTY_LICENSES.md
COPY --from=python:3.12.16-slim-trixie@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b /usr/local/lib/python3.12/LICENSE.txt /usr/share/licenses/papaia-sandbox-executor/texts/Python-2.0.txt

# The packages keep their license files in their *.dist-info folders.
COPY --from=wheels /opt/wheels/ /usr/local/lib/python3.12/site-packages/
COPY src/ai/sandbox/protocol.py src/ai/sandbox/executor/executor.py src/ai/sandbox/executor/runner.py \
    src/ai/sandbox/executor/lockdown.py src/ai/sandbox/executor/documents.py \
    src/ai/sandbox/executor/compare.py src/ai/sandbox/executor/ooxml.py /opt/papaia-sandbox/

ENV PYTHONDONTWRITEBYTECODE=1
USER 65532:65532
ENTRYPOINT ["python3", "-I", "/opt/papaia-sandbox/executor.py"]
