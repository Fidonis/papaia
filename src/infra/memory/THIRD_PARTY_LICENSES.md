# Third-party components of papaia-memory

This file is part of the image `ghcr.io/fidonis/papaia-memory` and lies there at
`/usr/share/licenses/papaia-memory/THIRD_PARTY_LICENSES.md`, next to the license of
papAIa (`LICENSE`, MIT).

The image holds the package `papaia_memory` of this repository (with the memory hook
`src/ai/litellm/papaia_hooks.py` next to it) and the Python packages
below, installed unmodified from the wheels pinned by hash in
`src/infra/memory/requirements.txt`. They lie under `/usr/local/lib/python3.12/site-packages/`,
each with its license files in `<package>-<version>.dist-info/licenses/` unless the table
names another place. The libraries are loaded by the Python process (dynamic linking); none
is changed.

| Component | Version | License | Full text in the image |
|---|---|---|---|
| Base image `python:3.12.16-alpine3.24` (`sha256:c5ba3deef00c7758561a0f03c26f44f10589263d40e732b8748e0d1f38f6dd89`) | 3.12.16 | see the rows below | |
| CPython | 3.12.16 | Python-2.0 (PSF-2.0 and the earlier Python licenses) | `/usr/share/licenses/papaia-memory/texts/Python-2.0.txt` |
| Alpine Linux 3.24 packages of the base image (musl, OpenSSL, among others) | as installed (`apk info`) | per package, among them MIT, Apache-2.0, GPL-2.0 and BSD licenses | sources and license data published by Alpine Linux (<https://pkgs.alpinelinux.org/>) |
| psycopg | 3.3.8 | LGPL-3.0-only | `psycopg-3.3.8.dist-info/licenses/LICENSE.txt` |
| psycopg-binary | 3.3.8 | LGPL-3.0-only | `psycopg_binary-3.3.8.dist-info/licenses/LICENSE.txt` |
| libraries bundled in the psycopg-binary wheel (`psycopg_binary.libs/`): libpq, OpenSSL, MIT Kerberos, OpenLDAP, Cyrus SASL, keyutils, com_err | as bundled by psycopg-binary 3.3.8 | PostgreSQL, Apache-2.0, MIT, OLDAP-2.8, BSD-style (Cyrus SASL), LGPL-2.1-or-later, MIT | published with the sources of psycopg-binary and of each library |
| typing-extensions | 4.16.0 | PSF-2.0 | `typing_extensions-4.16.0.dist-info/licenses/LICENSE` |
| grpcio | 1.86.1 | Apache-2.0 | `grpcio-1.86.1.dist-info/licenses/LICENSE` |
| libraries built into the grpcio wheel: BoringSSL, Abseil, RE2, c-ares, zlib, upb, xxHash and the GCC C++ runtime, among others | as built into grpcio 1.86.1 | Apache-2.0, ISC, MIT, BSD-style, Zlib, GPL-3.0-or-later WITH GCC-exception-3.1 | published with the sources of gRPC and of each library |
| root certificates shipped with grpcio (`grpc/_cython/_credentials/roots.pem`) | as bundled | MPL-2.0 | `grpcio-1.86.1.dist-info/licenses/LICENSE` |
| xds-protos (Python code generated from the protocol files of Envoy, xDS, UDPA, protoc-gen-validate, CEL, OpenCensus and OpenTelemetry) | 1.86.1 | Apache-2.0 | the wheel carries no copy; the text of the license is in `grpcio-1.86.1.dist-info/licenses/LICENSE` |
| protobuf | 7.37.1 | BSD-3-Clause | `protobuf-7.37.1.dist-info/LICENSE` |
| httpx | 0.28.1 | BSD-3-Clause | `httpx-0.28.1.dist-info/licenses/LICENSE.md` |
| httpcore | 1.0.9 | BSD-3-Clause | `httpcore-1.0.9.dist-info/licenses/LICENSE.md` |
| h11 | 0.16.0 | MIT | `h11-0.16.0.dist-info/licenses/LICENSE.txt` |
| anyio | 4.16.0 | MIT | `anyio-4.16.0.dist-info/licenses/LICENSE` |
| idna | 3.22 | BSD-3-Clause | `idna-3.22.dist-info/licenses/LICENSE.md` |
| certifi (root certificates of Mozilla) | 2026.11.20 | MPL-2.0 | `certifi-2026.11.20.dist-info/licenses/LICENSE` |

psycopg is used as an unmodified library; under LGPL-3.0 its sources are those of the
pinned release (<https://github.com/psycopg/psycopg>), and the image may be rebuilt with
another version of it by changing `requirements.txt`.
