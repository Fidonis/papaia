# Third-party components of papaia-memory

This file is part of the image `ghcr.io/fidonis/papaia-memory` and lies there at
`/usr/share/licenses/papaia-memory/THIRD_PARTY_LICENSES.md`, next to the license of
papAIa (`LICENSE`, MIT).

The image holds the package `papaia_memory` of this repository and the Python packages
below, installed unmodified from the wheels pinned by hash in
`src/infra/memory/requirements.txt`. They lie under `/usr/local/lib/python3.12/site-packages/`,
each with its license files in `<package>-<version>.dist-info/licenses/`. The libraries are
loaded by the Python process (dynamic linking); none is changed.

| Component | Version | License | Full text in the image |
|---|---|---|---|
| Base image `python:3.12.16-alpine3.24` (`sha256:c5ba3deef00c7758561a0f03c26f44f10589263d40e732b8748e0d1f38f6dd89`) | 3.12.16 | see the rows below | |
| CPython | 3.12.16 | Python-2.0 (PSF-2.0 and the earlier Python licenses) | `/usr/share/licenses/papaia-memory/texts/Python-2.0.txt` |
| Alpine Linux 3.24 packages of the base image (musl, OpenSSL, among others) | as installed (`apk info`) | per package, among them MIT, Apache-2.0, GPL-2.0 and BSD licenses | sources and license data published by Alpine Linux (<https://pkgs.alpinelinux.org/>) |
| psycopg | 3.3.8 | LGPL-3.0-only | `psycopg-3.3.8.dist-info/licenses/LICENSE.txt` |
| psycopg-binary | 3.3.8 | LGPL-3.0-only | `psycopg_binary-3.3.8.dist-info/licenses/LICENSE.txt` |
| libraries bundled in the psycopg-binary wheel (`psycopg_binary.libs/`): libpq, OpenSSL, MIT Kerberos, OpenLDAP, Cyrus SASL, keyutils, com_err | as bundled by psycopg-binary 3.3.8 | PostgreSQL, Apache-2.0, MIT, OLDAP-2.8, BSD-style (Cyrus SASL), LGPL-2.1-or-later, MIT | published with the sources of psycopg-binary and of each library |
| typing-extensions | 4.16.0 | PSF-2.0 | `typing_extensions-4.16.0.dist-info/licenses/LICENSE` |

psycopg is used as an unmodified library; under LGPL-3.0 its sources are those of the
pinned release (<https://github.com/psycopg/psycopg>), and the image may be rebuilt with
another version of it by changing `requirements.txt`.
