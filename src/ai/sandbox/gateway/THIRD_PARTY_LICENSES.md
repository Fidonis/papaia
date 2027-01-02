# Third-party components of papaia-sandbox

This file is part of the image `ghcr.io/fidonis/papaia-sandbox` and lies there at
`/usr/share/licenses/papaia-sandbox/THIRD_PARTY_LICENSES.md`, next to the license of
papAIa (`LICENSE`, MIT).

The image holds the programs `gateway.py` and `protocol.py` of this repository and the Python packages
below, installed unmodified from the wheels pinned by hash in
`src/ai/sandbox/gateway/requirements.txt`. They lie under `/usr/local/lib/python3.12/site-packages/`,
each with its license files in `<package>-<version>.dist-info/licenses/`. The libraries are
loaded by the Python process (dynamic linking); none is changed.

| Component | Version | License | Full text in the image |
|---|---|---|---|
| Base image `python:3.12.16-alpine3.24` (`sha256:c5ba3deef00c7758561a0f03c26f44f10589263d40e732b8748e0d1f38f6dd89`) | 3.12.16 | see the rows below | |
| CPython | 3.12.16 | Python-2.0 (PSF-2.0 and the earlier Python licenses) | `/usr/share/licenses/papaia-sandbox/texts/Python-2.0.txt` |
| Alpine Linux 3.24 packages of the base image (musl, OpenSSL, among others) | as installed (`apk info`) | per package, among them MIT, Apache-2.0, GPL-2.0 and BSD licenses | sources and license data published by Alpine Linux (<https://pkgs.alpinelinux.org/>) |
| cryptography | 50.0.2 | Apache-2.0 OR BSD-3-Clause | `cryptography-50.0.2.dist-info/licenses/` |
| GCC runtime library bundled in the cryptography and rpds-py wheels (`libgcc_s`) | as bundled | GPL-3.0-or-later WITH GCC-exception-3.1 | published with the sources of GCC |
| cffi | 2.1.1 | MIT-0 | `cffi-2.1.1.dist-info/licenses/LICENSE` |
| pycparser | 3.12 | BSD-3-Clause | `pycparser-3.12.dist-info/licenses/LICENSE` |
| jsonschema | 4.26.0 | MIT | `jsonschema-4.26.0.dist-info/licenses/COPYING` |
| jsonschema-specifications | 2025.9.1 | MIT | `jsonschema_specifications-2025.9.1.dist-info/licenses/COPYING` |
| referencing | 0.37.0 | MIT | `referencing-0.37.0.dist-info/licenses/COPYING` |
| attrs | 26.1.0 | MIT | `attrs-26.1.0.dist-info/licenses/LICENSE` |
| rpds-py | 2026.9.1 | MIT | `rpds_py-2026.9.1.dist-info/licenses/LICENSE` |
| typing-extensions | 4.16.0 | PSF-2.0 | `typing_extensions-4.16.0.dist-info/licenses/LICENSE` |
| papaia-kit | 0.7.0 | MIT | `papaia_kit-0.7.0.dist-info/licenses/LICENSE` |
| PyJWT | 2.15.1 | MIT | `pyjwt-2.15.1.dist-info/licenses/LICENSE` |
| PyYAML | 6.0.3 | MIT | `pyyaml-6.0.3.dist-info/licenses/LICENSE` |
| Fonts Manrope, IBM Plex Sans and IBM Plex Mono inside the papaia-kit wheel (the server does not use them) | as bundled | OFL-1.1 | `/usr/local/lib/python3.12/site-packages/papaia_kit/_data/tokens/licenses/OFL-1.1-*.txt` |
| Icons inside the papaia-kit wheel, from Lucide and papaia-manager (the server does not use them) | as bundled | ISC, MIT | `/usr/local/lib/python3.12/site-packages/papaia_kit/_data/tokens/licenses/ISC-Lucide.txt`, `/usr/local/lib/python3.12/site-packages/papaia_kit/_data/tokens/licenses/MIT-papaia-manager.txt` |
