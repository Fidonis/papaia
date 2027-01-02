# Third-party components of papaia-sandbox-executor

This file is part of the image `ghcr.io/fidonis/papaia-sandbox-executor` and lies there at
`/usr/share/licenses/papaia-sandbox-executor/THIRD_PARTY_LICENSES.md`, next to the license
of papAIa (`LICENSE`, MIT).

The image holds the programs of `src/ai/sandbox/executor/` of this repository (under
`/opt/papaia-sandbox/`) and the Python packages below, installed from the wheels pinned by
hash in `src/ai/sandbox/executor/requirements.txt`. They lie under
`/usr/local/lib/python3.12/site-packages/`, each with its license files in
`<package>-<version>.dist-info/`, which also name the libraries built into its binaries.
No code is changed. Left out of the installed packages: command line scripts, the test
folders of pandas and matplotlib, and the Type 1 fonts of reportlab, among them the
DarkGarden font (GPL-2.0 with font exception). The Python files are compiled to bytecode.

| Component | Version | License | Full text in the image |
|---|---|---|---|
| Base image `python:3.12.16-slim-trixie` (`sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b`) | 3.12.16 | see the rows below | |
| CPython | 3.12.16 | Python-2.0 (PSF-2.0 and the earlier Python licenses) | `/usr/share/licenses/papaia-sandbox-executor/texts/Python-2.0.txt` |
| Debian 13 (trixie) packages of the base image | as installed (`dpkg-query -W`) | per package, among them GPL-2.0, GPL-3.0, LGPL-2.1, MIT and BSD licenses | `/usr/share/doc/<package>/copyright` |
| NumPy | 2.6.0 | BSD-3-Clause AND 0BSD AND MIT AND CC0-1.0 | `numpy-2.6.0.dist-info/licenses/` |
| OpenBLAS with LAPACK, bundled in the NumPy wheel | as bundled | BSD-3-Clause, BSD-3-Clause-Open-MPI | `numpy-2.6.0.dist-info/licenses/LICENSE.txt` |
| GCC runtime library in the OpenBLAS binary of the NumPy wheel | as bundled | GPL-3.0-or-later WITH GCC-exception-3.1 | `numpy-2.6.0.dist-info/licenses/LICENSE.txt` |
| pandas | 3.1.2 | BSD-3-Clause | `pandas-3.1.2.dist-info/licenses/` |
| Matplotlib | 3.11.2 | Matplotlib license (PSF-2.0 based) | `matplotlib-3.11.2.dist-info/LICENSE` |
| In the Matplotlib wheel: FreeType (used under the FreeType License, FTL), HarfBuzz (MIT-Modern-Variant), libraqm (MIT), SheenBidi (Apache-2.0), Qhull (Qhull license) | as bundled | as named | `matplotlib-3.11.2.dist-info/LICENSE` |
| Fonts of Matplotlib: DejaVu (Bitstream Vera license), STIX (OFL-1.1), Computer Modern (BaKoMa Fonts Licence), Last Resort (OFL-1.1) | as bundled | as named | `matplotlib-3.11.2.dist-info/LICENSE`, `matplotlib/mpl-data/fonts/ttf/` |
| Pillow | 13.0.0 | MIT-CMU | `pillow-13.0.0.dist-info/licenses/LICENSE` |
| In the Pillow wheel: libavif and OpenJPEG (BSD-2-Clause), brotli, Little CMS, HarfBuzz and libraqm (MIT), FreeType (used under the FreeType License, FTL), libjpeg-turbo (IJG, BSD-3-Clause), liblzma (0BSD), libpng (libpng-2.0), libtiff (libtiff license), libwebp (BSD-3-Clause), libxcb and libXau (MIT/X11), zstd (used under BSD-3-Clause), zlib (Zlib) | as bundled | as named | `pillow-13.0.0.dist-info/licenses/LICENSE` |
| Portions of this software are copyright of the FreeType Project (<https://freetype.org>). All rights reserved. | | FTL | |
| ReportLab | 5.2.0 | BSD-3-Clause | `reportlab-5.2.0.dist-info/licenses/LICENSE` |
| Fonts Vera of ReportLab | as bundled | Bitstream Vera license | `reportlab/fonts/bitstream-vera-license.txt` |
| charset-normalizer | 3.5.3 | MIT | `charset_normalizer-3.5.3.dist-info/` |
| pypdf | 7.4.2 | BSD-3-Clause | `pypdf-7.4.2.dist-info/` |
| openpyxl | 3.1.5 | MIT | `openpyxl-3.1.5.dist-info/` |
| et-xmlfile | 2.0.0 | MIT | `et_xmlfile-2.0.0.dist-info/` |
| contourpy | 1.4.0 | BSD-3-Clause | `contourpy-1.4.0.dist-info/` |
| cycler | 0.12.1 | BSD-3-Clause | `cycler-0.12.1.dist-info/` |
| fonttools | 4.69.1 | MIT | `fonttools-4.69.1.dist-info/` |
| kiwisolver | 1.5.1 | BSD-3-Clause | `kiwisolver-1.5.1.dist-info/` |
| pyparsing | 3.3.4 | MIT | `pyparsing-3.3.4.dist-info/` |
| packaging | 26.3 | Apache-2.0 OR BSD-2-Clause | `packaging-26.3.dist-info/` |
| python-dateutil | 4.0.0 | BSD-3-Clause | `python_dateutil-4.0.0.dist-info/` |
| tzdata | 2026.6 | Apache-2.0 | `tzdata-2026.6.dist-info/` |

The Debian packages are used as installed by the base image, with the security fixes of
the Dockerfile; their sources are published by Debian (<https://sources.debian.org/>).
