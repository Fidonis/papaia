# Third-party licenses

This file documents the container images bundled with papAIa and their
upstream licenses. It is **manually maintained** — update this file whenever an
`image:` reference in `src/**/docker-compose.yml` changes or a new service is
added.

Images that carry a copyleft or source-available license (AGPL, GPL, SSPL,
RSAL, …) are used strictly as **network services**: papAIa connects to them
over localhost/Docker networking and does not incorporate their source code.
This is legally distinct from embedding copyleft code in the project itself.

The CI workflow [`.github/workflows/license-check.yml`](.github/workflows/license-check.yml)
verifies that every image referenced by a compose file under `src/` appears in
this file. Adding a new service without updating this file will fail the check.

Add-ons ship their own compose files in their own repositories and document
their images there; the table below covers the Core only.

---

## Container images

| Image | Version | License | Compose file | Notes |
|---|---|---|---|---|
| `quay.io/keycloak/keycloak` | 26.7.0 | Apache-2.0 | `infra/keycloak` | |
| `postgres` | 18.3 | PostgreSQL License | `infra/keycloak`, `infra/me`, `infra/connect` | Keycloak database; preference store database `prefs-db` (profile `me`); connection registry database `connect-db` (profile `connect`) |
| `postgres` | 17.12-alpine3.24 (digest-pinned) | PostgreSQL License | `infra/audit` | audit store database `papaia-audit-db` (profile `audit`) |
| `postgres` | 18.3-alpine (digest-pinned) | PostgreSQL License | `infra/work` | workplace database `work-db` (profile `work`) |
| `jc21/nginx-proxy-manager` | 2.15.1 | MIT | `infra/nginx` | |
| `quay.io/oauth2-proxy/oauth2-proxy` | v7.15.6 | MIT | `infra/nginx`, `infra/oauth2-proxy` | admin-UI sidecar + standalone gateway |
| `boky/postfix` | 5.1.0-alpine | MIT | `infra/smtp-relay` | optional mail relay (profile `smtp`); the image bundles Postfix (IPL-1.0 or EPL-2.0), OpenDKIM and rsyslog (GPL-3.0-or-later among others), used as network service |
| `haproxy` | 3.2.26-alpine | GPL-2.0 | `infra/link-gateway`, `ai/rag`, `manager` | mTLS link gateway between the nodes of a distributed installation (profile `link-gateway`, not in the include list), the TLS bridges `qdrant-mcp-tls` and `qdrant-ingest-tls` in front of the search server and the ingester's tool server (profile `rag`) and `manager-tls` in front of the manager's API (profile `manager`); its include files are LGPL-2.1; used as network service, unmodified |
| `ghcr.io/fidonis/papaia-manager` | 1.14.1 | MIT | `manager` | Fidonis-maintained add-on management UI |
| `ghcr.io/fidonis/papaia-me` | 0.5.0 | MIT | `infra/me` | Fidonis-maintained personal area `me-web` and preference store `prefs` (profile `me`, ADR 0020); the store's database is the `postgres` image listed above |
| `ghcr.io/fidonis/papaia-connect` | 0.3.0 | MIT | `infra/connect` | Fidonis-maintained connection registry `connect` and its migration step `connect-migrate` (profile `connect`, ADR 0021); its database is the `postgres` image listed above |
| `openbao/openbao` | 2.7.4 (digest-pinned) | MPL-2.0 | `infra/connect` | key service `connect-keyservice` of the connection registry (profile `connect-keyservice`, ADR 0062): the Transit engine holds the master key and the key of the journal; unmodified, used as a network service on an internal network |
| `ghcr.io/fidonis/papaia-work-web` | 0.6.0 | MIT | `infra/work` | Fidonis-maintained workplace interface `work-web` (profile `work`) |
| `ghcr.io/fidonis/papaia-work-bff` | 0.6.0 | MIT | `infra/work` | Fidonis-maintained workplace backend `papaia-work-bff`: sign-in, conversations, tools and model calls (profile `work`); its database is the `postgres` image `18.3-alpine` listed above |
| `ghcr.io/fidonis/papaia-egress` | 1.16.1 | MIT | `infra/egress` | own image of the core (`compat/own-images.yaml`): the egress proxy on `python:3.12.16-slim-trixie`; CPython is PSF-2.0, the Debian packages keep their copyright files in the image; notice files under `/usr/share/licenses/papaia-egress/` |
| `ghcr.io/fidonis/papaia-lifecycle` | 1.16.1 | MIT | `infra/lifecycle` | own image of the core (`compat/own-images.yaml`): the lifecycle service on `python:3.12.16-slim-trixie`; CPython is PSF-2.0, OpenSSL Apache-2.0, the Debian packages keep their copyright files in the image; notice files under `/usr/share/licenses/papaia-lifecycle/` |
| `ghcr.io/fidonis/papaia-audit` | 1.16.1 | MIT | `infra/audit` | own image of the core (`compat/own-images.yaml`): the audit store service and its schema step (profile `audit`) on `python:3.12.16-alpine3.24`; carries psycopg and psycopg-binary (LGPL-3.0-only, unmodified libraries; the wheel bundles libpq, OpenSSL and further libraries), cryptography (Apache-2.0 OR BSD-3-Clause), cffi (MIT-0), pycparser (BSD-3-Clause), jsonschema, jsonschema-specifications, referencing, attrs and rpds-py (MIT), typing-extensions (PSF-2.0); notice files under `/usr/share/licenses/papaia-audit/` |
| `ghcr.io/fidonis/papaia-memory` | 1.16.1 | MIT | `infra/memory` | own image of the core (`compat/own-images.yaml`): the memory of persons, teams and the company, its schema step (profile `memory`) and the memory behind agentgateway (command `gateway`) on `python:3.12.16-alpine3.24`; carries psycopg and psycopg-binary (LGPL-3.0-only, unmodified libraries; the wheel bundles libpq, OpenSSL and further libraries), grpcio and xds-protos (Apache-2.0; grpcio is built with BoringSSL, Abseil, RE2, c-ares, zlib and further libraries, whose texts lie in the image; its root certificate file is left out), protobuf, httpx, httpcore and idna (BSD-3-Clause), h11 and anyio (MIT) and typing-extensions (PSF-2.0); notice files under `/usr/share/licenses/papaia-memory/` |
| `ghcr.io/fidonis/papaia-websearch` | 1.16.1 | MIT | `ai/websearch` | own image of the core (`compat/own-images.yaml`): the web search server of the workplace (profile `web-search-mcp`) on `python:3.12.16-alpine3.24`; carries papaia-kit (MIT, with fonts under OFL-1.1 and icons under ISC and MIT), PyJWT and PyYAML (MIT), cryptography (Apache-2.0 OR BSD-3-Clause), cffi (MIT-0), pycparser (BSD-3-Clause), jsonschema, jsonschema-specifications, referencing, attrs and rpds-py (MIT), typing-extensions (PSF-2.0); notice files under `/usr/share/licenses/papaia-websearch/` |
| `ghcr.io/fidonis/papaia-sandbox` | 1.16.1 | MIT | `ai/sandbox` | own image of the core (`compat/own-images.yaml`): the gateway of the code sandbox (profile `sandbox`) on `python:3.12.16-alpine3.24`; components in the image's notice file |
| `ghcr.io/fidonis/papaia-sandbox-executor` | 1.16.1 | MIT | `ai/sandbox` | own image of the core (`compat/own-images.yaml`): the executor of the code sandbox (profile `sandbox`) on `python:3.12.16-slim-trixie` with numpy, pandas, matplotlib, openpyxl, reportlab, pypdf and Pillow (permissive; the bundled native libraries are listed in the image's notice file) |
| `ghcr.io/fidonis/papaia-replay` | 1.16.1 | MIT | `infra/replay` | own image of the core (`compat/own-images.yaml`): the deletions for the core start gate on `python:3.12.16-slim-trixie`; CPython is PSF-2.0, OpenSSL Apache-2.0, the Debian packages keep their copyright files in the image; notice files under `/usr/share/licenses/papaia-replay/` |
| `ghcr.io/fidonis/papaia-people` | 1.16.1 | MIT | `infra/people` | own image of the core (`compat/own-images.yaml`): the people lookup on `python:3.12.16-slim-trixie`; CPython is PSF-2.0, OpenSSL Apache-2.0, the Debian packages keep their copyright files in the image; notice files under `/usr/share/licenses/papaia-people/` |
| `ghcr.io/fidonis/papaia-chat-relay` | 1.16.1 | MIT | `infra/chat-relay` | own image of the core (`compat/own-images.yaml`): the chat relay to tool servers outside the suite on `python:3.12.16-slim-trixie`; CPython is PSF-2.0, OpenSSL Apache-2.0, the Debian packages keep their copyright files in the image; notice files under `/usr/share/licenses/papaia-chat-relay/` |
| `ghcr.io/fidonis/papaia-docker-gate` | 1.16.1 | MIT | `infra/docker-gate` | own image of the core (`compat/own-images.yaml`): the Docker socket broker of the manager (profile `manager`) on `python:3.12.16-slim-trixie`; CPython is PSF-2.0, the Debian packages keep their copyright files in the image; notice files under `/usr/share/licenses/papaia-docker-gate/` |
| `ghcr.io/fidonis/papaia-extract` | 1.16.1 | MIT | `infra/extract` | own image of the core (`compat/own-images.yaml`): text extraction for the workplace (profile `work`) on `python:3.12.16-slim-trixie`; CPython is PSF-2.0, the Debian packages keep their copyright files in the image; notice files under `/usr/share/licenses/papaia-extract/` |
| `python` | 3.12.16-slim-trixie (digest-pinned) | PSF-2.0 | `infra/egress`, `infra/lifecycle`, `infra/replay`, `infra/people`, `infra/chat-relay`, `infra/docker-gate`, `ai/sandbox` | base of the own images above; `papaia-lifecycle-init` runs from the own image `ghcr.io/fidonis/papaia-lifecycle` |
| `python` | 3.12.16-alpine3.24 (digest-pinned) | PSF-2.0 | `infra/audit`, `infra/memory`, `ai/websearch`, `ai/sandbox` | base of the own images `ghcr.io/fidonis/papaia-audit`, `ghcr.io/fidonis/papaia-memory`, `ghcr.io/fidonis/papaia-websearch` and `ghcr.io/fidonis/papaia-sandbox` |
| `ghcr.io/librechat-ai/librechat` | v0.8.9 | MIT | `ai/librechat` | |
| `mongo` | 8.3.18 | SSPL | `ai/librechat` | used as network service |
| `getmeili/meilisearch` | v1.35.1 | MIT | `ai/librechat` | MIT core; BUSL-1.1 covers Enterprise Edition components |
| `pgvector/pgvector` | 1.0.0-pg15-trixie | PostgreSQL License | `ai/librechat` | |
| `ghcr.io/librechat-ai/librechat-rag-api-dev-lite` | v0.10.0 | MIT | `ai/librechat` | |
| `ghcr.io/agentgateway/agentgateway` | v1.8.1 (digest-pinned) | Apache-2.0 | `ai/agentgateway` | second model gateway (profile `agentgateway`) |
| `python` | 3.12.16-alpine3.24 (digest-pinned) | PSF-2.0 | `ai/agentgateway` | runs `model-guard` from the sources of this repository |
| `ghcr.io/berriai/litellm` | 1.116.0 | MIT | `ai/litellm` | |
| `postgres` | 16 | PostgreSQL License | `ai/litellm`, `ai/agentgateway` | LiteLLM database; request log database of agentgateway `agentgateway-db` and its maintenance step (profile `agentgateway`) |
| `prom/prometheus` | v3.17.0 | Apache-2.0 | `ai/litellm`, `ai/agentgateway` | |
| `localai/localai` | v5.3.1 | MIT | `ai/localai` | CPU image; the NVIDIA CUDA, Intel, hipBLAS and Vulkan variants are the same license |
| `curlimages/curl` | 8.24.0 | MIT | `ai/localai`, `ai/voice` | model-init helpers |
| `ghcr.io/fidonis/jina-reranker-api` | 0.1.4 | Apache-2.0 | `ai/jinaai` | Fidonis-maintained wrapper; Jina AI reranker base is Apache-2.0 |
| `qdrant/qdrant` | v1.20.4 | Apache-2.0 | `ai/rag` | vector database |
| `ghcr.io/fidonis/qdrant-mcp-rbac` | 0.8.0 | MIT | `ai/rag` | Fidonis-maintained OIDC + RBAC MCP server in front of Qdrant |
| `ghcr.io/fidonis/qdrant-ingest` | 1.5.0 | MIT | `ai/rag` | Fidonis-maintained scheduled ingestion service |
| `ghcr.io/fidonis/papaia-knowledge-map` | 0.4.0 | MIT | `ai/knowledge-map` | Fidonis-maintained role-trimmed MCP directory of knowledge sources |
| `docker.io/apache/tika` | 4.3.0-1-full | Apache-2.0 | `ai/rag` | text extraction for qdrant-ingest, qdrant-mcp and the workplace (profiles `rag` and `work`); the image bundles Tesseract (Apache-2.0) with its language data, Ubuntu packages under their own licenses, among them GPL and LGPL ones, and a Java runtime (GPL-2.0 with Classpath Exception), used as network service |
| `quay.io/docling-project/docling-serve-cpu` | v1.40.0 | MIT | `ai/rag` | layout extraction for qdrant-ingest (profile `rag-docling`); the image bundles HAProxy (GPL-2.0, package `ray-haproxy`) and LGPL libraries, used as network service |
| `ghcr.io/speaches-ai/speaches` | 0.8.3-cpu (digest-pinned) | MIT | `ai/voice` | speech-to-text (profile `voice`); the image bundles piper-tts, phonemizer and espeak-ng (GPL-3.0) plus Ubuntu's ffmpeg build (GPL), used as network service; the shipped default model `deepdml/faster-whisper-large-v3-turbo-ct2` is MIT |
| `ghcr.io/devnen/chatterbox-tts-server` | sha-915ae28-cpu (digest-pinned; accelerator tags `-cu128`/`-rocm` of the same commit selectable via `--voice-variant`) | MIT | `ai/voice` | text-to-speech (profile `voice`); Chatterbox model code and the multilingual weights (Resemble AI) are MIT, the embedded Perth watermarker is MIT |
| `ghcr.io/firecrawl/firecrawl-mcp-server` | (digest-pinned) | AGPL-3.0 | `ai/mcp-firecrawl` | used as network service |
| `ghcr.io/firecrawl/firecrawl` | 2.11.995 | AGPL-3.0 | `services/firecrawl` | used as network service |
| `ghcr.io/firecrawl/playwright-service` | sha-8b950c45c8ca | Apache-2.0 | `services/firecrawl` | |
| `ghcr.io/firecrawl/nuq-postgres` | sha-416bd00e6e3f | PostgreSQL License | `services/firecrawl` | |
| `redis` | 8.8.0-alpine | RSALv2 / SSPLv1 / AGPLv3 | `services/firecrawl` | used as network service; Redis 8 is tri-licensed (AGPLv3 is OSI-approved) |
| `rabbitmq` | 3.13.7-management | MPL-2.0 | `services/firecrawl` | |
| `searxng/searxng` | 2026.7.10-6a4d5148d | AGPL-3.0 | `services/searxng` | used as network service |

---

## Vendored development packages

Packages that are kept in this repository for the CI checks and the tests only. They are
not part of `papaia-ctl` and not part of any image.

| Package | Version | License | Location | Notes |
|---|---|---|---|---|
| papaia-kit | 0.7.0 | MIT | `tools/vendor/papaia-kit/0.7.0/` | shared contract package of the platform (Fidonis GmbH); wheel and source tarball pinned by sha256 in `tools/kit.lock` and `tools/uv.lock`; `LICENSE` and `THIRD_PARTY_LICENSES.md` are inside both; the kit itself carries no NOTICE duty (the notices of the fonts and icons it bundles travel with them) |

---

## Bundled files

Files of other packages that this repository ships with the product.

| Files | Version | License | Location | Notes |
|---|---|---|---|---|
| papaia-kit login theme resources | 0.7.0 | MIT (stylesheets); SIL OFL 1.1 (fonts Manrope, IBM Plex Sans, IBM Plex Mono) | `src/infra/keycloak/themes/papaia/login/resources/{css,fonts}/` | copied from the vendored kit by `tools/kit_snapshot.py`; served by Keycloak as the login theme `papaia`; the font licences travel with the fonts (`fonts/LICENSE-OFL-1.1-*.txt`) |

---

## License key

| Identifier | Full name |
|---|---|
| Apache-2.0 | Apache License 2.0 |
| MIT | MIT License |
| AGPL-3.0 | GNU Affero General Public License v3.0 |
| GPL-2.0 | GNU General Public License v2.0 |
| GPL-3.0 | GNU General Public License v3.0 |
| LGPL-3.0 | GNU Lesser General Public License v3.0 |
| PSF-2.0 | Python Software Foundation License 2.0 |
| BSD-3-Clause | BSD 3-Clause License |
| SSPL | Server Side Public License v1 (MongoDB / Elastic) |
| RSALv2 | Redis Source Available License v2 |
| BUSL-1.1 | Business Source License 1.1 |
| MPL-2.0 | Mozilla Public License 2.0 |
| PostgreSQL License | PostgreSQL License (permissive, BSD-style) |
