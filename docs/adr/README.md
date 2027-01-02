# Architecture Decision Records (ADRs)

This directory contains records of architecture decisions made on this project.

## What is an ADR?

An Architecture Decision Record is a short Markdown document that captures one architecture decision: its **context**, the **decision** itself, and the **consequences**.

ADRs are written for humans **and** designed to be machine-readable: each file starts with YAML frontmatter (`adr`, `title`, `status`, `date`, …) so tooling and AI assistants can index, query, and reason about them.

## Conventions

- **Filename**: `NNNN-short-kebab-title.md` (zero-padded four-digit number, e.g. `0007-use-trivy-for-image-scanning.md`)
- **Numbering** starts at `0001` and is assigned in order of acceptance.
- Once **Accepted**, an ADR is immutable. To change a decision, create a new ADR that **supersedes** the old one (update `superseded_by` on the old, `supersedes` on the new).
- **Status** values: `Proposed`, `Accepted`, `Deprecated`, `Superseded`.

## Template

See [`0000-template.md`](./0000-template.md).

## Index

| # | Title | Status | Date |
|---|---|---|---|
| [0001](./0001-record-architecture-decisions.md) | Record architecture decisions | Accepted | 2026-05-09 |
| [0002](./0002-addon-core-compatibility-gating.md) | Gate addon compatibility on a contract generation, not the product version | Accepted | 2026-07-14 |
| [0003](./0003-per-service-admin-roles.md) | Split the shared admin realm role into per-service roles under papaia-admin | Accepted | 2026-09-18 |
| [0004](./0004-rag-system-as-optional-core-profile.md) | Offer the RAG system as an optional core profile instead of three add-ons | Accepted | 2026-10-04 |
| [0005](./0005-manage-the-rag-ingester-from-papaia-manager.md) | Manage the RAG system's ingester from papaia-manager instead of its own web interface | Accepted | 2026-10-09 |
| [0006](./0006-manage-accounts-with-the-signed-in-users-token.md) | Manage accounts and roles from papaia-manager with the signed-in user's token and give papaia-admin Keycloak's user and role administration rights | Accepted | 2026-10-10 |
| [0007](./0007-outbound-mail-through-an-internal-relay.md) | Offer outbound mail as an optional core profile with one internal SMTP relay | Accepted | 2026-10-11 |
| [0008](./0008-upgrade-add-ons-by-repointing-to-immutable-snapshots.md) | Upgrade add-ons by repointing the registration to a new directory, not by replacing files | Accepted | 2026-10-25 |
| [0009](./0009-place-services-on-nodes-with-a-topology-block.md) | Describe a distributed installation with a topology block and place it per service | Proposed | 2026-10-30 |
| [0010](./0010-connect-nodes-through-ssh-and-an-mtls-link.md) | Run node commands through an SSH forced command and connect services through an mTLS link gateway | Proposed | 2026-10-30 |
| [0011](./0011-local-voice-as-an-optional-core-profile.md) | Offer local voice (STT and TTS) as an optional core profile | Proposed | 2026-11-11 |
| [0012](./0012-serve-local-inference-on-apple-silicon-through-a-native-localai.md) | Serve local inference on Apple Silicon through a native LocalAI | Proposed | 2026-11-13 |
| [0013](./0013-knowledge-map-as-optional-core-profile.md) | Ship the knowledge map as an optional core profile | Proposed | 2026-11-13 |
| [0014](./0014-knowledge-manifest-key-and-map-format.md) | Declare knowledge sources through a `knowledge:` manifest key | Proposed | 2026-11-13 |
| [0015](./0015-knowledge-map-inventory-kinds-and-access-paths.md) | Inventory every reachable server and agent, and give sources several access paths | Proposed | 2026-11-14 |
| [0016](./0016-knowledge-map-governance-metadata.md) | Keep governance metadata in a separate operator file and report model policy findings | Proposed | 2026-11-14 |
| [0019](./0019-issue-internal-tls-from-one-platform-ca.md) | Issue the certificates for internal TLS from one platform CA | Proposed | 2026-11-21 |
| [0020](./0020-mein-bereich-and-the-preference-store-as-core-profile.md) | Ship Mein Bereich and the preference store as the core profile me from one pinned image | Proposed | 2026-11-22 |
| [0021](./0021-connection-registry-as-a-core-profile.md) | Ship the connection registry as the optional core profile connect | Proposed | 2026-11-23 |
| [0022](./0022-one-security-profile-for-the-whole-installation.md) | Define one security profile for the whole installation in one place | Proposed | 2026-11-21 |
| [0025](./0025-build-the-permission-report-in-papaia-audit.md) | Build the permission report in papaia-audit with an account that holds view-users only | Proposed | 2026-11-23 |
| [0026](./0026-isolated-add-on-networks-that-reach-only-the-model-gateway.md) | Let an add-on declare isolated networks that the core joins with the model gateway only | Proposed | 2026-11-23 |
| [0027](./0027-join-the-network-an-add-on-offers-instead-of-its-app-network.md) | Join the network an add-on offers through an exposes entry instead of its app network | Proposed | 2026-11-23 |
| [0028](./0028-set-the-sign-in-addresses-of-add-on-clients-from-the-manifest.md) | Set the sign-in addresses of add-on clients from the manifest | Proposed | 2026-11-24 |
| [0029](./0029-reach-a-tool-server-outside-the-suite-through-a-core-chat-relay.md) | Reach a tool server outside the suite through a core chat relay | Accepted | 2026-11-24 |
| [0030](./0030-accept-a-test-trust-anchor-for-pre-release-cores.md) | Accept a test trust anchor for pre-release cores | Accepted | 2026-11-25 |
| [0031](./0031-give-every-model-route-a-data-class-and-refuse-above-it-at-the-gateway.md) | Give every model route a data class and refuse requests above it at the gateway | Accepted | 2026-11-25 |
| [0032](./0032-place-every-network-in-one-operator-given-address-pool.md) | Place every network of the installation in one operator-given address pool | Proposed | 2026-11-26 |
| [0033](./0033-check-and-mirror-the-runner-of-the-admin-steps-and-fail-start-on-a-failed-role-sync.md) | Check and mirror the runner of the admin steps like an installed image and fail start on a failed role sync | Proposed | 2026-11-26 |
| [0034](./0034-let-a-second-account-approve-a-pairing-as-root.md) | Let a second host account approve a pairing as root in the configuration directory of another account | Proposed | 2026-11-26 |
| [0035](./0035-serve-the-edge-host-names-from-a-name-constrained-edge-ca.md) | Serve the edge host names with certificates of a name-constrained edge CA | Proposed | 2026-11-26 |
| [0036](./0036-platform-services-catalogue.md) | Render the platform catalog from `exposes` declarations | Proposed | 2026-11-22 |
| [0037](./0037-internal-tls-from-a-core-pki.md) | Issue internal TLS certificates from one core CA in an optional pki profile (superseded by [0019](./0019-issue-internal-tls-from-one-platform-ca.md)) | Superseded | 2026-11-20 |
| [0038](./0038-open-the-admin-console-at-the-edge-for-a-recorded-window.md) | Open the identity provider's admin console at the edge only for a short, recorded window | Proposed | 2026-12-10 |
| [0039](./0039-guide-upgrades-through-change-manifests-and-report-overlay-drift.md) | Guide every upgrade through change manifests and report how far the operator's overrides drift from the standard | Proposed | 2026-12-11 |
| [0040](./0040-let-a-pairing-name-the-roles-of-an-exchanged-token.md) | Let a pairing name the roles of the person that reach its audience in an exchanged token | Proposed | 2026-12-13 |
| [0041](./0041-package-espocrm-and-sign-tool-calls-in-with-the-persons-token.md) | Package EspoCRM as the add-on espocrm behind one checked tool server, with person sign-in, events and mail through the platform | Proposed | 2026-12-13 |
| [0042](./0042-let-the-requester-approve-a-write-pairing-where-four-eyes-is-off.md) | Let the requester approve a write pairing while four eyes is off | Proposed | 2026-12-14 |
| [0043](./0043-publish-the-revocation-list-to-add-on-servers-through-a-core-rendered-mount.md) | Publish the signed revocation list to add-on servers through a core-rendered read-only mount | Proposed | 2026-12-14 |
| [0044](./0044-hand-me-the-ca-of-a-personal-area-entry-served-over-https.md) | Hand Mein Bereich the CA of a personal-area entry of kind me served over https | Proposed | 2026-12-14 |
| [0045](./0045-give-the-personal-area-of-a-module-an-audience-of-its-own.md) | Give the personal area of a module an audience of its own instead of sharing the audience of its tools | Proposed | 2026-12-14 |
| [0046](./0046-let-a-tool-server-exchange-a-received-token-for-reading-preferences-only.md) | Let the tool server of an add-on exchange a token it received for reading the person's preferences, and for nothing else | Proposed | 2026-12-14 |
| [0047](./0047-let-approvals-four-eyes-decide-every-host-approval.md) | Let approvals.four_eyes decide every approval of the host | Proposed | 2026-12-16 |
| [0048](./0048-separate-the-rag-system-by-network-key-and-route-class.md) | Separate the RAG system by network, key and route class | Proposed | 2026-12-18 |
| [0049](./0049-confirm-and-record-the-names-an-add-on-brings-outside-the-platform-register.md) | Confirm and record the names an add-on brings outside the platform register | Proposed | 2026-12-22 |
| [0050](./0050-extract-document-text-for-the-workplace-with-tika-behind-a-gate.md) | Extract document text for the workplace with Apache Tika behind a gate | Proposed | 2026-12-23 |
| [0051](./0051-offer-web-search-to-persons-through-a-server-of-the-core.md) | Offer web search to persons through a server of the core | Proposed | 2026-12-23 |
| [0052](./0052-keep-the-memory-of-persons-and-the-company-in-a-core-service.md) | Keep the memory of persons and the company in a core service and add it at the gateway | Proposed | 2026-12-23 |
| [0053](./0053-serve-the-consumers-from-agentgateway-and-keep-litellm-for-installations-that-have-it.md) | Serve the consumers from agentgateway, and keep LiteLLM for installations that have it | Proposed | 2026-12-27 |
| [0054](./0054-let-the-operator-set-exact-egress-hosts-inside-a-frame-the-add-on-declares.md) | Let the operator set exact egress hosts inside a frame the add-on declares | Proposed | 2026-12-29 |
| [0055](./0055-make-the-connection-registry-a-source-of-the-egress-proxy.md) | Make the connection registry a source of the egress proxy | Proposed | 2026-12-29 |
| [0056](./0056-change-models-in-papaia-manager-and-keep-agentgateways-ui-read-only.md) | Change models in papaia-manager behind a role of its own, and keep agentgateway's UI read-only | Proposed | 2026-12-31 |
| [0057](./0057-move-an-installation-to-agentgateway-at-its-upgrade-when-nothing-stays-behind.md) | Move an installation to agentgateway at its upgrade when nothing stays behind | Proposed | 2026-12-31 |
| [0058](./0058-apply-the-erasure-journal-of-the-search-server-from-the-host.md) | Apply the erasure journal of the search server from the host | Proposed | 2026-12-31 |
| [0059](./0059-run-a-second-exit-on-the-node-of-a-remote-model-gateway.md) | Run a second exit on the node of a model gateway away from the controller | Proposed | 2027-01-01 |
| [0060](./0060-let-the-operator-grant-a-service-account-an-audience-another-module-serves.md) | Let the operator grant a service account an audience another module serves | Proposed | 2027-01-01 |
| [0061](./0061-give-a-service-grant-a-network-of-its-own-between-a-modules-component-and-the-add-ons-service.md) | Give a service grant a network of its own between a module's component and the add-on's service | Proposed | 2027-01-01 |

## Reserved numbers

These numbers are reserved for the decisions behind the add-on contract generations 7 to 12
(see the generation table in [`ADDON_API`](../../ADDON_API)). Each number is used once, for
the topic below. When a record is written, its row moves from this table to the index.
Records in other repositories cite these decisions with the repository name, for example
`papaia ADR 0020`.

| # | Topic | Generation |
|---|---|---|
| 0017 | Add-on contract generations 7 to 12 | 7, 10 (addendum) |
| 0018 | Identity: roles, exchange scopes and service accounts | 7 |
| 0023 | Add-on ingress and delivery | 12 |
| 0024 | Design source | – |

## References

- Michael Nygard, *Documenting Architecture Decisions* (2011)
- https://adr.github.io/
