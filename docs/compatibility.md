# Compatibility and suite bill of materials

A papAIa **suite** is one tested combination of the core, papaia-manager, the
modules and the first-party add-ons. Two files describe it:

- the **compatibility matrix** [`compat/suite.yaml`](../compat/suite.yaml), shipped
  with the core and evaluated by `papaia-ctl addon check`;
- the signed **suite bill of materials** `compat/suite-<version>.yaml` with its
  signature `compat/suite-<version>.yaml.sig`, added to the release tag of the
  core and checked with `papaia-ctl suite verify`.

## Compatibility matrix

One row per suite. Each cell is the version range of that component which was
tested with the suite; `–` means the component is not part of the suite.
*Add-on API* is the add-on contract window (`ADDON_API`, see
[ADR 0002](adr/0002-addon-core-compatibility-gating.md)) the suite's core serves.
A `candidate` row describes a suite whose release is still being prepared.
The row of a core is the first whose core range holds its version, so a patch suite
such as 1.10.1 closes the range of the row before it (`>=1.10.0,<1.10.1`).

| Suite | Status | Core | Add-on API | Manager | Me | Work | Studio | Data | Flow | Assistant | Paperless | Connect | Qdrant | Qdrant Connect | EspoCRM |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 1.9.0 | released | `>=1.9.0,<1.10.0` | 1..6 | `>=1.7.0,<1.8.0` | – | – | – | – | – | – | `>=2.0.0,<3.0.0` | – | – | – | – |
| 1.10.0 | released | `>=1.10.0,<1.10.1` | 1..19 | `>=1.8.0,<1.9.0` | `>=0.1.0,<0.2.0` | – | – | – | – | – | `>=2.0.0,<3.0.0` | `>=0.1.0,<0.2.0` | – | – | – |
| 1.10.1 | released | `>=1.10.1,<1.11.0` | 1..20 | `>=1.8.0,<1.9.0` | `>=0.1.0,<0.2.0` | – | `>=0.2.0,<0.3.0` | `>=0.1.0,<0.2.0` | `>=0.1.0,<0.2.0` | `>=0.1.0,<0.2.0` | `>=2.0.0,<3.0.0` | `>=0.1.0,<0.2.0` | `>=2.0.0,<3.0.0` | `>=2.0.0,<3.0.0` | – |
| 1.11.0 | released | `>=1.11.0,<1.12.0` | 1..21 | `>=1.9.0,<1.10.0` | `>=0.2.0,<0.3.0` | – | `>=0.2.0,<0.3.0` | `>=0.1.0,<0.2.0` | `>=0.1.0,<0.2.0` | `>=0.1.0,<0.2.0` | `>=3.0.0,<4.0.0` | `>=0.1.0,<0.2.0` | `>=3.0.0,<4.0.0` | `>=3.0.0,<4.0.0` | – |
| 1.12.0 | released | `>=1.12.0,<1.13.0` | 1..21 | `>=1.10.0,<1.11.0` | `>=0.2.1,<0.3.0` | `>=0.2.0,<0.3.0` | – | – | – | – | `>=3.0.0,<4.0.0` | `>=0.1.0,<0.2.0` | `>=3.0.0,<4.0.0` | `>=3.0.0,<4.0.0` | – |
| 1.13.0 | released | `>=1.13.0,<1.14.0` | 1..23 | `>=1.11.0,<1.12.0` | `>=0.2.1,<0.3.0` | `>=0.3.0,<0.4.0` | – | – | – | – | `>=3.0.0,<4.0.0` | `>=0.1.0,<0.2.0` | `>=3.0.0,<4.0.0` | `>=3.0.0,<4.0.0` | – |
| 1.14.0 | released | `>=1.14.0,<1.15.0` | 1..24 | `>=1.12.0,<1.13.0` | `>=0.3.0,<0.4.0` | `>=0.4.0,<0.5.0` | – | – | – | – | `>=3.0.0,<4.0.0` | `>=0.1.0,<0.2.0` | `>=3.0.0,<4.0.0` | `>=3.0.0,<4.0.0` | `>=0.1.0,<0.2.0` |
| 1.15.0 | released | `>=1.15.0,<1.16.0` | 1..30 | `>=1.13.0,<1.14.0` | `>=0.4.0,<0.5.0` | `>=0.5.0,<0.6.0` | – | – | – | – | `>=3.0.0,<4.0.0` | `>=0.2.0,<0.3.0` | `>=3.0.0,<4.0.0` | `>=3.0.0,<4.0.0` | `>=0.1.0,<0.2.0` |
| 1.16.0 | released | `>=1.16.0,<1.17.0` | 1..32 | `>=1.14.0,<1.15.0` | `>=0.5.0,<0.6.0` | `>=0.6.0,<0.7.0` | `>=0.3.0,<0.4.0` | – | `>=0.3.0,<0.4.0` | `>=0.2.0,<0.3.0` | `>=3.0.0,<4.0.0` | `>=0.3.0,<0.4.0` | `>=4.0.0,<5.0.0` | `>=4.0.0,<5.0.0` | `>=0.2.0,<0.3.0` |
| 1.17.0 | candidate | `>=1.17.0,<1.18.0` | 1..34 | `>=1.14.0,<1.15.0` | `>=0.5.0,<0.6.0` | `>=0.6.0,<0.7.0` | `>=0.3.0,<0.4.0` | – | `>=0.3.0,<0.4.0` | `>=0.2.0,<0.3.0` | `>=3.0.0,<4.0.0` | `>=0.3.0,<0.4.0` | `>=4.0.0,<5.0.0` | `>=4.0.0,<5.0.0` | `>=0.2.0,<0.3.0` |

Columns map to add-on names: Me `papaia-me`, Work `papaia-work`, Studio
`papaia-studio`, Data `papaia-data`, Flow `papaia-flow`, Assistant `papaia-assist`, Paperless
`paperless`, Qdrant `qdrant`, Qdrant Connect `qdrant-connect`, EspoCRM `espocrm`.

The two Qdrant add-ons join the suite with 1.11.0: from 3.0.0 on they describe their tool
server in the platform catalog, so the core writes its chat entry and token mapper and a
module such as the workplace can reach it through a confirmed pairing. Their 2.x line is
named in row 1.10.1, where it ran before: core 1.11.0 accepts it as an add-on of the suite
before, with its own chat entry as until now, so `upgrade` does not stop at an installed 2.x
add-on, and the add-on is updated to 3.x afterwards. Row 1.16.0 names their 4.x line and EspoCRM
0.2.x the same way: an installed 3.x or 0.1.x passes as a version of the suite before, and the
new versions are installed after the core.

Studio, Data, Flow and the assistant are no part of suite 1.10.0: they
come with suite 1.10.1, together with what the core adds for them (add-on contract
generation 20, which a 1.10.0 core does not serve). A core whose row does not name a
module judges it by the add-on contract alone and notes that the matrix lists no version
of it, and the platform catalog lists it as an add-on outside the suite (`trust: addon`,
[ADR 0029](adr/0029-reach-a-tool-server-outside-the-suite-through-a-core-chat-relay.md)).

The workplace `papaia-work` joins the suite as a module with 1.12.0. Like My area, it is a
core profile (`work`), pinned in `src/infra/work/docker-compose.yml`; its row cell and its
entry in the kit file name the release the core pins.

The EspoCRM add-on joins the suite with 1.14.0. It needs add-on contract generation 24, so an
older core refuses it.

Studio, Data, Flow and the assistant are no part of suites 1.12.0 to 1.15.0: they vendor kit
0.1.0, and the kits 0.3.0 and 0.4.0, which the manager, Me and the workplace of these suites
vendor, change how kit UI renders, so `pk-check bom` refuses the mix. The matrix keeps them as
components, but no row of suites 1.12.0 to 1.15.0 names them, so `papaia-ctl addon check`
judges an installed one by the add-on contract alone and notes that the matrix lists no
version of it; the last row that names them is suite 1.11.0.
The bills of materials of suites 1.12.0 to 1.15.0 list none of their images: `upgrade` stops
at its first check, before any change, while one of them is active, and installing one under
one of them takes `papaia-ctl addon install <name> --accept-unlisted-images`, which
accepts exactly those digests for that add-on. From 1.16.0 on the same option confirms the
module's files, which a module no bill of materials lists needs to carry its name
([architecture](architecture.md), "Names of the suite"). From 1.13.0 on,
`papaia-ctl upgrade --accept-unlisted-images=<name>` accepts the images of such a module for
one upgrade, recorded and audited, instead of holding the host back: exactly the digests the
module runs (and, from 1.17.0 on, those of the new version `--addon-path` moves it to), only
when the target's bill of materials lists none of their repositories, and
only once stage 0 has passed (README, `upgrade`, "Add-ons outside the target's delivery"). The
option works for upgrades that start from 1.13.0 or newer, because stage 0 runs the code of
the installed release; a host on 1.12.x or older that runs one of these modules stays on
1.11.x or 1.12.x until it releases on the kit of the suite.
Studio, Flow and the assistant join the suite again with 1.16.0, as Studio 0.3.0, Flow 0.3.0 and
assistant 0.2.0. Its bill of materials lists their repositories, so `--accept-unlisted-images`
does not carry Studio 0.2.0 or the 0.1.0 of the other two across the upgrade; they are removed
before it and installed anew after it
([deployment.md](deployment.md#studio-flow-and-the-assistant-on-the-way-to-1160)).
The manager is part of the core and pinned in
`src/manager/docker-compose.yml`; so is the connection registry `papaia-connect`
(profile `connect`, [ADR 0021](adr/0021-connection-registry-as-a-core-profile.md)),
pinned in `src/infra/connect/docker-compose.yml`.

### How `papaia-ctl addon check` uses it

```sh
tools/papaia-ctl addon check                         # against this checkout
tools/papaia-ctl addon check --target-core=../next   # against an upgrade candidate
```

For every active add-on that the matrix names, the add-on version must lie in
its cell of the core's suite **or of the suite before it**: core N accepts the
add-ons of suites N and N-1, as long as the add-on contract window fits too.
Otherwise the add-on is reported `INCOMPATIBLE` on the `matrix` axis and the
command exits 2 (in `warn` mode or with `--force` it only warns). A malformed
matrix is always an error. A core without `compat/suite.yaml` (1.9.0 and older
tags) is checked as before, without the matrix. With `--target-core` the matrix
of the candidate is used.

The bill of materials of a suite must agree with its row: `suite.bom_outside_row`
(`tools/lib/suite.py`) reports every repo whose version lies outside its cell (the repo
with role `manager` is judged by the cell `manager`, any other repo by the cell of its
own name), and a bill of materials whose suite has no row is an error. Row components
without a repo in the bill of materials, such as the add-ons that ship inside
`papaia-addons`, are no error. The test suite runs the check on every shipped
`compat/suite-<version>.yaml`.

Edge cases:

- A prerelease core (`1.10.0-rc.1`) is judged by the row of its release
  (`1.10.0`).
- If the matrix has no row for the judged core, every add-on it names is
  reported `INCOMPATIBLE` on the `matrix` axis: the check fails closed. This
  happens with `--target-version` for a version the current matrix does not
  cover; use `--target-core` with the candidate checkout instead.
- With only `--target-addon-api` the core version is unknown; the matrix is
  not applied and each named add-on carries the warning "suite matrix not
  checked".

## Suite bill of materials

The bill of materials (schema `papaia.suite-bom/1`,
[`tools/schemas/suite-bom.schema.json`](../tools/schemas/suite-bom.schema.json))
lists:

- every repo of the suite with role (`core`, `manager`, `module`, `addon`,
  `mcp`, `kit`, `registry`), version, tag `vX.Y.Z`, commit, and where it applies
  the add-on contract generation, minimum core and database schema state;
- every image with tag, digest, SPDX license, license class, SBOM digest and
  delivery (`shipped`, `customer-pulled`, `test-only`; a `delivery` bill of
  materials holds no `test-only` image);
- optionally per image the `component` it is where its name does not say it:
  `paperless-gate` marks the gate in front of Paperless, which runs a generic
  proxy image. It counts only on a `shipped` image of the add-on repo (role
  `addon`); anywhere else the bill of materials is refused. `setup` offers
  Paperless, and `addon install`, `addon upgrade` and `addon rollback` put it in
  place, only when the bill of materials names that component;
- the number of containers per repo and the totals of containers and distinct
  images;
- in a `delivery` bill of materials at least one module, one add-on repo (the
  Paperless add-on lives there) and both MCP servers (role `mcp`, two entries);
- the checksum of the kit snapshot;
- per repo that vendors the kit, the field `kit`: `version` (the kit release of the
  repo's `kit.lock`) and `renders_ui` (`false` for a repo that renders no kit UI; without
  the field the repo counts as rendering kit UI). The kit repo itself carries no `kit`
  field. The shape is the kit's own (`$defs/module_kit` of its
  `contract/suite-bom-kit.schema.json`, taken over unchanged); see
  [Kit versions of the suite](#kit-versions-of-the-suite);
- the contract generation window of the suite;
- the public key the file is signed with and its fingerprint;
- optionally the exchange-right pairings the suite ships with (`pairings:`, each
  `client`, `audience` and `effects` out of `r`, `w`, `d`, `x`, a pair listed once).
  `setup` shows them with the sha256 of the list and confirms only the read pairings;
  a pairing with `w` or `d` waits for a second person (see "Pairing approval" in
  [`architecture.md`](architecture.md)).

The file is signed with an ECDSA P-256 key, as `cosign sign-blob` does with a
key pair. The signature file holds the base64 signature. Real
`cosign sign-blob` output (cosign 2.4.1, `--tlog-upload=false`) is part of the
tests (`tools/tests/fixtures/suite/`). Write the public key as a YAML block
scalar (`public_key: |`) so that it can be found without parsing the file.

### Kit versions of the suite

Every repo of a suite that uses the platform kit vendors one of its releases; the two MCP
servers vendor no kit. The kit decides which of its releases may be combined:
`pk-check bom` (part of the kit) refuses a suite where a repo is on a release outside the
kit's compatibility matrix, where two repos differ in the major version, or where a
`visual` kit release lies between two repos that render kit UI. Repos without kit UI (the
core, the connection register, the add-ons) are held to the matrix and the major version
only.

[`compat/suite-kit.yaml`](../compat/suite-kit.yaml) holds the `kit` fields of the
suite of this core, one entry per repo of the matrix row that holds the core's `VERSION`
(the candidate row while the suite is prepared) plus the connection register, both MCP servers and the kit itself. The bill of materials copies
these fields unchanged. CI (job "Kit release and suite kit versions") runs the check:

```sh
cd tools && uv run --locked --extra dev pk-check bom ../compat/suite-kit.yaml
# bom: 10 modules (6 render kit UI), kit 0.6.0, 0.7.0 may be combined
```

Each entry with a kit also names the build it vendors in `kit_build` (version, commit and
sha256 of the kit wheel), and the kit's entry names its commit: one kit version may have
been built from more than one commit, so only commit and checksum tell two builds apart.
Every such entry names the build the repo vendors at its release tag, the release build
record of its kit version (papaia-addons since 1.4.1; the CI jobs of 1.4.0 used an earlier
build of kit 0.1.0, commit `849e344`). `qdrant-mcp-rbac` vendors the kit from 0.8.0 on. The
MCP servers `paperless-mcp-rbac` and `espocrm-mcp-rbac` vendor no kit: no `kit.lock`, no `papaia-kit`
dependency. Their entries carry neither `kit` nor `kit_build`, so the check above counts
them out (6 of the 8 repos besides the kit carry a kit).

The core's entry names the release in `tools/kit.lock` (the tests check it). The core
itself vendors kit 0.7.0, the release build of kit commit `763c067`; the files it copies
from it (contract schemas under
`tools/schemas/kit/`, the naming register `tools/lib/names_register.json`) are written by
`tools/kit_snapshot.py` from the vendored release and checked in the same CI job.

Kit 0.4.0 adds two fields to the catalog: `widgets` of an entry and `data_class_declared`
of an operation or event. Kit 0.4.0 is `visual`, so the manager, Me and the workplace moved
to it together with suite 1.14.0. From core 1.16.0 on, `services.json` carries the `widgets`
a module declares: each names a reading operation of its own entry and roles the manifest
declares (another widget is left out with a warning, and refused with a new version of its
add-on), with `input` and `refresh` filled with their defaults. A module that still reads the
catalog with an older kit refuses a catalog that carries a widget and keeps the last one it
read; after a restart it has none. So no widget is rendered while such a reader is installed,
and the render warns with its name: a core profile whose pinned server vendors one
(none since `papaia-knowledge-map` 0.4.0), or one of the active add-ons
`papaia-assist` and `papaia-data`, `papaia-studio` before 0.3.0 and `papaia-flow` before
0.2.0. An installation without such a reader keeps its widgets.

`data_class_declared` is written for what an operator's data class ceiling lowered. It is
left out, and the lowered class applies as before, while such a reader is installed: the
same add-ons.

Kit 0.5.0 registers the service account of the RAG ingester (`svc-rag-ingest`) and the
audience of the manager's API (`papaia-manager-api`). It changes nothing kit UI renders,
so the manager, Me and the workplace of suite 1.15.0 stay on kit 0.4.0. papaia-connect 0.2.0
vendors it as the core of that suite does, and the two are pinned together: a registry on an older kit refuses the
ingester's account the core hands it.

Kit 0.6.0 is `visual`: a sidebar that scrolls shows that more entries lie beyond its edge,
so the modules of a suite that render kit UI move to it together. It registers the names
the core carried itself before (`mcp-websearch`, `papaia-memory`, `memory-editor`,
`rag-user`, `svc-flow-knowledge`).

Kit 0.7.0 changes nothing kit UI renders, so a suite may combine it with 0.6.0 and no module
has to move for its pages. It registers the names of `papaia-messenger`, which reserves the
prefix `messenger`, and the service account `svc-flow-mail`. An approval in a module binds
to the entry without `state` and `azp`, so a start or stop of an add-on no longer rests it.
The catalog gains the optional `models[].target`, which a reader on an older kit refuses:
the core does not write it.

### Verify a bill of materials

```sh
tools/papaia-ctl suite verify --bom=compat/suite-1.10.0.yaml --suite=1.10.0   # pinned release key
tools/papaia-ctl suite verify --bom=suite-1.10.0.yaml --suite=1.10.0 --key=release.pub
tools/papaia-ctl suite verify --bom=suite-1.10.0.yaml --suite=1.10.0 \
    --fingerprint=sha256:<fingerprint obtained out of band>
```

**Trust anchor.** The release public key is pinned in the core checkout as
`compat/release-key.pub` and is the default anchor. `--key` or
`--fingerprint` replace it, for example to check against a key obtained out
of band. Do not take the key or fingerprint from the release notes of the
same release: whoever can change the release can change the bill of
materials, its signature and the notes together. Without a pinned key and
without `--key` or `--fingerprint` the command refuses (exit 2). The key inside
the file is never trusted on its own; it must be the anchor key.

**Order of checks.** The file, the signature and the key are read with size
limits, and only from regular files. Then the signature is checked, before
the file is parsed:

- with a key file (pinned or `--key`), against that key;
- with `--fingerprint`, the one `BEGIN PUBLIC KEY` block in the raw bytes is
  located by a bounded pattern, without parsing the YAML; it must hash to the
  fingerprint, and the signature is checked against it. A file with no or more
  than one such block is refused.

Only a file with a valid signature is parsed. Then the structure is checked:
unknown fields are refused, tags must equal the version, commits and digests
must be complete, there is exactly one core, manager and kit, a delivery names
modules, add-ons and both MCP servers, and the totals must equal the entries.
Last, the file is bound to what you expect: scope `delivery` unless
`--scope=test` is given, and the suite given with `--suite`. An older suite
file or a test-scope file signed with the same key is refused that way.

**Always pass `--suite` in scripts.** Without it any suite signed with the
release key passes, including an older one (rollback). The command then warns
on stderr and `--json` reports `"suite_bound": false`. Scripts and automated
checks must pass `--suite=<expected version>`.

A key file with Windows line endings (CRLF) is accepted; it is the same key.

Any change to the file after signing, even one digest, fails the check. The
command exits 0 when the file can be trusted and 2 otherwise; `--json` prints
a summary. `openssl` must be installed (it is already required by `setup`).

`suite verify` is part of the checkout it verifies. To check a fresh download without running
anything from it, see [Check the download](../README.md#check-the-download).

### Images: checked against the bill of materials before they start

`start` and `upgrade` use the bill of materials of the checkout itself,
`compat/suite-<VERSION>.yaml`, verified like `suite verify --suite=<VERSION>`
with the pinned `compat/release-key.pub` and scope `delivery`. Each image
Compose is about to run must be listed there with the same digest and carry a
cosign signature (`cosign sign --key`, tag `sha256-<digest>.sig`) by the key
of the bill of materials. A bill of materials therefore lists every core
image, the accelerator variants of LocalAI and voice included, with the tag
and digest the compose files pin. An image pinned without a tag
(`compat/image-exceptions.yaml`) is matched by its digest.

The one-shot runner of the Keycloak admin steps is one of these images
([ADR 0033](adr/0033-check-and-mirror-the-runner-of-the-admin-steps-and-fail-start-on-a-failed-role-sync.md)):
on a host where the bundled Keycloak publishes no port, the role sync, realm
sync, post-restore and the add-on clients step run in a container with the
`papaia-manager` pin of `src/manager/docker-compose.yml`, whether the `manager`
profile is on or not. The check of `start`, `upgrade`, `restore` and the add-on
commands lists it, `PAPAIA_IMAGE_MIRROR` applies to it, and the bill of
materials of such an installation must list it. The list a bill of materials
of one installation is generated from comes from the core itself:

```sh
cd tools && python3 -m lib.cli --repo-root .. --config-dir <config> installation-images
```

The image of the optional key service of the connection registry (`openbao/openbao`,
profile `connect-keyservice`, [connect-keys.md](connect-keys.md)) is on that list while the profile is
on; the bill of materials of a release is made with every optional profile on, so that `doctor
image_signatures`, `start` and `upgrade` find it listed and signed, and a mirror (`PAPAIA_IMAGE_MIRROR`)
serves it like every other image, which is how an installation without a route to the internet pulls it.
A bill of materials made for an installation without that profile does not list it, and the
checks refuse it by name.

It prints one image per line, without the mirror: the services of the Compose
project the installation's `COMPOSE_PROFILES` enable, the accelerator images of
its variants and, on that host admin path, the runner.

An upgrade verifies the target's bill of materials against the release key of
the installed checkout. A release that replaces the key ships
`compat/release-key-rotation.yaml` (schema `papaia.release-key-rotation/1`):
one entry per previous key the release still accepts, each with that key
(`previous_key`, PEM) and its signature over the new `compat/release-key.pub`
(`signature`, `cosign sign-blob --key <previous key> compat/release-key.pub`).
Without an entry for the installed key the upgrade is refused.

A rotation signs the new key file only; it names no suite version and no date.
It therefore cannot be revoked: an entry signed once stays valid in every later
tree that carries it, and a key it vouched for can always be reached again
from the key that signed it. Two rules follow for the release process. A key
that was retired or may be compromised is never rotated to again, and no new
rotation entry is ever signed over it. A compromised key is replaced by a new
key pinned through a release that operators install with a fingerprint
checked out of band, as in the bootstrap case below, not by a rotation.

### Bootstrap: the first upgrade to a pinned key

A core that pinned no release key (1.9.x and older) runs the first phase of
its upgrade itself and hands no anchor to the second phase. On that first
upgrade the second phase checks the images against the key the target brings,
so the target vouches for itself; this cannot be avoided, because there is
nothing installed to vouch for it. The second phase prints the fingerprint of
that key. Before relying on the check, the operator compares it with the
release key fingerprint published for the release, obtained out of band (not
from the release notes of the same release). Every later upgrade is anchored
in the key installed by this one.

Until `compat/release-key.pub` and the bill of materials of a release are part
of the checkout, `start` and `upgrade` refuse unless `--insecure-images` is
given for that one command. See the README section "Image pinning and
signatures".

### Release gate: what every release must deliver for the image check

The check works only with release data the release process produces. A
release (and a hotfix) is not cut until all of the following hold:

1. `compat/release-key.pub` is in the tagged tree; a key change comes with
   `compat/release-key-rotation.yaml` signed by the previous key.
2. `compat/suite-<VERSION>.yaml` and its `.sig` are in the tagged tree, scope
   `delivery`, listing every core image with the tag and digest the compose
   files pin, the accelerator variants of LocalAI and voice and the add-on and
   module images of the delivery included.
3. Every one of those digests is signed with the release key (`cosign sign
   --key`) into the signature repository named by
   [`compat/image-signatures.yaml`](../compat/image-signatures.yaml), i.e. with
   `COSIGN_REPOSITORY=<that repository>`. Third-party images (docker.io,
   quay.io, ghcr.io of other owners) cannot carry a signature in their own
   repository, so the signature location is release data, not operator
   configuration. `PAPAIA_IMAGE_SIGNATURES` exists only for mirrors that keep
   signatures elsewhere.
4. The tag exceptions in `compat/image-exceptions.yaml` are still valid on the
   release date; they expire after at most 90 days and then fail CI on every
   branch, so they are renewed or resolved before that.
5. The own images of the core (next section) are built from the tagged tree,
   pushed to `ghcr.io/fidonis/`, signed like 3, and pinned in compose with
   the release `VERSION` as tag; their entries in the bill of materials come
   from `tools/build-images bom-entries`.
6. Every pin resolves: `tools/check-image-pins check --mode=release` passes
   (next section), before the tag with `--own-builds` and on the tag without.
7. `VERSION` is exactly `X.Y.Z` without a pre-release part or build metadata
   before `vX.Y.Z` is tagged, and the tag is `v` + `VERSION`. A core whose
   `VERSION` carries a pre-release part accepts the test trust anchor
   ([ADR 0030](adr/0030-accept-a-test-trust-anchor-for-pre-release-cores.md)).
   The `release-version` job of `.github/workflows/images.yml` enforces it on
   every `v*` tag with `python -m lib.release_version check --tag <ref>` (in
   `tools/`), before anything is built, signed or published; every later job of
   the tag run needs it.
8. No module image waits for the release day any more: each image of
   [`compat/release-day-images.yaml`](../compat/release-day-images.yaml) is
   published from its module's release tag, re-pinned with
   `tools/check-image-pins repin` (papaia-me also with
   `python -m lib.me_profile generate`, papaia-connect with
   `python -m lib.connect_env generate`, papaia-knowledge-map with
   `python -m lib.knowledge_map_env generate`), and removed from the list; then
   `tools/check-image-pins check --mode=release` passes with the list empty.
   Release mode fails while the list has an entry.
9. The tagged tree differs from the commit the bill of materials names for
   `papaia` in Markdown files and `compat/suite-*` only. The download check of
   the README compares the files against that commit and tells the operator not
   to install on any other difference.
10. `compat/addon-files.yaml` lists the files of every add-on the bill of
    materials delivers, at the commit it names: the add-on repository and each
    module repository with a `deploy/papaia-addon/`. `tools/addon_files.py`
    writes an entry from `git archive` of the release tag
    ([commands](#pre-flight-before-the-bill-of-materials-is-signed)). It is no
    `compat/suite-*` file, so it is committed before the bill of materials is
    made. Without the entry the core refuses the add-ons of that release. The
    pre-flight before the signature checks it. `tools/tests/test_addon_files.py`
    compares the two files again.

Without 1 to 3 every operator would need `--insecure-images`.

### Pinned images resolve

The start check compares the images with the signed bill of materials; it cannot
notice a pin that no registry serves (a digest built on one machine and never
pushed) or a tag that was moved to another build after the pin was taken.
`tools/check-image-pins` reads every pin of the checkout:

- `services.*.image` and each `x-papaia-*-images` value of the compose files under
  `src/`,
- the `image` of each `service-env.json` under `src/` (the variable list of a module
  image, such as `src/infra/me/service-env.json`),
- every image of the bill of materials of the checkout's suite
  (`compat/suite-<suite>.yaml`, when it is there),

and resolves each one: the digest must exist and the tag must point to exactly that
digest. The bill of materials is read as the start check reads it:

- an image whose digest `compat/image-exceptions.yaml` releases from the tag rule is
  resolved by its digest alone, as its compose pin is, whatever its `tag` field says;
- an image the core does not pin itself (an add-on or MCP image, pinned by the
  repository that lists it) must still be served by its digest, but a tag that moved
  upstream since that repository pinned it is reported as a notice, not a finding:
  the delivery pulls the image by digest, and only that repository can re-pin it with
  its next release. A tag that no longer exists stays a finding.

Every problem names file, line and field; exit code 0 when every pin
resolves, 1 when one does not, 2 on invalid input. The check only reads (pull access,
with the host's Docker credentials when there are any; a HEAD request where the
registry answers it) and needs no push credential.

```sh
tools/check-image-pins list                                      # every pin, file and line
tools/check-image-pins check --mode=release                      # the release registry
tools/check-image-pins check --mode=release --own-builds=builds.json   # before the tag
tools/check-image-pins check --mode=candidate --registry=127.0.0.1:5000/unpublished/
tools/check-image-pins check --mode=candidate --registry=127.0.0.1:5000/unpublished/ \
    --candidate-digests=module-builds.json                         # module milestone builds
```

- **Release mode** resolves every pin at the registry it names. A pin that names a
  loopback registry fails, so no test registry name can stay in a release. Before
  the tag the own images of the core are not published yet: `--own-builds` takes
  them from the reproducible build of `tools/build-images build` (its builds file),
  whose digests must be the pinned ones. Release mode ignores the release-day list
  (below) for resolving: a listed image is resolved at its registry like every other
  pin, and a refusal there is a finding. In addition it fails while the list still
  has an entry (`release-day list not empty: <images>; re-pin after the module
  release`).
- **Candidate mode** resolves each pin first behind `--registry`, the prefix of a
  local test registry on the loopback interface (as `PAPAIA_IMAGE_MIRROR` names it),
  then at its own registry. It refuses to run on a release tag (a `v*` tag in CI or
  on the checked-out commit).

**Module images published on the release day.** A module (papaia-me,
papaia-connect, papaia-manager) publishes its image from its own release tag on
the release day; no module image is pushed to a remote registry before. Until then
the core pins the candidate built from the module milestone and lists it in
[`compat/release-day-images.yaml`](../compat/release-day-images.yaml):

```yaml
schema: papaia.release-day-images/1
images:
  - image: ghcr.io/fidonis/papaia-me   # registry/repository
    tag: 0.1.0
    digest: sha256:<64 hex>             # the candidate digest the pins name
    module: papaia-me                   # the module repository
    source: <40-hex commit>             # of the module milestone the candidate was built from
    built: 2026-11-25
```

The list holds module images under `ghcr.io/fidonis/` only, with full digests and
full source commits; an own image of the core (`compat/own-images.yaml`), a
third-party image, a loopback registry, a duplicate or an unknown key is refused
(exit 2). In candidate mode a pin of a listed image:

1. passes when the candidate registry behind `--registry` serves it: the digest there
   is the pinned one and the tag points to it;
2. otherwise must equal its entry (tag and digest) and is reported as a notice
   `published only on release day: <image>:<tag>@<digest> (candidate of <module> @
   <source>)`, neither a pass nor a finding; the published registry is not asked;
3. is a finding when it differs from its entry, or when the candidate registry serves
   the tag with another digest. An entry that no pin uses is a finding too.

Every other pin is resolved as before. The summary line counts the release-day pins
separately; in GitHub Actions each image gets a `::notice::` line. For a local run,
`--candidate-digests=<file>` (a JSON or YAML list of `image`, `tag`, `digest`
written by the module's own image build of its milestone) checks that each listed
entry equals that build; a differing digest is a finding naming both.

CI (`.github/workflows/images.yml`) runs candidate mode on every push to a
`releases/*` branch against the own images built in the job, release mode on demand
(`workflow_dispatch`, `pin-check: release`) before a tag, and release mode in the
job `release-pins` once a tag has published the own images. Before the release day
the candidate run passes with one notice per listed module image, and still fails
on every other pin problem (an unpublished image that is not listed, a moved
third-party tag, a digest no registry has). The release-mode runs need the published
module images and the empty list, so they pass only on the release day.

**Re-pin after a module release.** A module (papaia-me, papaia-connect, the
manager, ...) publishes its image on its version tag; the release record of that
tag (the release notes and the output of its release workflow) names
`<name>:<version>@sha256:<digest>`. Each such image is an item of the release
day: the manager pin `ghcr.io/fidonis/papaia-manager` is one, since the manager's
runtime base is not pinned by digest and its published digest differs from the
candidate. An image pinned with more than one tag (PostgreSQL of several services)
moves only at the pins of the tag that `--ref` names, and a tag none of them carries is
refused with the pinned tags named. Then:

```sh
# 1. Move every pin of the image in compose and service-env.json at once.
tools/check-image-pins repin --ref=ghcr.io/fidonis/papaia-me:0.1.0@sha256:<digest>
# 2. papaia-me, papaia-connect and papaia-knowledge-map: their variable lists
#    name the source commit; regenerate them from a checkout of the module at
#    the released tag.
cd tools && python -m lib.me_profile generate --source <papaia-me at the tag> \
    --image ghcr.io/fidonis/papaia-me:0.1.0@sha256:<digest>
python -m lib.connect_env generate --source <papaia-connect at the tag> \
    --image ghcr.io/fidonis/papaia-connect:0.1.0@sha256:<digest>
python -m lib.knowledge_map_env generate --source <papaia-knowledge-map at the tag> \
    --image ghcr.io/fidonis/papaia-knowledge-map:0.3.0@sha256:<digest>
python -m lib.me_profile check && python -m lib.connect_env check \
    && python -m lib.knowledge_map_env check
# 3. Remove the image from compat/release-day-images.yaml and check again.
tools/check-image-pins check --mode=release
```

For papaia-work (`papaia-work-web`, `papaia-work-bff`), also copy
`src/work-bff/work_bff/me/personal-settings.yaml` from a checkout at the released tag,
unchanged, to `src/infra/work/personal-settings.yaml`: what Mein Bereich shows of the
workplace, and what persons export and delete there themselves. Take the entries of
`src/work-bff/work_bff/me/exposes.yaml` over to `src/infra/work/exposes.yaml` as well and
keep the header of the core: `person erase` compares the receipt of the workplace with the
storage categories of this file, and the record of processing is made from it.

`python -m lib.connect_env check` fails when the registry reads a variable that the
compose file neither sets nor keeps at the image's default with a recorded reason
(`DEFAULTS` in `tools/lib/connect_env.py`), and when the development setting
`CONNECT_DEV_OWNER_LOGIN` is set or documented anywhere.
`python -m lib.knowledge_map_env check` does the same for `knowledge-map-mcp`
(`DEFAULTS` in `tools/lib/knowledge_map_env.py`) and fails when a setting the
image refuses to start with (`OIDC_ALLOWED_AZP`, `OIDC_ROLES_CLAIM`) or one of
the dropped `KM_EXTRA_AUDIENCES` and `KM_ALLOWED_AZP` comes back.

`repin` refuses an unpinned or floating reference, a loopback registry and an image
pinned nowhere, and leaves the own images of the core to `tools/build-images pin`.
It never edits the signed bill of materials: the release regenerates and signs it
with the new digest.

A pre-release `VERSION` (`1.10.0-rc.1`) is a candidate of its release: the start
check reads the bill of materials of suite `1.10.0` (`compat/suite-1.10.0.yaml`,
bound to suite `1.10.0`) and says "(candidate)"; add-on ranges and the
compatibility matrix judge it as `1.10.0`.

### Pre-flight before the bill of materials is signed

Once papaia-addons and every module repository with a `deploy/papaia-addon/` are tagged
(suite 1.16.0: papaia-studio, papaia-flow and papaia-assist), write their files into
`compat/addon-files.yaml` and commit it, from a checkout of the core:

```sh
git -C ../papaia-addons -c core.autocrlf=false archive v<version> \
    | python3 tools/addon_files.py --repository=papaia-addons --version=<version>
# The same for each module repository, with its add-on folder only:
git -C ../papaia-studio -c core.autocrlf=false archive v<version> deploy/papaia-addon \
    | python3 tools/addon_files.py --repository=papaia-studio --version=<version>
```

Then make the bill of materials, and check it before it is signed:

```sh
python3 tools/addon_files.py --check=compat/suite-<version>.yaml
```

The check reads the bill without a signature and compares three things: the bill, the row of its
suite in `compat/suite.yaml`, and the list. Exit code 0: the bill names a repository for every
add-on of the row, each version lies in its range, and the list holds the entry of that commit and
version with the add-ons of the row. Exit code 1: it names each fault, for example

- `compat/suite.yaml` has no row for the suite: write the row first;
- the row names a module with a repository of its own that the bill does not hold;
- `compat/suite-kit.yaml`, once it is of the same suite, names such a module and the row does not;
- a commit has no entry in the list, the entry is that of another version, or it lacks an add-on
  (for papaia-addons every one it ships, also `qdrant-ingest` and `paperless-connect`);
- the commit of papaia-addons is the one the suite before delivered, although the row moves its
  add-ons.

Do not sign then: correct it and commit it, and make the bill again (its `papaia` commit has to
hold the list). With exit code 0 it prints each repository with version and commit: compare them
with the tags. Exit code 2: the bill, the matrix or the list cannot be read. A script that signs
runs the check before it touches the key and ends on every code but 0.

## Own images of the core

A core service that runs code of this repository runs it from an image built
here: `papaia-egress`, `papaia-lifecycle`, `papaia-audit`, `papaia-people`, `papaia-docker-gate` and `papaia-extract` today. A stock image with the code
mounted in, or an image built by Compose (`build:`), is not used: the start
check would have nothing to compare it with. The images are listed in
[`compat/own-images.yaml`](../compat/own-images.yaml) (schema
`papaia.own-images/1`) with their Dockerfile, every file the build may read,
the compose services that run them and their license.

Each Dockerfile starts from a base pinned by tag and digest, copies only the
declared inputs, sets a numeric user other than root and carries the notice
files under `/usr/share/licenses/<image>/`: `LICENSE`,
`THIRD_PARTY_LICENSES.md` (the runtime components) and `texts/` with the full
license texts the base image does not already hold (Debian keeps one copyright
file per package under `/usr/share/doc/`). The label
`org.opencontainers.image.licenses` names the license. `tools/build-images
check` and the test suite enforce these rules, and that the compose services
pin `<name>:<VERSION>@sha256:<digest>`.

A stage that only fetches files for the target may run on the build platform
(`FROM --platform=$BUILDPLATFORM`, the only flag allowed on `FROM`):
`papaia-audit` unpacks the wheels pinned by hash in its `requirements.txt` for
the target platform there, without compiling or running them, and the final
stage copies the result. Both variants are thus built without emulation.

The same rule carries a Debian security fix the pinned base digest does not
hold yet. The Debian-based images (`papaia-egress`, `papaia-lifecycle`,
`papaia-replay`, `papaia-people`, `papaia-chat-relay`, `papaia-docker-gate`,
`papaia-extract`)
have a `debian-fixes` stage on the build platform: it downloads the fixed
packages of the target platform in exact versions from the Debian sources of
the base (apt checks the archive signature and each package's hash), installs
them with `dpkg --root` into a copy of the target base without running any of
its programs, and the final stage copies only the changed files and the dpkg
records. Today these are `libzstd1` `1.5.7+dfsg-1+deb13u1` (CVE-2026-124851),
`zlib1g` `1:1.3.dfsg+really1.3.1-1+deb13u1` (CVE-2026-85091), the OpenSSL
packages `libssl3t64`, `openssl` and `openssl-provider-legacy` `3.5.10-1~deb13u1`
(CVE-2026-107494, CVE-2026-124709): the base carries `3.5.7-1~deb13u3`, the glibc
packages `libc6` and `libc-bin` `2.41-12+deb13u6` (CVE-2026-136270): the base carries
`2.41-12+deb13u4`, and the shadow packages `passwd` and `login.defs`
`1:4.17.5-0+deb13u1` (CVE-2026-150246): the base carries `1:4.17.4-2`. No other
package is upgraded, and no exception is written for a finding that has a fix.
Once a digest of the base tag carries these versions, the pin moves to it and
the stage goes. A fixed version that the Debian archive no longer serves fails
the build loudly rather than silently taking another one.

The Alpine-based image `papaia-audit` takes an Alpine security fix the same
way: its `alpine-fixes` stage on the build platform has apk fetch the fixed
package for the target architecture (`--arch`) in its exact version from the
Alpine repositories of the base, check it with the base's signing keys and
install it into a copy of the target base (`--root`, `--no-scripts`) without
running any of its programs; the final stage starts from `scratch` and copies the
whole prepared file system, so apk's removal of the files of the version it
replaced holds: no file of an older version (a library carries its version in its
name) stays next to the new one. The final stage sets the environment of the base
itself. apk keeps no log and no index cache, so the build stays reproducible.
`tests/test_own_images_registry.py` reads the built image back and fails on a file
that an older package version listed and no package lists any more, in this image
and in the Debian-based ones. Today these are `krb5-libs` `1.22.5-r0` (CVE-2026-107364,
CVE-2026-112315 to CVE-2026-112323, CVE-2026-118380, CVE-2026-119079,
CVE-2026-40355, CVE-2026-40356, CVE-2026-71199, CVE-2026-71200, fixed from
`1.22.3-r0` on), which the pinned `python:3.12.16-alpine3.24` digest still carries in
`1.22.2-r1`, `libcrypto3` and `libssl3` `3.5.10-r0` (the base carries `3.5.9-r0` with
CVE-2026-124709, a denial of service in the QUIC server of OpenSSL, fixed from
`3.5.9-r2` on), `busybox`, `busybox-binsh` and `ssl_client` `1.37.0-r35` (the base
carries `1.37.0-r31` with CVE-2026-140044, CVE-2026-38753, CVE-2026-38754 and
CVE-2026-124747), `sqlite-libs` `3.54.1-r2` (the base carries `3.53.4-r0` with
CVE-2026-119373, CVE-2026-119374 and CVE-2026-119379, fixed in `3.54.1-r0`;
`3.54.1-r1` also fixes CVE-2026-119586, `3.54.1-r2` CVE-2026-154739 and
CVE-2026-154740) and `musl` and `musl-utils` `1.2.6-r5` (the base carries `1.2.6-r3` with
only the first part of the fix for CVE-2026-107891; `1.2.6-r5` has the rest and fixes
OVE-20261229-0001). These are the versions the repositories of the base serve, for both
platforms.
The same rules hold: no other package is upgraded, no exception is written, the
stage goes once a digest of the base tag carries the fix, and a version the
repositories no longer serve fails the build.

`tools/build-images` takes an image from the checkout to the bill of
materials:

```sh
# 1. Build linux/amd64 and linux/arm64 from the committed inputs and push.
tools/build-images build --registry=<prefix> --out=builds.json
# 2. Sign each digest into the signature repository (behind <prefix>).
COSIGN_PASSWORD=... tools/build-images sign --builds=builds.json --key=<cosign key>
# 3. Pin the digests in compose.
tools/build-images pin --builds=builds.json
# 4. The image entries of the core for the bill of materials.
tools/build-images bom-entries --sbom=ghcr.io/fidonis/papaia-egress=<sbom> ...
```

- `<prefix>` is empty for the release registry, or the prefix of a local
  registry such as `127.0.0.1:5000/unpublished/`. The images then lie under
  `<prefix>ghcr.io/fidonis/<image>`, which is where an installation with
  `PAPAIA_IMAGE_MIRROR=<prefix>` pulls and checks them. The compose files
  always name `ghcr.io/fidonis/<image>`; there is no image name that exists
  only locally.
- The build is reproducible. The context holds only the declared inputs and
  `LICENSE`; timestamps are fixed (`SOURCE_DATE_EPOCH=0`) and no provenance or
  SBOM attestation is added to the index. The same inputs and `VERSION`
  therefore give the same digest on any host and from any later commit, and
  anyone can rebuild a release and compare it with the pin. Inputs with
  uncommitted changes are refused.
- A change to an input (the Dockerfile, the program, its notice), to `LICENSE`
  or to `VERSION` changes the digest: rebuild and pin in the same change.
  The live test `tools/tests/test_own_images_registry.py` fails while the pin
  is stale.
- The signing key is a cosign key file outside the checkout; its passphrase is
  read from `COSIGN_PASSWORD` only. With `--cosign=<binary>` the host's
  registry login is used (release); without it cosign runs as a pinned
  container on the host network (local registry). For a loopback registry the
  signature is not written to the public transparency log.
- CI (`.github/workflows/images.yml`) builds every own image on each pull
  request, push and night into a registry inside the job and scans both
  platforms of the built digest (`tools/scan-images scan`, Trivy pinned by
  digest) and applies the [image scan rule](#image-scan-rule): a critical or
  high finding with a fix fails, one without a fix is reported. Reports, the
  list of findings without a fix and the CycloneDX SBOM of each platform are
  kept as the `images-report` artefact.
- On a version tag the `publish` job, the only one that may request an OIDC
  token, rebuilds into `ghcr.io/fidonis/`, refuses digests other than the
  compose pins (`tools/build-images verify`; the scan job checked its build
  against the same pins), signs each digest with the workflow identity and
  attaches both SBOMs as cosign attestations of type `cyclonedx`, next to the
  image (`tools/build-images sign-keyless`). The job runs only when the
  repository variable `PAPAIA_PUBLISH_IMAGES` is `true`. The signature by the
  release key in the signature repository (3 of the release gate) stays with
  the release process. Check a released image and fetch its SBOM:

  ```sh
  id='^https://github\.com/Fidonis/papaia/\.github/workflows/images\.yml@refs/tags/v'
  issuer=https://token.actions.githubusercontent.com
  cosign verify --certificate-identity-regexp "$id" \
      --certificate-oidc-issuer "$issuer" ghcr.io/fidonis/papaia-egress@sha256:<digest>
  cosign verify-attestation --type cyclonedx --certificate-identity-regexp "$id" \
      --certificate-oidc-issuer "$issuer" ghcr.io/fidonis/papaia-egress@sha256:<digest> \
      | jq -r .payload | base64 -d | jq .predicate
  ```
- An own image gets no exception at start: it must be listed with its digest
  and signed, like every other image. For a local test environment that means
  the local registry, its test key, and a test bill of materials signed with
  that key.

### Image scan rule

Every image scan of the core decides from the complete Trivy report: the
scanner lists every finding of every severity, with and without a fix; no
`--ignore-unfixed` and no severity filter drop a finding before the decision
(`tools/scan-images`, `tools/lib/image_scan.py`).

- A CRITICAL or HIGH finding with a fix (the report names a `FixedVersion`)
  fails the scan, unless an entry allowed below covers it. Take the fix into
  the image instead: rebuild on a fixed base, or install the fixed package
  version (see the `debian-fixes` stage above), and pin the new digest.
- A CRITICAL or HIGH finding without a fix passes and is reported. It is never
  written into `security/exceptions.yaml`; an entry that only covers findings
  without a fix fails the scan and is removed.
- MEDIUM, LOW and UNKNOWN findings are counted and do not fail.
- An expired entry fails the scan on its own. An entry whose `approved_by`
  still says pending waives nothing.

**Where the report is.** Every run of "Core images"
(`.github/workflows/images.yml`) keeps the artefact `images-report` for 90
days: the Trivy JSON report and the CycloneDX SBOM of each image and platform,
and `no-fix.txt`, one tab-separated line per CRITICAL or HIGH finding without
a fix (image digest, platform, id, package, installed version, severity). The
step summary of the run has a table with the counts per image and platform:
failing, excepted, without fix and other. Titles and descriptions of the
findings are not printed. Locally:

```sh
tools/scan-images scan --builds=builds.json --out=scan/ --summary=summary.md
cut -f1,6 scan/no-fix.txt | sort | uniq -c   # counts per image and severity
tools/scan-images gate --report=r.json --artifact=<ref> --no-fix=no-fix.txt
```

**Exceptions for the own images** stay as they are: HIGH only, `expires` at
most 90 days ahead, countersigned by the security officer. A CRITICAL finding
with a fix of an own image is never excepted.

**Exceptions for any other image** (a third-party image, or an image of the
project that the core does not build, see below) are allowed only for a finding
with a fix that the image cannot take in yet: its distribution already ships
the fixed package while the upstream image is not rebuilt, or a component of
the image has no release with the fix yet. The entry is scoped to the scanned
digest, which the checkout must pin, and ends at most 14 days after it was
added:

```yaml
  - image: docker.io/library/postgres@sha256:<digest>  # the pinned digest, no tag
    id: CVE-2026-12345
    package: libexample1
    severity: HIGH                 # HIGH or CRITICAL, as the report names it
    reason: >-
      Debian ships the fixed package; the upstream image is not rebuilt yet.
    added: 2026-11-25
    expires: 2026-12-09            # at most 14 days after added
    approved_by: security officer  # countersignature; pending waives nothing
```

The gate refuses such an entry without a digest, with a tag, with a longer
term, with an `added` date in the future, for an own image, for a digest the
checkout no longer pins and, for an image under `ghcr.io/fidonis/`, with the
severity CRITICAL; it waives nothing for another digest. Re-pin the rebuilt
image before the entry expires; an expired entry fails the scan of its image.
An entry for one digest never fails or waives the scan of another image.

**Pinned images the core does not build.** The images of the own-image
declaration are built and scanned by "Core images". Every other image the
compose files pin is scanned by `.github/workflows/image-scan.yml` on a pull
request that changes `src/`, `security/exceptions.yaml` or the scanner, every
Monday and on demand. The workflow splits the list by where the image is
published:

- An image under `ghcr.io/fidonis/` (the module images the core pins, such as
  `papaia-me`, `papaia-manager` or `qdrant-mcp-rbac`) is built in a repository of
  the project and can be rebuilt on a fixed base like an own image. A CRITICAL
  or HIGH finding with a fix fails the job of the image, decided by the same
  gate (`tools/scan-images pinned`) and the rule above, with the exceptions of
  this file: the entries for the digest of the image (at most 14 days, HIGH
  only). The rebuild is done in the image's repository; pin its new digest in
  the compose files afterwards. A CRITICAL finding with a fix always fails.
- Any other image is an upstream image: a new upstream tag fixes it, so its job
  only reports. The list of fixable CRITICAL findings is in the log of the job
  and the counts are in the step summary.

The list comes from the pins of the compose files: a new `ghcr.io/fidonis/`
pin is gated without a change to the workflow. A "Gate self test" job of the
workflow checks on every run that a seeded finding with a fix fails an image
under `ghcr.io/fidonis/` and passes any other image.

The step summary of each run has one table with a line per image: its scope,
the repository its `org.opencontainers.image.source` label names, the counts
of CRITICAL and HIGH findings with a fix, the findings excepted, the findings
without a fix and the result (`fails`, `passes`, `report only`). When an image
fails, the summary names it with its repository, which is the one to rebuild; an
image without the label is named as such. The Trivy report of each image is
kept for 90 days as the artefact `trivy-<image>`. Locally:

```sh
tools/scan-images pinned --report=trivy-<image>.json --artifact=<ref>
tools/scan-images summary --reports=reports/ --images=images.json
```

**Monthly review.** On the first working day of each month a maintainer reads
`no-fix.txt` of the latest "Core images" run on the milestone branch (or the
default branch when no milestone is open), rebuilds or re-pins every image for
which a fix has appeared since, and adds a row to the table below: the date,
the run, the counts per image and the actions taken.

#### Monthly review

| Date | Run | Findings without a fix per image | Actions |
|---|---|---|---|
