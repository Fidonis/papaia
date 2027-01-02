"""Mein Bereich and the manager as person clients of the connection registry (profile
`connect` with `me` or `manager`).

Me lists a person's accounts, mandates and uses at the registry and ends a mandate
(`GET /api/v1/me/accounts`, `/me/mandates`, `/me/uses`,
`DELETE /api/v1/me/mandates/{account}/{service}`), always for the person of the token. The
registry accepts such a token when its `azp` is in `CONNECT_PERSON_CLIENTS`, its `aud`
is `papaia-connect`, and the caller presents a client certificate of the platform CA.
The core wires the two profiles only while both are on:

- `src/infra/me/pki.yaml` asks for a client certificate of `me-web` next to its server
  certificate while `connect` is on as well (lib/pki.py, `client.with_profiles`);
- this module writes `overrides/docker-compose.me-connect.override.yml`:
  - while both profiles run on this host, `me-web` (no other service of the profile)
    joins `papaia-connect-net`, mounts its directory of the platform PKI read-only and
    gets the paths of the CA, the certificate and the key (`ME_ENV`, listed under
    `with_profiles` in src/infra/me/service-env.json);
  - while the profiles `manager` and `connect` both run on this host, `papaia-manager` joins
    the same network, mounts `pki/core/papaia-manager/` of the platform PKI read-only (a
    client certificate only, src/manager/pki.yaml) and gets its paths (`MANAGER_ENV`,
    Fidonis/papaia#1067). Without them the manager sends nothing to the registry and says so;
  - while the registry runs on this host, it gets `CONNECT_PERSON_CLIENTS`: the
    operator's value from `infra/connect/.env`, with `papaia-me` added while the
    profile `me` is on for the installation and taken out while it is off, and likewise
    `papaia-manager` with the profile `manager`, whose administrators manage the accounts
    a service owns (Fidonis/papaia#879, papaia-connect#27);
  - while the profile `rag` is on for the installation and the naming register of the
    core lists `svc-rag-ingest` as a service account of `papaia-rag`, it also gets
    `CONNECT_SERVICE_CLIENTS` with `svc-rag-ingest=rag` and `CONNECT_PERSON_TOKEN_SERVICES`
    with `rag`, each merged into the operator's value: the ingester then reads the
    accounts it owns and never an account of a person. The registry refuses to start with
    a service client the register does not list, so neither is written before the
    register entry (papaia-kit) is in the snapshot;
- the exchange right itself is the pairing `papaia-me` -> `papaia-connect` with the
  effects r and d (lib/realm_sync.py `PAIRING_EFFECTS`): it comes from the bill of
  materials and is assigned once approved: with `pairing confirm` while approvals.four_eyes
  is off, otherwise by a second person's `pairing approve`. Without it Me gets no token for
  the registry. The same holds for the pairing `papaia-manager` -> `papaia-connect` with the
  effects r, w and d: until it is confirmed, the manager's entry in the list admits no token.
  The manager's client is one of the realm template, so `template_pairs` tells the realm sync
  that it is installed.

The file is written atomically, mode 0644, and removed when the registry does not run on
this host. Every write and every removal is one `papaia.audit/1` row without content; a run
that changes nothing writes none.
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import sys
from collections.abc import Callable
from pathlib import Path

import yaml

from . import common, kit_names, module_tls

ME_PROFILE = "me"
CONNECT_PROFILE = "connect"
CLIENT = "papaia-me"
MANAGER_PROFILE = "manager"
MANAGER_CLIENT = "papaia-manager"
MANAGER_SERVICE = "papaia-manager"
AUDIENCE = "papaia-connect"
RAG_PROFILE = "rag"
# The ingester's service account at the registry: `client=service` in
# CONNECT_SERVICE_CLIENTS, the service in CONNECT_PERSON_TOKEN_SERVICES.
RAG_SERVICE_CLIENT = "svc-rag-ingest"
RAG_SERVICE = "rag"
RAG_OWNER = "papaia-rag"
SERVICE_VARIABLE = "CONNECT_SERVICE_CLIENTS"
PERSON_TOKEN_VARIABLE = "CONNECT_PERSON_TOKEN_SERVICES"
ME_SERVICE = module_tls.ME_SERVICE
REGISTRY_SERVICE = "connect"
NETWORK = "papaia-connect-net"
VARIABLE = "CONNECT_PERSON_CLIENTS"
OVERRIDE = "docker-compose.me-connect.override.yml"
OVERRIDE_REF = f"overrides/{OVERRIDE}"
WRITER = "papaia-ctl/me-connect"

TLS_DIR = module_tls.TLS_DIR
# What me-web reads to call the registry with mutual TLS. The CA is the platform CA of the
# PKI: the registry's server certificate is one of it, while SSL_CERT_FILE is the local CA
# of the identity provider.
ME_ENV = {
    "ME_CONNECT_CA_FILE": f"{TLS_DIR}/ca.crt",
    "ME_CONNECT_CERT_FILE": f"{TLS_DIR}/client.crt",
    "ME_CONNECT_KEY_FILE": f"{TLS_DIR}/client.key",
}

# Where papaia-manager finds the same three files. Not TLS_DIR: the container also holds the
# certificate of its audit source, of another CA, under /run/papaia/audit.
MANAGER_TLS_DIR = "/run/papaia/connect"
MANAGER_ENV = {
    "CONNECT_TLS_CA_FILE": f"{MANAGER_TLS_DIR}/ca.crt",
    "CONNECT_TLS_CERT_FILE": f"{MANAGER_TLS_DIR}/client.crt",
    "CONNECT_TLS_KEY_FILE": f"{MANAGER_TLS_DIR}/client.key",
}

MAX_CLIENTS = 32
# An OIDC client id as the registry compares it with `azp`. No `$` (Compose would read an
# interpolation), no space and no comma inside a name.
_CLIENT_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._:-]{0,127}\Z")
# An item of CONNECT_SERVICE_CLIENTS (`client=service`) or CONNECT_PERSON_TOKEN_SERVICES.
_SERVICE_ITEM_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._:-]{0,127}(=[a-z0-9][a-z0-9-]{0,62})?\Z")


class MeConnectError(ValueError):
    """A value the override cannot be written with; the message names it."""


def _names(operator: str, variable: str, pattern: re.Pattern[str]) -> list[str]:
    names: list[str] = []
    for raw in operator.split(","):
        name = raw.strip()
        if not name:
            continue
        if not pattern.match(name):
            raise MeConnectError(
                f"{variable} in infra/connect/.env: {name[:40]!r} is not a client id "
                "(letters, digits, '.', '_', ':', '-', at most 128 characters)"
            )
        if name not in names:
            names.append(name)
    return names


def _toggle(names: list[str], name: str, on: bool) -> None:
    if name in names and not on:
        names.remove(name)
    elif on and name not in names:
        names.append(name)


def _joined(names: list[str], variable: str) -> str:
    if len(names) > MAX_CLIENTS:
        raise MeConnectError(f"{variable}: at most {MAX_CLIENTS} clients")
    return ",".join(names)


def person_clients(operator: str, *, me_on: bool, manager_on: bool = False) -> str:
    """The operator's comma-separated list, each name once and in its order, with
    `papaia-me` while the profile `me` is on and `papaia-manager` while the profile
    `manager` is on, each taken out while its profile is off."""
    names = _names(operator, VARIABLE, _CLIENT_RE)
    _toggle(names, CLIENT, me_on)
    _toggle(names, MANAGER_CLIENT, manager_on)
    return _joined(names, VARIABLE)


def rag_service_registered(snapshot: Path = kit_names.SNAPSHOT_PATH) -> bool:
    """Whether the core's naming register lists the ingester's service account for the
    module `papaia-rag`, the condition under which the registry accepts it."""
    try:
        entries = json.loads(snapshot.read_text(encoding="utf-8")).get("entries") or []
    except (OSError, ValueError, AttributeError):
        return False
    return any(
        isinstance(e, dict) and e.get("name") == RAG_SERVICE_CLIENT
        and e.get("kind") == "service-account" and e.get("owner") == RAG_OWNER
        for e in entries
    )


def _merged(operator: str, variable: str, item: str) -> str:
    names = _names(operator, variable, _SERVICE_ITEM_RE)
    _toggle(names, item, True)
    return _joined(names, variable)


def _mount(service: str = ME_SERVICE, target: str = TLS_DIR) -> str:
    return f"${{PAPAIA_PKI_DIR}}/core/{service}:{target}:ro"


def template_pairs(root: dict[str, str]) -> frozenset[tuple[str, str]]:
    """The pair of the manager with the registry while the profile `manager` is on for the
    installation. Its client comes from the realm template, not from a module, so nothing
    else says that this side of the pairing is installed."""
    if MANAGER_PROFILE not in common.cluster_profiles(root):
        return frozenset()
    return frozenset({(MANAGER_CLIENT, AUDIENCE)})


class PlanError(Exception):
    """The installation cannot be planned now: what the service grants assign is not known."""


def granted_clients(
    config_dir: Path, repo_root: Path | None, *, strict: bool = False
) -> list[str]:
    """`account=service` for each service account whose grant of the registry's audience the
    realm sync assigns (`plan.service_grants`, ADR 0060): the registry takes exactly the
    accounts that hold the scope and are on the allow lists. A grant that is waiting, revoked
    or no longer allowed by what the declarations say gives none. The registry takes a
    service client for the whole service: it cannot limit the account to the effects of the
    grant, so a read grant gives what the registry allows a client of that service.
    The registry accepts an account only for the service of its module
    (`ServiceAccounts.belongs_to`): an account of an installed add-on for the add-on's module
    name (the owner of its row in the installation register), a registered account of the
    platform for its owner without the prefix `papaia-` (`svc-rag-ingest`, owner
    `papaia-rag`, is the service `rag`). An account with no such service is left out. Nothing
    that cannot be planned grants anything; with `strict` an installation that cannot be
    planned raises `PlanError` instead of answering "no client", so that a caller never takes
    a fault for "nobody is granted"."""
    if repo_root is None:
        return []
    from . import envtree
    from . import realm_sync as rs  # the realm sync imports the render path

    if not rs.service_grants_path(config_dir).exists():
        return []  # no grant was ever recorded: nothing to plan for
    try:
        tree = envtree.load_config_dir_tree(config_dir, repo_root)
        plan, _ = rs.installation_plan(tree, config_dir, repo_root, person_policies=False)
        register = rs.reading_register(config_dir)
    except (rs.RealmSyncError, OSError, ValueError) as exc:
        if strict:
            raise PlanError(str(exc)) from None
        return []
    items = []
    for account in sorted(plan.service_grants.get(AUDIENCE, {})):
        row = register.installed.get((account, "service-account"))
        entry = register.service_accounts.get(account)
        if row is not None:
            service = row.owner
        elif entry is not None and entry.owner.startswith("papaia-"):
            service = entry.owner.removeprefix("papaia-")
        else:
            continue
        item = f"{account}={service}"
        if _SERVICE_ITEM_RE.match(item):
            items.append(item)
    return items


def override(
    root: dict[str, str],
    connect_env: dict[str, str],
    *,
    rag_registered: bool | None = None,
    granted: list[str] | tuple[str, ...] = (),
) -> dict | None:
    """The override for the root `.env` `root` and the registry's own `.env`; None when
    the registry does not run on this host. `rag_registered` stands in for the register
    lookup (rag_service_registered) in tests. `granted`: the `account=service` items of
    the service grants of the registry's audience (`granted_clients`); without any the
    override is the one it was before them."""
    host = {p.strip() for p in root.get("COMPOSE_PROFILES", "").split(",") if p.strip()}
    if CONNECT_PROFILE not in host:
        return None
    cluster = common.cluster_profiles(root)
    me_on = ME_PROFILE in cluster
    services: dict = {}
    if ME_PROFILE in host:
        services[ME_SERVICE] = {
            "networks": [NETWORK],
            "volumes": [_mount()],
            "environment": dict(ME_ENV),
        }
    if MANAGER_PROFILE in host:
        services[MANAGER_SERVICE] = {
            "networks": [NETWORK],
            "volumes": [_mount(MANAGER_SERVICE, MANAGER_TLS_DIR)],
            "environment": dict(MANAGER_ENV),
        }
    environment = {
        VARIABLE: person_clients(
            connect_env.get(VARIABLE, ""), me_on=me_on, manager_on=MANAGER_PROFILE in cluster
        )
    }
    if rag_registered is None:
        rag_registered = rag_service_registered()
    if RAG_PROFILE in cluster and rag_registered:
        environment[SERVICE_VARIABLE] = _merged(
            connect_env.get(SERVICE_VARIABLE, ""), SERVICE_VARIABLE,
            f"{RAG_SERVICE_CLIENT}={RAG_SERVICE}",
        )
        environment[PERSON_TOKEN_VARIABLE] = _merged(
            connect_env.get(PERSON_TOKEN_VARIABLE, ""), PERSON_TOKEN_VARIABLE, RAG_SERVICE
        )
    if granted:
        merged_value = environment.get(SERVICE_VARIABLE, connect_env.get(SERVICE_VARIABLE, ""))
        for item in granted:
            merged_value = _merged(merged_value, SERVICE_VARIABLE, item)
        environment[SERVICE_VARIABLE] = merged_value
    services[REGISTRY_SERVICE] = {"environment": environment}
    return {"services": services}


def _render(doc: dict) -> bytes:
    head = (
        "# Generated by papaia-ctl (the person clients of the connection registry); do not edit.\n"
        f"# {VARIABLE} of the registry is set in infra/connect/.env.\n"
    )
    body = head + yaml.safe_dump(doc, sort_keys=False, default_flow_style=False)
    return common.with_generated_marker(body).encode()


def _replace_override(
    config_dir: Path, path: Path, target: bytes | None, change, place=None
) -> None:
    """Replace the override atomically (written next to it, then renamed) or remove it, with
    one audit row of the change, also where it fails. `place` is set in a run as root
    (`pairing_approval._place`): the override and the audit files are then opened through its
    descriptors, and what is created is handed to the owner of the configuration directory."""
    from . import config_owner  # POSIX only, and this module is imported on Windows too
    from . import realm_sync as rs  # the realm sync imports the render path

    audit_file = rs.audit_path(config_dir)
    owned: dict = {}
    if place is not None:
        owned = {"folder": place.folder(audit_file.parent.relative_to(config_dir)),
                 "owner": place.owner}
    with rs.AuditLog(audit_file, rs.new_correlation_id(), writer=WRITER, **owned) as audit:
        try:
            if target is None:
                path.unlink(missing_ok=True)
            elif place is not None:
                _write_for_owner(place, path, target)
            else:
                path.parent.mkdir(parents=True, exist_ok=True)
                tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
                fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o644)
                with os.fdopen(fd, "wb") as fh:
                    os.fchmod(fh.fileno(), 0o644)
                    fh.write(target)
                    fh.flush()
                    os.fsync(fh.fileno())
                os.replace(tmp, path)
        except (OSError, config_owner.OwnerError):
            audit.write(change, "error", "io", host=True)
            raise
        audit.write(change, "allowed", host=True)


def _write_for_owner(place, path: Path, target: bytes) -> None:
    """The override as a run as root writes it: a new file next to it, in the folder opened
    without following a link, handed to the owner of the configuration directory and renamed
    over the old one. Nothing else changes its owner."""
    from . import config_owner

    folder = place.folder(path.parent.relative_to(place.config_dir))
    tmp = f".{path.name}.{os.getpid()}.tmp"
    fd = config_owner.open_file(folder, tmp, os.O_WRONLY | os.O_CREAT, place.owner,
                                path.with_name(tmp), exclusive=True)
    try:
        with os.fdopen(fd, "wb") as fh:
            os.fchmod(fh.fileno(), 0o644)
            fh.write(target)
            fh.flush()
            os.fsync(fh.fileno())
        os.rename(tmp, path.name, src_dir_fd=folder, dst_dir_fd=folder)
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp, dir_fd=folder)
        raise


def _read_for_owner(place, path: Path) -> bytes:
    """The override as a run as root reads it: in the folder opened without following a link,
    a file with one link of the owner of the configuration directory, or of root, whose runs
    write it too."""
    from . import config_owner

    folder = place.folder(path.parent.relative_to(place.config_dir))
    owner = place.owner
    if os.stat(path.name, dir_fd=folder, follow_symlinks=False).st_uid == 0:
        owner = (0, 0)
    fd = config_owner.open_file(folder, path.name, os.O_RDONLY, owner, path)
    with os.fdopen(fd, "rb") as fh:
        return fh.read()


def _edit_clients(config_dir: Path, edit: Callable[[list[str]], list[str]]) -> bool:
    """Rewrite the service clients of the override on disk, from the file alone: `edit` gets
    the listed `account=service` items and returns the ones to list. True when the override
    changed, False when there is none or nothing changes in it; raises where it cannot be
    read or written. As root the new file belongs to the owner of the configuration
    directory (lib/config_owner.py)."""
    from . import pairing_approval as pa  # both import the render path
    from . import realm_sync as rs

    path = config_dir / "overrides" / OVERRIDE
    if not path.is_file():
        return False
    as_root = os.geteuid() == 0
    with pa._place(config_dir, create=False) if as_root else contextlib.nullcontext() as place:
        content = path.read_bytes() if place is None else _read_for_owner(place, path)
        try:
            doc = yaml.safe_load(content.decode("utf-8"))
        except (UnicodeDecodeError, yaml.YAMLError) as exc:
            raise rs.RealmSyncError(f"{path} cannot be read: {exc}") from None
        env = (((doc or {}).get("services") or {}).get(REGISTRY_SERVICE) or {}).get("environment")
        value = env.get(SERVICE_VARIABLE, "") if isinstance(env, dict) else None
        if not isinstance(value, str):
            return False
        items = [i for i in value.split(",") if i]
        listed = edit(items)
        if listed == items:
            return False
        if listed:
            env[SERVICE_VARIABLE] = ",".join(listed)
        else:
            env.pop(SERVICE_VARIABLE, None)
        change = rs.Change("file", OVERRIDE_REF, "override written", "override.write")
        _replace_override(config_dir, path, _render(doc), change, place)
    return True


def drop_client(config_dir: Path, account: str, taken: list[str] | None = None) -> bool:
    """Take one account's client out of the override on disk (`_edit_clients`): neither a
    revoke nor the removal of a grant waits for a plan that may not be buildable. `taken`
    gets the items taken out, before the write, so that a way back can list them again
    (`restore_clients`). The running registry is recreated from the override by the command
    that brings it up (`start`)."""

    def without(items: list[str]) -> list[str]:
        kept = [i for i in items if i.split("=", 1)[0] != account]
        if taken is not None:
            taken.extend(i for i in items if i not in kept)
        return kept

    return _edit_clients(config_dir, without)


def restore_clients(config_dir: Path, clients: list[str]) -> bool:
    """List again what `drop_client` took out, for grants that a way back restored."""

    def with_clients(items: list[str]) -> list[str]:
        named = {i.split("=", 1)[0] for i in items}
        return items + [c for c in clients
                        if _SERVICE_ITEM_RE.match(c) and c.split("=", 1)[0] not in named]

    return _edit_clients(config_dir, with_clients)


def generate_override(config_dir: Path, repo_root: Path | None = None) -> Path | None:
    """Write, replace or remove the override; returns its path while it exists. With
    `repo_root` the service grants of the registry's audience are added (`granted_clients`)."""
    from . import realm_sync as rs  # the realm sync imports the render path

    root = common.parse_env_file(config_dir / ".env")
    connect_env = common.parse_env_file(config_dir / "infra" / "connect" / ".env")
    path = config_dir / "overrides" / OVERRIDE
    try:
        granted = granted_clients(config_dir, repo_root, strict=True)
    except PlanError as exc:
        if path.is_file():
            # Not "nobody is granted": a registry recreated from an override without its
            # clients would refuse every service that was let in. The override stays; a
            # revoke still takes its client out of it (`drop_client`).
            print(f"ERROR: the registry's service clients cannot be planned ({exc}); its "
                  "override is left as it was, so it may still list a client whose grant was "
                  "revoked by an earlier command. Correct what the message names, then run "
                  "'papaia-ctl start'.", file=sys.stderr, flush=True)
            return path
        granted = []
    doc = override(root, connect_env, granted=granted)
    target = _render(doc) if doc is not None else None
    try:
        current = path.read_bytes() if path.is_file() else None
    except OSError:
        current = b""
    if current == target:
        return path if target is not None else None
    if target is None:
        change = rs.Change("file", OVERRIDE_REF, "override removed", "override.delete",
                           effect="delete")  # fmt: skip
    else:
        change = rs.Change("file", OVERRIDE_REF, "override written", "override.write")
    _replace_override(config_dir, path, target, change)
    return path if target is not None else None
