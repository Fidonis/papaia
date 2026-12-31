"""`papaia-ctl realm external`: the objects papaia needs in the Keycloak realm of an
external identity provider.

With `AUTH_PROVIDER=external_oidc` that realm belongs to the operator's organisation and
serves other systems. `realm sync` never touches it. This module compares it with the same
plan the bundled realm gets (`realm_sync.installation_plan`) and, when the operator says so,
adds what is missing (docs/external-realm.md):

- `plan`: what is missing, what differs and what is held back. Writes nothing. Without an
  access it lists everything the realm needs.
- `apply`: creates what is missing, with an access handed over for this one run.
- `export`: the same plan as files for an administrator who gives no access.

A separate applier, not `realm_sync._Reconciler` with a flag: that one takes rights away in
most of its steps (mappers, scopes, role mappings, service accounts, realm defaults, client
policies, realm settings), so one forgotten branch would narrow another system. This one has
no code path that sends a DELETE, writes a realm setting or a client policy, and `do` refuses
one. The plan, the representations, the mappers, the scope rules for roles and the audit
rows are those of the realm sync.

Whose an object is. What this module creates carries `papaia.managed=true` and
`papaia.owner`, as in the bundled realm, and `papaia.installation=<id>` (the installation id
of backup_crypt). Only an object with this installation's id is its own: another papaia
installation in the same realm uses the same names. The rules:

- a missing object is created, complete in one request where Keycloak allows it;
- its own object gets the parts it lacks, and the module's public keys and `papaia.*`
  attributes follow the installation; any other setting that differs was changed by an
  administrator and is reported, not changed;
- an object with a planned name that somebody else made is reported where it differs and
  stays untouched. `--adopt=<kind>:<name>` lets this run add missing parts to it (a mapper, an
  optional scope, a role mapping, a switch that was never set); what is set stays as it is,
  and it gets no mark: it remains the operator's;
- a role somebody else made may be held by people nobody meant to admit. Without
  `--adopt=role:<name>` it is a conflict, and this run adds nothing that would make it count in
  papaia: no composite with it, no place in a token scope, no service account's role, and
  nothing for a client whose tokens carry every role of a person. What an earlier run with the
  option added stays.

In a distributed installation the command runs on the controller, whose configuration
directory holds every `.env` and every add-on. Only the public keys an add-on makes on
another node are not there: that node reads them out (`client-keys` of lib/node_shell.py).
What `apply` writes reaches a node with its next bundle (`addon start`, `start`).

A run that stops half way is completed by the next one, since each step compares first.
Every write is one `papaia.audit/1` row (writer `papaia-ctl/external-realm`).
"""

from __future__ import annotations

import json
import os
import re
import sys
import urllib.error
import urllib.parse
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from pathlib import Path

from . import (
    backup_crypt,
    catalog,
    chat_relay,
    chat_servers,
    client_bounds,
    client_keys,
    common,
    deployment,
    memory_profile,
    secrets,
)
from . import external_realm_access as access
from . import keycloak_role_sync as kcs
from . import realm_hardening as rh
from . import realm_sync as rs
from . import service_account_keys as sak

WRITER = "papaia-ctl/external-realm"
INSTALLATION = "papaia.installation"
TEMPLATE = Path("src") / "infra" / "keycloak" / "realm-import" / "papaia-realm.json.template"

# The sign-in clients of the realm template this module creates, by the profile that needs
# them. LocalAI's is not among them: it admits everyone who can sign in until a browser flow
# with a role condition is bound to it (src/infra/keycloak/README.md), which nobody should
# forget in a realm of a whole organisation. The administration UI of agentgateway needs the
# bundled Keycloak.
TEMPLATE_CLIENTS = {
    "librechat": "librechat",
    "litellm": "litellm",
    "manager": "papaia-manager",
    "nginx": "oauth2-proxy",
    "oauth2-proxy": "oauth2-proxy",
}
# The roles of the realm template per profile. Its general roles (`user`, `viewer`,
# `finance`) are examples and would mean something else in the realm of an organisation.
TEMPLATE_ROLES = {
    "librechat": ("librechat-user", "librechat-admin"),
    "litellm": ("litellm-admin",),
    "manager": ("manager-admin",),
    "nginx": ("npm-admin",),
    "localai": ("localai-access",),
    "rag": ("qdrant-admin", "qdrant-ingest-operator"),
}
# Exact callback of a template client whose planned redirect is a pattern, for `doctor`.
_CALLBACKS = {
    "librechat": "/oauth/openid/callback",
    "litellm": "/sso/callback",
    "papaia-manager": "/auth/callback",
}
KINDS = ("role", "scope", "client")
_ADOPT_RE = re.compile(rf"^({'|'.join(KINDS)}):([a-z0-9][A-Za-z0-9_.:-]{{0,127}})$")

# What is compared of a client that exists. Its web origins only at an own one: a client
# made by hand works without them.
_CLIENT_SETTINGS = (
    "enabled", "publicClient", "standardFlowEnabled", "implicitFlowEnabled",
    "directAccessGrantsEnabled", "serviceAccountsEnabled", "fullScopeAllowed",
    "clientAuthenticatorType",
)  # fmt: skip
# A resource server signs nobody in, so nothing else of it matters.
_BEARER_SETTINGS = (
    "enabled", "standardFlowEnabled", "implicitFlowEnabled", "directAccessGrantsEnabled",
    "serviceAccountsEnabled",
)  # fmt: skip
_CLIENT_ATTRIBUTES = (rh.PKCE, rh.BACKCHANNEL_URL)
# Attributes of a client export that belong to the realm it came from.
_FOREIGN_ATTRIBUTES = ("login_theme",)

NOT_COVERED = (
    "client policies (one audience per token, Data's chain, person-only audiences) and realm "
    "settings (token lifetimes, brute-force protection) are not set in an external realm",
)


class ExternalRealmError(Exception):
    """The command cannot run; nothing was changed."""


# ─────────────────────────────────────────────────────────────────────────
# the target
# ─────────────────────────────────────────────────────────────────────────


@dataclass
class RoleTarget:
    name: str
    description: str
    owner: str
    members: set[str] = field(default_factory=set)


@dataclass
class ScopeTarget:
    name: str
    mappers: list[dict]
    event: str = "exchange_right_changed"


@dataclass
class ClientTarget:
    client_id: str
    owner: str
    rep: dict
    mappers: list[dict] = field(default_factory=list)
    # None: not planned (an add-on's export that names none).
    default: set[str] | None = None
    optional: set[str] = field(default_factory=set)
    exchange: bool = False
    spec: rs.ClientSpec | None = None
    # The .env (folder below the configuration directory, key) with the client's secret.
    secret: tuple[str, str] | None = None

    @property
    def bearer(self) -> bool:
        """Signs nobody in and obtains no token: the resource server of an audience."""
        return not (
            self.rep.get("standardFlowEnabled")
            or self.rep.get("serviceAccountsEnabled")
            or self.exchange
        )


@dataclass(frozen=True)
class Nodes:
    """Where the add-ons of a distributed installation run; empty on one host. `keys`: the
    public keys of the clients of add-ons on another node than the controller, None while
    their module has not written them or the node did not hand them over."""

    controller: str = ""
    placed: dict[str, str] = field(default_factory=dict)
    keys: dict[str, list[dict] | None] = field(default_factory=dict)


@dataclass
class Target:
    plan: rs.Plan
    roles: dict[str, RoleTarget]
    scopes: dict[str, ScopeTarget]
    clients: dict[str, ClientTarget]
    notes: list[str]
    nodes: Nodes = Nodes()

    def names(self) -> set[str]:
        return (
            {f"role:{n}" for n in self.roles}
            | {f"scope:{n}" for n in self.scopes}
            | {f"client:{n}" for n in self.clients}
        )


def nodes_of(config_dir: Path, repo_root: Path) -> Nodes:
    """The nodes of a distributed installation, asked for the keys of their add-ons. One
    that does not answer is named and stops nothing: its keys wait for the next run."""
    from . import cluster, executor, topology  # they import the render path

    try:
        if not topology.load_config(config_dir).distributed:
            return Nodes()
        found = cluster.load(config_dir, repo_root)
    except (topology.TopologyError, cluster.ClusterError) as exc:
        raise ExternalRealmError(str(exc)) from None
    controller = found.topology.controller
    placed: dict[str, str] = {}
    declared: dict[str, list[tuple[str, client_keys.Declaration]]] = {}
    for addon in deployment.active_addons(deployment.load(config_dir) or {}):
        name, node = str(addon.get("name") or ""), topology.addon_node(found.topology, addon)
        placed[name] = node
        manifest, _ = deployment.load_addon_manifest(
            deployment.resolve_addon_path(addon, repo_root))  # fmt: skip
        if node == controller or not (manifest or {}).get("client_keys"):
            continue
        try:
            entries = client_keys.parse_declarations(manifest["client_keys"], f"add-on {name}")
        except client_keys.ClientKeyError as exc:
            raise ExternalRealmError(str(exc)) from None
        declared.setdefault(node, []).extend((name, entry) for entry in entries)
    keys: dict[str, list[dict] | None] = {}
    for node, entries in sorted(declared.items()):
        answer: dict = {}
        try:
            result = found.executor(node).run(["client-keys"], capture=True, timeout=60)
            if result.ok:
                answer = json.loads(result.stdout)
                problem = None if isinstance(answer, dict) else "its answer is no key list"
            else:
                lines = (result.stderr or result.stdout).strip().splitlines()
                problem = lines[-1] if lines else f"exit {result.returncode}"
        except executor.ExecutorError as exc:
            problem = str(exc)
        except ValueError:
            problem = "its answer is no key list"
        if problem:
            answer = {}
            print(f"WARNING: node {node}: the public keys of its add-ons cannot be read: "
                  f"{problem}", file=sys.stderr, flush=True)  # fmt: skip
        for name, entry in entries:
            jwks = answer.get(entry.client)
            try:
                keys[entry.client] = None if jwks is None else client_keys.check_jwks(
                    jwks, f"add-on {name} on node {node}, {entry.client}")  # fmt: skip
            except client_keys.ClientKeyError as exc:
                raise ExternalRealmError(str(exc)) from None
    return Nodes(controller, placed, keys)


def _take_node_keys(plan: rs.Plan, nodes: Nodes) -> None:
    """The keys of add-ons on another node in place of what the controller's folder holds."""
    for client_id, jwks in nodes.keys.items():
        spec = plan.clients.get(client_id)
        if spec is None or spec.key_file is None:
            continue  # its add-on is left out of the plan, which says why
        missing = f"module {spec.owner}: no key file {spec.key_file} for {client_id};"
        plan.notes = [note for note in plan.notes if not note.startswith(missing)]
        spec.key_file += f" on node {nodes.placed.get(spec.owner)}"
        spec.jwks, spec.key_missing = jwks or [], not jwks
        if not jwks:
            plan.notes.append(f"module {spec.owner}: no key file {spec.key_file} for "
                              f"{client_id}; it cannot sign in until its key is registered")


def build(
    tree: dict, config_dir: Path, repo_root: Path, nodes: Nodes = Nodes()  # noqa: B008
) -> Target:
    """What the realm of the external provider must hold for this installation, built
    offline and without a write. ExternalRealmError for a declaration that is refused."""
    root = tree.get("", {})
    profiles = common.cluster_profiles(root)
    template = json.loads((repo_root / TEMPLATE).read_text(encoding="utf-8"))
    try:
        plan, _ = rs.installation_plan(tree, config_dir, repo_root, person_policies=False)
        _take_node_keys(plan, nodes)
        plan.hardening = _hardening(tree, config_dir, repo_root, plan)
        servers = chat_servers.servers(config_dir, repo_root)
        exports = kcs.addon_clients(config_dir, repo_root, generate=False)
        slots = _addon_secrets(config_dir, repo_root)
    except (rs.RealmSyncError, catalog.CatalogError, ValueError) as exc:
        raise ExternalRealmError(str(exc)) from None
    chat_servers.add_audience_mappers(template, servers)
    by_id = {c["clientId"]: c for c in template["clients"]}
    clients = {
        client_id: _planned_client(spec, plan.hardening) for client_id, spec in plan.clients.items()
    }
    _core_secrets(clients, profiles)
    for client_id in sorted({c for p, c in TEMPLATE_CLIENTS.items() if p in profiles}):
        clients[client_id] = _template_client(by_id[client_id], plan, profiles)
    for profile, names in kcs.PROFILE_CLIENTS.items():
        for client_id in names if profile in profiles else ():
            if client_id not in clients and "secret" not in by_id[client_id]:
                clients[client_id] = _template_client(by_id[client_id], plan, profiles)
    for export in exports:
        _merge_export(clients, export, plan.hardening)
    for client_id, slot in slots.items():
        if client_id in clients:
            clients[client_id].secret = slot
    return Target(
        plan,
        _roles(plan, template, profiles),
        _scopes(plan),
        clients,
        [*plan.notes, *plan.hardening.notes, *_not_covered(tree, plan, profiles)],
        nodes,
    )


def _hardening(tree: dict, config_dir: Path, repo_root: Path, plan: rs.Plan) -> rh.Hardening:
    """The clients' addresses as the realm sync computes them, but for two things of the
    bundled Keycloak: its login theme, and the back-channel address of a core profile on the
    stack network, which an external provider cannot reach (the public one instead)."""
    from . import sign_in  # it imports the render path

    hardening = rs.planned_hardening(tree, config_dir, repo_root, plan)
    root = tree.get("", {})
    sign_out = dict(hardening.sign_out)
    for client in sign_in.SIGN_IN_CLIENTS:
        if client.internal is None or client.client_id not in sign_out:
            continue
        public = (root.get(sign_in._PUBLIC_URL_KEYS[client.module]) or "").strip().rstrip("/")
        if public:
            sign_out[client.client_id] = f"{public}{client.path}"
        else:
            del sign_out[client.client_id]
    return replace(hardening, sign_out=sign_out, sign_out_owned={}, sign_in_clients=frozenset())


def _hardened(rep: dict, hardening: rh.Hardening, *, uris_only: bool) -> dict:
    """`rep` with the addresses (and, without `uris_only`, the switches) of the hardening."""
    rep = {"redirectUris": [], "webOrigins": [], **rep}
    body, _ = rh.harden_client(rep, hardening, uris_only=uris_only)
    rep.update(body)
    rep["attributes"] = {k: v for k, v in (rep.get("attributes") or {}).items() if v != ""}
    return rep


def _planned_client(spec: rs.ClientSpec, hardening: rh.Hardening) -> ClientTarget:
    """A client of the plan, as the realm sync creates it."""
    rep = {**spec.representation(), "enabled": True}
    if spec.kind != "bearer":
        rep = _hardened(rep, hardening, uris_only=True)
    if spec.key_file is not None and spec.jwks:
        rep["attributes"]["jwks.string"] = _jwks(spec.jwks)
    return ClientTarget(
        spec.client_id,
        spec.owner,
        rep,
        mappers=[rs._person_id_mapper()] if spec.person_id else [],
        default=set(spec.default_scopes),
        optional=set(spec.optional_scopes),
        exchange=spec.token_exchange,
        spec=spec,
    )


def _jwks(keys: list[dict]) -> str:
    return json.dumps({"keys": keys}, sort_keys=True)


def _core_secrets(clients: dict[str, ClientTarget], profiles: set[str]) -> None:
    for profile, (client_id, node, key) in kcs.CORE_PROFILE_SIGN_IN.items():
        if profile in profiles and client_id in clients:
            clients[client_id].secret = (node, key)


def _template_secret(client: dict) -> tuple[str, str] | None:
    """Where the service reads the secret of a template client: the alias of the bundled
    Keycloak's own variable (lib/secrets.py)."""
    match = re.fullmatch(r"\$\{env\.([A-Z0-9_]+)\}", client.get("secret", ""))
    aliases = secrets.SECRET_ALIASES.get((kcs._KEYCLOAK_NODE, match.group(1))) if match else None
    return aliases[0] if aliases else None


def _template_client(client: dict, plan: rs.Plan, profiles: set[str]) -> ClientTarget:
    """A client of the realm template with its addresses, its mappers for what is installed
    and the exchange scopes the plan gives it."""
    client_id = client["clientId"]
    # The chat's mappers for the servers of profiles that are off.
    unused = {c for p, names in kcs.PROFILE_CLIENTS.items() if p not in profiles for c in names}
    mappers = [
        m for m in client.get("protocolMappers") or []
        if rs._mapper_audience(m) not in unused
        and (memory_profile.PROFILE in profiles or m["name"] not in memory_profile.CHAT_MAPPERS)
    ]  # fmt: skip
    if client_id in plan.chat_clients:
        mappers.append(chat_servers.audience_mapper(chat_relay.RELAY))
    rep = {
        k: v for k, v in client.items()
        if k not in ("protocolMappers", "secret", "authenticationFlowBindingOverrides")
    }  # fmt: skip
    rep["attributes"] = _own_attributes(client)
    optional = set(plan.template_scopes.get(client_id, ()))
    if "secret" in client:
        rep = _hardened(rep, plan.hardening, uris_only=False)
    if optional:
        rep["attributes"][rs.TOKEN_EXCHANGE] = "true"
    return ClientTarget(
        client_id,
        "papaia",
        rep,
        mappers=mappers,
        # Keycloak's own scopes by name, not the defaults of the realm: those may carry
        # claims of the organisation.
        default=set(rs.DEFAULT_SCOPES) if "secret" in client else set(),
        optional=optional,
        exchange=bool(optional),
        secret=_template_secret(client),
    )


def _own_attributes(client: dict) -> dict:
    return {
        k: v for k, v in (client.get("attributes") or {}).items() if k not in _FOREIGN_ATTRIBUTES
    }


def _merge_export(
    clients: dict[str, ClientTarget], export: dict, hardening: rh.Hardening
) -> None:
    """The client an add-on ships as an export: the mappers the realm sync would keep for a
    planned client, the whole export for any other."""
    client_id = export["clientId"]
    mappers = [
        {k: v for k, v in m.items() if k != "id"}
        for m in export.get("protocolMappers") or []
    ]
    known = clients.get(client_id)
    if known is not None:
        names = {m["name"] for m in known.mappers}
        known.mappers += [
            m for m in mappers
            if m.get("name") not in names
            and not rs._adds_audience(m) and not rs._adds_role(m)
            and m.get("protocolMapper") != rs.CLAIMS_PARAM_MAPPER
            and (m.get("config") or {}).get("claim.name") != rs.PERSON_ID_CLAIM
        ]  # fmt: skip
        return
    dropped = ("protocolMappers", "secret", "defaultClientScopes", "optionalClientScopes",
               "authenticationFlowBindingOverrides")  # fmt: skip
    rep = {k: v for k, v in export.items() if k not in dropped}
    rep["attributes"] = _own_attributes(export)
    default = export.get("defaultClientScopes")
    clients[client_id] = ClientTarget(
        client_id,
        "add-on",
        _hardened({"enabled": True, **rep}, hardening, uris_only=False),
        mappers=mappers,
        default=None if default is None else set(default),
        optional=set(export.get("optionalClientScopes") or ()),
    )


def _addon_secrets(config_dir: Path, repo_root: Path) -> dict[str, tuple[str, str]]:
    """Client id -> where the add-on that exports it keeps its secret. Which add-ons and
    exports count is decided by kcs.addon_clients; this only finds the place."""
    found: dict[str, tuple[str, str]] = {}
    for addon in deployment.active_addons(deployment.load(config_dir) or {}):
        path = deployment.resolve_addon_path(addon, repo_root)
        manifest, _ = deployment.load_addon_manifest(path)
        for entry in kcs.managed_clients(manifest or {}):
            try:
                client_id = client_bounds.read_export(path, entry["path"]).get("clientId")
            except ValueError:
                continue  # addon_clients names it
            if isinstance(client_id, str):
                found[client_id] = (f"addons/{addon['name']}", entry["secret_env"])
    return found


def _roles(plan: rs.Plan, template: dict, profiles: set[str]) -> dict[str, RoleTarget]:
    roles = {
        name: RoleTarget(name, f"{rs._owner_value(owner)} role", owner)
        for name, owner in plan.roles.items()
    }
    shipped = {r["name"]: r for r in template["roles"]["realm"]}
    for profile, names in TEMPLATE_ROLES.items():
        for name in names if profile in profiles else ():
            roles.setdefault(name, RoleTarget(name, shipped[name]["description"], "papaia"))
    for name, role in roles.items():
        members = (shipped.get(name, {}).get("composites") or {}).get("realm") or []
        role.members = {m for m in members if m in roles}
    # The realm-management rights of the template's papaia-admin stay out: they would make
    # every papaia administrator an administrator of the organisation's accounts.
    roles[rs.ADMIN_ROLE].members |= plan.admin_members
    roles[rs.ADMIN_ROLE].members -= set(rs.NOT_IN_ADMIN)
    return roles


def _scopes(plan: rs.Plan) -> dict[str, ScopeTarget]:
    scopes = {
        name: ScopeTarget(name, rs._exchange_mappers(audience))
        for name, audience in plan.exchange_scopes.items()
    }
    scopes.update({name: ScopeTarget(name, []) for name in plan.decision_scopes})
    if plan.person_scope:
        scopes[rs.PERSON_SCOPE] = ScopeTarget(
            rs.PERSON_SCOPE, rs._person_mappers(), "config_changed"
        )
    return scopes


def _not_covered(tree: dict, plan: rs.Plan, profiles: set[str]) -> list[str]:
    """What the installation would get in the bundled realm and does not get here."""
    from . import audit_report_account, lifecycle_account, people_account, rag_ingest_account

    notes = list(NOT_COVERED)
    accounts = [
        module.CLIENT_ID
        for module in (people_account, audit_report_account, lifecycle_account, rag_ingest_account)
        if module.enabled(tree)
    ]
    if accounts:
        notes.append(
            f"the core's own service accounts are not created in an external realm: "
            f"{', '.join(accounts)}"
        )
    if "localai" in profiles:
        notes.append(
            "client localai is left to you: it needs a browser flow that admits only the role "
            "localai-access (src/infra/keycloak/README.md)"
        )
    if "manager" in profiles:
        notes.append(
            f"{rs.ADMIN_ROLE} gets no right to manage the realm's accounts, so the manager's "
            "page Users stays closed"
        )
    if plan.legacy_accounts and any(o == "papaia-flow" for o in plan.roles.values()):
        notes.append(
            f"created by their module's own setup, not here: "
            f"{', '.join(sorted(plan.legacy_accounts))}"
        )
    return notes


# ─────────────────────────────────────────────────────────────────────────
# comparison
# ─────────────────────────────────────────────────────────────────────────


def _is(value: object, wanted: str) -> bool:
    """A role's attribute is a list of one, a client's or a scope's the bare string."""
    return value == wanted or value == [wanted]


def _shown(value: object) -> str:
    if isinstance(value, bool):
        return "on" if value else "off"
    if isinstance(value, (list, tuple, set)):
        return ", ".join(sorted(str(v) for v in value)) or "empty"
    return str(value)[:200] if value not in (None, "") else "not set"


def _settings(client: dict) -> str:
    """The settings of a client for a comparison of two readings: without the lists this
    module adds to by calls of their own, and in an order (Keycloak keeps none)."""
    added = ("protocolMappers", "defaultClientScopes", "optionalClientScopes")
    rep = {k: sorted(v, key=str) if isinstance(v, list) else v
           for k, v in client.items() if k not in added}  # fmt: skip
    rep["attributes"] = {k: v for k, v in (client.get("attributes") or {}).items() if v}
    return json.dumps(rep, sort_keys=True)


def _covers(live: list[str], wanted: str) -> bool:
    """Whether a registered address admits the wanted one: the same, a pattern above it, or,
    where a whole host is planned, a narrower address on it."""
    return any(
        have == wanted
        or (have.endswith("*") and wanted.startswith(have[:-1]))
        or (wanted.endswith("*") and have.startswith(wanted[:-1]))
        for have in live
    )


def client_differences(target: ClientTarget, live: dict, *, own: bool) -> list[str]:
    """How a client that exists differs from the planned one, a sentence each. An address the
    client has beyond the planned ones is the operator's and no difference."""
    want = target.rep
    found = []
    for key in _BEARER_SETTINGS if target.bearer else _CLIENT_SETTINGS:
        planned = want.get(key)
        if planned is None:
            continue
        have = live.get(key, True if key == "enabled" else None)
        if have != planned and not (have is None and planned is False):
            found.append(f"{key} is {_shown(have)}, planned {_shown(planned)}")
    if target.bearer:
        return found
    attributes = live.get("attributes") or {}
    planned_attributes = want.get("attributes") or {}
    for key in _CLIENT_ATTRIBUTES:
        planned = planned_attributes.get(key)
        if planned and attributes.get(key) != planned:
            found.append(f"{key} is {_shown(attributes.get(key))}, planned {planned}")
    lists = [("redirectUris", live.get("redirectUris") or [], want.get("redirectUris") or [])]
    if own:
        lists.append(("webOrigins", live.get("webOrigins") or [], want.get("webOrigins") or []))
    logout = [u for u in (attributes.get(rh.POST_LOGOUT) or "").split("##") if u]
    if "+" in logout:
        logout += lists[0][1]
    planned_logout = [u for u in planned_attributes.get(rh.POST_LOGOUT, "").split("##") if u]
    lists.append((rh.POST_LOGOUT, logout, planned_logout))
    for key, have, planned in lists:
        missing = [uri for uri in planned if not _covers(have, uri)]
        if missing:
            found.append(f"{key} lacks {_shown(missing)}")
    return found


def _mapper_config(mapper: dict) -> dict[str, str]:
    """The configuration that counts: Keycloak's console writes switches that are off."""
    return {k: v for k, v in (mapper.get("config") or {}).items() if v not in ("", "false", None)}


def missing_mappers(wanted: list[dict], live: list[dict]) -> tuple[list[dict], list[str]]:
    """(mappers to add, conflicts). A mapper that does the same under another name counts; one
    of the same name, or one that writes the same claim, that does something else is a
    conflict: a second one beside it would leave the outcome to chance."""
    missing, conflicts = [], []
    for mapper in wanted:
        config = _mapper_config(mapper)
        kind, audience = mapper["protocolMapper"], rs._mapper_audience(mapper)
        claim = config.get("claim.name")
        in_the_way = None
        for have in live:
            other = _mapper_config(have)
            if have.get("protocolMapper") == kind and (
                other.items() >= config.items()
                and all(other.get(k) == config.get(k) for k in rs._IN_TOKENS)
                or (audience and rs._mapper_audience(have) == audience
                    and other.get("access.token.claim") == "true")
            ):  # fmt: skip
                break
            if have.get("name") == mapper["name"] or (claim and other.get("claim.name") == claim):
                in_the_way = have
        else:
            if in_the_way is None:
                missing.append(mapper)
            else:
                conflicts.append(
                    f"mapper {in_the_way.get('name')} is not the planned mapper {mapper['name']} "
                    f"({kind}, {', '.join(f'{k}={v}' for k, v in sorted(config.items()))})"
                )
    return missing, conflicts


# ─────────────────────────────────────────────────────────────────────────
# the applier
# ─────────────────────────────────────────────────────────────────────────


class _Applier(rs._Actions):
    """One comparison of the realm behind `call` with `target`; with `apply`, the additions.
    `installation`: this installation's id (None: nothing in the realm can be its own yet).
    `adopt`: `<kind>:<name>` of objects of the operator that may be added to."""

    # Keycloak's answers to one refused write; the steps that do not need it go on.
    REFUSED = frozenset({400, 403, 409})

    def __init__(
        self,
        call,
        target: Target,
        apply: bool,
        audit: rs.AuditLog | None = None,
        *,
        installation: str | None = None,
        adopt: frozenset[str] = frozenset(),
        azp: str = "admin-cli",
        config_dir: Path | None = None,
    ) -> None:
        super().__init__(call, apply, audit, master=True)
        self.target, self.installation, self.adopt, self.azp = target, installation, adopt, azp
        self.config_dir = config_dir
        self.keys = rs.keystore(config_dir) if config_dir is not None else None
        self.conflicts: list[str] = []
        # `<kind>:<name>` of what `adopt` could release, and each addition held back.
        self.held: set[str] = set()
        self.on_hold: list[str] = []
        self.refused: list[str] = []
        self.waiting: list[str] = []
        # What has to start again for a generated secret: add-ons by name, "" for the core.
        self.restart: set[str] = set()
        # In a distributed installation: the add-ons whose keys are awaited.
        self.keyless: set[str] = set()
        # Its rules for the roles of a token scope only read (GET); it never runs.
        self._rules = rs._Reconciler(call, target.plan, False, None, keys=self.keys, master=call)
        # Roles somebody else made: those this run may use, and those that must not count.
        self._used_roles: list[str] = []
        self._blocked: set[str] = set()
        # The blocked roles the client at hand would put into its tokens.
        self._exposed: set[str] = set()
        self._unsound: set[str] = set()

    # one write or one report -----------------------------------------------
    def do(self, change: rs.Change, method: str, path: str, body: object = None) -> bool:
        if method == "DELETE" or not path.startswith(("/roles", "/client-scopes", "/clients",
                                                      "/users/")):  # fmt: skip
            raise AssertionError(f"not an addition: {method} {path}")
        try:
            super().do(change, method, path, body)
        except urllib.error.HTTPError as exc:
            if exc.code not in self.REFUSED:
                raise
            self.changes.remove(change)
            text = f"{change.kind} {change.name}: {change.action} (HTTP {exc.code})"
            self.refused.append(text)
            detail = kcs._error_detail(exc) if exc.code != 403 else "the access has no right to it"
            print(f"refused: {text}: {detail}", flush=True)
            return False
        return True

    def _audit(self, change: rs.Change, result: str, error_code: str | None = None) -> None:
        if self.audit:
            self.audit.write(change, result, error_code, master=True, azp=self.azp)

    def conflict(self, kind: str, name: str, text: str) -> None:
        self.conflicts.append(f"{kind} {name}: {text}")
        print(f"conflict: {kind} {name}: {text}", flush=True)

    def wait(self, kind: str, name: str, text: str) -> None:
        self.waiting.append(f"{kind} {name}: {text}")
        print(f"waits: {kind} {name}: {text}", flush=True)

    def owns(self, attributes: dict | None) -> bool:
        attributes = attributes or {}
        return (
            self.installation is not None
            and _is(attributes.get(rs.MANAGED), "true")
            and _is(attributes.get(INSTALLATION), self.installation)
        )

    def add(
        self, holder: str, own: bool, change: rs.Change, method: str, path: str,
        body: object = None,
    ) -> bool:  # fmt: skip
        """`do` for a part of an existing object: of its own, or of one named by `adopt`, and
        never where it would make a blocked role count."""
        holders = {f"role:{r}" for r in self._exposed}
        if not own and holder not in self.adopt:
            holders.add(holder)
        if not holders:
            return self.do(change, method, path, body)
        self.hold(holders, change)
        return False

    def hold(self, holders: set[str], change: rs.Change) -> None:
        self.held |= holders
        text = f"{change.kind} {change.name}: {change.action}"
        self.on_hold.append(text)
        print(f"held: {text} (not made by this installation: {', '.join(sorted(holders))})",
              flush=True)  # fmt: skip

    def _marks(self, owner: str) -> dict[str, str]:
        return {
            rs.MANAGED: "true",
            rs.OWNER: rs._owner_value(owner),
            INSTALLATION: self.installation or "",
        }

    # reading ----------------------------------------------------------------
    def _client(self, client_id: str) -> dict | None:
        """One client by its id, never the list: the realm's other clients, and their
        secrets, are nobody's business here."""
        query = urllib.parse.urlencode({"clientId": client_id})
        found = [c for c in self.call("GET", f"/clients?{query}") or []
                 if c.get("clientId") == client_id]  # fmt: skip
        return {k: v for k, v in found[0].items() if k != "secret"} if found else None

    def _role(self, name: str) -> dict:
        return self.call("GET", f"/roles/{urllib.parse.quote(name, safe='')}")

    def _reaches_blocked(self, role: str) -> set[str]:
        return ({role} | self._rules._expand(role)[0]) & self._blocked

    def _missing_roles(
        self, wanted: set[str], have: set[str], change: rs.Change, action: str
    ) -> list[str]:
        """The roles of `wanted` to map: those not in `have` that exist after this run's
        creations. One that is, or includes, a blocked role is held, a sentence each."""
        found = []
        for role in sorted(wanted - have):
            if blocked := self._reaches_blocked(role):
                self.hold({f"role:{r}" for r in blocked},
                          replace(change, action=action.format(role)))  # fmt: skip
            elif self.apply and role not in self._rules.role_info:
                self.wait(change.kind, change.name, f"{action.format(role)}: no such role")
            else:
                found.append(role)
        return found

    def run(self) -> None:
        self.roles()
        self.composites()
        self.scopes()
        self.scope_roles()
        for client_id in sorted(self.target.clients):
            self.client(self.target.clients[client_id])
        if self._used_roles:
            print(
                f"  note: roles of somebody else, used because --adopt names them; whoever "
                f"holds one gets its rights in papaia: {', '.join(self._used_roles)}",
                flush=True,
            )

    # roles --------------------------------------------------------------------
    def roles(self) -> None:
        live = self._rules._roles()
        for name, role in sorted(self.target.roles.items()):
            if name in live:
                if self.owns(live[name].get("attributes")):
                    continue
                if f"role:{name}" in self.adopt:
                    self._used_roles.append(name)
                    continue
                self._blocked.add(name)
                self.held.add(f"role:{name}")
                self.conflict("role", name, "exists and was not made by this installation; "
                              "whoever holds it would get its rights in papaia")  # fmt: skip
                continue
            attributes = {k: [v] for k, v in self._marks(role.owner).items()}
            self.do(
                rs.Change("role", name, "created", "create_role"),
                "POST",
                "/roles",
                {"name": name, "description": role.description, "attributes": attributes},
            )
        self._rules.role_info = self._rules._roles() if self.apply else live

    def composites(self) -> None:
        """The members of papaia's own composites. A member an administrator took out of
        papaia-admin by hand stays out, by the mark of the bundled realm."""
        info = self._rules.role_info
        for name, role in sorted(self.target.roles.items()):
            if not role.members or (self.apply and name not in info):
                continue
            path = f"/roles/{urllib.parse.quote(name, safe='')}/composites"
            have = {r["name"] for r in self.call("GET", f"{path}/realm") or []} if (
                name in info
            ) else set()
            own = name not in info or self.owns(info[name].get("attributes"))
            for member in sorted(role.members):
                self._member(name, own, member, member in have, path)

    def _member(self, name: str, own: bool, member: str, present: bool, path: str) -> None:
        info = self._rules.role_info.get(member)
        own_member = info is None or self.owns(info.get("attributes"))
        marking = name == rs.ADMIN_ROLE and own and own_member
        blocked = self._reaches_blocked(member) | ({name} & self._blocked)
        if blocked and present:
            return
        if not present:
            if self.apply and info is None:
                self.wait("role", name, f"the member {member}, which does not exist")
                return
            if marking and kcs.admin_marked(info):
                print(f"  note: {member} was taken out of {name} by hand and stays out",
                      flush=True)  # fmt: skip
                return
            change = rs.Change("role", name, f"{member} added to the composite", "add_composite")
            # Whoever holds the composite gets the member, so both must be its own or named.
            if blocked:
                self.hold({f"role:{r}" for r in blocked}, change)
                return
            body = [self._role(member)] if self.apply else None
            if not self.do(change, "POST", path, body):
                return
        if marking and not kcs.admin_marked(info):
            self.do(
                rs.Change("role", member, f"marked as a member of {name}", "mark_admin_composite"),
                "PUT",
                f"/roles/{urllib.parse.quote(member, safe='')}",
                kcs.with_admin_mark(self._role(member), True) if self.apply else None,
            )

    # client scopes --------------------------------------------------------------
    def scopes(self) -> None:
        live = self._rules._scopes()
        for name, scope in sorted(self.target.scopes.items()):
            current = live.get(name)
            if current is None:
                attributes = {**rs._SCOPE_ATTRIBUTES, INSTALLATION: self.installation or ""}
                self.do(
                    rs.Change("client-scope", name, "created", "create_scope", scope.event),
                    "POST",
                    "/client-scopes",
                    {"name": name, "protocol": "openid-connect", "attributes": attributes,
                     "protocolMappers": scope.mappers},
                )  # fmt: skip
                continue
            self._complete_scope(scope, current)
        self.live_scopes = self._rules._scopes() if self.apply else live

    def _complete_scope(self, scope: ScopeTarget, current: dict) -> None:
        name = scope.name
        own = self.owns(current.get("attributes"))
        if current.get("protocol") != "openid-connect":
            self.conflict("client-scope", name, f"its protocol is {current.get('protocol')}")
            self._unsound.add(name)
            return
        have = current.get("protocolMappers") or []
        missing, conflicts = missing_mappers(scope.mappers, have)
        for text in conflicts:
            self.conflict("client-scope", name, text)
        added = [
            self.add(
                f"scope:{name}", own,
                rs.Change("client-scope", name, f"mapper {mapper['name']} added", "add_mapper",
                          scope.event),
                "POST", f"/client-scopes/{current['id']}/protocol-mappers/models", mapper,
            )
            for mapper in missing
        ]  # fmt: skip
        extra = self._beyond(scope, current)
        for text in extra:
            self.conflict("client-scope", name, text)
        if conflicts or extra or not all(added):
            self._unsound.add(name)

    def _beyond(self, scope: ScopeTarget, current: dict) -> list[str]:
        """What a scope puts into every token issued with it beyond the plan: a further
        audience opens a second service, a role gives rights the plan does not know."""
        planned = {rs._mapper_audience(m) for m in scope.mappers}
        mappers = current.get("protocolMappers") or []
        found = [
            f"mapper {m.get('name')} adds an audience, a role or a claim of the request"
            for m in mappers
            if (rs._adds_audience(m) and rs._mapper_audience(m) not in planned)
            or rs._adds_role(m)
            or m.get("protocolMapper") == rs.CLAIMS_PARAM_MAPPER
        ]
        mappings = self.call("GET", f"/client-scopes/{current['id']}/scope-mappings") or {}
        roles = {r["name"] for r in mappings.get("realmMappings") or []}
        extra = sorted(roles - self._rules._scope_mapping(scope.name))
        for client_id, entry in sorted((mappings.get("clientMappings") or {}).items()):
            extra += [f"{client_id}:{r['name']}" for r in entry.get("mappings") or []]
        if extra:
            found.append(f"puts the roles {', '.join(extra)} into every token issued with it")
        return found

    def scope_roles(self) -> None:
        for name in sorted(self.target.plan.scope_roles):
            if name not in self.target.scopes or name in self._unsound:
                continue
            current = self.live_scopes.get(name)
            if current is None and self.apply:
                continue  # its creation was refused and is named there
            base = f"/client-scopes/{(current or {}).get('id')}/scope-mappings/realm"
            have = {r["name"] for r in self.call("GET", base) or []} if current else set()
            change = rs.Change("client-scope", name, "", "add_scope_role", "exchange_right_changed")
            action = "realm role {} into its scope mappings (pairing roles)"
            own = current is None or self.owns(current.get("attributes"))
            for role in self._missing_roles(
                self._rules._scope_mapping(name), have, change, action
            ):
                self.add(
                    f"scope:{name}", own,
                    replace(change, name=f"{name}/{role}", action=action.format(role)),
                    "POST", base, [self._role(role)] if self.apply else None,
                )  # fmt: skip

    # clients ----------------------------------------------------------------------
    def client(self, target: ClientTarget) -> None:
        client_id = target.client_id
        live = self._client(client_id)
        # A client with the full scope puts every role a person holds into its tokens.
        full = (live or target.rep).get("fullScopeAllowed", True) and not target.bearer
        self._exposed = self._blocked if full else set()
        if live is None:
            event = "exchange_right_changed" if target.optional else "config_changed"
            change = rs.Change("client", client_id, "created", "create_client", event)
            if self._exposed:
                self.hold({f"role:{r}" for r in self._exposed}, change)
                return
            created = self.do(
                change,
                "POST",
                "/clients",
                self.new_client(target) if self.apply else None,
            )
            if not self.apply:
                self._describe(target)
            live = self._client(client_id) if self.apply and created else None
            if live is None:
                return
        own = self.owns(live.get("attributes"))
        for text in client_differences(target, live, own=own):
            self.conflict("client", client_id, text)
        if target.exchange:
            self._token_exchange(target, live, own)
        missing, conflicts = missing_mappers(target.mappers, live.get("protocolMappers") or [])
        for text in conflicts:
            self.conflict("client", client_id, text)
        for mapper in missing:
            self.add(
                f"client:{client_id}", own,
                rs.Change("client", client_id, f"mapper {mapper['name']} added", "add_mapper",
                          "exchange_right_changed" if rs._mapper_audience(mapper)
                          else "config_changed"),
                "POST", f"/clients/{live['id']}/protocol-mappers/models", mapper,
            )  # fmt: skip
        self._client_scopes(target, live, own)
        if target.spec is not None and not target.bearer:
            if not live.get("fullScopeAllowed"):
                self._role_scope(target, live, own)
            self._keys(target, live, own)
            if target.spec.service_account:
                self._account_roles(target, live, own)
        if own:
            self._own_attributes(target, live)
        if target.secret is not None and self._unset_secret(target.secret):
            self.conflict("client", client_id, f"{target.secret[1]} in {target.secret[0] or '.'}"
                          "/.env holds a placeholder: copy the client's secret there")

    def _describe(self, target: ClientTarget) -> None:
        """What a new client gets, for whoever reviews the plan."""
        rep, attributes = target.rep, target.rep.get("attributes") or {}
        kind = "resource server, signs nobody in" if target.bearer else (
            "service account" if rep.get("serviceAccountsEnabled") else
            "sign-in" if rep.get("standardFlowEnabled") else "token exchange only"
        )  # fmt: skip
        lines = [kind + (", token exchange" if target.exchange else "")]
        for label, values in (
            ("redirects", rep.get("redirectUris")),
            ("optional scopes", target.optional),
            ("roles in its tokens", target.spec.role_scope if target.spec else None),
            ("mappers", [m["name"] for m in target.mappers]),
        ):
            if values:
                lines.append(f"{label}: {_shown(values)}")
        if attributes.get(rh.BACKCHANNEL_URL):
            lines.append(f"sign-out: {attributes[rh.BACKCHANNEL_URL]}")
        for line in lines:
            print(f"        {line}", flush=True)

    def new_client(self, target: ClientTarget, *, with_secret: bool = True) -> dict:
        """The whole representation of a client to create. The secret of its service's .env
        goes along; a placeholder there is replaced by a generated one first, so a run that
        stops in between uses the same value next time."""
        body = {**target.rep, "attributes": {**(target.rep.get("attributes") or {}),
                                             **self._marks(target.owner)}}  # fmt: skip
        if target.mappers:
            body["protocolMappers"] = target.mappers
        if target.default is not None:
            body["defaultClientScopes"] = sorted(target.default)
            body["optionalClientScopes"] = sorted(target.optional - self._unsound)
        if target.spec is not None and target.spec.service_account:
            body["attributes"]["jwks.string"] = _jwks([self._account_key(target)])
            body["attributes"][rs.ROTATED_AT] = rs._now_iso()
        if target.secret is not None and with_secret:
            body["clientAuthenticatorType"] = "client-secret"
            body["secret"] = self._secret(target.secret)
        return body

    def _account_key(self, target: ClientTarget) -> dict:
        assert self.keys is not None  # `apply` and `export` have the configuration directory
        account, nodes = target.client_id, self.target.nodes
        jwk = self.keys.public_jwk(account)
        if jwk is None:
            jwk = self.keys.generate(account)
            print(f"  new key pair of {account} in the configuration directory", flush=True)
            if nodes.placed.get(target.owner, nodes.controller) != nodes.controller:
                self.restart.add(target.owner)
        return jwk

    def _env_value(self, slot: tuple[str, str]) -> str:
        assert self.config_dir is not None
        env = common.parse_env_file(self.config_dir / slot[0] / ".env")
        return kcs._compose_value(env.get(slot[1], ""))

    def _unset_secret(self, slot: tuple[str, str]) -> bool:
        return self.config_dir is not None and kcs._unset(self._env_value(slot))

    def _secret(self, slot: tuple[str, str]) -> str:
        value = self._env_value(slot)
        if not kcs._unset(value):
            return value
        assert self.config_dir is not None
        node, key = slot
        value = common.generate_secret(key)
        common.write_env_file(self.config_dir / node / ".env", {key: value})
        print(f"  {key} generated in {node or '.'}/.env", flush=True)
        self.restart.add(node.removeprefix("addons/") if node.startswith("addons/") else "")
        return value

    def _update_attributes(self, change: rs.Change, live: dict, attributes: dict) -> bool:
        """Set attributes of an existing client. Keycloak has no call for that alone, and a
        body that leaves a part out can switch it off (the authorization services of a
        client), so the client is read again and sent back whole, as its console does."""
        body = self._client(live["clientId"]) if self.apply else None
        if self.apply and (body is None or _settings(body) != _settings(live)):
            text = f"{change.kind} {change.name}: {change.action}"
            self.refused.append(text)
            print(f"refused: {text}: somebody changed the client while this run compared it; "
                  "run again", flush=True)  # fmt: skip
            return False
        if body is not None:
            body["attributes"] = {**(body.get("attributes") or {}), **attributes}
        if not self.do(change, "PUT", f"/clients/{live['id']}", body):
            return False
        if self.apply:
            live.update(self._client(live["clientId"]) or {})
        return True

    def _token_exchange(self, target: ClientTarget, live: dict, own: bool) -> None:
        client_id, current = target.client_id, (live.get("attributes") or {}).get(rs.TOKEN_EXCHANGE)
        if current == "true":
            return
        if current:
            self.conflict("client", client_id, "standard token exchange is switched off")
            return
        change = rs.Change("client", client_id, "token exchange switched on", "update_client",
                           "exchange_right_changed")  # fmt: skip
        if (own or f"client:{client_id}" in self.adopt) and not self._exposed:
            self._update_attributes(change, live, {rs.TOKEN_EXCHANGE: "true"})
        else:
            self.add(f"client:{client_id}", own, change, "PUT", f"/clients/{live['id']}")

    def _client_scopes(self, target: ClientTarget, live: dict, own: bool) -> None:
        """The planned scopes the client lacks. A right it has beyond the plan (a pairing
        that was revoked) is named: only an administrator takes it away."""
        client_id = target.client_id
        held = {k: set(live.get(f"{k}ClientScopes") or []) for k in ("default", "optional")}
        for kind, wanted in (("default", target.default or set()), ("optional", target.optional)):
            for name in sorted(wanted - held[kind]):
                if name in held["default" if kind == "optional" else "optional"]:
                    # The right is there. As a default scope it is in every token.
                    self.conflict("client", client_id, f"scope {name} is planned as "
                                  f"{'an optional' if kind == 'optional' else 'a default'} scope")
                    continue
                if name in self._unsound:
                    self.wait("client", client_id, f"scope {name}, which is not as planned")
                    continue
                scope = self.live_scopes.get(name)
                if scope is None and (self.apply or name not in self.target.scopes):
                    self.wait("client", client_id, f"scope {name}, which the realm does not have")
                    continue
                self.add(
                    f"client:{client_id}", own,
                    rs.Change("client", client_id, f"{kind} scope {name} added", "add_scope",
                              rs._exchange_event(name)),
                    "PUT", f"/clients/{live['id']}/{kind}-client-scopes/{(scope or {}).get('id')}",
                )  # fmt: skip

        beyond = (held["default"] | held["optional"]) - target.optional - (target.default or set())
        for name in sorted(beyond):
            if rs.is_exchange_scope(name) or (own and rs._assigned_per_client(name)):
                self.conflict("client", client_id, f"has the scope {name}, which is not planned "
                              "(any more): take it away in Keycloak")  # fmt: skip

    def _role_scope(self, target: ClientTarget, live: dict, own: bool) -> None:
        assert target.spec is not None
        path = f"/clients/{live['id']}/scope-mappings/realm"
        have = {r["name"] for r in self.call("GET", path) or []}
        missing = self._missing_roles(
            self._rules._token_scope(target.spec), have,
            rs.Change("client", target.client_id, "", "add_role_scope"), "role {} in token scope",
        )  # fmt: skip
        if missing:
            self.add(
                f"client:{target.client_id}", own,
                rs.Change("client", target.client_id, f"roles in token scope: "
                          f"{', '.join(missing)}", "add_role_scope"),
                "POST", path, [self._role(r) for r in missing] if self.apply else None,
            )  # fmt: skip

    def _keys(self, target: ClientTarget, live: dict, own: bool) -> None:
        """The public keys of a module's client or of a service account. They are the
        module's own, so at an own client they follow its key file."""
        spec, client_id = target.spec, target.client_id
        assert spec is not None
        if spec.service_account:
            jwk = self.keys.public_jwk(client_id) if self.keys else None
            wanted = [jwk] if jwk else []
            source = "its key pair in the configuration directory"
        elif spec.key_file is not None:
            wanted, source = spec.jwks, spec.key_file
        else:
            return
        if not wanted and not spec.service_account:
            self.wait("client", client_id, f"the key file {source}, which its module writes")
            if spec.owner in self.target.nodes.placed:
                self.keyless.add(spec.owner)
            return
        attributes = live.get("attributes") or {}
        try:
            registered = json.loads(attributes.get("jwks.string") or "{}").get("keys") or []
        except (ValueError, AttributeError):
            registered = []
        if wanted and registered == wanted:
            return
        if not own:
            self.conflict("client", client_id, f"does not hold the public key of {source}")
            return
        if not wanted and self.apply:
            wanted = [self._account_key(target)]
        self._update_attributes(
            rs.Change("client", client_id, f"public key registered from {source}",
                      "rotate_client_key" if registered else "set_client_key", rs.KEY_EVENT),
            live,
            {"jwks.string": _jwks(wanted), "use.jwks.string": "true", "use.jwks.url": "false",
             **({rs.ROTATED_AT: rs._now_iso()} if spec.service_account else {})},
        )  # fmt: skip

    def _account_roles(self, target: ClientTarget, live: dict, own: bool) -> None:
        """A client_credentials token carries the roles its account's user holds. Reading and
        mapping them needs `manage-users`, which an access need not have."""
        spec, client_id = target.spec, target.client_id
        assert spec is not None
        wanted = self._rules._token_scope(spec)
        if not wanted:
            return
        change = rs.Change(rs.SERVICE_ACCOUNT, client_id, "", "grant_service_account_role")
        try:
            user = self.call("GET", f"/clients/{live['id']}/service-account-user")["id"]
            path = f"/users/{user}/role-mappings/realm"
            have = {r["name"] for r in self.call("GET", path) or []}
        except urllib.error.HTTPError as exc:
            if exc.code != 403:
                raise
            text = f"{change.kind} {client_id}: its roles cannot be read (HTTP 403)"
            self.refused.append(text)
            print(f"refused: {text}: the access needs manage-users", flush=True)
            return
        missing = self._missing_roles(wanted, have, change, "realm role {} granted")
        if missing:
            change = replace(change, action=f"realm roles granted: {', '.join(missing)}")
            roles = [self._role(r) for r in missing] if self.apply else None
            self.add(f"client:{client_id}", own, change, "POST", path, roles)

    def _own_attributes(self, target: ClientTarget, live: dict) -> None:
        """The facts papaia records on its own clients (`papaia.*`: owner, effects)."""
        have = live.get("attributes") or {}
        wanted = {**(target.rep.get("attributes") or {}), **self._marks(target.owner)}
        stale = {k: v for k, v in wanted.items() if k.startswith("papaia.") and have.get(k) != v}
        if stale:
            self._update_attributes(
                rs.Change("client", target.client_id, f"recorded facts corrected "
                          f"({', '.join(sorted(stale))})", "update_client"),
                live, stale,
            )  # fmt: skip


def _no_access(method: str, path: str, body: object = None):
    """A realm nothing is known of but Keycloak's own scopes: the plan without an access."""
    if path == "/client-scopes":
        names = sorted(rs.DEFAULT_SCOPES | {rs.OFFLINE, *rs.ACCOUNT_DEFAULT_SCOPES})
        return [{"id": name, "name": name} for name in names]
    return []


# ─────────────────────────────────────────────────────────────────────────
# files for an administrator who gives no access
# ─────────────────────────────────────────────────────────────────────────

STEPS = """\
Objects papaia needs in the realm {realm}
{line}

Keycloak's partial import takes roles and clients. It carries no client scope, no role in the
token scope of a client or a scope, no role of a service account and no addition to an object
that exists already. Those are the other steps, in this order.

1. Look which of these roles the realm has already:

     {roles}

   papaia-ctl could not look. The import skips a role that exists, so its present holders would
   get its rights in papaia. Unless you want that for every one of them, leave the role out of
   all steps below, and do not import clients-with-every-role.json (step 4): the tokens of its
   clients carry every role a person holds.

2. Client scopes, before the import: a client that names a scope the realm does not have is
   imported without it. The admin console has no import for them; kcadm.sh has:

{scopes}
3. Realm settings > Action > Partial import: partial-import.json, with every role and client
   selected and "If a resource already exists: Skip".

4. The same with clients-with-every-role.json, after step 1:

     {full}
"""


def export(applier: _Applier, out: Path, realm: str) -> list[Path]:
    """Write the plan to the new folder `out`: `partial-import.json`,
    `clients-with-every-role.json`, `client-scopes/*.json` and `STEPS.txt` with what the import
    cannot carry. No secret and no private key. Nobody can look here whether a role exists
    already, so nothing that would make such a role count is in `partial-import.json`: the
    composites are a step by hand, and the clients with the full scope a file of their own."""
    target = applier.target
    try:
        out.mkdir(mode=0o700)
        (out / "client-scopes").mkdir(mode=0o700)
    except FileExistsError:
        raise ExternalRealmError(f"{out} exists already; name a new folder") from None
    except OSError as exc:
        raise ExternalRealmError(f"{out} cannot be created: {exc.strerror}") from None
    written: list[Path] = []

    def write(path: Path, text: str) -> None:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        written.append(path)

    commands = []
    for name, scope in sorted(target.scopes.items()):
        file = f"client-scopes/{name.replace(':', '-')}.json"
        attributes = {**rs._SCOPE_ATTRIBUTES, INSTALLATION: applier.installation or ""}
        write(out / file, _document({"name": name, "protocol": "openid-connect",
                                     "attributes": attributes,
                                     "protocolMappers": scope.mappers}))  # fmt: skip
        commands.append(f"     kcadm.sh create client-scopes -r {realm} -f {file}")
    roles = [
        {
            "name": role.name,
            "description": role.description,
            "attributes": {k: [v] for k, v in applier._marks(role.owner).items()},
        }
        for _, role in sorted(target.roles.items())
    ]  # fmt: skip
    clients: dict[bool, list[dict]] = {False: [], True: []}
    for _, client in sorted(target.clients.items()):
        full = client.rep.get("fullScopeAllowed", True) and not client.bearer
        clients[bool(full)].append(applier.new_client(client, with_secret=False))
    write(out / "partial-import.json", _document(
        {"ifResourceExists": "SKIP", "roles": {"realm": roles}, "clients": clients[False]}
    ))  # fmt: skip
    write(out / "clients-with-every-role.json", _document(
        {"ifResourceExists": "SKIP", "clients": clients[True]}
    ))  # fmt: skip
    write(
        out / "STEPS.txt",
        STEPS.format(
            realm=realm,
            line="=" * 60,
            scopes="\n".join(commands) + "\n",
            roles="\n     ".join(sorted(target.roles)),
            full="\n     ".join(c["clientId"] for c in clients[True]) or "(none)",
        )
        + "\n".join(_steps(applier))
        + "\n",
    )
    return written


def _document(value: dict) -> str:
    return json.dumps(value, indent=2, ensure_ascii=False) + "\n"


def _steps(applier: _Applier) -> list[str]:
    target, rules = applier.target, applier._rules
    lines = [
        "",
        "5. Clients > <client> > Client scopes > <client>-dedicated > Scope: assign these realm",
        "   roles, or its tokens carry none of them:",
        "",
    ]
    accounts, secret_lines, additions = [], [], []
    for client_id, client in sorted(target.clients.items()):
        spec = client.spec
        roles = sorted(rules._token_scope(spec)) if spec is not None and not client.bearer else []
        if roles:
            lines.append(f"     {client_id}: {', '.join(roles)}")
            if spec is not None and spec.service_account:
                accounts.append(f"     {client_id}: {', '.join(roles)}")
        if client.secret is not None:
            node, key = client.secret
            secret_lines.append(f"     {client_id}: {key} in {node or '.'}/.env")
        if client.exchange or client.mappers or client.optional:
            parts = [
                "standard token exchange on" if client.exchange else "",
                f"optional scopes {', '.join(sorted(client.optional))}" if client.optional else "",
                f"mappers {', '.join(m['name'] for m in client.mappers)}" if client.mappers else "",
            ]
            additions.append(f"     {client_id}: {'; '.join(p for p in parts if p)}")
    mappings = [
        f"     {name}: {', '.join(sorted(rules._scope_mapping(name)))}"
        for name in sorted(target.plan.scope_roles)
        if name in target.scopes
    ]
    composites = [
        f"     {name}: {', '.join(sorted(role.members))}"
        for name, role in sorted(target.roles.items()) if role.members
    ]  # fmt: skip
    sections = (
        ("Realm roles > <role> > Associated roles: assign these realm roles:", composites),
        ("Client scopes > <scope> > Scope: assign these realm roles:", mappings),
        ("Clients > <client> > Service account roles: assign the same roles to the account:",
         accounts),
        ("Clients > <client> > Credentials: copy the secret Keycloak generated into the\n"
         "   configuration directory, then run 'papaia-ctl setup -y && papaia-ctl start':",
         secret_lines),
        ("A client that existed before was skipped by the import. Give it what it lacks of this\n"
         "   by hand (the mappers are in the two import files under protocolMappers):",
         additions),
    )  # fmt: skip
    number = 5
    for title, entries in sections:
        if entries:
            number += 1
            lines += ["", f"{number}. {title}", "", *entries]
    lines += ["", "Not part of this plan:", ""]
    return lines + [f"   - {note}" for note in target.notes]


# ─────────────────────────────────────────────────────────────────────────
# the command
# ─────────────────────────────────────────────────────────────────────────


def _realm(tree: dict) -> access.Realm:
    root = tree.get("", {})
    if root.get("AUTH_PROVIDER", "internal_keycloak") == "internal_keycloak":
        raise ExternalRealmError(
            "this installation uses the bundled Keycloak; 'papaia-ctl realm sync' keeps its realm"
        )
    return access.realm_of(root.get("OIDC_ISSUER", ""))


def _adopted(values: list[str], target: Target) -> frozenset[str]:
    names = {name for value in values for name in value.split(",") if name}
    for name in sorted(names):
        if not _ADOPT_RE.match(name) or name not in target.names():
            raise ExternalRealmError(
                f"--adopt={name}: not <role|scope|client>:<name> of an object of the plan"
            )
    return frozenset(names)


def _run(
    tree: dict,
    config_dir: Path,
    repo_root: Path,
    mode: str,
    connect: Callable[[access.Realm], access.Access] | None,
    adopt: list[str],
    out: Path | None,
) -> int:
    realm = _realm(tree)
    target = build(tree, config_dir, repo_root, nodes_of(config_dir, repo_root))
    adopted = _adopted(adopt, target)
    way = connect(realm) if connect is not None else None
    installation = backup_crypt.installation_id(config_dir, create=mode != "plan")
    for note in target.notes:
        print(f"  note: {note}", flush=True)
    if mode == "export":
        assert out is not None
        applier = _Applier(_no_access, target, False, installation=installation,
                           config_dir=config_dir)  # fmt: skip
        for path in export(applier, out, realm.name):
            print(f"  {path}", flush=True)
        print(f"Plan written for the realm {realm.name}; start with {out / 'STEPS.txt'}.")
        return 0
    if way is None:
        print(f"Without an access to the realm {realm.name} this is everything it needs, not "
              "what is missing there. Nothing is compared.", flush=True)  # fmt: skip
        _Applier(_no_access, target, False, installation=installation, config_dir=config_dir).run()
        print(
            "Realm plan: not compared. Name --client or --user to compare it, or write it to "
            "files with 'papaia-ctl realm external export --out=DIR'.",
            flush=True,
        )
        return 1
    way.sign_in()
    apply = mode == "apply"
    audit = rs.AuditLog(rs.audit_path(config_dir), rs.new_correlation_id(), writer=WRITER) if (
        apply
    ) else None
    try:
        applier = _Applier(way.call, target, apply, audit, installation=installation,
                           adopt=adopted, azp=way.azp, config_dir=config_dir)  # fmt: skip
        applier.run()
        groups = _groups(way.call, config_dir, apply, audit)
    finally:
        if audit is not None:
            audit.close()
    return _summary(applier, realm, apply, groups)


def _groups(call, config_dir: Path, apply: bool, audit: rs.AuditLog | None) -> int:
    """`platform/groups.json`, as the realm sync writes it from the bundled realm, with the
    groups marked `papaia.technical`. Needs `view-users`; without it the list stays."""
    try:
        return len(rs.sync_platform_groups(call, config_dir, apply=apply, audit=audit))
    except urllib.error.HTTPError as exc:
        if exc.code != 403:
            raise
        print("  note: the group list platform/groups.json is not compared: the access may not "
              "read groups (view-users)", flush=True)  # fmt: skip
    except rs.RealmSyncError as exc:
        print(f"  note: the group list platform/groups.json is not written: {exc}", flush=True)
    return 0


def _summary(applier: _Applier, realm: access.Realm, apply: bool, groups: int) -> int:
    if applier.held:
        print(
            "Held back: these objects have a name papaia needs and were made by somebody else. "
            "If they are meant for papaia, let 'realm external apply' add the missing parts "
            "(nothing that is set changes). Name a role only when everyone who holds it may have "
            f"its rights in papaia:\n  --adopt={','.join(sorted(applier.held))}",
            flush=True,
        )
    if apply:
        _next_steps(applier)
    found = len(applier.changes) + groups
    open_ = sum(map(len, (applier.conflicts, applier.on_hold, applier.refused, applier.waiting)))
    counts = (
        f"{len(applier.conflicts)} conflict(s), {len(applier.on_hold)} held back, "
        f"{len(applier.refused)} refused, {len(applier.waiting)} waiting"
    )
    if apply:
        print(f"Realm {realm.name}: {found} change(s), {counts}.", flush=True)
        return 1 if open_ else 0
    print(f"Realm plan for {realm.name}: {found} missing, {counts}. Nothing was changed.",
          flush=True)  # fmt: skip
    return 1 if found or open_ else 0


def _next_steps(applier: _Applier) -> None:
    """The commands that put what the run generated to use. In a distributed installation in
    one line and in their order: `addon start` hands the add-on's node its bundle, `start`
    the others and joins the core services to the add-on."""
    nodes = applier.target.nodes
    if not nodes.controller:
        for name in sorted(applier.restart, key=lambda n: (not n, n)):
            command = f"papaia-ctl addon start {name}" if name else (
                "papaia-ctl setup -y && papaia-ctl start")  # fmt: skip
            print(f"A secret was generated: run '{command}' so its service uses it.", flush=True)
        return
    addons = sorted((applier.restart | applier.keyless) - {""})
    if not addons and not applier.restart:
        return
    commands = ["papaia-ctl setup -y"] if "" in applier.restart else []
    commands += [f"papaia-ctl addon start {name}" for name in addons]
    why = ["the nodes get the secrets this run generated"] if applier.restart else []
    why += [f"{name} makes its keys on node {nodes.placed[name]}"
            for name in sorted(applier.keyless)]  # fmt: skip
    again = ", then this command once more to register the keys" if applier.keyless else ""
    print(f"Next: run '{' && '.join([*commands, 'papaia-ctl start'])}'{again} "
          f"({'; '.join(why)}).", flush=True)  # fmt: skip


def main(
    tree: dict,
    config_dir: Path,
    repo_root: Path,
    mode: str,
    *,
    client: str | None = None,
    user: str | None = None,
    secret_file: str | None = None,
    admin_url: str | None = None,
    adopt: list[str] | None = None,
    out: Path | None = None,
) -> int:
    """0: the realm holds everything (or the files are written), 1: something is missing,
    differs or was refused, or the realm cannot be reached, 2: refused, nothing changed."""

    def connect(realm: access.Realm) -> access.Access:
        ctx = access.ssl_context(config_dir)
        # Before the secret is asked for: another provider never gets to see it.
        access.discover(realm, ctx)
        label = f"Secret of client {client}" if client else f"Password of {user}"
        secret = access.read_secret(secret_file, f"{label} in the realm {realm.name}")
        return access.Access(realm, ctx, client=client, user=user, secret=secret,
                             admin_url=admin_url)  # fmt: skip

    try:
        return _run(tree, config_dir, repo_root, mode, connect if client or user else None,
                    adopt or [], out)  # fmt: skip
    except access.NotKeycloak as exc:
        print(f"Realm not managed: {exc}. The objects papaia needs are created by hand there; "
              "'papaia-ctl setup' lists them.", file=sys.stderr, flush=True)  # fmt: skip
        return 2
    except (ExternalRealmError, backup_crypt.BackupError) as exc:
        print(f"Refused: {exc}. Nothing was changed.", file=sys.stderr, flush=True)
        return 2
    except (access.AccessError, rs.RealmSyncError, sak.KeyFileError) as exc:
        print(f"Stopped: {exc}", file=sys.stderr, flush=True)
    except urllib.error.HTTPError as exc:
        path = urllib.parse.urlsplit(exc.url or "").path
        why = " (the access may not read it; docs/external-realm.md names the rights)" if (
            exc.code == 403
        ) else ""
        print(f"Stopped: HTTP {exc.code} on {path}{why}", file=sys.stderr, flush=True)
    except OSError as exc:
        print(f"Stopped: {getattr(exc, 'reason', None) or exc}", file=sys.stderr, flush=True)
    if mode == "apply":
        print("Run the command again to complete it: what was created is recognised.",
              file=sys.stderr, flush=True)  # fmt: skip
    return 1


# ─────────────────────────────────────────────────────────────────────────
# doctor
# ─────────────────────────────────────────────────────────────────────────


def sign_ins(target: Target) -> list[access.SignIn]:
    """The sign-in clients of the active profiles and add-ons the provider can be asked
    about: those with an exact redirect address."""
    found = []
    for client_id, client in sorted(target.clients.items()):
        if client.bearer or not client.rep.get("standardFlowEnabled"):
            continue
        redirects = client.rep.get("redirectUris") or []
        exact = [u for u in redirects if "*" not in u]
        if not exact and client_id in _CALLBACKS:
            exact = [u[:-2] + _CALLBACKS[client_id] for u in redirects if u.endswith("/*")]
        if exact:
            planned = client.optional | ((client.default or set()) & set(target.scopes))
            scopes = tuple(sorted(planned))
            found.append(access.SignIn(client_id, exact[0], scopes))
    return found


def findings(tree: dict, config_dir: Path, repo_root: Path) -> access.Findings:
    """What `doctor` can tell without an access (external_realm_access.sign_in_findings)."""
    realm = _realm(tree)
    ctx = access.ssl_context(config_dir)
    access.discover(realm, ctx)
    target = build(tree, config_dir, repo_root)
    return access.sign_in_findings(realm, sign_ins(target), access.fetcher(ctx))
