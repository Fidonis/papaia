"""Idempotent Keycloak realm sync for the bundled internal Keycloak.

Called by `papaia-ctl start` (via `py_cli keycloak-role-sync`) when
AUTH_PROVIDER=internal_keycloak. Keycloak's own `--import-realm` only fires
on a realm that doesn't exist yet, so an existing installation never picks up
new roles, composites, clients or protocol mappers shipped by a newer
papaia-realm.json template on its own. This module reconciles the live realm
against the rendered template instead: additive only, it never deletes
anything and never overwrites a role (apart from the marks below), a composite
edge, a protocol mapper or a user's existing role mapping. A composite member
is a realm role or a role of a client; `papaia-admin` carries the
`realm-management` roles that let it administer the realm's accounts (the
manager's Users page acts with the signed-in account's own token), and an
existing realm gets them from here.
A realm role in `papaia-admin` is marked `papaia.admin-composite=added` (the attribute
lib/realm_sync.py sets on module admin roles). A client role is recorded on
`papaia-admin` itself, in `papaia.admin-composite-client-roles`: Keycloak refuses any
update of its built-in `realm-management` roles. A marked or recorded member missing
from the composite was taken out by hand and is not added again.

Clients are handled only for the Compose profiles that need them
(PROFILE_CLIENTS), so an installation that never enables such a profile keeps
a realm without them. A missing client is created. For one that exists, the
secret is aligned with the rendered template and, when the template names a
login theme for it, a missing `login_theme` attribute is added; nothing else about it
is changed: the core `.env` is canonical for that secret, and a client left over
from an earlier add-on install would otherwise refuse the service that signs in
with the generated one.

Add-on clients (addon_api 4): a client an active add-on lists under
`integration.keycloak.clients` and names under `client_secrets` with its
`secret_env` is created from its export when the realm lacks it, with the
secret from the add-on's `.env` (and `rootUrl` from `root_url_env` when set).
An existing client gets only its secret aligned, as for core clients. Other
clients stay a manual import. `addon start` runs the same step for its add-on.

The realm's mail server follows the optional `smtp` profile: while the mail relay is on
and configured, an existing realm without a mail server gets the relay (and the
reset-password link); a mail server the operator configured is never overwritten.

The realm's HSTS header follows the rendered realm as well: while the auth hostname is
shared with a plain-http browser URL, the template sets it to `max-age=0`, and an existing
realm still on Keycloak's default gets that value; once the hostnames no longer overlap,
`max-age=0` goes back to Keycloak's default. A value the operator chose is never touched.

It also migrates every current holder of the legacy `admin` role onto the new
`papaia-admin` role, without touching `admin` itself.

Uses only Python stdlib — no third-party dependencies (same constraint as
npm_provision.py).
"""

from __future__ import annotations

import ipaddress
import json
import re
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from . import common, deployment, smtp
from .envtree import EnvTree

_KEYCLOAK_NODE = "infra/keycloak"
_REALM = "papaia"
_LEGACY_ADMIN_ROLE = "admin"
_MIGRATION_TARGET_ROLE = "papaia-admin"
ADMIN_ROLE = "papaia-admin"
# On a member role of papaia-admin: a sync added it to the composite (or found it there).
# A marked role missing from the composite was taken out by hand and is not added again
# (#749). This sync marks the members the realm template names; lib/realm_sync.py the
# admin roles of modules.
ADMIN_COMPOSITE = "papaia.admin-composite"
ADMIN_COMPOSITE_ADDED = "added"
# The same for the client roles in papaia-admin, one value `<client id>/<role>` each. It
# sits on papaia-admin: Keycloak answers an update of a built-in `realm-management` role
# with HTTP 403, also to the master admin.
ADMIN_CLIENT_ROLES = "papaia.admin-composite-client-roles"

# Clients the realm template ships for an optional Compose profile. A fresh
# install gets them from the realm import; an existing realm gets them from
# this sync, and only once the profile is enabled.
PROFILE_CLIENTS: dict[str, tuple[str, ...]] = {
    "rag": ("mcp-qdrant", "mcp-qdrant-ingest"),
    "knowledge-map": ("mcp-knowledge-map",),
    "memory": ("papaia-memory",),
    "agentgateway": ("agentgateway",),
}


# Sign-in clients of a core profile that the realm template does not ship: the realm sync
# owns their settings, but cannot hand them a secret (it never writes one). They are
# created here, with the secret `setup` generated into the profile's `.env`, before the
# realm sync adopts them, and their secret is aligned on every start. Where Keycloak runs
# on another node than the profile, the secret comes from Keycloak's `.env` in that node's
# bundle (sign_in_secrets_elsewhere). Profile -> (client id, node of the profile's .env,
# secret key).
CORE_PROFILE_SIGN_IN: dict[str, tuple[str, str, str]] = {
    "me": ("papaia-me", "infra/me", "ME_OIDC_CLIENT_SECRET"),
    "work": ("papaia-work", "infra/work", "WORK_OIDC_CLIENT_SECRET"),
}


def _compose_value(raw: str) -> str:
    """Resolve a raw .env value the way docker compose does. `parse_env_file`
    keeps a trailing ` # comment` (the shipped KC_ADMIN_PASSWORD line carries
    one), but Keycloak was started with the comment stripped, so sending the
    unresolved value as the admin password is rejected."""
    if raw.startswith(('"', "'")):
        end = raw.find(raw[0], 1)
        return raw[1:end] if end != -1 else raw
    return re.split(r"\s+#", raw, maxsplit=1)[0].strip()


def _error_detail(exc: urllib.error.HTTPError) -> str:
    try:
        return exc.read().decode("utf-8", "replace").strip()[:300]
    except Exception:
        return exc.reason if isinstance(exc.reason, str) else ""


# Bind addresses that publish on every interface: the host reaches those on localhost.
_ANY_ADDRESS = {"", "0.0.0.0", "::", "[::]"}


def _published_host(root: dict[str, str]) -> str:
    """The address Keycloak's port is published on, as a URL host.

    `--host-ip` binds the published ports to one address; `localhost` then refuses
    the connection, so the sync has to dial that address instead. Compose accepts an
    IPv6 address with or without brackets; a URL needs them."""
    host_ip = root.get("HOST_IP", "").strip()
    if host_ip in _ANY_ADDRESS:
        return "localhost"
    if ":" in host_ip and not host_ip.startswith("["):
        return f"[{host_ip}]"
    return host_ip


def _admin_base_url(root: dict[str, str]) -> str:
    """Where this process reaches Keycloak.

    On the host that is the published port. In a container (`papaia-manager` runs
    `start`, and with it this sync, in its own) `localhost` is the container itself, so
    the sync would wait and skip. There it takes the address the stack's own services
    use: the origin of `OIDC_TOKEN_URL` (`https://keycloak:8443`), which the local CA
    certificate covers. Without such a URL the published port is all there is."""
    local = f"https://{_published_host(root)}:{root.get('KEYCLOAK_EXT_PORT', '8110')}"
    if not common.in_container():
        return local
    parts = urllib.parse.urlsplit(root.get("OIDC_TOKEN_URL", "").strip())
    if parts.scheme in ("http", "https") and parts.netloc:
        return f"{parts.scheme}://{parts.netloc}"
    return local


def _tls_server_name(base_url: str) -> str | None:
    """The name to verify Keycloak's certificate against, when the URL host is not one.

    The local CA certificate names `keycloak`, `localhost` and `host.docker.internal`,
    never the `--host-ip` address; the published port serves that same certificate, so
    a connection to the address is verified as `localhost`."""
    host = urllib.parse.urlsplit(base_url).hostname or ""
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return None
    return "localhost"


class _ServerNameContext(ssl.SSLContext):
    """An SSLContext that verifies every connection against one fixed server name.

    It takes the verify flags of `ssl.create_default_context()`, which the `localhost`
    path uses, so both are as strict (from Python 3.13 on, that adds X.509 strict and
    partial-chain checks)."""

    def __new__(cls, server_name: str):
        self = super().__new__(cls, ssl.PROTOCOL_TLS_CLIENT)
        self.server_name = server_name
        self.verify_flags = ssl.create_default_context().verify_flags
        return self

    def wrap_socket(self, sock, *args, server_hostname=None, **kwargs):
        return super().wrap_socket(sock, *args, server_hostname=self.server_name, **kwargs)


def _admin_connection(root: dict[str, str], config_dir: Path) -> tuple[str, ssl.SSLContext]:
    """The Admin API base URL and the TLS context for it. One place for both, so every
    caller verifies a `HOST_IP` connection by the certificate's name, as `sync_roles` does."""
    base_url = _admin_base_url(root)
    return base_url, _ssl_context(config_dir, _tls_server_name(base_url))


def _ssl_context(config_dir: Path, server_name: str | None = None) -> ssl.SSLContext:
    ca_file = config_dir / "certs" / "local-ca.crt"
    if server_name is None:
        if ca_file.is_file():
            return ssl.create_default_context(cafile=str(ca_file))
        return ssl.create_default_context()
    ctx = _ServerNameContext(server_name)
    if ca_file.is_file():
        ctx.load_verify_locations(cafile=str(ca_file))
    else:
        ctx.load_default_certs()
    return ctx


def _wait_for_keycloak(base_url: str, ctx: ssl.SSLContext, timeout: int = 90) -> None:
    """Poll the realm's (unauthenticated) discovery document until it answers."""
    deadline = time.monotonic() + timeout
    last_exc: Exception | None = None
    while time.monotonic() < deadline:
        try:
            url = f"{base_url}/realms/{_REALM}/.well-known/openid-configuration"
            with urllib.request.urlopen(url, timeout=3, context=ctx):
                return
        except Exception as exc:
            last_exc = exc
            time.sleep(2)
    raise TimeoutError(
        f"Keycloak at {base_url} did not become ready within {timeout}s"
        + (f": {last_exc}" if last_exc else "")
    )


def _get_admin_token(base_url: str, ctx: ssl.SSLContext, password: str) -> str:
    """Password-grant against master/admin-cli — the same flow kcadm.sh uses."""
    payload = urllib.parse.urlencode(
        {
            "grant_type": "password",
            "client_id": "admin-cli",
            "username": "admin",
            "password": password,
        }
    ).encode()
    req = urllib.request.Request(
        f"{base_url}/realms/master/protocol/openid-connect/token",
        data=payload,
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=10, context=ctx) as resp:
        return json.loads(resp.read())["access_token"]


def _api(
    base_url: str,
    ctx: ssl.SSLContext,
    token: str,
    method: str,
    path: str,
    body: object = None,
):
    """Call the papaia realm's Admin REST API. A 409 (already exists) is
    swallowed — every caller here already checked first, so a 409 only
    happens on a repeat run racing itself and is not an error."""
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(
        f"{base_url}/admin/realms/{_REALM}{path}",
        data=data,
        method=method,
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=10, context=ctx) as resp:
            raw = resp.read()
            return json.loads(raw) if raw else None
    except urllib.error.HTTPError as exc:
        if exc.code == 409:
            return None
        raise


def _sync_roles(base_url, ctx, token, realm_def: dict) -> tuple[dict[str, dict], int]:
    existing = {r["name"]: r for r in _api(base_url, ctx, token, "GET", "/roles")}
    created = 0
    for role in realm_def.get("roles", {}).get("realm", []):
        name = role["name"]
        if name in existing:
            continue
        _api(
            base_url,
            ctx,
            token,
            "POST",
            "/roles",
            {
                "name": name,
                "description": role.get("description", ""),
                "composite": role.get("composite", False),
            },
        )
        existing[name] = _api(base_url, ctx, token, "GET", f"/roles/{name}")
        created += 1
        print(f"  role created: {name}", flush=True)
    return existing, created


def _client_uuid(base_url, ctx, token, client_id: str) -> str | None:
    path = f"/clients?clientId={urllib.parse.quote(client_id)}"
    matches = _api(base_url, ctx, token, "GET", path)
    return matches[0]["id"] if matches else None


def _client_role(base_url, ctx, token, client_uuid: str, name: str) -> dict | None:
    """One role of a client, or None when the client has no role of that name."""
    path = f"/clients/{client_uuid}/roles/{urllib.parse.quote(name, safe='')}"
    try:
        return _api(base_url, ctx, token, "GET", path)
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return None
        raise


def admin_marked(role: dict | None) -> bool:
    """Whether a role carries `papaia.admin-composite=added`."""
    value = ((role or {}).get("attributes") or {}).get(ADMIN_COMPOSITE)
    return value == ADMIN_COMPOSITE_ADDED or value == [ADMIN_COMPOSITE_ADDED]


def with_admin_mark(role: dict, marked: bool) -> dict:
    """The body of a role update that sets or clears the mark."""
    return _with_attribute(role, ADMIN_COMPOSITE, [ADMIN_COMPOSITE_ADDED] if marked else [])


def _with_attribute(role: dict, name: str, values: list[str]) -> dict:
    """The body of a role update that sets one attribute (no values: removes it).
    Keycloak sets the description from the body and replaces the whole attribute map, so
    the role's own description and attributes go along."""
    attributes = {
        k: v if isinstance(v, list) else [v]
        for k, v in (role.get("attributes") or {}).items()
        if k != name
    }
    if values:
        attributes[name] = values
    body = {"name": role["name"], "attributes": attributes}
    if role.get("description") is not None:
        body["description"] = role["description"]
    return body


def admin_client_roles(role: dict | None) -> set[str]:
    """The client roles (`<client id>/<role>`) recorded on `papaia-admin`."""
    value = ((role or {}).get("attributes") or {}).get(ADMIN_CLIENT_ROLES) or []
    return set(value if isinstance(value, list) else [value])


def _sync_composites(base_url, ctx, token, realm_def: dict) -> int:
    """Add the composite members the template names and a role does not have yet.

    A member is a realm role (`composites.realm`) or a role of a client
    (`composites.client`, a map of client id -> role names), which is how
    `papaia-admin` carries Keycloak's own user-administration rights. A client
    or a client role that cannot be found is a warning: the rest of the sync
    still has to run.

    When a member of `papaia-admin` is added or found there, the sync remembers it: a
    realm role with the mark `papaia.admin-composite=added` on that role, a client role
    in the list `papaia.admin-composite-client-roles` on `papaia-admin` (a built-in
    client role refuses the update). A remembered member that is missing was taken out by
    hand and stays out; a note names it. The members of other composites are added as
    before."""
    added = 0
    client_uuids: dict[str, str | None] = {}
    for role in realm_def.get("roles", {}).get("realm", []):
        composites = role.get("composites", {})
        wanted_realm = composites.get("realm", [])
        wanted_client = composites.get("client", {})
        if not wanted_realm and not wanted_client:
            continue
        name = role["name"]
        current_reps = _api(base_url, ctx, token, "GET", f"/roles/{name}/composites") or []
        # A client role may share its name with a realm role, so the two are kept apart.
        current_realm = {c["name"] for c in current_reps if not c.get("clientRole")}
        current_client = {
            (c.get("containerId"), c["name"]) for c in current_reps if c.get("clientRole")
        }

        reps: list[dict] = []
        labels: list[str] = []
        # (path of the member role, its full representation): marked after the POST.
        to_mark: list[tuple[str, dict]] = []
        admin = name == ADMIN_ROLE
        # papaia-admin itself with the client roles it records, and those it has to.
        admin_rep = _api(base_url, ctx, token, "GET", f"/roles/{name}") if admin else None
        recorded = admin_client_roles(admin_rep)
        client_members: set[str] = set()
        for member in wanted_realm:
            path = f"/roles/{urllib.parse.quote(member, safe='')}"
            if member in current_realm:
                if admin:
                    rep = _api(base_url, ctx, token, "GET", path)
                    if rep and not admin_marked(rep):
                        to_mark.append((path, rep))
                continue
            rep = _api(base_url, ctx, token, "GET", path)
            if admin and admin_marked(rep):
                _taken_out(member)
                continue
            reps.append(rep)
            labels.append(member)
            if admin:
                to_mark.append((path, rep))

        for client_id, members in wanted_client.items():
            if client_id not in client_uuids:
                client_uuids[client_id] = _client_uuid(base_url, ctx, token, client_id)
            uuid = client_uuids[client_id]
            if uuid is None:
                print(
                    f"  composites of {name} skipped: client {client_id} not found",
                    file=sys.stderr,
                    flush=True,
                )
                continue
            for member in members:
                label = f"{client_id}/{member}"
                if (uuid, member) in current_client:
                    client_members.add(label)
                    continue
                rep = _client_role(base_url, ctx, token, uuid, member)
                if rep is None:
                    print(
                        f"  composite of {name} skipped: client {client_id} has no role {member}",
                        file=sys.stderr,
                        flush=True,
                    )
                    continue
                if label in recorded:
                    _taken_out(label)
                    continue
                reps.append(rep)
                labels.append(label)
                client_members.add(label)

        if reps:
            _api(base_url, ctx, token, "POST", f"/roles/{name}/composites", reps)
            added += len(reps)
            print(f"  composites added to {name}: {labels}", flush=True)
        # After the POST: a mark without the membership would read as taken out by hand.
        for path, rep in to_mark:
            _api(base_url, ctx, token, "PUT", path, with_admin_mark(rep, True))
            print(f"  {rep['name']} marked as a member of {ADMIN_ROLE}", flush=True)
        new = sorted(client_members - recorded)
        if admin and new:
            body = _with_attribute(admin_rep, ADMIN_CLIENT_ROLES, sorted(recorded | client_members))
            _api(base_url, ctx, token, "PUT", f"/roles/{name}", body)
            print(f"  client roles recorded as members of {ADMIN_ROLE}: {new}", flush=True)
    return added


def _taken_out(label: str) -> None:
    print(
        f"  note: {label} was taken out of {ADMIN_ROLE} by hand; the sync leaves it out "
        "(add it back in Keycloak to make it a member again)",
        flush=True,
    )


def _active_profile_clients(root: dict[str, str]) -> set[str]:
    """Client IDs the installation's profiles ask for. Cluster-wide: in a distributed
    installation Keycloak's node does not run the services the clients belong to."""
    profiles = common.cluster_profiles(root)
    return {cid for profile, cids in PROFILE_CLIENTS.items() if profile in profiles for cid in cids}


def _has_secret_to_enforce(client: dict) -> bool:
    """Whether the rendered template carries a real secret for this client.

    Resource-server clients have none, and a placeholder must never become one."""
    return client.get("clientAuthenticatorType") == "client-secret" and not common.is_placeholder(
        client.get("secret", "")
    )


def _align_secret(base_url, ctx, token, client_uuid: str, client: dict) -> bool:
    """Set an existing client's secret to the one in the rendered template.

    The core `.env` is canonical for these clients: setup generates the secret there, bakes
    it into the realm and hands the same value to the service that signs in with it. A
    client that already existed, from an earlier add-on install for instance, keeps the
    secret it was created with, and the service is then refused at the token endpoint
    (HTTP 401, "Invalid client credentials"). Only the secret changes; the rest of the
    client is left as it is (a client the realm sync manages, such as `papaia-me`, is
    under the client policy `papaia-hardening`, which refuses an update naming only the
    secret: realm_hardening.client_update)."""
    from . import realm_hardening as rh  # it imports this module

    secret = client["secret"]
    current = _api(base_url, ctx, token, "GET", f"/clients/{client_uuid}/client-secret") or {}
    if current.get("value") == secret:
        return False
    stored = _api(base_url, ctx, token, "GET", f"/clients/{client_uuid}") or {}
    body = rh.client_update(stored, secret=secret)
    _api(base_url, ctx, token, "PUT", f"/clients/{client_uuid}", body)
    print(f"  client secret updated: {client['clientId']}", flush=True)
    return True


def _sync_clients(base_url, ctx, token, realm_def: dict, wanted: set[str]) -> tuple[int, int]:
    """Create the wanted clients that the live realm lacks, from the rendered template
    (client secrets are already baked in), and align the secret of those that exist.

    Returns (clients created, secrets updated). Nothing else about an existing client
    is changed."""
    created = 0
    updated = 0
    for client in realm_def.get("clients", []):
        client_id = client["clientId"]
        if client_id not in wanted:
            continue
        matches = _api(
            base_url, ctx, token, "GET", f"/clients?clientId={urllib.parse.quote(client_id)}"
        )
        if matches:
            if _has_secret_to_enforce(client) and _align_secret(
                base_url, ctx, token, matches[0]["id"], client
            ):
                updated += 1
            continue
        if client.get("clientAuthenticatorType") == "client-secret" and not _has_secret_to_enforce(
            client
        ):
            # A placeholder would become the client's real secret. `setup` (or the
            # sync-env step of `start`) fills it in; the next start creates the client.
            print(
                f"  client skipped, its secret is not generated yet: {client_id}",
                file=sys.stderr,
                flush=True,
            )
            continue
        _api(base_url, ctx, token, "POST", "/clients", client)
        created += 1
        print(f"  client created: {client_id}", flush=True)
    return created, updated


# A short probe: `addon start` and `addon upgrade` run while Keycloak is up as a rule, and
# a Keycloak that is down is left to `start` and `keycloak-role-sync`.
ADDON_CLIENTS_WAIT_SECONDS = 5


def _unset(value: str) -> bool:
    """A secret that is still a placeholder of the .env templates."""
    return common.is_placeholder(value) or value.startswith(("CHANGE_ME", "REPLACE_WITH_"))


def managed_clients(manifest: dict) -> list[dict]:
    """The clients an add-on manifest hands to the sync: every entry of
    `integration.keycloak.client_secrets` (`<path>: {secret_env, root_url_env}`) whose path
    is listed under `clients`. Each comes back as {path, secret_env, root_url_env}.

    A separate key rather than a new form of `clients` entries: a core that predates it
    ignores the key and keeps showing the manual import for the same paths."""
    cfg = (manifest.get("integration") or {}).get("keycloak") or {}
    if not isinstance(cfg, dict):
        return []
    clients = cfg.get("clients") if isinstance(cfg.get("clients"), list) else []
    secrets = cfg.get("client_secrets") if isinstance(cfg.get("client_secrets"), dict) else {}
    entries = []
    for path, spec in secrets.items():
        if path not in clients or not isinstance(spec, dict):
            continue
        secret_env, root_url_env = spec.get("secret_env"), spec.get("root_url_env")
        if not isinstance(secret_env, str) or not secret_env:
            continue
        entries.append(
            {
                "path": path,
                "secret_env": secret_env,
                "root_url_env": root_url_env if isinstance(root_url_env, str) else None,
            }
        )
    return entries


def fill_client_secrets(manifest: dict, env_path: Path, name: str) -> list[str]:
    """Generate the secrets of the managed clients that are still a placeholder in the
    add-on's bundle `.env` at `env_path`, and return their keys.

    Such a value is the placeholder of a manual import that never happened (an install
    from before the add-on named the client under `client_secrets`): no login has worked
    with it, so a generated secret replaces it. Callers run this before the `.env` is
    materialized into the checkout, so the add-on's containers get the same value the
    client is created with. Needs no Keycloak."""
    env = common.parse_env_file(env_path)
    generated: dict[str, str] = {}
    for entry in managed_clients(manifest):
        key = entry["secret_env"]
        if key in env and key not in generated and _unset(_compose_value(env[key])):
            generated[key] = common.generate_secret(key)
    if generated:
        common.write_env_file(env_path, generated)
        for key in generated:
            print(f"  {key} of add-on {name} generated", flush=True)
    return list(generated)


def addon_clients(
    config_dir: Path, repo_root: Path, names: set[str] | None = None, *, generate: bool = True
) -> list[dict]:
    """Client representations for the managed clients of the active add-ons (all of them,
    or those in `names`), each with the secret from the add-on's `.env`.

    A client whose export cannot be read, or whose secret is not generated yet, is left out
    with a warning: the next run picks it up once it is in place. So is a client the add-on
    may not export (lib/client_bounds.py, ADR 0049). `generate`: False where nothing may be
    written (a plan, lib/external_realm.py); a secret not generated yet then stays the
    placeholder it is."""
    from . import addon_names, client_bounds, provenance, realm_sync  # they import this module

    clients: list[dict] = []
    deployed = deployment.load(config_dir)
    known, unread = None, False
    left_out = realm_sync.held_back(config_dir, repo_root)
    for addon in deployment.active_addons(deployed):
        name = addon.get("name")
        if not name or (names is not None and name not in names):
            continue
        addon_path = deployment.resolve_addon_path(addon, repo_root)
        origin = provenance.verdict(
            name, addon_path, repo_root, config_dir, provenance.root_env(config_dir)
        )
        if origin.refused:
            print(f"  clients of add-on {name} skipped: {origin.reason}", file=sys.stderr)
            continue
        if name in left_out:
            print(f"  clients of add-on {name} skipped: {left_out[name]}", file=sys.stderr)
            continue
        if (found := addon_names.unverified(config_dir, name, addon_path)) is not None:
            print(f"  clients of add-on {name} skipped: {found[0]}", file=sys.stderr)
            continue
        manifest, _ = deployment.load_addon_manifest(addon_path)
        entries = managed_clients(manifest or {})
        if not entries:
            continue
        env_path = config_dir / "addons" / name / ".env"
        env = common.parse_env_file(env_path)
        if known is None:
            installed = [a["name"] for a in deployed.get("addons") or [] if a.get("name")]
            try:
                records = addon_names.read_records(config_dir)
            except addon_names.NamesError as exc:
                print(f"  held add-on names cannot be read: {exc}", file=sys.stderr)
                records, unread = None, True
            held = addon_names.held_modules(records)
            known = client_bounds.bounds(repo_root, [*installed, *held])
        restricted = addon_names.restricted(config_dir, name, addon_path, manifest)
        for entry in entries:
            try:
                client = client_bounds.read_export(addon_path, entry["path"])
            except ValueError as exc:
                print(f"  client of add-on {name} skipped: {exc}", file=sys.stderr)
                continue
            client_id = client.get("clientId")
            refusal = client_bounds.client_refusal(client_id, name, known)
            # Without the held names, a longer id may be one an uninstalled add-on left.
            if refusal is None and unread and client_id != name:
                if client_id not in known.register.clients:
                    refusal = "the names uninstalled add-ons hold cannot be read"
            if refusal is None and restricted:
                refusal = client_bounds.grant_refusal(client)
            if refusal:
                print(f"  client of add-on {name} skipped: {entry['path']}: {refusal}",
                      file=sys.stderr)
                continue
            if entry["secret_env"] not in env:
                print(
                    f"  client {client.get('clientId')} of add-on {name} skipped: "
                    f"{entry['secret_env']} is not in its .env",
                    file=sys.stderr,
                )
                continue
            if generate and fill_client_secrets(manifest or {}, env_path, name):
                # Here the add-on's checkout copy of the .env still has the placeholder,
                # and so do its running containers.
                print(
                    f"  run 'papaia-ctl addon start {name}' so the add-on uses it",
                    flush=True,
                )
                env = common.parse_env_file(env_path)
            secret = _compose_value(env.get(entry["secret_env"], ""))
            # An export carries the id of the realm it came from; Keycloak assigns a new one.
            client.pop("id", None)
            client["clientAuthenticatorType"] = "client-secret"
            client["secret"] = secret
            root_url = _compose_value(env.get(entry["root_url_env"] or "", ""))
            if root_url and not root_url.startswith("CHANGE_ME"):
                client["rootUrl"] = root_url
            clients.append(client)
    return clients


def sign_in_secrets_elsewhere(tree: EnvTree, env_dirs: list[str]) -> dict[str, str]:
    """The secrets of the active core profiles' sign-in clients (CORE_PROFILE_SIGN_IN) whose
    `.env` is not among `env_dirs`, the ones of Keycloak's node. The projection puts them
    into Keycloak's `.env` of that node's bundle, beside the secrets of the template's
    clients, where core_profile_clients reads them. A secret that is not generated yet is
    left out."""
    profiles = common.cluster_profiles(tree.get("", {}))
    found = {}
    for profile, (_, node, key) in CORE_PROFILE_SIGN_IN.items():
        raw = tree.get(node, {}).get(key, "")
        if profile in profiles and node not in env_dirs and not _unset(_compose_value(raw)):
            found[key] = raw
    return found


def core_profile_clients(tree: EnvTree) -> list[dict]:
    """The sign-in clients of the active core profiles (CORE_PROFILE_SIGN_IN), each with
    the secret from its profile's `.env`, or from Keycloak's where the profile runs on
    another node (sign_in_secrets_elsewhere); a profile whose secret is not generated yet
    has none (the next start creates it). Only what a confidential sign-in client needs;
    the realm sync sets the rest (owner, scopes, PKCE, redirect URIs)."""
    profiles = common.cluster_profiles(tree.get("", {}))
    clients = []
    for profile, (client_id, node, key) in CORE_PROFILE_SIGN_IN.items():
        if profile not in profiles:
            continue
        secret = _compose_value(tree.get(node, {}).get(key, ""))
        if _unset(secret):
            secret = _compose_value(tree.get(_KEYCLOAK_NODE, {}).get(key, ""))
        if _unset(secret):
            print(f"  client skipped, its secret is not generated yet: {client_id}",
                  file=sys.stderr, flush=True)
            continue
        clients.append({
            "clientId": client_id,
            "enabled": True,
            "protocol": "openid-connect",
            "clientAuthenticatorType": "client-secret",
            "secret": secret,
            "publicClient": False,
            "bearerOnly": False,
            "standardFlowEnabled": True,
            "implicitFlowEnabled": False,
            "directAccessGrantsEnabled": False,
            "serviceAccountsEnabled": False,
            "fullScopeAllowed": False,
            "redirectUris": [],
            "webOrigins": [],
        })
    return clients


def sync_addon_clients(
    tree: EnvTree,
    config_dir: Path,
    repo_root: Path,
    names: set[str] | None = None,
    *,
    wait: int = ADDON_CLIENTS_WAIT_SECONDS,
) -> bool:
    """Create or align the managed Keycloak clients of the active add-ons (or those in
    `names`) on their own, as `addon start` and `addon upgrade` do. Same rules as the realm
    sync; True when there was nothing to do or everything went through.

    Waits only `wait` seconds for Keycloak: a Keycloak that is down (a cold start) is not
    waited for, `papaia-ctl start` and `keycloak-role-sync` create the clients later."""
    root = tree.get("", {})
    if root.get("AUTH_PROVIDER", "internal_keycloak") != "internal_keycloak":
        return True
    clients = addon_clients(config_dir, repo_root, names)
    if not clients:
        return True
    keycloak = tree.get(_KEYCLOAK_NODE, {})
    admin_password = _compose_value(keycloak.get("KC_ADMIN_PASSWORD", ""))
    if not admin_password or admin_password.startswith("GENERATE_"):
        print("Keycloak clients skipped: KC_ADMIN_PASSWORD is not set.", file=sys.stderr)
        return False
    base_url, ctx = _admin_connection(root, config_dir)
    try:
        _wait_for_keycloak(base_url, ctx, timeout=wait)
        token = _get_admin_token(base_url, ctx, admin_password)
        created, updated = _sync_clients(
            base_url, ctx, token, {"clients": clients}, {c["clientId"] for c in clients}
        )
    except (TimeoutError, urllib.error.HTTPError, OSError) as exc:
        print(f"Keycloak clients skipped: {exc}", file=sys.stderr, flush=True)
        return False
    print(f"Keycloak add-on clients: {created} created, {updated} secret(s) updated.", flush=True)
    return True


def _sync_login_theme(base_url, ctx, token, realm_def: dict) -> int:
    """Give the existing clients the login theme the rendered template names for them.

    The theme is a per-client attribute (never the realm's), so a login that a papAIa
    service starts is branded and a direct Keycloak login is not. An attribute that is
    already set stays, whatever it holds: a theme chosen by hand is never overwritten.
    The update carries the client's own attributes and switches as well
    (realm_hardening.client_update). Returns the number of clients changed."""
    from . import realm_hardening as rh  # it imports this module

    changed = 0
    for client in realm_def.get("clients", []):
        theme = (client.get("attributes") or {}).get("login_theme")
        if not theme:
            continue
        matches = _api(
            base_url,
            ctx,
            token,
            "GET",
            f"/clients?clientId={urllib.parse.quote(client['clientId'])}",
        )
        if not matches:
            continue
        uuid = matches[0]["id"]
        current = _api(base_url, ctx, token, "GET", f"/clients/{uuid}") or {}
        if "login_theme" in (current.get("attributes") or {}):
            continue
        body = rh.client_update(current, attributes={"login_theme": theme})
        _api(base_url, ctx, token, "PUT", f"/clients/{uuid}", body)
        changed += 1
        print(f"  login theme set: {client['clientId']}", flush=True)
    return changed


# Writer of the audit rows of this sync (realm_sync.AuditLog, `papaia.audit/1`).
AUDIT_WRITER = "papaia-ctl/keycloak-role-sync"


class _Audit:
    """The audit log of one sync, opened on the first write: a run that changes nothing
    leaves no outbox behind. It is opened before the first change is sent, so a change
    that could not be audited is never made."""

    def __init__(self, config_dir: Path) -> None:
        self.config_dir = config_dir
        self._log = None

    def open(self):
        if self._log is None:
            from . import realm_sync  # it imports this module

            try:
                self._log = realm_sync.AuditLog(
                    realm_sync.audit_path(self.config_dir),
                    realm_sync.new_correlation_id(),
                    writer=AUDIT_WRITER,
                )
            except realm_sync.RealmSyncError as exc:
                # Reported like an unreachable outbox: the sync stops before the change.
                raise OSError(f"the audit outbox cannot be written: {exc}") from None
        return self._log

    def close(self) -> None:
        if self._log is not None:
            self._log.close()
            self._log = None


def _sync_protocol_mappers(base_url, ctx, token, realm_def: dict, audit=None) -> int:
    """Create every mapper of the rendered realm that a client lacks (by name). With
    `audit` (a realm_sync.AuditLog or _Audit), each creation is one `papaia.audit/1` row
    made with the master admin."""
    from . import realm_sync  # it imports this module

    added = 0
    for client in realm_def.get("clients", []):
        client_id = client["clientId"]
        matches = _api(
            base_url, ctx, token, "GET", f"/clients?clientId={urllib.parse.quote(client_id)}"
        )
        if not matches:
            continue
        client_uuid = matches[0]["id"]
        mapper_reps = _api(
            base_url, ctx, token, "GET", f"/clients/{client_uuid}/protocol-mappers/models"
        )
        existing = {m["name"] for m in mapper_reps}
        for mapper in client.get("protocolMappers", []):
            if mapper["name"] in existing:
                continue
            log = audit.open() if isinstance(audit, _Audit) else audit
            change = realm_sync.Change(
                "protocol-mapper",
                f"{client_id}/{mapper['name']}",
                f"protocol mapper created on {client_id}",
                "protocol_mapper_create",
            )
            try:
                _api(
                    base_url,
                    ctx,
                    token,
                    "POST",
                    f"/clients/{client_uuid}/protocol-mappers/models",
                    mapper,
                )
            except urllib.error.HTTPError as exc:
                if log is not None:
                    log.write(change, "error", f"http_{exc.code}", master=True)
                raise
            if log is not None:
                log.write(change, "allowed", master=True)
            added += 1
            print(f"  protocol mapper created on {client_id}: {mapper['name']}", flush=True)
    return added


# The keys of the realm's `smtpServer` that the relay block owns. Anything else an
# operator put there (a reply-to address, UTF-8 support) is kept as it is.
_SMTP_OWNED_KEYS = ("host", "port", "from", "fromDisplayName", "auth", "ssl", "starttls")
# The relay needs no login, so a live block that still carries one is stale.
_SMTP_LOGIN_KEYS = ("user", "password")


def _sync_smtp(base_url, ctx, token, realm_def: dict) -> str:
    """Make the live realm's mail server match the rendered one.

    The rendered realm names the relay (smtp-relay) while the `smtp` profile is on and
    configured, and has no mail server otherwise. Returns what happened:

      set        the live realm had no mail server; the relay block and the reset-password
                 link are switched on (once: an operator who turns the link off later is
                 not overruled, because later runs find a relay host and leave it alone)
      updated    the live relay block differed in a field this module owns
      cleared    the profile was switched off while the live block still points at the
                 relay; its host only resolves inside papaia-net, so leaving it would keep
                 "email a link" and "Forgot password?" on and let every send fail
      kept       the realm has a mail server of its own; never overwritten
      unchanged  nothing to do
    """
    desired = realm_def.get("smtpServer") or {}
    live = _api(base_url, ctx, token, "GET", "") or {}
    current = dict(live.get("smtpServer") or {})
    live_host = current.get("host", "")

    if not desired:
        if live_host != smtp.RELAY_HOST:
            return "unchanged"
        _api(base_url, ctx, token, "PUT", "", {"smtpServer": {}, "resetPasswordAllowed": False})
        print("  mail server cleared: the smtp profile is off", flush=True)
        return "cleared"

    if not live_host:
        _api(
            base_url,
            ctx,
            token,
            "PUT",
            "",
            {
                "smtpServer": desired,
                "resetPasswordAllowed": bool(realm_def.get("resetPasswordAllowed")),
            },
        )
        print(f"  mail server set: {desired['host']}", flush=True)
        return "set"
    if live_host != desired["host"]:
        print(
            f"Keycloak realm already uses the mail server '{live_host}'; left unchanged. To send"
            f" through the relay instead, set its host to {desired['host']} (port"
            f" {desired['port']}, no authentication, no encryption) in the realm settings, or"
            " clear the mail server and run 'papaia-ctl keycloak-role-sync' again.",
            file=sys.stderr,
            flush=True,
        )
        return "kept"

    stale = any(current.get(key) for key in _SMTP_LOGIN_KEYS)
    if not stale and all(current.get(key) == desired[key] for key in _SMTP_OWNED_KEYS):
        return "unchanged"
    merged = {k: v for k, v in current.items() if k not in _SMTP_LOGIN_KEYS}
    merged.update({key: desired[key] for key in _SMTP_OWNED_KEYS})
    _api(base_url, ctx, token, "PUT", "", {"smtpServer": merged})
    print(f"  mail server updated: {desired['host']}", flush=True)
    return "updated"


# Keycloak's default HSTS header (BrowserSecurityHeaders) and the value the rendered realm
# sets while plain-http services share the auth hostname (render_core.bake_realm_secrets).
KEYCLOAK_DEFAULT_HSTS = "max-age=31536000; includeSubDomains"
NO_HSTS = "max-age=0"


def _sync_hsts(base_url, ctx, token, realm_def: dict) -> str:
    """Make the live realm's Strict-Transport-Security header follow the rendered one.

    `--import-realm` skips an existing realm, so without this an upgraded installation
    would keep Keycloak's default header. Returns what happened:

      set        the rendered realm asks for max-age=0 and the live realm still had
                 Keycloak's default (or no value, which Keycloak serves as the default)
      restored   the rendered realm no longer asks for max-age=0 while the live realm still
                 has it: the hostnames no longer overlap, so Keycloak's default comes back
      kept       the live realm has a value of its own; never overwritten
      unchanged  nothing to do

    The whole header map is sent back, because a realm update replaces it as a whole.
    """
    desired = (realm_def.get("browserSecurityHeaders") or {}).get("strictTransportSecurity")
    live = _api(base_url, ctx, token, "GET", "") or {}
    headers = dict(live.get("browserSecurityHeaders") or {})
    current = headers.get("strictTransportSecurity") or KEYCLOAK_DEFAULT_HSTS

    if desired == NO_HSTS:
        if current == NO_HSTS:
            return "unchanged"
        if current != KEYCLOAK_DEFAULT_HSTS:
            print(
                f"Keycloak realm sends its own Strict-Transport-Security header ('{current}');"
                " left unchanged. Plain-http services share the auth hostname, so a browser"
                " may upgrade them to https: set the header to 'max-age=0' in the realm"
                " settings (Realm settings > Security defenses), or serve those services on"
                " a hostname of their own.",
                file=sys.stderr,
                flush=True,
            )
            return "kept"
        result, value = "set", NO_HSTS
    else:
        if current != NO_HSTS:
            return "unchanged"
        result, value = "restored", KEYCLOAK_DEFAULT_HSTS

    headers["strictTransportSecurity"] = value
    _api(base_url, ctx, token, "PUT", "", {"browserSecurityHeaders": headers})
    print(f"  Strict-Transport-Security {result}: {value}", flush=True)
    return result


def _migrate_legacy_admins(base_url, ctx, token, existing_roles: dict[str, dict]) -> int:
    if _LEGACY_ADMIN_ROLE not in existing_roles or _MIGRATION_TARGET_ROLE not in existing_roles:
        return 0
    members = _api(base_url, ctx, token, "GET", f"/roles/{_LEGACY_ADMIN_ROLE}/users") or []
    target_rep = existing_roles[_MIGRATION_TARGET_ROLE]
    migrated = 0
    for user in members:
        user_id = user["id"]
        current = {
            r["name"]
            for r in _api(base_url, ctx, token, "GET", f"/users/{user_id}/role-mappings/realm")
        }
        if _MIGRATION_TARGET_ROLE in current:
            continue
        _api(base_url, ctx, token, "POST", f"/users/{user_id}/role-mappings/realm", [target_rep])
        migrated += 1
        who = user.get("username", user_id)
        print(f"  migrated to {_MIGRATION_TARGET_ROLE}: {who}", flush=True)
    return migrated


def role_holders(tree: EnvTree, config_dir: Path, roles: tuple[str, ...]) -> int | None:
    """How many accounts are assigned one of the realm roles; None when Keycloak cannot be
    asked. Assignments through groups are not counted. Reads only."""
    root = tree.get("", {})
    if root.get("AUTH_PROVIDER", "internal_keycloak") != "internal_keycloak":
        return None
    password = _compose_value(tree.get(_KEYCLOAK_NODE, {}).get("KC_ADMIN_PASSWORD", ""))
    if not password or password.startswith("GENERATE_"):
        return None
    try:
        base_url, ctx = _admin_connection(root, config_dir)
        token = _get_admin_token(base_url, ctx, password)
        found = {
            user["id"]
            for role in roles
            for user in _api(base_url, ctx, token, "GET", f"/roles/{role}/users?max=100") or []
        }
    except (OSError, ValueError, KeyError, TypeError, RuntimeError):
        return None
    return len(found)


def sync_roles(tree: EnvTree, config_dir: Path, repo_root: Path | None = None) -> bool:
    """Reconcile realm roles/composites/protocol-mappers and run the
    admin -> papaia-admin migration. No-op when AUTH_PROVIDER is not
    'internal_keycloak' — an external OIDC provider is the operator's own
    realm to manage. Returns False if Keycloak was not reachable; True
    otherwise (including the no-op and already-in-sync cases)."""
    root = tree.get("", {})
    if root.get("AUTH_PROVIDER", "internal_keycloak") != "internal_keycloak":
        print("Keycloak role sync skipped: AUTH_PROVIDER is not internal_keycloak.", flush=True)
        return True

    keycloak = tree.get(_KEYCLOAK_NODE, {})
    admin_password = _compose_value(keycloak.get("KC_ADMIN_PASSWORD", ""))
    if not admin_password or admin_password.startswith("GENERATE_"):
        raise RuntimeError(
            f"KC_ADMIN_PASSWORD is not set in {_KEYCLOAK_NODE}/.env. Run 'papaia-ctl setup' first."
        )

    realm_json_path = config_dir / "infra" / "keycloak" / "realm-import" / "papaia-realm.json"
    if not realm_json_path.is_file():
        print(
            "Keycloak role sync skipped: no rendered realm-import file found.",
            file=sys.stderr,
            flush=True,
        )
        return False
    realm_def = json.loads(realm_json_path.read_text(encoding="utf-8"))

    base_url, ctx = _admin_connection(root, config_dir)

    print("Waiting for Keycloak to become ready...", flush=True)
    try:
        _wait_for_keycloak(base_url, ctx)
    except TimeoutError as exc:
        print(f"Keycloak role sync skipped: {exc}", file=sys.stderr, flush=True)
        return False

    try:
        token = _get_admin_token(base_url, ctx, admin_password)
    except urllib.error.HTTPError as exc:
        print(
            f"Keycloak role sync skipped: admin login failed (HTTP {exc.code}: "
            f"{_error_detail(exc)}). KC_ADMIN_PASSWORD in {_KEYCLOAK_NODE}/.env is only "
            "used on Keycloak's first start — if the admin password was changed "
            "since, update it there.",
            file=sys.stderr,
            flush=True,
        )
        return False

    try:
        existing_roles, roles_created = _sync_roles(base_url, ctx, token, realm_def)
        composites_added = _sync_composites(base_url, ctx, token, realm_def)
        # Clients before mappers: a mapper is only synced onto a client that exists.
        clients_created, secrets_updated = _sync_clients(
            base_url, ctx, token, realm_def, _active_profile_clients(root)
        )
        core = core_profile_clients(tree)
        created, updated = _sync_clients(
            base_url, ctx, token, {"clients": core}, {c["clientId"] for c in core}
        )
        clients_created += created
        secrets_updated += updated
        if repo_root is not None:
            extra = addon_clients(config_dir, repo_root)
            created, updated = _sync_clients(
                base_url, ctx, token, {"clients": extra}, {c["clientId"] for c in extra}
            )
            clients_created += created
            secrets_updated += updated
        themes_set = _sync_login_theme(base_url, ctx, token, realm_def)
        audit = _Audit(config_dir)
        try:
            mappers_added = _sync_protocol_mappers(base_url, ctx, token, realm_def, audit)
        finally:
            audit.close()
        _sync_smtp(base_url, ctx, token, realm_def)
        _sync_hsts(base_url, ctx, token, realm_def)
        migrated = _migrate_legacy_admins(base_url, ctx, token, existing_roles)
    except urllib.error.HTTPError as exc:
        print(
            f"Keycloak role sync failed: HTTP {exc.code} on {exc.url}: {_error_detail(exc)}",
            file=sys.stderr,
            flush=True,
        )
        return False
    except OSError as exc:
        print(f"Keycloak role sync failed: {exc}", file=sys.stderr, flush=True)
        return False

    print(
        f"Keycloak role sync complete: {roles_created} role(s) created, "
        f"{composites_added} composite edge(s) added, {clients_created} client(s) "
        f"created, {secrets_updated} client secret(s) updated, {themes_set} login "
        f"theme(s) set, {mappers_added} "
        f"protocol mapper(s) created, {migrated} user(s) migrated to "
        f"{_MIGRATION_TARGET_ROLE}.",
        flush=True,
    )
    return True
