"""The service account of the RAG ingester at the connection registry, `svc-rag-ingest`.

The ingester of the profile `rag` reads the source credentials of its jobs from the
connection registry (`${connect:<account>}` in a job, Fidonis/qdrant-ingest#83) with a
client-credentials token of a service account of its own (Fidonis/papaia#879). The registry
admits it only when the naming register lists `svc-rag-ingest` as a service account of the
module `papaia-rag` (lib/me_connect.py `rag_service_registered`), so this account exists
only while

- the profiles `rag` and `connect` are both on for the installation, and
- the core's naming register snapshot lists the account (the kit release with
  Fidonis/papaia-kit#120).

Then `papaia-ctl realm sync` keeps exactly this in the `papaia` realm (with the master
admin, every change one `papaia.audit/1` row of the sync):

- the client `svc-rag-ingest`: client_credentials only, no sign-in flow, no password grant,
  no token exchange, `fullScopeAllowed: false`, no role and no group of its service-account
  user;
- one protocol mapper that puts the audience `papaia-connect` into its access token, and no
  other mapper: the registry checks `aud` and the token reaches no other server;
- client authentication with a client secret, `QI_CONNECT_CLIENT_SECRET` in `ai/rag/.env`
  (the ingester's env file): the ingester's registry client only knows a client secret
  (ADR 0048 decision 17). The sync generates the value once (sticky) and sets it on the
  client; the ingester reads it after its next start.

Unlike a module's declared accounts (`private_key_jwt`, lib/service_accounts.py) it carries
no `papaia.kind=service-account` attribute and is listed in realm_sync.CORE_ACCOUNTS, so the
sync neither removes it as undeclared nor turns its authentication into `client-jwt`.
Without either profile, or without the register entry, the client is removed; the value in
`ai/rag/.env` stays and is set again when the account comes back.
"""

from __future__ import annotations

import json
import urllib.parse
from pathlib import Path

from . import common, me_connect
from . import realm_sync as rs

CLIENT_ID = me_connect.RAG_SERVICE_CLIENT
AUDIENCE = "papaia-connect"
PROFILES = ("rag", "connect")
ENV_DIR = "ai/rag"
SECRET_KEY = "QI_CONNECT_CLIENT_SECRET"
PURPOSE = {
    "de": "Quellzugänge des RAG-Ingesters aus dem Verbindungsregister",
    "en": "Source credentials of the RAG ingester from the connection registry",
}
OPERATION_PREFIX = "rag_ingest"

_FLAGS = {
    "protocol": "openid-connect",
    "publicClient": False,
    "bearerOnly": False,
    "standardFlowEnabled": False,
    "implicitFlowEnabled": False,
    "directAccessGrantsEnabled": False,
    "serviceAccountsEnabled": True,
    "fullScopeAllowed": False,
    "clientAuthenticatorType": "client-secret",
}
_ATTRIBUTES = {
    rs.TOKEN_EXCHANGE: "false",
    "papaia.purpose": json.dumps(PURPOSE, sort_keys=True, ensure_ascii=False),
}


def enabled(tree: dict, *, registered: bool | None = None) -> bool:
    """Both profiles on and the register lists the account (`registered`, read from the
    snapshot when not given)."""
    profiles = {p.strip() for p in tree.get("", {}).get("COMPOSE_PROFILES", "").split(",")}
    if not all(p in profiles for p in PROFILES):
        return False
    return me_connect.rag_service_registered() if registered is None else registered


def _env_path(config_dir: Path) -> Path:
    return config_dir / ENV_DIR / ".env"


def secret(config_dir: Path, *, create: bool) -> str | None:
    """The client secret of `ai/rag/.env`; with `create`, a new one is written when there is
    none (sticky: an existing value is never replaced)."""
    path = _env_path(config_dir)
    value = common.parse_env_file(path).get(SECRET_KEY, "")
    if value and not common.is_placeholder(value):
        return value
    if not create:
        return None
    value = common.generate_secret(SECRET_KEY)
    common.write_env_file(path, {**common.parse_env_file(path), SECRET_KEY: value})
    return value


def _mapper() -> dict:
    return rs._audience_mapper(AUDIENCE)


class _Align:
    def __init__(self, call, apply: bool, audit):
        self.call, self.apply = call, apply
        self.act = rs._Actions(call, apply, audit, master=True)

    def _change(self, action: str, operation: str, effect: str = "write") -> rs.Change:
        return rs.Change(
            rs.SERVICE_ACCOUNT, CLIENT_ID, action, f"{OPERATION_PREFIX}_{operation}", effect=effect
        )

    def _client(self) -> dict | None:
        found = self.call("GET", f"/clients?clientId={urllib.parse.quote(CLIENT_ID)}") or []
        return next((c for c in found if c.get("clientId") == CLIENT_ID), None)

    def client(self, value: str | None) -> dict | None:
        current = self._client()
        wanted = dict(_FLAGS, clientId=CLIENT_ID, attributes=dict(_ATTRIBUTES))
        if value is not None:
            wanted["secret"] = value
        if current is None:
            self.act.do(
                self._change("created", "client"),
                "POST",
                "/clients",
                dict(wanted, protocolMappers=[_mapper()]),
            )
            return self._client() if self.apply else None
        have = current.get("attributes") or {}
        off = [k for k, v in _FLAGS.items() if current.get(k) != v]
        off += [k for k, v in _ATTRIBUTES.items() if have.get(k) != v]
        if have.get(rs.KIND) == rs.SERVICE_ACCOUNT:
            off.append(rs.KIND)
        if value is not None and current.get("secret") != value:
            off.append("secret")
        if off:
            attributes = {k: v for k, v in dict(have, **_ATTRIBUTES).items() if k != rs.KIND}
            self.act.do(
                self._change(f"realigned: {', '.join(sorted(off))}", "client"),
                "PUT",
                f"/clients/{current['id']}",
                dict(wanted, attributes=attributes),
            )
        return current

    def mappers(self, client: dict) -> None:
        """Exactly the audience mapper of `papaia-connect`."""
        path = f"/clients/{client['id']}/protocol-mappers/models"
        found = client.get("protocolMappers") or []
        wanted = _mapper()
        kept = False
        for mapper in found:
            config = mapper.get("config") or {}
            same = mapper.get("protocolMapper") == wanted["protocolMapper"] and all(
                config.get(k) == v for k, v in wanted["config"].items()
            )
            if same and not kept:
                kept = True
                continue
            self.act.do(
                self._change(f"mapper {mapper.get('name')} removed", "mapper", "delete"),
                "DELETE",
                f"{path}/{mapper['id']}",
            )
        if not kept:
            self.act.do(self._change("audience papaia-connect", "mapper"), "POST", path, wanted)

    def account_user(self, client: dict) -> None:
        """No group and no role beyond the realm's default roles."""
        user = self.call("GET", f"/clients/{client['id']}/service-account-user")["id"]
        for group in self.call("GET", f"/users/{user}/groups") or []:
            self.act.do(
                self._change(f"left group {group.get('name')}", "account_group", "delete"),
                "DELETE",
                f"/users/{user}/groups/{group['id']}",
            )
        mappings = self.call("GET", f"/users/{user}/role-mappings") or {}
        extra = [
            r
            for r in mappings.get("realmMappings") or []
            if r["name"] != f"default-roles-{rs.kcs._REALM}"
        ]
        if extra:
            self.act.do(
                self._change(f"realm roles removed: {rs._names(extra)}", "account_roles", "delete"),
                "DELETE",
                f"/users/{user}/role-mappings/realm",
                extra,
            )
        for name, entry in sorted((mappings.get("clientMappings") or {}).items()):
            roles = entry.get("mappings") or []
            if roles:
                self.act.do(
                    self._change(f"{name} roles removed: {rs._names(roles)}",
                                 "account_roles", "delete"),
                    "DELETE",
                    f"/users/{user}/role-mappings/clients/{entry['id']}",
                    roles,
                )

    def remove(self) -> None:
        current = self._client()
        if current is not None:
            self.act.do(
                self._change("removed, profile rag or connect is off or not registered",
                             "client", "delete"),
                "DELETE",
                f"/clients/{current['id']}",
            )


def align(call, config_dir: Path, *, enabled: bool, apply: bool, audit=None) -> list:
    """Compare (and with `apply` correct) the ingester's account; `call` is the master
    admin's Admin API call of the `papaia` realm. Returns the deviations."""
    run = _Align(call, apply, audit)
    if not enabled:
        run.remove()
        return run.act.changes
    value = secret(config_dir, create=apply)
    if value is None:
        run.act.changes.append(run._change(f"{SECRET_KEY} missing in ai/rag/.env", "secret"))
    client = run.client(value)
    if client is not None:
        run.mappers(run._client() or client)
        run.account_user(client)
    return run.act.changes
