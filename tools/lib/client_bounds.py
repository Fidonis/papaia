"""Which Keycloak clients the client export of an add-on may name, and what an export of an
add-on with names of its own or from an attached catalog may grant (ADR 0049).

A client belongs to the add-on <m> when it is called <m>, <m>-*, mcp-<m> or mcp-<m>-*, the
longest matching module winning, or when it is the client of a platform audience the add-on
serves. It is never a client of the core, of another owner of the naming register or built
into Keycloak, whatever the add-on is called.
"""

from __future__ import annotations

import json
import re
from collections.abc import Collection, Mapping
from dataclasses import dataclass
from pathlib import Path

from . import kit_names, name_layers
from . import realm_sync as rs

_TEMPLATE = Path("src") / "infra" / "keycloak" / "realm-import" / "papaia-realm.json.template"
_CLIENT_ID = re.compile(r'"clientId"\s*:\s*"([^"$]+)"')

# Protocol mappers an export of a restricted add-on may carry. Only the first one writes
# roles; the others copy what the person or the groups carry into a claim of their own.
_REALM_ROLE_MAPPER = "oidc-usermodel-realm-role-mapper"
_MAPPERS = frozenset(
    {
        _REALM_ROLE_MAPPER,
        "oidc-usermodel-property-mapper",
        "oidc-usermodel-attribute-mapper",
        "oidc-group-membership-mapper",
        "oidc-full-name-mapper",
    }
)
# Claims that say who a token is for or what its bearer may do.
_CLAIMS = ("aud", "azp", "realm_access", "resource_access")
# The client scopes Keycloak brings itself.
_SCOPES = frozenset(
    {"acr", "address", "basic", "email", "groups", "microprofile-jwt", "offline_access",
     "openid", "phone", "profile", "roles", "web-origins"}  # fmt: skip
)


@dataclass(frozen=True)
class Bounds:
    """What a client id is compared with."""

    modules: frozenset[str]  # every module name a client id can belong to
    core: frozenset[str]  # clients of the core and of Keycloak
    register: rs.Register  # the platform register


def bounds(repo_root: Path, installed: Collection[str] = ()) -> Bounds:
    """`installed`: the names of the add-ons of this installation."""
    from . import keycloak_role_sync as kcs  # it imports this module where it uses it
    from . import realm_hardening

    names = Path(repo_root) / "tools" / "lib" / "names_register.json"
    if not names.is_file():
        names = rs.REGISTER_PATH
    register = rs.load_register(names)
    path = Path(repo_root) / _TEMPLATE
    template = path.read_text(encoding="utf-8") if path.is_file() else ""
    core = {
        *_CLIENT_ID.findall(template),
        *realm_hardening.BUILTIN_CLIENTS,
        *realm_hardening.CORE_CLIENTS,
        *(client for client, _, _ in kcs.CORE_PROFILE_SIGN_IN.values()),
        *rs.PROFILE_BEARER_CLIENTS,
        *(name for name, entry in register.clients.items() if entry.owner == "papaia"),
        "admin-permissions",  # Keycloak's client of the fine-grained admin permissions
    }
    # Module names only: the register also reserves client names against namespaces, and
    # `papaia-studio-gateway` is a client of papaia-studio, not a module.
    modules = (
        frozenset(register.declarers)
        | name_layers.MODULE_PREFIXES
        | {f"papaia-{m}" for m in name_layers.MODULE_PREFIXES}
        | name_layers.core_reserved(Path(repo_root))
        | frozenset(installed)
    )
    return Bounds(frozenset(modules), frozenset(core), register)


def owning_module(client_id: str, modules: Collection[str]) -> str | None:
    """The module a client id belongs to by its form: the longest match wins."""
    best: tuple[int, str] | None = None
    for module in modules:
        for stem in (module, f"mcp-{module}"):
            if client_id == stem or client_id.startswith(f"{stem}-"):
                if best is None or len(stem) > best[0]:
                    best = (len(stem), module)
    return None if best is None else best[1]


def client_refusal(client_id: object, module: str, known: Bounds) -> str | None:
    """Why the add-on `module` may not export the client `client_id`, or None."""
    if not isinstance(client_id, str) or not client_id:
        return "the export names no client"
    if module in rs.CORE_PROFILE_NAMES:
        return f"'{module}' is a module of the core, which keeps its own clients"
    if module in rs.AUDIENCE_ADDONS.get(client_id, ()):
        return None
    if client_id in known.core or client_id.startswith("svc-"):
        return f"'{client_id}' is a client of the core or of Keycloak"
    entry = known.register.clients.get(client_id)
    if entry is not None and entry.owner != module:
        return f"'{client_id}' belongs to {entry.owner} in the naming register"
    if owning_module(client_id, known.modules | {module}) != module:
        return f"'{client_id}' is not a client of {module} ({module}[-...] or mcp-{module}[-...])"
    return None


def grant_refusal(client: Mapping) -> str | None:
    """What an export of a restricted add-on would grant that no add-on gets, or None."""
    if client.get("serviceAccountsEnabled"):
        return "it enables a service account"
    if client.get("authorizationServicesEnabled") or client.get("authorizationSettings"):
        return "it enables authorization services"
    if client.get("fullScopeAllowed") is not False:
        return "fullScopeAllowed is not false"
    if client.get("authenticationFlowBindingOverrides"):
        return "it overrides authentication flows"
    attributes = client.get("attributes") or {}
    if not isinstance(attributes, Mapping):
        return "its attributes are not a mapping"
    for key, value in attributes.items():
        lowered = str(key).lower()
        if lowered.startswith("papaia."):
            return f"it sets the attribute {key!r} of the core"
        if "token.exchange" in lowered and str(value).strip().lower() != "false":
            return "it enables token exchange"
    for key in ("defaultClientScopes", "optionalClientScopes"):
        scopes = client.get(key) or []
        if not isinstance(scopes, list):
            return f"{key} is not a list"
        for scope in scopes:
            if (
                not isinstance(scope, str)
                or kit_names.has_exchange_prefix(scope)
                or scope not in _SCOPES
            ):
                return f"it asks for the client scope {scope!r}"
    mappers = client.get("protocolMappers") or []
    if not isinstance(mappers, list):
        return "protocolMappers is not a list"
    for mapper in mappers:
        if not isinstance(mapper, Mapping):
            return "a protocol mapper is not a mapping"
        kind = mapper.get("protocolMapper")
        if not isinstance(kind, str) or kind not in _MAPPERS:
            return f"it carries a protocol mapper of type {kind!r}"
        config = mapper.get("config") or {}
        if not isinstance(config, Mapping):
            return "the configuration of a protocol mapper is not a mapping"
        claim = str(config.get("claim.name") or "")
        head = claim.split(".")[0]
        if head in ("aud", "azp") or (kind != _REALM_ROLE_MAPPER and head in _CLAIMS):
            return f"a protocol mapper writes the claim {claim!r}"
    return None


def export_paths(manifest: Mapping) -> list[str]:
    """The client exports a manifest names, managed by the core or imported by hand."""
    config = (manifest.get("integration") or {}).get("keycloak") or {}
    if not isinstance(config, Mapping):
        return []
    listed = config.get("clients")
    return [p for p in listed if isinstance(p, str)] if isinstance(listed, list) else []


def read_export(addon_path: Path, relative: str) -> dict:
    """The export at `relative` below the add-on's directory. ValueError when it lies
    outside of it or is no client."""
    root = Path(addon_path).resolve()
    export = (root / relative).resolve()
    if root not in export.parents:
        raise ValueError(f"{relative} leaves the directory of the add-on")
    try:
        client = json.loads(export.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ValueError(f"{relative} cannot be read: {exc.strerror}") from None
    if not isinstance(client, dict):
        raise ValueError(f"{relative} is not a client export")
    return client


def export_refusals(
    addon_path: Path, manifest: Mapping, module: str, known: Bounds, *, restricted: bool
) -> list[str]:
    """What the exports of an add-on are refused for. A restricted add-on (names of its own
    or an attached catalog) also has to have readable exports that grant nothing; for any
    other one an unreadable export is left to the sync, which skips it with a warning."""
    found = []
    for relative in export_paths(manifest):
        try:
            client = read_export(addon_path, relative)
        except ValueError as exc:
            if restricted or "leaves the directory" in str(exc):
                found.append(f"client export {exc}")
            continue
        refusal = client_refusal(client.get("clientId"), module, known)
        if refusal is None and restricted:
            refusal = grant_refusal(client)
        if refusal:
            found.append(f"client export {relative}: {refusal}")
    return found
