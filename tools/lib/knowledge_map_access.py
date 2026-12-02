"""Who may call the knowledge map (core profile `knowledge-map`): its `azp` allow list.

`knowledge-map-mcp` (papaia-knowledge-map 0.3.0 and newer) checks every request with the
platform kit's check chain: exactly the audience `mcp-knowledge-map`, a person's token
(never a service account) and a calling client (`azp`) that the allow list releases for
that audience with the effect `read`. The list is a file in the kit's format,

    {"version": 1, "audiences": {"mcp-knowledge-map": {"<azp>": ["read", ...]}}}

at `$PAPAIA_CONFIG_DIR/security/knowledge-map/azp-allowlist.json`, mounted read-only as
`/run/papaia/security/azp-allowlist.json` (AUTHZ_ALLOWLIST_FILE). The server reads it
again when it is replaced and refuses every token while it is missing or invalid. It
releases:

- `librechat` with `read` while the profile `librechat` is on. The chat calls the map
  directly with the person's own token, which carries the audience of every tool server
  of the suite (ADR 0029, Seam 3); the map runs with `AUTHZ_TRUST=platform`, which admits
  such a token from `librechat` alone.
- every client of a confirmed pairing with `mcp-knowledge-map` that the realm sync
  assigned (the exchange scope `aud-mcp-knowledge-map` is an optional scope of the
  client), with the pairing's effects, as the allow list of `prefs` does
  (lib/me_area.py). A pairing that waits for approval, or whose sides are not both
  installed, is not on it. The chain holder `papaia-data` is left out: the map
  configures no upstream origin, and the kit refuses a list that releases a chain holder
  without one, so every token would be refused.

The kit's format would allow the map's audience next to `papaia-prefs` in
`security/azp/azp-allowlist.json`. The map keeps a file of its own: a server parses the
whole file and refuses it when any entry fails its checks (an unknown name of a newer
register, say), so a shared file would let a fault in one list lock both servers out; each
list also follows its own profile, and each server mounts only the clients released for
it.

Who writes it:

- the render (`setup`, `start`) while the profile is on: the folder the server mounts,
  the folder of the platform catalog (both before `up`, Compose must not create them as
  root) and, when there is no list yet, the chat client's list. With an external identity
  provider no realm sync runs, so the render keeps the list itself (the chat client only;
  the pairings are the provider's business there). With the profile off it removes the
  list.
- the realm sync, after the realm is in line: a pairing is released only once its scope
  is assigned, and withdrawn on the same run it is revoked. It removes the list when the
  profile is off.

Every write and every removal is one `papaia.audit/1` row without content. The file holds
no secret: mode 0644 in a 0755 folder, because the server reads it under its own uid.
"""

from __future__ import annotations

import os
from pathlib import Path

from . import catalog, common, me_area
from . import realm_sync as rs

PROFILE = "knowledge-map"
AUDIENCE = "mcp-knowledge-map"
# The chat client: it sends a person's token with several audiences (ADR 0029).
CHAT_CLIENT = "librechat"
CHAT_PROFILE = "librechat"
CHAT_EFFECTS = ("read",)
WRITER = "papaia-ctl/knowledge-map"

ALLOWLIST_DIR = "security/knowledge-map"
ALLOWLIST_FILE = "azp-allowlist.json"
ALLOWLIST_REF = f"{ALLOWLIST_DIR}/{ALLOWLIST_FILE}"
ALLOWLIST_VERSION = 1
# Where the server reads the list (compose: AUTHZ_ALLOWLIST_FILE).
MOUNTED_FILE = f"/run/papaia/security/{ALLOWLIST_FILE}"


def enabled(root_env: dict[str, str]) -> bool:
    """The profile is on for the installation (cluster-wide, like the realm)."""
    return PROFILE in common.cluster_profiles(root_env)


def realm_managed(root_env: dict[str, str]) -> bool:
    """The core runs the realm sync (bundled Keycloak); with an external identity
    provider nothing assigns pairings, so the render keeps the list."""
    return root_env.get("AUTH_PROVIDER", "internal_keycloak") == "internal_keycloak"


def released(
    root_env: dict[str, str],
    plan: rs.Plan | None = None,
    pairings: list[rs.Pairing] | tuple[rs.Pairing, ...] = (),
) -> tuple[dict[str, list[str]], list[str]]:
    """The clients released for the map with their effects, and notes about the
    pairings left out. Without `plan` only the chat client (the render's list)."""
    clients: dict[str, list[str]] = {}
    notes: list[str] = []
    if CHAT_PROFILE in common.cluster_profiles(root_env):
        clients[CHAT_CLIENT] = list(CHAT_EFFECTS)
    if plan is None:
        return clients, notes
    scope = rs.exchange_scope(AUDIENCE)
    for pairing in pairings:
        if pairing.audience != AUDIENCE or not pairing.confirmed:
            continue
        spec = plan.clients.get(pairing.client)
        if spec is None or scope not in spec.optional_scopes:
            continue
        if pairing.client == rs.CHAIN_HOLDER:
            notes.append(
                f"knowledge map: {pairing.client} -> {AUDIENCE} is not released at the map; "
                "it configures no upstream origin for the chain holder"
            )
            continue
        clients[pairing.client] = [
            me_area.EFFECT_NAMES[e] for e in rs.EFFECTS if e in pairing.effects
        ]
    return dict(sorted(clients.items())), notes


def allowlist(
    root_env: dict[str, str],
    plan: rs.Plan | None = None,
    pairings: list[rs.Pairing] | tuple[rs.Pairing, ...] = (),
) -> dict:
    """The allow list in the kit's format (see `released`)."""
    clients, _ = released(root_env, plan, pairings)
    return {"version": ALLOWLIST_VERSION, "audiences": {AUDIENCE: clients}}


def allowlist_path(config_dir: Path) -> Path:
    return config_dir / ALLOWLIST_DIR / ALLOWLIST_FILE


def _change(target: bytes | None, count: int, why: str) -> rs.Change:
    if target is None:
        return rs.Change(
            "file", ALLOWLIST_REF, f"knowledge map azp allow-list removed ({why})",
            "knowledge_map_azp_allowlist.delete", effect="delete",
        )
    return rs.Change(
        "file", ALLOWLIST_REF, f"knowledge map azp allow-list written ({count} client(s), {why})",
        "knowledge_map_azp_allowlist.write",
    )


def render(config_dir: Path) -> bool:
    """Before `up`: with the profile on, the folders the server mounts and the list (see
    the module docstring); with it off, no list. True when the list was written or
    removed."""
    root = common.parse_env_file(config_dir / ".env")
    on = enabled(root)
    if on and not (config_dir / catalog.CATALOG_DIR).exists():
        # The server mounts the catalog's folder even while no catalog is rendered (a
        # plain http issuer); Compose must not create it as root. An existing folder is
        # the catalog render's.
        catalog.platform_dir(config_dir)
    dfd = me_area._folder(config_dir / ALLOWLIST_DIR, create=on)
    try:
        current = me_area._read(dfd, ALLOWLIST_FILE)
        if on:
            if current is not None and realm_managed(root):
                return False  # the realm sync keeps it
            doc = allowlist(root)
            target: bytes | None = me_area._json(doc)
            why = "chat client" if realm_managed(root) else "external identity provider"
        else:
            doc, target, why = None, None, "profile knowledge-map is off"
        if current == target:
            return False
        assert dfd is not None  # created above, or the list to remove exists
        count = len(doc["audiences"][AUDIENCE]) if doc is not None else 0
        with rs.AuditLog(
            rs.audit_path(config_dir), rs.new_correlation_id(), writer=WRITER
        ) as audit:
            me_area._apply(dfd, ALLOWLIST_FILE, target, _change(target, count, why), audit)
        return True
    finally:
        if dfd is not None:
            os.close(dfd)


def sync_allowlist(
    plan: rs.Plan,
    pairings: list[rs.Pairing],
    config_dir: Path,
    *,
    root: dict[str, str],
    apply: bool,
    audit=None,
) -> list[rs.Change]:
    """Compare the list with the plan; with `apply`, rewrite it (or remove it when the
    profile is off). Returns the deviation, if any."""
    on = enabled(root)
    clients, notes = released(root, plan, pairings) if on else ({}, [])
    for note in notes:
        print(f"  {note}", flush=True)
    doc = {"version": ALLOWLIST_VERSION, "audiences": {AUDIENCE: clients}}
    target = me_area._json(doc) if on else None
    dfd = me_area._folder(config_dir / ALLOWLIST_DIR, create=apply and target is not None)
    try:
        current = me_area._read(dfd, ALLOWLIST_FILE)
        if current == target:
            return []
        why = "realm sync" if on else "profile knowledge-map is off"
        change = _change(target, len(clients), why)
        print(f"{'  ' if apply else 'fail: '}{change.kind} {change.name}: {change.action}",
              flush=True)
        if not apply:
            return [change]
        assert dfd is not None  # created above, or the list to remove exists
        me_area._apply(dfd, ALLOWLIST_FILE, target, change, audit)
        return [change]
    finally:
        if dfd is not None:
            os.close(dfd)
