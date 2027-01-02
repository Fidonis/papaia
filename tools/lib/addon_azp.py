"""The `azp` allow lists of the add-ons' servers (platform kit, contract `authz.md`).

Every server of a module checks each token with the kit's check chain: step 3 admits only
a calling client (`azp`) that the allow list names for the server's own audience, step 7
only the effects it releases for that client. The core writes one list per audience that
an active add-on declares in `exposes` (the `audience` of an entry), in the kit's format
and with that audience alone:

    $PAPAIA_CONFIG_DIR/security/addon-azp/<audience>/azp-allowlist.json
    {"version": 1, "audiences": {"<audience>": {"<azp>": ["read", ...]}}}

The add-on mounts the folder of each audience it serves read-only, never the file: the
list is replaced by rename, and a file mount would keep showing the old one. A server
that serves two audiences mounts two folders. One file per audience, as for the
knowledge map (lib/knowledge_map_access.py): a server refuses the whole file when one
entry fails its checks, so a shared file would let a fault in one list lock out every
server, and each server sees only the clients released for it.

A list also releases every service account the operator granted the audience (a service
grant, lib/service_grants.py, ADR 0060) while the sync assigns it the scope, with the
effects of the grant.

A list releases every client of a confirmed pairing with its audience that the realm
sync assigned (the exchange scope `aud-<audience>` is an optional scope of the client),
with the pairing's effects (`r` read, `w` write, `d` delete, `x` check). A pairing that
waits for approval, or whose sides are not both installed, is not on it. The chain
holder `papaia-data` is released like any other client: a server that accepts it takes
its upstream origin from the platform catalog (the kit refuses a configuration that
releases the chain holder without one). The realm sync adds one caller without a pairing:
the declared account that reads an audience of persons (`realm_sync.READ_ONLY_ACCOUNTS`),
while it is assigned the audience, with the effect `read` and no other.

Who writes it:

- the render (`setup`, `start`, `addon install`, `addon start`), before `up`: the folder
  of every audience of an active add-on (0755; Compose must not create it as root) and,
  while there is none yet, an empty list, so the server starts and refuses every token
  until the realm sync has written the pairings.
- the realm sync, after the realm is in line: a pairing is released once its scope is
  assigned and withdrawn on the same run it is revoked.
- with an external identity provider, where no realm is synced, the same step of
  `realm sync` (`realm_sync.sync_external_allowlist`, run by `setup`, `start` and the
  add-on commands): the list follows the confirmed pairings whose sides are both
  installed, as the list of prefs does and as `azp` of the catalog names them
  (Fidonis/papaia#880). Whether the provider lets the client exchange for the audience
  stays the operator's step; the list is the second lock behind it.

The search server of the core profile `rag` (qdrant-mcp-rbac, audience `mcp-qdrant`)
reads its list the same way, as the file of its client effects (`RBAC_CLIENT_EFFECTS_FILE`,
Fidonis/qdrant-mcp-rbac#127): a calling client may use only the effects its pairing
releases (ADR 0048 decision 11).

The manager (profile `manager`, audience `papaia-manager-api`, Fidonis/papaia#881) reads
its list from a folder of its own, `security/manager-api/` (OWN_FOLDERS), through its mount
of the configuration directory; everything else about the list is the same.

Both remove the list of an audience that no active add-on declares any longer (the
add-on was switched off or uninstalled), and its folder once that is empty. Every write
and every removal is one `papaia.audit/1` row without content. The file holds no secret:
mode 0644 in a 0755 folder, because the server reads it under its own uid.
"""

from __future__ import annotations

import os
import re
import stat
from pathlib import Path

import yaml

from . import common, deployment, kit_names, me_area
from . import realm_sync as rs

WRITER = "papaia-ctl/addon-azp"
ALLOWLIST_ROOT = "security/addon-azp"
ALLOWLIST_FILE = "azp-allowlist.json"
ALLOWLIST_VERSION = 1
# An audience as the naming register spells it; it is also the name of its folder.
_AUDIENCE_RE = re.compile(r"\A[a-z][a-z0-9]*(-[a-z0-9]+)*\Z")
_AUDIENCE_MAX = 64
# Core profiles whose servers read their lists from the same place: profile -> (module,
# directory of its exposes.yaml). The workplace's module API for Mein Bereich (audience
# papaia-work-me) checks tokens with the kit's chain like an add-on's; the search server
# of `rag` (audience mcp-qdrant) reads the list as its client effects (Fidonis/papaia#880).
# The preference store and the connection registry keep lists of their own
# (lib/me_area.py, the registry's database).
CORE_PROFILES: dict[str, tuple[str, str]] = {
    "work": ("papaia-work", "src/infra/work"),
    "rag": ("papaia-rag", "src/ai/rag"),
    # papaia-manager's service routes (audience papaia-manager-api, Fidonis/papaia#881).
    "manager": ("papaia-manager", "src/manager"),
    # The web search server of the workplace (audience mcp-websearch, Fidonis/papaia#925).
    "web-search-mcp": ("papaia-websearch", "src/ai/websearch"),
    # The sandbox for code a model wrote (audience mcp-sandbox, ADR 0061).
    "sandbox": ("papaia-sandbox", "src/ai/sandbox"),
}
# Audiences whose server reads its list from a folder of its own instead of
# `security/addon-azp/<audience>/`: papaia-manager mounts the whole configuration
# directory and reads `security/manager-api/azp-allowlist.json` (Fidonis/papaia-manager#332).
OWN_FOLDERS: dict[str, str] = {"papaia-manager-api": "security/manager-api"}
STALE = "no active add-on declares the audience"


def _folder_ref(audience: str) -> str:
    return OWN_FOLDERS.get(audience) or f"{ALLOWLIST_ROOT}/{audience}"


def ref(audience: str) -> str:
    """The list of `audience`, relative to the configuration directory."""
    return f"{_folder_ref(audience)}/{ALLOWLIST_FILE}"


def allowlist_path(config_dir: Path, audience: str) -> Path:
    return config_dir / ref(audience)


def _dir(config_dir: Path, audience: str) -> Path:
    return config_dir / _folder_ref(audience)


def _is_audience(value: object) -> bool:
    return (
        isinstance(value, str)
        and len(value) <= _AUDIENCE_MAX
        and bool(_AUDIENCE_RE.match(value))
    )


def audiences(config_dir: Path, repo_root: Path) -> dict[str, str]:
    """The audiences the active add-ons and core profiles (CORE_PROFILES) declare in
    `exposes`, each with its module.

    A manifest that cannot be read, an entry without a well-formed audience, or one whose
    audience the naming register gives the core or another module
    (`realm_sync.audience_claim_refusal`), adds nothing here; the catalog and the add-on
    commands refuse such a declaration themselves. An active add-on keeps the audiences the
    installation register confirms for it, also where its manifest no longer names them."""
    found: dict[str, str] = {}
    profiles = common.cluster_profiles(common.parse_env_file(config_dir / ".env"))
    for profile, (module, directory) in CORE_PROFILES.items():
        if profile not in profiles:
            continue
        try:
            doc = yaml.safe_load((repo_root / directory / "exposes.yaml").read_text("utf-8"))
        except (OSError, yaml.YAMLError):
            continue
        for entry in (doc or {}).get("exposes") or []:
            audience = entry.get("audience") if isinstance(entry, dict) else None
            if _is_audience(audience):
                found.setdefault(audience, module)
    from . import catalog  # it imports the render path

    deployed = deployment.load(config_dir) or {}
    register = rs.reading_register(config_dir)
    modules = catalog.module_names(repo_root, deployed)
    active = {a.get("name") for a in deployment.active_addons(deployed) if a.get("path")}
    for row in sorted(register.installed.values(), key=lambda r: r.name):
        if row.kind == "audience" and row.owner in active:
            found.setdefault(row.name, row.owner)
    for addon in deployment.active_addons(deployed):
        name = addon.get("name")
        if not isinstance(name, str) or not addon.get("path"):
            continue
        manifest, _ = deployment.load_addon_manifest(
            deployment.resolve_addon_path(addon, repo_root)
        )
        exposes = manifest.get("exposes") if isinstance(manifest, dict) else None
        if not isinstance(exposes, list):
            continue
        for entry in exposes:
            audience = entry.get("audience") if isinstance(entry, dict) else None
            # An audience the register gives the core or another module never maps to
            # this add-on: no allow-list and no network join follow from it.
            if _is_audience(audience) and rs.audience_claim_refusal(
                register, name, audience, modules - {name}
            ) is None:
                found.setdefault(audience, name)
    return dict(sorted(found.items()))


def released(
    plan: rs.Plan, pairings: list[rs.Pairing] | tuple[rs.Pairing, ...], audience: str
) -> dict[str, list[str]]:
    """The clients released for `audience` with their effects: the confirmed pairings
    with it that the plan assigns. An audience the naming register does not list yet
    (`papaia-manager-api` before the kit release with Fidonis/papaia-kit#120) has no
    exchange scope, so no pairing with it is assigned and nobody is released."""
    try:
        scope = rs.exchange_scope(audience)
    except kit_names.UnknownAudience:
        # The audience of an installed add-on (ADR 0049): the plan holds its scope.
        scope = next((s for s, a in plan.exchange_scopes.items() if a == audience), None)
        if scope is None:
            return {}
    clients: dict[str, list[str]] = {}
    for pairing in pairings:
        if pairing.audience != audience or not pairing.confirmed:
            continue
        spec = plan.clients.get(pairing.client)
        if spec is None or scope not in spec.optional_scopes:
            continue
        clients[pairing.client] = [
            me_area.EFFECT_NAMES[e] for e in rs.EFFECTS if e in pairing.effects
        ]
    # The service accounts the operator granted the audience (ADR 0060): the plan lists only
    # the grants it assigns, so an account is on the list exactly while it holds the scope.
    for account, effects in plan.service_grants.get(audience, {}).items():
        spec = plan.clients.get(account)
        if spec is not None and scope in spec.optional_scopes:
            clients.setdefault(
                account, [me_area.EFFECT_NAMES[e] for e in rs.EFFECTS if e in effects]
            )
    return dict(sorted(clients.items()))


def _reader(plan: rs.Plan, audience: str) -> str | None:
    """The declared account that reads `audience` without a pairing
    (`realm_sync.READ_ONLY_ACCOUNTS`), if the plan assigns it the audience. It is listed
    with the effect read and no other; the catalog's `azp` (lib/catalog.py) names the
    clients of pairings only."""
    account = rs.READ_ONLY_ACCOUNTS.get(audience)
    spec = plan.clients.get(account) if account else None
    if spec is None or not spec.service_account:
        return None
    return account if rs.exchange_scope(audience) in spec.optional_scopes else None


def allowlist(audience: str, clients: dict[str, list[str]] | None = None) -> dict:
    """The list of `audience` in the kit's format (empty: no client released)."""
    return {"version": ALLOWLIST_VERSION, "audiences": {audience: dict(clients or {})}}


def _change(audience: str, count: int | None, why: str) -> rs.Change:
    if count is None:
        return rs.Change(
            "file", ref(audience), f"add-on azp allow-list removed ({why})",
            "addon_azp_allowlist.delete", effect="delete",
        )
    return rs.Change(
        "file", ref(audience), f"add-on azp allow-list written ({count} client(s), {why})",
        "addon_azp_allowlist.write",
    )


def _report(change: rs.Change, apply: bool) -> None:
    print(f"{'  ' if apply else 'fail: '}{change.kind} {change.name}: {change.action}",
          flush=True)


def _stale(root_fd: int | None, keep: set[str]) -> list[str]:
    """The folders of audiences no active add-on declares any longer."""
    if root_fd is None:
        return []
    found = []
    for name in sorted(os.listdir(root_fd)):
        if name in keep or not _is_audience(name):
            continue
        try:
            st = os.stat(name, dir_fd=root_fd, follow_symlinks=False)
        except FileNotFoundError:
            continue
        if stat.S_ISDIR(st.st_mode):
            found.append(name)
    return found


def _remove(config_dir: Path, audience: str, *, apply: bool, audit) -> list[rs.Change]:
    """Remove the list of `audience` (one audit row) and its folder once it is empty."""
    dfd = me_area._folder(_dir(config_dir, audience), create=False)
    if dfd is None:
        return []
    changes = []
    try:
        if me_area._read(dfd, ALLOWLIST_FILE) is not None:
            change = _change(audience, None, STALE)
            _report(change, apply)
            changes.append(change)
            if apply:
                me_area._apply(dfd, ALLOWLIST_FILE, None, change, audit)
    finally:
        os.close(dfd)
    if apply:
        try:
            os.rmdir(_dir(config_dir, audience))
        except OSError:
            pass  # something else lies in it: the folder stays, the list is gone
    return changes


def _gone(root_fd: int | None, declared: dict[str, str]) -> list[str]:
    """The audiences whose list is to go: stale folders under the root, and the own
    folders (OWN_FOLDERS) of audiences no active module declares any longer."""
    stale = _stale(root_fd, set(declared))
    return stale + [a for a in OWN_FOLDERS if a not in declared and a not in stale]


def render(config_dir: Path, repo_root: Path) -> bool:
    """Before `up`: the folder and, while there is none, an empty list for every audience
    of an active add-on; no list for an audience no active add-on declares. True when a
    list was written or removed."""
    declared = audiences(config_dir, repo_root)
    root_fd = me_area._folder(
        config_dir / ALLOWLIST_ROOT, create=any(a not in OWN_FOLDERS for a in declared)
    )
    if root_fd is None and not declared and not any(
        _dir(config_dir, a).exists() for a in OWN_FOLDERS
    ):
        return False
    changed = False
    try:
        with rs.AuditLog(
            rs.audit_path(config_dir), rs.new_correlation_id(), writer=WRITER
        ) as audit:
            for audience in declared:
                dfd = me_area._folder(_dir(config_dir, audience), create=True)
                assert dfd is not None  # created above
                try:
                    if me_area._read(dfd, ALLOWLIST_FILE) is not None:
                        continue  # the realm sync keeps it
                    me_area._apply(
                        dfd, ALLOWLIST_FILE, me_area._json(allowlist(audience)),
                        _change(audience, 0, "prepared"), audit,
                    )
                    changed = True
                finally:
                    os.close(dfd)
            for audience in _gone(root_fd, declared):
                if _remove(config_dir, audience, apply=True, audit=audit):
                    changed = True
    finally:
        if root_fd is not None:
            os.close(root_fd)
    return changed


def sync_allowlists(
    plan: rs.Plan,
    pairings: list[rs.Pairing],
    config_dir: Path,
    repo_root: Path,
    *,
    apply: bool,
    audit=None,
) -> list[rs.Change]:
    """Compare every list with the plan; with `apply`, rewrite it, and remove the lists of
    audiences no active add-on declares. Returns the deviations."""
    declared = audiences(config_dir, repo_root)
    root_fd = me_area._folder(
        config_dir / ALLOWLIST_ROOT,
        create=apply and any(a not in OWN_FOLDERS for a in declared),
    )
    changes: list[rs.Change] = []
    try:
        for audience in declared:
            clients = released(plan, pairings, audience)
            reader = _reader(plan, audience)
            if reader is not None:
                clients = dict(sorted({**clients, reader: ["read"]}.items()))
            target = me_area._json(allowlist(audience, clients))
            dfd = me_area._folder(_dir(config_dir, audience), create=apply)
            try:
                if me_area._read(dfd, ALLOWLIST_FILE) == target:
                    continue
                change = _change(audience, len(clients), "realm sync")
                _report(change, apply)
                changes.append(change)
                if apply:
                    assert dfd is not None  # created above
                    me_area._apply(dfd, ALLOWLIST_FILE, target, change, audit)
            finally:
                if dfd is not None:
                    os.close(dfd)
        for audience in _gone(root_fd, declared):
            changes += _remove(config_dir, audience, apply=apply, audit=audit)
    finally:
        if root_fd is not None:
            os.close(root_fd)
    return changes
