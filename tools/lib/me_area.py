"""What the core writes for Mein Bereich (core profile `me`, ADR 0020) besides its compose file.

While the profile is on:

- `$PAPAIA_CONFIG_DIR/personal-settings/registry.yaml`, the module list of the area: the
  `personal_settings:` section of every active add-on and of every core profile that is on
  and ships one, as JSON (`{"registry": 1, "modules": [...]}`, sorted by module). A core
  profile (realm_sync.CORE_PROFILE_MODULES) ships it as `personal-settings.yaml` next to
  its `exposes.yaml`, a copy of the module's own file; today the workplace does. The core
  checks only what makes an entry the module's own: a mapping with a positive integer
  `api` whose `module` is the add-on's name or the core module's, and for a core profile
  that `exposes` names an entry of kind `me` in the `exposes.yaml` beside it. Everything
  else is checked again by `me-web` before it builds a form, against the kit's schema of
  the contract (the area keeps no copy, nor does the core). An entry that fails here is
  left out and named in a warning; an inactive add-on and a profile that is off have no
  entry. `me-web` reads the list again when it changes, without a restart.
- `personal-settings/module-ca/<module>.pem`: for a module whose personal area is served
  over `https`, the public CA certificate the platform PKI issued the service behind it with
  (`pki/<module>/<service>/ca.crt`). The service is the `endpoint` of a declaration of
  contract 1, and the `address` of the `exposes` entry of kind `me` that a declaration of
  contract 2 names (ADR 0044); a contract-2 declaration's `endpoint` is not read. `me-web`
  trusts the file for that module alone. A file that
  holds anything but certificates is never copied. The render runs before the PKI issues
  the certificates of an add-on that starts for the first time, so `pki-issue` runs it
  again once it has issued (lib/cli_pki.py, Fidonis/papaia#746): the copy follows every
  issue, renewal and new CA of `setup`, `start`, `addon start`, `addon upgrade`, `addon
  rollback` and `pki renew`. The same folder holds `<entry>.pem` for a catalog entry of a
  core profile that Me calls over https under every security profile (`CORE_ENTRY_CAS`,
  today `qdrant.collections` behind the TLS bridge `qdrant-mcp-tls` of the profile `rag`):
  the `ca.crt` of that service, while its profile is on.
  `me-web` reads a module's CA once, when it first calls the module, and keeps it while
  it runs. So these commands restart a running `me-web` on one host when `module-ca/`
  changed after it started (`reload_due`, `_me_web_reload_module_ca` in
  lib/sh/lifecycle.sh): never fatal, and a second run finds nothing to do.
  A core profile needs no such file: its module API is plain http on the stack network
  under `standard`, and https with a certificate of the platform CA under `kritis`, which
  `me-web` trusts then for every module (`ME_MODULE_CA_FILE`, lib/module_tls.py).
- `security/azp/azp-allowlist.json`, the `azp` allow-list of `prefs` (kit format
  `{"version": 1, "audiences": {"papaia-prefs": {"<azp>": [effects]}}}`): the clients of
  the confirmed pairings with `papaia-prefs` that the realm sync assigned, the platform
  pairing of the manager (effect read) and the service accounts that declare the audience
  (effect read, never more); nothing else. A write pairing is listed only once it counts as
  confirmed (a second person's approval, or a self-approval while approvals.four_eyes is
  off). The render prepares an empty list
  before the start (Compose must not create the folder as root); the realm sync writes the
  list after the realm is in line and removes it when the profile is off. With an external
  identity provider it writes the list from the confirmed pairings whose sides are both
  installed, without a realm to compare (realm_sync.sync_external_allowlist,
  Fidonis/papaia#448). `prefs` re-reads it when it is replaced and refuses every token
  while it is missing or unreadable.

Every file is written beside its target and renamed into place (a reader sees the old or
the new file, never a part), owned by the user running papaia-ctl, mode 0644 in 0755
folders: `me-web` and `prefs` read them under their own uid, and only they mount these
folders (read-only). None of them holds a secret. Every write and every removal is one
`papaia.audit/1` row without content.

The realm sync pairs `papaia-me` with `papaia-audit` itself (effect x, the person's own
read tickets at `GET /v1/me/reads` and own operations at `GET /v1/me/operations`) while
the profiles `me` and `audit` are both on, like the manager's pairing
(lib/audit_report_account.py): `pairings.yaml` cannot name the audit service. It also
pairs the manager (`papaia-manager`) with `papaia-prefs` (effect r) while `me` is on: the
manager reads the language and appearance of the signed-in account and shows them in its
pages. Writing them from its footer and account menu is a write pairing like that of
`papaia-me`: confirmed in `pairings.yaml` and approved (`pairing approve`; by a second
person while approvals.four_eyes is on), the effects joining the read.
"""

from __future__ import annotations

import contextlib
import json
import logging
import os
import re
import stat
from pathlib import Path

import yaml

from . import common, deployment, memory_profile
from . import realm_sync as rs

logger = logging.getLogger(__name__)

PROFILE = "me"
CLIENT = "papaia-me"
PREFS_AUDIENCE = "papaia-prefs"
WORK_CLIENT = "papaia-work"
AUDIT_AUDIENCE = "papaia-audit"
AUDIT_EFFECTS = ("x",)
# The manager reads the preferences of the signed-in account at `prefs` (platform pairing).
MANAGER_CLIENT = "papaia-manager"
PREFS_PLATFORM_EFFECTS = ("r",)
# A service account that declares the audience reads notification preferences, nothing else.
ACCOUNT_PREFS_EFFECTS = ("r",)
WRITER = "papaia-ctl/me-area"

REGISTRY_DIR = "personal-settings"
REGISTRY_FILE = "registry.yaml"
MODULE_CA_DIR = "module-ca"
REGISTRY_FORMAT = 1
# The `personal_settings:` section of a core profile, next to its exposes.yaml.
CORE_SETTINGS_FILE = "personal-settings.yaml"
ALLOWLIST_DIR = "security/azp"
ALLOWLIST_FILE = "azp-allowlist.json"
ALLOWLIST_REF = f"{ALLOWLIST_DIR}/{ALLOWLIST_FILE}"
ALLOWLIST_VERSION = 1
# The effect letters of a pairing as the kit's allow-list names them (security 1.4:
# r read, w write, d delete, x a call of the module interface, checked by the server).
EFFECT_NAMES = {"r": "read", "w": "write", "d": "delete", "x": "check"}

# Catalog entries of core profiles that Mein Bereich calls over https under every security
# profile: entry id -> (profile, service of the platform PKI). Me trusts `<entry>.pem` of
# `module-ca/` for that entry alone; under `standard` it trusts no platform CA otherwise.
# The search server's TLS bridge (docs/rag.md, ADR 0048 decision 14).
CORE_ENTRY_CAS: dict[str, tuple[str, str]] = {
    "qdrant.collections": ("rag", "qdrant-mcp-tls"),
}

MAX_REGISTRY_BYTES = 1 << 20
MAX_CA_BYTES = 64 * 1024
_MODULE_RE = re.compile(r"^[a-z][a-z0-9_-]{0,63}$")
_SERVICE_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
_PEM_BLOCK_RE = re.compile(
    r"-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\r\n]+?-----END CERTIFICATE-----\r?\n?"
)
# `State.StartedAt` of `docker inspect`: RFC 3339 with up to nine fractional digits.
_STARTED_RE = re.compile(
    r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?(Z|[+-]\d{2}:\d{2})$"
)


def enabled(root_env: dict[str, str]) -> bool:
    """The profile is on for the installation (cluster-wide, like the realm)."""
    return PROFILE in common.cluster_profiles(root_env)


# ─────────────────────────────────────────────────────────────────────────
# the exchange right with the audit service
# ─────────────────────────────────────────────────────────────────────────


def platform_pairings(tree: dict) -> list[rs.Pairing]:
    """`papaia-manager` -> `papaia-prefs` (effect r) while `me` is on, `papaia-me` ->
    `papaia-audit` (effect x) while `me` and `audit` are both on, and `papaia-me`, the manager
    and the workplace (while `work` is on) -> `papaia-memory` with the profile `memory`."""
    profiles = common.cluster_profiles(tree.get("", {}))
    if PROFILE not in profiles:
        return []
    pairings = [
        rs.Pairing(
            MANAGER_CLIENT,
            PREFS_AUDIENCE,
            PREFS_PLATFORM_EFFECTS,
            True,
            rs.PLATFORM_PERSON,
            rs.PLATFORM_PERSON,
        )
    ]
    if "audit" in profiles:
        pairings.append(
            rs.Pairing(
                CLIENT,
                AUDIT_AUDIENCE,
                AUDIT_EFFECTS,
                True,
                rs.PLATFORM_PERSON,
                rs.PLATFORM_PERSON,
            )
        )
    if memory_profile.PROFILE in profiles:
        # Effect x: papaia-memory judges every operation itself.
        clients = [CLIENT, MANAGER_CLIENT] + ([WORK_CLIENT] if "work" in profiles else [])
        pairings += [
            rs.Pairing(client, memory_profile.AUDIENCE, ("x",), True, rs.PLATFORM_PERSON,
                       rs.PLATFORM_PERSON)
            for client in clients
        ]
    return pairings


# ─────────────────────────────────────────────────────────────────────────
# files: one writer, rename into place
# ─────────────────────────────────────────────────────────────────────────


def _folder(path: Path, *, create: bool) -> int | None:
    """A descriptor of `path` (created 0755 with `create`), None when it does not exist.
    A symbolic link, or a folder someone else could change, is refused."""
    if create:
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            os.mkdir(path, 0o755)
        except FileExistsError:
            pass
    try:
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise rs.RealmSyncError(
            f"{path} cannot be opened safely (a symbolic link is refused): {exc.strerror}"
        ) from None
    try:
        st = os.fstat(fd)
        if st.st_uid not in (os.geteuid(), 0) or st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            raise rs.RealmSyncError(
                f"{path} must belong to the user running papaia-ctl and not be writable "
                "by group or others"
            )
        if create:
            os.fchmod(fd, 0o755)  # me-web and prefs read it under their own uid
    except BaseException:
        os.close(fd)
        raise
    return fd


def _read(dfd: int | None, name: str) -> bytes | None:
    """The current file; None when there is none, b"" when it is no regular file."""
    if dfd is None:
        return None
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=dfd)
    except FileNotFoundError:
        return None
    except OSError:
        return b""  # a symbolic link or worse: replaced, never followed
    with os.fdopen(fd, "rb") as fh:
        if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
            return b""
        return fh.read()


def _replace(dfd: int, name: str, content: bytes) -> None:
    tmp = f".{name}.{os.getpid()}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644, dir_fd=dfd)
    try:
        with os.fdopen(fd, "wb") as fh:
            os.fchmod(fh.fileno(), 0o644)
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, name, src_dir_fd=dfd, dst_dir_fd=dfd)
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp, dir_fd=dfd)
        raise
    os.fsync(dfd)


def _apply(dfd: int, name: str, content: bytes | None, change: rs.Change, audit) -> None:
    """Write (or with None remove) one file; one audit row whatever the outcome."""
    try:
        if content is None:
            os.unlink(name, dir_fd=dfd)
        else:
            _replace(dfd, name, content)
    except OSError:
        if audit is not None:
            audit.write(change, "error", "io", host=True)
        raise
    if audit is not None:
        audit.write(change, "allowed", host=True)


def _json(doc: object) -> bytes:
    return (json.dumps(doc, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


# ─────────────────────────────────────────────────────────────────────────
# the azp allow-list of prefs
# ─────────────────────────────────────────────────────────────────────────


def allowlist(plan: rs.Plan, pairings: list[rs.Pairing]) -> dict:
    """The allow-list of `prefs`: per client of a confirmed pairing with `papaia-prefs`
    that the plan assigns (both sides installed), its effects, the union of every
    pairing of the client (the manager has a platform pairing for the read and, once a
    second person approved it, a write pairing). `pairings` holds the pairings of
    `pairings.yaml` and the platform pairings. A service account that declares the
    audience, while it is installed, is released with the effect read and no other: it
    never writes preferences, whatever it declares."""
    scope = rs.exchange_scope(PREFS_AUDIENCE)
    letters: dict[str, set[str]] = {}
    for pairing in pairings:
        if pairing.audience != PREFS_AUDIENCE or not pairing.confirmed:
            continue
        spec = plan.clients.get(pairing.client)
        assigned = (
            scope in spec.optional_scopes
            if spec is not None
            else scope in plan.template_scopes.get(pairing.client, ())
        )
        if assigned:
            letters.setdefault(pairing.client, set()).update(pairing.effects)
    for client_id, spec in plan.clients.items():
        if spec.service_account and scope in spec.optional_scopes:
            letters.setdefault(client_id, set()).update(ACCOUNT_PREFS_EFFECTS)
    released = {
        client: [EFFECT_NAMES[e] for e in rs.EFFECTS if e in effects]
        for client, effects in letters.items()
    }
    return {
        "version": ALLOWLIST_VERSION,
        "audiences": {PREFS_AUDIENCE: dict(sorted(released.items()))},
    }


def _empty_allowlist() -> dict:
    return {"version": ALLOWLIST_VERSION, "audiences": {PREFS_AUDIENCE: {}}}


def ensure_allowlist(config_dir: Path, audit=None) -> bool:
    """The folder `prefs` mounts and, when there is none yet, an empty list (prefs then
    releases nobody until the realm sync writes the confirmed pairings). True if written."""
    dfd = _folder(config_dir / ALLOWLIST_DIR, create=True)
    assert dfd is not None
    try:
        if _read(dfd, ALLOWLIST_FILE) is not None:
            return False
        change = rs.Change(
            "file", ALLOWLIST_REF, "prefs azp allow-list prepared (empty)",
            "prefs_azp_allowlist.write",
        )
        _apply(dfd, ALLOWLIST_FILE, _json(_empty_allowlist()), change, audit)
        return True
    finally:
        os.close(dfd)


def sync_allowlist(
    plan: rs.Plan,
    pairings: list[rs.Pairing],
    config_dir: Path,
    *,
    enabled: bool,
    apply: bool,
    audit=None,
) -> list[rs.Change]:
    """Compare the allow-list with the plan; with `apply`, rewrite it (or remove it when
    the profile is off). Returns the deviation, if any."""
    target = _json(allowlist(plan, pairings)) if enabled else None
    dfd = _folder(config_dir / ALLOWLIST_DIR, create=apply and target is not None)
    try:
        current = _read(dfd, ALLOWLIST_FILE)
        if current == target:
            return []
        if target is None:
            change = rs.Change(
                "file", ALLOWLIST_REF, "prefs azp allow-list removed (profile me is off)",
                "prefs_azp_allowlist.delete", effect="delete",
            )
        else:
            count = len(allowlist(plan, pairings)["audiences"][PREFS_AUDIENCE])
            change = rs.Change(
                "file", ALLOWLIST_REF, f"prefs azp allow-list written ({count} client(s))",
                "prefs_azp_allowlist.write",
            )
        print(f"{'  ' if apply else 'fail: '}{change.kind} {change.name}: {change.action}",
              flush=True)
        if not apply:
            return [change]
        assert dfd is not None  # created above, or the list to remove exists
        _apply(dfd, ALLOWLIST_FILE, target, change, audit)
        return [change]
    finally:
        if dfd is not None:
            os.close(dfd)


# ─────────────────────────────────────────────────────────────────────────
# the module list of the area
# ─────────────────────────────────────────────────────────────────────────


def _declaration(
    name: str, section: object, owner: str = "the add-on"
) -> tuple[dict | None, str | None]:
    """The section as the own entry of the module `name`, or (None, reason)."""
    if not isinstance(section, dict):
        return None, "personal_settings must be a mapping"
    api = section.get("api")
    if type(api) is not int or api < 1:
        return None, "api must be a positive integer"
    if section.get("module") != name:
        return None, f"module must be {owner}'s own name {name!r}"
    try:
        json.dumps(section, allow_nan=False)
    except (TypeError, ValueError):
        return None, "not representable as JSON"
    return section, None


def _yaml_mapping(path: Path) -> dict:
    """The mapping in `path`. ValueError when it cannot be read as one."""
    try:
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
        raise ValueError(f"{path.name} cannot be read: {exc}") from None
    if not isinstance(doc, dict):
        raise ValueError(f"{path.name} must hold a mapping")
    return doc


def _core_declaration(module: str, folder: Path) -> dict:
    """The entry of a core profile whose files are in `folder`. Address and audience come
    from the platform catalog, so the `exposes` entry it names has to be the profile's
    own, of kind `me`. ValueError with the reason when it cannot be listed."""
    section, reason = _declaration(
        module,
        _yaml_mapping(folder / CORE_SETTINGS_FILE).get("personal_settings"),
        "the core module",
    )
    if section is None:
        raise ValueError(reason)
    entries = _yaml_mapping(folder / "exposes.yaml").get("exposes")
    named = section.get("exposes")
    if not any(
        isinstance(e, dict) and e.get("kind") == "me" and e.get("id") == named
        for e in (entries if isinstance(entries, list) else [])
    ):
        raise ValueError(f"exposes must name an entry of kind me in exposes.yaml, not {named!r}")
    return section


def _core_declarations(config_dir: Path, repo_root: Path) -> list[dict]:
    """The entries of the core profiles that are on and ship CORE_SETTINGS_FILE."""
    active = common.cluster_profiles(common.parse_env_file(config_dir / ".env"))
    found = []
    for profile, (module, directory) in rs.CORE_PROFILE_MODULES.items():
        folder = repo_root / directory
        if profile not in active or not (folder / CORE_SETTINGS_FILE).is_file():
            continue
        try:
            found.append(_core_declaration(module, folder))
        except ValueError as exc:
            logger.warning("personal settings of %s left out: %s", module, exc)
    return found


def _me_entry(section: dict, manifest: dict) -> dict | None:
    """The `exposes` entry of kind `me` that a contract-2 declaration names (`exposes:` of
    the declaration is its id); None when the add-on has no such entry. An entry of another
    kind is never taken for it."""
    named = section.get("exposes")
    entries = manifest.get("exposes")
    for entry in entries if isinstance(entries, list) else ():
        if isinstance(entry, dict) and entry.get("kind") == "me" and entry.get("id") == named:
            return entry
    return None


def _https_service(section: dict, manifest: dict | None = None) -> str | None:
    """The service behind the personal area of an add-on that is served over https.

    Contract 1: the `endpoint` of the declaration. Contract 2: the `address` of the
    `exposes` entry of kind `me` it names, from nowhere else (ADR 0044): an `endpoint` in a
    contract-2 declaration is ignored, as the contract ignores it. The scheme must be
    `https`; an address without one is plain http."""
    if section.get("api") == 2:
        entry = _me_entry(section, manifest or {})
        where = entry.get("address") if entry is not None else None
    else:
        where = section.get("endpoint")
    if not isinstance(where, dict) or where.get("scheme") != "https":
        return None
    service = where.get("service")
    return service if isinstance(service, str) and _SERVICE_RE.match(service) else None


def _pki_names(manifest: dict) -> set[str]:
    """The services the add-on's `pki:` block asks the platform PKI certificates for."""
    block = manifest.get("pki")
    services = block.get("services") if isinstance(block, dict) else None
    if not isinstance(services, list):
        return set()
    return {s["name"] for s in services if isinstance(s, dict) and isinstance(s.get("name"), str)}


def _module_ca(config_dir: Path, module: str, service: str) -> bytes | None:
    """The public CA certificate the platform PKI issued `service` of `module` with;
    None when there is none or the file holds anything but certificates."""
    return _certificates(config_dir / "pki" / module / service / "ca.crt", module)


def module_ca(config_dir: Path, module: str) -> str | None:
    """What `module-ca/<module>.pem` holds, the CA `me-web` trusts for that module alone:
    a copy the render made, or the module's own CA when its add-on writes the file itself
    (papaia-flow 0.1.0). None when there is none or it holds anything but certificates."""
    if not _MODULE_RE.match(module):
        return None
    found = _certificates(config_dir / REGISTRY_DIR / MODULE_CA_DIR / f"{module}.pem", module)
    return found.decode("ascii") if found is not None else None


def _certificates(path: Path, module: str) -> bytes | None:
    """The PEM certificates in `path`; None for a link, anything but a regular file, a
    file that is too large or one that holds more than certificates."""
    try:
        # Not blocking: an add-on can write into `module-ca/`, and a pipe would never open.
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return None
    with os.fdopen(fd, "rb") as fh:
        if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
            return None
        raw = fh.read(MAX_CA_BYTES + 1)
    if len(raw) > MAX_CA_BYTES:
        logger.warning("module CA of %s: %s is too large; not trusted", module, path)
        return None
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError:
        return None
    blocks = _PEM_BLOCK_RE.findall(text)
    if not blocks or _PEM_BLOCK_RE.sub("", text).strip():
        logger.warning("module CA of %s: %s holds more than certificates; not trusted",
                       module, path)
        return None
    return "".join(b if b.endswith("\n") else b + "\n" for b in blocks).encode("ascii")


def registry(config_dir: Path, repo_root: Path) -> tuple[dict, dict[str, bytes]]:
    """The module list and the CA files of `module-ca/` (file name -> content)."""
    # First: `me-web` takes the first of two entries of one module name.
    modules = _core_declarations(config_dir, repo_root)
    cas: dict[str, bytes] = {}
    from . import provenance  # it imports the realm sync

    env = provenance.root_env(config_dir)
    for addon in deployment.active_addons(deployment.load(config_dir) or {}):
        name = addon.get("name")
        if not isinstance(name, str) or not _MODULE_RE.match(name):
            continue
        addon_path = deployment.resolve_addon_path(addon, repo_root)
        found = provenance.verdict(name, addon_path, repo_root, config_dir, env)
        if found.refused:
            logger.warning(
                "personal settings of %s left out: %s; see 'papaia-ctl doctor addon_files'",
                name, found.reason,
            )
            continue
        manifest, reason = deployment.load_addon_manifest(addon_path)
        if manifest is None:
            logger.warning("personal settings of %s left out: %s", name, reason)
            continue
        if manifest.get("personal_settings") is None:
            continue
        section, reason = _declaration(name, manifest["personal_settings"])
        if section is None:
            logger.warning("personal settings of %s left out: %s", name, reason)
            continue
        modules.append(section)
        service = _https_service(section, manifest)
        ca = _module_ca(config_dir, name, service) if service else None
        if ca is not None:
            cas[f"{name}.pem"] = ca
        elif service and service not in _pki_names(manifest):
            # Not for a certificate that is only not issued yet (the first render of an
            # add-on runs before the PKI does): Me would refuse a module nothing certifies.
            logger.warning(
                "personal settings of %s: its personal area is served over https by %s, "
                "but the add-on's pki: block asks for no certificate of that service; "
                "Mein Bereich has no CA to trust for it",
                name, service,
            )
    profiles = common.cluster_profiles(common.parse_env_file(config_dir / ".env"))
    for entry, (profile, service) in sorted(CORE_ENTRY_CAS.items()):
        ca = _module_ca(config_dir, "core", service) if profile in profiles else None
        if ca is not None:
            cas[f"{entry}.pem"] = ca
    modules.sort(key=lambda m: m["module"])
    return {"registry": REGISTRY_FORMAT, "modules": modules}, cas


def render(config_dir: Path, repo_root: Path) -> bool:
    """With the profile on: write the module list, `module-ca/` and, if missing, the
    empty allow-list of `prefs`. Returns True when a file was written or removed. Without
    the profile nothing is written."""
    if not enabled(common.parse_env_file(config_dir / ".env")):
        return False
    doc, cas = registry(config_dir, repo_root)
    data = _json(doc)
    if len(data) > MAX_REGISTRY_BYTES:
        raise rs.RealmSyncError(
            f"{REGISTRY_DIR}/{REGISTRY_FILE} would be larger than {MAX_REGISTRY_BYTES} bytes"
        )
    root = config_dir / REGISTRY_DIR
    written = False
    with rs.AuditLog(rs.audit_path(config_dir), rs.new_correlation_id(), writer=WRITER) as audit:
        rfd = _folder(root, create=True)
        assert rfd is not None
        try:
            if _read(rfd, REGISTRY_FILE) != data:
                change = rs.Change(
                    "file", f"{REGISTRY_DIR}/{REGISTRY_FILE}",
                    f"module list of Mein Bereich written ({len(doc['modules'])} module(s))",
                    "registry.write",
                )
                _apply(rfd, REGISTRY_FILE, data, change, audit)
                written = True
        finally:
            os.close(rfd)
        cfd = _folder(root / MODULE_CA_DIR, create=True)
        assert cfd is not None
        try:
            present = {n for n in os.listdir(cfd) if n.endswith(".pem")}
            for name in sorted(present | set(cas)):
                content = cas.get(name)
                if _read(cfd, name) == content:
                    continue
                ref = f"{REGISTRY_DIR}/{MODULE_CA_DIR}/{name}"
                if content is None:
                    change = rs.Change("file", ref, "module CA removed", "module_ca.delete",
                                       effect="delete")
                else:
                    change = rs.Change("file", ref, "module CA written", "module_ca.write")
                _apply(cfd, name, content, change, audit)
                written = True
        finally:
            os.close(cfd)
        written = ensure_allowlist(config_dir, audit) or written
    return written


# ─────────────────────────────────────────────────────────────────────────
# whether a running me-web has to read the module CAs again
# ─────────────────────────────────────────────────────────────────────────


def module_ca_changed_ns(config_dir: Path) -> int | None:
    """When `module-ca/` last changed, in nanoseconds since the epoch: the newest
    modification time of the folder (a file written into place or removed) and of its
    files. None without the folder."""
    folder = config_dir / REGISTRY_DIR / MODULE_CA_DIR
    try:
        newest = os.lstat(folder).st_mtime_ns
        with os.scandir(folder) as entries:
            for entry in entries:
                if entry.name.endswith(".pem"):
                    newest = max(newest, entry.stat(follow_symlinks=False).st_mtime_ns)
    except FileNotFoundError:
        return None
    return newest


def started_ns(value: str) -> int | None:
    """`State.StartedAt` of a container in nanoseconds since the epoch; None when it is
    not of that form."""
    from datetime import datetime

    match = _STARTED_RE.match(value.strip())
    if match is None:
        return None
    stamp, fraction, zone = match.groups()
    try:
        whole = datetime.fromisoformat(stamp + ("+00:00" if zone == "Z" else zone))
    except ValueError:
        return None
    return int(whole.timestamp()) * 1_000_000_000 + int((fraction or "0").ljust(9, "0"))


def reload_due(config_dir: Path, started_at: str) -> bool | None:
    """Whether a `me-web` that started at `started_at` (`State.StartedAt`) has to start
    again to trust the module CAs as they are now: `module-ca/` changed after it started.
    None when the time cannot be read."""
    started = started_ns(started_at)
    if started is None:
        return None
    changed = module_ca_changed_ns(config_dir)
    return changed is not None and changed > started
