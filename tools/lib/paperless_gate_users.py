"""The name list of the Paperless gate with an external identity provider.

With the bundled Keycloak the realm sync writes `$PAPAIA_CONFIG_DIR/security/paperless-gate/
users.json` from the realm (realm_sync.sync_paperless_users). With an external provider
(`AUTH_PROVIDER=external_oidc`) the core cannot read the provider's accounts, so the
operator keeps the names in `$PAPAIA_CONFIG_DIR/security/paperless-gate-users.yaml`
(Fidonis/papaia#615):

    format: papaia.paperless-gate-users/1
    users:
      - anna
      - bert

A name is the user name the provider's tokens carry and the Paperless MCP server passes to
Paperless. The file grants access to the archive: it and its directory must belong to the
owner of the configuration directory (or root) and must not be writable by group or
others; a symbolic link is refused (as `security/pairings.yaml`).

The realm sync's external path (`setup`, `start`, the add-on commands and
`papaia-ctl realm sync`) writes users.json from it while an active module serves
`mcp-paperless` and removes users.json when none does; `--check` reports a list that does
not match. Cores before this one never wrote users.json with an external provider, so an
operator may have kept it by hand: while the operator file does not exist, the names of
such a list are taken over into it once, so none is lost.
"""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path

import yaml

from . import common
from . import realm_sync as rs

OPERATOR_REF = "security/paperless-gate-users.yaml"
FORMAT = "papaia.paperless-gate-users/1"
MAX_USERS = 5000
_MAX_BYTES = 512 * 1024
_HEADER = (
    "# The names the Paperless gate admits with an external identity provider: the user\n"
    "# names its tokens carry. papaia-ctl writes security/paperless-gate/users.json from\n"
    "# this list on setup, start and 'papaia-ctl realm sync'.\n"
)


def operator_path(config_dir: Path) -> Path:
    return Path(config_dir) / OPERATOR_REF


def parse(doc: object, label: str) -> list[str]:
    """The names of an operator list, sorted and without repeats; RealmSyncError for
    anything else (an unknown key, a name that cannot be compared with a header value
    safely, more than MAX_USERS names)."""
    if not isinstance(doc, dict) or doc.get("format") != FORMAT:
        raise rs.RealmSyncError(f"{label}: format must be {FORMAT}")
    unknown = sorted(str(k) for k in set(doc) - {"format", "users"})
    if unknown:
        raise rs.RealmSyncError(f"{label}: unknown key {', '.join(unknown)}")
    users = doc.get("users")
    if users is None:
        users = []
    if not isinstance(users, list) or len(users) > MAX_USERS:
        raise rs.RealmSyncError(f"{label}: users must be a list of at most {MAX_USERS} names")
    for number, user in enumerate(users, start=1):
        if not isinstance(user, str) or not rs._HEADER_NAME_RE.match(user):
            raise rs.RealmSyncError(
                f"{label}: users[{number}] is not a user name that can be compared with a "
                "header value safely (letters, digits and . _ @ + -, at most 255)"
            )
    return sorted(set(users))


def load(config_dir: Path) -> list[str] | None:
    """The operator's names; None when there is no file. The file and its directory
    must be trusted like `pairings.yaml` (realm_sync._trusted)."""
    path = operator_path(config_dir)
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise rs.RealmSyncError(f"{path} cannot be opened safely: {exc.strerror}") from None
    with os.fdopen(fd, "rb") as fh:
        st = os.fstat(fh.fileno())
        if not stat.S_ISREG(st.st_mode):
            raise rs.RealmSyncError(f"{path} is not a regular file")
        grants = "access to the Paperless archive"
        rs._trusted(st, path, grants)
        rs._trusted(os.stat(path.parent), path.parent, grants)
        if st.st_size > _MAX_BYTES:
            raise rs.RealmSyncError(f"{path} is larger than {_MAX_BYTES} bytes")
        raw = fh.read(_MAX_BYTES + 1)
    try:
        doc = yaml.safe_load(raw.decode("utf-8"))
    except (yaml.YAMLError, UnicodeDecodeError) as exc:
        raise rs.RealmSyncError(f"{path} is not valid YAML: {exc}") from None
    return parse(doc, str(path))


def kept_by_hand(config_dir: Path) -> list[str] | None:
    """The names of an existing users.json (a list kept by hand before the operator
    file existed); None when there is none. RealmSyncError for one the core cannot read
    completely: taking over only a part of it would drop names."""
    dfd = rs._gate_directory(config_dir, create=False)
    try:
        raw = rs._read_list(dfd, rs.paperless_users_path(config_dir).name)
    finally:
        if dfd is not None:
            os.close(dfd)
    if raw is None:
        return None
    refusal = (
        f"{rs.PAPERLESS_USERS_REF} is not a name list the core can take over; put its "
        f"names into {OPERATOR_REF} (format {FORMAT}) and run 'papaia-ctl realm sync'"
    )
    try:
        doc = json.loads(raw)
    except ValueError:
        raise rs.RealmSyncError(refusal) from None
    if (
        not isinstance(doc, dict)
        or doc.get("format") != rs.PAPERLESS_USERS_FORMAT
        or not isinstance(doc.get("users"), list)
    ):
        raise rs.RealmSyncError(refusal)
    try:
        return parse({"format": FORMAT, "users": doc["users"]}, rs.PAPERLESS_USERS_REF)
    except rs.RealmSyncError as exc:
        raise rs.RealmSyncError(f"{exc}; {refusal}") from None


def names(config_dir: Path) -> tuple[list[str] | None, bool]:
    """(the names the gate admits, whether they are taken over from a users.json kept by
    hand because there is no operator file yet). (None, False): neither exists. Reads
    only; RealmSyncError for an operator file or a kept list that cannot be used."""
    loaded = load(config_dir)
    if loaded is not None:
        return loaded, False
    kept = kept_by_hand(config_dir)
    return kept, kept is not None


def text(users: list[str]) -> str:
    body = "".join(f"  - {u}\n" for u in users) if users else ""
    return f"{_HEADER}format: {FORMAT}\nusers:{' []' if not users else ''}\n{body}"


def sync(
    config_dir: Path, *, serves: bool, apply: bool, audit: rs.AuditLog | None = None
) -> list[rs.Change]:
    """Bring users.json in line with the operator's names (`serves`: an active module
    serves mcp-paperless; otherwise the list goes). Without an operator file the names of
    a list kept by hand are taken over into one first, also when the list goes, so they
    are there when the add-on comes back. One audit row per write, never with a name.
    Returns the deviations found (= the changes made when applying)."""
    users, taken_over = names(config_dir)
    changes: list[rs.Change] = []
    if taken_over or (serves and users is None):
        users = users or []
        source = f"{len(users)} name(s) taken over from users.json" if taken_over else "empty"
        change = rs.Change(
            "file",
            OPERATOR_REF,
            f"operator list of the Paperless gate created ({source})",
            "paperless_gate_users.create",
        )
        print(f"{'  ' if apply else 'fail: '}{change.kind} {change.name}: {change.action}",
              flush=True)  # fmt: skip
        changes.append(change)
        if apply:
            try:
                # Like the gate's own directory: nobody but the owner may change it.
                operator_path(config_dir).parent.mkdir(mode=0o700, exist_ok=True)
                common.atomic_write_private(operator_path(config_dir), text(users))
            except OSError:
                if audit:
                    audit.write(change, "error", "io", host=True)
                raise
            if audit:
                audit.write(change, "allowed", host=True)
    changes += rs.write_paperless_users(
        users if serves else None, config_dir, apply=apply, audit=audit
    )
    if serves and not users:
        print(
            f"  note: the Paperless gate admits no name; add the user names to {OPERATOR_REF}"
            " and run 'papaia-ctl realm sync'",
            flush=True,
        )
    return changes


def health(config_dir: Path, repo_root: Path, root: dict[str, str]) -> tuple[str, str, dict]:
    """`doctor paperless_gate`: (level pass/warn/fail/skip, message, details). The list
    exists and is in the gate's format while an active add-on serves mcp-paperless; with
    an external identity provider it also matches the operator's names. With the bundled
    Keycloak whether it matches the realm is part of `doctor realm` (`realm sync --check`)."""
    external = root.get("AUTH_PROVIDER", "internal_keycloak") != "internal_keycloak"
    try:
        modules = rs.load_modules(config_dir, repo_root, root)
    except rs.RealmSyncError as exc:
        return "warn", f"the add-ons could not be read: {exc}", {}
    serving = sorted(
        m.name
        for m in modules
        if isinstance(m.exposes, list)
        and any(isinstance(e, dict) and e.get("audience") == rs.PAPERLESS_AUDIENCE
                for e in m.exposes)  # fmt: skip
    )
    if not serving:
        return "skip", f"no active add-on serves {rs.PAPERLESS_AUDIENCE}", {}
    details: dict = {"modules": serving, "identity_provider": "external" if external else "bundled"}
    ref = rs.PAPERLESS_USERS_REF
    try:
        dfd = rs._gate_directory(config_dir, create=False)
        try:
            raw = rs._read_list(dfd, rs.paperless_users_path(config_dir).name)
        finally:
            if dfd is not None:
                os.close(dfd)
    except rs.RealmSyncError as exc:
        return "fail", str(exc), details
    if raw is None:
        return "fail", (
            f"{ref} is missing: the gate of {', '.join(serving)} does not start "
            "('papaia-ctl realm sync' writes it)"
        ), details
    try:
        doc = json.loads(raw)
        if not isinstance(doc, dict) or doc.get("format") != rs.PAPERLESS_USERS_FORMAT:
            raise ValueError
        users = parse({"format": FORMAT, "users": doc.get("users")}, ref)
    except (ValueError, rs.RealmSyncError):
        return "fail", (
            f"{ref} is not a name list in the format {rs.PAPERLESS_USERS_FORMAT} "
            "('papaia-ctl realm sync' rewrites it)"
        ), details
    details["names"] = len(users)
    if external:
        try:
            wanted, taken_over = names(config_dir)
        except rs.RealmSyncError as exc:
            return "fail", str(exc), details
        if taken_over or wanted is None:
            return "warn", (
                f"the names are not kept in {OPERATOR_REF} yet ('papaia-ctl realm sync' takes "
                f"the {len(users)} name(s) of {ref} over)"
            ), details
        if wanted != users:
            return "fail", (
                f"{ref} is stale: it does not match {OPERATOR_REF} ('papaia-ctl realm sync' "
                "rewrites it)"
            ), details
    if not users:
        why = (
            f"add the user names to {OPERATOR_REF}" if external
            else f"{', '.join(serving)} declares no role, or nobody holds one"
        )  # fmt: skip
        return "warn", f"the gate admits no name: {why}", details
    if external:
        return "pass", f"{len(users)} name(s), as kept in {OPERATOR_REF}", details
    return "pass", (
        f"{len(users)} name(s); whether they match the realm is part of 'doctor realm'"
    ), details
