"""`papaia-ctl breakglass create|rotate|status`: the emergency account of the `papaia`
realm (security 1.15, OPS-20).

`create` adds the local account `breakglass` once:

- sealed: a password of 32 random characters, shown once on the terminal (`/dev/tty`)
  and nowhere else (no output stream, no log, no audit row, no file; the test path below
  is the one exception), and the required
  action `CONFIGURE_TOTP`, so the first sign-in sets up the second factor and every later
  one asks for it;
- rights to administer Keycloak (`realm-management` `realm-admin`) and the platform
  (`papaia-admin`), no role of a target system: no data rights. A realm administrator can
  give any account any role, so data rights are detected (permission report, which marks
  the account), not prevented;
- the operator address as its e-mail (`--address`).

The account is known by its id, which papaia-ctl records with the time of the last
rotation in `security/breakglass/account.json` of the configuration directory (0600),
never by a user attribute: Keycloak 26 drops attributes its user profile does not
declare, and anyone with `realm-admin` could set one. An account named `breakglass` whose
id is not the recorded one is refused by every command and never changed. A `create` that
fails after Keycloak added the account removes it again (nobody has seen its password).

The account is local, so it works while an upstream identity provider is down. Its id is
written next to the key of `svc-papaia-lifecycle`; papaia-lifecycle then turns every
sign-in of the account (Keycloak user event `LOGIN`) into the audit row
`breakglass_login` and an alert in its log. Without the `lifecycle` profile no sign-in is
seen: every command then warns, and `status` reports `monitored: false`. `status` shows
the last sign-in and flags `rotation_due` from a sign-in until the next `rotate`, which
sets a new password, shows it once and records the rotation. `create` and `rotate` are
each one `papaia.audit/1` row `breakglass_change`, without the password.

An unattended test of a release candidate has no terminal. On a pre-release core only,
`create` and `rotate` therefore take `--test-password-file=FILE`, which hands the new
password to a file as well (the test path, held to the gate of the test trust anchor, ADR
0030):

- **Pre-release cores only.** The core `VERSION` must carry a SemVer pre-release part. It is
  read first; on a release version, or on any doubt about it, the option is refused before
  Keycloak is called or anything is written.
- **Never implicit.** Only the command line sets it: no environment variable, configuration
  file or stored state is read for it.
- **Only that file.** FILE must not exist and must not be a symbolic link; it is created
  exclusively with mode 0600 and holds the password and one line feed. A command that fails
  removes it again. The account, its rights, `CONFIGURE_TOTP`, the record and the row
  `breakglass_change` are the same as without the option; a terminal that is attached still
  shows the password as above, but none is required.
- **Visible.** A banner on standard error opens and closes the command, and one
  row (event `test_password_file_used`: command, operator, correlation id,
  core version; never the password or the path) goes to the host's audit journal before
  Keycloak is called, under the correlation id of the `breakglass_change` row.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import re
import secrets
import stat
import string
import sys
import time
import urllib.parse
from pathlib import Path
from typing import TextIO

from . import images, keycloak_admin_path, prerelease_anchor
from . import realm_sync as rs
from . import service_account_keys as sak

USERNAME = "breakglass"
REQUIRED_ACTIONS = ["CONFIGURE_TOTP"]
REALM_ROLE = "papaia-admin"
MANAGEMENT_CLIENT = "realm-management"
MANAGEMENT_ROLE = "realm-admin"
# Next to the key of svc-papaia-lifecycle (same name in src/infra/lifecycle/lifecycle.py).
LIFECYCLE_ACCOUNT = "svc-papaia-lifecycle"
IDS_FILE = "breakglass-ids"
# The record of papaia-ctl: security/<RECORD_DIR>/<RECORD_FILE> of the config dir.
RECORD_DIR = "breakglass"
RECORD_FILE = "account.json"
_MAX_RECORD = 512
WRITER = "papaia-ctl/breakglass"
EVENT = "breakglass_change"
# The test path of a pre-release core. Its row goes to the host's audit journal, like the
# rows of the test trust anchor (lib/prerelease_anchor.py), not to the outbox of papaia-audit.
TEST_FLAG = "--test-password-file"
TEST_EVENT = "test_password_file_used"
MAX_PATH_CHARS = 4096
NO_TERMINAL = (
    "no terminal: the password is shown on the terminal only; run the command interactively"
)
PASSWORD_LENGTH = 32
_ALPHABET = string.ascii_letters + string.digits
_ADDRESS_RE = re.compile(r"^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$")
_ID_RE = re.compile(r"^[A-Za-z0-9-]{1,64}$")
UNMONITORED = (
    "WARNING: the 'lifecycle' profile is not active, so a sign-in of the emergency account "
    "writes no audit row and raises no alert. Activate it, then run "
    "'papaia-ctl breakglass status' once."
)


class BreakglassError(Exception):
    """The emergency account could not be created or changed; nothing secret in it."""


class PasswordSetError(BreakglassError):
    """The password is in force, but a step after it failed. Whoever holds the password
    must still be given it: nobody else knows it."""


# The one-shot container (lib/keycloak_admin_path.py) ends with this status when the password
# is in force but a step after it failed; the host shows the password all the same.
PASSWORD_SET_EXIT = 4
STEP_COMMAND = "breakglass-step"
_STEP_PASSWORD = re.compile(r"^[A-Za-z0-9]{32}$")  # PASSWORD_LENGTH


class _RecordStore(sak.KeyStore):
    """The folder `security/breakglass` (0700, no symbolic link) and its files (0600, of
    the user running papaia-ctl), checked like the key files of the service accounts."""

    def folder(self, account_id: str) -> Path:
        if account_id != USERNAME:
            raise ValueError(f"{account_id!r} is not the emergency account")
        return self.root


def record_store(config_dir) -> sak.KeyStore:
    """Where papaia-ctl records the emergency account of `config_dir`."""
    return _RecordStore(Path(config_dir) / "security" / RECORD_DIR)


def _load(records: sak.KeyStore) -> dict | None:
    """The record ({"id", "rotated_at"}), None when there is none."""
    try:
        raw = records.read(USERNAME, RECORD_FILE)
    except (OSError, sak.KeyFileError) as exc:
        raise BreakglassError(
            f"the record of the emergency account cannot be read: {exc}"
        ) from None
    if raw is None:
        return None
    try:
        record = json.loads(raw.decode("utf-8")) if len(raw) <= _MAX_RECORD else None
    except (UnicodeDecodeError, ValueError):
        record = None
    if (
        not isinstance(record, dict)
        or set(record) != {"id", "rotated_at"}
        or not isinstance(record["id"], str)
        or not _ID_RE.match(record["id"])
        or type(record["rotated_at"]) is not int
        or record["rotated_at"] < 0
    ):
        raise BreakglassError(
            f"the record of the emergency account ({RECORD_DIR}/{RECORD_FILE}) is malformed"
        )
    return record


def _store(records: sak.KeyStore, uid: str, rotated_at: float) -> None:
    data = json.dumps({"id": uid, "rotated_at": int(rotated_at)}, sort_keys=True) + "\n"
    try:
        records.write(USERNAME, RECORD_FILE, data.encode("ascii"))
    except (OSError, sak.KeyFileError) as exc:
        raise BreakglassError(
            f"the record of the emergency account cannot be written: {exc}"
        ) from None


def recorded_ids(records: sak.KeyStore) -> frozenset[str]:
    """The id of the emergency account papaia-ctl created, for the permission report."""
    record = _load(records)
    return frozenset() if record is None else frozenset({record["id"]})


def _password() -> str:
    return "".join(secrets.choice(_ALPHABET) for _ in range(PASSWORD_LENGTH))


def _show(tty: TextIO, password: str, action: str) -> None:
    tty.write(
        f"\nEmergency account '{USERNAME}' {action}. Password (shown once, not stored):\n\n"
        f"    {password}\n\n"
        "Keep it in two parts with two persons, as the operating manual says.\n"
    )
    tty.flush()


def _why(exc: OSError) -> str:
    return exc.strerror or type(exc).__name__


class PasswordFile:
    """The file of `--test-password-file`.

    It is created exclusively with mode 0600 before Keycloak is called, so a name that is
    taken, a symbolic link or a folder that cannot be written stops the command first. The
    password is written before Keycloak sets it, so a password that is in force is never
    lost; `keep()` marks the file final once the account holds it. Every other end,
    `close()` removes the file again (only the file this object created), so no password
    stays behind that no account has. Use it as a context manager."""

    def __init__(self, path: Path, fd: int, identity: tuple[int, int]) -> None:
        self.path = path
        self._fd: int | None = fd
        self._identity = identity
        self._kept = False

    @classmethod
    def create(cls, value: object) -> PasswordFile:
        if isinstance(value, Path):
            value = str(value)
        if (
            not isinstance(value, str)
            or not value
            or len(value) > MAX_PATH_CHARS
            or any(ch in value for ch in "\0\n\r")
        ):
            raise BreakglassError(f"{TEST_FLAG}: a path for a new file is expected")
        path = Path(value)
        try:
            taken = os.lstat(path)
        except FileNotFoundError:
            pass
        except OSError as exc:
            raise BreakglassError(f"{TEST_FLAG}: {path} cannot be checked: {_why(exc)}") from None
        else:
            kind = "is a symbolic link" if stat.S_ISLNK(taken.st_mode) else "exists already"
            raise BreakglassError(f"{TEST_FLAG}: {path} {kind}; give the name of a new file")
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
        try:
            fd = os.open(path, flags, 0o600)
        except FileExistsError:
            raise BreakglassError(
                f"{TEST_FLAG}: {path} exists already; give the name of a new file"
            ) from None
        except OSError as exc:
            raise BreakglassError(f"{TEST_FLAG}: {path} cannot be created: {_why(exc)}") from None
        try:
            # The umask may only have taken rights away; the mode is exactly 0600.
            os.fchmod(fd, 0o600)
            info = os.fstat(fd)
        except OSError as exc:
            os.close(fd)
            _remove(path, None)
            raise BreakglassError(f"{TEST_FLAG}: {path} cannot be prepared: {_why(exc)}") from None
        return cls(path, fd, (info.st_dev, info.st_ino))

    def write(self, password: str) -> None:
        """The password and one line feed, flushed to disk; nothing else ever."""
        if self._fd is None:
            raise BreakglassError("the password file is closed")
        pending = memoryview(f"{password}\n".encode("ascii"))
        try:
            while pending:
                pending = pending[os.write(self._fd, pending):]
            os.fsync(self._fd)
        except OSError as exc:
            raise BreakglassError(
                f"the password cannot be written to {self.path}: {_why(exc)}"
            ) from None

    def keep(self) -> None:
        """The account holds the password: the file stays when this object is closed."""
        self._kept = True

    def close(self) -> None:
        if self._fd is not None:
            os.close(self._fd)
            self._fd = None
        if not self._kept:
            _remove(self.path, self._identity)

    def __enter__(self) -> PasswordFile:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


def _remove(path: Path, identity: tuple[int, int] | None) -> None:
    """Remove `path` again when it is still the regular file this run created: a file that
    was put there since is not touched."""
    try:
        info = os.lstat(path)
        if stat.S_ISREG(info.st_mode) and (
            identity is None or (info.st_dev, info.st_ino) == identity
        ):
            os.unlink(path)
    except OSError:
        pass


def _by_name(call) -> list[dict]:
    query = urllib.parse.urlencode({"username": USERNAME, "exact": "true"})
    return [u for u in call("GET", f"/users?{query}") or [] if u.get("username") == USERNAME]


def _find(call, records: sak.KeyStore) -> tuple[dict, dict] | None:
    """The account and its record; None when there is no account of that name. An account
    of that name whose id is not the recorded one is refused."""
    record = _load(records)
    found = _by_name(call)
    if not found:
        return None
    user = found[0]
    if record is None or str(user.get("id", "")) != record["id"]:
        raise BreakglassError(
            f"an account '{USERNAME}' exists that is not the emergency account recorded by "
            "this installation; rename or remove it in Keycloak first"
        )
    return user, record


def _ids_file(keys: sak.KeyStore, user_id: str) -> bool:
    """Tell papaia-lifecycle the account's id, while its profile (its folder) exists.
    False, with a warning, when the profile is off and no sign-in would be seen."""
    try:
        if keys.read(LIFECYCLE_ACCOUNT, "persons-group") is None:
            print(UNMONITORED, file=sys.stderr, flush=True)
            return False
        data = f"{user_id}\n".encode("ascii")
        if keys.read(LIFECYCLE_ACCOUNT, IDS_FILE) != data:
            keys.write(LIFECYCLE_ACCOUNT, IDS_FILE, data)
    except (OSError, sak.KeyFileError) as exc:
        raise BreakglassError(
            f"the id file for papaia-lifecycle cannot be written: {exc}"
        ) from None
    return True


def _discard(call) -> None:
    """Remove the account a failed `create` left behind. Before the create no account of
    that name existed, so the one found now is the new one, whose password nobody saw."""
    try:
        for user in _by_name(call):
            uid = str(user.get("id", ""))
            if _ID_RE.match(uid):
                call("DELETE", f"/users/{uid}")
    except Exception as exc:  # noqa: BLE001 - the original failure is raised by the caller
        print(
            f"WARNING: the half-created account '{USERNAME}' could not be removed "
            f"({type(exc).__name__}); remove it in Keycloak before the next create.",
            file=sys.stderr,
            flush=True,
        )


def _change(action: str, operation: str) -> rs.Change:
    return rs.Change("user", USERNAME, action, operation, EVENT)


def create(
    call, audit, tty: TextIO | None, keys: sak.KeyStore, *, records: sak.KeyStore, address: str,
    now=None, sink: PasswordFile | None = None, password: str | None = None,
) -> str:
    """Create the account; BreakglassError when it exists. Returns its id. `sink` is the
    password file of the test path (it holds the password as well); without it a terminal
    is needed. `password`: the one the host generated for the one-shot container (run_step);
    generated here otherwise."""
    if tty is None and sink is None:
        raise BreakglassError(NO_TERMINAL)
    if not isinstance(address, str) or len(address) > 254 or not _ADDRESS_RE.match(address):
        raise BreakglassError("--address must be the operator's e-mail address")
    if _find(call, records) is not None:
        raise BreakglassError(
            "the emergency account exists; use 'papaia-ctl breakglass rotate' for a new password"
        )
    now = time.time() if now is None else now
    password = password or _password()
    if sink is not None:
        # Before Keycloak holds it, so a password in force is never lost; the file is
        # removed again unless the account is complete (PasswordFile.close).
        sink.write(password)
    change = _change("emergency account created (second factor at first sign-in)", "created")
    posted = False
    try:
        call(
            "POST",
            "/users",
            {
                "username": USERNAME,
                "enabled": True,
                "email": address,
                "emailVerified": True,
                "firstName": "Notfall",
                "lastName": "Konto",
                "requiredActions": list(REQUIRED_ACTIONS),
                "credentials": [{"type": "password", "value": password, "temporary": False}],
            },
        )
        # Only an account this POST added is removed again on a failure below.
        posted = True
        found = _by_name(call)
        if len(found) != 1 or not _ID_RE.match(str(found[0].get("id", ""))):
            raise BreakglassError("the emergency account was not created")
        uid = str(found[0]["id"])
        call("POST", f"/users/{uid}/role-mappings/realm", [call("GET", f"/roles/{REALM_ROLE}")])
        query = urllib.parse.urlencode({"clientId": MANAGEMENT_CLIENT})
        (management,) = call("GET", f"/clients?{query}")
        role = call("GET", f"/clients/{management['id']}/roles/{MANAGEMENT_ROLE}")
        call("POST", f"/users/{uid}/role-mappings/clients/{management['id']}", [role])
        _store(records, uid, now)
    except Exception:
        if posted:
            _discard(call)
        audit.write(change, "error", "keycloak", master=True)
        raise
    if sink is not None:
        sink.keep()
    audit.write(change, "allowed", master=True)
    if tty is not None:
        _show(tty, password, "created")
    try:
        _ids_file(keys, uid)
    except BreakglassError as exc:
        raise PasswordSetError(str(exc)) from None
    return uid


def rotate(
    call, audit, tty: TextIO | None, keys: sak.KeyStore, *, records: sak.KeyStore, now=None,
    sink: PasswordFile | None = None, password: str | None = None,
) -> None:
    """A new password, shown once (and written to `sink`, the password file of the test
    path); the time of the rotation is recorded by papaia-ctl. Only the password is reset:
    the account itself is not written."""
    if tty is None and sink is None:
        raise BreakglassError(NO_TERMINAL)
    found = _find(call, records)
    if found is None:
        raise BreakglassError("there is no emergency account; run 'papaia-ctl breakglass create'")
    uid = found[0]["id"]
    now = time.time() if now is None else now
    password = password or _password()
    if sink is not None:
        # Before Keycloak sets it: the file is removed again when the reset fails.
        sink.write(password)
    change = _change("emergency account password rotated", "rotated")
    try:
        call("PUT", f"/users/{uid}/reset-password",
             {"type": "password", "value": password, "temporary": False})
    except Exception:
        audit.write(change, "error", "keycloak", master=True)
        raise
    if sink is not None:
        sink.keep()
    audit.write(change, "allowed", master=True)
    # The new password is in force: show it even if the rotation time cannot be recorded.
    if tty is not None:
        _show(tty, password, "rotated")
    try:
        _ids_file(keys, uid)
        _store(records, uid, now)
    except BreakglassError as exc:
        handed = "was shown" if tty is not None else "was written to the file"
        raise PasswordSetError(
            f"the new password is set and {handed}, but {exc}; run 'rotate' again"
        ) from None


def status(call, keys: sak.KeyStore, *, records: sak.KeyStore) -> dict:
    """Whether the account exists and is monitored, its second factor, last rotation and
    last sign-in; `rotation_due` from a sign-in after the last rotation until the next one."""
    found = _find(call, records)
    if found is None:
        try:
            monitored = keys.read(LIFECYCLE_ACCOUNT, "persons-group") is not None
        except (OSError, sak.KeyFileError):
            monitored = False
        if not monitored:
            print(UNMONITORED, file=sys.stderr, flush=True)
        return {"present": False, "monitored": monitored}
    user, record = found
    uid = user["id"]
    monitored = _ids_file(keys, uid)
    types = {c.get("type") for c in call("GET", f"/users/{uid}/credentials") or []}
    query = urllib.parse.urlencode({"user": uid, "type": "LOGIN", "max": 1})
    logins = call("GET", f"/events?{query}") or []
    last_login = logins[0]["time"] / 1000 if logins else None
    rotated = record["rotated_at"]
    return {
        "present": True,
        "enabled": user.get("enabled") is True,
        "monitored": monitored,
        "second_factor": "otp" in types or "webauthn" in types,
        "second_factor_pending": "CONFIGURE_TOTP" in (user.get("requiredActions") or []),
        "rotated_at": rs._now_iso(rotated) if rotated else None,
        "last_login": rs._now_iso(last_login) if last_login else None,
        "rotation_due": last_login is not None and last_login > rotated,
    }


def open_tty() -> TextIO:
    """The terminal for the password; BreakglassError without one (nothing created)."""
    try:
        return open("/dev/tty", "w", encoding="utf-8")  # noqa: SIM115 - closed by the caller
    except OSError:
        raise BreakglassError(NO_TERMINAL) from None


def _open_tty_if_any() -> TextIO | None:
    """The terminal when there is one: the test path does not need it."""
    try:
        return open_tty()
    except BreakglassError:
        return None


def _require_test_path(action: str, repo_root) -> str:
    """The core version when the test path may be used; BreakglassError otherwise. Reads
    `VERSION` and nothing else, before Keycloak is called or anything is written."""
    if action == "status":
        raise BreakglassError(f"{TEST_FLAG} goes with 'create' and 'rotate' only")
    if repo_root is None:
        raise BreakglassError(f"{TEST_FLAG} is accepted by pre-release cores only")
    try:
        return prerelease_anchor.require_prerelease(Path(repo_root), TEST_FLAG)
    except prerelease_anchor.AnchorError as exc:
        raise BreakglassError(str(exc)) from None


def test_path_row(action: str, version: str, correlation: str) -> dict:
    """The journal row of one use of the test path: command, flag, core version,
    operator and correlation id. Neither the password nor the file is in it, not even the
    file's name."""
    return images._row(
        f"breakglass-{action}",
        TEST_EVENT,
        {
            "command": f"breakglass {action}",
            "flag": TEST_FLAG,
            "core_version": version,
            "operator": images.confirming_user(),
        },
        correlation,
    )


_RULE = "=" * 74


def begin_banner(action: str, version: str, correlation: str) -> str:
    return "\n".join((
        _RULE,
        f" TEST PASSWORD FILE: {TEST_FLAG} is set for this 'breakglass {action}' only.",
        " The new password of the emergency account is written to the file given (mode",
        f" 0600), core {version}. A terminal that is attached still shows it.",
        " NOT FOR PRODUCTION. The use is recorded in the audit journal",
        f" (correlation id {correlation}). The next command is strict again.",
        _RULE,
    ))


def end_banner(action: str, exit_code: int, correlation: str) -> str:
    return "\n".join((
        _RULE,
        f" TEST PASSWORD FILE: 'breakglass {action}' ended with exit code {exit_code}.",
        f" NOT FOR PRODUCTION. Audit correlation id {correlation}.",
        _RULE,
    ))


def _run(
    action: str, tree: dict, config_dir, address: str | None, correlation: str | None,
    sink: PasswordFile | None, *, repo_root=None, step_password: str | None = None,
) -> int:
    """One command. On the host, where Keycloak publishes no port, it runs in the one-shot
    container of the admin steps (`_run_in_container`); everywhere else it runs here, and
    `step_password` marks the container's own run (`run_step`)."""
    from . import keycloak_role_sync as kcs
    from . import service_accounts

    if (
        step_password is None
        and repo_root is not None
        and keycloak_admin_path.needs_oneshot(tree.get("", {}))
    ):
        return _run_in_container(action, tree, config_dir, Path(repo_root), address,
                                 correlation, sink)  # fmt: skip
    try:
        base_url, ctx, admin_password, _ = service_accounts._connection(tree, config_dir)
    except service_accounts.RotationError as exc:
        print(f"Refused: {exc}", file=sys.stderr, flush=True)
        return 2
    keys, records = rs.keystore(config_dir), record_store(config_dir)
    try:
        kcs._wait_for_keycloak(base_url, ctx)
        call = rs.MasterAdmin(base_url, ctx, admin_password).call
        if action == "status":
            print(json.dumps(status(call, keys, records=records), indent=2, sort_keys=True),
                  flush=True)
            return 0
        if step_password is not None:
            # The container has no terminal and shows nothing: the host holds the password
            # and shows it once this step has ended (`_run_in_container`).
            tty: TextIO | None = io.StringIO()
        else:
            tty = open_tty() if sink is None else _open_tty_if_any()
        with contextlib.ExitStack() as stack:
            if tty is not None:
                stack.enter_context(tty)
            audit = stack.enter_context(rs.AuditLog(
                rs.audit_path(config_dir), correlation or rs.new_correlation_id(),
                writer=WRITER))
            if action == "create":
                create(call, audit, tty, keys, records=records, address=address or "",
                       sink=sink, password=step_password)
            else:
                rotate(call, audit, tty, keys, records=records, sink=sink,
                       password=step_password)
    except PasswordSetError as exc:
        print(f"Refused: {exc}", file=sys.stderr, flush=True)
        return PASSWORD_SET_EXIT if step_password is not None else 2
    except BreakglassError as exc:
        print(f"Refused: {exc}", file=sys.stderr, flush=True)
        return 2
    except (TimeoutError, OSError, rs.RealmSyncError) as exc:
        print(f"Keycloak not reachable: {type(exc).__name__}", file=sys.stderr, flush=True)
        return 1
    if action != "status":
        print("Done. 'papaia-ctl breakglass status' shows the account.", flush=True)
    return 0


def _relay(out: str, err: str) -> None:
    """What the one-shot container printed. The password is in neither: it never leaves the
    host's own memory except through the container's standard input."""
    if out:
        sys.stdout.write(out)
        sys.stdout.flush()
    if err:
        sys.stderr.write(err)
        sys.stderr.flush()


def _run_in_container(
    action: str, tree: dict, config_dir, repo_root: Path, address: str | None,
    correlation: str | None, sink: PasswordFile | None,
) -> int:
    """`create`, `rotate` and `status` where Keycloak publishes no host port: the account is
    changed by the step `breakglass-step` in the one-shot container on the stack network,
    the way `realm sync` and `service-account rotate` reach Keycloak.

    The container has no terminal, so the password is the host's: it is generated here, goes
    to the container on its standard input only (never the command line, the environment or
    `docker inspect`), and is shown on this process's terminal (`/dev/tty`) once the step has
    ended with Keycloak holding it, so a failed step shows no password that is not in force.
    A terminal or the password file is needed before anything is started, as without the
    container. `status` needs neither."""
    root = tree.get("", {})
    command = [STEP_COMMAND, "--action", action]
    if address:
        command += ["--address", address]
    if correlation:
        command += ["--correlation-id", correlation]
    if action == "status":
        code, out, err = keycloak_admin_path.run_output(root, Path(config_dir), repo_root, command)
        _relay(out, err)
        return code if code in (0, 1, 2) else 1
    try:
        tty = open_tty() if sink is None else _open_tty_if_any()
    except BreakglassError as exc:
        print(f"Refused: {exc}", file=sys.stderr, flush=True)
        return 2
    with contextlib.ExitStack() as stack:
        if tty is not None:
            stack.enter_context(tty)
        password = _password()
        if sink is not None:
            # Before Keycloak holds it, as on the host path: removed again unless kept.
            sink.write(password)
        print(
            f"Running 'breakglass {action}' in a one-shot container on the stack network"
            " (Keycloak publishes no port).",
            flush=True,
        )
        code, out, err = keycloak_admin_path.run_output(
            root, Path(config_dir), repo_root, command, stdin=password + "\n"
        )
        _relay(out, err)
        if code in (0, PASSWORD_SET_EXIT):
            # Keycloak holds the password: the file stays and the terminal shows it.
            if sink is not None:
                sink.keep()
            if tty is not None:
                _show(tty, password, "created" if action == "create" else "rotated")
        if code == 0:
            return 0
        if code == PASSWORD_SET_EXIT:
            return 2
        if code not in (1, 2):
            print(f"ERROR: the one-shot container ended with exit status {code}", file=sys.stderr)
        return code if code in (1, 2) else 1


def run_step(
    action: str, tree: dict, config_dir, *, address: str | None = None,
    correlation: str | None = None, password: str | None = None,
) -> int:
    """`lib.cli breakglass-step`: the container's side of `_run_in_container`. `password`
    is what the host handed over on standard input (32 letters and digits, none for
    `status`); the step shows nothing."""
    if action == "status":
        return _run("status", tree, config_dir, None, None, None, step_password="")
    if password is None or not _STEP_PASSWORD.match(password):
        print("Refused: the password is read from standard input only, 32 letters and digits",
              file=sys.stderr, flush=True)  # fmt: skip
        return 2
    return _run(action, tree, config_dir, address, correlation, None, step_password=password)


def main(
    action: str, tree: dict, config_dir, *, address: str | None = None,
    test_password_file: str | None = None, repo_root=None,
) -> int:
    """The shell command; 0 done, 1 Keycloak not reachable, 2 refused. With
    `test_password_file` (a pre-release core only) the password also goes to that file."""
    if test_password_file is None:
        return _run(action, tree, config_dir, address, None, None, repo_root=repo_root)
    correlation = rs.new_correlation_id()
    try:
        # In this order, each step before the next one can change anything: the version
        # gate, the new file (closed again unless the account holds its password), the
        # audit row, the banner, and only then Keycloak.
        version = _require_test_path(action, repo_root)
        with PasswordFile.create(test_password_file) as sink:
            try:
                images.append_audit(Path(config_dir), test_path_row(action, version, correlation))
            except OSError as exc:
                raise BreakglassError(
                    f"the audit row of the test path cannot be written: {_why(exc)}"
                ) from None
            print(begin_banner(action, version, correlation), file=sys.stderr, flush=True)
            code = _run(action, tree, config_dir, address, correlation, sink,
                        repo_root=repo_root)
    except BreakglassError as exc:
        print(f"Refused: {exc}", file=sys.stderr, flush=True)
        return 2
    print(end_banner(action, code, correlation), file=sys.stderr, flush=True)
    return code
