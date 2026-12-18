"""The emergency account (tools/lib/breakglass.py, security 1.15) and its sign-in alert in
papaia-lifecycle (src/infra/lifecycle/lifecycle.py): created sealed with a second factor
required, the password shown once on the terminal and never in an output, a log or an
audit row; rotation; the status that flags a use until the next rotation; every sign-in of
the account one `breakglass_login` row and an alert of the lifecycle service.

The realm double drops every user attribute, as Keycloak 26 does for attributes its user
profile does not declare: the account is known by the id papaia-ctl records, never by an
attribute.
"""

from __future__ import annotations

import io
import json
import os
import stat
import sys
import urllib.parse
from pathlib import Path

import pytest
from test_lifecycle import PERSON, _ms, _rows, lc, stack  # noqa: F401  (fixture)

from lib import breakglass as bg
from lib import keycloak_admin_path
from lib import lifecycle_account as la
from lib import realm_sync as rs
from lib import service_account_keys as sak

GLASS = "3e4f5a6b-7c8d-4e9f-8a1b-2c3d4e5f6a7b"
ADMIN_ROLE = {"id": "r-admin", "name": "papaia-admin"}
REALM_ADMIN = {"id": "r-realm-admin", "name": "realm-admin"}
RM_CLIENT = "c0ffee00-0000-4000-8000-000000000001"


class FakeAdmin:
    def __init__(self) -> None:
        self.users: dict[str, dict] = {}
        self.passwords: dict[str, str] = {}
        self.realm_roles: dict[str, list[str]] = {}
        self.client_roles: dict[str, list[str]] = {}
        self.credentials: dict[str, list[str]] = {}
        self.logins: list[dict] = []
        self.calls: list[tuple[str, str, object]] = []
        self.fail_client_roles = False
        self.fail_reset = False

    def call(self, method: str, path: str, body: object = None):
        self.calls.append((method, path, body))
        base, _, query = path.partition("?")
        q = urllib.parse.parse_qs(query)
        if (method, base) == ("GET", "/users"):
            name = q["username"][0]
            return [dict(u) for u in self.users.values() if u["username"] == name]
        if (method, base) == ("POST", "/users"):
            assert isinstance(body, dict)
            # Undeclared attributes are dropped (Keycloak 26 user profile).
            user = {k: v for k, v in body.items() if k not in ("credentials", "attributes")}
            user["id"] = GLASS
            self.users[GLASS] = user
            (cred,) = body["credentials"]
            assert cred["type"] == "password" and cred["temporary"] is False
            self.passwords[GLASS] = cred["value"]
            return None
        if (method, base) == ("GET", "/roles/papaia-admin"):
            return ADMIN_ROLE
        if (method, base) == ("GET", "/clients"):
            assert q["clientId"] == ["realm-management"]
            return [{"id": RM_CLIENT, "clientId": "realm-management"}]
        if (method, base) == ("GET", f"/clients/{RM_CLIENT}/roles/realm-admin"):
            return REALM_ADMIN
        if (method, base) == ("GET", "/events"):
            assert q["type"] == ["LOGIN"] and q["user"] == [GLASS]
            return self.logins[:1]
        parts = base.strip("/").split("/")
        uid = parts[1]
        if parts[2:] == ["role-mappings", "realm"] and method == "POST":
            self.realm_roles.setdefault(uid, []).extend(r["name"] for r in body)
            return None
        if parts[2:] == ["role-mappings", "clients", RM_CLIENT] and method == "POST":
            if self.fail_client_roles:
                raise rs.RealmSyncError("HTTP 500")
            self.client_roles.setdefault(uid, []).extend(r["name"] for r in body)
            return None
        if parts[2:] == ["reset-password"] and method == "PUT":
            if self.fail_reset:
                raise rs.RealmSyncError("HTTP 500")
            assert body["temporary"] is False
            self.passwords[uid] = body["value"]
            return None
        if parts[2:] == ["credentials"] and method == "GET":
            return [{"type": t, "secretData": "never-shown"} for t in self.credentials.get(uid, [])]
        if len(parts) == 2 and method == "PUT":
            self.users[uid].update(body)
            return None
        if len(parts) == 2 and method == "DELETE":
            del self.users[uid]
            self.passwords.pop(uid, None)
            return None
        if len(parts) == 2 and method == "GET":
            return dict(self.users[uid])
        raise AssertionError((method, path))


class Audit:
    def __init__(self) -> None:
        self.rows: list[tuple[rs.Change, str]] = []

    def write(self, change, result, error_code=None, **kwargs) -> None:
        self.rows.append((change, result))


@pytest.fixture
def realm() -> FakeAdmin:
    return FakeAdmin()


@pytest.fixture
def config(tmp_path) -> Path:
    return tmp_path / "config"


@pytest.fixture
def keys(config) -> sak.KeyStore:
    store = rs.keystore(config)
    store.write(la.CLIENT_ID, la.GROUP_FILE, b"group\n")  # the lifecycle profile is on
    return store


@pytest.fixture
def records(config):
    return bg.record_store(config)


def _create(realm, keys, records, tty=None, audit=None, address="betrieb@example.test"):
    tty = tty or io.StringIO()
    audit = audit or Audit()
    bg.create(
        realm.call, audit, tty, keys, records=records, address=address, now=1_800_000_000.0
    )
    return tty, audit


def _rotate(realm, keys, records, now, tty=None, audit=None):
    tty = tty or io.StringIO()
    audit = audit or Audit()
    bg.rotate(realm.call, audit, tty, keys, records=records, now=now)
    return tty, audit


def test_the_account_is_created_sealed_with_a_second_factor_and_no_data_rights(
    realm, keys, records
):
    tty, audit = _create(realm, keys, records)

    user = realm.users[GLASS]
    assert user["username"] == "breakglass" and user["enabled"] is True
    assert user["requiredActions"] == ["CONFIGURE_TOTP"]
    assert bg.recorded_ids(records) == frozenset({GLASS})
    assert user["email"] == "betrieb@example.test" and user["emailVerified"] is True
    assert realm.realm_roles[GLASS] == ["papaia-admin"]
    assert realm.client_roles[GLASS] == ["realm-admin"]
    # Administration only: no role of a target system (no data rights).
    assert not any(r.startswith(("qdrant", "paperless")) for r in realm.realm_roles[GLASS])
    ((change, result),) = audit.rows
    assert change.event == "breakglass_change" and change.operation == "created"
    assert result == "allowed"


def test_the_password_is_shown_once_on_the_terminal_only(realm, keys, records, capsys):
    tty, audit = _create(realm, keys, records)

    password = realm.passwords[GLASS]
    assert len(password) >= 24
    assert tty.getvalue().count(password) == 1
    captured = capsys.readouterr()
    assert password not in captured.out + captured.err
    assert password not in repr(audit.rows)
    assert all(password not in json.dumps(body) for m, p, body in realm.calls if m != "POST")
    assert password not in (keys.read(la.CLIENT_ID, bg.IDS_FILE) or b"").decode()
    assert password not in (records.read(bg.USERNAME, bg.RECORD_FILE) or b"").decode()


def test_a_second_create_is_refused_and_rotate_shows_a_new_password(realm, keys, records):
    _create(realm, keys, records)
    first = realm.passwords[GLASS]
    with pytest.raises(bg.BreakglassError):
        _create(realm, keys, records)
    assert realm.passwords[GLASS] == first

    tty, audit = _rotate(realm, keys, records, 1_800_000_100.0)
    assert realm.passwords[GLASS] != first
    assert tty.getvalue().count(realm.passwords[GLASS]) == 1
    assert audit.rows[0][0].operation == "rotated"
    assert json.loads(records.read(bg.USERNAME, bg.RECORD_FILE)) == {
        "id": GLASS,
        "rotated_at": 1_800_000_100,
    }
    # No partial user representation is written: only the password is reset.
    assert not any(m == "PUT" and p == f"/users/{GLASS}" for m, p, _ in realm.calls)


def test_the_record_is_private_to_the_operator(realm, keys, records, config):
    _create(realm, keys, records)
    folder = config / "security" / bg.RECORD_DIR
    assert stat.S_IMODE(os.lstat(folder).st_mode) == 0o700
    assert stat.S_IMODE(os.lstat(folder / bg.RECORD_FILE).st_mode) == 0o600


def test_an_account_named_breakglass_that_was_not_recorded_is_never_used(realm, keys, records):
    # Someone with realm-admin added an account of that name; papaia-ctl did not create it.
    realm.users[GLASS] = {"id": GLASS, "username": "breakglass", "enabled": True}
    realm.passwords[GLASS] = "theirs"
    for action in (
        lambda: _create(realm, keys, records),
        lambda: _rotate(realm, keys, records, 1_800_000_100.0),
        lambda: bg.status(realm.call, keys, records=records),
    ):
        with pytest.raises(bg.BreakglassError, match="not the emergency account"):
            action()
    assert realm.passwords[GLASS] == "theirs" and GLASS in realm.users
    assert keys.read(la.CLIENT_ID, bg.IDS_FILE) is None


def test_a_record_of_another_id_does_not_match(realm, keys, records):
    _create(realm, keys, records)
    records.write(bg.USERNAME, bg.RECORD_FILE, b'{"id": "other-id", "rotated_at": 1}')
    with pytest.raises(bg.BreakglassError, match="not the emergency account"):
        bg.status(realm.call, keys, records=records)


def test_a_malformed_record_is_refused(realm, keys, records):
    _create(realm, keys, records)
    for bad in (b"not json", b'{"id": "../x", "rotated_at": 1}', b'{"id": "a", "rotated_at": -1}',
                b'{"id": "a"}', b"[]"):
        records.write(bg.USERNAME, bg.RECORD_FILE, bad)
        with pytest.raises(bg.BreakglassError, match="record"):
            bg.recorded_ids(records)


def test_a_create_that_cannot_be_completed_removes_the_new_account(realm, keys, records, capsys):
    realm.fail_client_roles = True
    tty, audit = io.StringIO(), Audit()
    with pytest.raises(rs.RealmSyncError):
        _create(realm, keys, records, tty=tty, audit=audit)

    # The account nobody holds a password of is gone, nothing is recorded, nothing shown.
    assert realm.users == {}
    assert any(m == "DELETE" and p == f"/users/{GLASS}" for m, p, _ in realm.calls)
    assert tty.getvalue() == ""
    assert records.read(bg.USERNAME, bg.RECORD_FILE) is None
    ((change, result),) = audit.rows
    assert change.operation == "created" and result == "error"
    # A new attempt works.
    realm.fail_client_roles = False
    _create(realm, keys, records)
    assert bg.recorded_ids(records) == frozenset({GLASS})


def test_an_address_is_validated(realm, keys, records):
    for bad in ("", "no-at-sign", "a@b", "x" * 300 + "@example.test", "a b@example.test"):
        with pytest.raises(bg.BreakglassError):
            _create(realm, keys, records, address=bad)
    assert realm.users == {}


def test_the_lifecycle_service_learns_the_account_id(realm, keys, records):
    _create(realm, keys, records)
    assert keys.read(la.CLIENT_ID, bg.IDS_FILE) == f"{GLASS}\n".encode()


def test_the_status_flags_a_use_until_the_next_rotation(realm, keys, records):
    _create(realm, keys, records)
    realm.credentials[GLASS] = ["password", "otp"]
    status = bg.status(realm.call, keys, records=records)
    assert status == {
        "present": True,
        "enabled": True,
        "monitored": True,
        "second_factor": True,
        "second_factor_pending": True,
        "rotated_at": "2027-01-15T08:00:00Z",
        "last_login": None,
        "rotation_due": False,
    }
    realm.logins = [{"time": 1_800_000_500_000, "type": "LOGIN", "userId": GLASS}]
    status = bg.status(realm.call, keys, records=records)
    assert status["last_login"] == "2027-01-15T08:08:20Z" and status["rotation_due"] is True
    assert "never-shown" not in json.dumps(status)
    _rotate(realm, keys, records, 1_800_000_600.0)
    assert bg.status(realm.call, keys, records=records)["rotation_due"] is False


def test_without_the_account_the_status_says_so(realm, keys, records):
    assert bg.status(realm.call, keys, records=records) == {"present": False, "monitored": True}


def test_without_the_lifecycle_profile_every_command_warns_that_sign_ins_go_unseen(
    realm, records, config, capsys
):
    keys = rs.keystore(config)  # no folder of svc-papaia-lifecycle: the profile is off
    _create(realm, keys, records)
    assert "WARNING" in capsys.readouterr().err
    _rotate(realm, keys, records, 1_800_000_100.0)
    assert "WARNING" in capsys.readouterr().err
    status = bg.status(realm.call, keys, records=records)
    assert status["monitored"] is False
    err = capsys.readouterr().err
    assert "WARNING" in err and "lifecycle" in err
    assert keys.read(la.CLIENT_ID, bg.IDS_FILE) is None


def test_with_the_lifecycle_profile_nothing_is_warned(realm, keys, records, capsys):
    _create(realm, keys, records)
    _rotate(realm, keys, records, 1_800_000_100.0)
    bg.status(realm.call, keys, records=records)
    assert "WARNING" not in capsys.readouterr().err


# ─────────────────────────────────────────────────────────────────────────
# papaia-lifecycle: the sign-in alert
# ─────────────────────────────────────────────────────────────────────────


def test_the_realm_stores_sign_in_events_for_the_alert():
    assert "LOGIN" in la.USER_EVENT_TYPES and "LOGIN" in lc.USER_EVENT_TYPES
    assert set(la.USER_EVENT_TYPES) == set(lc.USER_EVENT_TYPES)


def test_a_sign_in_of_the_emergency_account_is_one_audit_row_and_an_alert(stack, capsys):  # noqa: F811
    kc = stack.keycloak
    kc.add_user(PERSON)
    kc.breakglass_ids = lambda: frozenset({GLASS})
    stack.service.start()
    kc.user_event("LOGIN", GLASS, _ms(stack, 10), client="security-admin-console")
    kc.user_event("LOGIN", PERSON, _ms(stack, 20), client="flow-web")
    stack.service.step()

    rows = [r for r in _rows(stack.out) if r["event"] == "breakglass_login"]
    (row,) = rows
    assert row["object_ref"] == {"type": "user", "id": GLASS}
    assert row["operation"] == "lifecycle.breakglass_login" and row["result"] == "allowed"
    assert "ALERT" in capsys.readouterr().err
    # A sign-in of anyone else writes nothing and changes nothing.
    assert not any(m != "GET" for m, _ in kc.calls)
    stack.service.step()
    assert len([r for r in _rows(stack.out) if r["event"] == "breakglass_login"]) == 1


def test_the_service_reads_the_account_ids_from_its_folder(tmp_path):
    folder = tmp_path / "account"
    folder.mkdir(mode=0o700)
    client = lc.AccountClient("https://keycloak:8443", None, folder)
    assert client.breakglass_ids() == frozenset()
    path = folder / lc.BREAKGLASS_FILE
    path.write_text(f"{GLASS}\n", encoding="ascii")
    path.chmod(0o600)
    assert client.breakglass_ids() == frozenset({GLASS})
    path.write_text("../etc\n", encoding="ascii")
    with pytest.raises(lc.LifecycleError):
        client.breakglass_ids()


def test_the_lifecycle_file_name_matches(tmp_path):
    assert bg.IDS_FILE == lc.BREAKGLASS_FILE
    assert Path(bg.__file__).name == "breakglass.py"


# ─────────────────────────────────────────────────────────────────────────
# The test path of a pre-release core: --test-password-file
# ─────────────────────────────────────────────────────────────────────────

RC = "1.12.0-rc.1"
FLAG = "--test-password-file"


def _repo(tmp_path: Path, version: str | None = RC) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir(exist_ok=True)
    if version is not None:
        (repo / "VERSION").write_text(f"{version}\n", encoding="ascii")
    return repo


def _journal(config: Path) -> list[dict]:
    path = config / "audit" / "papaia-ctl.jsonl"
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]


def _outbox(config: Path) -> list[dict]:
    path = config / "audit" / "outbox" / "papaia-ctl.jsonl"
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]


def _mode(path: Path) -> int:
    return stat.S_IMODE(os.lstat(path).st_mode)


@pytest.fixture
def target(tmp_path) -> Path:
    """A folder of its own for the password file (the file itself does not exist)."""
    folder = tmp_path / "out"
    folder.mkdir()
    return folder / "breakglass.pw"


class Ctl:
    """`breakglass.main` against the fake realm: what the command line reaches without a
    Keycloak. `events` lists, in order, what happened to Keycloak and the terminal."""

    def __init__(self, monkeypatch, realm: FakeAdmin, config: Path, tty) -> None:
        from lib import keycloak_role_sync as kcs
        from lib import service_accounts

        self.realm, self.config, self.tty = realm, config, tty
        self.events: list[str] = []
        self.journal_when_called: list[dict] = []
        self.watch: Path | None = None
        self.file_when_called: bool | None = None

        def connection(tree, config_dir):
            self.events.append("connection")
            return "https://keycloak.test", None, "admin-secret", {}

        def wait(base_url, ctx, timeout=90):
            self.events.append("wait")
            self.journal_when_called = _journal(config)
            self.file_when_called = None if self.watch is None else self.watch.exists()

        def master(base_url, ctx, password):
            return type("Master", (), {"call": staticmethod(self._call)})()

        def terminal():
            self.events.append("tty")
            if self.tty is None:
                raise bg.BreakglassError(bg.NO_TERMINAL)
            return self.tty

        monkeypatch.setattr(service_accounts, "_connection", connection)
        # Keycloak is reached here, as in a container or with a published port.
        monkeypatch.setattr(keycloak_admin_path, "needs_oneshot", lambda root: False)
        monkeypatch.setattr(kcs, "_wait_for_keycloak", wait)
        monkeypatch.setattr(rs, "MasterAdmin", master)
        monkeypatch.setattr(bg, "open_tty", terminal)
        # The user running the tests, whoever that is: the row names this login.
        monkeypatch.setattr(bg.images, "confirming_user", lambda: "ops")

    def _call(self, method, path, body=None):
        self.events.append(f"{method} {path.partition('?')[0]}")
        return self.realm.call(method, path, body)

    def run(self, action, repo, *, test_file=None, address="betrieb@example.test") -> int:
        return bg.main(
            action, {}, self.config, address=address if action == "create" else None,
            test_password_file=None if test_file is None else str(test_file), repo_root=repo,
        )


@pytest.fixture
def ctl(monkeypatch, realm, config, keys):
    class Tty(io.StringIO):
        def close(self) -> None:  # the command closes it; the test still reads it
            pass

    return Ctl(monkeypatch, realm, config, Tty())


def test_the_password_file_gets_the_password_with_mode_0600_and_nothing_else(
    realm, keys, records, target, capsys
):
    with bg.PasswordFile.create(target) as sink:
        tty, audit = io.StringIO(), Audit()
        bg.create(realm.call, audit, tty, keys, records=records,
                  address="betrieb@example.test", now=1_800_000_000.0, sink=sink)

    password = realm.passwords[GLASS]
    assert target.read_text(encoding="ascii") == f"{password}\n"
    assert _mode(target) == 0o600 and not target.is_symlink()
    # The account is the one of a run without the option, and the terminal display is too.
    user = realm.users[GLASS]
    assert user["requiredActions"] == ["CONFIGURE_TOTP"]
    assert realm.realm_roles[GLASS] == ["papaia-admin"]
    assert realm.client_roles[GLASS] == ["realm-admin"]
    assert bg.recorded_ids(records) == frozenset({GLASS})
    assert tty.getvalue().count(password) == 1
    ((change, result),) = audit.rows
    assert change.event == "breakglass_change" and change.operation == "created"
    assert result == "allowed"
    # The password is in the file only: not in an output stream, the audit row or the records.
    captured = capsys.readouterr()
    assert password not in captured.out + captured.err
    assert password not in repr(audit.rows)
    assert password not in (records.read(bg.USERNAME, bg.RECORD_FILE) or b"").decode()
    assert password not in (keys.read(la.CLIENT_ID, bg.IDS_FILE) or b"").decode()


def test_the_password_file_does_not_need_a_terminal(realm, keys, records, target, capsys):
    with bg.PasswordFile.create(target) as sink:
        bg.create(realm.call, Audit(), None, keys, records=records,
                  address="betrieb@example.test", now=1_800_000_000.0, sink=sink)
    assert target.read_text(encoding="ascii") == f"{realm.passwords[GLASS]}\n"
    assert realm.passwords[GLASS] not in "".join(capsys.readouterr())


def test_neither_terminal_nor_file_is_refused_before_keycloak_is_called(realm, keys, records):
    with pytest.raises(bg.BreakglassError, match="no terminal"):
        bg.create(realm.call, Audit(), None, keys, records=records, address="a@b.test")
    with pytest.raises(bg.BreakglassError, match="no terminal"):
        bg.rotate(realm.call, Audit(), None, keys, records=records)
    assert realm.calls == []


def test_rotate_writes_the_new_password_to_the_file(realm, keys, records, target):
    _create(realm, keys, records)
    first = realm.passwords[GLASS]
    with bg.PasswordFile.create(target) as sink:
        tty, audit = io.StringIO(), Audit()
        bg.rotate(realm.call, audit, tty, keys, records=records, now=1_800_000_100.0, sink=sink)

    assert realm.passwords[GLASS] != first
    assert target.read_text(encoding="ascii") == f"{realm.passwords[GLASS]}\n"
    assert _mode(target) == 0o600
    assert tty.getvalue().count(realm.passwords[GLASS]) == 1
    assert audit.rows[0][0].operation == "rotated" and audit.rows[0][1] == "allowed"
    assert json.loads(records.read(bg.USERNAME, bg.RECORD_FILE))["rotated_at"] == 1_800_000_100


def test_a_create_that_fails_leaves_no_password_file(realm, keys, records, target):
    realm.fail_client_roles = True
    with pytest.raises(rs.RealmSyncError), bg.PasswordFile.create(target) as sink:
        bg.create(realm.call, Audit(), io.StringIO(), keys, records=records,
                  address="betrieb@example.test", sink=sink)
    assert not target.exists() and realm.users == {}


def test_a_rotation_that_fails_leaves_no_password_file(realm, keys, records, target):
    _create(realm, keys, records)
    realm.fail_reset = True
    with pytest.raises(rs.RealmSyncError), bg.PasswordFile.create(target) as sink:
        bg.rotate(realm.call, Audit(), io.StringIO(), keys, records=records, sink=sink)
    assert not target.exists()


def test_a_refused_create_leaves_no_password_file(realm, keys, records, target):
    _create(realm, keys, records)
    with pytest.raises(bg.BreakglassError, match="exists"), bg.PasswordFile.create(target) as sink:
        bg.create(realm.call, Audit(), io.StringIO(), keys, records=records,
                  address="betrieb@example.test", sink=sink)
    assert not target.exists()


def test_a_file_that_exists_is_never_opened_or_changed(tmp_path, target):
    target.write_text("mine\n", encoding="ascii")
    target.chmod(0o640)
    with pytest.raises(bg.BreakglassError, match="exists already"):
        bg.PasswordFile.create(target)
    assert target.read_text(encoding="ascii") == "mine\n" and _mode(target) == 0o640
    with pytest.raises(bg.BreakglassError, match="exists already"):
        bg.PasswordFile.create(tmp_path)  # a folder is not a new file either


def test_a_symbolic_link_is_refused_and_its_target_is_never_written(tmp_path, target):
    elsewhere = tmp_path / "elsewhere"
    elsewhere.write_text("keep\n", encoding="ascii")
    target.symlink_to(elsewhere)
    with pytest.raises(bg.BreakglassError, match="symbolic link"):
        bg.PasswordFile.create(target)
    assert elsewhere.read_text(encoding="ascii") == "keep\n" and target.is_symlink()
    # A link that points nowhere is refused the same way: the file is not created behind it.
    target.unlink()
    target.symlink_to(tmp_path / "nowhere")
    with pytest.raises(bg.BreakglassError, match="symbolic link"):
        bg.PasswordFile.create(target)
    assert not (tmp_path / "nowhere").exists()


def test_a_file_that_appears_after_the_check_is_still_never_opened(monkeypatch, tmp_path, target):
    # The creation itself is exclusive and does not follow a link, so nothing between the
    # check and the open can make the command write into a file that is not its own.
    elsewhere = tmp_path / "elsewhere"
    elsewhere.write_text("keep\n", encoding="ascii")
    real = os.lstat

    def blind(path, *args, **kwargs):
        if Path(path) == target:
            raise FileNotFoundError(path)
        return real(path, *args, **kwargs)

    monkeypatch.setattr(bg.os, "lstat", blind)
    for make in (lambda: target.write_text("mine\n", encoding="ascii"),
                 lambda: target.symlink_to(elsewhere)):
        make()
        with pytest.raises(bg.BreakglassError, match="exists already"):
            bg.PasswordFile.create(target)
        target.unlink()
    assert elsewhere.read_text(encoding="ascii") == "keep\n"


def test_a_missing_folder_or_a_malformed_name_is_refused(tmp_path):
    for bad in (tmp_path / "no" / "such" / "pw", "", "a\nb", "a\0b", "x" * 5000, 5, None):
        with pytest.raises(bg.BreakglassError, match="--test-password-file"):
            bg.PasswordFile.create(bad)
    assert list(tmp_path.iterdir()) == []


def test_the_mode_is_exactly_0600_whatever_the_umask(target):
    for umask in (0o000, 0o077, 0o277):
        old = os.umask(umask)
        try:
            with bg.PasswordFile.create(target) as sink:
                sink.write("secret")
                sink.keep()
        finally:
            os.umask(old)
        assert _mode(target) == 0o600, oct(umask)
        target.unlink()


def test_closing_removes_only_the_file_this_run_created(target):
    with bg.PasswordFile.create(target):
        assert target.exists() and target.stat().st_size == 0
        target.unlink()
        target.write_text("theirs\n", encoding="ascii")  # put there since
    assert target.read_text(encoding="ascii") == "theirs\n"


# main(): what the command line reaches


def test_a_release_version_refuses_the_option_before_anything_is_called_or_written(
    ctl, tmp_path, config, target, capsys
):
    for version in ("1.12.0", "1.11.1", "1.12.0+build.5", "01.2.3-rc.1", "1.12.0-", "garbage"):
        repo = _repo(tmp_path, version)
        for action in ("create", "rotate"):
            assert ctl.run(action, repo, test_file=target) == 2, (version, action)
    err = capsys.readouterr().err
    assert err.count("is not a pre-release") == 12 and FLAG in err
    assert "TEST PASSWORD FILE" not in err
    assert ctl.events == [] and ctl.realm.calls == []
    assert not target.exists() and not (config / "audit").exists()


def test_a_core_without_a_readable_version_refuses_the_option(
    ctl, tmp_path, config, target, capsys
):
    assert ctl.run("create", _repo(tmp_path, None), test_file=target) == 2
    assert "pre-release cores only" in capsys.readouterr().err
    assert ctl.events == [] and not target.exists() and not (config / "audit").exists()


def test_the_option_does_not_go_with_status(ctl, tmp_path, config, target, capsys):
    assert ctl.run("status", _repo(tmp_path), test_file=target) == 2
    assert "'create' and 'rotate' only" in capsys.readouterr().err
    assert ctl.events == [] and not target.exists()


def test_a_taken_name_is_refused_before_keycloak_is_called(ctl, tmp_path, config, target):
    target.write_text("mine\n", encoding="ascii")
    link = target.parent / "link"
    link.symlink_to(target)
    for name in (target, link):
        assert ctl.run("create", _repo(tmp_path), test_file=name) == 2
    assert target.read_text(encoding="ascii") == "mine\n"
    assert ctl.events == [] and ctl.realm.calls == []
    # Nothing happened, so nothing is on record either.
    assert _journal(config) == [] and _outbox(config) == []


def test_create_on_a_pre_release_core_writes_the_file_a_banner_and_one_audit_row(
    ctl, tmp_path, config, target, capsys
):
    assert ctl.run("create", _repo(tmp_path), test_file=target) == 0
    password = ctl.realm.passwords[GLASS]
    captured = capsys.readouterr()

    assert target.read_text(encoding="ascii") == f"{password}\n" and _mode(target) == 0o600
    assert ctl.tty.getvalue().count(password) == 1  # the display is as it was
    assert password not in captured.out + captured.err
    assert "Done." in captured.out
    # A banner on standard error opens and closes the command.
    assert captured.err.count("TEST PASSWORD FILE") == 2 and "NOT FOR PRODUCTION" in captured.err
    assert "ended with exit code 0" in captured.err

    (row,) = _journal(config)
    assert row["format"] == "papaia.host-journal/1" and row["event"] == bg.TEST_EVENT
    assert row["operation"] == "breakglass-create" and row["result"] == "allowed"
    assert row["detail"] == {
        "command": "breakglass create", "flag": FLAG, "core_version": RC, "operator": "ops",
    }
    assert password not in json.dumps(row) and str(target) not in json.dumps(row)
    assert row["correlation_id"] in captured.err
    # The row of the account itself is the one of a run without the option, and links to it.
    (change,) = _outbox(config)
    assert change["event"] == bg.EVENT and change["operation"] == "breakglass.created"
    assert change["correlation_id"] == row["correlation_id"]
    assert password not in json.dumps(change)
    assert _mode(config / "audit" / "papaia-ctl.jsonl") == 0o600


def test_the_row_and_the_file_are_there_before_keycloak_is_called(ctl, tmp_path, config, target):
    ctl.watch = target
    assert ctl.run("create", _repo(tmp_path), test_file=target) == 0
    assert [r["event"] for r in ctl.journal_when_called] == [bg.TEST_EVENT]
    assert ctl.file_when_called is True
    assert ctl.events.index("wait") < ctl.events.index("POST /users")


def test_rotate_on_a_pre_release_core_writes_the_file_and_one_audit_row(
    ctl, tmp_path, config, target, capsys
):
    assert ctl.run("create", _repo(tmp_path), test_file=target.parent / "first") == 0
    first = ctl.realm.passwords[GLASS]
    capsys.readouterr()

    assert ctl.run("rotate", _repo(tmp_path), test_file=target) == 0
    second = ctl.realm.passwords[GLASS]
    assert second != first
    assert target.read_text(encoding="ascii") == f"{second}\n" and _mode(target) == 0o600
    rows = [r for r in _journal(config) if r["operation"] == "breakglass-rotate"]
    (row,) = rows
    assert row["event"] == bg.TEST_EVENT and row["detail"]["command"] == "breakglass rotate"
    assert second not in json.dumps(_journal(config)) + json.dumps(_outbox(config))
    assert "TEST PASSWORD FILE" in capsys.readouterr().err
    assert len(_journal(config)) == 2  # one row for each command that used the option


def test_the_option_works_in_an_unattended_run_without_a_terminal(
    ctl, tmp_path, config, target, capsys
):
    ctl.tty = None
    assert ctl.run("create", _repo(tmp_path), test_file=target) == 0
    password = ctl.realm.passwords[GLASS]
    assert target.read_text(encoding="ascii") == f"{password}\n"
    assert password not in "".join(capsys.readouterr())
    # The same run without the option still needs one, as before.
    ctl.events.clear()
    assert ctl.run("rotate", _repo(tmp_path)) == 2
    assert "no terminal" in capsys.readouterr().err
    assert ctl.realm.passwords[GLASS] == password


def test_a_run_that_fails_in_keycloak_leaves_no_file_but_its_row(
    ctl, tmp_path, config, target, capsys
):
    ctl.realm.fail_client_roles = True
    assert ctl.run("create", _repo(tmp_path), test_file=target) == 1
    assert not target.exists() and ctl.realm.users == {}
    assert "ended with exit code 1" in capsys.readouterr().err
    # The use of the option is on record, and so is the failed change.
    (row,) = _journal(config)
    assert row["event"] == bg.TEST_EVENT
    assert [(r["event"], r["result"]) for r in _outbox(config)] == [(bg.EVENT, "error")]


def test_without_the_option_nothing_changes(ctl, tmp_path, config, target, capsys):
    for repo in (_repo(tmp_path, "1.12.0"), _repo(tmp_path, RC)):
        realm = ctl.realm
        realm.users.clear()
        ctl.tty.truncate(0)
        ctl.tty.seek(0)
        assert ctl.run("create", repo) == 0
        password = realm.passwords[GLASS]
        captured = capsys.readouterr()
        assert ctl.tty.getvalue().count(password) == 1
        assert password not in captured.out + captured.err
        assert "TEST PASSWORD FILE" not in captured.err
        assert captured.out == "Done. 'papaia-ctl breakglass status' shows the account.\n"
        assert _journal(config) == []  # no row of the test path
        assert not any(p.suffix == ".pw" for p in target.parent.iterdir())
        (config / "audit" / "outbox" / "papaia-ctl.jsonl").unlink()
        ctl.events.clear()
    # And without a terminal it still refuses, with the message it always had.
    ctl.tty = None
    ctl.realm.users.clear()
    assert ctl.run("create", _repo(tmp_path)) == 2
    assert "Refused: no terminal: the password is shown on the terminal only" in (
        capsys.readouterr().err
    )


# the command line: papaia-ctl breakglass, lib.cli


def test_the_cli_hands_the_option_and_the_checkout_to_the_command(monkeypatch, tmp_path):
    from lib import cli, envtree

    seen: dict = {}

    def fake_main(action, tree, config_dir, **kwargs):
        seen.update(action=action, config_dir=config_dir, **kwargs)
        return 0

    monkeypatch.setattr(envtree, "load_config_dir_tree", lambda config_dir, repo_root: {})
    monkeypatch.setattr(bg, "main", fake_main)
    argv = ["--repo-root", str(tmp_path), "--config-dir", str(tmp_path / "cfg"), "breakglass"]
    assert cli.main([*argv, "--action", "rotate", FLAG, "/tmp/pw"]) == 0
    assert seen["test_password_file"] == "/tmp/pw" and seen["repo_root"] == tmp_path
    assert cli.main([*argv, "--action", "create", "--address", "a@b.test"]) == 0
    assert seen["test_password_file"] is None and seen["address"] == "a@b.test"


TOOLS = Path(__file__).resolve().parents[1]
_REPORT_HARNESS = """
set -euo pipefail
source "@REPORT@"
DEFAULT_CONFIG_DIR="@CONFIG@"
error() { echo "ERROR: $*" >&2; }
usage() { echo USAGE; }
_require_setup_done() { :; }
_topology_mode() { echo single; }
py_cli() { printf '%s|' "$@" >> "@LOG@"; echo >> "@LOG@"; }
"""


def _breakglass(tmp_path: Path, *args: str):
    import shutil
    import subprocess

    bash = shutil.which("bash")
    if bash is None:
        pytest.skip("bash is not installed")
    log = tmp_path / "py_cli.log"
    log.write_text("", encoding="utf-8")
    harness = (
        _REPORT_HARNESS.replace("@REPORT@", (TOOLS / "lib" / "sh" / "report.sh").as_posix())
        .replace("@CONFIG@", (tmp_path / "config").as_posix())
        .replace("@LOG@", log.as_posix())
    )
    quoted = " ".join(f"'{a}'" for a in args)
    done = subprocess.run(
        [bash, "-c", f"{harness}\ncmd_breakglass {quoted}"],
        capture_output=True, text=True, timeout=30, check=False,
    )
    calls = [line for line in log.read_text(encoding="utf-8").splitlines() if line]
    return done, [c for c in calls if not c.startswith("join-stack-network")]


def test_the_shell_hands_the_option_to_create_and_rotate_only(tmp_path):
    done, calls = _breakglass(tmp_path, "create", "--address=a@b.test", f"{FLAG}=/tmp/x pw")
    assert done.returncode == 0, done.stderr
    assert calls == [
        "breakglass|--action|create|--address|a@b.test|--test-password-file|/tmp/x pw|"
    ]
    done, calls = _breakglass(tmp_path, "rotate", f"{FLAG}=/tmp/x")
    assert done.returncode == 0, done.stderr
    assert calls == ["breakglass|--action|rotate|--test-password-file|/tmp/x|"]
    # Without the option the call is what it always was.
    done, calls = _breakglass(tmp_path, "create", "--address=a@b.test")
    assert calls == ["breakglass|--action|create|--address|a@b.test|"]
    done, calls = _breakglass(tmp_path, "rotate")
    assert calls == ["breakglass|--action|rotate|"]


def test_the_shell_refuses_a_malformed_option_before_anything_runs(tmp_path):
    for args in (
        ("status", f"{FLAG}=/tmp/x"),
        ("create", "--address=a@b.test", FLAG),
        ("create", "--address=a@b.test", f"{FLAG}="),
        ("create", "--address=a@b.test", f"{FLAG}=/tmp/a", f"{FLAG}=/tmp/b"),
    ):
        done, calls = _breakglass(tmp_path, *args)
        assert done.returncode == 2, args
        assert calls == [], args
    done, _ = _breakglass(tmp_path, "status", f"{FLAG}=/tmp/secret-name")
    assert "secret-name" not in done.stderr  # an option is named without its value


def test_the_help_names_the_option():
    import shutil
    import subprocess

    bash = shutil.which("bash")
    if bash is None:
        pytest.skip("bash is not installed")
    env = dict(os.environ, PATH=f"{Path(sys.executable).parent}{os.pathsep}{os.environ['PATH']}")
    text = subprocess.run(
        [bash, str(TOOLS / "papaia-ctl"), "help"], capture_output=True, text=True, timeout=60,
        check=False, env=env,
    ).stdout
    assert FLAG in text and "pre-release" in text


def test_the_documents_describe_the_option_next_to_the_test_trust_anchor():
    repo = TOOLS.parent
    for doc in ("README.md", "docs/permission-report.md", "docs/de/betrieb/handbuch.md"):
        text = (repo / doc).read_text(encoding="utf-8")
        assert FLAG in text and bg.TEST_EVENT in text, doc
    readme = (repo / "README.md").read_text(encoding="utf-8")
    assert readme.index("`--test-trust-anchor=FILE`: release candidates") < readme.index(
        "`--test-password-file=FILE`: the emergency account in a test"
    )


# ── Keycloak without a host port: the one-shot container ────────────────────


class OneShot:
    """`breakglass.main` on a host where Keycloak publishes no port: the command goes to the
    one-shot container (`keycloak_admin_path.run_output`), which the double answers with the
    status `code` and the output it is given. `calls` holds what the container was asked."""

    def __init__(self, monkeypatch, config: Path, tty, *, code=0, out="", err="") -> None:
        self.config, self.tty = config, tty
        self.code, self.out, self.err = code, out, err
        self.calls: list[tuple[list[str], str | None]] = []
        self.events: list[str] = []

        def run_output(root, config_dir, repo_root, command, *, runner=None, stdin=None):
            self.events.append("container")
            self.calls.append((list(command), stdin))
            return self.code, self.out, self.err

        def terminal():
            self.events.append("tty")
            if self.tty is None:
                raise bg.BreakglassError(bg.NO_TERMINAL)
            return self.tty

        monkeypatch.setattr(keycloak_admin_path, "needs_oneshot", lambda root: True)
        monkeypatch.setattr(keycloak_admin_path, "run_output", run_output)
        monkeypatch.setattr(bg, "open_tty", terminal)
        from lib import service_accounts

        monkeypatch.setattr(
            service_accounts, "_connection",
            lambda tree, config_dir: pytest.fail("Keycloak was reached from the host"),
        )

    def run(self, action, repo, *, test_file=None, address="betrieb@example.test") -> int:
        return bg.main(
            action, {}, self.config, address=address if action == "create" else None,
            test_password_file=None if test_file is None else str(test_file), repo_root=repo,
        )


class _Tty(io.StringIO):
    def close(self) -> None:  # the command closes it; the test still reads it
        pass


def _one_shot(monkeypatch, config, tty="tty", **kwargs) -> OneShot:
    return OneShot(monkeypatch, config, _Tty() if tty == "tty" else tty, **kwargs)


def test_status_runs_in_the_one_shot_container_and_needs_no_terminal(
    monkeypatch, config, tmp_path, capsys
):
    one = _one_shot(monkeypatch, config, tty=None, out='{"present": false}\n')
    assert one.run("status", _repo(tmp_path)) == 0
    assert one.calls == [(["breakglass-step", "--action", "status"], None)]
    assert one.events == ["container"], "no terminal was asked for"
    assert '"present": false' in capsys.readouterr().out


def test_the_password_goes_to_the_container_on_standard_input_and_to_the_terminal_after_it(
    monkeypatch, config, tmp_path, capsys
):
    one = _one_shot(monkeypatch, config, out="Done. 'papaia-ctl breakglass status' shows it.\n")
    assert one.run("create", _repo(tmp_path)) == 0

    ((command, stdin),) = one.calls
    assert command == [
        "breakglass-step", "--action", "create", "--address", "betrieb@example.test"
    ]
    password = stdin.strip()
    assert len(password) == 32 and password.isalnum() and stdin.endswith("\n")
    assert password not in " ".join(command), "not in the command line"
    # The terminal shows it once, after the container, and nothing else does.
    assert one.tty.getvalue().count(password) == 1
    assert one.events == ["tty", "container"]
    captured = capsys.readouterr()
    assert password not in captured.out + captured.err
    assert "Done." in captured.out and "one-shot container" in captured.out


def test_rotate_hands_a_new_password_over_the_same_way(monkeypatch, config, tmp_path, capsys):
    one = _one_shot(monkeypatch, config)
    assert one.run("rotate", _repo(tmp_path)) == 0
    ((command, stdin),) = one.calls
    assert command == ["breakglass-step", "--action", "rotate"]
    assert one.tty.getvalue().count(stdin.strip()) == 1
    assert "rotated" in one.tty.getvalue()


@pytest.mark.parametrize("code, expected", [(1, 1), (2, 2), (3, 1), (125, 1)])
def test_a_failed_container_shows_no_password(
    monkeypatch, config, tmp_path, capsys, code, expected
):
    one = _one_shot(monkeypatch, config, code=code, err="Refused: no\n")
    assert one.run("create", _repo(tmp_path)) == expected
    ((_, stdin),) = one.calls
    assert one.tty.getvalue() == "", "a password Keycloak does not hold is not shown"
    captured = capsys.readouterr()
    assert stdin.strip() not in captured.out + captured.err
    assert "Refused: no" in captured.err


def test_a_password_that_is_in_force_is_shown_although_a_later_step_failed(
    monkeypatch, config, tmp_path, capsys
):
    err = "Refused: the new password is set, but x; run 'rotate' again\n"
    one = _one_shot(monkeypatch, config, code=bg.PASSWORD_SET_EXIT, err=err)
    assert one.run("rotate", _repo(tmp_path)) == 2
    ((_, stdin),) = one.calls
    assert one.tty.getvalue().count(stdin.strip()) == 1
    assert "run 'rotate' again" in capsys.readouterr().err


def test_without_a_terminal_the_container_is_not_started(monkeypatch, config, tmp_path, capsys):
    one = _one_shot(monkeypatch, config, tty=None)
    assert one.run("create", _repo(tmp_path)) == 2
    assert one.calls == [], "nothing was started"
    assert "no terminal" in capsys.readouterr().err


def test_the_test_password_file_gets_the_password_the_container_was_given(
    monkeypatch, config, tmp_path, target
):
    one = _one_shot(monkeypatch, config, tty=None)
    assert one.run("create", _repo(tmp_path), test_file=target) == 0
    ((_, stdin),) = one.calls
    assert target.read_text(encoding="ascii") == stdin
    assert _mode(target) == 0o600


def test_a_failed_container_removes_the_test_password_file_again(
    monkeypatch, config, tmp_path, target
):
    one = _one_shot(monkeypatch, config, tty=None, code=1)
    assert one.run("create", _repo(tmp_path), test_file=target) == 1
    assert not target.exists()


def test_the_step_sets_the_password_it_was_given_and_shows_nothing(
    monkeypatch, realm, config, keys, records, capsys
):
    from lib import keycloak_role_sync as kcs
    from lib import service_accounts

    monkeypatch.setattr(
        service_accounts, "_connection", lambda tree, config_dir: ("https://k.test", None, "x", {})
    )
    monkeypatch.setattr(kcs, "_wait_for_keycloak", lambda *args, **kwargs: None)
    monkeypatch.setattr(rs, "MasterAdmin", lambda *a: type("M", (), {"call": realm.call})())
    password = "Ab3" * 10 + "Zz"

    assert bg.run_step("create", {}, config, address="betrieb@example.test",
                       password=password) == 0  # fmt: skip
    assert realm.passwords[GLASS] == password
    assert bg.recorded_ids(records) == frozenset({GLASS})
    captured = capsys.readouterr()
    assert password not in captured.out + captured.err

    other = "Cd4" * 10 + "Yy"
    assert bg.run_step("rotate", {}, config, password=other) == 0
    assert realm.passwords[GLASS] == other
    assert other not in "".join(capsys.readouterr())


@pytest.mark.parametrize("password", [None, "", "short", "x" * 33, "a" * 31 + "!", "a b" * 11])
def test_the_step_refuses_a_password_that_is_not_one_the_command_makes(
    monkeypatch, realm, config, capsys, password
):
    from lib import service_accounts

    monkeypatch.setattr(
        service_accounts, "_connection", lambda *a: pytest.fail("Keycloak was reached")
    )
    assert bg.run_step("create", {}, config, address="betrieb@example.test",
                       password=password) == 2  # fmt: skip
    assert "standard input" in capsys.readouterr().err


def test_the_step_ends_with_its_own_status_when_the_password_is_in_force_but_the_record_fails(
    monkeypatch, realm, config, keys, records, capsys
):
    from lib import keycloak_role_sync as kcs
    from lib import service_accounts

    monkeypatch.setattr(
        service_accounts, "_connection", lambda tree, config_dir: ("https://k.test", None, "x", {})
    )
    monkeypatch.setattr(kcs, "_wait_for_keycloak", lambda *args, **kwargs: None)
    monkeypatch.setattr(rs, "MasterAdmin", lambda *a: type("M", (), {"call": realm.call})())
    password = "Ef5" * 10 + "Xx"
    assert bg.run_step("create", {}, config, address="betrieb@example.test",
                       password=password) == 0  # fmt: skip

    def refuse(*args, **kwargs):
        raise bg.BreakglassError("the record of the emergency account cannot be written: x")

    monkeypatch.setattr(bg, "_store", refuse)
    again = "Gh6" * 10 + "Ww"
    assert bg.run_step("rotate", {}, config, password=again) == bg.PASSWORD_SET_EXIT
    assert realm.passwords[GLASS] == again
    assert "run 'rotate' again" in capsys.readouterr().err


def test_the_step_reads_its_password_from_a_pipe_only(monkeypatch, config, tmp_path, capsys):
    import argparse

    from lib import cli

    seen: list[dict] = []
    monkeypatch.setattr(
        bg, "run_step", lambda action, tree, config_dir, **kwargs: seen.append(kwargs) or 0
    )
    args = argparse.Namespace(
        config_dir=str(config), repo_root=str(tmp_path), action="rotate", address=None,
        correlation_id=None,
    )
    monkeypatch.setattr(sys, "stdin", io.StringIO("Ij7" * 10 + "Vv\n"))
    assert cli.cmd_breakglass_step(args) == 0
    assert seen[0]["password"] == "Ij7" * 10 + "Vv"

    class Terminal(io.StringIO):
        def isatty(self) -> bool:
            return True

    monkeypatch.setattr(sys, "stdin", Terminal("typed\n"))
    assert cli.cmd_breakglass_step(args) == 2
    assert "not a terminal" in capsys.readouterr().err
    assert len(seen) == 1


CHECKOUT = Path(__file__).resolve().parents[2]


def test_the_container_reads_standard_input_only_when_it_is_asked_to(tmp_path):
    root = {"COMPOSE_PROJECT_NAME": "papaia"}
    command = ["breakglass-step", "--action", "rotate"]
    plain = keycloak_admin_path.oneshot_argv(root, tmp_path, CHECKOUT, command)
    piped = keycloak_admin_path.oneshot_argv(root, tmp_path, CHECKOUT, command, stdin=True)
    assert "--interactive" not in plain
    assert "--interactive" in piped and piped[:4] == ["docker", "run", "--rm", "--interactive"]
    assert [a for a in piped if a != "--interactive"] == plain


def test_run_output_hands_the_value_to_the_container_on_standard_input_only(tmp_path):
    calls: list[tuple[list[str], dict]] = []

    def runner(argv, **kwargs):
        calls.append((argv, kwargs))
        return type("Done", (), {"returncode": 0, "stdout": "o", "stderr": ""})()

    root = {"COMPOSE_PROJECT_NAME": "papaia"}
    command = ["breakglass-step", "--action", "rotate"]
    result = keycloak_admin_path.run_output(
        root, tmp_path, CHECKOUT, command, runner=runner, stdin="secret-value\n"
    )
    assert result == (0, "o", "")
    (argv, kwargs), = calls
    assert kwargs["input"] == "secret-value\n" and "--interactive" in argv
    assert "secret-value" not in " ".join(argv)
    keycloak_admin_path.run_output(root, tmp_path, CHECKOUT, command, runner=runner)
    assert "input" not in calls[1][1] and "--interactive" not in calls[1][0]
