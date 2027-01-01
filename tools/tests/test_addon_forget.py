"""What `addon uninstall` and `addon forget` do about the names of an add-on
(lib/addon_forget.py, lib/sh/addon.sh).

Keycloak is a fake that holds roles and clients; the state files, the audit outbox and the
uninstall journal are the real ones in a temporary configuration directory.
"""

from __future__ import annotations

import argparse
import dataclasses
import io
import json
import shutil
import subprocess
import sys
import urllib.error
import urllib.parse
from pathlib import Path

import pytest
import yaml

TOOLS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS))

from lib import addon_forget as af  # noqa: E402
from lib import (  # noqa: E402
    addon_names,
    catalog_state,
    cli_addon,
    client_bounds,
    name_layers,
    realm_sync,
    uninstall_journal,
)
from lib import keycloak_role_sync as kcs  # noqa: E402

SH = TOOLS / "lib" / "sh"
BASH = shutil.which("bash")

# ─── fixtures ────────────────────────────────────────────────────────────


def _role(name: str, owner: str | None, *, managed: bool = True) -> dict:
    attributes = {}
    if managed:
        attributes = {"papaia.managed": ["true"], "papaia.owner": [owner]}
    return {"name": name, "attributes": attributes}


class Realm:
    """The realm's Admin API as far as this module calls it."""

    def __init__(self) -> None:
        self.roles: dict[str, dict] = {}
        self.clients: list[dict] = []
        self.users: dict[str, list[str]] = {}
        self.groups: dict[str, list[str]] = {}
        self.composites: dict[str, list[str]] = {}
        self.deleted: list[str] = []
        self.down = False
        self.refuse: set[str] = set()

    def add(self, name: str, owner: str | None, *, managed: bool = True) -> None:
        self.roles[name] = _role(name, owner, managed=managed)

    def client(self, client_id: str, owner: str) -> None:
        """A client the realm sync manages for `owner`."""
        self.clients.append(
            {"id": f"uid-{client_id}", "clientId": client_id,
             "attributes": {"papaia.managed": "true", "papaia.owner": owner}}
        )

    def imported(self, *client_ids: str) -> None:
        """Clients the core imported from export files: no mark."""
        self.clients += [{"id": f"uid-{c}", "clientId": c} for c in client_ids]

    def client_ids(self) -> list[str]:
        return sorted(c["clientId"] for c in self.clients)

    def call(self, method: str, path: str, body: object = None):
        assert not self.down
        route = urllib.parse.urlsplit(path).path.split("/")[1:]
        if method == "GET" and route == ["roles"]:
            return list(self.roles.values())
        if method == "GET" and route == ["clients"]:
            return list(self.clients)
        name = urllib.parse.unquote(route[1])
        if method == "DELETE" and route[0] == "clients":
            if name in self.refuse:
                raise urllib.error.HTTPError(path, 403, "Forbidden", {}, None)
            (client,) = [c for c in self.clients if c["id"] == name]
            self.clients.remove(client)
            self.deleted.append(client["clientId"])
            return None
        if method == "GET" and route[2:] == ["composites", "realm"]:
            return [{"name": n} for n in self.composites[name]]
        if method == "GET" and route[2:] == ["users"]:
            return [{"username": u} for u in self.users.get(name, [])]
        if method == "GET" and route[2:] == ["groups"]:
            return [{"path": g} for g in self.groups.get(name, [])]
        assert method == "DELETE" and len(route) == 2, (method, path)
        if name in self.refuse:
            raise urllib.error.HTTPError(path, 403, "Forbidden", {}, None)
        del self.roles[name]
        self.deleted.append(name)
        return None


class World:
    """A configuration directory with its add-ons."""

    def __init__(self, tmp_path: Path) -> None:
        self.tmp = tmp_path
        self.config = tmp_path / "config"
        self.repo = tmp_path / "repo"
        self.config.mkdir()
        self.repo.mkdir()
        (self.config / ".env").write_text("COMPOSE_PROFILES=\n", encoding="utf-8")
        template = self.repo / client_bounds._TEMPLATE
        template.parent.mkdir(parents=True)
        template.write_text(
            '{"clients": [{"clientId": "librechat"}, {"clientId": "mcp-qdrant-ingest"}]}',
            encoding="utf-8",
        )
        self.entries: dict[str, dict] = {}
        self.realm = Realm()
        self.registry = Registry()
        self.plan = tmp_path / "plan.json"
        self._save()

    def _save(self) -> None:
        (self.config / "deployment.yaml").write_text(
            yaml.safe_dump({"addons": list(self.entries.values())}), encoding="utf-8"
        )

    def install(self, name: str, *entries: dict, active: bool = True) -> dict:
        checkout = self.tmp / "addons" / name
        checkout.mkdir(parents=True)
        manifest = {"name": name, "exposes": list(entries)}
        (checkout / "papaia-app.yaml").write_text(yaml.safe_dump(manifest), encoding="utf-8")
        self.entries[name] = {"name": name, "path": str(checkout), "active": active}
        self._save()
        return manifest

    def install_entry(self, name: str, checkout: Path) -> None:
        """Register a checkout that is there already."""
        self.entries[name] = {"name": name, "path": str(checkout), "active": True}
        self._save()

    def export(self, name: str, *client_ids: str, by_hand: bool = False) -> None:
        """Give the installed add-on export files: imported by the core, or by hand."""
        checkout = self.tmp / "addons" / name
        manifest = yaml.safe_load((checkout / "papaia-app.yaml").read_text(encoding="utf-8"))
        integration = manifest.setdefault("integration", {}).setdefault("keycloak", {})
        for client_id in client_ids:
            (checkout / f"{client_id}.json").write_text(
                json.dumps({"clientId": client_id}), encoding="utf-8"
            )
            integration.setdefault("clients", []).append(f"{client_id}.json")
            if not by_hand:
                integration.setdefault("client_secrets", {})[f"{client_id}.json"] = {
                    "secret_env": "CLIENT_SECRET"
                }
        (checkout / "papaia-app.yaml").write_text(yaml.safe_dump(manifest), encoding="utf-8")

    def uninstall(self, name: str) -> None:
        """What `addon-uninstall` does that matters here."""
        manifest = af.manifest_of(self.entries[name], self.repo)[0]
        with realm_sync.AuditLog(
            realm_sync.audit_path(self.config), realm_sync.new_correlation_id(),
            writer=af.WRITER,
        ) as audit:
            af.hold(self.config, self.repo, name, manifest, audit)
        uninstall_journal.record(self.config, name, [])
        del self.entries[name]
        self._save()

    def synced(self, name: str) -> None:
        uninstall_journal.done(self.config, uninstall_journal.REALM, {name})

    def settle(self, name: str, *, delete: bool) -> int:
        return af.settle(self.config, self.repo, name, self.plan, delete=delete, people=False)

    def review(self, name: str, *, people: bool = False) -> int:
        return af.review(self.config, self.repo, name, self.plan, people=people)

    def forget(self, name: str, *, apply: bool) -> int:
        return af.forget(self.config, self.repo, name, apply=apply)

    def tombstone(self, name: str) -> name_layers.Tombstone:
        return af.tombstones(self.config)[name]

    def audit(self) -> list[dict]:
        path = realm_sync.audit_path(self.config)
        if not path.is_file():
            return []
        return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]

    def state(self, path: Path, document: dict, mode: int = 0o600) -> None:
        with name_layers.lock(self.config):
            name_layers.write_state(self.config, path, document, mode=mode)


class Registry:
    """Docker as `forget` asks it about papaia-connect: the running registry, its database
    volume and `remove-service` with the output of papaia-connect 0.3.0."""

    PLANNED = "2 accounts, 2 credentials, 1 mandates, 1 accounts unbound, 0 holds"

    def __init__(self) -> None:
        self.image = "ghcr.io/fidonis/papaia-connect:0.3.0@sha256:00"
        self.running = True
        self.volume = False
        self.holds: set[str] = set()  # services it holds something of
        self.configured: set[str] = set()
        self.fails = False  # the confirmed removal is refused
        self.keeps = False  # it reports the removal and keeps what it holds
        self.calls: list[tuple[list[str], dict]] = []

    def __call__(self, argv: list[str], **kwargs: object) -> subprocess.CompletedProcess:
        self.calls.append((list(argv), dict(kwargs.get("env") or {})))
        if argv[1:3] == ["volume", "ls"]:
            return self._done("papaia_connect-db\n" if self.volume else "")
        if argv[1] == "ps":
            return self._done("c0ffee\n" if self.running else "")
        if argv[1] == "inspect":
            return self._done(f"{self.image}\n")
        assert argv[1] == "exec"
        service = argv[argv.index("remove-service") + 1]
        nothing = f"nothing to remove for service {service}\n"
        if "--dry-run" in argv:
            if service not in self.holds:
                return self._done(nothing)
            lines = [
                f"dry run, nothing removed: {self.PLANNED}",
                "  remove account 0a1b2c3d",
                "  remove account 4e5f6a7b",
                "  take the service from account 8c9d0e1f",
            ]
            if service in self.configured:
                lines.append(f"a confirmed run is refused: {service} is still configured")
            lines.append("to remove: add --confirm --operator NAME --reason TEXT")
            return self._done("\n".join(lines) + "\n")
        if self.fails:
            return self._done("not removed: database not reachable (OSError)\n", 1)
        if not self.keeps:
            self.holds.discard(service)
        return self._done(f"removed: {self.PLANNED}\n")

    @staticmethod
    def _done(stdout: str, code: int = 0) -> subprocess.CompletedProcess:
        return subprocess.CompletedProcess([], code, stdout, "")

    def removals(self) -> list[list[str]]:
        return [argv for argv, _ in self.calls if "--confirm" in argv]


@pytest.fixture
def world(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> World:
    made = World(tmp_path)
    monkeypatch.setattr(af, "_docker", made.registry)

    def admin_call(tree, config_dir):
        if made.realm.down:
            raise af.Unavailable("Keycloak does not answer")
        return made.realm.call

    monkeypatch.setattr(af, "admin_call", admin_call)
    monkeypatch.setattr(af.keycloak_admin_path, "needs_oneshot", lambda root: False)
    monkeypatch.setattr(af.envtree, "load_config_dir_tree", lambda *a: {})
    return made


def _exposes(*roles: str, audience: str | None = None, accounts: tuple[str, ...] = ()) -> dict:
    entry: dict = {"id": "e", "roles": [{"name": r} for r in roles]}
    if audience:
        entry["audience"] = audience
    if accounts:
        entry["service_accounts"] = [{"id": a} for a in accounts]
    return entry


def _acme(world: World) -> None:
    """A third-party add-on with two roles, one assigned, and its client."""
    world.install("acme-crm", _exposes("acme-crm-user", "acme-crm-admin",
                                       audience="mcp-acme-crm"))
    world.realm.add("acme-crm-user", "acme-crm")
    world.realm.add("acme-crm-admin", "acme-crm")
    world.realm.users["acme-crm-user"] = ["alice", "bob"]
    world.realm.groups["acme-crm-user"] = ["/sales"]


# ─── which roles may go ──────────────────────────────────────────────────


def test_declared_and_referred_names() -> None:
    exposes = [
        {
            "audience": "mcp-acme",
            "roles": [{"name": "acme-user"}, {"name": "Not A Name"}],
            "ui": [{"visible_for_roles": ["espocrm-user"]}, "not a surface"],
            "service_accounts": [{"id": "svc-acme-sync", "roles": ["prefs-read"]}],
        },
        "not an entry",
    ]
    assert af.declared(exposes) == af.Names(
        frozenset({"acme-user"}), frozenset({"svc-acme-sync"}), frozenset({"mcp-acme"})
    )
    assert af.referred(exposes) == {"espocrm-user", "prefs-read"}


@pytest.mark.parametrize(
    ("module", "name", "role", "needed", "reason"),
    [
        ("acme", "papaia-admin", _role("papaia-admin", "acme"), {}, "platform role"),
        ("acme", "acme-user", _role("acme-user", "acme"), {"acme-user": "other"}, "needed by"),
        ("acme", "acme-user", _role("acme-user", None, managed=False), {}, "not marked"),
        # A manifest that names a role of the platform register does not get to delete it.
        ("acme", "flow-admin", _role("flow-admin", "flow"), {}, "naming register"),
        ("acme", "other-user", _role("other-user", "other"), {}, "created for other"),
        ("acme", "acme-user", _role("acme-user", "acme"), {}, None),
        # Two add-ons the register names for one role: the last holder may delete it.
        ("paperless-connect", "paperless-user", _role("paperless-user", "paperless"), {}, None),
    ],
)
def test_keep_reason(module: str, name: str, role: dict, needed: dict, reason: str | None) -> None:
    found = af.keep_reason(name, role, module, realm_sync.load_register(), needed)
    if reason is None:
        assert found is None
    else:
        assert reason in found


def test_a_switched_off_addon_still_needs_its_roles(world: World) -> None:
    world.install("paperless", _exposes("paperless-user"), active=False)
    world.install("paperless-connect", _exposes("paperless-user"))

    needed = af.others(world.config, world.repo, "paperless-connect")

    assert needed.roles == {"paperless-user": "paperless"}
    assert not needed.unreadable


def test_an_unreadable_manifest_stops_every_role_deletion(world: World) -> None:
    _acme(world)
    world.install("gone", _exposes())
    shutil.rmtree(world.tmp / "addons" / "gone")

    assert world.review("acme-crm") == af.UNLISTED
    world.uninstall("acme-crm")
    world.synced("acme-crm")

    assert world.settle("acme-crm", delete=True) == 1
    assert world.realm.deleted == []
    assert world.tombstone("acme-crm").roles == ("acme-crm-admin", "acme-crm-user")


# ─── uninstall ───────────────────────────────────────────────────────────


def test_review_lists_the_roles_with_their_assignments(
    world: World, capsys: pytest.CaptureFixture
) -> None:
    _acme(world)
    world.realm.add("acme-crm-manual", None, managed=False)
    # Dropped by an earlier upgrade: found by its owner attribute.
    world.realm.add("acme-crm-old", "acme-crm")

    assert world.review("acme-crm", people=True) == af.CONFIRM

    out = capsys.readouterr().out
    assert "acme-crm-user: 2 user(s) (alice, bob), 1 group(s) (/sales)" in out
    assert json.loads(world.plan.read_text(encoding="utf-8")) == {
        "roles": ["acme-crm-admin", "acme-crm-old", "acme-crm-user"]
    }
    assert world.realm.deleted == []


def test_review_names_the_composite_roles_that_include_a_role(
    world: World, capsys: pytest.CaptureFixture
) -> None:
    _acme(world)
    world.realm.add("default-roles-papaia", None, managed=False)
    world.realm.roles["default-roles-papaia"]["composite"] = True
    world.realm.composites["default-roles-papaia"] = ["acme-crm-user"]

    assert world.review("acme-crm", people=True) == af.CONFIRM

    lines = capsys.readouterr().out.splitlines()
    (user,) = [line for line in lines if line.startswith("  acme-crm-user:")]
    assert "included in default-roles-papaia" in user


def test_review_without_a_terminal_prints_counts_only(
    world: World, capsys: pytest.CaptureFixture
) -> None:
    _acme(world)
    world.realm.add("default-roles-papaia", None, managed=False)
    world.realm.roles["default-roles-papaia"]["composite"] = True
    world.realm.composites["default-roles-papaia"] = ["acme-crm-user"]

    world.review("acme-crm")

    out = capsys.readouterr().out
    assert "2 user(s), 1 group(s), included in 1 role(s)" in out
    assert "alice" not in out and "/sales" not in out and "default-roles-papaia" not in out


def test_uninstall_deletes_only_what_the_review_listed(
    world: World, capsys: pytest.CaptureFixture
) -> None:
    """Without a list the roles stay recorded; a later run lists and deletes them."""
    _acme(world)
    world.realm.down = True
    assert world.review("acme-crm") == af.UNLISTED
    world.uninstall("acme-crm")
    world.synced("acme-crm")
    world.realm.down = False

    assert world.settle("acme-crm", delete=True) == 1
    assert world.realm.deleted == []
    assert world.tombstone("acme-crm").roles == ("acme-crm-admin", "acme-crm-user")

    assert world.review("acme-crm") == af.CONFIRM
    assert world.settle("acme-crm", delete=True) == 0
    assert world.realm.roles == {}


def test_uninstall_holds_the_name(world: World) -> None:
    _acme(world)
    world.install("paperless", _exposes("paperless-user", audience="mcp-paperless"))

    world.uninstall("acme-crm")
    world.uninstall("paperless")

    held = world.tombstone("acme-crm")
    assert held.identity == name_layers.PATH_IDENTITY
    assert held.roles == ("acme-crm-admin", "acme-crm-user")
    assert held.audiences == ("mcp-acme-crm",)
    assert not held.lifted
    # Names of the platform register only: the same source may install it again.
    assert world.tombstone("paperless").identity == name_layers.PLATFORM_IDENTITY
    assert [r["operation"] for r in world.audit()] == ["addon.hold_name"] * 2


def test_the_recorded_identity_wins(world: World) -> None:
    _acme(world)
    identity = "catalog:https://example.test/catalog.yaml#sha256:" + "a" * 64
    record = name_layers.Provenance(identity, "v1", "b" * 40, "1.0.0")
    world.state(
        name_layers.provenance_path(world.config),
        name_layers.provenance_document({"acme-crm": record}),
    )

    world.uninstall("acme-crm")

    assert world.tombstone("acme-crm").identity == identity


def test_confirmed_roles_are_deleted_and_audited(world: World) -> None:
    _acme(world)
    world.review("acme-crm")
    world.uninstall("acme-crm")
    world.synced("acme-crm")
    # Appeared after the listing: nobody saw it, so it stays.
    world.realm.add("acme-crm-late", "acme-crm")

    assert world.settle("acme-crm", delete=True) == 1

    assert world.realm.deleted == ["acme-crm-admin", "acme-crm-user"]
    assert world.tombstone("acme-crm").roles == ("acme-crm-late",)
    rows = [r for r in world.audit() if r["operation"] == "addon.delete_role"]
    assert [r["object_ref"]["id"] for r in rows] == world.realm.deleted
    assert {r["effect"] for r in rows} == {"delete"}


def test_without_consent_the_roles_stay_recorded(
    world: World, capsys: pytest.CaptureFixture
) -> None:
    _acme(world)
    world.review("acme-crm")
    world.uninstall("acme-crm")
    world.synced("acme-crm")

    assert world.settle("acme-crm", delete=False) == 0

    assert world.realm.deleted == []
    assert world.tombstone("acme-crm").roles == ("acme-crm-admin", "acme-crm-user")
    assert "addon uninstall acme-crm --delete-roles" in capsys.readouterr().err


def test_a_refused_deletion_stays_recorded(world: World) -> None:
    _acme(world)
    world.review("acme-crm")
    world.uninstall("acme-crm")
    world.synced("acme-crm")
    world.realm.refuse.add("acme-crm-admin")

    assert world.settle("acme-crm", delete=True) == 1

    assert world.tombstone("acme-crm").roles == ("acme-crm-admin",)


def test_keycloak_down_records_the_roles_and_the_next_run_deletes_them(world: World) -> None:
    _acme(world)
    record = name_layers.Provenance(name_layers.PATH_IDENTITY, "v1", "b" * 40, "1.0.0")
    world.state(
        name_layers.provenance_path(world.config),
        name_layers.provenance_document({"acme-crm": record}),
    )
    world.realm.down = True
    assert world.review("acme-crm") == af.UNLISTED
    world.uninstall("acme-crm")

    assert world.settle("acme-crm", delete=True) == 1
    assert world.tombstone("acme-crm").roles == ("acme-crm-admin", "acme-crm-user")
    # Installing it again asks again, whatever happened to the realm.
    assert af.provenance(world.config) == {}

    world.realm.down = False
    assert af.is_leftover(world.config, "acme-crm")
    assert world.review("acme-crm") == af.CONFIRM
    world.synced("acme-crm")
    assert world.settle("acme-crm", delete=True) == 0

    assert world.realm.roles == {}
    assert world.tombstone("acme-crm").roles == ()
    assert af.provenance(world.config) == {}


def test_a_realm_that_was_never_asked_counts_as_not_done(world: World) -> None:
    """Reported as not done; the confirmation goes all the same."""
    world.install("acme", _exposes())  # no role declared: the realm may still hold one
    record = name_layers.Provenance(name_layers.PATH_IDENTITY, "v1", "b" * 40, "1.0.0")
    world.state(
        name_layers.provenance_path(world.config),
        name_layers.provenance_document({"acme": record}),
    )
    world.realm.down = True
    assert world.review("acme") == af.UNLISTED
    world.uninstall("acme")
    world.synced("acme")

    assert world.settle("acme", delete=True) == 1

    assert af.provenance(world.config) == {}
    assert not world.tombstone("acme").lifted


def test_an_addon_that_declares_nothing_does_not_need_keycloak(world: World) -> None:
    world.install("plain")
    world.realm.down = True  # the fake admin path refuses every call
    assert world.review("plain") == af.DONE
    world.uninstall("plain")
    world.synced("plain")

    assert world.settle("plain", delete=True) == 0


def test_the_installation_register_is_emptied_and_kept(world: World) -> None:
    _acme(world)
    row = name_layers.InstalledName(
        "acme-crm-user", "role", "acme-crm", "acme-crm", "addon", name_layers.PATH_IDENTITY,
        "v1", "b" * 40, "sha256:" + "c" * 64,
    )
    path = name_layers.installation_register_path(world.config)
    world.state(path, name_layers.InstallationRegister((row,)).document(), mode=0o644)
    world.uninstall("acme-crm")
    world.synced("acme-crm")

    world.settle("acme-crm", delete=False)

    assert json.loads(path.read_text(encoding="utf-8"))["entries"] == []
    assert path.stat().st_mode & 0o777 == 0o644


def test_an_external_identity_provider_is_named_not_skipped(
    world: World, capsys: pytest.CaptureFixture
) -> None:
    _acme(world)
    (world.config / ".env").write_text("AUTH_PROVIDER=external\n", encoding="utf-8")

    assert world.review("acme-crm") == af.DONE

    out = capsys.readouterr().out
    assert "external identity provider" in out
    assert "acme-crm-user" in out
    world.uninstall("acme-crm")
    assert world.settle("acme-crm", delete=True) == 0
    assert world.realm.deleted == []


# ─── clients imported from export files ──────────────────────────────────


def test_imported_clients_leave_with_the_module_without_consent(
    world: World, capsys: pytest.CaptureFixture
) -> None:
    _acme(world)
    world.export("acme-crm", "acme-crm", "acme-crm-ui")
    world.realm.imported("acme-crm", "acme-crm-ui", "librechat")

    world.review("acme-crm")
    assert "leave the realm with it: acme-crm, acme-crm-ui" in capsys.readouterr().out
    world.uninstall("acme-crm")
    world.synced("acme-crm")

    assert world.settle("acme-crm", delete=False) == 0

    assert world.realm.client_ids() == ["librechat"]
    assert sorted(world.realm.roles) == ["acme-crm-admin", "acme-crm-user"]
    assert af.pending_clients(world.config) == {}
    rows = [r for r in world.audit() if r["operation"].endswith("delete_client")]
    assert [r["object_ref"]["id"] for r in rows] == ["acme-crm", "acme-crm-ui"]


@pytest.mark.parametrize(
    ("client_id", "reason"),
    [
        ("librechat", "a client of the platform"),
        ("mcp-qdrant-ingest", "a client of the platform"),
        ("flow-cli", "belongs to papaia-flow"),
        ("papaia-chat-relay", "a client of the platform"),
        ("admin-cli", "a client of the platform"),
        ("billing", "is not a client of acme"),
        # The longest matching module name wins: the client belongs to the other add-on.
        ("acme-crm-ui", "is not a client of acme"),
    ],
)
def test_a_client_that_is_not_the_modules_own_stays(
    world: World, capsys: pytest.CaptureFixture, client_id: str, reason: str
) -> None:
    world.install("acme", _exposes())
    world.install("acme-crm", _exposes())
    world.export("acme", client_id)
    world.realm.imported(client_id)

    world.review("acme")
    assert reason in capsys.readouterr().err
    world.uninstall("acme")
    world.synced("acme")
    assert world.settle("acme", delete=True) == 0

    assert world.realm.client_ids() == [client_id]
    assert af.pending_clients(world.config) == {}


_REPO = Path(__file__).resolve().parents[2]


@pytest.mark.parametrize(
    ("module", "client_id"),
    [
        # The exports of the first-party add-ons, checked against the shipped realm template.
        ("espocrm", "espocrm"),
        ("mediawiki", "mediawiki"),
        ("n8n", "n8n"),
        ("paperless", "paperless"),
        ("qdrant-ingest", "qdrant-ingest-ui"),
        ("papaia-studio", "papaia-studio-gateway"),
    ],
)
def test_a_first_party_export_client_goes_with_its_addon(
    world: World, module: str, client_id: str
) -> None:
    world.install(module, _exposes())
    needed = af.others(world.config, _REPO, module)

    assert af.split_clients(world.config, _REPO, module, [client_id], needed) == ([client_id], {})


def test_a_client_of_the_realm_template_stays_with_the_addon_that_exports_it(
    world: World,
) -> None:
    world.install("qdrant-ingest", _exposes())
    needed = af.others(world.config, _REPO, "qdrant-ingest")

    gone, kept = af.split_clients(
        world.config, _REPO, "qdrant-ingest", ["mcp-qdrant-ingest"], needed
    )

    assert gone == [] and kept == {"mcp-qdrant-ingest": "a client of the platform"}


def test_an_uninstalled_addon_is_not_taken_away_again(world: World) -> None:
    world.install("base", _exposes())
    world.install("user", _exposes())
    (world.tmp / "addons" / "user" / "papaia-app.yaml").write_text(
        yaml.safe_dump({"name": "user", "requires": {"addons": ["base"]}}), encoding="utf-8"
    )
    args = argparse.Namespace(
        config_dir=str(world.config), repo_root=str(world.repo), name="base", force=False
    )
    assert cli_addon.cmd_addon_dependents(args) == 2

    world.uninstall("base")  # with --force

    assert cli_addon.cmd_addon_dependents(args) == 0


def test_no_other_addon_takes_a_client_a_held_name_left_behind(
    world: World, capsys: pytest.CaptureFixture
) -> None:
    world.install("acme-crm", _exposes())
    world.uninstall("acme-crm")
    world.install("acme", _exposes())
    world.export("acme", "acme-crm-ui")
    env = world.config / "addons" / "acme" / ".env"
    env.parent.mkdir(parents=True)
    env.write_text("CLIENT_SECRET=canary-client-value-1\n", encoding="utf-8")

    assert kcs.addon_clients(world.config, world.repo) == []
    assert "is not a client of acme" in capsys.readouterr().err


def test_without_the_held_names_only_the_module_s_own_id_is_imported(
    world: World, capsys: pytest.CaptureFixture
) -> None:
    world.install("acme")
    world.export("acme", "acme", "acme-crm-ui")
    env = world.config / "addons" / "acme" / ".env"
    env.parent.mkdir(parents=True)
    env.write_text("CLIENT_SECRET=canary-client-value-1\n", encoding="utf-8")
    path = name_layers.tombstones_path(world.config)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("{", encoding="utf-8")
    path.chmod(0o600)

    assert [c["clientId"] for c in kcs.addon_clients(world.config, world.repo)] == ["acme"]
    assert "acme-crm-ui.json: the names uninstalled add-ons hold" in capsys.readouterr().err


def test_an_uninstalled_addon_is_confirmed_again_and_held_until_forget(world: World) -> None:
    """What uninstall leaves, read by the check of an install."""
    entry = _exposes("acme-user")
    world.install("acme", entry)
    checkout = world.tmp / "addons" / "acme"
    manifest = {
        "name": "acme",
        "requires": {"addon_api": [addon_names.CONTRACT_GENERATION]},
        "exposes": [entry],
    }
    (checkout / "papaia-app.yaml").write_text(yaml.safe_dump(manifest), encoding="utf-8")

    def check() -> addon_names.Review:
        return addon_names.review(world.config, world.repo, "acme", checkout, manifest)

    def confirm(offer: addon_names.Offer) -> None:
        with addon_names.writing(world.config, required=True) as writer:
            writer.record(offer, offer.confirmation, "install")

    confirm(check().offer)
    assert not check().required
    world.uninstall("acme")
    assert world.settle("acme", delete=True) == 0

    # A local directory is a weak source: the name stays held until `forget` (ADR 0049).
    again = check()
    assert again.required
    assert "addon forget acme" in "".join(again.refusals)
    assert world.forget("acme", apply=True) == 0
    assert check().required and not check().refusals

    # Installed from a catalog: that source may install it again, a directory may not.
    catalog_identity = "catalog:https://example.test/c.git#0123456789abcdef"
    world.install_entry("acme", checkout)
    confirm(dataclasses.replace(again.offer, identity=catalog_identity))
    world.uninstall("acme")
    assert world.settle("acme", delete=True) == 0
    held = af.tombstones(world.config)
    assert name_layers.tombstone_refusal(held, "acme", catalog_identity) is None
    assert check().refusals


def test_a_client_another_addon_brings_stays(world: World) -> None:
    world.install("acme", _exposes())
    world.install("zeta", _exposes())
    world.export("acme", "acme-shared")
    world.export("zeta", "acme-shared", by_hand=True)
    world.realm.imported("acme-shared")

    world.review("acme")
    world.uninstall("acme")
    world.synced("acme")
    world.settle("acme", delete=True)

    assert world.realm.client_ids() == ["acme-shared"]


def test_an_unreadable_export_of_another_addon_keeps_every_client(world: World) -> None:
    world.install("acme", _exposes())
    world.install("zeta", _exposes())
    world.export("acme", "acme")
    world.export("zeta", "zeta")
    (world.tmp / "addons" / "zeta" / "zeta.json").unlink()
    world.realm.imported("acme")

    world.review("acme")
    world.uninstall("acme")
    world.synced("acme")

    assert world.settle("acme", delete=False) == 1
    assert world.realm.client_ids() == ["acme"]
    assert af.pending_clients(world.config) == {"acme": ["acme"]}


def test_a_client_the_core_manages_for_another_module_stays(world: World) -> None:
    world.install("acme", _exposes())
    world.export("acme", "acme")
    world.realm.client("acme", "other")

    world.review("acme")
    world.uninstall("acme")
    world.synced("acme")

    assert world.settle("acme", delete=False) == 0
    assert world.realm.client_ids() == ["acme"]
    assert af.pending_clients(world.config) == {}


def test_keycloak_down_keeps_the_clients_pending_until_a_later_run(
    world: World, capsys: pytest.CaptureFixture
) -> None:
    world.install("acme", _exposes())
    world.export("acme", "acme")
    world.realm.imported("acme")
    world.realm.down = True
    world.review("acme")
    world.uninstall("acme")
    world.synced("acme")

    assert world.settle("acme", delete=False) == 1
    assert af.pending_clients(world.config) == {"acme": ["acme"]}
    assert "papaia-ctl addon uninstall acme' to remove them" in capsys.readouterr().err

    world.realm.down = False
    assert world.forget("acme", apply=True) == af.REFUSED
    assert world.review("acme") == af.DONE
    assert world.settle("acme", delete=False) == 0
    assert world.realm.client_ids() == []
    assert world.forget("acme", apply=True) == af.DONE


def test_a_refused_client_deletion_stays_pending(world: World) -> None:
    world.install("acme", _exposes())
    world.export("acme", "acme")
    world.realm.imported("acme")
    world.realm.refuse.add("uid-acme")
    world.review("acme")
    world.uninstall("acme")
    world.synced("acme")

    assert world.settle("acme", delete=False) == 1
    assert af.pending_clients(world.config) == {"acme": ["acme"]}


def test_a_client_imported_by_hand_is_only_named(
    world: World, capsys: pytest.CaptureFixture
) -> None:
    world.install("acme", _exposes())
    world.export("acme", "acme", by_hand=True)
    world.realm.imported("acme")

    world.review("acme")
    assert "'acme' was imported by hand" in capsys.readouterr().err
    world.uninstall("acme")
    world.synced("acme")
    world.settle("acme", delete=True)

    assert world.realm.client_ids() == ["acme"]
    assert not af.clients_path(world.config).exists()


def test_a_broken_state_file_stops_before_anything_is_removed(world: World) -> None:
    _acme(world)
    path = name_layers.tombstones_path(world.config)
    path.parent.mkdir(parents=True)
    path.write_text("{", encoding="utf-8")

    assert world.review("acme-crm") == af.REFUSED


# ─── forget ──────────────────────────────────────────────────────────────


def _uninstalled_acme(world: World, *, delete: bool = True) -> None:
    _acme(world)
    world.review("acme-crm")
    world.uninstall("acme-crm")
    world.synced("acme-crm")
    world.settle("acme-crm", delete=delete)


def test_a_name_outside_the_naming_rule_is_held_and_released(world: World) -> None:
    world.install("acme_tools", _exposes())
    world.uninstall("acme_tools")

    assert not world.tombstone("acme_tools").lifted
    assert world.forget("acme_tools", apply=True) == af.DONE
    assert world.tombstone("acme_tools").lifted
    assert world.forget("../acme", apply=True) == af.DONE  # nothing is held under a path


def test_a_role_only_the_realm_knows_can_still_be_deleted(world: World) -> None:
    world.install("acme", _exposes())
    world.realm.down = True
    world.review("acme")
    world.uninstall("acme")
    world.synced("acme")
    world.settle("acme", delete=False)
    world.realm.down = False
    # Dropped by an upgrade before the uninstall: neither the tombstone nor a record has it.
    world.realm.add("acme-old", "acme")
    assert world.forget("acme", apply=True) == af.REFUSED

    assert world.review("acme") == af.CONFIRM
    assert world.settle("acme", delete=True) == 0

    assert world.realm.deleted == ["acme-old"]
    assert world.forget("acme", apply=True) == af.DONE


def test_forget_refuses_an_installed_addon(world: World) -> None:
    _acme(world)

    assert world.forget("acme-crm", apply=True) == af.REFUSED


def test_forget_without_a_held_name_changes_nothing(world: World) -> None:
    assert world.forget("acme-crm", apply=False) == af.DONE


def test_forget_refuses_while_the_realm_holds_roles(
    world: World, capsys: pytest.CaptureFixture
) -> None:
    _uninstalled_acme(world, delete=False)

    assert world.forget("acme-crm", apply=True) == af.REFUSED

    assert "--delete-roles' first" in capsys.readouterr().err
    assert world.realm.deleted == []
    assert not world.tombstone("acme-crm").lifted


def test_forget_refuses_while_the_realm_holds_clients(world: World) -> None:
    _uninstalled_acme(world)
    world.realm.client("mcp-acme-crm", "acme-crm")

    assert world.forget("acme-crm", apply=True) == af.REFUSED
    assert not world.tombstone("acme-crm").lifted


def test_forget_refuses_when_the_realm_cannot_be_asked(world: World) -> None:
    _uninstalled_acme(world)
    world.realm.down = True

    assert world.forget("acme-crm", apply=True) == af.REFUSED
    assert not world.tombstone("acme-crm").lifted


def test_forget_removes_the_settings_and_releases_the_name(
    world: World, capsys: pytest.CaptureFixture
) -> None:
    world.install(
        "acme-crm",
        _exposes("acme-crm-user", audience="mcp-acme-crm", accounts=("svc-acme-crm-sync",)),
    )
    bundle = world.config / "addons" / "acme-crm"
    bundle.mkdir(parents=True)
    (bundle / ".env").write_text("SECRET=x\n", encoding="utf-8")
    azp = world.config / "security" / "addon-azp" / "mcp-acme-crm"
    azp.mkdir(parents=True)
    keys = world.config / "security" / "service-accounts" / "svc-acme-crm-sync"
    keys.mkdir(parents=True)
    world.uninstall("acme-crm")
    uninstalled_at = world.tombstone("acme-crm").changed_at
    capsys.readouterr()

    # The realm sync has not reported yet; the realm itself holds nothing.
    assert world.forget("acme-crm", apply=False) == af.CONFIRM
    assert bundle.is_dir() and azp.is_dir() and keys.is_dir()
    assert str(bundle) in capsys.readouterr().out

    assert world.forget("acme-crm", apply=True) == af.DONE

    assert not bundle.exists() and not azp.exists() and not keys.exists()
    held = world.tombstone("acme-crm")
    assert held.lifted and held.changed_at > uninstalled_at
    assert (held.roles, held.service_accounts, held.audiences) == ((), (), ())
    assert uninstall_journal.pending(world.config, uninstall_journal.REALM) == {}
    assert "addon.forget_name" in [r["operation"] for r in world.audit()]
    assert name_layers.tombstone_refusal(
        af.tombstones(world.config), "acme-crm", "catalog:https://x.test#unsigned"
    ) is None


def test_a_forget_that_cannot_delete_a_folder_keeps_the_records(
    world: World, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    """Deleted before the records go, so a second run starts from what the first one had."""
    world.install("acme-crm", _exposes("acme-crm-user"))
    bundle = world.config / "addons" / "acme-crm"
    bundle.mkdir(parents=True)
    world.uninstall("acme-crm")
    dropped: list[str] = []
    drop = addon_names.Writer.restore

    def restore(self, module, *args):
        dropped.append(module)
        return drop(self, module, *args)

    def refuse(path):
        raise PermissionError(13, "Permission denied", str(path))

    monkeypatch.setattr(addon_names.Writer, "restore", restore)
    with monkeypatch.context() as patched:
        patched.setattr(af.shutil, "rmtree", refuse)
        assert world.forget("acme-crm", apply=True) == af.REFUSED

    assert dropped == [] and not world.tombstone("acme-crm").lifted
    assert "Permission denied" in capsys.readouterr().err

    assert world.forget("acme-crm", apply=True) == af.DONE
    assert dropped == ["acme-crm"] and not bundle.exists()
    assert world.tombstone("acme-crm").lifted


def test_forget_keeps_what_another_addon_serves(world: World) -> None:
    world.install("paperless", _exposes(audience="mcp-paperless"))
    world.install("paperless-connect", _exposes(audience="mcp-paperless"))
    azp = world.config / "security" / "addon-azp" / "mcp-paperless"
    azp.mkdir(parents=True)
    world.uninstall("paperless-connect")

    assert world.forget("paperless-connect", apply=True) == af.DONE
    assert azp.is_dir()


def _with_account(world: World, *, connect: bool = True, name: str = "acme-crm") -> None:
    """An uninstalled add-on with a service account, on a host with or without connect."""
    world.install(name, _exposes(accounts=(f"svc-{name}-sync",)))
    password = "not-a-real-password"
    env = world.config / "infra" / "connect" / ".env"
    env.parent.mkdir(parents=True)
    env.write_text(f"CONNECT_OWNER_DB_PASSWORD={password}\n", encoding="utf-8")
    if connect:
        (world.config / ".env").write_text("COMPOSE_PROFILES=connect\n", encoding="utf-8")
    world.uninstall(name)


def test_forget_has_papaia_connect_remove_the_service(
    world: World, capsys: pytest.CaptureFixture
) -> None:
    _with_account(world)
    world.registry.holds.add("acme-crm")

    assert world.forget("acme-crm", apply=False) == af.CONFIRM
    said = capsys.readouterr().out
    assert "holds the following for the service 'acme-crm' (svc-acme-crm-sync)" in said
    assert Registry.PLANNED in said and "remove account 4e5f6a7b" in said
    assert world.registry.removals() == []

    assert world.forget("acme-crm", apply=True) == af.DONE

    [removal] = world.registry.removals()
    assert removal[1:5] == ["exec", "-e", "CONNECT_MIGRATE_DB_URL", "c0ffee"]
    assert removal[removal.index("remove-service") + 1] == "acme-crm"
    assert removal[removal.index("--reason") + 1] == "papaia-ctl addon forget acme-crm"
    assert removal[removal.index("--operator") + 1]
    # The owner's login reaches that exec through the environment alone.
    for argv, env in world.registry.calls:
        assert "not-a-real-password" not in " ".join(argv)
        if argv[1] == "exec":
            assert env["CONNECT_MIGRATE_DB_URL"] == (
                "postgresql://connect_owner:not-a-real-password@connect-db:5432/connect"
            )
    said = capsys.readouterr()
    assert "not-a-real-password" not in said.out + said.err
    assert world.tombstone("acme-crm").lifted
    [row] = [r for r in world.audit() if r["operation"] == "addon.forget_connect"]
    assert (row["result"], row["effect"], row["object_ref"]["id"]) == (
        "allowed", "delete", "acme-crm"
    )


def test_forget_releases_the_name_when_papaia_connect_holds_nothing(
    world: World, capsys: pytest.CaptureFixture
) -> None:
    _with_account(world)

    assert world.forget("acme-crm", apply=False) == af.CONFIRM
    assert "holds nothing for the service 'acme-crm'" in capsys.readouterr().out
    assert world.forget("acme-crm", apply=True) == af.DONE
    assert world.registry.removals() == []
    assert "addon.forget_connect" not in [r["operation"] for r in world.audit()]


@pytest.mark.parametrize(
    ("change", "said"),
    [
        ({"running": False}, "the registry is not running; start it with 'papaia-ctl start'"),
        ({"image": "ghcr.io/fidonis/papaia-connect:0.2.0@sha256:00"}, "takes 0.3.0 or later"),
        ({"image": "registry.example/connect@sha256:00"}, "takes 0.3.0 or later"),
        ({"configured": {"acme-crm"}}, "take it out of CONNECT_SERVICE_CLIENTS"),
    ],
)
def test_forget_keeps_the_name_while_papaia_connect_cannot_remove_the_service(
    world: World, capsys: pytest.CaptureFixture, change: dict, said: str
) -> None:
    _with_account(world)
    world.registry.holds.add("acme-crm")
    for key, value in change.items():
        setattr(world.registry, key, value)

    for apply in (False, True):
        assert world.forget("acme-crm", apply=apply) == af.REFUSED
        error = capsys.readouterr().err
        assert said in error
        assert "The name stays held. It came from a local directory" in error
        assert "Nothing was changed." in error
    assert world.registry.removals() == []
    assert not world.tombstone("acme-crm").lifted
    if "image" in change:  # an older image would start the service on the unknown command
        assert not [argv for argv, _ in world.registry.calls if argv[1] == "exec"]


@pytest.mark.parametrize("failure", ["fails", "keeps"])
def test_a_repeated_forget_finishes_after_a_removal_that_did_not(
    world: World, capsys: pytest.CaptureFixture, failure: str
) -> None:
    _with_account(world)
    bundle = world.config / "addons" / "acme-crm"
    bundle.mkdir(parents=True)
    world.registry.holds.add("acme-crm")
    setattr(world.registry, failure, True)

    assert world.forget("acme-crm", apply=True) == af.REFUSED
    error = capsys.readouterr().err
    assert "run this again" in error
    assert not world.tombstone("acme-crm").lifted and bundle.is_dir()
    [row] = [r for r in world.audit() if r["operation"] == "addon.forget_connect"]
    assert (row["result"], row["error_code"]) == ("error", "connect_removal_failed")

    setattr(world.registry, failure, False)
    assert world.forget("acme-crm", apply=True) == af.DONE
    assert world.tombstone("acme-crm").lifted and not bundle.exists()


def test_forget_without_the_profile_connect(
    world: World, capsys: pytest.CaptureFixture
) -> None:
    _with_account(world, connect=False)
    # Its database is still there: it may hold bindings from the time the profile was on.
    world.registry.volume = True
    assert world.forget("acme-crm", apply=True) == af.REFUSED
    assert "the profile connect is off, but its database is still there" in capsys.readouterr().err
    assert not world.tombstone("acme-crm").lifted

    # It never ran here: nothing can be held.
    world.registry.volume = False
    assert world.forget("acme-crm", apply=True) == af.DONE
    assert not [argv for argv, _ in world.registry.calls if argv[1] == "exec"]


def test_forget_removes_no_service_of_the_platform_for_an_add_on_of_that_name(
    world: World,
) -> None:
    """papaia-connect files Flow's accounts under `flow`; an add-on called `flow` has none."""
    _with_account(world, name="flow")
    world.registry.holds.add("flow")

    assert world.forget("flow", apply=True) == af.DONE
    assert world.registry.calls == []
    assert world.registry.holds == {"flow"}


@pytest.mark.parametrize(
    ("module", "service"),
    [
        ("acme-crm", "acme-crm"),
        ("papaia-flow", "flow"),
        ("papaia-studio", "studio"),
        ("flow", None),
        ("papaia-acme", None),
    ],
)
def test_the_service_papaia_connect_knows_a_module_by(module: str, service: str | None) -> None:
    assert af.connect_service(module) == service


def test_the_admin_step_reports_instead_of_failing(
    world: World, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    world.realm.down = True
    request = {
        "action": "list", "module": "acme-crm", "candidates": [], "needed": {}, "exports": []
    }
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(request)))
    args = type("Args", (), {"config_dir": str(world.config), "repo_root": str(world.repo)})

    assert af.cmd_step(args) == 0

    answer = json.loads(capsys.readouterr().out.splitlines()[-1])
    assert answer["ok"] is False and "does not answer" in answer["error"]


def test_the_step_is_an_admin_command() -> None:
    assert af.STEP in af.keycloak_admin_path.ADMIN_COMMANDS


# ─── restore ─────────────────────────────────────────────────────────────


def _held(world: World, name: str, changed_at: int, *, lifted: bool = False) -> None:
    records = af.tombstones(world.config)
    records[name] = name_layers.Tombstone(name_layers.PATH_IDENTITY, changed_at, lifted)
    world.state(
        name_layers.tombstones_path(world.config), name_layers.tombstones_document(records)
    )


def _replace_config(world: World, *held: tuple[str, int]) -> None:
    """What unpacking a restore point does to the state: everything but state/ goes."""
    name_layers.tombstones_path(world.config).unlink()
    for name, changed_at in held:
        _held(world, name, changed_at)


def test_a_restore_keeps_the_names_held_since_the_restore_point(world: World) -> None:
    _held(world, "newer", 200)
    af.keep_for_restore(world.config)
    _replace_config(world, ("older", 100))

    af.merge_after_restore(world.config)

    assert set(af.tombstones(world.config)) == {"older", "newer"}
    assert not (world.config / "state" / "names-restore" / "names-tombstones.json").exists()
    af.merge_after_restore(world.config)  # no copy: nothing to do
    assert set(af.tombstones(world.config)) == {"older", "newer"}


def test_a_repeated_restore_keeps_the_copy_of_the_cut_off_one(world: World) -> None:
    _held(world, "newer", 200)
    af.keep_for_restore(world.config)
    _replace_config(world, ("older", 100))
    # Cut off before the merge; the second run keeps what both know.
    af.keep_for_restore(world.config)
    _replace_config(world, ("older", 100))

    af.merge_after_restore(world.config)

    assert set(af.tombstones(world.config)) == {"older", "newer"}


def test_the_cut_off_copy_counts_as_the_state_before_the_restore(world: World) -> None:
    _held(world, "acme", 200, lifted=True)  # released after the restore point was taken
    af.keep_for_restore(world.config)
    _replace_config(world, ("acme", 100))  # unpacked, then cut off
    af.keep_for_restore(world.config)
    _replace_config(world, ("acme", 100))

    af.merge_after_restore(world.config)

    # The realm of the restore point is back, so the name is held again.
    assert not af.tombstones(world.config)["acme"].lifted


def test_an_unreadable_file_does_not_stop_a_restore(
    world: World, capsys: pytest.CaptureFixture
) -> None:
    path = name_layers.tombstones_path(world.config)
    path.parent.mkdir(parents=True)
    path.write_text("{", encoding="utf-8")

    af.keep_for_restore(world.config)

    assert "may be lost by the restore" in capsys.readouterr().err


def test_a_restore_keeps_the_higher_accepted_serial(world: World) -> None:
    identity = "catalog:https://example.test/c.git#unsigned"
    world.install("acme", _exposes())
    world.uninstall("acme")
    with name_layers.lock(world.config):
        catalog_state.raise_serials(world.config, {identity: 7})
    af.keep_for_restore(world.config)
    name_layers.tombstones_path(world.config).unlink()
    path = world.config / "security" / "catalogs" / "_serials.json"
    path.unlink()  # the restore point is older
    with name_layers.lock(world.config):
        catalog_state.raise_serials(world.config, {identity: 3})

    af.merge_after_restore(world.config)

    assert catalog_state.accepted_serials(world.config) == {identity: 7}
    assert not world.tombstone("acme").lifted
    assert not list((world.config / "state" / "names-restore").glob("*.json"))


def test_a_restore_onto_a_new_host_has_nothing_to_keep(tmp_path: Path) -> None:
    af.keep_for_restore(tmp_path / "missing")

    assert not (tmp_path / "missing").exists()


# A whole restore point: its first artifact is the configuration directory.
_WHOLE_POINT = """
base="$(declare -f py_cli)"
eval "base_$base"
py_cli() {
    if [ "$1" = restore-resolve ]; then
        printf 'SNAPSHOT\\t%s\\nID\\tp1\\n' "$CONFIG_DIR/../backups/p1"
        printf 'configdir\\tc.tar.gz\\t%s\\tcore\\n' "$CONFIG_DIR"
    else
        base_py_cli "$@"
    fi
}
cmd_restore -y
"""


@pytest.mark.skipif(BASH is None, reason="bash is not available")
def test_a_whole_restore_keeps_the_names_before_the_first_archive(tmp_path: Path) -> None:
    from test_post_restore import _bash

    done, calls = _bash(tmp_path, _WHOLE_POINT)

    assert done.returncode == 0, done.stderr
    assert (
        _at(calls, "py_cli names-restore-stash")
        < _at(calls, "artifact c.tar.gz")
        < _at(calls, "py_cli names-restore-merge")
        < _at(calls, "cmd_start")
    )


@pytest.mark.skipif(BASH is None, reason="bash is not available")
def test_a_restore_without_the_configuration_leaves_the_names_alone(tmp_path: Path) -> None:
    from test_post_restore import _bash

    done, calls = _bash(tmp_path, "cmd_restore -y --only=volume:papaia_v")

    assert done.returncode == 0, done.stderr
    assert not any("names-restore" in c for c in calls)


# ─── what others and the operator still need ─────────────────────────────


def _pairings(world: World, *rows: tuple[str, str, str]) -> None:
    security = world.config / "security"
    security.mkdir(exist_ok=True)
    pairings = [
        {"client": c, "audience": a, "effects": ["read"], "state": "confirmed", "roles": [r]}
        for c, a, r in rows
    ]
    document = {"format": realm_sync.PAIRINGS_FORMAT, "pairings": pairings}
    (security / "pairings.yaml").write_text(yaml.safe_dump(document), encoding="utf-8")


def _taken_away(world: World, name: str) -> int:
    world.review(name)
    world.uninstall(name)
    world.synced(name)
    return world.settle(name, delete=True)


def test_a_role_another_addon_shows_its_pages_to_stays(world: World) -> None:
    _acme(world)
    surface = {"visible_for_roles": ["acme-crm-user"]}
    world.install("zeta", {"id": "z", "ui": [surface]}, active=False)

    assert _taken_away(world, "acme-crm") == 0

    assert sorted(world.realm.roles) == ["acme-crm-user"]


def test_a_role_a_core_profile_shows_its_pages_to_stays(world: World) -> None:
    (world.config / ".env").write_text("COMPOSE_PROFILES=work\n", encoding="utf-8")
    declarations = world.repo / "src" / "infra" / "work" / "exposes.yaml"
    declarations.parent.mkdir(parents=True)
    entry = {"ui": [{"visible_for_roles": ["acme-crm-user"]}]}
    declarations.write_text(yaml.safe_dump({"exposes": [entry]}), encoding="utf-8")
    _acme(world)

    needed = af.others(world.config, world.repo, "acme-crm")

    assert needed.roles == {"acme-crm-user": "the core profile work"}


@pytest.mark.parametrize("manifest", ["", "name: zeta\nexposes: {}\n"])
def test_a_manifest_that_says_nothing_stops_every_deletion(
    world: World, manifest: str
) -> None:
    _acme(world)
    world.install("zeta", _exposes())
    (world.tmp / "addons" / "zeta" / "papaia-app.yaml").write_text(manifest, encoding="utf-8")

    assert af.others(world.config, world.repo, "acme-crm").unreadable


def test_a_role_a_pairing_of_others_names_stays(world: World) -> None:
    _acme(world)
    _pairings(
        world,
        ("librechat", "mcp-qdrant", "acme-crm-user"),
        # A pairing of the add-on itself goes with it and keeps nothing.
        ("librechat", "mcp-acme-crm", "acme-crm-admin"),
    )

    assert _taken_away(world, "acme-crm") == 0

    assert sorted(world.realm.roles) == ["acme-crm-user"]


def test_unreadable_pairings_stop_every_deletion(world: World) -> None:
    _acme(world)
    (world.config / "security").mkdir(exist_ok=True)
    (world.config / "security" / "pairings.yaml").write_text("pairings: 3\n", encoding="utf-8")

    assert af.others(world.config, world.repo, "acme-crm").unreadable


def test_an_uninstall_that_was_cut_off_is_confirmed_again(world: World) -> None:
    entry = _exposes("acme-user")
    world.install("acme", entry)
    checkout = world.tmp / "addons" / "acme"
    manifest = {
        "name": "acme",
        "requires": {"addon_api": [addon_names.CONTRACT_GENERATION]},
        "exposes": [entry],
    }
    (checkout / "papaia-app.yaml").write_text(yaml.safe_dump(manifest), encoding="utf-8")

    def check() -> addon_names.Review:
        return addon_names.review(world.config, world.repo, "acme", checkout, manifest)

    offer = check().offer
    with addon_names.writing(world.config, required=True) as writer:
        writer.record(offer, offer.confirmation, "install")
    assert check().confirmed

    # The deployment entry is gone, the run ended before the realm was dealt with.
    world.uninstall("acme")

    assert check().required


def test_an_addon_without_a_readable_manifest_is_not_passed_over(
    world: World, capsys: pytest.CaptureFixture
) -> None:
    _acme(world)
    (world.tmp / "addons" / "acme-crm" / "papaia-app.yaml").unlink()

    assert world.review("acme-crm") == af.CONFIRM

    captured = capsys.readouterr()
    assert "acme-crm-admin" in captured.out
    assert "which clients" in captured.err
    world.uninstall("acme-crm")
    # Nothing tells where it came from, so no source counts as the same one.
    assert name_layers.is_weak(world.tombstone("acme-crm").identity)


def test_what_stays_is_named_when_the_review_could_not_list(
    world: World, capsys: pytest.CaptureFixture
) -> None:
    _acme(world)
    world.realm.add("acme-crm-admin", "acme-crm", managed=False)
    world.realm.down = True
    assert world.review("acme-crm") == af.UNLISTED
    world.uninstall("acme-crm")
    world.synced("acme-crm")
    world.realm.down = False
    capsys.readouterr()

    world.settle("acme-crm", delete=False)

    assert "acme-crm-admin stays: not marked" in capsys.readouterr().out


def test_forget_leaves_a_foreign_audience_and_account_alone(world: World) -> None:
    """A manifest may name what the register gives to another module; the sync ignores it,
    and `forget` removes nothing of it."""
    world.install("acme", _exposes(audience="mcp-qdrant", accounts=("svc-flow-events",)))
    azp = world.config / "security" / "addon-azp" / "mcp-qdrant"
    azp.mkdir(parents=True)
    keys = world.config / "security" / "service-accounts" / "svc-flow-events"
    keys.mkdir(parents=True)
    world.uninstall("acme")

    assert world.forget("acme", apply=True) == af.DONE

    assert azp.is_dir() and keys.is_dir()


@pytest.mark.parametrize("left", ["acme-crm", "acme-crm-ui", "mcp-acme-crm-admin"])
def test_forget_refuses_while_the_realm_holds_an_unmarked_client_of_the_name(
    world: World, capsys: pytest.CaptureFixture, left: str
) -> None:
    _uninstalled_acme(world)
    world.realm.imported(left)

    assert world.forget("acme-crm", apply=True) == af.REFUSED

    assert left in capsys.readouterr().err
    assert not world.tombstone("acme-crm").lifted
    assert world.realm.client_ids() == [left]


def test_forget_passes_over_clients_of_other_names(world: World) -> None:
    _uninstalled_acme(world)
    world.install("acme-crm-web", _exposes())
    world.realm.imported("acme-crm2", "acme-crm-web-ui", "librechat", "mcp-qdrant-ingest")

    assert world.forget("acme-crm", apply=True) == af.DONE


def test_a_platform_addon_installs_again_without_a_question(world: World) -> None:
    """The web interface uninstalls and installs without a terminal (ADR 0049)."""
    world.install("paperless", _exposes("paperless-user", audience="mcp-paperless"))
    checkout = world.tmp / "addons" / "paperless"
    manifest = af.manifest_of(world.entries["paperless"], world.repo)[0]
    assert _taken_away(world, "paperless") == 0

    again = addon_names.review(world.config, world.repo, "paperless", checkout, manifest)

    assert not again.required and not again.refusals and not again.export_refusals


def _named_by_another_surface(world: World) -> None:
    surface = {"visible_for_roles": ["acme-crm-user"]}
    world.install("zeta", {"id": "z", "ui": [surface]})


def _named_by_a_pairing(world: World) -> None:
    _pairings(world, ("librechat", "mcp-qdrant", "acme-crm-user"))


def _drop_the_reference(world: World) -> None:
    world.entries.pop("zeta", None)
    world._save()
    (world.config / "security" / "pairings.yaml").unlink(missing_ok=True)


@pytest.mark.parametrize("name_it", [_named_by_another_surface, _named_by_a_pairing])
def test_forget_refuses_while_a_role_that_something_else_names_is_there(
    world: World, capsys: pytest.CaptureFixture, name_it
) -> None:
    _acme(world)
    name_it(world)
    assert _taken_away(world, "acme-crm") == 0
    assert world.tombstone("acme-crm").roles == ("acme-crm-user",)
    capsys.readouterr()

    assert world.forget("acme-crm", apply=True) == af.REFUSED

    assert "acme-crm-user" in capsys.readouterr().err
    assert not world.tombstone("acme-crm").lifted

    _drop_the_reference(world)
    # `addon uninstall --delete-roles` on the uninstalled add-on lists again first.
    assert world.review("acme-crm") == af.CONFIRM
    assert world.settle("acme-crm", delete=True) == 0
    assert world.forget("acme-crm", apply=True) == af.DONE


def test_forget_refuses_while_an_unmarked_role_of_the_module_is_there(
    world: World, capsys: pytest.CaptureFixture
) -> None:
    """The sync uses a role that exists as it is, with whoever holds it."""
    _acme(world)
    world.realm.add("acme-crm-admin", None, managed=False)
    assert _taken_away(world, "acme-crm") == 0
    capsys.readouterr()

    assert world.forget("acme-crm", apply=True) == af.REFUSED

    assert "acme-crm-admin" in capsys.readouterr().err
    del world.realm.roles["acme-crm-admin"]
    assert world.forget("acme-crm", apply=True) == af.DONE


@pytest.mark.parametrize("first", ["paperless", "paperless-connect"])
def test_forget_releases_a_name_whose_role_another_addon_declares(
    world: World, first: str
) -> None:
    world.install("paperless", _exposes("paperless-user"))
    world.install("paperless-connect", _exposes("paperless-user"))
    world.realm.add("paperless-user", "paperless")
    assert _taken_away(world, first) == 0

    assert world.forget(first, apply=True) == af.DONE
    assert list(world.realm.roles) == ["paperless-user"]


def test_forget_removes_the_allow_list_of_an_audience_the_addon_may_serve(
    world: World,
) -> None:
    """`mcp-wiki` is registered to a component repository, which is no module."""
    world.install("mediawiki", _exposes(audience="mcp-wiki"))
    azp = world.config / "security" / "addon-azp" / "mcp-wiki"
    azp.mkdir(parents=True)
    world.uninstall("mediawiki")

    assert world.forget("mediawiki", apply=True) == af.DONE
    assert not azp.exists()


def test_forget_says_which_folders_of_others_stay(
    world: World, capsys: pytest.CaptureFixture
) -> None:
    world.install("acme", _exposes(audience="mcp-qdrant"))
    azp = world.config / "security" / "addon-azp" / "mcp-qdrant"
    azp.mkdir(parents=True)
    world.uninstall("acme")
    capsys.readouterr()

    assert world.forget("acme", apply=False) == af.CONFIRM

    assert f"stays: {azp} (allow-list of another module)" in capsys.readouterr().out


def test_a_pairing_of_a_registered_client_goes_with_its_module(world: World) -> None:
    world.install("papaia-flow", _exposes("flow-admin"))
    _pairings(world, ("flow-engine", "mcp-qdrant", "flow-admin"))

    assert "flow-admin" not in af.others(world.config, world.repo, "papaia-flow").roles


# ─── the shell ───────────────────────────────────────────────────────────

_HARNESS = """
set -euo pipefail
source "@SH@/lifecycle.sh"
source "@SH@/addon.sh"
source "@SH@/librechat.sh"
CONFIG_DIR="@CONFIG@"
DEFAULT_CONFIG_DIR="@CONFIG@"
REPO_ROOT="@ROOT@"
COMPOSE_FILE="@ROOT@/src/docker-compose.yml"
info() { echo "INFO: $*"; }
warn() { echo "WARN: $*" >&2; }
error() { echo "ERROR: $*" >&2; }
success() { echo "OK: $*"; }
usage() { echo USAGE; }
is_tty() { [ "@TTY@" = 1 ]; }
confirm() { echo "confirm $1" >> "@LOG@"; [ "@ANSWER@" = y ]; }
_require_setup_done() { :; }
_topology_mode() { echo single; }
py_cli() {
    echo "py_cli $*" >> "@LOG@"
    case "$1" in
        addon-path) echo "@ADDON_PATH@" ;;
        addon-project) echo "${2#--name=}" ;;
        addon-leftover) return @LEFTOVER@ ;;
        addon-way-back) return @WAYBACK@ ;;
        addon-roles-review) return @REVIEW@ ;;
        addon-forget) case " $* " in *" --apply "*) return 0 ;; *) return @FORGET@ ;; esac ;;
        *) ;;
    esac
}
docker() { echo "docker $*" >> "@LOG@"; }
"""


def _shell(tmp_path: Path, body: str, **overrides: str):
    settings = {
        "TTY": "0", "ANSWER": "n", "LEFTOVER": "0", "REVIEW": "10", "FORGET": "10", "WAYBACK": "0"
    }
    settings |= overrides
    log = tmp_path / "calls.log"
    log.write_text("", encoding="utf-8")
    addon = tmp_path / "addons" / "importer"
    addon.mkdir(parents=True, exist_ok=True)
    (addon / "docker-compose.yml").write_text("services: {}\n", encoding="utf-8")
    harness = (
        _HARNESS.replace("@SH@", SH.as_posix())
        .replace("@CONFIG@", (tmp_path / "config").as_posix())
        .replace("@ROOT@", (tmp_path / "root").as_posix())
        .replace("@LOG@", log.as_posix())
        .replace("@ADDON_PATH@", addon.as_posix())
    )
    for key, value in settings.items():
        harness = harness.replace(f"@{key}@", value)
    done = subprocess.run(
        [BASH, "-c", f"{harness}\n{body}"],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    return done, [line for line in log.read_text(encoding="utf-8").splitlines() if line]


def _at(calls: list[str], needle: str) -> int:
    return next(i for i, c in enumerate(calls) if needle in c)


def _settled(calls: list[str]) -> str:
    return next(c for c in calls if c.startswith("py_cli addon-roles-settle "))


needs_bash = pytest.mark.skipif(BASH is None, reason="bash is not available")


@needs_bash
@pytest.mark.parametrize(
    ("command", "overrides", "deleted", "asked"),
    [
        ("", {}, False, False),
        ("--delete-roles", {}, True, False),
        ("", {"TTY": "1", "ANSWER": "y"}, True, True),
        ("", {"TTY": "1", "ANSWER": "n"}, False, True),
        ("--delete-roles", {"TTY": "1"}, True, False),
        # The roles cannot be listed: nobody is asked about them.
        ("", {"TTY": "1", "ANSWER": "y", "REVIEW": "11"}, False, False),
    ],
)
def test_uninstall_asks_before_it_removes_and_deletes_after_the_sync(
    tmp_path: Path, command: str, overrides: dict, deleted: bool, asked: bool
) -> None:
    done, calls = _shell(tmp_path, f"cmd_addon_uninstall importer {command}", **overrides)

    assert done.returncode == 0, done.stderr
    assert any(c.startswith("confirm ") for c in calls) is asked
    assert ("--delete-roles" in _settled(calls)) is deleted
    assert _at(calls, "addon-roles-review") < _at(calls, " down")
    if asked:
        assert _at(calls, "confirm ") < _at(calls, " down")
    assert _at(calls, "py_cli keycloak-role-sync") < _at(calls, "addon-roles-settle")


@needs_bash
@pytest.mark.parametrize("leftover", ["0", "10"])
def test_a_requested_deletion_stops_where_the_roles_cannot_be_listed(
    tmp_path: Path, leftover: str
) -> None:
    done, calls = _shell(
        tmp_path, "cmd_addon_uninstall importer --delete-roles", REVIEW="11", LEFTOVER=leftover,
        TTY="1", ANSWER="y",
    )  # fmt: skip

    assert done.returncode == 2, done.stderr
    assert "Nothing was changed" in done.stderr
    assert not any(c.startswith(("docker", "confirm ")) for c in calls)
    assert not any("addon-roles-settle" in c or "keycloak-role-sync" in c for c in calls)
    assert not any(c.startswith("py_cli addon-uninstall ") or " down" in c for c in calls)


@needs_bash
def test_a_refused_review_removes_nothing(tmp_path: Path) -> None:
    done, calls = _shell(tmp_path, "cmd_addon_uninstall importer", REVIEW="2")

    assert done.returncode == 2
    assert not any(c.startswith("docker") for c in calls)


@needs_bash
def test_the_roles_of_an_uninstalled_addon_are_deleted_later(tmp_path: Path) -> None:
    done, calls = _shell(
        tmp_path, "cmd_addon_uninstall importer --delete-roles", LEFTOVER="10"
    )

    assert done.returncode == 0, done.stderr
    assert "--delete-roles" in _settled(calls)
    assert not any("addon-path" in c or " down" in c for c in calls)
    assert not any(c.startswith("py_cli addon-uninstall ") for c in calls)


@needs_bash
@pytest.mark.parametrize(
    ("command", "overrides", "status", "applied"),
    [
        ("", {}, 2, False),
        ("-y", {}, 0, True),
        ("", {"TTY": "1", "ANSWER": "y"}, 0, True),
        ("", {"TTY": "1", "ANSWER": "n"}, 0, False),
        ("-y", {"FORGET": "2"}, 2, False),
        ("-y", {"FORGET": "0"}, 0, False),
    ],
)
def test_forget_needs_a_confirmation(
    tmp_path: Path, command: str, overrides: dict, status: int, applied: bool
) -> None:
    done, calls = _shell(tmp_path, f"cmd_addon_forget importer {command}", **overrides)

    assert done.returncode == status, done.stderr
    assert any("addon-forget" in c and "--apply" in c for c in calls) is applied


@needs_bash
def test_purge_data_of_an_uninstalled_addon_is_not_passed_over(tmp_path: Path) -> None:
    done, _ = _shell(tmp_path, "cmd_addon_uninstall importer --purge-data", LEFTOVER="10")

    assert done.returncode == 0, done.stderr
    assert "--purge-data" in done.stderr


@needs_bash
@pytest.mark.parametrize(
    "command",
    [
        "cmd_addon_install importer --path=/nowhere",
        "cmd_addon_forget importer -y",
        'source "@SH@/catalog.sh"; cmd_catalog_attached add /nowhere',
    ],
)
def test_a_cut_off_restore_is_completed_before_names_are_taken(
    tmp_path: Path, command: str
) -> None:
    copy = tmp_path / "config" / "state" / "names-restore"
    copy.mkdir(parents=True)
    (copy / "names-tombstones.json").write_text("{}", encoding="utf-8")

    _, calls = _shell(tmp_path, command.replace("@SH@", SH.as_posix()))

    assert calls and calls[0] == "py_cli names-restore-merge"


def test_the_commands_are_wired(tmp_path: Path) -> None:
    config = tmp_path / "config"
    config.mkdir()
    done = subprocess.run(
        [sys.executable, "-m", "lib.cli", "--repo-root", str(TOOLS.parent),
         "--config-dir", str(config), "addon-leftover", "--name=none"],
        cwd=TOOLS, capture_output=True, text=True, timeout=120, check=False,
    )
    assert done.returncode == 0, done.stderr
    dispatcher = (TOOLS / "papaia-ctl").read_text(encoding="utf-8")
    assert 'forget)    cmd_addon_forget "$@" ;;' in dispatcher


@pytest.mark.skipif(BASH is None, reason="bash is not available")
@pytest.mark.parametrize(
    ("way_back", "hint"),
    [("0", "papaia-ctl addon rollback importer"), ("10", "cannot go back to the old version")],
)
def test_a_failed_recreate_names_a_rollback_only_where_one_is_open(
    tmp_path: Path, way_back: str, hint: str
) -> None:
    done, calls = _shell(
        tmp_path, "ADDON_RECREATE_STEP=up\n_addon_upgrade_failed importer 0", WAYBACK=way_back
    )

    assert done.returncode == 3, done.stderr
    assert hint in done.stderr
    assert calls[-1].endswith("--outcome=recreate-failed")


@pytest.mark.parametrize(("refusals", "status"), [((), 0), (("another source",), 10)])
def test_the_way_back_answers_with_the_refusal_of_the_names(
    world: World,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture,
    refusals: tuple[str, ...],
    status: int,
) -> None:
    entry = world.install("acme", _exposes()) and world.entries["acme"]
    monkeypatch.setattr(
        cli_addon.addon_upgrade, "rollback_target", lambda *a: (entry, Path(entry["path"]), {})
    )
    monkeypatch.setattr(
        cli_addon.addon_names, "review", lambda *a, **k: argparse.Namespace(refusals=refusals)
    )
    args = argparse.Namespace(
        config_dir=str(world.config), repo_root=str(world.repo), name="acme"
    )

    assert cli_addon.cmd_addon_way_back(args) == status
    assert ("another source" in capsys.readouterr().err) == bool(refusals)
