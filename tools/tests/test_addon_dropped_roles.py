"""The realm roles `addon upgrade` and `addon rollback` drop (lib/addon_dropped_roles.py,
lib/sh/addon.sh).

Keycloak is the fake of the uninstall tests; the state files and the audit outbox are the
real ones in a temporary configuration directory.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest
import yaml

TOOLS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS))
sys.path.insert(0, str(TOOLS / "tests"))

import test_addon_forget as forget  # noqa: E402
from test_addon_forget import BASH, SH, World, _at, _exposes, _shell  # noqa: E402

from lib import addon_dropped_roles as dr  # noqa: E402
from lib import addon_forget as af  # noqa: E402
from lib import (  # noqa: E402
    addon_upgrade,
    cli,
    cli_addon,
    name_layers,
    realm_sync,
    restore_compare,
)

world = forget.world  # the fixture of the uninstall tests
MODULE = "acme-crm"
DIGEST = "sha256:" + "0" * 64


def _rows(*roles: str, module: str = MODULE) -> list[name_layers.InstalledName]:
    return [
        name_layers.InstalledName(
            role,
            "role",
            module,
            module,
            "addon",
            name_layers.PATH_IDENTITY,
            "1.0",
            DIGEST,
            DIGEST,
        )  # fmt: skip
        for role in roles
    ]


def _register(world: World, rows: list) -> None:
    world.state(
        name_layers.installation_register_path(world.config),
        name_layers.InstallationRegister(tuple(rows)).document(),
        mode=0o644,
    )


def _version(world: World, label: str, *entries: dict, name: str = MODULE) -> Path:
    """A checkout of a version that is not registered."""
    checkout = world.tmp / label / name
    checkout.mkdir(parents=True)
    (checkout / "papaia-app.yaml").write_text(
        yaml.safe_dump({"name": name, "exposes": list(entries)}), encoding="utf-8"
    )
    return checkout


def _acme(world: World) -> None:
    """Three roles of its own, all created by the core, `legacy` assigned."""
    world.install(MODULE, _exposes("acme-crm-user", "acme-crm-admin", "acme-crm-legacy"))
    _register(world, _rows("acme-crm-user", "acme-crm-admin", "acme-crm-legacy"))
    for role in ("acme-crm-user", "acme-crm-admin", "acme-crm-legacy"):
        world.realm.add(role, MODULE)
    world.realm.users["acme-crm-legacy"] = ["alice"]
    world.realm.groups["acme-crm-legacy"] = ["/sales"]


def _new(world: World, *entries: dict) -> Path:
    return _version(world, "v2", *(entries or [_exposes("acme-crm-user", "acme-crm-admin")]))


def _switch(world: World, checkout: Path, *roles: str) -> None:
    """What the apply step leaves: the new directory, the rows of the new version."""
    world.install_entry(MODULE, checkout)
    _register(world, _rows(*(roles or ("acme-crm-user", "acme-crm-admin"))))


def _review(world: World, new: Path, *, delete: bool = False) -> int:
    return dr.review(world.config, world.repo, MODULE, new, world.plan, delete=delete, people=False)


def _settle(world: World, *, delete: bool) -> int:
    return dr.settle(world.config, world.repo, MODULE, world.plan, delete=delete)


def _upgrade(world: World, new: Path, *, delete: bool) -> int:
    _review(world, new, delete=delete)
    _switch(world, new)
    return _settle(world, delete=delete)


# ─── what is dropped ─────────────────────────────────────────────────────


def test_a_confirmed_upgrade_deletes_the_dropped_role_only_and_audits_it(
    world: World, capsys: pytest.CaptureFixture
) -> None:
    _acme(world)
    new = _new(world)

    assert _review(world, new) == af.CONFIRM
    shown = capsys.readouterr().out
    assert "acme-crm-legacy: 1 user(s), 1 group(s)" in shown
    assert "acme-crm-user" not in shown and world.realm.deleted == []

    _switch(world, new)
    assert _settle(world, delete=True) == af.DONE

    # The other roles carry the same owner mark and are still declared.
    assert world.realm.deleted == ["acme-crm-legacy"]
    assert set(world.realm.roles) == {"acme-crm-user", "acme-crm-admin"}
    (row,) = [r for r in world.audit() if r["operation"] == "addon.delete_role"]
    assert row["object_ref"]["id"] == "acme-crm-legacy" and row["effect"] == "delete"


def test_without_confirmation_the_role_stays_and_the_operator_is_told(
    world: World, capsys: pytest.CaptureFixture
) -> None:
    _acme(world)

    assert _upgrade(world, _new(world), delete=False) == af.DONE

    assert world.realm.deleted == []
    told = capsys.readouterr().err
    assert "acme-crm-legacy" in told and "stay" in told and "--delete-roles" in told


@pytest.mark.parametrize(
    ("role", "mark"),
    [
        # Marked for this module, declared by the installed manifest, in no register.
        ("acme-crm-extra", MODULE),
        # The platform register gives it to another module.
        ("flow-admin", MODULE),
    ],
)
def test_a_role_no_register_gives_this_addon_is_never_deleted(
    world: World, capsys: pytest.CaptureFixture, role: str, mark: str
) -> None:
    world.install(MODULE, _exposes("acme-crm-user", role))
    _register(world, _rows("acme-crm-user"))
    world.realm.add("acme-crm-user", MODULE)
    world.realm.add(role, mark)

    new = _version(world, "v2", _exposes("acme-crm-user"))
    assert _review(world, new, delete=True) == af.DONE
    _switch(world, new, "acme-crm-user")
    assert _settle(world, delete=True) == af.DONE

    assert world.realm.deleted == [] and role in world.realm.roles
    assert f"realm role '{role}'" in capsys.readouterr().err


def test_a_role_no_version_had_is_not_looked_at(world: World) -> None:
    _acme(world)
    world.realm.add("acme-crm-old", MODULE)

    assert _upgrade(world, _new(world), delete=True) == af.DONE

    assert world.realm.deleted == ["acme-crm-legacy"]


def test_the_platform_register_attributes_a_role(world: World) -> None:
    world.install("paperless", _exposes("paperless-user", "paperless-admin"))
    world.realm.add("paperless-user", "paperless")
    world.realm.add("paperless-admin", "paperless")
    new = _version(world, "v2", _exposes("paperless-user"), name="paperless")

    found = dr.dropped(
        world.config, world.repo, "paperless", yaml.safe_load((new / "papaia-app.yaml").read_text())
    )

    assert found == dr.Dropped(("paperless-admin",))


@pytest.mark.parametrize(
    "entry",
    [
        {"id": "e", "ui": [{"visible_for_roles": ["acme-crm-legacy"]}]},
        {"id": "e", "service_accounts": [{"id": "svc-acme-crm-a", "roles": ["acme-crm-legacy"]}]},
    ],
)
def test_a_role_the_new_version_still_refers_to_is_not_dropped(world: World, entry: dict) -> None:
    _acme(world)
    new = _new(world, _exposes("acme-crm-user", "acme-crm-admin"), entry)

    assert _upgrade(world, new, delete=True) == af.DONE

    assert world.realm.deleted == []


@pytest.mark.parametrize(
    "make",
    [
        # A pairing of the module's own audience stays with an upgrade.
        lambda role: {"client": "librechat", "audience": "mcp-acme-crm", "roles": [role]},
        lambda role: {"client": "acme-crm", "audience": "papaia-prefs", "roles": [role]},
    ],
)
def test_a_role_a_pairing_names_stays(world: World, capsys: pytest.CaptureFixture, make) -> None:
    _acme(world)
    (world.config / "security").mkdir(exist_ok=True)
    realm_sync.pairings_path(world.config).write_text(
        yaml.safe_dump({"pairings": [make("acme-crm-legacy")]}), encoding="utf-8"
    )

    assert _upgrade(world, _new(world), delete=True) == af.DONE

    assert world.realm.deleted == []
    assert "needed by the pairing" in capsys.readouterr().out


def test_a_role_another_addon_needs_stays(world: World) -> None:
    _acme(world)
    world.install("portal", {"id": "p", "ui": [{"visible_for_roles": ["acme-crm-legacy"]}]})

    assert _upgrade(world, _new(world), delete=True) == af.DONE

    assert world.realm.deleted == []


def test_an_unreadable_manifest_of_another_addon_keeps_every_role(
    world: World, capsys: pytest.CaptureFixture
) -> None:
    _acme(world)
    world.install("gone", _exposes())
    (world.tmp / "addons" / "gone" / "papaia-app.yaml").unlink()
    new = _new(world)

    assert _review(world, new) == af.UNLISTED
    _switch(world, new)
    assert _settle(world, delete=True) == 1

    assert world.realm.deleted == []
    assert "no realm role of 'acme-crm' is deleted" in capsys.readouterr().err


def test_a_role_the_core_did_not_create_stays(world: World) -> None:
    _acme(world)
    world.realm.add("acme-crm-legacy", MODULE, managed=False)

    assert _upgrade(world, _new(world), delete=True) == af.DONE

    assert world.realm.deleted == []


@pytest.mark.parametrize(
    "exposes",
    ["not a list", [{"id": "e", "roles": ["acme-crm-user"]}], [{"id": "e", "roles": "x"}]],
)
def test_a_declaration_that_cannot_be_read_drops_nothing(
    world: World, capsys: pytest.CaptureFixture, exposes: object
) -> None:
    _acme(world)
    checkout = world.tmp / "v2" / MODULE
    checkout.mkdir(parents=True)
    (checkout / "papaia-app.yaml").write_text(
        yaml.safe_dump({"name": MODULE, "exposes": exposes}), encoding="utf-8"
    )

    assert _review(world, checkout, delete=True) == af.REFUSED
    # Without the flag the command goes on, and says "not listed", never "none".
    assert _review(world, checkout) == af.UNLISTED
    assert _settle(world, delete=True) == af.DONE

    assert world.realm.deleted == []
    assert "cannot be told" in capsys.readouterr().err


def test_a_manifest_that_is_no_mapping_drops_nothing(world: World) -> None:
    _acme(world)
    checkout = world.tmp / "v2" / MODULE
    checkout.mkdir(parents=True)
    (checkout / "papaia-app.yaml").write_text("- a list\n", encoding="utf-8")

    assert _review(world, checkout, delete=True) == af.REFUSED

    assert world.realm.deleted == []


def test_nothing_dropped_asks_nobody(world: World, capsys: pytest.CaptureFixture) -> None:
    _acme(world)
    world.realm.down = True
    same = _new(world, _exposes("acme-crm-user", "acme-crm-admin", "acme-crm-legacy"))

    assert _review(world, same, delete=True) == af.DONE
    assert _settle(world, delete=True) == af.DONE

    assert capsys.readouterr() == ("", "")


# ─── when the deletion happens ───────────────────────────────────────────


def test_a_version_that_was_not_registered_keeps_its_roles(world: World) -> None:
    """The registered manifest is read again: an upgrade taken back deletes nothing."""
    _acme(world)

    assert _review(world, _new(world)) == af.CONFIRM
    assert _settle(world, delete=True) == af.DONE

    assert world.realm.deleted == []


def test_without_keycloak_the_role_stays(world: World, capsys: pytest.CaptureFixture) -> None:
    _acme(world)
    new = _new(world)

    assert _review(world, new, delete=True) == af.CONFIRM
    _switch(world, new)
    world.realm.down = True
    assert _settle(world, delete=True) == 1

    assert world.realm.deleted == []
    assert "Keycloak cannot be asked" in capsys.readouterr().err


def test_roles_that_could_not_be_listed_before_stay(
    world: World, capsys: pytest.CaptureFixture
) -> None:
    """The deletion takes what the review listed; without a list there is nothing to take."""
    _acme(world)
    world.realm.down = True
    new = _new(world)
    assert _review(world, new, delete=True) == af.UNLISTED
    _switch(world, new)
    world.realm.down = False

    assert _settle(world, delete=True) == 1

    assert world.realm.deleted == []
    assert "were not listed" in capsys.readouterr().err


def test_without_a_terminal_the_listing_prints_counts_only(
    world: World, capsys: pytest.CaptureFixture
) -> None:
    _acme(world)
    world.realm.add("acme-all", None, managed=False)
    world.realm.roles["acme-all"]["composite"] = True
    world.realm.composites["acme-all"] = ["acme-crm-legacy"]

    assert _review(world, _new(world)) == af.CONFIRM

    out = capsys.readouterr().out
    assert "acme-crm-legacy: 1 user(s), 1 group(s), included in 1 role(s)" in out
    assert "alice" not in out and "/sales" not in out and "acme-all" not in out


def test_a_refused_deletion_is_reported(world: World, capsys: pytest.CaptureFixture) -> None:
    _acme(world)
    world.realm.refuse.add("acme-crm-legacy")

    assert _upgrade(world, _new(world), delete=True) == 1

    assert "was not deleted: HTTP 403" in capsys.readouterr().err


def test_without_an_audit_log_nothing_is_deleted(world: World) -> None:
    _acme(world)
    new = _new(world)
    _review(world, new, delete=True)
    _switch(world, new)
    outbox = realm_sync.audit_path(world.config)
    outbox.parent.mkdir(parents=True, exist_ok=True)
    outbox.unlink(missing_ok=True)
    outbox.mkdir()

    assert _settle(world, delete=True) == 1

    assert world.realm.deleted == []


def test_the_deletions_end_where_no_audit_row_can_be_written(
    world: World, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    """The outbox takes no more rows after the check before the first deletion."""
    _acme(world)
    new = _new(world, _exposes("acme-crm-user"))
    _review(world, new, delete=True)
    _switch(world, new, "acme-crm-user")

    def full(*args: object, **kwargs: object) -> None:
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(realm_sync.AuditLog, "write", full)

    assert _settle(world, delete=True) == 1

    assert world.realm.deleted == ["acme-crm-admin"]
    out, err = capsys.readouterr()
    assert "the audit row of role acme-crm-admin cannot be written" in out
    assert "Realm role deleted: acme-crm-admin" in out
    assert "acme-crm-legacy was not deleted: not tried" in err
    assert "Keycloak cannot be asked" not in err


def test_a_refusal_of_keycloak_without_an_audit_row_is_no_deletion(
    world: World, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    _acme(world)
    new = _new(world, _exposes("acme-crm-user"))
    _review(world, new, delete=True)
    _switch(world, new, "acme-crm-user")
    world.realm.refuse.add("acme-crm-admin")

    def full(*args: object, **kwargs: object) -> None:
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(realm_sync.AuditLog, "write", full)

    assert _settle(world, delete=True) == 1

    assert world.realm.deleted == []
    assert "realm role acme-crm-admin was not deleted: the audit" in capsys.readouterr().err


@pytest.mark.parametrize("command", ["upgrade", "uninstall"])
def test_the_missing_row_of_the_only_deletion_is_reported(
    world: World, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, command: str
) -> None:
    """Nothing is left to delete, so only the status says that a row is missing."""
    write = realm_sync.AuditLog.write

    def full(log: object, change: realm_sync.Change, *args: object, **kwargs: object) -> None:
        # Only the row of the deletion: the records written afterwards have their own.
        if change.effect == "delete":
            raise OSError(28, "No space left on device")
        write(log, change, *args, **kwargs)

    if command == "upgrade":
        _acme(world)
        new = _new(world, _exposes("acme-crm-user", "acme-crm-admin"))
        _review(world, new, delete=True)
        _switch(world, new, "acme-crm-user", "acme-crm-admin")
        monkeypatch.setattr(realm_sync.AuditLog, "write", full)
        status = _settle(world, delete=True)
    else:
        world.install("solo", _exposes("solo-user"))
        world.realm.add("solo-user", "solo")
        world.review("solo")
        world.uninstall("solo")
        world.synced("solo")
        monkeypatch.setattr(realm_sync.AuditLog, "write", full)
        status = world.settle("solo", delete=True)

    assert status == 1
    assert len(world.realm.deleted) == 1
    assert "cannot be written" in capsys.readouterr().out


def _knowledge(checkout: Path, *sources: dict) -> None:
    path = checkout / "papaia-app.yaml"
    manifest = yaml.safe_load(path.read_text(encoding="utf-8"))
    manifest["knowledge"] = {"sources": list(sources)}
    path.write_text(yaml.safe_dump(manifest), encoding="utf-8")


@pytest.mark.parametrize(
    "source",
    [
        {"id": "s", "required_roles": ["acme-crm-legacy"]},
        {"id": "s", "access": [{"via": "mcp", "required_roles": ["acme-crm-legacy"]}]},
        {"id": "s", "required_roles": "acme-crm-legacy"},
        {"id": "s", "access": {"mcp_server": "x", "required_roles": ["acme-crm-legacy"]}},
    ],
)
def test_a_role_a_knowledge_source_names_stays(world: World, source: dict) -> None:
    _acme(world)
    new = _new(world)
    _knowledge(new, source)

    assert _upgrade(world, new, delete=True) == af.DONE
    assert world.realm.deleted == []

    # The same source in another add-on.
    _knowledge(new)
    world.install_entry(MODULE, world.tmp / "addons" / MODULE)
    _register(world, _rows("acme-crm-user", "acme-crm-admin", "acme-crm-legacy"))
    world.install("portal", {"id": "p"})
    _knowledge(world.tmp / "addons" / "portal", source)

    assert _upgrade(world, new, delete=True) == af.DONE
    assert world.realm.deleted == []


@pytest.mark.parametrize(
    "entry",
    [
        {"id": "p", "ui": [{"visible_for_roles": "acme-crm-legacy"}]},
        {"id": "p", "service_accounts": [{"id": "svc-portal-a", "roles": "acme-crm-legacy"}]},
    ],
)
def test_a_reference_of_another_addon_that_cannot_be_read_keeps_every_role(
    world: World, capsys: pytest.CaptureFixture, entry: dict
) -> None:
    _acme(world)
    world.install("portal", entry)

    new = _new(world)
    assert _review(world, new, delete=True) == af.UNLISTED
    _switch(world, new)
    assert _settle(world, delete=True) == 1

    assert world.realm.deleted == []
    assert "add-on portal" in capsys.readouterr().err


@pytest.mark.parametrize(
    "source",
    [
        {"id": "s", "required_roles": "acme-crm-legacy, acme-crm-user"},
        {"id": "s", "required_roles": [{"name": "acme-crm-legacy"}]},
        {"id": "s", "access": {"required_roles": ["acme-crm-legacy"]}},
        {"id": "s", "access": ["acme-crm-legacy"]},
    ],
)
def test_a_knowledge_source_that_cannot_be_read_keeps_every_role(
    world: World, source: dict
) -> None:
    _acme(world)
    new = _new(world)
    # In the new version itself the upgrade is refused before anything changes.
    _knowledge(new, source)
    assert _review(world, new, delete=True) == af.REFUSED

    # In another add-on the switch happens, and nothing is deleted.
    _knowledge(new)
    world.install("portal", {"id": "p"})
    _knowledge(world.tmp / "addons" / "portal", source)
    assert _upgrade(world, new, delete=True) == 1

    assert world.realm.deleted == []


def test_a_single_path_without_roles_holds_nothing(world: World) -> None:
    """The knowledge map takes `access: {mcp_server: ...}`: it keeps no role from going."""
    _acme(world)
    world.install("portal", {"id": "p"})
    _knowledge(world.tmp / "addons" / "portal", {"id": "s", "access": {"mcp_server": "x"}})

    assert _upgrade(world, _new(world), delete=True) == af.DONE

    assert "acme-crm-legacy" in world.realm.deleted


def test_a_pairing_whose_roles_cannot_be_read_keeps_every_role(world: World) -> None:
    _acme(world)
    (world.config / "security").mkdir(exist_ok=True)
    row = {"client": "librechat", "audience": "mcp-x", "roles": "acme-crm-legacy"}
    realm_sync.pairings_path(world.config).write_text(
        yaml.safe_dump({"pairings": [row]}), encoding="utf-8"
    )

    assert _upgrade(world, _new(world), delete=True) == 1

    assert world.realm.deleted == []


def test_a_role_an_uninstalled_addon_holds_stays(
    world: World, capsys: pytest.CaptureFixture
) -> None:
    """Two add-ons may declare the paperless roles: what one kept at its uninstall is not
    deleted by the upgrade of the other."""
    world.install("paperless", _exposes("paperless-user"))
    world.realm.add("paperless-user", "paperless")
    world.uninstall("paperless")
    world.synced("paperless")
    world.plan.write_text('{"roles": []}', encoding="utf-8")
    world.settle("paperless", delete=False)
    world.plan.unlink()
    assert world.tombstone("paperless").roles == ("paperless-user",)

    world.install("paperless-connect", _exposes("paperless-user"))
    new = _version(world, "v2", _exposes(), name="paperless-connect")
    args = (world.config, world.repo, "paperless-connect")
    assert dr.review(*args, new, world.plan, delete=True, people=False) == af.DONE
    world.install_entry("paperless-connect", new)
    assert dr.settle(*args, world.plan, delete=True) == af.DONE

    assert world.realm.deleted == []
    assert "paperless, whose name is held" in capsys.readouterr().out


def test_a_retry_after_a_failed_recreate_still_offers_the_role(world: World) -> None:
    """The switch happened, the containers never came up: the registered version is the new
    one already, the register holds its rows, and the version before is named by the entry."""
    _acme(world)
    old = world.tmp / "addons" / MODULE
    new = _new(world)
    _switch(world, new)
    world.entries[MODULE] |= {
        addon_upgrade.PENDING_KEY: True,
        "previous": {
            "path": str(old),
            "names": {
                "provenance": None,
                "rows": [
                    {"name": "acme-crm-legacy", "kind": "role", "owner": MODULE},
                ],
            },
        },
    }
    world._save()

    assert _review(world, new, delete=True) == af.CONFIRM
    assert _settle(world, delete=True) == af.DONE

    assert world.realm.deleted == ["acme-crm-legacy"]


def test_an_external_identity_provider_is_named_and_not_asked(
    world: World, capsys: pytest.CaptureFixture
) -> None:
    _acme(world)
    (world.config / ".env").write_text("AUTH_PROVIDER=external\n", encoding="utf-8")
    world.realm.down = True

    assert _upgrade(world, _new(world), delete=True) == af.DONE

    assert "acme-crm-legacy" in capsys.readouterr().out


def test_the_upgrade_plan_names_the_dropped_roles(
    world: World, capsys: pytest.CaptureFixture
) -> None:
    _acme(world)
    new = _new(world)
    manifest = yaml.safe_load((new / "papaia-app.yaml").read_text(encoding="utf-8"))

    assert dr.plan_roles(world.config, world.repo, MODULE, manifest) == ["acme-crm-legacy"]
    lines = addon_upgrade.format_plan(
        {
            "name": MODULE,
            "current": {"version": "1", "path": "a"},
            "candidate": {"version": "2", "path": "b"},
            "direction": "upgrade",
            "in_place": False,
            "env": {"new": [], "removed": [], "default_changed": []},
            "image_pins": {"replaced": [], "removed": [], "kept": []},
            "components": {"added": [], "removed": [], "changed": []},
            "manifest": {
                "addon_api": {"from": 1, "to": 1},
                "attach": {"added": [], "removed": []},
                "keycloak": {"clients_added": [], "mappers_added": {}},
            },
            "needs_input": [],
            "roles_dropped": ["acme-crm-legacy"],
        }
    )
    assert "no longer declares" in lines and "acme-crm-legacy" in lines
    assert cli_addon.addon_dropped_roles is dr


def test_the_commands_reach_review_and_settle(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Through the parser, as `py_cli` calls them: a path relative to where the operator
    stands, as `--path` may be."""
    _acme(world)
    new = _new(world)
    top = ["--repo-root", str(world.repo), "--config-dir", str(world.config)]
    plan = ["--name", MODULE, "--plan-file", str(world.plan), "--delete-roles"]

    monkeypatch.chdir(world.tmp)
    relative = str(new.relative_to(world.tmp))
    assert cli.main([*top, "addon-dropped-roles-review", "--path", relative, *plan]) == af.CONFIRM
    _switch(world, new)
    assert cli.main([*top, "addon-dropped-roles-settle", *plan]) == af.DONE

    assert world.realm.deleted == ["acme-crm-legacy"]
    assert cli.main([*top, "restore-compare-mark"]) == 0
    assert (world.config / restore_compare.MARKER).is_file()


# ─── the shell commands ──────────────────────────────────────────────────

# The parts of an upgrade and a rollback that need Docker, and the two questions: the
# upgrade itself is confirmed, the role deletion is answered as the case says.
_STUBS = """
RUNNING=@RUNNING@
eval "base_$(declare -f py_cli)"
py_cli() {
    case "$1" in
        addon-dropped-roles-review)
            echo "py_cli $*" >> "@LOG@"
            for a in "$@"; do  # the plan of a review that finds dropped roles
                case "$a" in --plan-file=*) [ @REVIEW@ = 0 ] || echo x > "${a#*=}" ;; esac
            done
            return @REVIEW@ ;;
        addon-rollback-plan) echo "py_cli $*" >> "@LOG@"; printf 'PATH\\t@OLD@\\n' ;;
        *) base_py_cli "$@" ;;
    esac
}
confirm() {
    echo "confirm $1" >> "@LOG@"
    case "$1" in Delete*) [ "@ANSWER@" = y ] ;; *) return 0 ;; esac
}
_addon_running() { [ "$RUNNING" = 1 ]; }
_addon_upgrade_images() { return 0; }
_addon_backup() { ADDON_RESTORE_POINT=""; }
_addon_recreate() { echo "recreate" >> "@LOG@"; return @RECREATE@; }
_egress_follow() { :; }
_addon_connect_core() { echo "connect-core" >> "@LOG@"; }
_me_web_reload_module_ca() { :; }
_addon_correlation_id() { IMAGES_CORRELATION_ID=c; }
"""


def _run(
    tmp_path: Path,
    command: str,
    *,
    tty: str = "0",
    answer: str = "n",
    review: str = "10",
    running: str = "1",
    recreate: str = "0",
    errexit: bool = True,
    before: str = "",
):
    stubs = (
        _STUBS.replace("@LOG@", (tmp_path / "calls.log").as_posix())
        .replace("@OLD@", (tmp_path / "addons" / "importer").as_posix())
        .replace("@ANSWER@", answer)
        .replace("@REVIEW@", review)
        .replace("@RUNNING@", running)
        .replace("@RECREATE@", recreate)
    )
    # `papaia-ctl upgrade` calls the add-on stages where `set -e` does not apply.
    call = command if errexit else f"rc=0; ( {command} ) || rc=$?; exit $rc"
    return _shell(tmp_path, f"{stubs}\n{before}\n{call}", TTY=tty)


def _deletes(calls: list[str]) -> bool:
    return any(
        c.startswith("py_cli addon-dropped-roles-settle ") and "--delete-roles" in c for c in calls
    )


def _asked(calls: list[str]) -> bool:
    return any(c.startswith("confirm Delete") for c in calls)


needs_bash = pytest.mark.skipif(BASH is None, reason="bash is not available")

_UPGRADE = "cmd_addon_upgrade importer --path=/new --no-backup"
_ROLLBACK = "cmd_addon_rollback importer"


@needs_bash
@pytest.mark.parametrize("command", [_UPGRADE, _ROLLBACK])
@pytest.mark.parametrize(
    ("flags", "tty", "answer", "review", "deletes", "asked"),
    [
        # -y confirms the command, never the deletion: not on a terminal either.
        ("-y", "0", "n", "10", False, False),
        ("-y", "1", "y", "10", False, False),
        ("-y --delete-roles", "0", "n", "10", True, False),
        ("", "1", "y", "10", True, True),
        ("", "1", "n", "10", False, True),
        # Nothing to decide, or nothing that could be listed.
        ("", "1", "y", "0", False, False),
        ("", "1", "y", "11", False, False),
    ],
)
def test_the_deletion_is_confirmed_before_and_done_after_the_switch(
    tmp_path: Path,
    command: str,
    flags: str,
    tty: str,
    answer: str,
    review: str,
    deletes: bool,
    asked: bool,
) -> None:
    done, calls = _run(tmp_path, f"{command} {flags}", tty=tty, answer=answer, review=review)

    assert done.returncode == 0, done.stderr
    assert _deletes(calls) is deletes
    assert _asked(calls) is asked
    apply = "addon-upgrade-apply" if command == _UPGRADE else "addon-rollback-apply"
    assert _at(calls, "addon-dropped-roles-review") < _at(calls, apply)
    if asked:
        assert _at(calls, "confirm Delete") < _at(calls, apply)
    assert _at(calls, apply) < _at(calls, "recreate") < _at(calls, "connect-core")
    settled = [c for c in calls if c.startswith("py_cli addon-dropped-roles-settle ")]
    assert len(settled) == (0 if review == "0" else 1)
    if settled:
        assert _at(calls, "connect-core") < _at(calls, "addon-dropped-roles-settle")


@needs_bash
def test_an_addon_stage_of_the_core_upgrade_keeps_the_roles(tmp_path: Path) -> None:
    done, calls = _run(tmp_path, f"{_UPGRADE} -y", tty="1", answer="y", errexit=False)

    assert done.returncode == 0, done.stderr
    assert not _deletes(calls) and not _asked(calls)


@needs_bash
@pytest.mark.parametrize("command", [f"{_UPGRADE} -y", f"{_ROLLBACK} -y"])
def test_a_failed_recreate_deletes_no_role(tmp_path: Path, command: str) -> None:
    done, calls = _run(tmp_path, f"{command} --delete-roles", recreate="1")

    assert done.returncode == 3, done.stderr
    assert not any(
        c.startswith("py_cli addon-dropped-roles-settle ") and "--delete-roles" in c for c in calls
    )


@needs_bash
@pytest.mark.parametrize("command", [f"{_UPGRADE} --no-restart", f"{_ROLLBACK} --no-restart"])
def test_without_a_restart_no_role_is_deleted(tmp_path: Path, command: str) -> None:
    done, calls = _run(tmp_path, f"{command} -y --delete-roles")

    assert done.returncode == 2, done.stderr
    assert "Nothing was changed" in done.stderr
    assert not any("-apply" in c or "addon-dropped-roles" in c for c in calls)

    done, calls = _run(tmp_path, command, tty="1", answer="y")

    assert done.returncode == 0, done.stderr
    assert not _deletes(calls) and not _asked(calls)


# The add-on is reported as not running; what `docker ps` says about its project decides.
_DOCKER_PS = {
    "no container": "return 0",
    "a container": "echo abc123",
    "no answer": "return 1",
}


@needs_bash
@pytest.mark.parametrize("command", [_UPGRADE, _ROLLBACK])
@pytest.mark.parametrize(
    ("ps", "deletes"), [("no container", True), ("a container", False), ("no answer", False)]
)
def test_roles_go_only_where_no_old_container_can_be_left(
    tmp_path: Path, command: str, ps: str, deletes: bool
) -> None:
    docker = (
        'docker() { echo "docker $*" >> "@LOG@"; '
        f'case "$*" in "ps -q --filter label="*) {_DOCKER_PS[ps]} ;; esac; }}'
    ).replace("@LOG@", (tmp_path / "calls.log").as_posix())

    done, calls = _run(tmp_path, f"{command} -y --delete-roles", running="0", before=docker)

    assert done.returncode == 0, done.stderr
    assert "recreate" not in calls
    assert _deletes(calls) is deletes
    assert ("may still run" in done.stderr) is not deletes


# A rollback with data: a restore point is recorded, the restore is a stub that ends with
# @RESULT@, the previous version has the service `web` and docker shows @RUNNING_SERVICES@.
_WITH_DATA = """
eval "stub_$(declare -f py_cli)"
py_cli() {
    case "$1" in
        addon-rollback-plan) printf 'PATH\\t@OLD@\\nRESTORE_POINT\\tp1\\n' ;;
        *) stub_py_cli "$@" ;;
    esac
}
cmd_restore_scoped() { echo "cmd_restore_scoped" >> "@LOG@"; RESTORE_RESULT=@RESULT@; }
_addon_switch_certificates() { :; }
_addon_compose() { printf 'web\\ndb\\n'; }
docker() {
    case "$*" in
        "ps --filter label="*) printf '%b' "@RUNNING_SERVICES@" ;;
        "ps -q "*) [ -z "@RUNNING_SERVICES@" ] || echo abc123 ;;
    esac
}
"""


@needs_bash
@pytest.mark.parametrize("running", ["0", "1"])
@pytest.mark.parametrize(
    ("result", "services", "deletes", "told"),
    [
        ("ok", "web\\ndb\\n", True, ""),
        ("ok", "", True, ""),
        # A service only the version before has: the restore's `down` left its container.
        ("ok", "web\\nworker\\n", False, "did not replace may still run"),
        ("partial", "web\\n", False, "was not restored completely"),
    ],
)
def test_a_rollback_with_data_deletes_only_after_a_complete_restore(
    tmp_path: Path, running: str, result: str, services: str, deletes: bool, told: str
) -> None:
    before = (
        _WITH_DATA.replace("@OLD@", (tmp_path / "addons" / "importer").as_posix())
        .replace("@LOG@", (tmp_path / "calls.log").as_posix())
        .replace("@RESULT@", result)
        .replace("@RUNNING_SERVICES@", services)
    )

    done, calls = _run(
        tmp_path, f"{_ROLLBACK} --restore-data -y --delete-roles", running=running, before=before
    )

    assert done.returncode == 0, done.stderr
    assert "cmd_restore_scoped" in calls
    assert _deletes(calls) is deletes
    assert told in done.stderr
    assert "version before" not in done.stderr


@needs_bash
@pytest.mark.parametrize("command", [_UPGRADE, _ROLLBACK])
def test_a_distributed_installation_keeps_the_roles(tmp_path: Path, command: str) -> None:
    distributed = "_topology_mode() { echo distributed; }"

    done, calls = _run(tmp_path, f"{command} -y --delete-roles", before=distributed)

    assert done.returncode == 2, done.stderr
    assert "Nothing was changed" in done.stderr
    assert not any("-apply" in c or "addon-dropped-roles" in c for c in calls)

    done, calls = _run(tmp_path, command, tty="1", answer="y", before=distributed)

    assert done.returncode == 0, done.stderr
    assert not _deletes(calls) and not _asked(calls)


@needs_bash
@pytest.mark.parametrize("command", [f"{_UPGRADE} -y", f"{_ROLLBACK} -y"])
def test_a_review_that_crashes_stops_only_a_requested_deletion(
    tmp_path: Path, command: str
) -> None:
    done, calls = _run(tmp_path, command, review="1", errexit=False)

    assert done.returncode == 0, done.stderr
    assert any("-apply" in c for c in calls) and not _deletes(calls)

    done, calls = _run(tmp_path, f"{command} --delete-roles", review="1", errexit=False)

    assert done.returncode == 1, done.stderr
    assert not any("-apply" in c for c in calls)


@needs_bash
@pytest.mark.parametrize("command", [_UPGRADE, _ROLLBACK])
def test_a_requested_deletion_stops_where_the_roles_cannot_be_listed(
    tmp_path: Path, command: str
) -> None:
    done, calls = _run(
        tmp_path, f"{command} -y --delete-roles", review="11", errexit=False,
        before='_addon_backup() { echo "backup" >> "' + (tmp_path / "calls.log").as_posix()
        + '"; }',
    )  # fmt: skip

    assert done.returncode == 2, done.stderr
    assert "Nothing was changed" in done.stderr
    assert not any("-apply" in c or "settle" in c or c in ("backup", "recreate") for c in calls)


@needs_bash
def test_a_refused_review_stops_before_anything_changes(tmp_path: Path) -> None:
    done, calls = _run(tmp_path, f"{_UPGRADE} -y --delete-roles", review="2", errexit=False)

    assert done.returncode == 2, done.stderr
    assert not any("addon-upgrade-apply" in c for c in calls)


def test_the_shell_sources_are_the_ones_tested() -> None:
    text = (SH / "addon.sh").read_text(encoding="utf-8")
    assert "_addon_review_dropped_roles" in text and "_addon_settle_dropped_roles" in text
