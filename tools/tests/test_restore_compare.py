"""The comparison of the add-on names after a restore (lib/restore_compare.py): what the
first realm sync reports, and which restores ask for it.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

TOOLS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS))
sys.path.insert(0, str(TOOLS / "tests"))

import test_addon_forget as forget  # noqa: E402
from test_addon_forget import World, _exposes  # noqa: E402
from test_post_restore import BASH, _bash, _index  # noqa: E402

from lib import addon_forget as af  # noqa: E402
from lib import backup, cluster_data, name_layers, realm_sync, restore_compare  # noqa: E402
from tests import test_realm_sync  # noqa: E402
from tests.test_realm_sync import _config, _tree  # noqa: E402

world = forget.world  # the fixtures of the uninstall and the realm sync tests
connected = test_realm_sync.connected
needs_bash = pytest.mark.skipif(BASH is None, reason="bash is not available")


def _marker(config: Path) -> Path:
    return config / restore_compare.MARKER


def _plan(roles: dict[str, str] | None = None) -> realm_sync.Plan:
    return realm_sync.Plan({}, roles or {}, set(), {}, [])


def _held(world: World, name: str, *, roles: tuple[str, ...] = (), changed_at: int = 100) -> None:
    records = af.tombstones(world.config)
    records[name] = name_layers.Tombstone(name_layers.PATH_IDENTITY, changed_at, False, roles)
    world.state(name_layers.tombstones_path(world.config), name_layers.tombstones_document(records))


# ─── what differs ────────────────────────────────────────────────────────


def test_both_directions_are_reported(world: World) -> None:
    world.install("acme", _exposes("acme-user", "acme-admin"))
    world.realm.add("acme-user", "acme")
    world.realm.add("acme-old", "acme")
    world.realm.add("gone-user", "gone")
    world.realm.client("svc-gone-sync", "gone")
    # The core's own, and roles nobody manages, are not add-on names.
    world.realm.add("papaia-admin", "papaia")
    world.realm.add("work-user", "work")
    world.realm.add("by-hand", None, managed=False)
    plan = _plan({"acme-user": "acme", "acme-admin": "acme", "papaia-admin": "papaia"})

    report = restore_compare.compare(world.realm.call, plan, world.config)

    assert report.unknown == (
        "role acme-old (add-on acme)",
        "role gone-user (add-on gone)",
        "client svc-gone-sync (add-on gone)",
    )
    assert report.missing == ("role acme-admin (add-on acme)",)
    assert report.held == ()
    assert world.realm.deleted == []


def test_a_switched_off_addon_is_not_taken_for_unknown(world: World) -> None:
    """The plan leaves it out; its clients and roles stay in the realm."""
    world.install("papaia-flow", _exposes("flow-admin"), active=False)
    world.install("acme", _exposes("acme-user"), active=False)
    register = realm_sync.load_register()
    (login, *_) = [n for n, e in register.clients.items() if e.declared_by("papaia-flow")]
    world.realm.client(login, "flow")
    digest = "sha256:" + "0" * 64
    row = name_layers.InstalledName(
        "acme-user", "role", "acme", "acme", "addon", name_layers.PATH_IDENTITY, "1.0",
        digest, digest,
    )  # fmt: skip
    world.state(
        name_layers.installation_register_path(world.config),
        name_layers.InstallationRegister((row,)).document(),
        mode=0o644,
    )

    report = restore_compare.compare(world.realm.call, _plan(), world.config)

    assert report.unknown == ()
    assert report.missing == ("role acme-user (add-on acme, switched off)",)


def test_the_platform_roles_of_a_switched_off_addon_are_not_unknown(world: World) -> None:
    """An add-on installed by an earlier core has no provenance record."""
    world.install("papaia-flow", _exposes("flow-admin"), active=False)
    world.realm.add("flow-admin", "flow")

    report = restore_compare.compare(world.realm.call, _plan(), world.config)

    assert not report


def test_the_held_names_are_compared_too(world: World) -> None:
    _held(world, "acme", roles=("acme-user", "acme-lost"))
    world.realm.add("acme-user", "acme")  # kept by the uninstall: expected
    world.realm.add("acme-admin", "acme")  # deleted then, back now
    world.realm.client("mcp-acme", "acme")

    report = restore_compare.compare(world.realm.call, _plan(), world.config)

    assert report.held == ("role acme-admin (add-on acme)", "client mcp-acme (add-on acme)")
    assert report.missing == ("role acme-lost (add-on acme)",)
    assert report.unknown == ()


def test_a_newer_tombstone_is_kept_and_compared(world: World) -> None:
    """Uninstalled after the restore point: the realm brings its client back."""
    _held(world, "acme", changed_at=200)
    af.keep_for_restore(world.config)
    name_layers.tombstones_path(world.config).unlink()  # the restore point has none
    af.merge_after_restore(world.config)
    world.realm.client("mcp-acme", "acme")

    report = restore_compare.compare(world.realm.call, _plan(), world.config)

    assert "acme" in af.tombstones(world.config)
    assert report.held == ("client mcp-acme (add-on acme)",)


# ─── the report of the realm sync ────────────────────────────────────────


def test_the_first_sync_after_a_restore_reports_once_and_deletes_nothing(
    tmp_path, connected, capsys
) -> None:
    config_dir, repo_root = _config(tmp_path)
    assert realm_sync.sync(_tree(), config_dir, repo_root) == 0
    assert "Restore check" not in capsys.readouterr().out
    lost = next(
        name
        for name, role in connected.roles.items()
        if role["attributes"].get(realm_sync.OWNER) == ["flow"]
    )
    del connected.roles[lost]
    # As Keycloak does with a deleted role: every link to it goes as well.
    for role in connected.roles.values():
        role["_composites"].discard(lost)
    for holder in [*connected.clients.values(), *connected.scopes.values()]:
        holder.get("_role_scope", set()).discard(lost)
    connected._add_role("gone-user", {realm_sync.MANAGED: ["true"], realm_sync.OWNER: ["gone"]})
    restore_compare.mark(config_dir)
    writes = len(connected.writes)

    # --check reports and keeps the marker.
    assert realm_sync.sync(_tree(), config_dir, repo_root, check=True) == 1
    said = capsys.readouterr().err
    assert f"role {lost} (add-on papaia-flow)" in said and "role gone-user (add-on gone)" in said
    assert _marker(config_dir).is_file() and len(connected.writes) == writes

    # The run that creates the role again has reported it as missing first.
    assert realm_sync.sync(_tree(), config_dir, repo_root) == 0
    said = capsys.readouterr().err
    assert f"role {lost} (add-on papaia-flow)" in said and "gone-user" in said
    assert lost in connected.roles and "gone-user" in connected.roles
    assert not _marker(config_dir).exists()
    assert not [w for w in connected.writes[writes:] if w[0] == "DELETE" and "/roles/" in w[1]]

    assert realm_sync.sync(_tree(), config_dir, repo_root) == 0
    assert "Restore check" not in capsys.readouterr().out


def test_a_comparison_that_fails_keeps_the_marker(
    world: World, capsys: pytest.CaptureFixture
) -> None:
    path = name_layers.tombstones_path(world.config)
    path.parent.mkdir(parents=True)
    path.write_text("{", encoding="utf-8")
    restore_compare.mark(world.config)

    restore_compare.after_restore(world.realm.call, _plan(), world.config, clear=True)

    assert "cannot be compared" in capsys.readouterr().err
    assert _marker(world.config).is_file()


def test_a_realm_that_matches_says_so(world: World, capsys: pytest.CaptureFixture) -> None:
    restore_compare.mark(world.config)

    restore_compare.after_restore(world.realm.call, _plan(), world.config, clear=True)

    assert "match the records" in capsys.readouterr().out
    assert not _marker(world.config).exists()


def test_an_external_identity_provider_is_told_once(
    world: World, capsys: pytest.CaptureFixture
) -> None:
    restore_compare.mark(world.config)

    restore_compare.external_provider(world.config, clear=True)
    restore_compare.external_provider(world.config, clear=True)

    assert capsys.readouterr().out.count("Restore check") == 1
    assert not _marker(world.config).exists()


# ─── which restores ask for it ───────────────────────────────────────────


def test_a_cut_off_restore_that_is_completed_later_asks_for_it(world: World) -> None:
    _held(world, "acme")
    af.keep_for_restore(world.config)

    af.merge_after_restore(world.config)

    assert _marker(world.config).is_file()


_POINT = """
base="$(declare -f py_cli)"
eval "base_$base"
mkdir -p "$CONFIG_DIR/../backups/p1"
: > "$CONFIG_DIR/../backups/p1/a.tar.gz"
py_cli() {
    if [ "$1" = restore-resolve ]; then
        printf 'SNAPSHOT\\t%s\\nID\\tp1\\n' "$CONFIG_DIR/../backups/p1"
        printf '@ARTIFACT@\\n'
    else
        base_py_cli "$@"
    fi
}
cmd_restore -y @FLAGS@
"""


@needs_bash
@pytest.mark.parametrize(
    ("artifact", "flags", "marked"),
    [
        ("configdir\\ta.tar.gz\\t$CONFIG_DIR\\tcore", "", True),
        ("volume\\ta.tar.gz\\tpapaia_keycloak-postgresql\\tcore", "--only=x", True),
        ("volume\\ta.tar.gz\\tpapaia_v\\tcore", "--only=x", False),
    ],
)
def test_a_restore_of_the_realm_or_the_register_asks_for_it(
    tmp_path: Path, artifact: str, flags: str, marked: bool
) -> None:
    body = _POINT.replace("@ARTIFACT@", artifact).replace("@FLAGS@", flags)

    done, calls = _bash(tmp_path, body)

    assert done.returncode == 0, done.stderr
    assert any(c.startswith("py_cli restore-compare-mark") for c in calls) is marked
    if marked:
        mark = _index(calls, "py_cli restore-compare-mark")
        # The database is noted before it is written, the replaced directory after the
        # names were merged back.
        written = _index(calls, "artifact a.tar.gz")
        assert mark < written if "keycloak" in artifact else written < mark
        if not flags:
            assert mark < _index(calls, "cmd_start")


def test_a_distributed_restore_asks_for_it(tmp_path: Path) -> None:
    keycloak = backup.Artifact("volume", "k.tar.gz", "papaia_keycloak-postgresql", "core")
    other = backup.Artifact("volume", "v.tar.gz", "papaia_v", "core")

    cluster_data._mark_for_compare(tmp_path, [other])
    assert not _marker(tmp_path).exists()
    cluster_data._mark_for_compare(tmp_path, [other, keycloak])
    assert _marker(tmp_path).is_file()
    _marker(tmp_path).unlink()
    cluster_data._mark_for_compare(tmp_path, [other], replaced=True)
    assert _marker(tmp_path).is_file()
