"""The naming register with the installation layer (lib/realm_sync.py, ADR 0049): what
loads it, what the realm sync does with the confirmed names of an installed add-on and
what a layer that cannot be used does.

The sync runs against the in-memory Admin API (tests/realm_fake.py).
"""

from __future__ import annotations

import os
import sys
from dataclasses import replace
from pathlib import Path

import pytest

from lib import name_layers as nl
from lib import realm_sync as rs
from tests.test_name_layers import CATALOG, COMMIT, DIGEST, installation
from tests.test_realm_sync import _pairings

pytestmark = pytest.mark.skipif(os.name != "posix", reason="POSIX modes and links")
needs_kit = pytest.mark.skipif(sys.version_info < (3, 12), reason="papaia-kit needs Python 3.12")

ROLES = ("acme-user", "acme-admin")
ACCOUNT = "svc-acme-sync"
AUDIENCE = "mcp-acme"


def _row(name: str, kind: str, module: str = "acme") -> dict:
    return {
        "name": name, "kind": kind, "owner": module, "namespace": module, "layer": "addon",
        "catalog": CATALOG, "ref": "main", "content": COMMIT, "confirmation": DIGEST,
    }  # fmt: skip


def _rows(module: str = "acme") -> list[dict]:
    return [
        _row(f"{module}-user", "role", module),
        _row(f"{module}-admin", "role", module),
        _row(f"svc-{module}-sync", "service-account", module),
        _row(f"mcp-{module}", "audience", module),
    ]


def _write_register(config_dir: Path, *rows: dict) -> Path:
    path = nl.installation_register_path(config_dir)
    nl.write_state(config_dir, path, installation(*rows), mode=0o644)
    return path


def _write_provenance(config_dir: Path, **changes) -> Path:
    record = nl.Provenance(
        identity=CATALOG,
        ref="main",
        content=COMMIT,
        version="1.0.0",
        roles=ROLES,
        service_accounts=(ACCOUNT,),
        audiences=(AUDIENCE,),
        confirmation=DIGEST,
    )
    path = nl.provenance_path(config_dir)
    nl.write_state(config_dir, path, nl.provenance_document({"acme": replace(record, **changes)}))
    return path


@pytest.fixture
def config_dir(tmp_path: Path) -> Path:
    path = tmp_path / "config"
    path.mkdir(mode=0o700)
    return path


def _view(register: rs.Register) -> tuple:
    return (
        register.clients, register.roles, register.service_accounts, register.audiences,
        register.owners, register.declarers, register.installed, register.layered,
    )  # fmt: skip


# ─── loading ─────────────────────────────────────────────────────────────


def test_without_an_installation_register_the_platform_register_is_all(config_dir):
    assert _view(rs.load_register(config_dir=config_dir)) == _view(rs.load_register())
    assert _view(rs.reading_register(config_dir)) == _view(rs.load_register())
    assert not list(config_dir.iterdir())


def test_the_confirmed_names_of_an_installed_add_on_are_registered(config_dir):
    _write_register(config_dir, *_rows())
    register = rs.load_register(config_dir=config_dir)

    assert set(ROLES) <= set(register.roles)
    assert ACCOUNT in register.service_accounts
    assert AUDIENCE in register.audiences
    client = register.clients[AUDIENCE]
    assert (client.owner, client.token_exchange) == ("acme", False)
    assert rs.client_kind(register, AUDIENCE) == "bearer"
    for name, kind in ((ROLES[0], "role"), (AUDIENCE, "audience")):
        assert register.is_installed(name, kind)
        assert register.check(name, kind, "x") == name
    assert register.roles[ROLES[0]].declared_by("acme")
    assert not register.roles[ROLES[0]].declared_by("other")
    assert "acme" in register.declarers
    # The platform register itself holds none of it.
    assert AUDIENCE not in rs.load_register().audiences


def test_the_platform_layer_wins_over_a_row_of_the_same_name(config_dir):
    platform = rs.load_register()
    rows = nl.InstallationRegister(
        (nl.InstalledName(**_row("mcp-paperless", "audience")),)
    )
    merged = platform.with_installation(rows)

    assert merged.audience("mcp-paperless") == platform.audience("mcp-paperless")
    assert merged.clients == platform.clients
    assert not merged.installed


@needs_kit
def test_the_exchange_scope_of_an_installed_audience_is_built_by_the_kit(config_dir):
    _write_register(config_dir, *_rows())
    register = rs.load_register(config_dir=config_dir)

    assert register.exchange_scope(AUDIENCE) == f"aud-{AUDIENCE}"
    assert register.exchange_scope("flow") == rs.exchange_scope("flow")
    with pytest.raises(ValueError, match="not a registered audience"):
        rs.exchange_scope(AUDIENCE)
    with pytest.raises(ValueError, match="not a registered audience"):
        register.exchange_scope("mcp-other")


def _break_not_json(path: Path) -> None:
    path.write_text("{", encoding="utf-8")


def _break_platform_name(path: Path) -> None:
    path.write_text(
        path.read_text(encoding="utf-8").replace("acme-admin", "papaia-admin"), encoding="utf-8"
    )


def _break_group_writable(path: Path) -> None:
    path.chmod(0o664)


def _break_link(path: Path) -> None:
    target = path.with_name("elsewhere.json")
    path.rename(target)
    path.symlink_to(target)


def _break_dangling_link(path: Path) -> None:
    path.unlink()
    path.symlink_to(path.with_name("gone.json"))


def _break_folder(path: Path) -> None:
    path.unlink()
    path.mkdir()


BROKEN = [
    _break_not_json,
    _break_platform_name,
    _break_group_writable,
    _break_link,
    _break_dangling_link,
    _break_folder,
]


@pytest.mark.parametrize("damage", BROKEN, ids=lambda f: f.__name__[7:])
def test_a_register_that_cannot_be_used_is_refused_and_named(config_dir, damage, capsys):
    path = _write_register(config_dir, *_rows())
    damage(path)

    with pytest.raises(rs.RealmSyncError, match="names-installation.json"):
        rs.load_register(config_dir=config_dir)
    reader = rs.reading_register(config_dir)

    # Readers go on with the platform layer alone and say so once.
    assert reader.degraded and not reader.installed and reader.roles == rs.load_register().roles
    assert reader.dormant_audience(AUDIENCE)
    rs.reading_register(config_dir)
    warned = capsys.readouterr().err
    assert warned.count("WARNING: the names of installed add-ons cannot be used") == 1
    assert "names-installation.json" in warned


def test_a_missing_register_is_an_error_while_confirmed_names_are_recorded(config_dir):
    _write_provenance(config_dir)

    with pytest.raises(rs.RealmSyncError, match="missing although .* confirmed names of acme"):
        rs.load_register(config_dir=config_dir)


@pytest.mark.parametrize(
    "changes",
    [
        {"confirmation": None},
        {"roles": ("paperless-user",), "service_accounts": (), "audiences": ("mcp-paperless",)},
        {"roles": (), "service_accounts": (), "audiences": ()},
    ],
    ids=["unconfirmed", "platform-names", "no-names"],
)
def test_provenance_without_confirmed_outside_names_needs_no_register(config_dir, changes):
    _write_provenance(config_dir, **changes)

    assert not rs.load_register(config_dir=config_dir).installed


def test_damaged_provenance_counts_while_there_is_no_register(config_dir):
    path = _write_provenance(config_dir)
    path.write_text("[]", encoding="utf-8")

    with pytest.raises(rs.RealmSyncError, match="provenance"):
        rs.load_register(config_dir=config_dir)


# ─── pairings ────────────────────────────────────────────────────────────


def test_a_pairing_of_a_removed_add_on_does_not_refuse_the_file(config_dir):
    pairing = ("papaia-studio-gateway", AUDIENCE, ["r"], "confirmed")
    with pytest.raises(rs.RealmSyncError, match="is not a registered audience"):
        _pairings(pairing)

    _write_register(config_dir)  # everything was removed again
    register = rs.load_register(config_dir=config_dir)
    rows = [{"client": pairing[0], "audience": AUDIENCE, "effects": ["r"], "state": "confirmed"}]
    parsed = rs.parse_pairings({"format": rs.PAIRINGS_FORMAT, "pairings": rows}, register)

    assert [p.audience for p in parsed] == [AUDIENCE]


@pytest.mark.parametrize("audience", ["flow-engine", "aud-mcp-acme", "Mcp-acme", "mcp-" + "a" * 57])
def test_only_the_form_of_an_add_on_audience_may_be_dormant(config_dir, audience):
    _write_register(config_dir)
    register = rs.load_register(config_dir=config_dir)

    assert not register.dormant_audience(audience)
