"""The mail relay's sender name after a rename without setup (render_core.ensure_relay_sender).

Every mail leaves under the name of the installation (PLT-78). Setup has the relay's stored
sender name and From header follow it (resolve._follow_installation_name); `start` and the
add-on commands do the same in their render, so a rename through
`papaia-ctl settings set branding.name` reaches the relay with the next start, as it reaches
Mein Bereich (render_core.ensure_me_mail)."""

from __future__ import annotations

import inspect
import json
import shutil
from pathlib import Path

import pytest
import yaml

from lib import catalog, common, me_profile, render_core, resolve, smtp

ME_DIR = Path(__file__).resolve().parents[2] / "src" / "infra" / "me"
ADDRESS = "noreply@example.org"
OLD = "Muster GmbH"
NEW = "Rathaus Musterstadt"


def _relay(name: str = OLD, address: str = ADDRESS, **extra: str) -> dict[str, str]:
    return {
        smtp.KEY_HOST: "mail.example.org",
        smtp.KEY_FROM: address,
        smtp.KEY_FROM_NAME: name,
        **smtp.derived_keys("starttls", address, name),
        **extra,
    }


def _config(tmp_path: Path, relay: dict[str, str], profiles: str = "keycloak,smtp") -> Path:
    config = tmp_path / "config"
    (config / smtp.MODULE_DIR).mkdir(parents=True)
    (config / ".env").write_text(f"COMPOSE_PROFILES={profiles}\n", encoding="utf-8")
    (config / smtp.MODULE_DIR / ".env").write_text(
        "# relay settings\n" + "".join(f"{k}={v}\n" for k, v in relay.items()), encoding="utf-8"
    )
    return config


def _checkout(tmp_path: Path, config: Path) -> Path:
    checkout = tmp_path / "checkout"
    (checkout / "src" / smtp.MODULE_DIR).mkdir(parents=True)
    shutil.copyfile(config / smtp.MODULE_DIR / ".env", checkout / "src" / smtp.MODULE_DIR / ".env")
    return checkout


def _rows(config: Path) -> list[dict]:
    from lib import realm_sync as rs

    path = rs.audit_path(config)
    if not path.is_file():
        return []
    rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
    return [r for r in rows if r.get("writer") == render_core.RELAY_SENDER_WRITER]


def _rename(config: Path, name: str) -> None:
    path = config / catalog.BRANDING_OVERLAY
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump({"name": name}, allow_unicode=True), encoding="utf-8")


def test_a_renamed_installation_reaches_the_relay_and_its_checkout_copy(tmp_path):
    config = _config(tmp_path, _relay())
    checkout = _checkout(tmp_path, config)
    changed = render_core.ensure_relay_sender(config, checkout, installation_name=NEW)
    assert changed == [smtp.KEY_FROM_NAME, smtp.KEY_FROM_HEADER]
    for path in (config / smtp.MODULE_DIR / ".env", checkout / "src" / smtp.MODULE_DIR / ".env"):
        values = common.parse_env_file(path)
        assert values[smtp.KEY_FROM_NAME] == NEW
        assert values[smtp.KEY_FROM_HEADER] == f"{NEW} <{ADDRESS}>"
        # Nothing else of the relay changes.
        assert values[smtp.KEY_HOST] == "mail.example.org"
        assert values[smtp.KEY_SENDER_DOMAINS] == "example.org"
    assert (
        (config / smtp.MODULE_DIR / ".env")
        .read_text(encoding="utf-8")
        .startswith("# relay settings\n")
    )
    rows = _rows(config)
    assert len(rows) == 1
    assert rows[0]["result"] == "allowed" and rows[0]["correlation_id"]
    # Field names, never values.
    text = json.dumps(rows[0])
    assert smtp.KEY_FROM_HEADER in text
    assert NEW not in text and ADDRESS not in text


def test_a_second_start_with_the_same_name_writes_nothing(tmp_path):
    config = _config(tmp_path, _relay())
    render_core.ensure_relay_sender(config, tmp_path / "none", installation_name=NEW)
    before = (config / smtp.MODULE_DIR / ".env").read_bytes()
    assert render_core.ensure_relay_sender(config, tmp_path / "none", installation_name=NEW) == []
    assert (config / smtp.MODULE_DIR / ".env").read_bytes() == before
    assert len(_rows(config)) == 1


def test_what_setup_stored_is_what_start_wants(tmp_path):
    # Setup and start derive the same two values: a start right after a setup with the
    # same name changes nothing and writes no row.
    tree = {smtp.MODULE_DIR: {smtp.KEY_FROM: ADDRESS}}
    args = resolve.SetupArgs(
        config_dir=tmp_path, installation_name="Café Müller", non_interactive=True
    )
    stored = resolve._follow_installation_name(tree, args)[smtp.MODULE_DIR]
    config = _config(tmp_path, stored)
    assert (
        render_core.ensure_relay_sender(config, tmp_path / "none", installation_name="Café Müller")
        == []
    )
    assert _rows(config) == []


def test_the_relay_follows_while_its_profile_is_off(tmp_path):
    # Setup keeps the relay's settings when it is switched off, so a later switch-on
    # finds them; they follow a rename all the same.
    config = _config(tmp_path, _relay(), profiles="keycloak")
    render_core.ensure_relay_sender(config, tmp_path / "none", installation_name=NEW)
    assert common.parse_env_file(config / smtp.MODULE_DIR / ".env")[smtp.KEY_FROM_NAME] == NEW


@pytest.mark.parametrize("relay", [{}, {smtp.KEY_HOST: "mail.example.org", smtp.KEY_FROM: " "}])
def test_a_relay_without_a_sender_address_is_left_alone(tmp_path, relay):
    config = _config(tmp_path, relay)
    before = (config / smtp.MODULE_DIR / ".env").read_bytes()
    assert render_core.ensure_relay_sender(config, tmp_path / "none", installation_name=NEW) == []
    assert (config / smtp.MODULE_DIR / ".env").read_bytes() == before
    assert _rows(config) == []


def test_an_installation_without_a_relay_configuration_is_left_alone(tmp_path):
    config = tmp_path / "config"
    config.mkdir()
    assert render_core.ensure_relay_sender(config, tmp_path / "none", installation_name=NEW) == []
    assert not (config / smtp.MODULE_DIR).exists()


def test_a_name_the_relay_cannot_send_under_stops_the_start_with_its_source(tmp_path):
    config = _config(tmp_path, _relay())
    before = (config / smtp.MODULE_DIR / ".env").read_bytes()
    with pytest.raises(render_core.RenderError, match="overlay/platform/branding.yaml"):
        render_core.ensure_relay_sender(config, tmp_path / "none", installation_name="O'Neil $Mail")
    assert (config / smtp.MODULE_DIR / ".env").read_bytes() == before
    assert _rows(config) == []


def test_a_broken_stored_address_stops_the_start(tmp_path):
    config = _config(tmp_path, _relay())
    path = config / smtp.MODULE_DIR / ".env"
    values = common.parse_env_file(path)
    values[smtp.KEY_FROM] = "not-an-address"
    common.write_env_file(path, values)
    with pytest.raises(render_core.RenderError, match=smtp.MODULE_DIR):
        render_core.ensure_relay_sender(config, tmp_path / "none", installation_name=NEW)


def test_a_rename_reaches_the_relay_and_mein_bereich_with_the_same_name(tmp_path):
    # Issue: after `settings set branding.name` and a start, the relay and Mein Bereich
    # send under the new name. Both read it from the catalog's brand overlay.
    config = _config(tmp_path, _relay(), profiles="keycloak,audit,me,smtp")
    common.write_env_file(config / ".env", {"ME_PUBLIC_URL": "https://me.example.org"})
    (config / "infra" / "me").mkdir(parents=True)
    shutil.copyfile(ME_DIR / ".env.example", config / "infra" / "me" / ".env")
    _rename(config, NEW)
    render_core.ensure_relay_sender(config, tmp_path / "none")
    render_core.ensure_me_mail(config, tmp_path / "none")
    relay = common.parse_env_file(config / smtp.MODULE_DIR / ".env")
    me = common.parse_env_file(config / "infra" / "me" / ".env")
    assert relay[smtp.KEY_FROM_NAME] == me["PREFS_INSTALLATION_NAME"] == NEW
    assert relay[smtp.KEY_FROM_HEADER] == f"{NEW} <{ADDRESS}>"
    assert set(me_profile.MAIL_DERIVED) <= set(me)


def test_the_render_of_start_lets_the_relay_follow_the_name():
    # `start` and the add-on commands render before `up`; the relay is handled first,
    # before the realm and Mein Bereich read its settings, and the name is the catalog's.
    source = inspect.getsource(render_core.render)
    assert source.count("ensure_relay_sender(") == 1
    assert source.index("ensure_relay_sender(") < source.index("bake_realm_secrets(")
    assert source.index("ensure_relay_sender(") < source.index("ensure_me_mail(")
    assert "installation_name(" in inspect.getsource(render_core.ensure_relay_sender)


def test_a_start_keeps_a_sender_name_the_operator_set(tmp_path):
    relay = _relay("Example Post", **{smtp.KEY_FROM_NAME_OVERRIDE: "Example Post"})
    config = _config(tmp_path, relay)

    assert render_core.ensure_relay_sender(config, tmp_path / "none", installation_name=NEW) == []
    stored = common.parse_env_file(config / smtp.MODULE_DIR / ".env")
    assert stored[smtp.KEY_FROM_HEADER] == f"Example Post <{ADDRESS}>"


def test_a_start_names_the_stored_sender_name_it_cannot_use(tmp_path):
    config = _config(tmp_path, _relay(**{smtp.KEY_FROM_NAME_OVERRIDE: "Mail $x"}))

    with pytest.raises(render_core.RenderError, match=smtp.KEY_FROM_NAME_OVERRIDE):
        render_core.ensure_relay_sender(config, tmp_path / "none", installation_name=NEW)
