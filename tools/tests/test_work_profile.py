"""The workplace papaia-work as the mandatory core profile `work`.

Every setup switches the profile on, like Mein Bereich, and derives its address
`work.<domain>` (WORK_PUBLIC_URL). The edge proxy serves that host by work-web. The realm
gives its client `papaia-work` the exact callback, the kit's page and the start page after
the sign-out and a back-channel logout on the stack network. The workplace calls models
with a key of its own, never the master key (Fidonis/papaia#443). Its module API for Mein
Bereich (audience `papaia-work-me`) reads an azp list from the same place as an add-on's.
The platform catalog names it in the switcher only with a public https address.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
from pathlib import Path

import pytest
import yaml

from lib import (
    addon_azp,
    catalog,
    cli,
    common,
    compat,
    gen_override,
    ingress,
    me_area,
    model_gateway,
    modules,
    resolve,
    sign_in,
    topology,
)
from lib import realm_hardening as rh
from lib.compat import CoreTarget
from tests.test_catalog import NOW, ROOT_ENV, _install, _services, _write_env
from tests.test_me_setup import _profiles, _setup, real_repo  # noqa: F401  (fixture)
from tests.test_me_sign_in import _config as _me_config
from tests.test_me_sign_in import _pairings as _me_pairings
from tests.test_me_sign_in import _plan as _me_plan
from tests.test_me_sign_in import _tree as _me_tree
from tests.test_model_gateway import CORRELATION, FakeLiteLLM

REAL_REPO = Path(__file__).resolve().parents[2]
WORK_COMPOSE = REAL_REPO / "src" / "infra" / "work" / "docker-compose.yml"
ME_COMPOSE = REAL_REPO / "src" / "infra" / "me" / "docker-compose.yml"
URL = "https://work.papaia.test"
BACKCHANNEL = "http://papaia-work-bff:8000/auth/backchannel-logout"


# ── the profile ──────────────────────────────────────────────────────────────


def _resolved(profiles: str, *, shipped: bool = True) -> str:
    tree: dict = {"": {"COMPOSE_PROFILES": profiles}}
    if shipped:
        tree[resolve.WORK_ENV_DIR] = {}
    return resolve.resolve_work(tree)[""]["COMPOSE_PROFILES"]


def test_every_setup_switches_it_on_before_the_bundled_proxy():
    assert _resolved("keycloak,me") == "keycloak,me,work"
    assert _resolved("keycloak,me,nginx") == "keycloak,me,work,nginx"
    # Already on: it keeps its place, so a later run changes nothing.
    assert _resolved("keycloak,work,me,nginx") == "keycloak,work,me,nginx"


def test_a_checkout_without_the_profile_has_nothing_to_switch_on():
    assert _resolved("keycloak,me", shipped=False) == "keycloak,me"


def test_it_is_a_mandatory_module():
    spec = modules.MODULES["work"]
    assert (spec.profile, spec.env_dirs, spec.mandatory) == ("work", ("infra/work",), True)
    assert spec.root_keys == ("WORK_PUBLIC_URL",)


def _work_env(config_dir: Path) -> dict[str, str]:
    return common.parse_env_file(config_dir / "infra" / "work" / ".env")


SECRETS = (
    "WORK_SECRET_KEY",
    "WORK_OIDC_CLIENT_SECRET",
    "WORK_DB_PASSWORD",
    "WORK_MAIL_CREDENTIALS_KEY",
    "WORK_MCP_CREDENTIALS_KEY",
)


def test_a_fresh_install_has_it_on_with_its_address_and_secrets(real_repo, config_dir):  # noqa: F811
    assert _setup(real_repo, config_dir) == 0

    assert "work" in _profiles(config_dir)
    assert common.parse_env_file(config_dir / ".env")["WORK_PUBLIC_URL"] == URL
    env = _work_env(config_dir)
    for name in SECRETS:
        assert env[name] and not env[name].startswith("GENERATE_"), name
    # The image refuses a credentials key shorter than 32 characters.
    assert len(env["WORK_MAIL_CREDENTIALS_KEY"]) >= 32
    assert len(env["WORK_MCP_CREDENTIALS_KEY"]) >= 32
    assert env["WORK_LITELLM_API_KEY"] == ""


def test_an_installation_of_an_earlier_release_gets_it_on_the_next_setup(
    real_repo,  # noqa: F811
    config_dir,
):
    assert _setup(real_repo, config_dir) == 0
    env = config_dir / ".env"
    root = common.parse_env_file(env)
    stored = ",".join(p for p in root["COMPOSE_PROFILES"].split(",") if p != "work")
    common.write_env_file(env, {"COMPOSE_PROFILES": stored, "WORK_PUBLIC_URL": ""})

    assert cli.main(["--repo-root", str(real_repo), "--config-dir", str(config_dir), "setup"]) == 0
    assert "work" in _profiles(config_dir)
    assert common.parse_env_file(env)["WORK_PUBLIC_URL"] == URL


# ── the edge proxy ───────────────────────────────────────────────────────────


def test_the_proxy_serves_its_host_by_work_web():
    tree = {"": {"COMPOSE_PROFILES": "keycloak,me,work,nginx", "WORK_PUBLIC_URL": URL}}
    (route,) = [r for r in ingress.core_routes(tree) if r.host_key == "work"]
    assert route.hostnames == ("work.papaia.test",)
    assert (route.service, route.port, route.scheme) == ("work-web", 8080, "http")


def test_without_its_profile_the_proxy_serves_no_host():
    tree = {"": {"COMPOSE_PROFILES": "keycloak,me,nginx", "WORK_PUBLIC_URL": URL}}
    assert [r for r in ingress.core_routes(tree) if r.host_key == "work"] == []


# ── sign-in and sign-out ─────────────────────────────────────────────────────


def test_its_client_names_the_exact_callback_and_both_pages_after_the_sign_out():
    uris = rh.load({"WORK_PUBLIC_URL": URL}).clients["papaia-work"]
    assert uris.redirects == (f"{URL}/auth/callback",)
    assert uris.origins == (URL,)
    assert sorted(uris.post_logout or ()) == [f"{URL}/", f"{URL}/_kit/signed-out"]


def test_without_an_address_its_client_gets_none():
    assert "papaia-work" not in rh.load({}).clients


def test_its_client_is_hardened_with_its_addresses_and_back_channel():
    hardening = rh.load({"WORK_PUBLIC_URL": URL})
    tree = {"": {"COMPOSE_PROFILES": "keycloak,work"}}
    hardening.sign_out = sign_in.backchannel_targets(tree, [])
    hardening.sign_in_clients = sign_in.client_ids()
    client = {"clientId": "papaia-work", "redirectUris": ["*"], "attributes": {}}

    body, _drift = rh.harden_client(client, hardening, uris_only=True)

    assert body["redirectUris"] == [f"{URL}/auth/callback"]
    assert body["webOrigins"] == [URL]
    attributes = body["attributes"]
    assert sorted(attributes[rh.POST_LOGOUT].split("##")) == [f"{URL}/", f"{URL}/_kit/signed-out"]
    assert attributes[rh.BACKCHANNEL_URL] == BACKCHANNEL
    assert attributes[rh.BACKCHANNEL_SESSION] == "true"
    assert attributes[rh.LOGIN_THEME] == "papaia"
    assert body["frontchannelLogout"] is False


def test_it_hears_of_a_sign_out_on_the_stack_network_while_its_profile_is_on():
    on = {"": {"COMPOSE_PROFILES": "keycloak,work"}}
    assert sign_in.backchannel_targets(on, []) == {"papaia-work": BACKCHANNEL}
    assert sign_in.owned_addresses(on)["papaia-work"] == BACKCHANNEL
    assert sign_in.backchannel_targets({"": {"COMPOSE_PROFILES": "keycloak"}}, []) == {}


# ── its own key of the model gateway (Fidonis/papaia#443) ─────────────────────


def _key_config(tmp_path: Path, profiles: str) -> Path:
    config_dir = tmp_path / "papaia-config"
    (config_dir / "infra" / "work").mkdir(parents=True, exist_ok=True)
    env = config_dir / "infra" / "work" / ".env"
    if not env.exists():
        env.write_text("WORK_SECRET_KEY=kept\nWORK_LITELLM_API_KEY=\n", encoding="utf-8")
    (config_dir / ".env").write_text(f"COMPOSE_PROFILES={profiles}\n", encoding="utf-8")
    return config_dir


def test_the_workplace_gets_a_key_of_its_own_for_its_needs(tmp_path):
    config_dir = _key_config(tmp_path, "litellm,me,work")
    gateway = FakeLiteLLM()

    changed = model_gateway.sync(config_dir, REAL_REPO, gateway, correlation=CORRELATION)

    assert changed == (["papaia-work"], [])
    (row,) = gateway.keys.values()
    assert row["key_alias"] == "module-papaia-work"
    assert row["models"] == ["papaia-chat", "papaia-structured"]
    assert row["metadata"]["tags"] == ["module:papaia-work"]
    env = _work_env(config_dir)
    assert hashlib.sha256(env["WORK_LITELLM_API_KEY"].encode()).hexdigest() == row["token"]
    assert env["WORK_SECRET_KEY"] == "kept"
    assert "PAPAIA_MODEL_KEY" not in env
    # A second start finds the key valid and changes nothing.
    assert model_gateway.sync(config_dir, REAL_REPO, gateway) == ([], [])


def test_the_key_goes_with_the_profile(tmp_path):
    gateway = FakeLiteLLM()
    model_gateway.sync(_key_config(tmp_path, "litellm,work"), REAL_REPO, gateway)
    assert len(gateway.keys) == 1

    config_dir = _key_config(tmp_path, "litellm")
    assert model_gateway.sync(config_dir, REAL_REPO, gateway) == (["papaia-work"], [])
    assert gateway.keys == {}
    assert "WORK_LITELLM_API_KEY" not in _work_env(config_dir)


def test_a_new_key_restarts_the_workplace_service(tmp_path, monkeypatch, capsys):
    config_dir = _key_config(tmp_path, "litellm,work")
    gateway = FakeLiteLLM()
    monkeypatch.setattr(model_gateway, "connect", lambda *a, **k: gateway)
    monkeypatch.setattr(model_gateway, "wait_ready", lambda *a, **k: None)
    args = argparse.Namespace(config_dir=str(config_dir), repo_root=str(REAL_REPO), timeout=1)

    assert cli.cmd_model_keys_sync(args) == 0
    out = capsys.readouterr().out
    assert "MODEL_KEY_CHANGED_CORE=papaia-work-bff" in out
    assert "MODEL_KEY_CHANGED=papaia-work" not in out


def test_the_compose_file_reads_the_key_the_sync_writes():
    service = yaml.safe_load(WORK_COMPOSE.read_text(encoding="utf-8"))["services"][
        "papaia-work-bff"
    ]
    module = model_gateway.CORE_MODULES["papaia-work"]
    assert service["environment"]["WORK_LITELLM_API_KEY"] == f"${{{module[3]}:-}}"
    assert module[4] == ("papaia-work-bff",)


# ── the module API for Mein Bereich ──────────────────────────────────────────


def test_its_audience_gets_an_azp_list_while_the_profile_is_on(tmp_path):
    config_dir = tmp_path / "papaia-config"
    config_dir.mkdir()
    (config_dir / ".env").write_text("COMPOSE_PROFILES=me,work\n", encoding="utf-8")
    assert addon_azp.audiences(config_dir, REAL_REPO) == {"papaia-work-me": "papaia-work"}

    assert addon_azp.render(config_dir, REAL_REPO) is True
    path = addon_azp.allowlist_path(config_dir, "papaia-work-me")
    assert json.loads(path.read_text()) == {"version": 1, "audiences": {"papaia-work-me": {}}}

    (config_dir / ".env").write_text("COMPOSE_PROFILES=me\n", encoding="utf-8")
    assert addon_azp.audiences(config_dir, REAL_REPO) == {}


def test_the_compose_file_mounts_the_folder_the_list_is_written_to():
    service = yaml.safe_load(WORK_COMPOSE.read_text(encoding="utf-8"))["services"][
        "papaia-work-bff"
    ]
    assert (
        "${PAPAIA_CONFIG_DIR}/security/addon-azp/papaia-work-me:/run/papaia/security/azp:ro"
        in service["volumes"]
    )
    allowlist = service["environment"]["WORK_ME_ALLOWLIST_FILE"]
    assert allowlist == "/run/papaia/security/azp/" + addon_azp.allowlist_path(
        Path("."), "papaia-work-me"
    ).name


# ── language and appearance at prefs ─────────────────────────────────────────


def test_the_workplace_reaches_prefs_where_mein_bereich_does():
    work = yaml.safe_load(WORK_COMPOSE.read_text(encoding="utf-8"))["services"][
        "papaia-work-bff"
    ]
    me = yaml.safe_load(ME_COMPOSE.read_text(encoding="utf-8"))["services"]
    assert work["environment"]["WORK_PREFS_URL"] == "http://prefs:8080"
    assert work["environment"]["WORK_PREFS_URL"] == me["me-web"]["environment"]["ME_PREFS_URL"]
    # One network, one host: both profiles are mandatory and run on the controller only, so
    # the fixed address holds wherever the workplace runs.
    assert "papaia-net" in work["networks"] and "papaia-net" in me["prefs"]["networks"]
    assert me["prefs"]["profiles"] == ["me"]
    assert modules.MODULES["me"].mandatory and modules.MODULES["work"].mandatory
    assert {"me", "work"} <= set(topology.CONTROLLER_ONLY)


PREFS_READ = ("papaia-work", "papaia-prefs", ["r"], "confirmed", "host:anna", "host:anna")
PREFS_WRITE_WAITING = (
    "papaia-work", "papaia-prefs", ["r", "w"], "pending", "host:anna", "host:anna"
)
PREFS_WRITE = ("papaia-work", "papaia-prefs", ["r", "w"], "confirmed", "host:anna", "host:dora")


@pytest.mark.parametrize(
    ("row", "released"),
    [
        (PREFS_READ, ["read"]),
        # A write pairing assigns nothing while it waits, not even the read.
        (PREFS_WRITE_WAITING, None),
        (PREFS_WRITE, ["read", "write"]),
    ],
)
def test_prefs_releases_the_workplace_with_the_effects_of_its_pairing(tmp_path, row, released):
    profiles = "keycloak,audit,me,work"
    config_dir = _me_config(tmp_path, profiles)
    tree = _me_tree(profiles)
    pairings = _me_pairings(row)
    plan = _me_plan(config_dir, pairings, tree)
    assert ("aud-papaia-prefs" in plan.clients["papaia-work"].optional_scopes) is bool(released)

    platform = me_area.platform_pairings(tree)
    doc = me_area.allowlist(plan, pairings + platform)
    assert doc["audiences"]["papaia-prefs"].get("papaia-work") == released
    # The manager reads by a platform pairing; the workplace has none, only its own.
    assert doc["audiences"]["papaia-prefs"]["papaia-manager"] == ["read"]
    assert all(p.client != "papaia-work" for p in platform)


# ── the platform catalog ─────────────────────────────────────────────────────


def _catalog(tmp_path: Path, **root: str) -> dict:
    config_dir = _install(tmp_path, "me,work", [])
    _write_env(config_dir / ".env", {**ROOT_ENV, "COMPOSE_PROFILES": "me,work", **root})
    catalog.render(config_dir, REAL_REPO, now=NOW)
    return {e["id"]: e for e in _services(config_dir)["services"]}


def test_the_switcher_names_the_workplace_at_its_address(tmp_path):
    entries = _catalog(tmp_path, WORK_PUBLIC_URL="https://work.papaia.example")
    assert entries["work"]["ui"][0]["public_url"] == "https://work.papaia.example/"
    assert entries["work.me"]["audience"] == "papaia-work-me"


@pytest.mark.parametrize("url", ["", "http://work.papaia.example"])
def test_without_a_public_https_address_it_stays_out_of_the_switcher(tmp_path, caplog, url):
    with caplog.at_level(logging.WARNING, logger=catalog.__name__):
        entries = _catalog(tmp_path, WORK_PUBLIC_URL=url)
    assert "work" not in entries
    assert "work.me" in entries
    assert "core:work: left out of the catalog" in caplog.text


def test_the_repository_keeps_every_entry_of_the_workplace():
    sources = [s for s in catalog.repository_sources(REAL_REPO) if s.provider == "core:work"]
    assert [e["id"] for e in sources[0].section] == ["work", "work.me"]


# ── the core's wiring and the add-on contract ────────────────────────────────


def test_the_core_wiring_names_the_profile():
    root = yaml.safe_load((REAL_REPO / "src/docker-compose.yml").read_text(encoding="utf-8"))
    assert {"path": "./infra/work/docker-compose.yml"} in root["include"]
    spec = topology.CATALOGUE["work"]
    assert spec.profiles == ("work",)
    assert spec.env_dirs == ("infra/work",)
    assert spec.public_url == ("", "WORK_PUBLIC_URL")
    assert "work" in topology.CONTROLLER_ONLY
    rows = [row for row in ingress.CORE_PROXY_HOSTS if row[0] == "work"]
    assert rows == [("work", "", "WORK_PUBLIC_URL", "work", "work-web", 8080, "http", True, False)]


def _attaching(*services: str) -> compat.CompatResult:
    target = CoreTarget(
        platform_version="1.11.0",
        addon_api=(1, 21),
        services=compat.resolve_core_services(REAL_REPO),
    )
    manifest = {"requires": {"addon_api": [21]}, "networks": {"attach": list(services)}}
    return compat.evaluate_addon("probe", manifest, target)


def test_an_add_on_may_attach_the_workplace_at_generation_21():
    result = _attaching("papaia-work-bff")
    assert result.status == compat.STATUS_OK, result.reason
    assert "papaia-work-bff" in compat.ADDON_API_GENERATIONS[21]


def test_its_database_is_no_attach_target():
    result = _attaching("work-db")
    assert result.status == compat.STATUS_INCOMPATIBLE
    assert "work-db" in result.reason


# ── isolation ────────────────────────────────────────────────────────────────


def test_its_database_is_never_attachable_and_has_no_route_out():
    assert "work-db" in compat.NEVER_ATTACHABLE
    doc = yaml.safe_load(WORK_COMPOSE.read_text(encoding="utf-8"))
    assert doc["services"]["work-db"]["networks"] == ["papaia-work-db-net"]
    assert doc["networks"]["papaia-work-db-net"]["internal"] is True


def test_no_service_publishes_a_port_and_the_halt_folder_is_read_only():
    doc = yaml.safe_load(WORK_COMPOSE.read_text(encoding="utf-8"))
    for name, service in doc["services"].items():
        assert "ports" not in service, name
        assert service["profiles"] == ["work"], name
    bff = doc["services"]["papaia-work-bff"]
    (halt,) = [v for v in bff["volumes"] if isinstance(v, dict)]
    assert halt["target"] == bff["environment"]["PAPAIA_HALT_DIR"] == "/run/papaia-halt"
    assert halt["read_only"] is True and halt["bind"]["create_host_path"] is False


def test_an_external_identity_provider_clears_the_local_ca_of_its_sign_in(config_dir):
    gen_override.generate_ssl_cert_override(config_dir, "external_oidc")
    path = config_dir / "overrides" / "docker-compose.ssl-cert.override.yml"
    services = yaml.safe_load(path.read_text(encoding="utf-8"))["services"]
    assert services["papaia-work-bff"]["environment"] == {"WORK_OIDC_CA_FILE": ""}
