"""The workplace papaia-work as the mandatory core profile `work`.

Every setup switches the profile on, like Mein Bereich, and derives its address
`work.<domain>` (WORK_PUBLIC_URL). The edge proxy serves that host by work-web. The realm
gives its client `papaia-work` the exact callback, the kit's page and the start page after
the sign-out and a back-channel logout on the stack network. The workplace calls models
with a key of its own, never the master key (Fidonis/papaia#443). Its module API for Mein
Bereich (audience `papaia-work-me`) reads an azp list from the same place as an add-on's,
and its declaration (`personal-settings.yaml`) is in the module list of Mein Bereich while
the profile is on.
The platform catalog names it in the switcher only with a public https address.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
import os
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

from lib import (
    addon_azp,
    backup_crypt,
    catalog,
    cli,
    cli_addon,
    common,
    compat,
    doctor,
    gen_override,
    ingress,
    me_area,
    model_gateway,
    model_routes,
    modules,
    render_core,
    resolve,
    sign_in,
    topology,
)
from lib import realm_hardening as rh
from lib.compat import CoreTarget
from tests.test_catalog import NOW, ROOT_ENV, _install, _services, _write_env
from tests.test_ctl_localai_launchd import BASHES
from tests.test_ctl_localai_launchd import _run as _lifecycle
from tests.test_me_setup import _profiles, _setup, real_repo  # noqa: F401  (fixture)
from tests.test_me_sign_in import _config as _me_config
from tests.test_me_sign_in import _pairings as _me_pairings
from tests.test_me_sign_in import _plan as _me_plan
from tests.test_me_sign_in import _tree as _me_tree
from tests.test_model_gateway import CORRELATION, FakeLiteLLM

REAL_REPO = Path(__file__).resolve().parents[2]
WORK_COMPOSE = REAL_REPO / "src" / "infra" / "work" / "docker-compose.yml"
WORK_SETTINGS = WORK_COMPOSE.with_name("personal-settings.yaml")
ME_COMPOSE = REAL_REPO / "src" / "infra" / "me" / "docker-compose.yml"
URL = "https://work.papaia.test"
BACKCHANNEL = "http://papaia-work-bff:8000/auth/backchannel-logout"
REQUIRE_COMPOSE = os.environ.get("PAPAIA_REQUIRE_GOLDEN_COMPOSE") == "1"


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


def _listed(config_dir: Path) -> list[str]:
    """The modules in the rendered module list of Mein Bereich."""
    registry = config_dir / me_area.REGISTRY_DIR / me_area.REGISTRY_FILE
    return [m["module"] for m in json.loads(registry.read_text(encoding="utf-8"))["modules"]]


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
    assert _listed(config_dir) == ["papaia-work"]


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


def test_an_installation_of_1_13_0_lists_it_in_mein_bereich_after_the_next_setup(
    real_repo,  # noqa: F811
    config_dir,
):
    # 1.13.0 had the profile on, but its module list named add-ons only.
    assert _setup(real_repo, config_dir) == 0
    registry = config_dir / me_area.REGISTRY_DIR / me_area.REGISTRY_FILE
    registry.write_text('{\n  "registry": 1,\n  "modules": []\n}\n', encoding="utf-8")

    assert cli.main(["--repo-root", str(real_repo), "--config-dir", str(config_dir), "setup"]) == 0
    assert _listed(config_dir) == ["papaia-work"]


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
    assert row["models"] == ["papaia-chat"]
    assert row["metadata"]["tags"] == ["module:papaia-work"]
    env = _work_env(config_dir)
    assert hashlib.sha256(env["WORK_LITELLM_API_KEY"].encode()).hexdigest() == row["token"]
    assert env["WORK_SECRET_KEY"] == "kept"
    assert "PAPAIA_MODEL_KEY" not in env
    # A second start finds the key valid and changes nothing.
    assert model_gateway.sync(config_dir, REAL_REPO, gateway) == ([], [])


@pytest.mark.parametrize(("models", "embeds"), [
    ([{"model_name": "papaia-chat"}], False),
    ([{"model_name": "papaia-chat"}, {"model_name": "papaia-embed"}], True),
    # Another embedding model under another name is not the one the workplace asks for.
    ([{"model_name": "local-embed", "model_info": {"mode": "embedding"}}], False),
], ids=["no embedding route", "papaia-embed", "another name"])
def test_the_workplace_needs_the_embedding_model_only_where_it_has_a_route(
    tmp_path, models, embeds
):
    config_dir = _key_config(tmp_path, "litellm,work")
    rendered = config_dir / model_routes.LITELLM_CONFIG
    rendered.parent.mkdir(parents=True, exist_ok=True)
    models = [{**m, "litellm_params": {"model": "hosted_vllm/x"}} for m in models]
    rendered.write_text(yaml.safe_dump({"model_list": models}), encoding="utf-8")
    gateway = FakeLiteLLM()

    model_gateway.sync(config_dir, REAL_REPO, gateway, correlation=CORRELATION)

    (row,) = gateway.keys.values()
    expected = ["papaia-chat", "papaia-embed"] if embeds else ["papaia-chat"]
    assert row["models"] == expected
    aliases, judged, _ = model_gateway.core_module_judged(config_dir, REAL_REPO, "papaia-work")
    assert sorted(aliases) == expected
    assert set(judged.values()) == {"professional_secret"}


def _with_routes(tmp_path: Path, embed: str, settings: str = "") -> Path:
    """A stack with the workplace whose chat routes take everything and whose embedding route
    takes `embed`; `settings` are further lines of the workplace's .env."""
    config_dir = _key_config(tmp_path, "litellm,work")
    with (config_dir / "infra" / "work" / ".env").open("a", encoding="utf-8") as env:
        env.write(settings)
    rendered = config_dir / model_routes.LITELLM_CONFIG
    rendered.parent.mkdir(parents=True, exist_ok=True)
    classes = {"papaia-chat": "professional_secret",
               "papaia-structured": "professional_secret", "papaia-embed": embed}
    models = [{"model_name": name, "litellm_params": {"model": "hosted_vllm/x"},
               "model_info": {"papaia_max_class": value}} for name, value in classes.items()]
    rendered.write_text(yaml.safe_dump({"model_list": models}), encoding="utf-8")
    model_routes.render(config_dir)
    return config_dir


def test_an_embedding_route_below_the_files_is_named_without_a_warning(tmp_path, capsys):
    config_dir = _with_routes(tmp_path, "internal")

    cli_addon.report_core_route_classes(config_dir, REAL_REPO)
    out = capsys.readouterr()

    # Nothing is wrong and nothing has to be done: no file goes there.
    assert out.out == "" and "WARNING" not in out.err
    assert "NOTE" in out.err and "papaia-embed" in out.err and "words" in out.err
    assert "lowered" not in out.err

    result = doctor.check_model_gateway_classes_file(config_dir, REAL_REPO)
    assert result.status == doctor.PASS, result.summary
    assert "papaia-embed" in result.summary
    (item,) = result.details["optional_below_route"]
    assert (item["alias"], item["route_class"]) == ("papaia-embed", "internal")


def test_the_embedding_route_is_judged_by_the_class_of_files(tmp_path, capsys):
    # Mail keeps its higher class; it never goes to the embedding model as a file does.
    config_dir = _with_routes(tmp_path, "internal", "WORK_FILE_DATA_CLASS=internal\n")

    cli_addon.report_core_route_classes(config_dir, REAL_REPO)
    out = capsys.readouterr()

    assert "papaia-embed" not in out.out + out.err
    result = doctor.check_model_gateway_classes_file(config_dir, REAL_REPO)
    assert result.status == doctor.PASS and "papaia-embed" not in result.summary


def test_a_class_of_typed_text_above_that_of_files_counts_for_the_embedding_route(
    tmp_path, capsys
):
    # The workplace sends a file with at least the class of typed text.
    config_dir = _with_routes(
        tmp_path, "internal",
        "WORK_FILE_DATA_CLASS=internal\nWORK_TEXT_DATA_CLASS=personal\n")

    cli_addon.report_core_route_classes(config_dir, REAL_REPO)

    notes = [line for line in capsys.readouterr().err.splitlines() if "papaia-embed" in line]
    assert len(notes) == 1 and notes[0].startswith("NOTE") and "personal" in notes[0]


def test_with_the_file_search_off_no_embedding_model_is_asked_for(tmp_path, capsys):
    config_dir = _with_routes(tmp_path, "internal", "WORK_FILE_SEARCH=off\n")
    gateway = FakeLiteLLM()

    model_gateway.sync(config_dir, REAL_REPO, gateway, correlation=CORRELATION)
    cli_addon.report_core_route_classes(config_dir, REAL_REPO)

    (row,) = gateway.keys.values()
    assert row["models"] == ["papaia-chat"]
    assert "papaia-embed" not in "".join(capsys.readouterr())


def test_the_key_goes_with_the_profile(tmp_path):
    gateway = FakeLiteLLM()
    model_gateway.sync(_key_config(tmp_path, "litellm,work"), REAL_REPO, gateway)
    assert len(gateway.keys) == 1

    config_dir = _key_config(tmp_path, "litellm")
    # Not named as changed: its containers are gone and must not be started again.
    assert model_gateway.sync(config_dir, REAL_REPO, gateway) == ([], [])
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


def _bff_environment(tmp_path: Path, work_env: str) -> dict:
    """The environment of papaia-work-bff as `docker compose config` resolves it with
    `work_env` as infra/work/.env: through `include:`, as in the core's compose file."""
    if shutil.which("docker") is None or subprocess.run(
        ["docker", "compose", "version"], capture_output=True, check=False
    ).returncode != 0:
        if REQUIRE_COMPOSE:
            pytest.fail("PAPAIA_REQUIRE_GOLDEN_COMPOSE is set but Docker Compose is missing")
        pytest.skip("docker compose is not available")
    (tmp_path / "work").mkdir()
    shutil.copy(WORK_COMPOSE, tmp_path / "work" / "docker-compose.yml")
    (tmp_path / "work" / ".env").write_text(work_env, encoding="utf-8")
    (tmp_path / "root.env").write_text("", encoding="utf-8")
    (tmp_path / "compose.yml").write_text(
        "include:\n  - path: ./work/docker-compose.yml\n"
        "networks:\n  papaia-net: {}\n  papaia-audit-ingest-net: {}\n  papaia-extract-net: {}\n",
        encoding="utf-8",
    )
    clean = {k: v for k, v in os.environ.items() if not k.endswith("_DATA_CLASS")}
    done = subprocess.run(
        ["docker", "compose", "-p", "work-settings", "-f", str(tmp_path / "compose.yml"),
         "--env-file", str(tmp_path / "root.env"), "--profile", "work",
         "config", "--format", "json"],
        capture_output=True, text=True, timeout=120, check=False, env=clean,
    )
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout)["services"]["papaia-work-bff"]["environment"]


HIGHEST = "professional_secret"


@pytest.mark.parametrize(
    ("work_env", "text", "file", "single"),
    [
        ("", "internal", HIGHEST, HIGHEST),
        ("WORK_INPUT_DATA_CLASS=personal\n", "personal", "personal", "personal"),
        ("WORK_INPUT_DATA_CLASS=personal\nWORK_TEXT_DATA_CLASS=public\n",
         "public", "personal", "personal"),
        ("WORK_INPUT_DATA_CLASS=\nWORK_FILE_DATA_CLASS=confidential\n",
         "internal", "confidential", HIGHEST),
    ],
)
def test_the_backend_gets_the_data_classes(tmp_path, work_env, text, file, single):
    environment = _bff_environment(tmp_path, work_env)

    assert environment["WORK_TEXT_DATA_CLASS"] == text
    assert environment["WORK_FILE_DATA_CLASS"] == file
    # The only one a workplace before 0.6.0 reads: never empty, and what the operator set.
    assert environment["WORK_INPUT_DATA_CLASS"] == single
    assert environment["WORK_MAIL_DATA_CLASS"] == HIGHEST


def test_the_compose_file_reads_the_key_the_sync_writes():
    service = yaml.safe_load(WORK_COMPOSE.read_text(encoding="utf-8"))["services"][
        "papaia-work-bff"
    ]
    module = model_gateway.CORE_MODULES["papaia-work"]
    assert service["environment"]["WORK_LITELLM_API_KEY"] == f"${{{module[3]}:-}}"
    assert module[4] == ("papaia-work-bff", "work-web")


# ── further models of the operator (Fidonis/papaia#926) ──────────────────────


# The chat models of the rendered gateway configuration of `_naming`.
SERVED = ("papaia-chat", "papaia-structured", "papaia-big", "papaia-code")


def _naming(tmp_path: Path, **values: str) -> Path:
    """The gateway and the workplace on, rendered with the models SERVED and with `values`
    in infra/work/.env."""
    config_dir = _key_config(tmp_path, "litellm,work")
    env = config_dir / "infra" / "work" / ".env"
    common.write_env_file(env, {**common.parse_env_file(env), **values})
    rendered = config_dir / model_routes.LITELLM_CONFIG
    rendered.parent.mkdir(parents=True, exist_ok=True)
    rendered.write_text(yaml.safe_dump({"model_list": [
        {"model_name": name, "litellm_params": {"model": f"hosted_vllm/{name}"}}
        for name in SERVED
    ]}), encoding="utf-8")
    return config_dir


def test_a_named_model_is_on_the_key_and_no_other(tmp_path):
    config_dir = _naming(tmp_path, WORK_EXTRA_MODELS=" papaia-big,papaia-code , papaia-big,")
    gateway = FakeLiteLLM()

    model_gateway.sync(config_dir, REAL_REPO, gateway, correlation=CORRELATION)

    (row,) = gateway.keys.values()
    assert row["models"] == ["papaia-big", "papaia-chat", "papaia-code"]
    # No class is declared for them: a request that names none is judged as the highest.
    assert sorted(row["metadata"]["papaia_need_classes"]) == ["papaia-chat"]
    assert model_gateway.sync(config_dir, REAL_REPO, gateway) == ([], [])

    _naming(tmp_path, WORK_EXTRA_MODELS="")
    assert model_gateway.sync(config_dir, REAL_REPO, gateway) == (["papaia-work"], [])
    (row,) = gateway.keys.values()
    assert row["models"] == ["papaia-chat"]


def test_the_structured_alias_is_back_on_the_key_when_it_is_named(tmp_path):
    # The way an upgraded installation keeps what persons chose before 1.16.0.
    config_dir = _naming(tmp_path, WORK_EXTRA_MODELS="papaia-structured")
    rendered = yaml.safe_load((config_dir / model_routes.LITELLM_CONFIG).read_text("utf-8"))
    assert model_gateway.extra_model_problems(config_dir, rendered) == []
    gateway = FakeLiteLLM()

    model_gateway.sync(config_dir, REAL_REPO, gateway, correlation=CORRELATION)

    (row,) = gateway.keys.values()
    assert row["models"] == ["papaia-chat", "papaia-structured"]


@pytest.mark.parametrize("name", ["all-proxy-models", "papaia-gone"])
def test_a_value_changed_since_the_render_does_not_reach_the_key(tmp_path, caplog, name):
    # `start` refuses such a name before it renders; the key is made minutes later.
    config_dir = _naming(tmp_path, WORK_EXTRA_MODELS=f"{name},papaia-big")
    gateway = FakeLiteLLM()

    with caplog.at_level(logging.WARNING):
        model_gateway.sync(config_dir, REAL_REPO, gateway, correlation=CORRELATION)

    (row,) = gateway.keys.values()
    assert row["models"] == ["papaia-big", "papaia-chat"]
    assert f"'{name}'" in caplog.text


def test_without_a_rendered_configuration_no_further_model_goes_on_the_key(tmp_path, caplog):
    config_dir = _naming(tmp_path, WORK_EXTRA_MODELS="papaia-big")
    (config_dir / model_routes.LITELLM_CONFIG).unlink()
    gateway = FakeLiteLLM()

    with caplog.at_level(logging.WARNING):
        model_gateway.sync(config_dir, REAL_REPO, gateway, correlation=CORRELATION)

    (row,) = gateway.keys.values()
    assert row["models"] == ["papaia-chat"]
    assert "no further model goes on its key" in caplog.text


@pytest.fixture
def preflight(monkeypatch, tmp_path):
    """The upgrade's preflight over the gateway configuration of this repository, the target,
    with every other check passing."""
    monkeypatch.setattr(render_core, "BASE_RENDER_TARGETS", [model_routes.LITELLM_CONFIG])
    monkeypatch.setattr(backup_crypt, "require_recipients", lambda _config: ["ops"])
    monkeypatch.setattr(cli, "_resolve_backup_dir", lambda _config, _override: tmp_path)
    monkeypatch.setattr(backup_crypt, "check_target", lambda _config, _dir: "id")
    monkeypatch.setattr(backup_crypt, "check_free_space", lambda _dir: None)

    def run(profiles="litellm,work", *, migrations_due=False):
        # The installed rendering serves papaia-big; the target's render does not.
        config_dir = _naming(tmp_path, WORK_EXTRA_MODELS="papaia-big")
        (config_dir / ".env").write_text(f"COMPOSE_PROFILES={profiles}\n", encoding="utf-8")
        (config_dir / "deployment.yaml").write_text("addons: []\n", encoding="utf-8")
        return cli.upgrade_preflight_findings(
            config_dir, REAL_REPO, kept_restore_point=False, migrations_due=migrations_due
        )

    return run


def test_the_upgrade_stops_at_once_for_a_named_model_the_target_lacks(preflight):
    findings, warnings = preflight()

    assert warnings == []
    [finding] = findings
    assert finding.startswith("the target release would not start: WORK_EXTRA_MODELS")
    assert "'papaia-big' is not a model of the gateway" in finding


def test_with_migrations_due_the_upgrade_only_warns_about_it(preflight):
    findings, warnings = preflight(migrations_due=True)

    assert findings == []
    assert "'papaia-big' is not a model of the gateway" in warnings[0]


@pytest.mark.parametrize("profiles", ["litellm", "work"])
def test_without_the_workplace_or_the_gateway_the_upgrade_does_not_judge_the_names(
    preflight, profiles
):
    assert preflight(profiles) == ([], [])


@pytest.mark.parametrize(("offered", "warned"), [
    ("", False),
    ("papaia-chat,papaia-big", False),
    ("papaia-chat", True),
])
def test_a_list_of_the_workplace_that_hides_a_named_model_is_warned_about(
    tmp_path, caplog, offered, warned
):
    config_dir = _naming(tmp_path, WORK_EXTRA_MODELS="papaia-big", WORK_MODELS=offered)

    with caplog.at_level(logging.WARNING):
        model_gateway.sync(config_dir, REAL_REPO, FakeLiteLLM(), correlation=CORRELATION)

    assert ("does not name papaia-big" in caplog.text) is warned


@pytest.mark.parametrize(("work_env", "default"), [
    ("", ""),
    ("WORK_EXTRA_MODELS=\n", ""),
    ("WORK_EXTRA_MODELS=papaia-big\n", "papaia-chat"),
    ("WORK_EXTRA_MODELS=papaia-big\nWORK_DEFAULT_MODEL=papaia-big\n", "papaia-big"),
])
def test_a_conversation_still_starts_on_papaia_chat(tmp_path, work_env, default):
    assert _bff_environment(tmp_path, work_env)["WORK_DEFAULT_MODEL"] == default


@pytest.mark.skipif(not BASHES, reason="bash is not available")
@pytest.mark.parametrize("bash", BASHES)
def test_a_refused_render_starts_nothing_also_where_errexit_is_off(bash, tmp_path):
    # As the upgrade calls `start`: in a subshell of a `||` list, where `set -e` is off.
    done, calls = _lifecycle(
        bash, tmp_path,
        'py_cli() { echo "py_cli $*" >> "$LOG"; [ "$1" != render ] || return 3; }\n'
        'rc=0; ( cmd_start ) || rc=$?; echo "rc=$rc"',
    )

    assert "rc=3" in done.stdout, done.stdout + done.stderr
    assert calls[-1] == "py_cli render --push-follows", calls


def test_a_later_setup_keeps_the_named_models(real_repo, config_dir):  # noqa: F811
    assert _setup(real_repo, config_dir) == 0
    env = config_dir / "infra" / "work" / ".env"
    assert _work_env(config_dir)["WORK_EXTRA_MODELS"] == ""
    common.write_env_file(env, {**_work_env(config_dir), "WORK_EXTRA_MODELS": "papaia-big"})

    assert cli.main(["--repo-root", str(real_repo), "--config-dir", str(config_dir), "setup"]) == 0
    assert _work_env(config_dir)["WORK_EXTRA_MODELS"] == "papaia-big"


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


def _registry_config(tmp_path: Path, profiles: str) -> Path:
    config_dir = tmp_path / "papaia-config"
    config_dir.mkdir(exist_ok=True)
    (config_dir / ".env").write_text(f"COMPOSE_PROFILES={profiles}\n", encoding="utf-8")
    return config_dir


def test_mein_bereich_lists_it_with_its_own_declaration_while_the_profile_is_on(tmp_path):
    config_dir = _registry_config(tmp_path, "me,work")
    assert me_area.render(config_dir, REAL_REPO) is True
    doc = json.loads((config_dir / "personal-settings" / "registry.yaml").read_text("utf-8"))
    shipped = yaml.safe_load(WORK_SETTINGS.read_text(encoding="utf-8"))
    assert doc == {"registry": 1, "modules": [shipped["personal_settings"]]}
    (module,) = doc["modules"]
    assert (module["api"], module["module"], module["exposes"]) == (2, "papaia-work", "work.me")
    # Summary, export and erasure are what "Meine Daten" needs.
    assert module["data"]["summary"] and module["data"]["export"]
    assert [c["id"] for c in module["data"]["categories"]] == [
        "conversations", "analyses", "mail_accounts",
    ]  # fmt: skip
    # `me-web` trusts the platform CA for it under kritis; it gets no CA file of its own.
    assert list((config_dir / "personal-settings" / "module-ca").iterdir()) == []
    assert me_area.render(config_dir, REAL_REPO) is False

    _registry_config(tmp_path, "me")
    assert me_area.render(config_dir, REAL_REPO) is True
    assert _listed(config_dir) == []
    _registry_config(tmp_path, "me,work")
    assert me_area.render(config_dir, REAL_REPO) is True
    assert _listed(config_dir) == ["papaia-work"]


def test_its_declaration_finds_its_address_and_audience_in_the_catalog(tmp_path):
    entry = _catalog(tmp_path)["work.me"]
    declared = yaml.safe_load(WORK_SETTINGS.read_text(encoding="utf-8"))["personal_settings"]
    assert (entry["id"], entry["kind"]) == (declared["exposes"], "me")
    assert entry["address"] == "http://papaia-work-bff:8000/api/me/settings"
    # What the person sees in Mein Bereich is recorded as kept data of the workplace.
    offer = next(
        e
        for e in yaml.safe_load((WORK_SETTINGS.parent / "exposes.yaml").read_text("utf-8"))[
            "exposes"
        ]
        if e["kind"] == "ui"
    )
    recorded = {c["id"] for c in offer["storage"]["categories"]}
    assert {c["id"] for c in declared["data"]["categories"]} <= recorded


CONNECT_SETTINGS = {
    "api": 2,
    "module": "papaia-connect",
    "title": {"de": "Konten", "en": "Accounts"},
    "exposes": "connect.me",
    "groups": [],
}
CONNECT_ME = {"id": "connect.me", "kind": "me", "audience": "papaia-connect"}


def _connect_repo(tmp_path: Path, settings: object, exposes: object) -> Path:
    """A checkout whose core profile `connect` ships a personal area."""
    folder = tmp_path / "repo" / "src" / "infra" / "connect"
    folder.mkdir(parents=True)
    text = settings if isinstance(settings, str) else yaml.safe_dump(settings)
    (folder / "personal-settings.yaml").write_text(text, encoding="utf-8")
    (folder / "exposes.yaml").write_text(yaml.safe_dump(exposes), encoding="utf-8")
    return tmp_path / "repo"


def test_any_core_profile_that_ships_a_declaration_is_listed_while_it_is_on(tmp_path):
    repo = _connect_repo(
        tmp_path, {"personal_settings": CONNECT_SETTINGS}, {"exposes": [CONNECT_ME]}
    )
    doc, cas = me_area.registry(_registry_config(tmp_path, "me,connect"), repo)
    assert doc["modules"] == [CONNECT_SETTINGS] and cas == {}
    assert me_area.registry(_registry_config(tmp_path, "me"), repo)[0]["modules"] == []


@pytest.mark.parametrize(
    ("settings", "exposes", "reason"),
    [
        (CONNECT_SETTINGS, [], "exposes must name an entry of kind me"),
        (CONNECT_SETTINGS, None, "exposes must name an entry of kind me"),
        (CONNECT_SETTINGS, [{**CONNECT_ME, "kind": "rest"}], "not 'connect.me'"),
        ({**CONNECT_SETTINGS, "exposes": "work.me"}, [CONNECT_ME], "not 'work.me'"),
        ({k: v for k, v in CONNECT_SETTINGS.items() if k != "exposes"}, [CONNECT_ME], "not None"),
        (
            {**CONNECT_SETTINGS, "module": "papaia-work"},
            [CONNECT_ME],
            "module must be the core module's own name 'papaia-connect'",
        ),
        ({**CONNECT_SETTINGS, "api": "2"}, [CONNECT_ME], "api must be a positive integer"),
        (None, [CONNECT_ME], "personal_settings must be a mapping"),
        ("personal_settings: [", [CONNECT_ME], "personal-settings.yaml cannot be read"),
        ("- 1\n", [CONNECT_ME], "personal-settings.yaml must hold a mapping"),
    ],
)
def test_a_core_declaration_that_is_not_the_profiles_own_is_left_out_with_a_warning(
    tmp_path, caplog, settings, exposes, reason
):
    body = settings if isinstance(settings, str) else {"personal_settings": settings}
    repo = _connect_repo(tmp_path, body, {"exposes": exposes})
    with caplog.at_level(logging.WARNING, logger=me_area.__name__):
        doc, _ = me_area.registry(_registry_config(tmp_path, "me,connect"), repo)
    assert doc["modules"] == []
    assert "personal settings of papaia-connect left out" in caplog.text
    assert reason in caplog.text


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
    halt, memory = [v for v in bff["volumes"] if isinstance(v, dict)]
    assert memory["target"] == "/run/papaia-memory" and memory["read_only"] is True
    assert halt["target"] == bff["environment"]["PAPAIA_HALT_DIR"] == "/run/papaia-halt"
    assert halt["read_only"] is True and halt["bind"]["create_host_path"] is False


def test_an_external_identity_provider_clears_the_local_ca_of_its_sign_in(config_dir):
    gen_override.generate_ssl_cert_override(config_dir, "external_oidc")
    path = config_dir / "overrides" / "docker-compose.ssl-cert.override.yml"
    services = yaml.safe_load(path.read_text(encoding="utf-8"))["services"]
    assert services["papaia-work-bff"]["environment"] == {"WORK_OIDC_CA_FILE": ""}


def test_work_web_is_restarted_whenever_compose_recreates_its_backend():
    # Fidonis/papaia#786: nginx resolves papaia-work-bff once, when it starts.
    web = yaml.safe_load(WORK_COMPOSE.read_text(encoding="utf-8"))["services"]["work-web"]
    assert web["depends_on"]["papaia-work-bff"] == {
        "condition": "service_healthy",
        "restart": True,
    }


def test_a_new_key_starts_the_front_of_the_backend_again_too(tmp_path, monkeypatch, capsys):
    config_dir = _key_config(tmp_path, "litellm,work")
    gateway = FakeLiteLLM()
    monkeypatch.setattr(model_gateway, "connect", lambda *a, **k: gateway)
    monkeypatch.setattr(model_gateway, "wait_ready", lambda *a, **k: None)
    args = argparse.Namespace(config_dir=str(config_dir), repo_root=str(REAL_REPO), timeout=1)

    assert cli.cmd_model_keys_sync(args) == 0
    lines = capsys.readouterr().out.splitlines()
    # `start` recreates these with --no-deps, which Compose's restart-on-dependency ignores.
    assert "MODEL_KEY_CHANGED_CORE=papaia-work-bff work-web" in lines


# The settings for answers and files with the defaults of papaia-work 0.6.0 (its `Settings`).
OPERATOR_SETTINGS = {
    "WORK_TOOL_CHOICE": "on",
    "WORK_CALCULATION_TOOLS": "on",
    "WORK_OWN_PRESETS": "true",
    "WORK_TURN_TOKEN_BUDGET": "0",
    "WORK_FILE_MAX_BYTES": str(20 * 1024 * 1024),
    "WORK_FILES_PERSON_MAX_BYTES": str(200 * 1024 * 1024),
}


@pytest.mark.parametrize(("name", "default"), OPERATOR_SETTINGS.items())
def test_the_settings_for_answers_and_files_reach_the_workplace(name, default):
    """`:-`, not `-`: the workplace refuses an empty number, so an emptied line keeps the
    default. The example file and the documentation name each setting."""
    module = REAL_REPO / "src" / "infra" / "work"
    compose = yaml.safe_load((module / "docker-compose.yml").read_text(encoding="utf-8"))
    environment = compose["services"]["papaia-work-bff"]["environment"]
    assert environment[name] == f"${{{name}:-{default}}}"
    assert common.parse_env_file(module / ".env.example")[name] == default
    documented = (REAL_REPO / "docs" / "configuration.md").read_text(encoding="utf-8")
    assert f"| `{name}` |" in documented
