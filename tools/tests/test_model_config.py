"""The prices of models.yaml in both gateways, and what papaia-manager reads and changes of
the operator's models (lib/model_config.py). With the installation of
test_agentgateway.py."""

from __future__ import annotations

import ipaddress
import json
from collections.abc import Iterator
from decimal import Decimal
from pathlib import Path

import audit_row_check
import pytest
import test_agentgateway as base
import yaml
from install_helpers import Installation, run_cli
from test_agentgateway_keys import _addon

from lib import (
    agentgateway,
    cli,
    common,
    hosted_model,
    model_config,
    model_file,
    model_gateway,
    model_prices,
    settings,
    subnet_pool,
)

_HOST = "inference.example.lan"
_URL = f"https://{_HOST}:8443/v1"
_LOCAL = "http://localai:8080/v1"
_KEY = "sk-provider-0123456789abcdefghij"
_PERSON = "anna.example"

_HAND_WRITTEN = """\
# Our models.
models:
  # the big one
  - name: team-chat
    url: http://localai:8080/v1
    model: qwen2.5-7b-instruct-q4   # served by LocalAI
    price:
      input: 0.15
      output: 0.6

  # the small one
  - name: team-mini
    url: http://localai:8080/v1
    model: qwen2.5-7b-instruct-q4
"""


@pytest.fixture(scope="module")
def prepared(tmp_path_factory) -> Installation:
    """The installation of test_agentgateway.py, made once for this module."""
    with pytest.MonkeyPatch.context() as patch:
        patch.setenv("PAPAIA_CTL_NO_AUDIT_DELIVERY", "1")
        inst = Installation(tmp_path_factory.mktemp("models"), list(base.FLAGS))
        inst.setup(*base.FLAGS)
        base._profiles(inst.config, "memory", "agentgateway")
        run_cli(inst.repo, inst.config, "render")
        base._give_keys(inst.config)
        run_cli(inst.repo, inst.config, "render")
    return inst


def _files(root: Path) -> dict[Path, tuple[bytes, int]]:
    return {p: (p.read_bytes(), p.stat().st_mode & 0o7777)
            for p in root.rglob("*") if p.is_file() and not p.is_symlink()}


@pytest.fixture
def installation(prepared: Installation) -> Iterator[Installation]:
    """The installation as it was made: what a test changes of its files is undone."""
    before = _files(prepared.workspace)
    yield prepared
    after = _files(prepared.workspace)
    for path in after.keys() - before.keys():
        path.unlink()
    for path, (content, mode) in before.items():
        if after.get(path) != (content, mode):
            if path.exists():
                path.chmod(0o600)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content)
            path.chmod(mode)


def _models_file(inst: Installation, text: str) -> Path:
    path = inst.config / model_file.MODELS_FILE
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def _render(inst: Installation) -> None:
    run_cli(inst.repo, inst.config, "render")


def _litellm(inst: Installation) -> dict[str, dict]:
    path = inst.config / "ai/litellm/config.yaml"
    config = yaml.safe_load(path.read_text(encoding="utf-8"))
    return {e["model_name"]: e for e in config["model_list"]}


def _gateway(inst: Installation) -> dict:
    return yaml.safe_load((inst.config / agentgateway.CONFIG_FILE).read_text(encoding="utf-8"))


def _served(inst: Installation) -> dict[str, dict]:
    return {m["name"]: m for m in _gateway(inst)["llm"]["models"]}


def _request(inst: Installation, **members) -> dict:
    return {"format": model_config.CHANGE_FORMAT,
            "revision": model_config.revision(inst.config), **members}


def _apply(inst: Installation, request: dict, key: str | None = None,
           person: str = _PERSON) -> dict:
    return model_config.apply(inst.config, inst.repo, request, person, key)


def _check(inst: Installation, request: dict, key: str | None = None) -> dict:
    return model_config.check(inst.config, inst.repo, request, key)


def _codes(inst: Installation, request: dict, key: str | None = None) -> list[tuple]:
    with pytest.raises(model_config.Refused) as refused:
        _check(inst, request, key)
    return [(e["code"], e["entry"], e["field"]) for e in refused.value.errors]


def _shown(inst: Installation) -> dict[str, dict]:
    return {m["name"]: m for m in model_config.show(inst.config, inst.repo)["models"]}


def _audit_rows(inst: Installation) -> list[dict]:
    path = inst.config / "audit/outbox/papaia-ctl.jsonl"
    rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
    return [r for r in rows if r["writer"] == model_config.WRITER]


def _snapshot(config: Path) -> dict[str, bytes]:
    return {p.relative_to(config).as_posix(): p.read_bytes()
            for p in config.rglob("*") if p.is_file() and "state" not in p.parts}


def _external(name: str = "team-chat", url: str = _URL, **more) -> dict:
    return {"name": name, "url": url, "model": "org/model-name", **more}


# ── prices in both gateways ────────────────────────────────────────────────


def test_prices_reach_both_gateways(installation):
    _models_file(installation, _HAND_WRITTEN)
    _render(installation)

    litellm = _litellm(installation)
    assert litellm["team-chat"]["litellm_params"]["input_cost_per_token"] == 1.5e-07
    assert litellm["team-chat"]["litellm_params"]["output_cost_per_token"] == 6e-07
    assert "input_cost_per_token" not in litellm["team-mini"]["litellm_params"]

    served = _served(installation)
    assert served["team-chat"]["provider"]["custom"]["providerOverride"] == "papaia/team-chat"
    assert "providerOverride" not in served["team-mini"]["provider"]["custom"]

    document = _gateway(installation)
    [source] = document["config"]["modelCatalog"]
    rates = {"rates": {"input": "0.15", "output": "0.6"}}
    assert source["inline"]["providers"]["papaia/team-chat"]["models"] == {
        "qwen2.5-7b-instruct-q4": rates, "team-chat": rates}
    routes = {r["name"]: r for r in document["routes"]}
    prices = routes["manager-prices"]
    assert prices["matches"] == [{"method": "GET", "path": {"exact": "/papaia/prices"}}]
    # The manager's key and no other.
    assert prices["policies"]["apiKey"] == routes["manager-read"]["policies"]["apiKey"]
    body = json.loads(prices["policies"]["directResponse"]["body"])
    assert body["currency"] == "USD"
    assert body["models"] == {"team-chat": {"input": "0.15", "output": "0.6"}}
    assert agentgateway.kept_content(installation.config) is None


def test_without_a_price_nothing_about_prices_is_rendered(installation):
    _models_file(installation, yaml.safe_dump(
        {"models": [{"name": "team-mini", "url": _LOCAL}]}))
    _render(installation)
    document = _gateway(installation)
    assert "modelCatalog" not in document["config"]
    assert "manager-prices" not in [r["name"] for r in document["routes"]]
    assert _litellm(installation)["team-mini"]["litellm_params"] == {
        "model": "hosted_vllm/team-mini", "api_base": _LOCAL, "api_key": "none"}


def test_a_price_of_the_litellm_overlay_is_carried_over(installation):
    overlay = installation.config / "overlay/ai/litellm/config.yaml"
    overlay.parent.mkdir(parents=True, exist_ok=True)
    overlay.write_text(yaml.safe_dump({"model_list": [{
        "model_name": "old-chat",
        "litellm_params": {"model": "hosted_vllm/served", "api_base": _LOCAL, "api_key": "none"},
        "model_info": {"input_cost_per_token": 2e-06, "output_cost_per_token": 8e-06},
    }]}), encoding="utf-8")
    common.write_env_file(installation.config / ".env",
                          {model_gateway.DEFAULT_MODEL_VAR: "old-chat"})
    _render(installation)
    body = json.loads({r["name"]: r for r in _gateway(installation)["routes"]}[
        "manager-prices"]["policies"]["directResponse"]["body"])
    # The alias is priced as the model it stands for.
    assert body["models"]["old-chat"] == body["models"]["papaia-chat"] == {
        "input": "2", "output": "8"}


@pytest.mark.parametrize(("price", "field"), [
    ("{input: -1}", "price.input"),
    ("{output: cheap}", "price.output"),
    ("{input: 1, cached: 1}", "price.cached"),
    ("{input: true}", "price.input"),
])
def test_a_wrong_price_stops_the_render_and_names_it(installation, capsys, price, field):
    _models_file(installation,
                 f"models:\n  - name: team-mini\n    url: {_LOCAL}\n    price: {price}\n")
    code = cli.main(["--repo-root", str(installation.repo), "--config-dir",
                     str(installation.config), "render"])
    assert code != 0
    error = capsys.readouterr().err
    assert "model team-mini" in error and f"`{field}`" in error


def test_the_currency_is_a_setting_and_reaches_the_price_list(installation):
    assert settings.show(installation.config)["models"] == {
        "currency": "USD", "default": True}
    run_cli(installation.repo, installation.config, "settings-set",
            "--key=models.currency", "--value=EUR")
    assert settings.show(installation.config)["models"] == {
        "currency": "EUR", "default": False}
    _models_file(installation, _HAND_WRITTEN)
    _render(installation)
    body = {r["name"]: r for r in _gateway(installation)["routes"]}[
        "manager-prices"]["policies"]["directResponse"]["body"]
    assert json.loads(body)["currency"] == "EUR"
    with pytest.raises(settings.SettingsError):
        settings.set_value(installation.config, installation.repo, "models.currency", "euro")
    run_cli(installation.repo, installation.config, "settings-unset", "--key=models.currency")
    assert model_prices.currency(installation.config) == "USD"


def test_structured_output_may_have_a_model_of_its_own(installation):
    _models_file(installation, _HAND_WRITTEN)
    env = installation.config / ".env"
    common.write_env_file(env, {model_gateway.DEFAULT_MODEL_VAR: "team-chat"})
    _render(installation)
    litellm = _litellm(installation)
    assert litellm["papaia-structured"]["litellm_params"] == litellm[
        "team-chat"]["litellm_params"]
    common.write_env_file(env, {model_gateway.DEFAULT_STRUCTURED_VAR: "team-mini"})
    _render(installation)
    litellm = _litellm(installation)
    assert litellm["papaia-structured"]["litellm_params"] == litellm[
        "team-mini"]["litellm_params"]
    assert litellm["papaia-chat"]["litellm_params"] == litellm["team-chat"]["litellm_params"]


# ── what the manager reads ─────────────────────────────────────────────────


def test_show_tells_whose_a_model_is_and_its_price(installation):
    _models_file(installation, _HAND_WRITTEN)
    _render(installation)
    answer = model_config.show(installation.config, installation.repo)
    assert answer["format"] == "papaia.model-config/1" and answer["gateway"] == "litellm"
    assert answer["currency"] == "USD" and answer["has_comments"] and not answer["four_eyes"]
    models = {m["name"]: m for m in answer["models"]}
    assert models["team-chat"]["origin"] == "operator" and models["team-chat"]["editable"]
    assert models["team-chat"]["price"] == {"input": "0.15", "output": "0.6"}
    assert models["team-mini"]["price"] is None and models["team-mini"]["local"]
    shipped = models["qwen2.5-7b-instruct-q4"]
    assert shipped["origin"] == "papaia" and not shipped["editable"]
    assert not any(name.startswith("papaia-") for name in models)


# ── checking and applying ──────────────────────────────────────────────────


@pytest.mark.parametrize("url", [
    "http://keycloak:8080/v1",
    "http://model-guard:8080/v1",
    "http://localhost:11434/v1",
    "http://127.0.0.1:8080/v1",
    "http://127.1:8080/v1",
    "http://[::1]:8080/v1",
    "http://[::ffff:127.0.0.1]:8080/v1",
    "http://0.0.0.0:8080/v1",
    "http://169.254.169.254/v1",
    "http://[fd00:ec2::254]/v1",
    "http://host.docker.internal:5432/v1",
    "https://api.localhost/v1",
])
def test_an_address_inside_the_installation_is_refused(installation, url):
    _render(installation)
    before = _snapshot(installation.config)
    assert _codes(installation, _request(installation, set=[_external(url=url)])) == [
        ("inside_installation", "team-chat", "url")]
    assert _snapshot(installation.config) == before


def test_the_networks_of_the_installation_are_no_server_of_the_lan(installation, monkeypatch):
    """A private address is a server of the LAN after the confirmed step, unless it lies in
    a network of the installation."""
    _render(installation)
    project = subnet_pool.project(common.parse_env_file(installation.config / ".env"))
    monkeypatch.setattr(subnet_pool, "host_networks", lambda *a, **k: [
        {"name": "x", "project": project, "key": "papaia-net",
         "subnets": [ipaddress.ip_network("172.18.0.0/16")]},
        {"name": "other", "project": "other", "key": "",
         "subnets": [ipaddress.ip_network("172.19.0.0/16")]}])

    def codes(address: str) -> list[tuple]:
        request = _request(installation, set=[_external(url=f"http://{address}:8000/v1")],
                           trust=[f"http://{address}:8000"])
        try:
            _check(installation, request)
        except model_config.Refused as refused:
            return [(e["code"], e["field"]) for e in refused.errors]
        return []

    inside = [("inside_installation", "trust"), ("inside_installation", "url")]
    assert codes("172.18.0.5") == inside
    assert codes("172.19.0.5") == [] and codes("192.168.50.10") == [], "a server of the LAN"

    common.write_env_file(installation.config / ".env",
                          {"PAPAIA_SUBNET_POOL": "10.200.0.0/16"})
    assert codes("10.200.3.4") == inside


def test_the_model_servers_of_the_stack_stay_reachable(installation):
    _render(installation)
    for url in (_LOCAL, "http://speaches:8000/v1", "http://jina-reranker-api:8000/v1"):
        codes = None
        try:
            _check(installation, _request(installation, set=[_external(url=url)]))
        except model_config.Refused as refused:
            codes = [e["code"] for e in refused.errors]
        assert codes is None or "inside_installation" not in codes, (url, codes)


def test_check_writes_nothing_and_asks_for_the_server_to_be_declared(installation):
    _render(installation)
    before = _snapshot(installation.config)
    request = _request(installation, set=[_external()], provider_key_for="team-chat")
    assert _codes(installation, request, _KEY) == [
        ("untrusted_endpoint", "team-chat", "url")]
    request["trust"] = [f"https://{_HOST}:8443"]
    answer = _check(installation, request, _KEY)
    assert answer["status"] == "checked"
    assert answer["changes"] == [{"name": "team-chat", "action": "add"}]
    assert answer["trust_added"] == [f"https://{_HOST}:8443"]
    assert _KEY not in json.dumps(answer)
    assert _snapshot(installation.config) == before


def test_apply_stores_the_key_and_the_server_and_leaves_no_key_behind(installation):
    _render(installation)
    answer = _apply(installation, _request(
        installation, set=[_external(price={"input": "0.15", "output": 0.6})],
        provider_key_for="team-chat", trust=[f"https://{_HOST}:8443"],
        defaults={"chat": "team-chat"}), _KEY)
    assert answer["status"] == "applied" and answer["id"]

    env = common.parse_env_file(installation.config / hosted_model.LITELLM_ENV)
    assert env["INFERENCE_HOST_TEAM_CHAT"] == _KEY
    root = common.parse_env_file(installation.config / ".env")
    assert root[hosted_model.TRUSTED_VAR] == f"https://{_HOST}:8443"
    assert root[model_gateway.DEFAULT_MODEL_VAR] == "team-chat"
    text = (installation.config / model_file.MODELS_FILE).read_text(encoding="utf-8")
    assert _KEY not in text and "INFERENCE_HOST_TEAM_CHAT" in text
    shown = _shown(installation)["team-chat"]
    assert shown["key"] == {"variable": "INFERENCE_HOST_TEAM_CHAT", "set": True}
    assert shown["price"] == {"input": "0.15", "output": "0.6"} and not shown["local"]

    _render(installation)
    assert _served(installation)["team-chat"]["backendTunnel"]

    rows = _audit_rows(installation)
    assert {r["sub"] for r in rows} == {_PERSON}
    assert {(r["object_ref"]["type"], r["object_ref"]["id"]) for r in rows} >= {
        ("model", "team-chat"), ("setting", hosted_model.TRUSTED_VAR),
        ("setting", model_gateway.DEFAULT_MODEL_VAR)}
    assert _KEY not in json.dumps(rows)
    assert _KEY not in (installation.config / model_config.LAST_FILE).read_text("utf-8")
    files = audit_row_check.jsonl_files(installation.config)
    assert not audit_row_check.refused_rows(installation.config, files)


def test_a_class_the_route_cannot_take_is_refused(installation):
    _render(installation)
    lan = "http://192.168.10.20:8000"
    over = _external("lan", f"{lan}/v1", **{"class": "confidential"})
    request = _request(installation, set=[over], trust=[lan])
    assert _codes(installation, request) == [("class_not_allowed", "lan", "class")]
    within = _external("lan", f"{lan}/v1", **{"class": "internal"})
    assert _check(installation, _request(
        installation, set=[within], trust=[lan]))["status"] == "checked"


def test_a_model_of_an_add_on_is_shown_and_keeps_its_name(installation):
    _addon(installation, "other", {
        "model_name": "other-chat",
        "litellm_params": {"model": "hosted_vllm/served", "api_base": "http://other-llm:8000/v1",
                           "api_key": "none"}}, services=("other-llm",))
    _render(installation)
    shown = _shown(installation)["other-chat"]
    assert shown["origin"] == "addon" and not shown["editable"] and shown["local"]
    taken = _request(installation, set=[{"name": "other-chat", "url": _LOCAL}])
    assert ("name_taken", "other-chat", "name") in _codes(installation, taken)
    # A service of the add-on is inside the installation, for the check as for the render.
    request = _request(installation, set=[{"name": "mine", "url": "http://other-llm:8000/v1"}])
    assert _apply(installation, request)["status"] == "applied"
    _render(installation)
    assert _shown(installation)["mine"]["local"]
    assert "mine" in _litellm(installation)


def test_a_priced_model_makes_the_operators_price_count(installation):
    setting = "custom_pricing_overrides_provider_returned_cost"
    path = installation.config / "ai/litellm/config.yaml"
    _render(installation)
    assert setting not in yaml.safe_load(path.read_text("utf-8"))["litellm_settings"]
    _models_file(installation, _HAND_WRITTEN)
    _render(installation)
    assert yaml.safe_load(path.read_text("utf-8"))["litellm_settings"][setting] is True


def test_a_stored_key_is_not_sent_to_another_address(installation):
    _render(installation)
    _apply(installation, _request(
        installation, set=[_external()], provider_key_for="team-chat",
        trust=[f"https://{_HOST}:8443"]), _KEY)
    _render(installation)
    moved = _external(url="https://other.example.lan/v1")
    request = _request(installation, set=[moved], trust=["https://other.example.lan"])
    assert _codes(installation, request) == [("key_required", "team-chat", "key")]
    # Another model cannot borrow it for another address either.
    borrowed = _external("other", "https://other.example.lan/v1",
                         key="INFERENCE_HOST_TEAM_CHAT")
    request = _request(installation, set=[borrowed], trust=["https://other.example.lan"])
    assert _codes(installation, request) == [("key_required", "other", "key")]
    # Another path on the same server keeps it.
    assert _check(installation, _request(
        installation, set=[_external(url=f"https://{_HOST}:8443/api/v1")]))["status"] == "checked"
    # Entered again, it goes to the new address under a variable of its own.
    request = _request(installation, set=[moved], trust=["https://other.example.lan"],
                       provider_key_for="team-chat")
    assert _apply(installation, request, "sk-other-0123456789")["status"] == "applied"
    assert _shown(installation)["team-chat"]["key"]["set"]


@pytest.mark.parametrize(("members", "expected"), [
    ({"set": [{"name": "x", "url": _LOCAL, "bogus": 1}]}, ("invalid_field", "x", "bogus")),
    ({"set": [{"name": "x", "url": "localai"}]}, ("invalid_field", "x", "url")),
    ({"set": [{"name": "x", "url": f"{_LOCAL}?"}]}, ("invalid_field", "x", "url")),
    ({"set": [{"name": "x", "url": f"{_LOCAL}#"}]}, ("invalid_field", "x", "url")),
    ({"set": [{"name": "papaia-x", "url": _LOCAL}]}, ("invalid_field", "papaia-x", "name")),
    ({"set": [{"name": "x", "url": _LOCAL, "price": {"input": -1}}]},
     ("invalid_field", "x", "price.input")),
    ({"set": [{"name": "x", "url": _LOCAL, "class": "secret"}]},
     ("invalid_field", "x", "class")),
    ({"set": [{"name": "x", "url": _LOCAL, "key": "sk-value"}]}, ("invalid_field", "x", "key")),
    ({"set": [{"name": "qwen2.5-7b-instruct-q4", "url": _LOCAL}]},
     ("name_taken", "qwen2.5-7b-instruct-q4", "name")),
    ({"remove": ["qwen2.5-7b-instruct-q4"]},
     ("not_editable", "qwen2.5-7b-instruct-q4", "name")),
    ({"remove": ["nothing"]}, ("not_found", "nothing", "name")),
    ({"set": [{"name": "x", "url": _LOCAL, "key": "OPENAI_API_KEY"}]},
     ("invalid_field", "x", "key")),
    ({"set": [{"name": "x", "url": _LOCAL, "key": "INFERENCE_HOST_X"}]},
     ("key_not_allowed", "x", "key")),
    ({"defaults": {"chat": "nothing"}}, ("invalid_field", "nothing", "defaults.chat")),
    ({"trust": ["https://172.30.0.5,"]}, ("invalid_field", None, "trust")),
    ({"trust": ["https://inference.example.lan https://other.example.lan"]},
     ("invalid_field", None, "trust")),
    ({"set": [{"name": "x", "url": _LOCAL}], "defaults": {"embedding": "x"}},
     ("invalid_field", "x", "defaults.embedding")),
])
def test_a_change_the_render_would_not_take_is_refused(installation, members, expected):
    _render(installation)
    before = _snapshot(installation.config)
    assert expected in _codes(installation, _request(installation, **members))
    assert _snapshot(installation.config) == before


def test_the_revision_has_to_be_the_one_that_was_read(installation):
    _render(installation)
    stale = _request(installation, set=[{"name": "x", "url": _LOCAL}])
    _models_file(installation, _HAND_WRITTEN)
    assert _codes(installation, stale) == [("revision_conflict", None, None)]


def test_a_model_agentgateway_would_leave_out_is_refused_while_it_serves(
        installation, monkeypatch):
    _render(installation)
    # As if agentgateway translated no provider: whatever it would leave out is refused.
    monkeypatch.setattr(agentgateway, "TRANSLATED_PROVIDERS", ())
    assert _check(installation, _request(
        installation, set=[{"name": "x", "url": _LOCAL}]))["status"] == "checked"
    common.write_env_file(installation.config / ".env",
                          {"PAPAIA_MODEL_GATEWAY": "agentgateway"})
    request = _request(installation, set=[{"name": "x", "url": _LOCAL}])
    with pytest.raises(model_config.Refused, match="is not translated") as refused:
        _check(installation, request)
    assert [(e["code"], e["entry"]) for e in refused.value.errors] == [("not_served", "x")]


def test_comments_stay_and_the_lost_ones_are_named(installation):
    path = _models_file(installation, _HAND_WRITTEN)
    _render(installation)
    request = _request(installation, set=[
        {"name": "team-mini", "url": _LOCAL, "model": "qwen2.5-7b-instruct-q4",
         "price": {"input": 0}},
        {"name": "third", "url": _LOCAL}])
    answer = _apply(installation, request)
    assert answer["comments_lost"] == []
    text = path.read_text(encoding="utf-8")
    assert "# Our models." in text and "# served by LocalAI" in text
    assert "# the small one" in text and "# the big one" in text
    models = {m["name"]: m for m in yaml.safe_load(text)["models"]}
    assert models["team-mini"]["price"] == {"input": 0}
    assert list(models) == ["team-chat", "team-mini", "third"]
    # A price of 0 is a price; without one there is none.
    assert _shown(installation)["team-mini"]["price"] == {"input": "0"}
    assert _shown(installation)["third"]["price"] is None

    answer = _apply(installation, _request(installation, remove=["team-chat"]))
    assert answer["comments_lost"] == ["team-chat"]
    text = path.read_text(encoding="utf-8")
    assert "# served by LocalAI" not in text and "# the small one" in text
    assert [m["name"] for m in yaml.safe_load(text)["models"]] == ["team-mini", "third"]


def test_an_unchanged_entry_writes_nothing(installation):
    _models_file(installation, _HAND_WRITTEN)
    _render(installation)
    answer = _apply(installation, _request(installation, set=[{
        "name": "team-chat", "url": _LOCAL, "model": "qwen2.5-7b-instruct-q4", "type": "chat",
        "price": {"input": "0.15", "output": "0.60"}}]))
    assert answer["status"] == "unchanged" and answer["changes"] == []


def test_the_last_change_can_be_taken_back(installation):
    path = _models_file(installation, _HAND_WRITTEN)
    _render(installation)
    before = _snapshot(installation.config)
    answer = _apply(installation, _request(
        installation, set=[_external("new")], provider_key_for="new",
        trust=[f"https://{_HOST}:8443"]), _KEY)
    with pytest.raises(model_config.Refused, match="only the last change"):
        model_config.revert(installation.config, "another", _PERSON)
    assert model_config.revert(installation.config, answer["id"], _PERSON)["status"] == (
        "reverted")
    assert path.read_bytes() == before[model_file.MODELS_FILE]
    env = common.parse_env_file(installation.config / hosted_model.LITELLM_ENV)
    assert not env.get("INFERENCE_HOST_NEW")
    root = common.parse_env_file(installation.config / ".env")
    assert not root.get(hosted_model.TRUSTED_VAR)
    assert _audit_rows(installation)[-1]["operation"] == "model_config.model_revert"
    _render(installation)


def test_the_second_person_sees_that_a_change_removes_a_key(installation):
    _render(installation)
    trust = [f"https://{_HOST}:8443"]
    _apply(installation, _request(
        installation, set=[_external()], provider_key_for="team-chat", trust=trust), _KEY)
    run_cli(installation.repo, installation.config, "settings-set",
            "--key=approvals.four_eyes", "--value=on")

    def waiting(**more) -> dict:
        answer = _apply(installation, _request(
            installation, set=[_external(context=4096, **more)]))
        assert answer["status"] == "pending"
        shown = model_config.show(installation.config, installation.repo)["pending"]
        model_config.reject(installation.config, answer["id"], "ben")
        assert "INFERENCE_HOST" not in json.dumps(shown)
        return shown["set"][0]

    assert "key_removed" not in waiting()  # a key left out is kept
    assert waiting(key=None)["key_removed"] is True


def test_a_write_that_stops_midway_leaves_the_model_file(installation, monkeypatch):
    _render(installation)
    write_env = model_config.common.write_env_file
    stopped: list[str] = []

    def full(path, values):
        if path.is_relative_to(installation.config):  # not the draft that is checked
            stopped.append(path.name)
            raise OSError("no space left")
        write_env(path, values)

    monkeypatch.setattr(model_config.common, "write_env_file", full)
    with pytest.raises(OSError):
        _apply(installation, _request(
            installation, set=[_external()], trust=[f"https://{_HOST}:8443"]))
    assert stopped == [".env"]
    assert not (installation.config / model_file.MODELS_FILE).exists()


def test_with_four_eyes_a_second_person_applies_a_change(installation):
    _render(installation)
    run_cli(installation.repo, installation.config, "settings-set",
            "--key=approvals.four_eyes", "--value=on")
    proposed = _external(type="chat", context=32768,
                         price={"input": Decimal("0.1500000"), "output": Decimal("1E+2")},
                         **{"class": "internal", "features": ["tools"]})
    answer = _apply(installation, _request(
        installation, set=[proposed], provider_key_for="team-chat",
        trust=[f"https://{_HOST}:8443"]), _KEY)
    assert answer["status"] == "pending"
    assert not (installation.config / model_file.MODELS_FILE).exists()
    shown = model_config.show(installation.config, installation.repo)
    assert shown["four_eyes"] and shown["pending"]["requested_by"] == _PERSON
    assert shown["pending"]["new_key"] and _KEY not in json.dumps(shown)
    # The second person sees what is to be applied, the address of the server included.
    assert shown["pending"]["set"] == [
        {**proposed, "price": {"input": "0.15", "output": "100"}}]
    assert shown["pending"]["trust"] == [f"https://{_HOST}:8443"]
    assert "INFERENCE_HOST" not in json.dumps(shown["pending"])
    pending = installation.config / model_config.PENDING_FILE
    assert pending.stat().st_mode & 0o777 == 0o600

    with pytest.raises(model_config.Refused, match="change waits"):
        _apply(installation, _request(installation, set=[{"name": "x", "url": _LOCAL}]))
    with pytest.raises(model_config.Refused, match="second person"):
        model_config.approve(installation.config, installation.repo, answer["id"], _PERSON)
    done = model_config.approve(installation.config, installation.repo, answer["id"], "ben")
    assert done["status"] == "applied"
    assert _shown(installation)["team-chat"]["key"]["set"] and not pending.exists()
    subjects = {(r["operation"], r["sub"], r["result"]) for r in _audit_rows(installation)}
    assert ("model_config.model_request", _PERSON, "allowed") in subjects
    assert ("model_config.model_approve", _PERSON, "denied") in subjects
    assert ("model_config.model_approve", "ben", "allowed") in subjects

    again = _apply(installation, _request(installation, remove=["team-chat"]))
    assert model_config.reject(installation.config, again["id"], "ben")["status"] == "rejected"
    assert "team-chat" in _shown(installation)


def test_the_commands_answer_in_json_and_take_the_key_from_the_environment(
        installation, tmp_path, capsys, monkeypatch):
    _render(installation)
    common_args = ["--repo-root", str(installation.repo), "--config-dir",
                   str(installation.config)]
    capsys.readouterr()
    assert cli.main([*common_args, "model-config-show"]) == 0
    revision = json.loads(capsys.readouterr().out)["revision"]
    request = tmp_path / "change.json"
    request.write_text(json.dumps({
        "format": model_config.CHANGE_FORMAT, "revision": revision,
        "set": [_external()], "provider_key_for": "team-chat"}), encoding="utf-8")
    monkeypatch.setenv(model_config.KEY_ENV, _KEY)
    assert cli.main([*common_args, "model-config-check", f"--request={request}"]) == 3
    captured = capsys.readouterr()
    answer = json.loads(captured.out)
    assert answer["status"] == "refused"
    assert answer["errors"][0]["code"] == "untrusted_endpoint"
    assert answer["errors"][0]["origin"] == f"https://{_HOST}:8443"
    assert "ERROR: " in captured.err and _KEY not in captured.out + captured.err
    request.write_text("{", encoding="utf-8")
    assert cli.main([*common_args, "model-config-check", f"--request={request}"]) == 2
    assert cli.main([*common_args, "model-config-apply", f"--request={request}",
                     "--requested-by=not a person"]) == 2
