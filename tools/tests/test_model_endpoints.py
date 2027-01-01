"""Inference hosts of the operator's own (`PAPAIA_MODEL_TRUSTED_ENDPOINTS`, docs/model-gateway.md).

An overlay entry to a declared `https` host renders without the test switch, may carry any
data class, and leaves through papaia-egress to exactly that host. A host declared as
`http://` with a private address of the LAN is a route as well, capped at `internal` and
warned about. Everything else outside the stack is still refused: a host that is not
declared, an entry from another layer, another scheme, and a key that belongs to something
else.
"""

from __future__ import annotations

import http.server
import json
import shutil
import ssl
import subprocess
import threading
import types
from datetime import datetime, timezone
from pathlib import Path

import pytest
import yaml

from lib import (
    cli_pki,
    comm_matrix,
    deployment,
    doctor,
    egress,
    gen_override,
    hosted_model,
    model_routes,
    render_core,
    reporting,
    subnet_pool,
)
from tests.test_hosted_model import (
    HOSTED,
    _egress_sources,
    _key_file,
    _overlay,
    _override,
    _rendered_models,
    _set_root,
    _setup,
)
from tests.test_topology import dmz_split, two_nodes, write_topology

REAL_REPO = Path(__file__).resolve().parents[2]
HOST = "inference.example.lan"
ENDPOINT = f"https://{HOST}:8443"
KEY_VAR = "INFERENCE_HOST_API_KEY"
# Synthetic; never a real key.
KEY_VALUE = "synthetic-inference-key-0000"


def _entry(name: str = "inside-large", base: str = f"{ENDPOINT}/v1", **changes: object) -> dict:
    params = {
        "model": "hosted_vllm/large",
        "api_base": base,
        "api_key": f"os.environ/{KEY_VAR}",
    }
    params.update(changes)
    return {
        "model_name": name,
        "litellm_params": {k: v for k, v in params.items() if v is not None},
        "model_info": {"papaia_max_class": "professional_secret"},
    }


def _gateway_key(config_dir: Path, value: str = KEY_VALUE) -> None:
    path = config_dir / hosted_model.LITELLM_ENV
    path.parent.mkdir(parents=True, exist_ok=True)
    text = path.read_text(encoding="utf-8") if path.is_file() else ""
    path.write_text(f"{text}\n{KEY_VAR}={value}\n", encoding="utf-8")


def _declared(repo_root: Path, config_dir: Path, *entries: dict, endpoints: str = ENDPOINT):
    _setup(repo_root, config_dir)
    _set_root(config_dir, **{hosted_model.TRUSTED_VAR: endpoints})
    _overlay(config_dir, *(entries or (_entry(),)))
    _gateway_key(config_dir)


def _render(repo_root: Path, config_dir: Path) -> None:
    render_core.render(config_dir, repo_root)
    gen_override.generate_overrides(config_dir, repo_root)


# ─────────────────────────────────────────────────────────────────────────
# the route
# ─────────────────────────────────────────────────────────────────────────


def test_an_overlay_entry_to_a_declared_host_renders_without_the_test_switch(
    repo_root, config_dir
):
    _declared(repo_root, config_dir)

    _render(repo_root, config_dir)

    [entry] = _rendered_models(config_dir)
    assert entry["model_name"] == "inside-large"
    assert hosted_model.MARK not in entry["model_info"]
    assert entry["litellm_params"]["api_key"] == f"os.environ/{KEY_VAR}"
    rendered = (config_dir / render_core.LITELLM_CONFIG).read_text(encoding="utf-8")
    assert KEY_VALUE not in rendered


def test_the_route_carries_the_highest_class_the_overlay_declares(repo_root, config_dir):
    _declared(repo_root, config_dir)
    _set_root(config_dir, PAPAIA_DEFAULT_MODEL="inside-large")

    _render(repo_root, config_dir)

    names = {e["model_name"] for e in _rendered_models(config_dir)}
    assert {"inside-large", "papaia-chat"} <= names
    routes = model_routes.read_route_file(config_dir)
    assert routes["inside-large"] == "professional_secret"
    assert routes["papaia-chat"] == "professional_secret"


def test_litellm_reaches_the_host_only_through_the_exit(repo_root, config_dir):
    _declared(repo_root, config_dir)

    _render(repo_root, config_dir)

    assert _egress_sources(config_dir) == [
        {
            "name": hosted_model.SOURCE,
            "alias": egress.alias(hosted_model.SOURCE),
            "allow": [{"host": HOST, "ports": [8443]}],
            "internal": [],
        }
    ]
    litellm = _override(config_dir)["services"]["litellm"]
    environment = litellm["environment"]
    proxy = f"http://{egress.alias(hosted_model.SOURCE)}:{egress.PORT}"
    assert environment["HTTPS_PROXY"] == environment["HTTP_PROXY"] == proxy
    assert HOST not in environment["NO_PROXY"].split(",")
    assert environment[hosted_model.CA_BUNDLE_VAR] == hosted_model.CA_BUNDLE
    # The key stays in the gateway's own .env; the test key file plays no part.
    assert "env_file" not in litellm
    assert KEY_VALUE not in hosted_model.override_path(config_dir).read_text(encoding="utf-8")


def test_the_compose_command_adds_the_named_trust_bundle():
    compose = yaml.safe_load(
        (REAL_REPO / "src" / "ai" / "litellm" / "docker-compose.yml").read_text(encoding="utf-8")
    )
    [command] = compose["services"]["litellm"]["command"]

    assert f'cat "$${hosted_model.CA_BUNDLE_VAR}" >> /tmp/ca-bundle.crt' in command
    assert command.index("local-ca.crt") < command.index(hosted_model.CA_BUNDLE_VAR)
    assert command.index(hosted_model.CA_BUNDLE_VAR) < command.index("exec litellm")
    assert hosted_model.CA_BUNDLE.startswith("/certs/")


def test_several_declared_hosts_and_ports_are_one_allow_list(repo_root, config_dir):
    _declared(
        repo_root,
        config_dir,
        _entry(),
        _entry("second", base="https://gpu.example.lan/v1", api_key=hosted_model.NO_KEY),
        endpoints=f"{ENDPOINT}, https://gpu.example.lan",
    )

    _render(repo_root, config_dir)

    [source] = _egress_sources(config_dir)
    assert source["allow"] == [
        {"host": "gpu.example.lan", "ports": [443]},
        {"host": HOST, "ports": [8443]},
    ]


def test_a_declared_private_address_is_opened_as_exactly_that_address(repo_root, config_dir):
    _declared(
        repo_root,
        config_dir,
        _entry(base="https://10.20.0.15:8443/v1"),
        endpoints="https://10.20.0.15:8443",
    )

    _render(repo_root, config_dir)

    [source] = _egress_sources(config_dir)
    assert source["allow"] == [{"host": "10.20.0.15", "ports": [8443]}]
    assert source["internal"] == ["10.20.0.15/32"]


def test_a_name_resolving_privately_takes_the_operators_internal_target(repo_root, config_dir):
    _declared(repo_root, config_dir)
    targets = config_dir / egress.INTERNAL_TARGETS_FILE
    targets.parent.mkdir(parents=True, exist_ok=True)
    targets.write_text(
        yaml.safe_dump(
            [{"name": "inference", "ranges": ["10.20.0.0/24"], "addons": ["litellm"]}]
        ),
        encoding="utf-8",
    )

    _render(repo_root, config_dir)

    assert _egress_sources(config_dir)[0]["internal"] == ["10.20.0.0/24"]


def test_an_address_inside_the_subnet_pool_is_never_opened(repo_root, config_dir):
    _declared(
        repo_root,
        config_dir,
        _entry(base="https://10.200.0.9/v1"),
        endpoints="https://10.200.0.9",
    )
    render_core.render(config_dir, repo_root)
    _set_root(config_dir, **{subnet_pool.POOL_KEY: "10.200.0.0/16"})

    with pytest.raises(egress.EgressError, match="never a target"):
        egress.render(config_dir, repo_root)


def test_removing_the_overlay_entry_removes_source_and_override(repo_root, config_dir):
    _declared(repo_root, config_dir)
    _render(repo_root, config_dir)

    (config_dir / "overlay" / "ai" / "litellm" / "config.yaml").unlink()
    _render(repo_root, config_dir)

    assert _egress_sources(config_dir) == []
    assert not hosted_model.override_path(config_dir).exists()


def test_the_matrix_and_the_setup_summary_name_the_host(repo_root, config_dir, capsys):
    _declared(repo_root, config_dir)
    _render(repo_root, config_dir)
    matrix = repo_root / comm_matrix.MATRIX_FILE
    matrix.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy(REAL_REPO / comm_matrix.MATRIX_FILE, matrix)

    listed = comm_matrix.format_routes(
        comm_matrix.routes(config_dir, repo_root), [], config_dir / "none", "table"
    )
    reporting.print_model_location(config_dir, repo_root)

    assert f"{HOST}" in listed and "8443" in listed and "K-20" in listed
    assert f"Model source: outside the installation ({HOST}:8443)." in capsys.readouterr().out


def test_the_test_model_and_a_declared_host_stand_side_by_side(repo_root, config_dir):
    _declared(repo_root, config_dir, _entry(), HOSTED)
    _set_root(config_dir, **{hosted_model.FLAG: "1"})
    _key_file(config_dir)

    _render(repo_root, config_dir)

    marks = {
        e["model_name"]: (e.get("model_info") or {}).get(hosted_model.MARK)
        for e in _rendered_models(config_dir)
    }
    assert marks == {"inside-large": None, "test-hosted-chat": True}
    assert [a["host"] for a in _egress_sources(config_dir)[0]["allow"]] == [
        "api.example.org",
        HOST,
    ]
    assert "env_file" in _override(config_dir)["services"]["litellm"]


# ─────────────────────────────────────────────────────────────────────────
# what stays refused
# ─────────────────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "entry",
    [
        _entry(base=f"https://{HOST}/v1"),  # another port
        _entry(base="https://other.example.lan:8443/v1"),
        _entry(base=f"http://{HOST}:8443/v1"),
        _entry(model="azure/large"),
        _entry(base_url="https://other.example.lan/v1"),
    ],
)
def test_only_the_declared_https_host_is_a_route(repo_root, config_dir, entry):
    _declared(repo_root, config_dir, entry)

    with pytest.raises(render_core.RenderError, match="route outside the stack"):
        render_core.render(config_dir, repo_root)


def test_an_entry_from_another_layer_is_refused_even_to_a_declared_host(repo_root, config_dir):
    _declared(repo_root, config_dir)
    base = repo_root / "src" / "ai" / "litellm" / "config.yaml"
    document = yaml.safe_load(base.read_text(encoding="utf-8")) or {}
    document["model_list"] = [_entry("shipped", base=f"{ENDPOINT}/other")]
    base.write_text(yaml.safe_dump(document), encoding="utf-8")

    with pytest.raises(render_core.RenderError, match="'shipped' route outside the stack"):
        render_core.render(config_dir, repo_root)


@pytest.mark.parametrize(
    "key",
    [None, "os.environ/OPENAI_API_KEY", "os.environ/LITELLM_MASTER_KEY", "sk-literal-0000"],
)
def test_no_other_secret_of_the_gateway_goes_to_the_host(repo_root, config_dir, key):
    _declared(repo_root, config_dir, _entry(api_key=key))

    with pytest.raises(render_core.RenderError, match="INFERENCE_HOST_<NAME>") as caught:
        render_core.render(config_dir, repo_root)
    assert "sk-literal-0000" not in str(caught.value)


def test_a_key_variable_that_is_not_set_is_refused(repo_root, config_dir):
    _declared(repo_root, config_dir, _entry(api_key="os.environ/INFERENCE_HOST_OTHER"))

    with pytest.raises(render_core.RenderError, match="INFERENCE_HOST_OTHER is not set"):
        render_core.render(config_dir, repo_root)


@pytest.mark.parametrize(
    "changes",
    [
        {"extra_headers": {"X-Key": "os.environ/LITELLM_MASTER_KEY"}},
        {"organization": "os.environ/DATABASE_URL"},
        {"extra_body": {"a": [{"b": "os.environ/LITELLM_MASTER_KEY"}]}},
    ],
)
def test_no_other_parameter_takes_a_secret_of_the_gateway(repo_root, config_dir, changes):
    # LiteLLM resolves os.environ/ at any depth of its configuration.
    _declared(repo_root, config_dir, _entry(**changes))

    with pytest.raises(render_core.RenderError, match="may take only os.environ/INFERENCE_HOST_"):
        render_core.render(config_dir, repo_root)


def test_a_header_may_carry_the_key_of_the_host(repo_root, config_dir):
    _declared(
        repo_root,
        config_dir,
        _entry(api_key=hosted_model.NO_KEY, extra_headers={"X-Key": f"os.environ/{KEY_VAR}"}),
    )

    _render(repo_root, config_dir)

    [source] = _egress_sources(config_dir)
    assert source["allow"] == [{"host": HOST, "ports": [8443]}]


def test_a_header_variable_that_is_not_set_is_refused(repo_root, config_dir):
    _declared(
        repo_root,
        config_dir,
        _entry(extra_headers={"X-Key": "os.environ/INFERENCE_HOST_OTHER"}),
    )

    with pytest.raises(render_core.RenderError, match="INFERENCE_HOST_OTHER is not set"):
        render_core.render(config_dir, repo_root)


@pytest.mark.parametrize("value", [False, "false", None])
def test_the_certificate_of_a_declared_host_is_always_verified(repo_root, config_dir, value):
    entry = _entry()
    entry["litellm_params"]["ssl_verify"] = value
    _declared(repo_root, config_dir, entry)

    with pytest.raises(render_core.RenderError, match="certificate .* is always verified"):
        render_core.render(config_dir, repo_root)


def test_environment_variables_cannot_replace_the_key_of_a_host(repo_root, config_dir):
    _declared(repo_root, config_dir)
    overlay = config_dir / "overlay" / "ai" / "litellm" / "config.yaml"
    document = yaml.safe_load(overlay.read_text(encoding="utf-8"))
    document["environment_variables"] = {KEY_VAR: "os.environ/LITELLM_MASTER_KEY"}
    overlay.write_text(yaml.safe_dump(document), encoding="utf-8")

    with pytest.raises(render_core.RenderError, match="environment_variables may not set"):
        render_core.render(config_dir, repo_root)


@pytest.mark.parametrize("name", ["copied", "papaia-chat"])
def test_a_lower_layer_cannot_copy_the_overlays_route(repo_root, config_dir, name):
    # The copy would get the default class, above the one the operator gave the host.
    entry = _entry()
    entry["model_info"] = {"papaia_max_class": "internal"}
    _declared(repo_root, config_dir, entry)
    _set_root(config_dir, PAPAIA_MODEL_MAX_CLASS="professional_secret")
    base = repo_root / "src" / "ai" / "litellm" / "config.yaml"
    document = yaml.safe_load(base.read_text(encoding="utf-8")) or {}
    document["model_list"] = [_entry(name)]
    base.write_text(yaml.safe_dump(document), encoding="utf-8")

    with pytest.raises(render_core.RenderError, match=f"'{name}' route outside the stack"):
        render_core.render(config_dir, repo_root)


def test_the_gateway_reads_the_trust_bundle_only_with_a_declared_host(repo_root, config_dir):
    _setup(repo_root, config_dir)
    assert cli_pki._trust_readers(config_dir) == cli_pki.TRUST_READERS

    _set_root(config_dir, **{hosted_model.TRUSTED_VAR: ENDPOINT})

    assert cli_pki._trust_readers(config_dir) == (*cli_pki.TRUST_READERS, hosted_model.SERVICE)


@pytest.mark.parametrize(
    "value",
    [
        f"http://{HOST}",
        HOST,
        f"https://user:secret-0000@{HOST}",
        f"https://{HOST}/v1",
        f"https://{HOST}?key=1",
        f"https://{HOST}#",
        f"https://{HOST}:0",
        f"https://{HOST}:99999",
        "https://inference",
        "https://127.0.0.1",
        "https://169.254.169.254",
        "https://0.0.0.0",
        "http://[fd00:ec2::254]",
        "http://[fd20:ce::254]:80",
        "https://[fd00:c1::a9fe:a9fe]",
        "http://[fd00::7%25eth0]:8080",
        "https://host.docker.internal",
        ", ".join(f"https://h{n}.example.lan" for n in range(hosted_model.MAX_TRUSTED + 1)),
    ],
)
def test_an_unusable_declaration_is_refused_without_repeating_it(value):
    with pytest.raises(hosted_model.HostedModelError) as caught:
        hosted_model.trusted_endpoints({hosted_model.TRUSTED_VAR: value})
    assert "secret-0000" not in str(caught.value)


def test_a_declaration_is_read_as_hosts_and_ports():
    value = f"https://{HOST.upper()}, https://10.0.0.7:11434/ https://[fd00::7]:8443"

    assert hosted_model.trusted_endpoints({hosted_model.TRUSTED_VAR: value}) == {
        (HOST, 443),
        ("10.0.0.7", 11434),
        ("fd00::7", 8443),
    }


@pytest.mark.parametrize(
    "topo", [two_nodes(nginx="edge"), dmz_split()], ids=["controller", "another-node"]
)
def test_a_distributed_installation_keeps_the_route_wherever_litellm_runs(
    repo_root, config_dir, topo
):
    _declared(repo_root, config_dir)
    write_topology(config_dir, topo)

    _render(repo_root, config_dir)

    assert model_routes.read_route_file(config_dir)["inside-large"] == "professional_secret"
    assert _override(config_dir)["services"]["litellm"]["environment"]["HTTPS_PROXY"]
    [source] = _egress_sources(config_dir)
    assert source["allow"] == [{"host": HOST, "ports": [8443]}]


def test_a_broken_topology_block_refuses_the_route(repo_root, config_dir):
    _declared(repo_root, config_dir)
    manifest = deployment.load(config_dir)
    manifest["topology"] = {"mode": "sideways"}
    deployment.save(config_dir, manifest)

    with pytest.raises(render_core.RenderError, match="topology of deployment.yaml is unusable"):
        render_core.render(config_dir, repo_root)


# ─────────────────────────────────────────────────────────────────────────
# doctor model_endpoints
# ─────────────────────────────────────────────────────────────────────────


def _check(config_dir: Path, repo_root: Path, monkeypatch, output: str, code: int = 0):
    calls: list[list[str]] = []

    def run(argv, _timeout):
        calls.append(argv)
        return types.SimpleNamespace(returncode=code, stdout=output, stderr="")

    monkeypatch.setattr(doctor, "_gateway_container", lambda _ctx: ("litellm-1", "running"))
    context = doctor.Context(
        config_dir, repo_root, run=run, probes=None, now=datetime.now(timezone.utc)
    )
    return doctor.check_model_endpoints(context), calls


def test_the_doctor_asks_each_declared_host_in_use(repo_root, config_dir, monkeypatch):
    _declared(repo_root, config_dir)
    _render(repo_root, config_dir)

    result, [argv] = _check(config_dir, repo_root, monkeypatch, '["ok"]\n')

    assert result.status == doctor.PASS, result.summary
    assert argv[:4] == ["docker", "exec", "litellm-1", "python"]
    assert argv[-1] == f"https://{HOST}:8443"
    assert KEY_VALUE not in " ".join(argv)


@pytest.mark.parametrize(
    ("output", "code", "said"),
    [
        ('["exit"]', 0, "papaia-egress refused it"),
        ('["tls"]', 0, "not trusted"),
        ('["unreachable"]', 0, "does not answer"),
        ('["other"]', 0, "inside its container"),
        ("[]", 0, "inside its container"),
        ("", 1, "inside its container"),
    ],
)
def test_the_doctor_fails_on_what_the_probe_reports(
    repo_root, config_dir, monkeypatch, output, code, said
):
    _declared(repo_root, config_dir)
    _render(repo_root, config_dir)

    result, _ = _check(config_dir, repo_root, monkeypatch, output, code)

    assert result.status == doctor.FAIL
    assert said in result.summary


def test_the_doctor_skips_without_a_declaration(repo_root, config_dir, monkeypatch):
    _setup(repo_root, config_dir)

    result, calls = _check(config_dir, repo_root, monkeypatch, "")

    assert result.status == doctor.SKIP and calls == []


# ─────────────────────────────────────────────────────────────────────────
# plain http to a private address of the LAN
# ─────────────────────────────────────────────────────────────────────────

LAN = "10.20.0.15"
LAN_ENDPOINT = f"http://{LAN}:8080"


def _plain(repo_root: Path, config_dir: Path, *entries: dict, endpoints: str = LAN_ENDPOINT):
    _declared(
        repo_root,
        config_dir,
        *(entries or (_entry("lan-embed", base=f"{LAN_ENDPOINT}/v1"),)),
        endpoints=endpoints,
    )


def test_a_declared_lan_address_over_http_is_a_route_capped_at_internal(
    repo_root, config_dir, caplog
):
    _plain(repo_root, config_dir)

    with caplog.at_level("WARNING"):
        _render(repo_root, config_dir)

    [entry] = _rendered_models(config_dir)
    assert entry["model_info"][hosted_model.PLAIN_HTTP] is True
    assert entry["model_info"][model_routes.CLASS_KEY] == "internal"
    assert model_routes.read_route_file(config_dir)["lan-embed"] == "internal"
    assert (
        "model 'lan-embed': its route goes to a declared inference host over plain http; its"
        " traffic crosses the LAN unencrypted and it receives at most 'internal', not"
        " 'professional_secret'" in caplog.text
    )


def test_the_warning_repeats_on_every_render_while_the_route_exists(
    repo_root, config_dir, caplog
):
    entry = _entry("lan-embed", base=f"{LAN_ENDPOINT}/v1")
    entry["model_info"] = {model_routes.CLASS_KEY: "public"}
    _plain(repo_root, config_dir, entry)

    with caplog.at_level("WARNING"):
        _render(repo_root, config_dir)
        _render(repo_root, config_dir)

    warning = "model 'lan-embed': its route goes to a declared inference host over plain http"
    assert caplog.text.count(warning) == 2
    assert "not 'public'" not in caplog.text
    assert model_routes.read_route_file(config_dir)["lan-embed"] == "public"


def test_a_missing_class_never_ends_above_internal_over_http(repo_root, config_dir):
    entry = _entry("lan-embed", base=f"{LAN_ENDPOINT}/v1")
    del entry["model_info"]
    _plain(repo_root, config_dir, entry)
    _set_root(
        config_dir, **{model_routes.ROOT_VAR: "confidential", "PAPAIA_DEFAULT_MODEL": "lan-embed"}
    )

    _render(repo_root, config_dir)

    routes = model_routes.read_route_file(config_dir)
    assert routes["lan-embed"] == "internal"
    assert routes["papaia-chat"] == "internal"


def test_the_gateway_reaches_the_lan_host_as_an_http_target_of_the_exit(repo_root, config_dir):
    _plain(repo_root, config_dir)

    _render(repo_root, config_dir)

    assert _egress_sources(config_dir) == [
        {
            "name": hosted_model.SOURCE,
            "alias": egress.alias(hosted_model.SOURCE),
            "allow": [{"host": LAN, "ports": [8080]}],
            "internal": [f"{LAN}/32"],
            "http": [{"host": LAN, "ports": [8080]}],
        }
    ]
    environment = _override(config_dir)["services"]["litellm"]["environment"]
    proxy = f"http://{egress.alias(hosted_model.SOURCE)}:{egress.PORT}"
    assert environment["HTTP_PROXY"] == environment["http_proxy"] == proxy
    assert LAN not in environment["NO_PROXY"].split(",")


def test_an_https_host_beside_it_gets_no_http_target(repo_root, config_dir):
    _plain(
        repo_root,
        config_dir,
        _entry("lan-embed", base=f"{LAN_ENDPOINT}/v1"),
        _entry(),
        endpoints=f"{LAN_ENDPOINT}, {ENDPOINT}",
    )

    _render(repo_root, config_dir)

    [source] = _egress_sources(config_dir)
    assert source["http"] == [{"host": LAN, "ports": [8080]}]
    assert {e["model_name"]: e["model_info"].get(hosted_model.PLAIN_HTTP)
            for e in _rendered_models(config_dir)} == {"lan-embed": True, "inside-large": None}
    assert model_routes.read_route_file(config_dir)["inside-large"] == "professional_secret"


def test_a_layer_cannot_set_the_plain_http_mark(repo_root, config_dir):
    entry = _entry()
    entry["model_info"][hosted_model.PLAIN_HTTP] = True
    _declared(repo_root, config_dir, entry)

    _render(repo_root, config_dir)

    [rendered] = _rendered_models(config_dir)
    assert hosted_model.PLAIN_HTTP not in rendered["model_info"]
    assert model_routes.read_route_file(config_dir)["inside-large"] == "professional_secret"


@pytest.mark.parametrize(
    ("entry", "endpoints"),
    [
        # The scheme is part of the declaration, in both directions.
        (_entry(base=f"https://{LAN}:8080/v1"), LAN_ENDPOINT),
        (_entry(base=f"http://{LAN}:8443/v1"), f"https://{LAN}:8443"),
        # Another port of the declared address.
        (_entry(base=f"http://{LAN}/v1"), LAN_ENDPOINT),
    ],
)
def test_only_the_declared_scheme_host_and_port_is_a_route(repo_root, config_dir, entry,
                                                           endpoints):
    _plain(repo_root, config_dir, entry, endpoints=endpoints)

    with pytest.raises(render_core.RenderError, match="route outside the stack"):
        render_core.render(config_dir, repo_root)


@pytest.mark.parametrize(
    ("value", "said"),
    [
        (f"http://{HOST}", "written as the address, not a name"),
        ("http://16.0.0.5", "plain http is allowed only for a private address"),
        ("http://100.64.0.9", "plain http is allowed only for a private address"),
        ("http://198.18.0.9", "plain http is allowed only for a private address"),
        ("http://[2001:db8::9]", "plain http is allowed only for a private address"),
        ("http://[::ffff:16.0.0.5]", "plain http is allowed only for a private address"),
        ("http://[::ffff:10.20.0.15]", "plain http is allowed only for a private address"),
        ("http://127.0.0.1", "not the address of an inference host"),
        ("http://169.254.10.10", "not the address of an inference host"),
        ("http://[fe80::1]", "not the address of an inference host"),
        ("http://user:secret-0000@10.20.0.15", "without user"),
        ("http://10.20.0.15/v1", "without user, path"),
        (f"{LAN_ENDPOINT}, https://{LAN}:8080", "declared with http and https"),
    ],
)
def test_plain_http_is_refused_outside_the_private_ranges(value, said):
    with pytest.raises(hosted_model.HostedModelError, match=said) as caught:
        hosted_model.declared_endpoints({hosted_model.TRUSTED_VAR: value})
    assert "secret-0000" not in str(caught.value)


def test_a_plain_http_declaration_is_read_with_its_scheme():
    value = "http://10.0.0.7, http://172.16.4.2:11434/ http://192.168.1.9:8080 http://[fd00::7]"

    assert hosted_model.declared_endpoints({hosted_model.TRUSTED_VAR: value}) == {
        ("http", "10.0.0.7", 80),
        ("http", "172.16.4.2", 11434),
        ("http", "192.168.1.9", 8080),
        ("http", "fd00::7", 80),
    }
    assert ("10.0.0.7", 80) in hosted_model.trusted_endpoints({hosted_model.TRUSTED_VAR: value})


def test_the_doctor_warns_while_a_route_goes_over_plain_http(repo_root, config_dir, monkeypatch):
    _plain(
        repo_root,
        config_dir,
        _entry("lan-embed", base=f"{LAN_ENDPOINT}/v1"),
        _entry(),
        endpoints=f"{LAN_ENDPOINT}, {ENDPOINT}",
    )
    _render(repo_root, config_dir)

    result, [argv] = _check(config_dir, repo_root, monkeypatch, '["ok", "ok"]\n')

    assert argv[-2:] == [f"{LAN_ENDPOINT}", f"https://{HOST}:8443"]
    assert result.status == doctor.WARN
    assert result.summary == (
        f"{LAN}:8080, {HOST}:8443 answer(s) through papaia-egress; model route(s) lan-embed"
        f" ({LAN}:8080) go over plain http: their traffic crosses the LAN unencrypted and they"
        " receive at most 'internal'"
    )


def test_the_doctor_fails_when_the_exit_refuses_the_plain_http_request(
    repo_root, config_dir, monkeypatch
):
    _plain(repo_root, config_dir)
    _render(repo_root, config_dir)

    result, _ = _check(config_dir, repo_root, monkeypatch, '["exit"]')

    assert result.status == doctor.FAIL
    assert "papaia-egress refused it" in result.summary


@pytest.mark.parametrize(
    ("error", "expected"),
    [("redirect_refused", "ok"), ("not_allowed", "exit"), (None, "ok")],
)
def test_the_probe_tells_a_refusal_of_the_exit_from_an_answer_of_the_host(
    monkeypatch, capsys, error, expected
):
    # A redirect the exit holds back is an answer of the host; every other answer of the
    # exit is a refusal. The probe script runs here as LiteLLM's interpreter runs it.
    class Answer(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            self.send_response(502)
            if error:
                self.send_header("X-Papaia-Error", error)
            self.send_header("Content-Length", "0")
            self.end_headers()

    for name in ("http_proxy", "HTTP_PROXY", "all_proxy", "ALL_PROXY"):
        monkeypatch.delenv(name, raising=False)
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Answer)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        monkeypatch.setattr("sys.argv", ["-c", f"http://127.0.0.1:{server.server_port}"])
        exec(compile(doctor._ENDPOINT_PROBE, "probe", "exec"), {})
    finally:
        server.shutdown()
        server.server_close()

    assert json.loads(capsys.readouterr().out) == [expected]


@pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl is needed")
def test_the_probe_verifies_against_the_certificates_it_is_handed(tmp_path, monkeypatch, capsys):
    # papaia-egress has no trust bundle of its own: `doctor` hands it one as arguments.
    def openssl(*args: str) -> None:
        subprocess.run(["openssl", *args], cwd=tmp_path, capture_output=True, check=True)

    key = ("-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes")
    openssl("req", "-x509", *key, "-keyout", "ca.key", "-out", "ca.crt", "-days", "1",
            "-subj", "/CN=test-ca", "-addext", "keyUsage=critical,keyCertSign")
    openssl("req", *key, "-keyout", "server.key", "-out", "server.csr", "-subj", "/CN=server")
    (tmp_path / "ext").write_text(
        "subjectAltName=IP:127.0.0.1\nbasicConstraints=CA:FALSE\n"
        "authorityKeyIdentifier=keyid\nsubjectKeyIdentifier=hash\n")
    openssl("x509", "-req", "-in", "server.csr", "-CA", "ca.crt", "-CAkey", "ca.key",
            "-CAcreateserial", "-days", "1", "-extfile", "ext", "-out", "server.crt")

    class Answer(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()

    class Quiet(http.server.ThreadingHTTPServer):
        def handle_error(self, request, client_address):
            pass  # the refused handshake of the first run

    for name in ("https_proxy", "HTTPS_PROXY", "all_proxy", "ALL_PROXY"):
        monkeypatch.delenv(name, raising=False)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(tmp_path / "server.crt", tmp_path / "server.key")
    server = Quiet(("127.0.0.1", 0), Answer)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    url = f"https://127.0.0.1:{server.server_port}"
    answers = []
    try:
        for given in ([], [(tmp_path / "ca.crt").read_text()]):
            monkeypatch.setattr("sys.argv", ["-c", *given, url])
            exec(compile(doctor._ENDPOINT_PROBE, "probe", "exec"), {})
            answers.append(json.loads(capsys.readouterr().out))
    finally:
        server.shutdown()
        server.server_close()

    assert answers == [["tls"], ["ok"]]
