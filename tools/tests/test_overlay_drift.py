"""How far the overlay and the operator's Compose overrides are from the standard
(lib/overlay_drift.py, ADR 0039, Fidonis/papaia#647).

The first groups pin the classes on the units (mappings, scalars, list items, `model_list`,
the Compose rules); the rest runs the whole check on a synthetic installation: which files are
the operator's, what the standard is, the report and its JSON, the baseline.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml
from jsonschema import Draft202012Validator
from test_render_core import _setup_minimal

from lib import cli, common, render_core
from lib import overlay_drift as od

TOOLS = Path(__file__).resolve().parents[1]
VALIDATOR = Draft202012Validator(
    json.loads((TOOLS / "schemas" / "overlay-drift.v1.json").read_text("utf-8"))
)
MARKER = common.GENERATED_MARKER
LITELLM = "ai/litellm/config.yaml"


def _overlay_classes(op, std, baseline=None, target=""):
    units, records = od.classify(
        od.flatten_overlay(op, target=target), od.flatten_overlay(std, target=target), baseline
    )
    return {u.path: u.cls for u in units}, records


def _compose_classes(op, std, baseline=None):
    units, records = od.classify(
        od.flatten_compose(op), od.flatten_compose(std), baseline, compose=True
    )
    return {u.path: u.cls for u in units}, records


def _svc(**keys):
    return {"services": {"app": keys}}


# -- structured overlay: mapping, scalar, list item, model_list ---------------------------------


def test_a_mapping_is_compared_per_key():
    found, _ = _overlay_classes(
        {"a": {"b": 1, "c": 5}, "d": 3, "e": 9},
        {"a": {"b": 1, "c": 2}, "d": 3},
    )
    assert found == {
        "a.b": od.REDUNDANT,
        "a.c": od.OVERRIDING,
        "d": od.REDUNDANT,
        "e": od.ADDITIVE,
    }


def test_a_list_item_is_redundant_when_the_standard_holds_it_and_additive_otherwise():
    found, _ = _overlay_classes({"l": ["y", "z"]}, {"l": ["x", "y"]})
    assert found == {
        f"l[{od._short('y')}]": od.REDUNDANT,
        f"l[{od._short('z')}]": od.ADDITIVE,
    }


def test_a_list_item_is_named_by_its_hash_and_position_never_by_its_value():
    secret = "sk-very-secret"
    units, _ = od.classify(
        od.flatten_overlay({"keys": ["a", secret]}), od.flatten_overlay({}), None
    )
    assert [u.index for u in units] == [1, 2]
    assert secret not in " ".join(u.path for u in units)


def test_model_list_is_keyed_by_model_name_and_compared_as_a_mapping():
    std = {"model_list": [{"model_name": "m1", "litellm_params": {"model": "a", "x": 1}}]}
    op = {
        "model_list": [
            {"model_name": "m1", "litellm_params": {"model": "b", "x": 1}},
            {"model_name": "m2", "litellm_params": {"model": "c"}},
        ]
    }
    found, _ = _overlay_classes(op, std, target=LITELLM)
    assert found["model_list[m1].litellm_params.model"] == od.OVERRIDING
    assert found["model_list[m1].litellm_params.x"] == od.REDUNDANT
    assert found["model_list[m1].model_name"] == od.REDUNDANT
    assert found["model_list[m2].model_name"] == od.ADDITIVE
    assert found["model_list[m2].litellm_params.model"] == od.ADDITIVE


def test_model_list_is_a_plain_list_in_any_other_target():
    op = {"model_list": [{"model_name": "m1"}]}
    found, _ = _overlay_classes(op, {"model_list": []}, target="ai/librechat/librechat.yaml")
    assert list(found.values()) == [od.ADDITIVE]
    assert "m1" not in list(found)[0]


def test_a_scalar_over_a_mapping_and_a_mapping_over_a_scalar_override():
    assert _overlay_classes({"a": 5}, {"a": {"b": 1}})[0] == {"a": od.OVERRIDING}
    assert _overlay_classes({"a": {"b": 1}}, {"a": 5})[0] == {"a.b": od.OVERRIDING}


def test_true_and_one_are_not_the_same_setting():
    # Python says True == 1 and 0 == False; a file that holds the other spelling is not a no-op.
    assert _overlay_classes({"a": 1}, {"a": True})[0] == {"a": od.OVERRIDING}
    assert _overlay_classes({"a": False}, {"a": 0})[0] == {"a": od.OVERRIDING}
    assert _overlay_classes({"a": True}, {"a": True})[0] == {"a": od.REDUNDANT}


def test_an_empty_container_is_redundant_where_the_standard_has_one_and_additive_otherwise():
    assert _overlay_classes({"a": {}}, {"a": {}})[0] == {"a": od.REDUNDANT}
    assert _overlay_classes({"a": []}, {})[0] == {"a": od.ADDITIVE}


@pytest.mark.parametrize(
    ("baseline", "expected"),
    [
        (None, od.OVERRIDING),
        ({}, od.OVERRIDING),
        ({"k": od.digest(2)}, od.OVERRIDING),
        ({"k": od.digest(3)}, od.CONFLICTING),
        ({"k": None}, od.CONFLICTING),
    ],
)
def test_a_value_is_conflicting_when_the_standard_moved_since_the_baseline(baseline, expected):
    found, _ = _overlay_classes({"k": 1}, {"k": 2}, baseline)
    assert found == {"k": expected}


@pytest.mark.parametrize(
    ("baseline", "expected"),
    [
        (None, od.ADDITIVE),
        ({}, od.ADDITIVE),
        ({"k": None}, od.ADDITIVE),
        ({"k": od.digest(1)}, od.ORPHANED),
    ],
)
def test_a_key_is_orphaned_when_the_standard_had_it_at_the_baseline(baseline, expected):
    found, _ = _overlay_classes({"k": 1}, {}, baseline)
    assert found == {"k": expected}


def test_a_list_item_is_orphaned_when_the_standard_dropped_it_and_never_conflicts():
    item = f"l[{od._short('x')}]"
    assert _overlay_classes({"l": ["x"]}, {"l": []}, {item: od.digest(True)})[0] == {
        item: od.ORPHANED
    }
    assert _overlay_classes({"l": ["x"]}, {"l": ["x"]}, {item: None})[0] == {item: od.REDUNDANT}


def test_the_records_hold_digests_of_the_standard_and_never_values():
    _, records = _overlay_classes({"k": "s3cret", "n": 1}, {"k": "other"})
    assert records == {"k": od.digest("other"), "n": None}
    assert "other" not in json.dumps(records)


# -- Compose --------------------------------------------------------------------------------


def test_environment_in_list_and_mapping_form_compares_equal():
    std = _svc(environment=["X=1", "Y", "Z=true"])
    found, _ = _compose_classes(_svc(environment={"X": 1, "Y": None, "Z": True}), std)
    assert found == {
        "services.app.environment.X": od.REDUNDANT,
        "services.app.environment.Y": od.REDUNDANT,
        "services.app.environment.Z": od.REDUNDANT,
    }
    found, _ = _compose_classes(_svc(environment=["X=2", "N=3"]), std)
    assert found == {
        "services.app.environment.X": od.OVERRIDING,
        "services.app.environment.N": od.ADDITIVE,
    }


def test_labels_compare_per_label_and_a_dotted_name_stays_readable():
    std = _svc(labels=["traefik.enable=true"])
    found, _ = _compose_classes(_svc(labels={"traefik.enable": "true", "a.b": "c"}), std)
    assert found == {
        "services.app.labels[traefik.enable]": od.REDUNDANT,
        "services.app.labels[a.b]": od.ADDITIVE,
    }


def test_ports_are_compared_by_host_address_published_port_target_and_protocol():
    std = _svc(ports=["8080:80", "127.0.0.1:5432:5432/tcp"])
    op = _svc(
        ports=[
            {"target": 80, "published": 8080, "protocol": "tcp"},
            "5432:5432",
            "127.0.0.1:5432:5432",
            "8080:80/udp",
            "[::1]:9000:90",
        ]
    )
    found, _ = _compose_classes(op, std)
    assert found == {
        "services.app.ports[:8080:80/tcp]": od.REDUNDANT,
        "services.app.ports[:5432:5432/tcp]": od.ADDITIVE,
        "services.app.ports[127.0.0.1:5432:5432/tcp]": od.REDUNDANT,
        "services.app.ports[:8080:80/udp]": od.ADDITIVE,
        "services.app.ports[::1:9000:90/tcp]": od.ADDITIVE,
    }


def test_volumes_are_keyed_by_the_target_in_the_container():
    std = _svc(volumes=["./cfg:/etc/x:ro", "data:/var/lib/x"])
    op = _svc(
        volumes=[
            {"type": "bind", "source": "./cfg", "target": "/etc/x", "read_only": True},
            "data:/var/lib/x:ro",
            "/host:/other",
        ]
    )
    found, _ = _compose_classes(op, std)
    assert found == {
        "services.app.volumes[/etc/x]": od.REDUNDANT,
        "services.app.volumes[/var/lib/x]": od.OVERRIDING,
        "services.app.volumes[/other]": od.ADDITIVE,
    }


def test_a_colon_inside_an_interpolation_is_not_a_separator():
    # Both shapes are in src/: the RAG document mount and the ports of the proxy.
    std = _svc(
        volumes=["${QI_LOCAL_MOUNT:-${PAPAIA_CONFIG_DIR}/ai/rag/documents}:/data/local:ro"],
        ports=["${INGRESS_HOST_IP:-${HOST_IP:-0.0.0.0}}:${INGRESS_HTTP_EXT_PORT:-80}:80"],
    )
    op = _svc(
        volumes=["/mine:/data/local"],
        ports=["${INGRESS_HOST_IP:-${HOST_IP:-0.0.0.0}}:${INGRESS_HTTP_EXT_PORT:-80}:80"],
    )
    found, _ = _compose_classes(op, std)
    assert found == {
        "services.app.volumes[/data/local]": od.OVERRIDING,
        "services.app.ports[${INGRESS_HOST_IP:-${HOST_IP:-0.0.0.0}}"
        ":${INGRESS_HTTP_EXT_PORT:-80}:80/tcp]": od.REDUNDANT,
    }
    assert od._split("a:${B:-c:d}:e/udp", ":") == ["a", "${B:-c:d}", "e/udp"]
    assert od._split("8080:80/udp", "/", last_only=True) == ["8080:80", "udp"]


def test_command_entrypoint_and_healthcheck_test_are_replaced_whole():
    std = _svc(
        command=["serve", "--port", "80"],
        entrypoint=["/e"],
        healthcheck={"test": ["CMD", "true"], "interval": "5s"},
    )
    op = _svc(
        command=["serve", "--port", "81"],
        entrypoint=["/e"],
        healthcheck={"test": ["CMD", "false"], "interval": "5s"},
    )
    found, _ = _compose_classes(op, std)
    assert found == {
        "services.app.command": od.OVERRIDING,
        "services.app.entrypoint": od.REDUNDANT,
        "services.app.healthcheck.test": od.OVERRIDING,
        "services.app.healthcheck.interval": od.REDUNDANT,
    }


def test_other_sequences_merge_as_a_union_and_compare_per_item():
    std = _svc(cap_add=["NET_ADMIN", "SYS_TIME"], dns=["1.1.1.1"])
    found, _ = _compose_classes(_svc(cap_add=["NET_ADMIN", "CHOWN"], dns="1.1.1.1"), std)
    assert found == {
        "services.app.cap_add[NET_ADMIN]": od.REDUNDANT,
        "services.app.cap_add[CHOWN]": od.ADDITIVE,
        "services.app.dns[1.1.1.1]": od.REDUNDANT,
    }


def test_networks_and_depends_on_compare_in_list_and_mapping_form():
    std = _svc(networks=["front"], depends_on=["db"])
    found, _ = _compose_classes(
        _svc(
            networks={"front": None, "back": {"aliases": ["x"]}},
            depends_on={"db": {"condition": "service_started"}},
        ),
        std,
    )
    assert found["services.app.networks.front"] == od.REDUNDANT
    assert found["services.app.depends_on.db.condition"] == od.REDUNDANT
    assert found[f"services.app.networks.back.aliases[{od._short('x')}]"] == od.ADDITIVE


def test_a_service_the_standard_lacks_is_one_unit_additive_or_orphaned():
    std = {"services": {"app": {"image": "x"}}}
    op = {"services": {"ghost": {"image": "g", "environment": {"A": 1, "B": 2}}}}
    found, records = _compose_classes(op, std)
    assert found == {"services.ghost": od.ADDITIVE}
    assert records["services.ghost"] is None
    held = {"services.ghost": od.digest(True)}
    assert _compose_classes(op, std, held)[0] == {"services.ghost": od.ORPHANED}


def test_a_key_of_a_service_the_standard_has_is_additive_and_orphaned_by_the_baseline():
    std = _svc(image="x")
    found, _ = _compose_classes(_svc(image="x", restart="always"), std)
    assert found == {"services.app.image": od.REDUNDANT, "services.app.restart": od.ADDITIVE}
    held = {"services.app.restart": od.digest("always")}
    assert _compose_classes(_svc(restart="always"), std, held)[0] == {
        "services.app.restart": od.ORPHANED
    }


def test_the_top_level_collections_are_compared_per_entry():
    std = {"networks": {"front": {"internal": True}}, "services": {"app": {"image": "x"}}}
    op = {"networks": {"front": {"internal": True}, "extra": {"driver": "bridge"}}}
    found, _ = _compose_classes(op, std)
    assert found == {"networks.front.internal": od.REDUNDANT, "networks.extra": od.ADDITIVE}


def test_reset_and_override_tags_are_read_and_overriding_unless_the_standard_has_the_result():
    text = (
        "services:\n  app:\n    ports: !reset []\n    image: !override x\n"
        "    command: !override [a]\n  other:\n    ports: !reset []\n"
    )
    op = od.flatten_compose(od._load_compose(text, "op"))
    std = od.flatten_compose(
        {"services": {"app": {"ports": ["80:80"], "image": "x"}, "other": {"image": "o"}}}
    )
    units, _ = od.classify(op, std, None, compose=True)
    found = {u.path: u.cls for u in units}
    assert found["services.app.ports"] == od.OVERRIDING
    assert found["services.app.image"] == od.REDUNDANT
    assert found["services.app.command"] == od.OVERRIDING
    assert found["services.other.ports"] == od.REDUNDANT


def test_an_override_file_is_merged_over_the_base_the_way_compose_merges_it():
    base = od.flatten_compose({"services": {"app": {"environment": ["X=1"], "ports": ["80:80"]}}})
    generated = od.flatten_compose(
        od._load_compose(
            "services:\n  app:\n    environment: {X: 2}\n    ports: !reset []\n", "g"
        )
    )
    od._apply(base, generated)
    assert base.leaves["services.app.environment.X"].value == "2"
    assert not [p for p in base.leaves if p.startswith("services.app.ports")]
    units, _ = od.classify(
        od.flatten_compose(_svc(environment={"X": 2})), base, None, compose=True
    )
    assert [u.cls for u in units] == [od.REDUNDANT]


# -- files and the report -------------------------------------------------------------------


def test_a_file_is_classed_by_its_units():
    def klass(*classes):
        return od.file_class([od.Unit("p", c) for c in classes])

    assert klass() == od.REDUNDANT
    assert klass(od.REDUNDANT, od.REDUNDANT) == od.REDUNDANT
    assert klass(od.REDUNDANT, od.OVERRIDING) == od.PARTLY_REDUNDANT
    assert klass(od.OVERRIDING, od.CONFLICTING, od.REDUNDANT) == od.CONFLICTING
    assert klass(od.ORPHANED, od.ORPHANED) == od.ORPHANED
    assert klass(od.ORPHANED, od.OVERRIDING) == od.OVERRIDING
    assert klass(od.ADDITIVE, od.ADDITIVE) == od.ADDITIVE


def test_the_summary_states_the_distance_and_what_can_be_archived():
    report = od.Report()
    for cls, count in (
        (od.OVERRIDING, 5), (od.ADDITIVE, 1), (od.CONFLICTING, 2), (od.ORPHANED, 1),
        (od.REDUNDANT, 4),
    ):
        drift = od.FileDrift(f"overlay/{cls}", od.OVERLAY, None)
        drift.units = [od.Unit(f"k{i}", cls) for i in range(count)]
        report.files.append(drift)
    assert report.summary() == (
        "distance: 4 files, 9 keys (5 overriding, 1 additive, 2 conflicting, 1 orphaned); "
        "4 redundant keys can be archived"
    )
    assert report.distance == 9
    assert od.Report().summary() == "distance: 0 (no key differs from the standard)"


# -- on an installation ---------------------------------------------------------------------


@pytest.fixture
def home(repo_root: Path, config_dir: Path) -> tuple[Path, Path]:
    _setup_minimal(repo_root, config_dir)
    (repo_root / "src" / "docker-compose.yml").write_text(
        "include:\n  - path: ./infra/nginx/docker-compose.yml\n"
        "  - path: ./ai/librechat/docker-compose.yml\n",
        encoding="utf-8",
    )
    (repo_root / "src/ai/librechat/docker-compose.yml").write_text(
        "services:\n  librechat:\n    image: stub\n    environment:\n      A: '1'\n"
        "    ports: ['3080:3080']\n",
        encoding="utf-8",
    )
    return repo_root, config_dir


def _write(config_dir: Path, rel: str, text: str) -> Path:
    path = config_dir / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def _by_file(report: od.Report) -> dict[str, od.FileDrift]:
    return {f.file: f for f in report.files}


def test_an_installation_without_operator_files_has_no_drift(home):
    repo_root, config_dir = home
    report = od.build(config_dir, repo_root)
    assert report.files == [] and report.distance == 0
    assert report.baseline is None
    VALIDATOR.validate(report.to_json())


def test_an_overlay_file_is_compared_with_the_target_rendered_without_it(home):
    repo_root, config_dir = home
    std = yaml.safe_load((repo_root / "src" / LITELLM).read_text("utf-8"))
    assert std["litellm_settings"]["turn_off_message_logging"] is True
    _write(
        config_dir, f"overlay/{LITELLM}",
        "litellm_settings:\n  turn_off_message_logging: true\n  custom_key: 1\n"
        "  redact_user_api_key_info: false\n",
    )
    drift = _by_file(od.build(config_dir, repo_root))[f"overlay/{LITELLM}"]
    assert {u.path: u.cls for u in drift.units} == {
        "litellm_settings.turn_off_message_logging": od.REDUNDANT,
        "litellm_settings.custom_key": od.ADDITIVE,
        "litellm_settings.redact_user_api_key_info": od.OVERRIDING,
    }
    assert drift.cls == od.PARTLY_REDUNDANT and drift.kind == od.OVERLAY and not drift.error


@pytest.mark.parametrize("overlay_defines_it", (True, False))
def test_a_default_model_of_the_overlay_is_not_reported_as_unknown(
        home, caplog, overlay_defines_it):
    """The comparison renders the standard without the overlay. That second look says
    nothing; the render itself still names a default model that no layer defines."""
    repo_root, config_dir = home
    env = config_dir / ".env"
    common.write_env_file(env, {"PAPAIA_DEFAULT_MODEL": "own-model"})
    name = "own-model" if overlay_defines_it else "another-model"
    _write(
        config_dir, f"overlay/{LITELLM}",
        yaml.safe_dump({"model_list": [{"model_name": name, "litellm_params": {
            "model": "hosted_vllm/stand-in",
            # A service of the fixture, so the render takes the route as one of the stack.
            "api_base": "http://librechat:3080/v1"}}]}),
    )
    drift = _by_file(od.build(config_dir, repo_root))[f"overlay/{LITELLM}"]
    assert not drift.error and {u.cls for u in drift.units} == {od.ADDITIVE}
    assert "names no model" not in caplog.text

    render_core.render(config_dir, repo_root)
    assert ("names no model" in caplog.text) is not overlay_defines_it


def test_a_file_the_render_replaces_as_a_whole_is_one_unit(home):
    repo_root, config_dir = home
    target = "infra/keycloak/keycloak.conf"
    standard = (repo_root / "src" / target).read_text("utf-8")
    path = _write(config_dir, f"overlay/{target}", standard)
    unit = _by_file(od.build(config_dir, repo_root))[f"overlay/{target}"].units
    assert [(u.path, u.cls) for u in unit] == [(od.WHOLE, od.REDUNDANT)]
    path.write_text(standard + "# own\n", encoding="utf-8")
    unit = _by_file(od.build(config_dir, repo_root))[f"overlay/{target}"].units
    assert [(u.path, u.cls) for u in unit] == [(od.WHOLE, od.OVERRIDING)]
    held = {"files": {f"overlay/{target}": {"units": {od.WHOLE: od.digest("old standard")}}}}
    unit = _by_file(od.build(config_dir, repo_root, baseline=held))[f"overlay/{target}"].units
    assert [(u.path, u.cls) for u in unit] == [(od.WHOLE, od.CONFLICTING)]


def test_an_own_model_file_has_no_standard_and_is_additive(home):
    repo_root, config_dir = home
    _write(config_dir, "overlay/ai/localai/models/mine.yaml", "name: mine\n")
    drift = _by_file(od.build(config_dir, repo_root))["overlay/ai/localai/models/mine.yaml"]
    assert [(u.path, u.cls) for u in drift.units] == [(od.WHOLE, od.ADDITIVE)]


def test_what_is_not_a_render_target_is_left_out(home):
    repo_root, config_dir = home
    _write(config_dir, "overlay/platform/settings.yaml", "a: 1\n")
    _write(config_dir, "overlay/knowledge-map/x.yaml", "a: 1\n")
    _write(config_dir, "overlay/ai/localai/models/.DS_Store", "x")
    _write(config_dir, "overlay/something/else.yaml", "a: 1\n")
    assert od.build(config_dir, repo_root).files == []


def test_an_overlay_file_that_does_not_parse_is_reported_not_raised(home):
    repo_root, config_dir = home
    _write(config_dir, f"overlay/{LITELLM}", "a: [unclosed\n")
    drift = _by_file(od.build(config_dir, repo_root))[f"overlay/{LITELLM}"]
    assert "invalid YAML" in drift.error and drift.units == []
    _write(config_dir, f"overlay/{LITELLM}", "- a\n- b\n")
    drift = _by_file(od.build(config_dir, repo_root))[f"overlay/{LITELLM}"]
    assert "mapping" in drift.error


def test_generated_overrides_are_never_reported_and_feed_the_standard(home):
    repo_root, config_dir = home
    _write(
        config_dir, "overrides/docker-compose.litellm-config.override.yml",
        f"{MARKER}\nservices:\n  librechat:\n    environment:\n      A: '2'\n",
    )
    _write(
        config_dir, "overrides/docker-compose.mine.override.yml",
        "services:\n  librechat:\n    environment:\n      A: '2'\n      B: '1'\n"
        "    ports: ['3080:3080', '3081:3080']\n  ghost:\n    image: g\n",
    )
    report = od.build(config_dir, repo_root)
    assert [f.file for f in report.files] == ["overrides/docker-compose.mine.override.yml"]
    drift = report.files[0]
    assert drift.scope == od.CORE and drift.kind == od.COMPOSE
    assert {u.path: u.cls for u in drift.units} == {
        "services.librechat.environment.A": od.REDUNDANT,
        "services.librechat.environment.B": od.ADDITIVE,
        "services.librechat.ports[:3080:3080/tcp]": od.REDUNDANT,
        "services.librechat.ports[:3081:3080/tcp]": od.ADDITIVE,
        "services.ghost": od.ADDITIVE,
    }


def test_a_file_an_earlier_release_wrote_without_the_marker_is_generated_not_the_operators(home):
    repo_root, config_dir = home
    old = "services:\n  librechat:\n    environment:\n      A: '9'\n"
    _write(config_dir, "overrides/docker-compose.direct-ports.override.yml", old)
    _write(
        config_dir, "overrides/docker-compose.own-name.override.yml",
        "# Generated by papaia-ctl setup for direct port access\n" + old,
    )
    _write(config_dir, "overrides/docker-compose.paperless.egress.override.yml", old)
    _write(config_dir, "overrides/docker-compose.mine.override.yml", old)
    report = od.build(config_dir, repo_root)
    assert [f.file for f in report.files] == ["overrides/docker-compose.mine.override.yml"]
    assert report.generated_unmarked == [
        "overrides/docker-compose.direct-ports.override.yml",
        "overrides/docker-compose.own-name.override.yml",
        "overrides/docker-compose.paperless.egress.override.yml",
    ]


@pytest.mark.parametrize(
    ("name", "addons", "registered", "expected"),
    [
        ("docker-compose.ssl-cert.override.yml", False, set(), True),
        ("docker-compose.localai-gpu.override.yml", False, set(), True),
        ("docker-compose.direct-ports.override.yml", False, set(), True),
        ("docker-compose.edge-reach.override.yml", False, set(), True),
        ("docker-compose.litellm-config.override.yml", False, set(), True),
        ("docker-compose.paperless.override.yml", False, {"paperless"}, True),
        ("docker-compose.paperless.override.yml", False, set(), False),
        ("docker-compose.chat-relay-paperless.override.yml", False, set(), True),
        ("docker-compose.paperless.egress.override.yml", False, set(), True),
        ("docker-compose.own-name.override.yml", False, {"paperless"}, False),
        ("docker-compose.paperless-ssl-cert.override.yml", True, {"paperless"}, True),
        ("docker-compose.paperless-join.override.yml", True, {"paperless"}, True),
        ("docker-compose.paperless-offer-net.override.yml", True, {"paperless"}, True),
        ("docker-compose.qdrant-ingest-front.override.yml", True, {"qdrant-ingest"}, True),
        ("docker-compose.paperless-ports.override.yml", True, {"paperless"}, False),
        ("docker-compose.other-join.override.yml", True, {"paperless"}, False),
        ("notes.txt", True, {"paperless"}, False),
    ],
)
def test_the_name_of_a_generated_override_tells_it_from_the_operators(
    name, addons, registered, expected
):
    assert od.legacy_generated(name, addons_folder=addons, registered=registered) is expected


def _addon(repo_root: Path, config_dir: Path) -> None:
    root = repo_root / "addons" / "demo"
    root.mkdir(parents=True)
    (root / "docker-compose.yml").write_text(
        "services:\n  web:\n    image: demo\n    environment:\n      MODE: a\n", encoding="utf-8"
    )
    path = config_dir / "deployment.yaml"
    doc = yaml.safe_load(path.read_text("utf-8")) or {}
    doc["addons"] = [{"name": "demo", "path": "addons/demo", "version": "1.0.0", "active": True}]
    path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")


def test_an_add_on_override_is_compared_with_the_add_on_and_a_stray_file_is_flagged(home):
    repo_root, config_dir = home
    _addon(repo_root, config_dir)
    _write(
        config_dir, "overrides/addons/docker-compose.demo-ports.override.yml",
        "services:\n  web:\n    environment:\n      MODE: a\n      EXTRA: '1'\n",
    )
    _write(
        config_dir, "overrides/addons/docker-compose.demo-ssl-cert.override.yml",
        f"{MARKER}\nservices:\n  web:\n    environment:\n      MODE: b\n",
    )
    _write(config_dir, "overrides/addons/docker-compose.gone-ports.override.yml", "services: {}\n")
    report = od.build(config_dir, repo_root)
    files = _by_file(report)
    assert set(files) == {
        "overrides/addons/docker-compose.demo-ports.override.yml",
        "overrides/addons/docker-compose.gone-ports.override.yml",
    }
    demo = files["overrides/addons/docker-compose.demo-ports.override.yml"]
    assert demo.scope == "demo"
    # MODE is b in the standard (the generated override changes the add-on's a): overriding.
    assert {u.path: u.cls for u in demo.units} == {
        "services.web.environment.MODE": od.OVERRIDING,
        "services.web.environment.EXTRA": od.ADDITIVE,
    }
    stray = files["overrides/addons/docker-compose.gone-ports.override.yml"]
    assert stray.scope is None and [(u.path, u.cls) for u in stray.units] == [
        (od.WHOLE, od.ADDITIVE)
    ]


def test_a_compose_file_that_does_not_parse_is_reported_not_raised(home):
    repo_root, config_dir = home
    _write(config_dir, "overrides/docker-compose.mine.override.yml", "services: [unclosed\n")
    drift = _by_file(od.build(config_dir, repo_root))["overrides/docker-compose.mine.override.yml"]
    assert "invalid YAML" in drift.error and drift.units == []
    assert drift.cls == od.NOT_COMPARED


def test_a_file_that_cannot_be_compared_is_not_redundant(home):
    """No units is what a file whose keys all do nothing looks like; a file that could not be
    read must not be told from it, or a consumer would offer to put it aside."""
    repo_root, config_dir = home
    _write(config_dir, "overrides/docker-compose.broken.override.yml", "services: [unclosed\n")
    _write(config_dir, "overrides/docker-compose.list.override.yml", "- a\n")
    _write(config_dir, f"overlay/{LITELLM}", "- a\n")
    report = od.build(config_dir, repo_root)
    assert len(report.files) == 3
    for drift in report.files:
        assert drift.cls == od.NOT_COMPARED and drift.error and drift.units == []
    assert "mapping" in _by_file(report)["overrides/docker-compose.list.override.yml"].error
    assert sum("[not compared]" in line for line in report.lines()) == 3
    document = report.to_json()
    VALIDATOR.validate(document)
    assert {f["class"] for f in document["files"]} == {od.NOT_COMPARED}
    assert document["summary"]["classes"]["redundant"] == 0


def test_the_baseline_makes_conflicting_and_orphaned_visible(home):
    repo_root, config_dir = home
    _write(
        config_dir, f"overlay/{LITELLM}",
        "litellm_settings:\n  turn_off_message_logging: false\n  old_key: 1\n",
    )
    _write(
        config_dir, "overrides/docker-compose.mine.override.yml",
        "services:\n  librechat:\n    image: mine\n  retired:\n    image: r\n",
    )
    base = {
        "format": od.BASELINE_FORMAT,
        "written": "2026-12-01T00:00:00Z",
        "version": "1.14.0",
        "files": {
            f"overlay/{LITELLM}": {
                "units": {
                    "litellm_settings.turn_off_message_logging": od.digest(False),
                    "litellm_settings.old_key": od.digest(1),
                }
            },
            "overrides/docker-compose.mine.override.yml": {
                "units": {
                    "services.librechat.image": od.digest("older"),
                    "services.retired": od.digest(True),
                }
            },
        },
    }
    path = config_dir / od.BASELINE_PATH
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(base), encoding="utf-8")
    report = od.build(config_dir, repo_root)
    found = {(f.file, u.path): u.cls for f in report.files for u in f.units}
    assert found == {
        (f"overlay/{LITELLM}", "litellm_settings.turn_off_message_logging"): od.CONFLICTING,
        (f"overlay/{LITELLM}", "litellm_settings.old_key"): od.ORPHANED,
        ("overrides/docker-compose.mine.override.yml", "services.librechat.image"): od.CONFLICTING,
        ("overrides/docker-compose.mine.override.yml", "services.retired"): od.ORPHANED,
    }
    assert report.baseline["version"] == "1.14.0"
    assert report.to_json()["baseline"] == {
        "present": True, "written": "2026-12-01T00:00:00Z", "version": "1.14.0"
    }
    # The same files without the baseline: neither conflicting nor orphaned.
    path.unlink()
    plain = {u.cls for f in od.build(config_dir, repo_root).files for u in f.units}
    assert plain == {od.OVERRIDING, od.ADDITIVE}


def test_a_baseline_that_does_not_read_is_an_error_not_a_pass(home):
    repo_root, config_dir = home
    path = config_dir / od.BASELINE_PATH
    path.parent.mkdir(parents=True, exist_ok=True)
    for text in ("{", json.dumps({"format": "other", "files": {}}), "[]"):
        path.write_text(text, encoding="utf-8")
        with pytest.raises(od.DriftError):
            od.build(config_dir, repo_root)


def test_the_records_of_a_report_are_what_a_baseline_keeps(home):
    repo_root, config_dir = home
    _write(config_dir, f"overlay/{LITELLM}", "litellm_settings:\n  turn_off_message_logging: 1\n")
    drift = _by_file(od.build(config_dir, repo_root))[f"overlay/{LITELLM}"]
    assert drift.records == {"litellm_settings.turn_off_message_logging": od.digest(True)}


# -- the command ----------------------------------------------------------------------------


def _run(repo_root: Path, config_dir: Path, *args: str) -> int:
    return cli.main(
        ["--repo-root", str(repo_root), "--config-dir", str(config_dir), "overlay-drift", *args]
    )


def test_the_command_prints_text_and_a_json_document_that_follows_the_schema(home, capsys):
    repo_root, config_dir = home
    _write(config_dir, f"overlay/{LITELLM}", "litellm_settings:\n  custom_key: 1\n")
    _write(
        config_dir, "overrides/docker-compose.mine.override.yml",
        "services:\n  librechat:\n    environment: {A: '1'}\n",
    )
    assert _run(repo_root, config_dir) == 0
    text = capsys.readouterr().out
    assert f"overlay/{LITELLM}" in text and "additive" in text and "redundant" in text
    assert "no baseline yet" in text
    assert "Distance: 1 file, 1 key (1 additive); 1 redundant key can be archived." in text
    assert _run(repo_root, config_dir, "--json") == 0
    document = json.loads(capsys.readouterr().out)
    VALIDATOR.validate(document)
    assert document["format"] == "papaia.overlay-drift/1"
    assert document["summary"]["classes"]["redundant"] == 1
    assert document["baseline"] == {"present": False}


def test_the_command_exits_2_when_the_baseline_does_not_read(home, capsys):
    repo_root, config_dir = home
    path = config_dir / od.BASELINE_PATH
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("{", encoding="utf-8")
    assert _run(repo_root, config_dir) == 2
    assert "not readable" in capsys.readouterr().err
