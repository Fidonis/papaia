"""The signed revocation list for the servers of add-ons (ADR 0043, addon_api 27).

An add-on names the services that run the kit's check chain under `revocations:`; while
the profile `lifecycle` is on the core mounts the volume `papaia-revocations` read-only
into them. Nobody but the core mounts the volumes of the list.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml
from jsonschema import Draft202012Validator
from test_topology import ALL_PROFILES, dmz_split

from lib import compat, deployment, gen_override, realm_sync, revocations, topology

REPO = Path(__file__).resolve().parents[2]
AUDIT_SCHEMA = json.loads(
    (REPO / "src/infra/audit/papaia_audit/audit.v1.schema.json").read_text(encoding="utf-8")
)
SUBMISSION = Draft202012Validator(
    {**AUDIT_SCHEMA, "$ref": "#/$defs/submission", "required": [], "allOf": []}
)
CONTAINER_DIR = "/var/lib/papaia-security-state"


def _write(path: Path, data: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")


def _addon(root: Path, name: str, manifest: dict, compose: dict | None = None) -> Path:
    path = root / "addons" / name
    _write(path / "papaia-app.yaml", {"name": name, "version": "1.0.0", **manifest})
    _write(
        path / "docker-compose.yml",
        compose or {"services": {f"{name}-mcp": {"image": "x"}, f"{name}-db": {"image": "x"}}},
    )
    return path


@pytest.fixture
def setup(tmp_path: Path) -> dict[str, Path]:
    """The profile lifecycle on; `alpha` declares the list, `beta` does not."""
    config = tmp_path / "papaia-config"
    config.mkdir(mode=0o700)
    (config / ".env").write_text(
        "COMPOSE_PROFILES=keycloak,lifecycle\nPAPAIA_PROJECT=acme\n", "utf-8"
    )
    alpha = _addon(tmp_path, "alpha", {"revocations": ["alpha-mcp"]})
    beta = _addon(tmp_path, "beta", {})
    _write(
        config / "deployment.yaml",
        {"addons": [{"name": "alpha", "path": str(alpha), "active": True},
                    {"name": "beta", "path": str(beta), "active": True}]},
    )
    return {"config": config, "repo": tmp_path / "repo", "alpha": alpha, "tmp": tmp_path}


def _rows(config: Path) -> list[dict]:
    path = realm_sync.audit_path(config)
    if not path.is_file():
        return []
    return [json.loads(line) for line in path.read_text("utf-8").splitlines()]


def test_a_declared_service_gets_the_list_read_only(setup):
    config = setup["config"]

    written = revocations.generate_overrides(config, setup["repo"])

    override = revocations.override_path(config, "alpha")
    assert written == [override]
    assert yaml.safe_load(override.read_text("utf-8")) == {
        "services": {"alpha-mcp": {
            "environment": {"PAPAIA_REVOCATIONS_DIR": CONTAINER_DIR},
            "volumes": [{"type": "volume", "source": "papaia-revocations",
                         "target": CONTAINER_DIR, "read_only": True,
                         "volume": {"nocopy": True}}],
        }},
        "volumes": {"papaia-revocations": {"external": True, "name": "acme-revocations"}},
    }
    assert not revocations.override_path(config, "beta").exists()
    # `addon start` hands it to compose like every other override of the add-on.
    assert override in deployment.addon_override_files(config, "alpha")


def test_each_write_and_removal_of_an_override_is_one_audit_row(setup):
    config = setup["config"]
    revocations.generate_overrides(config, setup["repo"])
    revocations.generate_overrides(config, setup["repo"])
    (config / ".env").write_text("COMPOSE_PROFILES=keycloak\n", "utf-8")

    assert revocations.generate_overrides(config, setup["repo"]) == []

    assert not revocations.override_path(config, "alpha").exists()
    rows = _rows(config)
    assert [(r["operation"], r["effect"], r["object_ref"]["id"]) for r in rows] == [
        (f"revocations.override.{verb}", effect,
         "overrides/addons/docker-compose.alpha-revocations.override.yml")
        for verb, effect in (("write", "write"), ("delete", "delete"))
    ]
    for row in rows:
        assert list(SUBMISSION.iter_errors(row)) == []


def test_a_removed_add_on_loses_the_mount(setup):
    config = setup["config"]
    revocations.generate_overrides(config, setup["repo"])
    deployed = yaml.safe_load((config / "deployment.yaml").read_text("utf-8"))
    deployed["addons"][0]["active"] = False
    _write(config / "deployment.yaml", deployed)

    revocations.generate_overrides(config, setup["repo"])

    assert not revocations.override_path(config, "alpha").exists()


def test_an_uninstalled_add_on_loses_the_mount_and_other_files_stay(setup):
    config = setup["config"]
    revocations.generate_overrides(config, setup["repo"])
    own = revocations.override_path(config, "gamma")
    own.write_text("services: {}\n", encoding="utf-8")
    deployed = yaml.safe_load((config / "deployment.yaml").read_text("utf-8"))
    del deployed["addons"][0]
    _write(config / "deployment.yaml", deployed)

    revocations.generate_overrides(config, setup["repo"])

    assert not revocations.override_path(config, "alpha").exists()
    assert own.is_file()
    assert _rows(config)[-1]["operation"] == "revocations.override.delete"


def test_the_render_of_the_add_on_overrides_writes_it(setup):
    gen_override.generate_addon_join_overrides(setup["config"], setup["repo"])

    assert revocations.override_path(setup["config"], "alpha").is_file()


@pytest.mark.parametrize("declared", [
    "alpha-mcp", [], ["alpha-mcp", "alpha-mcp"], [7], ["a b"],
    [f"s{i}" for i in range(9)],
])
def test_a_declaration_that_does_not_parse_is_refused(declared):
    with pytest.raises(revocations.RevocationsError):
        revocations.declared_services({"revocations": declared})


def _check(tmp_path: Path, manifest: dict, compose: dict | None = None):
    path = _addon(tmp_path, "alpha", manifest, compose)
    loaded = yaml.safe_load((path / "papaia-app.yaml").read_text("utf-8"))
    return compat.evaluate_addon(
        "alpha", loaded, compat.resolve_core_target(REPO), addon_path=path
    )


def test_the_gate_accepts_a_declared_service(tmp_path):
    result = _check(tmp_path, {"revocations": ["alpha-mcp"], "requires": {"addon_api": [27]}})

    assert result.status == compat.STATUS_OK, result.reason


def test_the_gate_names_the_generation_a_core_needs():
    features = compat.manifest_generation_features({"revocations": ["alpha-mcp"]})

    assert features == [("revocations", 27)]


def test_the_gate_refuses_a_service_the_compose_file_does_not_have(tmp_path):
    result = _check(tmp_path, {"revocations": ["alpha-api"]})

    assert (result.status, result.axis) == (compat.STATUS_ERROR, "revocations")
    assert "'alpha-api'" in result.reason


@pytest.mark.parametrize("volume", [
    {"papaia-revocations": {"external": True}},
    {"list": {"external": True, "name": "papaia-revocations"}},
    {"list": {"external": True, "name": "${PAPAIA_PROJECT:-papaia}-revocations"}},
    {"list": {"external": True, "name": "${PAPAIA_PROJECT}-revocations"}},
    {"list": {"external": True, "name": "papaia_papaia-security-state"}},
    {"papaia-security-state": {"external": True}},
    # The key of the core's override: merged, it becomes the volume of the list.
    {"papaia-revocations": {}},
    {"papaia-revocations": {"name": "own"}},
    {"list": {"driver_opts": {
        "device": "/var/lib/docker/volumes/papaia_papaia-security-state/_data"}}},
])
def test_no_add_on_mounts_a_volume_of_the_list_itself(tmp_path, volume):
    compose = {"services": {"alpha-mcp": {"image": "x"}}, "volumes": volume}

    result = _check(tmp_path, {}, compose)

    assert (result.status, result.axis) == (compat.STATUS_ERROR, "revocations")
    assert compat.gate([result], mode=compat.MODE_WARN, force=True) != 0


def test_a_mount_of_the_folder_of_the_core_volume_is_refused(tmp_path):
    source = "/var/lib/docker/volumes/papaia_papaia-security-state/_data:/state:ro"
    compose = {"services": {"alpha-mcp": {"image": "x", "volumes": [source]}}}

    assert _check(tmp_path, {}, compose).axis == "revocations"


@pytest.mark.parametrize("mount", [
    "papaia-revocations:/rw",
    "${LIST:-papaia-revocations}:/rw",
    {"type": "volume", "source": "papaia-revocations", "target": "/rw"},
])
def test_no_service_mounts_the_key_of_the_override(tmp_path, mount):
    # Without a volume of that name in the file: the override would define it.
    compose = {"services": {"alpha-mcp": {"image": "x"},
                            "other": {"image": "x", "volumes": [mount]}}}

    result = _check(tmp_path, {"revocations": ["alpha-mcp"]}, compose)

    assert (result.status, result.axis) == (compat.STATUS_ERROR, "revocations")
    assert "'other'" in result.reason


def test_a_volume_of_the_add_on_with_a_similar_name_is_its_own(tmp_path):
    compose = {
        "services": {"alpha-mcp": {"image": "x", "volumes": ["revocations:/data"]}},
        "volumes": {
            "revocations": None,
            "papaia-revocations-cache": {},
            "token-revocations": {},
            "own": {"name": "${PAPAIA_PROJECT:-papaia}-alpha-revocations"},
        },
    }

    assert _check(tmp_path, {}, compose).status != compat.STATUS_ERROR


def test_it_is_placed_on_the_node_of_the_lifecycle_only():
    topo = dmz_split()
    manifest = {"revocations": ["alpha-mcp"]}
    active = topology.active_services([*ALL_PROFILES, "lifecycle"])
    (home,) = topo.nodes_of("lifecycle")
    (away,) = [node for node in topo.nodes if node != home]

    assert topology.placement_problem(topo, REPO, manifest, home, active) is None
    problem = topology.placement_problem(topo, REPO, manifest, away, active)
    assert problem and "papaia-lifecycle" in problem
    # Without the profile there is no list, and no node it is bound to.
    assert topology.placement_problem(topo, REPO, manifest, away, []) is None
