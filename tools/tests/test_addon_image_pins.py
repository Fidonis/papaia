"""Images an add-on's `.env` names follow its version (lib/addon_image_pins.py, #784).

Three versions of one add-on that ships its images like papaia-flow: as active values of
`.env.example`, read by the compose file with the same default. Every step runs through the
command line of lib/cli.py, as papaia-ctl calls it.
"""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path

import pytest
import yaml
from jsonschema import Draft202012Validator

from lib import addon_image_pins as image_pins
from lib import addons, catalog, cli, common, envtree, keycloak_role_sync

SCHEMA = json.loads(
    (Path(__file__).resolve().parents[1] / "schemas" / "addon-upgrade.schema.json").read_text(
        "utf-8"
    )
)
NAME = "flow"
OWN = "registry.example.org/mirror/flow:custom"


def _ref(name: str, tag: str) -> str:
    return f"ghcr.io/example/{name}:{tag}@sha256:{format(sum(map(ord, name + tag)), '064x')}"


APP1, APP2, APP3 = (_ref("flow", f"{n}.0.0") for n in (1, 2, 3))
DB1, DB2, DB3 = (_ref("postgres", f"18.{n}") for n in (1, 2, 3))


def _version(root: Path, number: int, *, example: dict[str, str], images: dict[str, str]) -> Path:
    """A version in a directory of its own. `images`: service to the `image:` value."""
    path = root / f"v{number}" / NAME
    path.mkdir(parents=True)
    (path / "papaia-app.yaml").write_text(
        yaml.safe_dump({"name": NAME, "version": f"{number}.0.0", "papaia_compat": ">=0.1.0",
                        "description": "flows",
                        "networks": {"app_network": "flow-net", "attach": []}}), "utf-8")
    (path / ".env.example").write_text(
        "".join(f"{k}={v}\n" for k, v in example.items()), "utf-8")
    (path / "docker-compose.yml").write_text(
        yaml.safe_dump({"services": {s: {"image": i} for s, i in images.items()}}), "utf-8")
    return path


def _shipped(root: Path, number: int, app: str, db: str) -> Path:
    """Like papaia-flow: both images active, and a setting that is no image."""
    return _version(
        root, number,
        example={"FLOW_IMAGE": app, "FLOW_DB_IMAGE": db, "FLOW_WORKERS": str(number),
                 "FLOW_ORIGIN": f"cache:{number}000"},
        images={"app": f"${{FLOW_IMAGE:-{app}}}", "db": f"${{FLOW_DB_IMAGE:-{db}}}"},
    )


@pytest.fixture
def world(tmp_path, repo_root, config_dir, capsys) -> dict:
    """The first version is installed; two more lie next to it."""
    envtree.init(config_dir, repo_root, env_name="papaia")
    made = {"tmp": tmp_path, "repo": repo_root, "config": config_dir,
            "v1": _shipped(tmp_path, 1, APP1, DB1), "v2": _shipped(tmp_path, 2, APP2, DB2),
            "v3": _shipped(tmp_path, 3, APP3, DB3)}
    (config_dir / "deployment.yaml").write_text("addons: []\n", "utf-8")
    assert _run(made, "addon-install", f"--path={made['v1']}") == 0
    capsys.readouterr()
    return made


def _run(world: dict, command: str, *args: str) -> int:
    return cli.main(["--repo-root", str(world["repo"]), "--config-dir", str(world["config"]),
                     command, f"--name={NAME}", *args])


def _upgrade(world: dict, version: str | Path) -> int:
    path = world[version] if isinstance(version, str) else version
    return _run(world, "addon-upgrade-apply", f"--path={path}")


def _plan(world: dict, version: str | Path, capsys) -> dict:
    path = world[version] if isinstance(version, str) else version
    capsys.readouterr()
    assert _run(world, "addon-upgrade-plan", f"--path={path}", "--json") == 0
    plan = json.loads(capsys.readouterr().out)
    assert not list(Draft202012Validator(SCHEMA).iter_errors(plan))
    return plan


def _env_file(world: dict) -> Path:
    return world["config"] / "addons" / NAME / ".env"


def _env(world: dict) -> dict[str, str]:
    return common.parse_env_file(_env_file(world))


def _images(world: dict) -> tuple[str | None, str | None]:
    env = _env(world)
    return env.get("FLOW_IMAGE"), env.get("FLOW_DB_IMAGE")


def _set(world: dict, **values: str) -> None:
    common.write_env_file(_env_file(world), values)


def _entry(world: dict) -> dict:
    deployed = yaml.safe_load((world["config"] / "deployment.yaml").read_text("utf-8"))
    return next(a for a in deployed["addons"] if a["name"] == NAME)


def _listed(world: dict, version: str | Path) -> dict[str, str]:
    """The env the image check lists the images of the new version with."""
    path = world[version] if isinstance(version, str) else version
    out = world["tmp"] / "listing.env"
    assert _run(world, "addon-image-env", f"--path={path}", "--stand-in=a", f"--out={out}") == 0
    return common.parse_env_file(out)


# ── upgrade ──────────────────────────────────────────────────────────────────


def test_the_images_the_old_version_shipped_follow_the_new_one(world, capsys):
    assert _images(world) == (APP1, DB1)

    assert _upgrade(world, "v2") == 0

    assert _images(world) == (APP2, DB2)
    # What the containers are created with is the copy in the version's directory.
    assert common.parse_env_file(world["v2"] / ".env")["FLOW_IMAGE"] == APP2
    assert common.parse_env_file(world["v1"] / ".env.example")["FLOW_IMAGE"] == APP1


def test_no_other_key_follows(world):
    _upgrade(world, "v2")

    env = _env(world)
    # A changed default and a host:port, which reads like an image with a tag.
    assert env["FLOW_WORKERS"] == "1"
    assert env["FLOW_ORIGIN"] == "cache:1000"


def test_the_plan_shows_it_and_names_no_moved_image_as_a_value_that_stays(world, capsys):
    before = _env_file(world).read_bytes()
    plan = _plan(world, "v2", capsys)

    assert plan["image_pins"] == {
        "replaced": [{"key": "FLOW_IMAGE", "from": APP1, "to": APP2},
                     {"key": "FLOW_DB_IMAGE", "from": DB1, "to": DB2}],
        "removed": [], "kept": [], "message": None, "warnings": [],
    }
    assert {i["key"] for i in plan["env"]["default_changed"]} == {"FLOW_WORKERS", "FLOW_ORIGIN"}
    assert plan["blocked"] is False
    assert _env_file(world).read_bytes() == before

    assert _run(world, "addon-upgrade-plan", f"--path={world['v2']}") == 0
    out = capsys.readouterr().out
    assert f"FLOW_IMAGE: {APP1} -> {APP2}" in out
    assert "your value stays: FLOW_IMAGE" not in out


def test_a_value_the_operator_set_stays_and_is_named(world, capsys):
    _set(world, FLOW_IMAGE=OWN)

    plan = _plan(world, "v2", capsys)
    assert plan["image_pins"]["kept"] == [{"key": "FLOW_IMAGE", "value": OWN, "default": APP2}]
    (warning,) = plan["image_pins"]["warnings"]
    for part in ("FLOW_IMAGE", OWN, APP2, str(_env_file(world))):
        assert part in warning
    assert plan["blocked"] is False

    assert _run(world, "addon-upgrade-plan", f"--path={world['v2']}") == 0
    assert f"WARNING: {warning}" in capsys.readouterr().err
    assert _upgrade(world, "v2") == 0
    assert _images(world) == (OWN, DB2)


def test_a_key_the_new_example_no_longer_sets_is_removed(world, capsys):
    """Like papaia-studio: the compose file names the image, the example has a comment."""
    v4 = _version(world["tmp"], 4, example={"FLOW_WORKERS": "4"},
                  images={"app": f"${{FLOW_IMAGE:-{APP3}}}", "db": f"${{FLOW_DB_IMAGE:-{DB3}}}"})
    _set(world, FLOW_DB_IMAGE=OWN)

    plan = _plan(world, v4, capsys)
    assert plan["image_pins"]["removed"] == [{"key": "FLOW_IMAGE", "from": APP1}]
    assert plan["image_pins"]["kept"] == [
        {"key": "FLOW_DB_IMAGE", "value": OWN, "default": DB3}]
    assert "FLOW_IMAGE" not in plan["env"]["removed"]

    assert _upgrade(world, v4) == 0
    assert _images(world) == (None, OWN)
    assert "FLOW_IMAGE" not in common.parse_env_file(v4 / ".env")


def test_values_an_earlier_core_left_behind_follow_as_well(world):
    """An upgrade without this rule went to the second version with the images of the
    first: no choice of the operator, so the next upgrade moves them."""
    _upgrade(world, "v2")
    _set(world, FLOW_IMAGE=APP1, FLOW_DB_IMAGE=DB1)

    assert _upgrade(world, "v3") == 0

    assert _images(world) == (APP3, DB3)


def test_an_upgrade_in_the_registered_directory_repairs_them(world):
    _upgrade(world, "v2")
    assert _run(world, "addon-upgrade-record", f"--path={world['v2']}", "--outcome=completed") == 0
    _set(world, FLOW_IMAGE=APP1)

    assert _upgrade(world, "v2") == 0

    assert _images(world) == (APP2, DB2)


def test_an_empty_value_and_one_that_is_new_already_are_left_alone(world, capsys):
    _set(world, FLOW_IMAGE=APP2, FLOW_DB_IMAGE="")

    pins = _plan(world, "v2", capsys)["image_pins"]
    assert pins["replaced"] == pins["removed"] == pins["kept"] == []
    assert _upgrade(world, "v2") == 0
    assert _images(world) == (APP2, "")


def test_comments_and_the_order_of_the_env_stay(world):
    text = _env_file(world).read_text("utf-8")
    _env_file(world).write_text(f"# mine\n{text}\n# FLOW_IMAGE={OWN}\n", "utf-8")

    _upgrade(world, "v2")

    assert _env_file(world).read_text("utf-8") == (
        f"# mine\n{text}\n# FLOW_IMAGE={OWN}\n".replace(APP1, APP2).replace(DB1, DB2))


def test_the_image_check_lists_what_the_upgrade_leaves(world):
    _set(world, FLOW_DB_IMAGE=OWN)

    listed = _listed(world, "v2")
    assert (listed["FLOW_IMAGE"], listed["FLOW_DB_IMAGE"]) == (APP2, OWN)
    _upgrade(world, "v2")
    assert (listed["FLOW_IMAGE"], listed["FLOW_DB_IMAGE"]) == _images(world)


def test_the_image_check_of_a_removed_key_leaves_it_to_the_compose_file(world):
    v4 = _version(world["tmp"], 4, example={},
                  images={"app": f"${{FLOW_IMAGE:-{APP3}}}", "db": DB3})
    assert "FLOW_IMAGE" not in _listed(world, v4)
    assert "FLOW_DB_IMAGE" not in _listed(world, v4)


def test_a_refused_switch_leaves_the_images_of_the_registered_version(world, monkeypatch):
    before = _env_file(world).read_bytes()

    def refuse(*_args, **_kwargs):
        raise catalog.CatalogError("clash")

    monkeypatch.setattr(catalog, "check", refuse)
    assert _upgrade(world, "v2") == 2
    assert _env_file(world).read_bytes() == before
    assert _entry(world)["path"] == str(world["v1"])


# ── rollback ─────────────────────────────────────────────────────────────────


def test_a_rollback_puts_the_old_values_back(world, capsys):
    before = _env(world)
    _upgrade(world, "v2")
    assert _entry(world)["previous"]["image_pins"] == {
        "FLOW_IMAGE": {"from": APP1, "to": APP2}, "FLOW_DB_IMAGE": {"from": DB1, "to": DB2}}
    capsys.readouterr()

    assert _run(world, "addon-rollback-plan") == 0
    assert "WARNING" not in capsys.readouterr().err
    assert _run(world, "addon-rollback-apply") == 0

    assert _env(world) == before
    assert common.parse_env_file(world["v1"] / ".env")["FLOW_IMAGE"] == APP1
    assert f"FLOW_IMAGE: {APP2} -> {APP1}" in capsys.readouterr().out
    assert "previous" not in _entry(world)


def test_a_rollback_goes_back_to_what_ran_not_to_what_was_shipped(world):
    _upgrade(world, "v2")
    _set(world, FLOW_IMAGE=APP1)  # an earlier core left it behind
    _upgrade(world, "v3")

    assert _run(world, "addon-rollback-apply") == 0

    assert _images(world) == (APP1, DB2)


def test_a_rollback_restores_a_removed_key_and_drops_an_added_one(world):
    v4 = _version(world["tmp"], 4, example={"FLOW_PROXY_IMAGE": _ref("proxy", "1")},
                  images={"app": f"${{FLOW_IMAGE:-{APP3}}}",
                          "proxy": f"${{FLOW_PROXY_IMAGE:-{_ref('proxy', '1')}}}"})
    before = _env(world)
    _upgrade(world, v4)
    after = _env(world)
    assert "FLOW_IMAGE" not in after and after["FLOW_PROXY_IMAGE"] == _ref("proxy", "1")

    assert _run(world, "addon-rollback-apply") == 0

    assert _env(world) == before


def test_a_rollback_leaves_a_value_the_operator_set_since(world, capsys):
    _upgrade(world, "v2")
    _set(world, FLOW_IMAGE=OWN)
    capsys.readouterr()

    assert _run(world, "addon-rollback-plan") == 0
    err = capsys.readouterr().err
    assert "WARNING: FLOW_IMAGE" in err and OWN in err and APP1 in err
    assert _run(world, "addon-rollback-apply") == 0

    assert _images(world) == (OWN, DB1)


def test_a_rollback_of_an_upgrade_by_an_earlier_core(world):
    """It recorded nothing, left the values it found and seeded the keys it missed."""
    v4 = _version(world["tmp"], 4, example={"FLOW_IMAGE": APP3, "FLOW_PROXY_IMAGE": APP3},
                  images={"app": f"${{FLOW_IMAGE:-{APP3}}}", "proxy": "${FLOW_PROXY_IMAGE}"})
    before = _env(world)
    _upgrade(world, v4)
    deployed = yaml.safe_load((world["config"] / "deployment.yaml").read_text("utf-8"))
    del deployed["addons"][0]["previous"]["image_pins"]
    (world["config"] / "deployment.yaml").write_text(yaml.safe_dump(deployed), "utf-8")
    _set(world, FLOW_IMAGE=APP1, FLOW_DB_IMAGE=DB1)

    assert _run(world, "addon-rollback-apply") == 0

    assert _env(world) == before


def test_a_refused_rollback_leaves_the_images_of_the_registered_version(world, monkeypatch):
    _upgrade(world, "v2")

    def refuse(*_args, **_kwargs):
        raise catalog.CatalogError("clash")

    monkeypatch.setattr(catalog, "check", refuse)
    assert _run(world, "addon-rollback-apply") == 2
    assert _images(world) == (APP2, DB2)


# ── addon install over a registration ────────────────────────────────────────


def test_install_over_a_registration_moves_the_images_too(world, capsys):
    _set(world, FLOW_DB_IMAGE=OWN)
    assert (_listed(world, "v2")["FLOW_IMAGE"]) == APP2

    assert _run(world, "addon-install", f"--path={world['v2']}") == 0

    captured = capsys.readouterr()
    assert _images(world) == (APP2, OWN)
    assert f"FLOW_IMAGE: {APP1} -> {APP2}" in captured.out
    assert "WARNING: FLOW_DB_IMAGE" in captured.err


def test_installing_the_registered_version_again_changes_nothing(world, capsys):
    before = _env_file(world).read_bytes()
    assert _run(world, "addon-install") == 0
    assert _env_file(world).read_bytes() == before
    assert "Image in the .env" not in capsys.readouterr().out


# ── what counts as an image ──────────────────────────────────────────────────


@pytest.mark.parametrize("image,expected", [
    (f"${{X_IMAGE:-{APP1}}}", {"X_IMAGE": APP1}),
    (f"${{X_IMAGE-{APP1}}}", {"X_IMAGE": APP1}),
    ("${X_IMAGE}", {"X_IMAGE": None}),
    ("$X_IMAGE", {"X_IMAGE": None}),
    ("${X_IMAGE:?set it}", {"X_IMAGE": None}),
    ("${X_IMAGE:-${Y_IMAGE}}", {"X_IMAGE": None}),
    ("ghcr.io/example/x:${X_TAG:-1}", {}),
    ("${REGISTRY:-ghcr.io}/x:1", {}),
    ("${REGISTRY:-ghcr.io}/x:${X_TAG:-1}", {}),
    ("ghcr.io/example/x:1", {}),
])
def test_only_a_variable_that_is_the_whole_image_counts(tmp_path, image, expected):
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(yaml.safe_dump({"services": {"x": {"image": image}}}), "utf-8")
    assert image_pins._image_variables(compose) == expected


@pytest.mark.parametrize("text", ["", "- a", "services: 3", "services: {x: 3}", "{", "\x00"])
def test_a_compose_file_that_names_no_image_names_no_variable(tmp_path, text):
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(text, "utf-8")
    assert image_pins._image_variables(compose) == {}
    assert image_pins._image_variables(tmp_path / "missing.yml") == {}


def test_a_shipped_reference_with_a_digest_counts_without_a_compose_file(tmp_path):
    """An image a service starts itself is named in its environment only."""
    for number, runner in ((1, APP1), (2, APP2)):
        _version(tmp_path, number, example={"RUNNER": runner, "CACHE": f"redis:637{number}"},
                 images={"app": DB1})
    pins = image_pins.plan(tmp_path / "v1" / NAME, tmp_path / "v2" / NAME,
                           {"RUNNER": APP1, "CACHE": "redis:6371"})
    assert pins.changes == (image_pins.Change("RUNNER", APP1, APP2),)
    assert pins.kept == ()


def test_the_default_of_the_compose_file_is_a_shipped_value_too(tmp_path):
    """papaia-studio ships its images as comments; one that was uncommented as it stands
    follows, one that was changed stays."""
    for number, app in ((1, APP1), (2, APP2)):
        _version(tmp_path, number, example={}, images={"app": f"${{FLOW_IMAGE:-{app}}}"})
    v1, v2 = tmp_path / "v1" / NAME, tmp_path / "v2" / NAME
    assert image_pins.plan(v1, v2, {"FLOW_IMAGE": APP1}).changes == (
        image_pins.Change("FLOW_IMAGE", APP1, None),)
    assert image_pins.plan(v1, v2, {"FLOW_IMAGE": OWN}).kept == (
        image_pins.Kept("FLOW_IMAGE", OWN, APP2),)
    assert image_pins.plan(v1, v2, {"FLOW_IMAGE": APP2}) == image_pins.Pins()


@pytest.mark.parametrize("recorded", [None, [], "x", 3])
def test_a_record_that_is_none_is_treated_as_missing(recorded):
    assert image_pins.plan_back(recorded, {"A": "b"}) is None


def test_a_malformed_record_changes_nothing():
    assert image_pins.plan_back({"A": "x", "B": None}, {"C": "d"}) == image_pins.Pins()


# ── the mode of the file ─────────────────────────────────────────────────────


def _mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


@pytest.fixture
def with_new_keys(world) -> Path:
    """A version that also ships keys the installed one does not have."""
    return _version(
        world["tmp"], 4,
        example={"FLOW_IMAGE": APP3, "FLOW_DB_IMAGE": DB3, "FLOW_TOKEN": "GENERATE_ME",
                 "FLOW_REGION": "CHANGE_ME"},
        images={"app": f"${{FLOW_IMAGE:-{APP3}}}", "db": f"${{FLOW_DB_IMAGE:-{DB3}}}"},
    )


def _upgrade_with_answer(world: dict, path: Path) -> int:
    answers = world["tmp"] / "answers.env"
    answers.write_text("FLOW_REGION=north\n", "utf-8")
    return _run(world, "addon-upgrade-apply", f"--path={path}", f"--answers-file={answers}")


posix_modes = pytest.mark.skipif(os.name == "nt", reason="no POSIX file modes")


@posix_modes
def test_install_creates_the_env_for_the_owner_only(world):
    assert _mode(_env_file(world)) == 0o600


@posix_modes
@pytest.mark.parametrize("before", [0o600, 0o640])
def test_upgrade_and_rollback_leave_the_env_to_its_owner(world, with_new_keys, before):
    _env_file(world).chmod(before)

    assert _upgrade_with_answer(world, with_new_keys) == 0
    assert _images(world) == (APP3, DB3)
    assert _env(world)["FLOW_REGION"] == "north" and _env(world)["FLOW_TOKEN"]
    assert _mode(_env_file(world)) == 0o600

    assert _run(world, "addon-rollback-apply") == 0
    assert _images(world) == (APP1, DB1)
    assert _mode(_env_file(world)) == 0o600


@posix_modes
def test_a_refused_switch_keeps_the_mode(world, with_new_keys, monkeypatch):
    def refuse(*_args, **_kwargs):
        raise catalog.CatalogError("clash")

    _env_file(world).chmod(0o600)
    with monkeypatch.context() as patched:
        patched.setattr(catalog, "check", refuse)
        assert _upgrade_with_answer(world, with_new_keys) == 2
    assert _images(world) == (APP1, DB1)
    assert _mode(_env_file(world)) == 0o600

    assert _upgrade(world, "v2") == 0
    monkeypatch.setattr(catalog, "check", refuse)
    assert _run(world, "addon-rollback-apply") == 2
    assert _mode(_env_file(world)) == 0o600


@posix_modes
def test_install_over_a_registration_keeps_the_mode(world, with_new_keys, monkeypatch):
    monkeypatch.setattr(addons, "prompt_change_me_vars", lambda *_args: {"FLOW_REGION": "north"})
    _env_file(world).chmod(0o600)

    assert _run(world, "addon-install", f"--path={with_new_keys}") == 0

    assert _images(world) == (APP3, DB3)
    assert _env(world)["FLOW_REGION"] == "north"
    assert _mode(_env_file(world)) == 0o600


@posix_modes
def test_a_generated_client_secret_keeps_the_mode(tmp_path):
    env = tmp_path / ".env"
    env.write_text("FLOW_OIDC_SECRET=CHANGE_ME\n", "utf-8")
    env.chmod(0o600)
    manifest = {"integration": {"keycloak": {
        "clients": ["flow.json"],
        "client_secrets": {"flow.json": {"secret_env": "FLOW_OIDC_SECRET"}},
    }}}

    assert keycloak_role_sync.fill_client_secrets(manifest, env, NAME) == ["FLOW_OIDC_SECRET"]
    assert _mode(env) == 0o600
