"""The keys of an add-on's environment the core owns (lib/addon_core_env.py).

A module's `.env.example` may name keys the core writes into its root `.env` (the project,
the configuration and PKI directories, the security profile, the mode), for its own
operation without the core. Seeded into the add-on's `.env`, they shadowed the core's
values: papaia-assist's `PAPAIA_PKI_DIR=` blanked the PKI directory, so Compose bound
`./pki` next to the bundle and the assistant ran without its certificates; papaia-flow's
`PAPAIA_PROJECT`, `PAPAIA_SECURITY_PROFILE`, `PAPAIA_PKI_DIR` and `PAPAIA_MODE` did the
same. They are not seeded any more, and every compose of an add-on gets them last, from
the core, so an add-on `.env` an earlier core seeded does not win either.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from lib import addon_core_env, addon_upgrade, addons, common, node_shell, subnet_pool

REPO = Path(__file__).resolve().parents[2]
ADDON_SH = REPO / "tools" / "lib" / "sh" / "addon.sh"
BASH = shutil.which("bash")
REQUIRE_COMPOSE = os.environ.get("PAPAIA_REQUIRE_GOLDEN_COMPOSE") == "1"

ROOT = {
    "COMPOSE_PROJECT_NAME": "papaia-itk",
    "PAPAIA_PROJECT": "papaia-itk",
    "PAPAIA_CONFIG_DIR": "/srv/papaia/config",
    "PAPAIA_PKI_DIR": "/srv/papaia/config/pki",
    "PAPAIA_SECURITY_PROFILE": "kritis",
}

# The core keys of papaia-flow's and papaia-assist's .env.example, as they ship them.
_EXAMPLE = """\
PAPAIA_PROJECT=papaia
PAPAIA_CONFIG_DIR=CHANGE_ME
PAPAIA_SECURITY_PROFILE=standard
PAPAIA_PKI_DIR=
PAPAIA_MODE=
APP_SECRET=GENERATE_SECRET
APP_LEVEL=info
"""


def _bundle(tmp_path: Path, example: str = _EXAMPLE) -> Path:
    bundle = tmp_path / "mod"
    bundle.mkdir()
    (bundle / "papaia-app.yaml").write_text("name: mod\nversion: 1.0.0\n", encoding="utf-8")
    (bundle / "docker-compose.yml").write_text("services: {}\n", encoding="utf-8")
    (bundle / ".env.example").write_text(example, encoding="utf-8")
    return bundle


def _config(tmp_path: Path, root: dict[str, str] = ROOT) -> Path:
    config = tmp_path / "config"
    config.mkdir()
    (config / ".env").write_text("".join(f"{k}={v}\n" for k, v in root.items()), "utf-8")
    return config


def test_the_core_owns_the_project_the_directories_the_profile_and_the_mode():
    assert addon_core_env.KEYS == (
        "PAPAIA_PROJECT",
        "PAPAIA_CONFIG_DIR",
        "PAPAIA_PKI_DIR",
        "PAPAIA_SECURITY_PROFILE",
        "PAPAIA_MODE",
        "PAPAIA_MODEL_GATEWAY_URL",
    )


def test_the_values_are_the_root_envs_and_the_mode_is_suite():
    assert addon_core_env.values(ROOT) == {
        "PAPAIA_PROJECT": "papaia-itk",
        "PAPAIA_CONFIG_DIR": "/srv/papaia/config",
        "PAPAIA_PKI_DIR": "/srv/papaia/config/pki",
        "PAPAIA_SECURITY_PROFILE": "kritis",
        "PAPAIA_MODE": "suite",
        "PAPAIA_MODEL_GATEWAY_URL": "http://model-gateway:4000",
    }
    # Every add-on runs in the suite; an operator who sets the mode in the root .env sets
    # it for all, and an empty one is the suite as well.
    assert addon_core_env.values({**ROOT, "PAPAIA_MODE": "other"})["PAPAIA_MODE"] == "other"
    assert addon_core_env.values({**ROOT, "PAPAIA_MODE": ""})["PAPAIA_MODE"] == "suite"


def test_the_fallbacks_are_the_cores_own():
    found = addon_core_env.values({"COMPOSE_PROJECT_NAME": "papaia-x", "PAPAIA_CONFIG_DIR": "/c"})
    assert found["PAPAIA_PROJECT"] == "papaia-x"
    assert found["PAPAIA_PKI_DIR"] == "/c/pki"  # always <config>/pki (lib/envtree.py)
    assert found["PAPAIA_SECURITY_PROFILE"] == "standard"  # empty means standard (ADR 0022)
    assert addon_core_env.values({})["PAPAIA_PROJECT"] == "papaia"


def test_the_env_file_quotes_what_compose_would_read_otherwise(tmp_path):
    root = {**ROOT, "PAPAIA_CONFIG_DIR": "/srv/papaia config", "PAPAIA_MODE": "a$b"}
    text = addon_core_env.env_text(root)
    assert "PAPAIA_CONFIG_DIR='/srv/papaia config'\n" in text
    assert "PAPAIA_MODE='a$b'\n" in text
    out = tmp_path / "core.env"
    (tmp_path / "root.env").write_text("PAPAIA_PKI_DIR=/p\n", encoding="utf-8")
    addon_core_env.write(tmp_path / "root.env", out)
    assert common.parse_env_file(out)["PAPAIA_PKI_DIR"] == "/p"
    assert set(common.parse_env_file(out)) == set(addon_core_env.KEYS)


def test_install_seeds_no_key_the_core_owns(tmp_path):
    bundle, config = _bundle(tmp_path), _config(tmp_path)
    addons.seed_addon_env(bundle, config)
    seeded = common.parse_env_file(config / "addons" / "mod" / ".env")
    assert set(seeded) == {"APP_SECRET", "APP_LEVEL"}


def test_install_asks_for_no_key_the_core_owns(tmp_path, monkeypatch, capsys):
    """A bundle an earlier core seeded still names PAPAIA_CONFIG_DIR=CHANGE_ME: it is
    neither asked for nor reported as missing, since it wins nowhere."""
    config = _config(tmp_path)
    env = config / "addons" / "mod" / ".env"
    env.parent.mkdir(parents=True)
    env.write_text("PAPAIA_CONFIG_DIR=CHANGE_ME\nAPP_TENANT=CHANGE_ME\n", encoding="utf-8")
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False)
    assert addons.prompt_change_me_vars(env, {}, config) == {}
    err = capsys.readouterr().err
    assert "APP_TENANT" in err and "PAPAIA_CONFIG_DIR" not in err


def test_the_install_listing_leaves_out_the_keys_the_core_owns(tmp_path):
    bundle, config = _bundle(tmp_path), _config(tmp_path)
    listed = addons.image_listing_env(bundle, config, "mod", "papaia-listing-a")
    keys = [line.partition("=")[0] for line in listed.splitlines()]
    assert keys == ["APP_SECRET", "APP_LEVEL"]


def test_the_copy_up_reads_carries_the_core_values_of_an_earlier_seeded_bundle(tmp_path):
    """An add-on .env an earlier core seeded keeps its lines; the copy `up` reads (and a
    service with `env_file: ./.env`) gets the core's values for them."""
    bundle, config = _bundle(tmp_path), _config(tmp_path)
    env = config / "addons" / "mod" / ".env"
    env.parent.mkdir(parents=True)
    seeded = "# kept\nPAPAIA_PROJECT=papaia\nPAPAIA_PKI_DIR=\nPAPAIA_MODE=suite\nAPP_LEVEL=info\n"
    env.write_text(seeded, encoding="utf-8")
    addons.materialize_addon_env(config, bundle, "mod")
    assert env.read_text(encoding="utf-8") == seeded
    assert (bundle / ".env").read_text(encoding="utf-8") == (
        "# kept\nPAPAIA_PROJECT=papaia-itk\nPAPAIA_PKI_DIR=/srv/papaia/config/pki\n"
        "PAPAIA_MODE=suite\nAPP_LEVEL=info\n"
    )
    if os.name == "posix":
        assert (bundle / ".env").stat().st_mode & 0o777 == 0o600


def test_a_bundle_without_core_keys_is_copied_as_it_is(tmp_path):
    bundle, config = _bundle(tmp_path), _config(tmp_path)
    env = config / "addons" / "mod" / ".env"
    env.parent.mkdir(parents=True)
    env.write_bytes(b"APP_LEVEL=info")  # no trailing newline: a byte-for-byte copy
    addons.materialize_addon_env(config, bundle, "mod")
    assert (bundle / ".env").read_bytes() == b"APP_LEVEL=info"


def test_an_upgrade_supplies_no_key_the_core_owns():
    candidate = SimpleNamespace(new_manifest={}, current_manifest={})
    delta = addon_upgrade._env_delta(
        candidate,
        current_example={"APP_LEVEL": "info", "PAPAIA_SECURITY_PROFILE": "standard"},
        new_example={
            "PAPAIA_PROJECT": "papaia",
            "PAPAIA_CONFIG_DIR": "CHANGE_ME",
            "PAPAIA_SECURITY_PROFILE": "kritis",
            "PAPAIA_PKI_DIR": "",
            "PAPAIA_MODE": "",
            "APP_SECRET": "GENERATE_SECRET",
            "APP_LEVEL": "debug",
        },
        bundle_env={"APP_LEVEL": "info"},
        core_env=ROOT,
    )
    assert [item["key"] for item in delta["new"]] == ["APP_SECRET"]
    assert [item["key"] for item in delta["default_changed"]] == ["APP_LEVEL"]


def test_what_resolves_an_addons_compose_file_in_python_takes_the_core_keys_last(tmp_path):
    """Backups, the subnet pool and a node's data directories resolve an add-on's compose
    file themselves; they see what Compose sees."""
    config = _config(tmp_path)
    path = tmp_path / "mod"
    path.mkdir()
    (path / ".env").write_text("PAPAIA_PROJECT=papaia\nPAPAIA_PKI_DIR=\nAPP=1\n", "utf-8")
    env = subnet_pool.addon_env(config, path)
    assert env["PAPAIA_PROJECT"] == "papaia-itk"
    assert env["PAPAIA_PKI_DIR"] == "/srv/papaia/config/pki"
    assert env["APP"] == "1"
    merged = addon_core_env.interpolation_env(ROOT, {"PAPAIA_MODE": "other"}, {"X": "y"})
    assert merged["PAPAIA_MODE"] == "suite" and merged["X"] == "y"


def test_a_node_passes_the_core_keys_last(tmp_path):
    ctx = SimpleNamespace(bundle=tmp_path / "bundle", checkout=tmp_path / "checkout")
    path = tmp_path / "mod"
    path.mkdir()
    (path / ".env").write_text("PAPAIA_PKI_DIR=\n", encoding="utf-8")
    argv = node_shell.addon_compose_argv(ctx, "mod", path, "up", core_env=tmp_path / "core.env")
    env_files = [argv[i + 1] for i, a in enumerate(argv) if a == "--env-file"]
    assert env_files == [
        str(ctx.checkout / "src" / ".env"),
        str(path / ".env"),
        str(tmp_path / "core.env"),
    ]


# ── the real `docker compose config` ───────────────────────────────────────────────────

_COMPOSE = """\
services:
  app:
    image: registry.invalid/example/app:1
    environment:
      PROJECT: ${PAPAIA_PROJECT:-papaia}
      CONFIG: ${PAPAIA_CONFIG_DIR:?set in .env}
      PROFILE: ${PAPAIA_SECURITY_PROFILE:-standard}
      PKI: ${PAPAIA_PKI_DIR:+/pki}
      MODE: ${PAPAIA_MODE:-}
    volumes:
      - ${PAPAIA_PKI_DIR:-./pki}/mod/app:/pki/mod/app:ro
networks:
  default:
    name: ${PAPAIA_PROJECT:-papaia}-mod-net
"""

_SCRIPT = """
set -euo pipefail
CONFIG_DIR="@CONFIG@"
REPO_ROOT="@FAKE_REPO@"
error() { echo "ERROR: $*" >&2; }
warn() { :; }
info() { :; }
py_cli() {
    PYTHONPATH="@REPO@/tools" "@PYTHON@" -m lib.cli --repo-root "@REPO@" \\
        --config-dir "@CONFIG@" "$@"
}
source "@ADDON@"
_addon_compose_with_env config mod "@BUNDLE@" "@BUNDLE@/.env" --format json
"""


def _compose_available() -> bool:
    if shutil.which("docker") is None:
        return False
    done = subprocess.run(["docker", "compose", "version"], capture_output=True, check=False)
    return done.returncode == 0


def _compose(tmp_path: Path, addon_env: str, root: dict[str, str]) -> tuple[dict, dict]:
    """The service `app` and the networks as `docker compose config` resolves them: through
    _addon_compose_with_env, and with the root and the add-on .env alone (as before)."""
    if BASH is None:
        pytest.skip("bash is not available")
    if not _compose_available():
        if REQUIRE_COMPOSE:
            pytest.fail("PAPAIA_REQUIRE_GOLDEN_COMPOSE is set but Docker Compose is missing")
        pytest.skip("docker compose is not available")
    config = tmp_path / "config"
    config.mkdir()
    fake = tmp_path / "repo"
    (fake / "src").mkdir(parents=True)
    root_env = fake / "src" / ".env"
    root_env.write_text("".join(f"{k}={v}\n" for k, v in root.items()), encoding="utf-8")
    bundle = tmp_path / "mod"
    bundle.mkdir()
    (bundle / "docker-compose.yml").write_text(_COMPOSE, encoding="utf-8")
    (bundle / ".env").write_text(addon_env, encoding="utf-8")
    script = (
        _SCRIPT.replace("@CONFIG@", config.as_posix())
        .replace("@FAKE_REPO@", fake.as_posix())
        .replace("@REPO@", REPO.as_posix())
        .replace("@PYTHON@", Path(sys.executable).as_posix())
        .replace("@ADDON@", ADDON_SH.as_posix())
        .replace("@BUNDLE@", bundle.as_posix())
    )
    done = subprocess.run([BASH, "-c", script], capture_output=True, text=True, timeout=120,
                          check=False)
    assert done.returncode == 0, done.stderr
    now = json.loads(done.stdout)
    before = subprocess.run(
        ["docker", "compose", "-p", "mod", "-f", str(bundle / "docker-compose.yml"),
         "--env-file", str(root_env), "--env-file", str(bundle / ".env"),
         "config", "--format", "json"],
        capture_output=True, text=True, timeout=120, check=False,
    )
    assert before.returncode == 0, before.stderr
    return now, json.loads(before.stdout)


def _resolved(project: dict) -> dict:
    app = project["services"]["app"]
    return {
        **app["environment"],
        "BIND": app["volumes"][0]["source"],
        "NETWORK": project["networks"]["default"]["name"],
    }


def test_compose_takes_the_core_values_over_assists_blank_pki_dir(tmp_path):
    """papaia-assist's .env.example as an earlier core seeded it: `PAPAIA_PKI_DIR=` blanked
    the core's directory, and Compose bound `./pki` next to the bundle."""
    assist = "PAPAIA_PROJECT=papaia\nPAPAIA_SECURITY_PROFILE=standard\nPAPAIA_PKI_DIR=\n"
    now, before = _compose(tmp_path, assist, ROOT)
    assert _resolved(before)["PKI"] == "" and _resolved(before)["BIND"].endswith("/mod/pki/mod/app")
    assert _resolved(now) == {
        "PROJECT": "papaia-itk",
        "CONFIG": "/srv/papaia/config",
        "PROFILE": "kritis",
        "PKI": "/pki",
        "MODE": "suite",
        "BIND": "/srv/papaia/config/pki/mod/app",
        "NETWORK": "papaia-itk-mod-net",
    }


def test_compose_takes_the_core_values_over_flows_four_keys(tmp_path):
    """papaia-flow's four keys, the mode set in the root .env as Flow's README asks; and an
    operator's own value in the add-on .env, which wins nowhere either."""
    flow = (
        "PAPAIA_PROJECT=papaia\nPAPAIA_CONFIG_DIR=/elsewhere\n"
        "PAPAIA_SECURITY_PROFILE=standard\nPAPAIA_PKI_DIR=\nPAPAIA_MODE=\n"
    )
    now, before = _compose(tmp_path, flow, {**ROOT, "PAPAIA_MODE": "suite"})
    assert {k: _resolved(before)[k] for k in ("PROJECT", "PROFILE", "PKI", "MODE", "CONFIG")} == {
        "PROJECT": "papaia",
        "PROFILE": "standard",
        "PKI": "",
        "MODE": "",
        "CONFIG": "/elsewhere",
    }
    assert _resolved(now) == {
        "PROJECT": "papaia-itk",
        "CONFIG": "/srv/papaia/config",
        "PROFILE": "kritis",
        "PKI": "/pki",
        "MODE": "suite",
        "BIND": "/srv/papaia/config/pki/mod/app",
        "NETWORK": "papaia-itk-mod-net",
    }


def test_an_addon_cannot_set_another_mode_than_the_suite(tmp_path):
    operator = "PAPAIA_MODE=other\n"
    now, before = _compose(tmp_path, operator, ROOT)
    assert _resolved(before)["MODE"] == "other"
    assert _resolved(now)["MODE"] == "suite"
