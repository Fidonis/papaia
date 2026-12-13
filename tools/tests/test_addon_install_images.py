"""The images `addon install` and a start check before an add-on comes up.

Before the install the add-on has no bundle .env in the configuration, and a source
checkout has no .env either (only `.env.example`). Its compose file names required
variables (`${VAR:?}`) that install and start fill: generated secrets, answers to
CHANGE_ME prompts, the model key. Listing the images with the bundle .env (which does not
exist) or the checkout's .env (which does not exist either) failed for every module bundle
("Could not list the images of add-on ... Nothing was started").

`addon install` lists them with the env install and start will leave for `up`, as far as
it is known before the install (lib/addons.py, `image_listing_env`), once with each of two
stand-ins for the values set later. Equal lists show the images do not depend on such a
value; they are the images `up` starts. A compose file whose image depends on such a value
is refused before anything is written.

At a start the env is the one `up` reads. A cold `start` brings the add-ons up before
LiteLLM runs, so the module key, which `start` makes after `up`, is still empty: the copy
`up` reads gets a stand-in (the key is required by papaia-assist's compose file), the image
check lists with two stand-ins in its place, and the add-on is started again once the key
exists.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from lib import addons, common

REPO = Path(__file__).resolve().parents[2]
ADDON_SH = REPO / "tools" / "lib" / "sh" / "addon.sh"
BASH = shutil.which("bash")
REQUIRE_COMPOSE = os.environ.get("PAPAIA_REQUIRE_GOLDEN_COMPOSE") == "1"

IMAGE = "registry.invalid/example/app:1.2.3@sha256:" + "a" * 64
DB_IMAGE = "registry.invalid/example/db:16@sha256:" + "b" * 64

_EXAMPLE = """\
# A module bundle as the four suite modules ship it.
APP_IMAGE=
APP_DB_PASSWORD=GENERATE_SECRET
APP_TENANT=CHANGE_ME
APP_CLIENT_SECRET=REPLACE_WITH_CLIENT_SECRET
PAPAIA_MODEL_KEY=
APP_OPTIONAL=
APP_LEVEL=info
APP_CONFIG_DIR=CHANGE_ME
"""

_COMPOSE = {
    "services": {
        "app": {
            "image": "${APP_IMAGE:-" + IMAGE + "}",
            "environment": {
                "DB_PASSWORD": "${APP_DB_PASSWORD:?generated at install}",
                "TENANT": "${APP_TENANT:?asked at install}",
                "CLIENT_SECRET": "${APP_CLIENT_SECRET:?generated at start}",
                "MODEL_KEY": "${PAPAIA_MODEL_KEY:?made at start}",
                "OPTIONAL": "${APP_OPTIONAL:-}",
                "LEVEL": "${APP_LEVEL:?}",
            },
        },
        "db": {
            "image": DB_IMAGE,
            # A path the install takes from the core (default_from_core): a stand-in in its
            # place would turn the bind mount into an undefined named volume.
            "volumes": ["${APP_CONFIG_DIR:?taken from the core}/platform:/platform:ro"],
        },
    }
}

_MANIFEST = {
    "name": "mod",
    "integration": {
        "keycloak": {
            "clients": ["integration/keycloak/app.json"],
            "client_secrets": {
                "integration/keycloak/app.json": {"secret_env": "APP_CLIENT_SECRET"}
            },
        }
    },
    "exposes": [{"id": "mod.api", "kind": "mcp", "models": {"needs": [{"alias": "papaia-chat"}]}}],
    "env_prompts": {"APP_CONFIG_DIR": {"default_from_core": "PAPAIA_CONFIG_DIR"}},
}
CORE_ENV = "PAPAIA_CONFIG_DIR=/srv/papaia/config\n"


def _bundle(tmp_path: Path, compose: dict | None = None, example: str = _EXAMPLE) -> Path:
    path = tmp_path / "mod" / "deploy" / "papaia-addon"
    path.mkdir(parents=True)
    (path / "papaia-app.yaml").write_text(yaml.safe_dump(_MANIFEST), encoding="utf-8")
    (path / "docker-compose.yml").write_text(yaml.safe_dump(compose or _COMPOSE), "utf-8")
    (path / ".env.example").write_text(example, encoding="utf-8")
    return path


def _env(text: str) -> dict[str, str]:
    return dict(line.split("=", 1) for line in text.splitlines() if "=" in line)


# ── the env install and start will leave for `up` ────────────────────────────


def test_a_value_set_later_is_the_stand_in_every_other_value_is_kept(tmp_path):
    bundle = _bundle(tmp_path)
    env = _env(addons.image_listing_env(bundle, tmp_path / "config", "mod", "S"))
    assert env == {
        "APP_IMAGE": "",  # empty stays empty: compose takes the default image
        "APP_DB_PASSWORD": "S",  # generated at install
        "APP_TENANT": "S",  # the operator's answer
        "APP_CLIENT_SECRET": "S",  # generated at start for a managed client
        "PAPAIA_MODEL_KEY": "S",  # made at start for a module with model needs
        "APP_OPTIONAL": "",
        "APP_LEVEL": "info",
        "APP_CONFIG_DIR": "S",  # the core has no value to give here
    }


def test_a_change_me_key_the_install_takes_from_the_core_gets_that_value(tmp_path):
    """papaia-studio's PAPAIA_CONFIG_DIR: `default_from_core` fills it at install, so its
    value is known before the install and is listed with it, not with a stand-in."""
    bundle = _bundle(tmp_path)
    (tmp_path / "config").mkdir()
    (tmp_path / "config" / ".env").write_text(CORE_ENV, encoding="utf-8")
    env = _env(addons.image_listing_env(bundle, tmp_path / "config", "mod", "S"))
    assert env["APP_CONFIG_DIR"] == "/srv/papaia/config"
    assert env["APP_TENANT"] == "S"


def test_the_bundle_of_an_installed_addon_is_kept_and_completed(tmp_path):
    """A re-install (another version) keeps the bundle's values and adds the keys of the
    new .env.example the bundle lacks, as seed_addon_env does; a placeholder still in the
    bundle is a value set later."""
    bundle = _bundle(tmp_path)
    config = tmp_path / "config"
    (config / "addons" / "mod").mkdir(parents=True)
    (config / "addons" / "mod" / ".env").write_text(
        "# kept\nAPP_IMAGE=registry.invalid/example/app:1.2.4\nAPP_DB_PASSWORD=0123abcd\n"
        "APP_TENANT=CHANGE_ME\n",
        encoding="utf-8",
    )
    text = addons.image_listing_env(bundle, config, "mod", "S")
    assert text.startswith("# kept\nAPP_IMAGE=registry.invalid/example/app:1.2.4\n")
    env = _env(text)
    assert env["APP_DB_PASSWORD"] == "0123abcd"
    assert env["APP_TENANT"] == "S"
    assert env["APP_LEVEL"] == "info"  # a key only the new example has


def test_without_model_needs_an_empty_model_key_stays_empty(tmp_path):
    bundle = _bundle(tmp_path)
    manifest = dict(_MANIFEST, exposes=[])
    (bundle / "papaia-app.yaml").write_text(yaml.safe_dump(manifest), encoding="utf-8")
    env = _env(addons.image_listing_env(bundle, tmp_path / "config", "mod", "S"))
    assert env["PAPAIA_MODEL_KEY"] == ""


def test_the_cli_writes_the_env_private_and_refuses_an_odd_stand_in(tmp_path):
    bundle = _bundle(tmp_path)
    out = tmp_path / "listing.env"
    base = [sys.executable, "-m", "lib.cli", "--repo-root", str(REPO),
            "--config-dir", str(tmp_path / "config"), "addon-image-env",
            "--name=mod", f"--path={bundle}", f"--out={out}"]
    run = {"cwd": REPO / "tools", "capture_output": True, "text": True, "check": False}
    done = subprocess.run([*base, "--stand-in=a"], **run)
    assert done.returncode == 0, done.stderr
    assert (out.stat().st_mode & 0o777) == 0o600
    assert _env(out.read_text())["APP_TENANT"] == "papaia-listing-a"
    assert subprocess.run([*base, "--stand-in=$(x)"], **run).returncode == 2


# ── the listing itself, with docker compose ─────────────────────────────────


def _compose_available() -> bool:
    if shutil.which("docker") is None:
        return False
    done = subprocess.run(["docker", "compose", "version"], capture_output=True, check=False)
    return done.returncode == 0


_SCRIPT = """
set -euo pipefail
CONFIG_DIR="@CONFIG@"
REPO_ROOT="@REPO@"
error() { echo "ERROR: $*" >&2; }
warn() { :; }
info() { :; }
py_cli() {
    PYTHONPATH="@REPO@/tools" "@PYTHON@" -m lib.cli --repo-root "@REPO@" \
        --config-dir "@CONFIG@" "$@"
}
source "@ADDON@"
@PRELUDE@
out="$(mktemp)"
( _addon_install_image_list mod "@BUNDLE@" "$out" ) || { rc=$?; rm -f "$out"; exit "$rc"; }
sort "$out"
rm -f "$out"
"""


def _list(tmp_path: Path, bundle: Path, prelude: str = "") -> subprocess.CompletedProcess:
    if BASH is None:
        pytest.skip("bash is not available")
    if not _compose_available():
        if REQUIRE_COMPOSE:
            pytest.fail("PAPAIA_REQUIRE_GOLDEN_COMPOSE is set but Docker Compose is missing")
        pytest.skip("docker compose is not available")
    config = tmp_path / "config"
    config.mkdir(exist_ok=True)
    (config / ".env").write_text(CORE_ENV, encoding="utf-8")
    script = (
        _SCRIPT.replace("@CONFIG@", config.as_posix())
        .replace("@REPO@", REPO.as_posix())
        .replace("@PYTHON@", sys.executable)
        .replace("@ADDON@", ADDON_SH.as_posix())
        .replace("@BUNDLE@", bundle.as_posix())
        .replace("@PRELUDE@", prelude)
    )
    # A root .env of the checkout is not needed: the listing names no core variable here.
    return subprocess.run([BASH, "-c", script], capture_output=True, text=True, timeout=60,
                          check=False)


def test_install_lists_the_images_up_starts_before_anything_is_written(tmp_path):
    """The case of the four suite modules: no bundle .env yet, required variables only
    install and start fill. The list is the default images, and nothing is written."""
    bundle = _bundle(tmp_path)
    done = _list(tmp_path, bundle)
    assert done.returncode == 0, done.stderr
    assert done.stdout.split() == sorted([IMAGE, DB_IMAGE])
    assert not (tmp_path / "config" / "addons").exists()
    assert not (bundle / ".env").exists()


def test_an_image_that_depends_on_a_value_set_later_is_refused(tmp_path):
    compose = yaml.safe_load(yaml.safe_dump(_COMPOSE))
    compose["services"]["app"]["image"] = "registry.invalid/example/app:${APP_TENANT:?}"
    bundle = _bundle(tmp_path, compose)
    done = _list(tmp_path, bundle)
    assert done.returncode == 2
    assert "depend on a value the install or the start sets" in done.stderr


def test_an_empty_required_value_nothing_fills_still_fails_the_listing(tmp_path):
    """A required variable that stays empty would stop `up` too; it is not papered over."""
    bundle = _bundle(tmp_path, example=_EXAMPLE.replace("APP_LEVEL=info", "APP_LEVEL="))
    done = _list(tmp_path, bundle)
    assert done.returncode == 2
    assert "Could not list the images of add-on mod" in done.stderr
    assert common.parse_env_file(bundle / ".env.example")["APP_LEVEL"] == ""


# ── a service that names the checkout's .env as its env file ─────────────────
#
# Fidonis/papaia-addons#137: `env_file: [.env]` (short form, required) beside the compose
# file. `start` copies the bundle .env there before `up`; a fresh checkout has none, and
# `config --images` refused the missing file. The long form with `required: false` needs
# a newer Compose than the core's minimum, so the listing stands in an empty .env while it
# runs and removes it again.


def _with_env_file() -> dict:
    compose = yaml.safe_load(yaml.safe_dump(_COMPOSE))
    compose["services"]["app"]["env_file"] = [".env"]
    return compose


def test_a_fresh_checkout_whose_service_reads_its_env_lists_the_images(tmp_path):
    bundle = _bundle(tmp_path, _with_env_file())
    done = _list(tmp_path, bundle)
    assert done.returncode == 0, done.stderr
    assert done.stdout.split() == sorted([IMAGE, DB_IMAGE])
    assert not (bundle / ".env").exists() and not (bundle / ".env").is_symlink()


def test_an_existing_env_of_the_checkout_is_left_untouched(tmp_path):
    bundle = _bundle(tmp_path, _with_env_file())
    env = bundle / ".env"
    env.write_text("APP_LEVEL=debug\n", encoding="utf-8")
    os.utime(env, (1_000_000_000, 1_000_000_000))
    before = env.stat()
    done = _list(tmp_path, bundle)
    assert done.returncode == 0, done.stderr
    after = env.stat()
    assert env.read_text(encoding="utf-8") == "APP_LEVEL=debug\n"
    assert (after.st_ino, after.st_mtime_ns, after.st_mode) == (
        before.st_ino, before.st_mtime_ns, before.st_mode
    )


def test_a_failed_listing_removes_the_env_it_stood_in(tmp_path):
    bundle = _bundle(tmp_path, _with_env_file(),
                     example=_EXAMPLE.replace("APP_LEVEL=info", "APP_LEVEL="))  # fmt: skip
    done = _list(tmp_path, bundle)
    assert done.returncode == 2
    assert "Could not list the images of add-on mod" in done.stderr
    assert not (bundle / ".env").exists()


def test_a_listing_stopped_by_a_signal_removes_the_env_it_stood_in(tmp_path):
    """TERM while compose runs: the listing stops and its stand-in is gone."""
    bundle = _bundle(tmp_path, _with_env_file())
    prelude = (
        'docker() { case " $* " in *" config "*) '
        '[ -f "@BUNDLE@/.env" ] && echo stood-in >&2; kill -TERM "$BASHPID"; return 0 ;; '
        '*) command docker "$@" ;; esac; }'
    ).replace("@BUNDLE@", bundle.as_posix())
    done = _list(tmp_path, bundle, prelude)
    assert done.returncode == 143, done.stderr
    assert "stood-in" in done.stderr
    assert not (bundle / ".env").exists()


# ── the start: a key the core fills after `up` ──────────────────────────────

_STARTED = (
    "APP_IMAGE=\nAPP_DB_PASSWORD=0123abcd\nAPP_TENANT=acme\nAPP_CLIENT_SECRET=s3cr3t\n"
    "PAPAIA_MODEL_KEY=\nAPP_OPTIONAL=\nAPP_LEVEL=info\nAPP_CONFIG_DIR=/srv/papaia/config\n"
)


def _installed(tmp_path: Path, bundle_env: str = _STARTED) -> tuple[Path, Path]:
    """A bundle and the configuration of an add-on installed but never started: its module
    key is made by `start` once LiteLLM runs, so the bundle .env holds it empty."""
    bundle = _bundle(tmp_path)
    config = tmp_path / "config"
    (config / "addons" / "mod").mkdir(parents=True)
    (config / "addons" / "mod" / ".env").write_text(bundle_env, encoding="utf-8")
    (config / ".env").write_text(CORE_ENV, encoding="utf-8")
    return bundle, config


def test_the_start_listing_gives_only_an_empty_module_key_the_stand_in(tmp_path):
    bundle, config = _installed(tmp_path)
    env = _env(addons.start_listing_env(bundle, config, "mod", "S"))
    assert env == {**_env(_STARTED), "PAPAIA_MODEL_KEY": "S"}
    # Once the key exists, it is the value listed.
    (config / "addons" / "mod" / ".env").write_text(
        _STARTED.replace("PAPAIA_MODEL_KEY=\n", "PAPAIA_MODEL_KEY=sk-made\n"), encoding="utf-8"
    )
    assert _env(addons.start_listing_env(bundle, config, "mod", "S"))["PAPAIA_MODEL_KEY"] == (
        "sk-made"
    )


def test_up_reads_the_pending_stand_in_until_the_key_exists(tmp_path):
    """A cold `start` brings the add-ons up before LiteLLM runs; a compose file that
    requires the key (`${PAPAIA_MODEL_KEY:?}`, papaia-assist) must still come up. The copy
    `up` reads gets the stand-in, the bundle keeps the empty value, and the next
    materialization after `start` made the key copies the key."""
    bundle, config = _installed(tmp_path)
    addons.materialize_addon_env(config, bundle, "mod")
    copy = bundle / ".env"
    assert _env(copy.read_text())["PAPAIA_MODEL_KEY"] == addons.PENDING_STAND_IN
    assert (copy.stat().st_mode & 0o777) == 0o600
    assert common.parse_env_file(config / "addons" / "mod" / ".env")["PAPAIA_MODEL_KEY"] == ""

    (config / "addons" / "mod" / ".env").write_text(
        _STARTED.replace("PAPAIA_MODEL_KEY=\n", "PAPAIA_MODEL_KEY=sk-made\n"), encoding="utf-8"
    )
    addons.materialize_addon_env(config, bundle, "mod")
    assert copy.read_text() == (config / "addons" / "mod" / ".env").read_text()


_START_SCRIPT = _SCRIPT.replace("_addon_install_image_list mod", "_addon_image_list mod")


def _list_at_start(tmp_path: Path, bundle: Path) -> subprocess.CompletedProcess:
    if BASH is None:
        pytest.skip("bash is not available")
    if not _compose_available():
        if REQUIRE_COMPOSE:
            pytest.fail("PAPAIA_REQUIRE_GOLDEN_COMPOSE is set but Docker Compose is missing")
        pytest.skip("docker compose is not available")
    script = (
        _START_SCRIPT.replace("@CONFIG@", (tmp_path / "config").as_posix())
        .replace("@REPO@", REPO.as_posix())
        .replace("@PYTHON@", sys.executable)
        .replace("@ADDON@", ADDON_SH.as_posix())
        .replace("@BUNDLE@", bundle.as_posix())
        .replace("@PRELUDE@", "")
    )
    return subprocess.run([BASH, "-c", script], capture_output=True, text=True, timeout=60,
                          check=False)


def test_a_cold_start_lists_the_images_before_the_module_key_exists(tmp_path):
    bundle, _ = _installed(tmp_path)
    done = _list_at_start(tmp_path, bundle)
    assert done.returncode == 0, done.stderr
    assert done.stdout.split() == sorted([IMAGE, DB_IMAGE])


def test_an_image_that_depends_on_the_module_key_is_refused_at_start(tmp_path):
    compose = yaml.safe_load(yaml.safe_dump(_COMPOSE))
    compose["services"]["app"]["image"] = "registry.invalid/example/app:${PAPAIA_MODEL_KEY:?}"
    bundle = tmp_path / "mod" / "deploy" / "papaia-addon"
    _installed(tmp_path)
    (bundle / "docker-compose.yml").write_text(yaml.safe_dump(compose), encoding="utf-8")
    done = _list_at_start(tmp_path, bundle)
    assert done.returncode == 2
    assert "depend on a value" in done.stderr and "Nothing was started." in done.stderr
