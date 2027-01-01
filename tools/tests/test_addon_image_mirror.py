"""`PAPAIA_IMAGE_MIRROR` applies to the add-ons too.

The core's images come through the mirror by a generated override of its Compose project
(gen_override.generate_image_mirror_override). An add-on runs in a project of its own, and
its images were pulled from the original registry, while the image check verified them at
the mirror (images.mirrored): with a mirror that holds images the original registry does
not serve (an air-gapped host, a local test registry), the add-on did not start.

Every compose call for an add-on now ends with an override written for exactly the compose
file it uses (gen_override.addon_image_mirror_override): the add-on's images behind the
mirror's prefix, resolved by Compose with the add-on's own env files. On a single host
lib/sh/addon.sh writes it, on a node lib/node_shell.py.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from lib import gen_override, images, node_shell

REPO = Path(__file__).resolve().parents[2]
ADDON_SH = REPO / "tools" / "lib" / "sh" / "addon.sh"
BASH = shutil.which("bash")
REQUIRE_COMPOSE = os.environ.get("PAPAIA_REQUIRE_GOLDEN_COMPOSE") == "1"

MIRROR = "127.0.0.1:5000/unpublished/"
IMAGE = "ghcr.io/example/app:1.2.3@sha256:" + "a" * 64
OTHER = "ghcr.io/example/app:1.2.4@sha256:" + "c" * 64
DB_IMAGE = "docker.io/library/postgres:16@sha256:" + "b" * 64

# A module's compose file: the image through a variable with a pinned default, a link
# sidecar that takes it from an anchor (as papaia-studio writes them) and a third-party
# image.
_COMPOSE = f"""x-worker: &worker
  image: ${{APP_IMAGE:-{IMAGE}}}
  restart: unless-stopped
services:
  app:
    image: ${{APP_IMAGE:-{IMAGE}}}
  worker:
    <<: *worker
  db:
    image: {DB_IMAGE}
"""


def _addon(tmp_path: Path) -> Path:
    path = tmp_path / "mod"
    path.mkdir(parents=True, exist_ok=True)
    (path / "docker-compose.yml").write_text(_COMPOSE, encoding="utf-8")
    return path


# ── the override ─────────────────────────────────────────────────────────────


def test_every_pulled_image_of_the_compose_file_gets_the_mirror_prefix(tmp_path):
    path = _addon(tmp_path)
    override = gen_override.addon_image_mirror_override(path / "docker-compose.yml", [], MIRROR)
    assert override == {
        "services": {
            # Copied as written: Compose resolves the variable with the add-on's env files.
            "app": {"image": MIRROR + "${APP_IMAGE:-" + IMAGE + "}"},
            "db": {"image": MIRROR + DB_IMAGE},
            "worker": {"image": MIRROR + "${APP_IMAGE:-" + IMAGE + "}"},
        }
    }


def test_a_service_built_here_keeps_its_name(tmp_path):
    """Nothing to pull: the build's tag is not renamed."""
    path = tmp_path / "mod"
    path.mkdir()
    (path / "docker-compose.yml").write_text(
        yaml.safe_dump({"services": {
            "local": {"build": {"context": "."}, "image": "example/local:dev"},
            "db": {"image": DB_IMAGE},
        }}),
        encoding="utf-8",
    )  # fmt: skip
    override = gen_override.addon_image_mirror_override(path / "docker-compose.yml", [], MIRROR)
    assert override == {"services": {"db": {"image": MIRROR + DB_IMAGE}}}


def test_without_a_mirror_there_is_no_override(tmp_path):
    path = _addon(tmp_path)
    out = tmp_path / "out.yml"
    assert gen_override.addon_image_mirror_override(path / "docker-compose.yml", [], "") is None
    assert not gen_override.write_addon_image_mirror_override(
        path / "docker-compose.yml", [], "", out
    )
    assert not out.exists()


def test_an_override_file_sets_the_image_and_adds_no_service(tmp_path):
    """The image an override of the add-on sets is the one mirrored, as Compose would merge
    it; a service only an override defines is not added (it would be a new one)."""
    path = _addon(tmp_path)
    operator = tmp_path / "docker-compose.mod-pin.override.yml"
    operator.write_text(
        yaml.safe_dump({"services": {"db": {"image": OTHER}, "extra": {"image": OTHER}}}),
        encoding="utf-8",
    )
    override = gen_override.addon_image_mirror_override(
        path / "docker-compose.yml", [operator], MIRROR
    )
    assert override is not None
    assert override["services"]["db"] == {"image": MIRROR + OTHER}
    assert "extra" not in override["services"]


def test_an_image_already_behind_the_mirror_keeps_its_name(tmp_path):
    path = tmp_path / "mod"
    path.mkdir()
    (path / "docker-compose.yml").write_text(
        yaml.safe_dump({"services": {"db": {"image": MIRROR + DB_IMAGE}}}), encoding="utf-8"
    )
    override = gen_override.addon_image_mirror_override(path / "docker-compose.yml", [], MIRROR)
    assert override == {"services": {"db": {"image": MIRROR + DB_IMAGE}}}


def test_an_invalid_mirror_is_refused(tmp_path):
    path = _addon(tmp_path)
    with pytest.raises(images.ImageError):
        gen_override.addon_image_mirror_override(
            path / "docker-compose.yml", [], "registry.example.com/no-slash"
        )


# ── py_cli addon-image-mirror ────────────────────────────────────────────────


def _cli(config: Path, path: Path, out: Path) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-m", "lib.cli", "--repo-root", str(REPO), "--config-dir",
         str(config), "addon-image-mirror", "--name=mod", f"--path={path}", f"--out={out}"],
        cwd=REPO / "tools", capture_output=True, text=True, check=False,
    )  # fmt: skip


def test_the_command_takes_the_mirror_of_the_root_env(tmp_path):
    path = _addon(tmp_path)
    config = tmp_path / "config"
    config.mkdir()
    out = tmp_path / "mirror.yml"
    out.write_text("", encoding="utf-8")

    (config / ".env").write_text("PAPAIA_IMAGE_MIRROR=\n", encoding="utf-8")
    done = _cli(config, path, out)
    assert done.returncode == 0, done.stderr
    assert out.read_text(encoding="utf-8") == ""  # no mirror: no override
    assert done.stdout == ""

    (config / ".env").write_text(f"PAPAIA_IMAGE_MIRROR={MIRROR}\n", encoding="utf-8")
    done = _cli(config, path, out)
    assert done.returncode == 0, done.stderr
    written = yaml.safe_load(out.read_text(encoding="utf-8"))
    assert written["services"]["db"] == {"image": MIRROR + DB_IMAGE}

    (config / ".env").write_text("PAPAIA_IMAGE_MIRROR=bad mirror\n", encoding="utf-8")
    done = _cli(config, path, out)
    assert done.returncode == 2
    assert "ERROR:" in done.stderr


# ── the compose call of lib/sh/addon.sh ──────────────────────────────────────

_ARGV_SCRIPT = """
set -euo pipefail
CONFIG_DIR="@CONFIG@"
REPO_ROOT="@REPO@"
error() { echo "ERROR: $*" >&2; }
warn() { :; }
info() { :; }
py_cli() {
    case "$1" in
        addon-project) echo mod ;;
        addon-override-files) echo "@OVERRIDE@" ;;
        addon-image-mirror)
            local a
            for a in "$@"; do
                case "$a" in --out=*) [ -z "@MIRRORED@" ] || echo "@MIRRORED@" > "${a#*=}" ;; esac
            done
            ;;
    esac
    return 0
}
docker() {
    local a prev=""
    for a in "$@"; do
        if [ "$prev" = -f ]; then
            echo "file $a"
            if [ -s "$a" ]; then sed 's/^/  /' "$a"; fi
        fi
        prev="$a"
    done
}
source "@ADDON@"
_addon_compose_with_env config mod "@BUNDLE@" "@BUNDLE@/.env" --images
"""


def _argv(tmp_path: Path, mirrored: str) -> tuple[subprocess.CompletedProcess, Path]:
    if BASH is None:
        pytest.skip("bash is not available")
    bundle = _addon(tmp_path)
    config = tmp_path / "config"
    (config / "overrides" / "addons").mkdir(parents=True)
    override = config / "overrides" / "addons" / "docker-compose.mod-ssl-cert.override.yml"
    override.write_text("services: {}\n", encoding="utf-8")
    script = (
        _ARGV_SCRIPT.replace("@CONFIG@", config.as_posix())
        .replace("@REPO@", tmp_path.as_posix())
        .replace("@OVERRIDE@", override.as_posix())
        .replace("@MIRRORED@", mirrored)
        .replace("@ADDON@", ADDON_SH.as_posix())
        .replace("@BUNDLE@", bundle.as_posix())
    )
    done = subprocess.run([BASH, "-c", script], capture_output=True, text=True, timeout=30,
                          check=False)  # fmt: skip
    return done, override


def test_the_mirror_override_is_the_last_compose_file_and_is_removed_after(tmp_path):
    done, override = _argv(tmp_path, "services: {app: {image: mirrored}}")
    assert done.returncode == 0, done.stderr
    files = [line.removeprefix("file ") for line in done.stdout.splitlines()
             if line.startswith("file ")]  # fmt: skip
    assert files[:2] == [(tmp_path / "mod" / "docker-compose.yml").as_posix(),
                         override.as_posix()]  # fmt: skip
    assert len(files) == 3
    assert "  services: {app: {image: mirrored}}" in done.stdout
    assert not Path(files[2]).exists()


def test_without_a_mirror_no_further_compose_file_is_passed(tmp_path):
    done, override = _argv(tmp_path, "")
    assert done.returncode == 0, done.stderr
    files = [line.removeprefix("file ") for line in done.stdout.splitlines()
             if line.startswith("file ")]  # fmt: skip
    assert files == [(tmp_path / "mod" / "docker-compose.yml").as_posix(), override.as_posix()]


# ── the images the check lists and `up` pulls, with docker compose ───────────


def _compose_available() -> bool:
    if shutil.which("docker") is None:
        return False
    done = subprocess.run(["docker", "compose", "version"], capture_output=True, check=False)
    return done.returncode == 0


_LIST_SCRIPT = """
set -euo pipefail
CONFIG_DIR="@CONFIG@"
REPO_ROOT="@REPO@"
error() { echo "ERROR: $*" >&2; }
warn() { :; }
info() { :; }
py_cli() {
    case "$1" in
        addon-project) echo mod; return 0 ;;
        addon-core-env) return 0 ;;
    esac
    PYTHONPATH="@TOOLS@" "@PYTHON@" -m lib.cli --repo-root "@CHECKOUT@" \\
        --config-dir "@CONFIG@" "$@"
}
source "@ADDON@"
_addon_compose_with_env config mod "@BUNDLE@" "@ENV@" --images | LC_ALL=C sort -u
"""


def _listed(tmp_path: Path, root_env: str, addon_env: str) -> list[str]:
    if BASH is None:
        pytest.skip("bash is not available")
    if not _compose_available():
        if REQUIRE_COMPOSE:
            pytest.fail("PAPAIA_REQUIRE_GOLDEN_COMPOSE is set but Docker Compose is missing")
        pytest.skip("docker compose is not available")
    bundle = _addon(tmp_path)
    config = tmp_path / "config"
    config.mkdir()
    (config / ".env").write_text(root_env, encoding="utf-8")
    env = tmp_path / "addon.env"
    env.write_text(addon_env, encoding="utf-8")
    script = (
        _LIST_SCRIPT.replace("@CONFIG@", config.as_posix())
        .replace("@REPO@", tmp_path.as_posix())
        .replace("@TOOLS@", (REPO / "tools").as_posix())
        .replace("@CHECKOUT@", REPO.as_posix())
        .replace("@PYTHON@", sys.executable)
        .replace("@ADDON@", ADDON_SH.as_posix())
        .replace("@BUNDLE@", bundle.as_posix())
        .replace("@ENV@", env.as_posix())
    )
    done = subprocess.run([BASH, "-c", script], capture_output=True, text=True, timeout=60,
                          check=False)  # fmt: skip
    assert done.returncode == 0, done.stderr
    return done.stdout.split()


def test_with_a_mirror_compose_pulls_every_add_on_image_from_it(tmp_path):
    listed = _listed(tmp_path, f"PAPAIA_IMAGE_MIRROR={MIRROR}\n", "APP_IMAGE=\n")
    assert listed == sorted([MIRROR + DB_IMAGE, MIRROR + IMAGE])
    # The image check looks them up exactly there, without a second prefix.
    assert images.mirrored(listed, MIRROR) == listed


def test_the_image_the_add_on_env_names_comes_through_the_mirror(tmp_path):
    listed = _listed(tmp_path, f"PAPAIA_IMAGE_MIRROR={MIRROR}\n", f"APP_IMAGE={OTHER}\n")
    assert listed == sorted([MIRROR + DB_IMAGE, MIRROR + OTHER])


def test_without_a_mirror_the_original_names_stay(tmp_path):
    listed = _listed(tmp_path, "PAPAIA_IMAGE_MIRROR=\n", "APP_IMAGE=\n")
    assert listed == sorted([DB_IMAGE, IMAGE])


# ── a node of a distributed installation ─────────────────────────────────────


def test_a_node_passes_the_mirror_override_after_the_add_on_overrides(tmp_path):
    ctx = SimpleNamespace(bundle=tmp_path / "bundle", checkout=tmp_path / "checkout")
    folder = ctx.bundle / "overrides" / "addons"
    folder.mkdir(parents=True)
    (folder / "docker-compose.mod-join.override.yml").write_text("services: {}\n", "utf-8")
    path = _addon(tmp_path)
    mirror = tmp_path / "image-mirror.override.yml"
    argv = node_shell.addon_compose_argv(ctx, "mod", path, "up", mirror_override=mirror)
    files = [argv[i + 1] for i, a in enumerate(argv) if a == "-f"]
    assert files == [
        str(path / "docker-compose.yml"),
        str(folder / "docker-compose.mod-join.override.yml"),
        str(mirror),
    ]


def test_a_node_writes_the_mirror_override_from_its_root_env(tmp_path, monkeypatch):
    checkout = tmp_path / "checkout"
    (checkout / "src").mkdir(parents=True)
    (checkout / "src" / ".env").write_text(f"PAPAIA_IMAGE_MIRROR={MIRROR}\n", encoding="utf-8")
    path = _addon(tmp_path)
    seen: dict[str, str] = {}

    def run(argv, **kwargs):
        files = [argv[i + 1] for i, a in enumerate(argv) if a == "-f"]
        seen["mirror"] = Path(files[-1]).read_text(encoding="utf-8")
        seen["project"] = kwargs["env"]["COMPOSE_PROJECT_NAME"]
        return 0

    ctx = SimpleNamespace(
        bundle=tmp_path / "bundle", checkout=checkout, run=run, manifest={}, remote=True)
    monkeypatch.setattr(node_shell, "_addon", lambda ctx, target: ("mod", path))
    monkeypatch.setattr(node_shell, "materialize", lambda ctx: None)
    monkeypatch.setattr(node_shell, "node_addon_projects", lambda ctx: {"mod": "mod"})
    assert node_shell._addon_compose(ctx, "addon:mod", "up", "-d") == 0  # type: ignore[arg-type]
    written = yaml.safe_load(seen["mirror"])
    assert written["services"]["db"] == {"image": MIRROR + DB_IMAGE}
    # The add-on's project also as COMPOSE_PROJECT_NAME: when its files do not load,
    # Compose falls back to that variable, not to -p (test_addon_compose_unloadable.py).
    assert seen["project"] == "mod"
