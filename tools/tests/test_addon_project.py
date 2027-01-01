"""The Compose project of an add-on (lib/deployment.py, `addon_project`).

An earlier core ran every add-on under the name of its directory. The four suite modules
all ship their bundle as `deploy/papaia-addon`, so they shared one project
(`papaia-addon`, volumes `papaia-addon_<key>`): `up` of one counted the others' containers
as orphans, `addon upgrade` and `addon rollback` of one (`up --remove-orphans`) removed
them, and the backup of one add-on took every volume labelled with the project.

`addon install` now records the project in the deployment entry: the add-on's own name.
An entry without it was installed by an earlier core and keeps the directory name, under
which its containers and volumes exist; a re-install records that name, so it stays put
wherever the add-on is registered later. An add-on whose project another registered
add-on already has, or the core's, is refused before anything is written.
"""

from __future__ import annotations

import argparse
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

from lib import addon_upgrade, cli_addon, deployment

TOOLS = Path(__file__).resolve().parents[1]
ADDON_SH = TOOLS / "lib" / "sh" / "addon.sh"
BASH = shutil.which("bash")


def _setup(repo_root: Path, config_dir: Path) -> None:
    from lib import envtree

    envtree.init(config_dir, repo_root, env_name="papaia")


def _bundle(root: Path, repo: str, name: str) -> Path:
    """A module bundle the way the suite modules ship it: `<repo>/deploy/papaia-addon`."""
    path = root / repo / "deploy" / "papaia-addon"
    path.mkdir(parents=True)
    manifest = {"name": name, "version": "0.1.0", "papaia_compat": ">=0.8.0"}
    (path / "papaia-app.yaml").write_text(yaml.safe_dump(manifest), encoding="utf-8")
    (path / "docker-compose.yml").write_text(
        yaml.safe_dump({"services": {f"{name}-app": {"image": "x"}}, "volumes": {"data": {}}}),
        encoding="utf-8",
    )
    return path


def _install(config_dir: Path, repo_root: Path, name: str, path: Path) -> int:
    return cli_addon.cmd_addon_install(argparse.Namespace(
        config_dir=str(config_dir), repo_root=str(repo_root), name=name, path=str(path),
        version=None, force=False,
    ))


def _entries(config_dir: Path) -> dict[str, dict]:
    return {e["name"]: e for e in deployment.load(config_dir)["addons"]}


def _project(config_dir: Path, repo_root: Path, name: str, capsys) -> str:
    capsys.readouterr()
    args = argparse.Namespace(config_dir=str(config_dir), repo_root=str(repo_root), name=name)
    assert cli_addon.cmd_addon_project(args) == 0
    return capsys.readouterr().out.strip()


def test_each_module_bundle_gets_a_project_of_its_own(repo_root, config_dir, tmp_path, capsys):
    _setup(repo_root, config_dir)
    flow = _bundle(tmp_path, "papaia-flow", "papaia-flow")
    data = _bundle(tmp_path, "papaia-data", "papaia-data")
    assert _install(config_dir, repo_root, "papaia-flow", flow) == 0
    assert _install(config_dir, repo_root, "papaia-data", data) == 0

    entries = _entries(config_dir)
    assert entries["papaia-flow"]["project"] == "papaia-flow"
    assert entries["papaia-data"]["project"] == "papaia-data"
    assert _project(config_dir, repo_root, "papaia-flow", capsys) == "papaia-flow"
    assert _project(config_dir, repo_root, "papaia-data", capsys) == "papaia-data"
    # Not registered yet: the project `addon install` will record.
    assert _project(config_dir, repo_root, "papaia-studio", capsys) == "papaia-studio"


def _legacy(config_dir: Path, entries: list[dict]) -> None:
    """Deployment entries as an earlier core wrote them: no `project`."""
    deployed = deployment.load(config_dir)
    deployed["addons"] = entries
    deployment.save(config_dir, deployed)


def test_an_addon_of_an_earlier_core_keeps_the_project_of_its_directory(
    repo_root, config_dir, tmp_path, capsys
):
    """Its containers and volumes (`papaia-addon_<key>`) exist under the directory name:
    the project stays, and a re-install records it, also from another directory."""
    _setup(repo_root, config_dir)
    old = _bundle(tmp_path / "v1", "papaia-studio", "papaia-studio")
    _legacy(config_dir, [{"name": "papaia-studio", "path": str(old), "active": True}])
    assert _project(config_dir, repo_root, "papaia-studio", capsys) == "papaia-addon"

    new = _bundle(tmp_path / "v2", "papaia-studio", "papaia-studio")
    new_parent = new.parent / "bundle"
    new.rename(new_parent)  # another directory name
    assert _install(config_dir, repo_root, "papaia-studio", new_parent) == 0
    entry = _entries(config_dir)["papaia-studio"]
    assert entry["path"] == str(new_parent.resolve())
    assert entry["project"] == "papaia-addon"
    assert _project(config_dir, repo_root, "papaia-studio", capsys) == "papaia-addon"


def test_two_addons_that_shared_a_project_are_not_installed_again_into_it(
    repo_root, config_dir, tmp_path, capsys
):
    _setup(repo_root, config_dir)
    studio = _bundle(tmp_path, "papaia-studio", "papaia-studio")
    flow = _bundle(tmp_path, "papaia-flow", "papaia-flow")
    _legacy(config_dir, [
        {"name": "papaia-studio", "path": str(studio), "active": True},
        {"name": "papaia-flow", "path": str(flow), "active": True},
    ])
    before = (config_dir / "deployment.yaml").read_text()
    capsys.readouterr()

    assert _install(config_dir, repo_root, "papaia-studio", studio) == 2
    err = capsys.readouterr().err
    assert "share the Compose project 'papaia-addon' with add-on 'papaia-flow'" in err
    assert (config_dir / "deployment.yaml").read_text() == before
    assert not (config_dir / "addons" / "papaia-studio").exists()


def test_an_addon_named_like_the_core_project_is_refused(repo_root, config_dir, tmp_path, capsys):
    _setup(repo_root, config_dir)
    # `papaia` itself is refused before, as a name of the platform (lib/provenance.py).
    env = config_dir / ".env"
    env.write_text(
        env.read_text(encoding="utf-8") + "\nCOMPOSE_PROJECT_NAME=acme\n", encoding="utf-8"
    )
    # Installed before under its name alone, uninstalled with its data kept; a new add-on
    # gets a project of its own here (test_addon_owner.py).
    kept = config_dir / "addons" / "acme"
    kept.mkdir(parents=True)
    (kept / ".env").write_text("", encoding="utf-8")
    path = _bundle(tmp_path, "acme", "acme")
    capsys.readouterr()
    assert _install(config_dir, repo_root, "acme", path) == 2
    assert "Compose project 'acme' is the core's" in capsys.readouterr().err


def test_an_upgrade_may_change_the_directory_once_the_project_is_recorded(tmp_path):
    old, new = tmp_path / "v1" / "papaia-addon", tmp_path / "v2" / "bundle"
    legacy = {"name": "papaia-flow", "path": str(old)}
    with pytest.raises(addon_upgrade.UpgradeError, match="names the project after"):
        addon_upgrade._check_same_directory_name("papaia-flow", old, new, legacy)
    recorded = {**legacy, "project": "papaia-flow"}
    addon_upgrade._check_same_directory_name("papaia-flow", old, new, recorded)


@pytest.mark.parametrize(
    ("entry", "project"),
    [
        ({"path": "/srv/a/deploy/papaia-addon", "project": "papaia-flow"}, "papaia-flow"),
        ({"path": "/srv/a/deploy/papaia-addon"}, "papaia-addon"),
        ({"path": "/srv/a/deploy/papaia-addon", "project": "Not A Name"}, "papaia-addon"),
    ],
    ids=["recorded", "earlier-core", "unusable-recorded"],
)
def test_addon_project(entry, project):
    assert deployment.addon_project(entry, Path("/")) == project


# ── the shell: `docker compose -p` takes the recorded project ────────────────

_HARNESS = """
set -euo pipefail
CONFIG_DIR="@CONFIG@"
REPO_ROOT="@REPO@"
info() { :; }
warn() { echo "WARN: $*" >&2; }
error() { echo "ERROR: $*" >&2; }
py_cli() { [ "$1" = addon-project ] && echo "@PROJECT@"; return 0; }
docker() { echo "docker $*" >> "@LOG@"; }
_topology_mode() { echo single; }
source "@ADDON@"
_addon_compose "$@"
"""


@pytest.mark.skipif(BASH is None, reason="bash is not available")
@pytest.mark.parametrize("compose", [True, False], ids=["with-file", "file-gone"])
def test_the_shell_runs_compose_under_the_project_of_the_entry(tmp_path, compose):
    path = tmp_path / "papaia-data" / "deploy" / "papaia-addon"
    path.mkdir(parents=True)
    if compose:
        (path / "docker-compose.yml").write_text("services: {}\n", encoding="utf-8")
    log = tmp_path / "docker.log"
    script = (
        _HARNESS.replace("@CONFIG@", (tmp_path / "config").as_posix())
        .replace("@REPO@", tmp_path.as_posix())
        .replace("@PROJECT@", "papaia-data")
        .replace("@LOG@", log.as_posix())
        .replace("@ADDON@", ADDON_SH.as_posix())
    )
    done = subprocess.run(
        [BASH, "-c", script, "harness", "down", "papaia-data", path.as_posix()],
        capture_output=True, text=True, timeout=30, check=False,
    )
    assert done.returncode == 0, done.stderr
    calls = log.read_text().splitlines()
    # With the file, a check that it loads comes first (test_addon_compose_unloadable.py).
    assert len(calls) == (2 if compose else 1)
    for call in calls:
        assert call.startswith("docker compose -p papaia-data ")
        assert "papaia-addon " not in call.replace(path.as_posix(), "")
