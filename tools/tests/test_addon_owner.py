"""Two installations on one host and the Compose project of an add-on (Fidonis/papaia#1132).

Up to core 1.16.1 `addon install` recorded the add-on's name as its project in every
environment, so the add-on of a second installation shared containers and volumes with the
one of the first: `addon start` there stopped the first one's containers. A new add-on of a
named environment gets a project that carries the environment; an entry that exists keeps its
project, because its volumes carry it; and a command that would act on containers another
configuration started is refused before it changes anything (lib/addon_owner.py).

Hermetic: `docker` is a function, here and in the shell.
"""

from __future__ import annotations

import argparse
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

from lib import addon_owner, cli_addon, deployment, envtree, purge_volumes, status

TOOLS = Path(__file__).resolve().parents[1]
SH = TOOLS / "lib" / "sh"
BASH = shutil.which("bash")
NAME = "wiki"


@pytest.fixture
def addon(tmp_path) -> Path:
    path = tmp_path / "addons-src" / NAME
    path.mkdir(parents=True)
    manifest = {"name": NAME, "version": "0.1.0", "papaia_compat": ">=0.8.0"}
    (path / "papaia-app.yaml").write_text(yaml.safe_dump(manifest), encoding="utf-8")
    (path / "docker-compose.yml").write_text(
        yaml.safe_dump({"services": {"app": {"image": "x"}}, "volumes": {"data": {}}}),
        encoding="utf-8",
    )
    (path / ".env.example").write_text("WIKI_PORT=1\n", encoding="utf-8")
    return path


def _env(config_dir: Path, project: str) -> None:
    env = config_dir / ".env"
    env.write_text(
        env.read_text(encoding="utf-8")
        + f"\nCOMPOSE_PROJECT_NAME={project}\nPAPAIA_PROJECT={project}\n",
        encoding="utf-8",
    )


@pytest.fixture
def setup(repo_root, config_dir):
    def make(project: str) -> tuple[Path, Path]:
        envtree.init(config_dir, repo_root, env_name="papaia")
        _env(config_dir, project)
        return repo_root, config_dir

    return make


def _install(repo_root: Path, config_dir: Path, path: Path) -> str:
    assert cli_addon.cmd_addon_install(argparse.Namespace(
        config_dir=str(config_dir), repo_root=str(repo_root), name=NAME, path=str(path),
        version=None, force=False,
    )) == 0
    return _entry(config_dir)["project"]


def _entry(config_dir: Path) -> dict:
    return next(e for e in deployment.load(config_dir)["addons"] if e["name"] == NAME)


def _forget_entry(config_dir: Path) -> None:
    deployed = deployment.load(config_dir)
    deployed["addons"] = []
    deployment.save(config_dir, deployed)


# ── the project a new add-on gets ────────────────────────────────────────────


def test_the_default_environment_keeps_the_name_and_a_named_one_carries_its_own(
    setup, addon
):
    repo_root, config_dir = setup("papaia")
    assert _install(repo_root, config_dir, addon) == NAME
    assert not (config_dir / "addons" / NAME / "compose-project").exists()

    _forget_entry(config_dir)
    shutil.rmtree(config_dir / "addons" / NAME)
    _env(config_dir, "papaia-b")
    assert _install(repo_root, config_dir, addon) == f"papaia-b-{NAME}"


def test_an_entry_that_exists_keeps_its_project_in_a_named_environment(setup, addon):
    """Its volumes are `wiki_data`: under another project it would start with empty ones."""
    repo_root, config_dir = setup("papaia-b")
    for entry in (
        {"name": NAME, "path": str(addon), "active": True, "project": NAME},
        {"name": NAME, "path": str(addon), "active": True},
    ):
        deployed = deployment.load(config_dir)
        deployed["addons"] = [entry]
        deployment.save(config_dir, deployed)
        assert _install(repo_root, config_dir, addon) == NAME


def test_an_add_on_installed_again_gets_the_project_of_its_kept_volumes(setup, addon):
    repo_root, config_dir = setup("papaia-b")
    # Uninstalled by an earlier core: the settings are there, no project is recorded.
    kept = config_dir / "addons" / NAME
    kept.mkdir(parents=True)
    (kept / ".env").write_text("WIKI_PORT=1\n", encoding="utf-8")
    assert _install(repo_root, config_dir, addon) == NAME

    # Installed by this core, uninstalled with its data kept.
    _forget_entry(config_dir)
    shutil.rmtree(kept)
    assert _install(repo_root, config_dir, addon) == f"papaia-b-{NAME}"
    _forget_entry(config_dir)
    assert _install(repo_root, config_dir, addon) == f"papaia-b-{NAME}"


def test_the_label_of_the_scoped_project_is_enough_to_delete_an_old_volume(setup, addon):
    repo_root, config_dir = setup("papaia-b")
    project = _install(repo_root, config_dir, addon)
    (repo_root / "src" / ".env").unlink(missing_ok=True)
    listing = f"{project}\t{project}_data\n{project}\t{project}_gone\n{NAME}\t{NAME}_data\n"
    plan = purge_volumes.plan(config_dir, repo_root, listing, addon=NAME)
    assert {(kind, name) for kind, name, _ in plan} == {
        ("DROP", f"{project}_data"), ("DROP", f"{project}_gone")
    }


# ── whose containers they are ────────────────────────────────────────────────


def _docker(containers: list[str], volumes: str = ""):
    calls = []

    def run(cmd):
        calls.append(list(cmd))
        out = "".join(containers) if cmd[1] == "ps" else volumes
        return status.CommandResult(0, out, "")

    run.calls = calls
    return run


def _row(name: str, config: Path | str, *, env: str = "", networks: str = "",
         project: str = NAME) -> str:  # fmt: skip
    files = f"/x/{NAME}/docker-compose.yml"
    if config:
        files += f",{config}/overrides/addons/docker-compose.{NAME}-logging.override.yml,/tmp/m"
    return "\t".join((name, project, files, env, networks)) + "\n"


def test_containers_of_another_configuration_are_refused(setup, tmp_path):
    _, config_dir = setup("papaia-b")
    other = tmp_path / "other-config"
    other.mkdir()
    run = _docker([_row("wiki-app-1", other), _row("wiki-db-1", config_dir)])
    problem = addon_owner.refusal(config_dir, NAME, NAME, run=run)
    assert problem is not None
    assert "wiki-app-1" in problem and str(other) in problem and "wiki-db-1" not in problem
    assert f"'project: papaia-b-{NAME}'" in problem
    # Stopped ones too: `up` would replace them.
    assert "--all" in run.calls[0]


def test_own_containers_and_unknown_ones_are_not_refused(setup, tmp_path):
    _, config_dir = setup("papaia-b")
    link = tmp_path / "link"
    link.symlink_to(config_dir)
    rows = [
        _row("a", config_dir),
        _row("b", link),
        _row("c", ""),
        _row("d", "", env="/gone/src/.env"),
        _row("e", tmp_path / "x", project="wiki-other"),  # the filter was not applied
    ]
    assert addon_owner.refusal(config_dir, NAME, NAME, run=_docker(rows)) is None

    def broken(cmd):
        return status.CommandResult(1, "", "no daemon")

    assert addon_owner.refusal(config_dir, NAME, NAME, install=True, run=broken) is None


def test_without_an_override_the_root_env_names_the_configuration(setup, tmp_path):
    _, config_dir = setup("papaia-b")
    env = tmp_path / "checkout" / "src" / ".env"
    env.parent.mkdir(parents=True)
    env.write_text("PAPAIA_CONFIG_DIR=/srv/a/config\n", encoding="utf-8")
    row = _row("wiki-app-1", "", env=f"{env},/x/{NAME}/.env")
    problem = addon_owner.refusal(config_dir, NAME, NAME, run=_docker([row]))
    assert problem is not None and "/srv/a/config" in problem
    env.write_text(f"PAPAIA_CONFIG_DIR={config_dir}\n", encoding="utf-8")
    assert addon_owner.refusal(config_dir, NAME, NAME, run=_docker([row])) is None


def test_a_moved_configuration_still_owns_its_containers(setup, tmp_path):
    _, config_dir = setup("papaia-b")
    old = tmp_path / "old-config"
    rows = [_row("wiki-db-1", old, networks="wiki_default"),
            _row("wiki-app-1", old, networks=f"wiki_default,papaia-b-{NAME}-net")]
    assert addon_owner.refusal(config_dir, NAME, NAME, run=_docker(rows)) is None
    # Not moved: that configuration exists, whatever network a container was put on.
    old.mkdir()
    assert addon_owner.refusal(config_dir, NAME, NAME, run=_docker(rows)) is not None
    old.rmdir()
    rows = [_row("wiki-app-1", old, networks=f"papaia-c-{NAME}-net")]
    assert addon_owner.refusal(config_dir, NAME, NAME, run=_docker(rows)) is not None


def test_a_first_install_does_not_take_volumes_that_are_there(setup, tmp_path):
    _, config_dir = setup("papaia")
    volumes = f"{NAME}\t{NAME}_data\n\t{NAME}_files\nother\tother_data\n"
    run = _docker([], volumes)
    problem = addon_owner.refusal(config_dir, NAME, NAME, install=True, run=run)
    assert problem is not None and f"{NAME}_data, {NAME}_files" in problem
    assert "other_data" not in problem
    # An add-on that is registered, and one whose settings were kept, own them.
    assert addon_owner.refusal(config_dir, NAME, NAME, run=run) is None
    (config_dir / "addons" / NAME).mkdir(parents=True)
    (config_dir / "addons" / NAME / ".env").write_text("A=1\n", encoding="utf-8")
    assert addon_owner.refusal(config_dir, NAME, NAME, install=True, run=run) is None


def test_the_command_ends_with_4_and_checks_only_when_asked(setup, addon, monkeypatch, capsys):
    repo_root, config_dir = setup("papaia")
    monkeypatch.setattr(addon_owner, "refusal", lambda *a, **k: "not yours")

    def ask(check):
        capsys.readouterr()
        code = cli_addon.cmd_addon_project(argparse.Namespace(
            config_dir=str(config_dir), repo_root=str(repo_root), name=NAME, check=check))
        return code, capsys.readouterr().out.strip()

    assert ask(None) == (0, NAME)
    assert ask("own") == (4, "")
    assert ask("install") == (4, "")
    _install(repo_root, config_dir, addon)
    assert ask("install") == (0, NAME)  # registered already: nothing new takes the project


# ── the commands ─────────────────────────────────────────────────────────────

_HARNESS = """
set -euo pipefail
CONFIG_DIR="@TMP@/config" DEFAULT_CONFIG_DIR="@TMP@/config" REPO_ROOT="@TMP@"
info() { :; }
success() { :; }
warn() { echo "WARN: $*" >&2; }
error() { echo "ERROR: $*" >&2; }
usage() { :; }
source "@SH@/lifecycle.sh"
source "@SH@/addon.sh"
_require_setup_done() { :; }
_require_no_pending_post_restore() { :; }
_complete_name_restore() { :; }
_topology_mode() { echo single; }
py_cli() {
    echo "py_cli $*" >> "@TMP@/calls"
    case "$*" in
        "addon-project --name=foreign --check="*) echo "ERROR: not yours" >&2; return 4 ;;
        addon-project*) echo "${2#--name=}" ;;
        addon-path*) echo "@TMP@/addon" ;;
        active-addons) printf 'foreign\\nmine\\n' ;;
    esac
}
docker() { echo "docker $*" >> "@TMP@/calls"; }
"""


def _shell(tmp_path: Path, command: str) -> tuple[subprocess.CompletedProcess[str], list[str]]:
    assert BASH is not None
    (tmp_path / "addon").mkdir(exist_ok=True)
    (tmp_path / "addon" / "docker-compose.yml").write_text("services: {}\n", encoding="utf-8")
    script = _HARNESS.replace("@TMP@", tmp_path.as_posix()).replace("@SH@", SH.as_posix())
    done = subprocess.run(
        [BASH, "-c", f"{script}\n{command}"], capture_output=True, text=True, timeout=30,
        check=False,
    )
    log = tmp_path / "calls"
    return done, log.read_text(encoding="utf-8").splitlines() if log.exists() else []


needs_bash = pytest.mark.skipif(BASH is None, reason="bash is not available")


@needs_bash
@pytest.mark.parametrize(
    "command",
    [
        "cmd_addon_start foreign",
        "cmd_addon_stop foreign",
        "cmd_addon_stop foreign --clean-up",
        "cmd_addon_uninstall foreign",
        "cmd_addon_uninstall foreign --purge-data",
        "cmd_addon_install foreign --path=/x",
        "cmd_addon_upgrade foreign --path=/x -y",
        "cmd_addon_upgrade foreign --path=/x --dry-run",
        "cmd_addon_rollback foreign -y",
        "cmd_addon_rollback foreign --restore-data -y",
        "_addon_compose up foreign @ADDON@ -d",
        "_addon_compose run foreign @ADDON@ --rm app",
        "_addon_compose ps foreign @ADDON@ -q",
    ],
)
def test_a_command_is_refused_before_it_changes_anything(tmp_path, command):
    done, calls = _shell(tmp_path, command.replace("@ADDON@", f"{tmp_path.as_posix()}/addon"))
    assert done.returncode != 0
    assert "not yours" in done.stderr
    assert not [c for c in calls if c.startswith("docker ")]
    changing = ("addon-upgrade", "addon-rollback", "addon-start", "addon-install",
                "addon-uninstall ", "addon-state", "pki-issue")
    assert not [c for c in calls if c.startswith(tuple(f"py_cli {v}" for v in changing))]


@needs_bash
def test_the_stop_of_the_stack_leaves_the_other_add_on_alone(tmp_path):
    done, calls = _shell(tmp_path, "_addon_compose_all down")
    assert done.returncode == 0, done.stderr
    assert "addon foreign" in done.stderr
    downs = [c for c in calls if c.startswith("docker ") and c.endswith(" down")]
    assert len(downs) == 1 and downs[0].startswith("docker compose -p mine ")


@needs_bash
def test_a_config_is_read_without_the_check(tmp_path):
    """The image check reads the compose files; it acts on no container."""
    done, calls = _shell(tmp_path, f"_addon_compose config foreign {tmp_path.as_posix()}/addon")
    assert done.returncode == 0, done.stderr
    assert any(c.startswith("docker compose -p foreign ") for c in calls)


# ── a copied or moved configuration directory ────────────────────────────────


def test_a_copy_of_the_configuration_is_the_same_installation(setup, tmp_path):
    """`cp -a` to another place and the old directory still there: the containers were started
    from the old one and are this installation's all the same."""
    _, config_dir = setup("papaia-b")
    old = tmp_path / "old-config"
    shutil.copytree(config_dir, old)
    run = _docker([_row("wiki-app-1", old)])
    assert addon_owner.refusal(config_dir, NAME, NAME, run=run) is None
    # Another core project: another installation. Without a readable name: not known as ours.
    (old / ".env").write_text("COMPOSE_PROJECT_NAME='papaia-c'\n", encoding="utf-8")
    assert addon_owner.refusal(config_dir, NAME, NAME, run=run) is not None
    (old / ".env").unlink()
    assert addon_owner.refusal(config_dir, NAME, NAME, run=run) is not None
    # A file without the key is the default environment.
    (old / ".env").write_text("OTHER=1\n", encoding="utf-8")
    assert addon_owner.refusal(config_dir, NAME, NAME, run=run) is not None
    _env(config_dir, "papaia")
    assert addon_owner.refusal(config_dir, NAME, NAME, run=run) is None


def test_a_refused_install_names_a_way_out(setup, tmp_path):
    _, config_dir = setup("papaia-b")
    other = tmp_path / "other-config"
    other.mkdir()
    run = _docker([_row("wiki-app-1", other)])
    assert "setup --env" in addon_owner.refusal(config_dir, NAME, NAME, install=True, run=run)
    deployment.record_project(config_dir, NAME, NAME)
    problem = addon_owner.refusal(config_dir, NAME, NAME, install=True, run=run)
    assert f"addon forget {NAME}" in problem


# ── uninstall and install again ──────────────────────────────────────────────


def _uninstall(repo_root: Path, config_dir: Path, name: str = NAME) -> None:
    assert cli_addon.cmd_addon_uninstall(argparse.Namespace(
        config_dir=str(config_dir), repo_root=str(repo_root), name=name, purge_data=False)) == 0


@pytest.mark.parametrize("core", ["papaia", "papaia-b"])
def test_an_add_on_without_settings_finds_its_volumes_again(setup, addon, core):
    """Without `.env.example` it leaves no `.env`: its kept volumes looked like another
    installation's, and the message told the operator to delete them."""
    repo_root, config_dir = setup(core)
    (addon / ".env.example").unlink()
    project = _install(repo_root, config_dir, addon)
    shutil.rmtree(config_dir / "addons" / NAME, ignore_errors=True)
    _uninstall(repo_root, config_dir)
    run = _docker([], f"{project}\t{project}_data\n")
    assert deployment.new_addon_project(config_dir, NAME) == project
    assert addon_owner.refusal(config_dir, NAME, project, install=True, run=run) is None
    assert _install(repo_root, config_dir, addon) == project


def test_the_uninstall_replaces_a_project_recorded_before(setup, addon):
    repo_root, config_dir = setup("papaia-b")
    assert _install(repo_root, config_dir, addon) == f"papaia-b-{NAME}"
    deployed = deployment.load(config_dir)
    deployed["addons"][0]["project"] = NAME  # by the operator, back to the volumes it had
    deployment.save(config_dir, deployed)
    _uninstall(repo_root, config_dir)
    assert _install(repo_root, config_dir, addon) == NAME


def test_an_add_on_of_an_earlier_core_keeps_its_directory_unless_it_was_shared(
    setup, addon, tmp_path
):
    repo_root, config_dir = setup("papaia")
    moved = addon.rename(addon.parent / "papaia-addon")
    twin = {"name": "twin", "path": str(tmp_path / "twin" / "papaia-addon"), "active": False}
    for others, project in (([], "papaia-addon"), ([twin], NAME)):
        deployed = deployment.load(config_dir)
        deployed["addons"] = [{"name": NAME, "path": str(moved), "active": True}, *others]
        deployment.save(config_dir, deployed)
        _uninstall(repo_root, config_dir)
        assert deployment.new_addon_project(config_dir, NAME) == project
