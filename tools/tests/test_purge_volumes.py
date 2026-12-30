"""Which volumes a command that deletes data removes, and what it says about the rest
(lib/purge_volumes.py, `_purge_plan` and `_purge_volumes` in lib/sh/lifecycle.sh).

The shell half runs with a stub of Docker whose volumes are files holding the project their
label names. Its `down -v` behaves like Compose from 5.7 on (`new`: only volumes with the
label of the project) or like an older one (`old`: every declared name, whoever's it is). The
outcome has to be the same with both. test_purge_volumes_docker.py is the same with Docker.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from lib import purge_volumes as pv

TOOLS = Path(__file__).resolve().parents[1]
SH = TOOLS / "lib" / "sh"
BASH = shutil.which("bash")


def _write(path: Path, doc: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")


def _services(volumes: dict, profile: str | None = None) -> dict:
    body: dict = {"image": "stub", "volumes": [f"{key}:/data/{key}" for key in volumes]}
    return {"app": {**body, **({"profiles": [profile]} if profile else {})}}


def _installation(root: Path, addons: dict[str, dict | None], *, inactive: tuple[str, ...] = (),
                  projects: dict[str, str] | None = None) -> None:  # fmt: skip
    """The core `papaia` with the volumes index (profile rag) and store (profile keep), and
    `addons`: name -> its `volumes:`, None without a Compose file."""
    _write(root / "src" / "docker-compose.yml", {"include": ["rag.yml", "keep.yml"]})
    _write(root / "src" / "rag.yml",
           {"services": _services({"index": None}, "rag"), "volumes": {"index": None}})
    _write(root / "src" / "keep.yml",
           {"services": {"keep": _services({"store": None}, "keep")["app"]},
            "volumes": {"store": None}})
    env = "COMPOSE_PROJECT_NAME=papaia\nPAPAIA_PROJECT=papaia\n"
    (root / "config").mkdir(exist_ok=True)
    (root / "config" / ".env").write_text(env, encoding="utf-8")
    (root / "src" / ".env").write_text(env, encoding="utf-8")
    entries = []
    for name, volumes in addons.items():
        path = root / "addons" / name
        path.mkdir(parents=True, exist_ok=True)
        if volumes is not None:
            _write(path / "docker-compose.yml",
                   {"services": _services(volumes), "volumes": volumes})
        entries.append({"name": name, "path": str(path), "active": name not in inactive,
                        "project": (projects or {}).get(name, name)})
    _write(root / "config" / "deployment.yaml", {"addons": entries})


def _plan(root: Path, rows: list[tuple[str, str]], **scope: object) -> dict[str, str]:
    listing = "".join(f"{label}\t{name}\n" for label, name in rows)
    return {name: kind for kind, name, _why in
            pv.plan(root / "config", root, listing, **scope)}  # type: ignore[arg-type]


# ── who a volume belongs to ──────────────────────────────────────────────────


def test_what_the_add_on_declares_goes_with_and_without_the_label(tmp_path: Path):
    _installation(tmp_path, {"flow": {
        "db": None, "cache": None, "shared": {"external": True},
        "federation": {"name": "${PAPAIA_PROJECT:-papaia}-flow-federation"},
        "loose": {"name": "loose-data"}, "named": {"name": "named-data"},
    }})
    assert _plan(tmp_path, [
        ("flow", "flow_db"), ("", "flow_cache"), ("", "papaia-flow-federation"),
        # Named by hand: only the label can say whose it is.
        ("", "loose-data"), ("flow", "named-data"),
        # External, whatever its label.
        ("", "shared"), ("flow", "shared"),
        # Of an earlier version of the add-on: the label says so. Without one, nobody does.
        ("flow", "flow_old"), ("", "flow_unknown"),
        ("other", "other_db"), ("", "something"), ("papaia", "papaia_index"),
    ], addon="flow") == {
        "flow_db": "DROP", "flow_cache": "DROP", "papaia-flow-federation": "DROP",
        "loose-data": "KEEP", "named-data": "DROP", "flow_old": "DROP", "flow_unknown": "NOTE",
    }


def test_the_label_of_another_project_wins_over_the_name(tmp_path: Path):
    _installation(tmp_path, {"flow": {"db": None}})
    assert _plan(tmp_path, [("elsewhere", "flow_db")], addon="flow") == {"flow_db": "KEEP"}


@pytest.mark.parametrize("inactive", [(), ("data",)])
@pytest.mark.parametrize("theirs", [
    {"mine": {"external": True, "name": "flow_db"}}, {"mine": {"name": "flow_db"}}])
def test_a_volume_another_add_on_names_stays(tmp_path: Path, theirs: dict, inactive: tuple):
    _installation(tmp_path, {"flow": {"db": None}, "data": theirs}, inactive=inactive)
    for label in ("flow", ""):
        assert _plan(tmp_path, [(label, "flow_db")], addon="flow") == {"flow_db": "KEEP"}


def test_a_volume_the_core_declares_stays(tmp_path: Path):
    _installation(tmp_path, {"flow": {"index": {"name": "papaia_index"}}})
    for label in ("papaia", "flow", ""):
        assert _plan(tmp_path, [(label, "papaia_index")], addon="flow") == {"papaia_index": "KEEP"}


def test_add_ons_that_share_a_project_lose_only_their_own(tmp_path: Path):
    """Add-ons an earlier core installed can have the same project (deployment.addon_project).
    The purge of one can succeed, and says nothing about the data of the other."""
    both = {"flow": "papaia-addon", "data": "papaia-addon"}
    _installation(tmp_path, {"flow": {"flow-db": None}, "data": {"data-db": None}}, projects=both)
    rows = [("papaia-addon", f"papaia-addon_{key}") for key in ("flow-db", "data-db", "old")]
    assert _plan(tmp_path, rows, addon="flow") == {
        "papaia-addon_flow-db": "DROP", "papaia-addon_data-db": "SKIP",
        "papaia-addon_old": "LEFT"}


def test_the_kept_data_of_an_uninstalled_neighbour_stays(tmp_path: Path):
    """`data` was uninstalled without --purge-data: nothing declares its volumes any more."""
    _installation(tmp_path, {"flow": {"flow-db": None}}, projects={"flow": "papaia-addon"})
    rows = [("papaia-addon", f"papaia-addon_{key}") for key in ("flow-db", "data-db")]
    assert _plan(tmp_path, rows, addon="flow") == {
        "papaia-addon_flow-db": "DROP", "papaia-addon_data-db": "LEFT"}
    # Without its Compose file the purge cannot tell them apart, and must not succeed.
    (tmp_path / "addons" / "flow" / "docker-compose.yml").unlink()
    assert set(_plan(tmp_path, rows, addon="flow").values()) == {"KEEP"}


def test_a_neighbour_that_cannot_be_read_counts_as_a_user_of_its_own_names(tmp_path: Path):
    _installation(tmp_path, {"flow": {"db": None}, "data": None},
                  projects={"flow": "papaia-addon", "data": "papaia-addon"})
    assert _plan(tmp_path, [("papaia-addon", "papaia-addon_db")], addon="flow") == {
        "papaia-addon_db": "KEEP"}


def test_without_its_compose_file_only_the_label_counts(tmp_path: Path):
    _installation(tmp_path, {"flow": None})
    assert _plan(tmp_path, [("flow", "flow_db"), ("", "flow_cache")], addon="flow") == {
        "flow_db": "DROP", "flow_cache": "KEEP"}


def test_the_overrides_of_the_add_on_count_too(tmp_path: Path):
    _installation(tmp_path, {"flow": {"db": None}})
    override = tmp_path / "config" / "overrides" / "addons" / "docker-compose.flow-x.override.yml"
    override.parent.mkdir(parents=True)
    override.write_text("volumes:\n  extra: {}\n  db: !override {name: flow-moved}\n",
                        encoding="utf-8")
    assert _plan(tmp_path, [("", "flow_extra"), ("", "flow-moved")], addon="flow") == {
        "flow_extra": "DROP", "flow-moved": "DROP"}


def test_the_core_goes_whole_or_by_profile(tmp_path: Path):
    _installation(tmp_path, {"flow": {"index": {"external": True, "name": "papaia_index"}}})
    rows = [("", "papaia_index"), ("papaia", "papaia_store"), ("papaia", "papaia_old"),
            ("", "papaia_handmade"), ("flow", "flow_db")]
    assert _plan(tmp_path, rows) == {
        "papaia_index": "DROP", "papaia_store": "DROP", "papaia_old": "DROP",
        "papaia_handmade": "NOTE"}
    assert _plan(tmp_path, rows, profiles={"rag"}) == {"papaia_index": "DROP"}
    assert _plan(tmp_path, [("other", "papaia_index")], profiles={"rag"}) == {
        "papaia_index": "KEEP"}


@pytest.mark.parametrize("damage", ["no env", "two projects", "bad project", "unknown add-on",
                                    "unknown name", "deployment"])
def test_what_cannot_be_told_removes_nothing(tmp_path: Path, damage: str):
    name = {"name": "${X:?}"} if damage == "unknown name" else {}
    _installation(tmp_path, {"flow": {"db": name}})
    addon = "flow"
    if damage == "no env":
        (tmp_path / "config" / ".env").unlink()
        (tmp_path / "src" / ".env").unlink()
    elif damage == "two projects":
        (tmp_path / "src" / ".env").write_text("COMPOSE_PROJECT_NAME=papaia-b\n", encoding="utf-8")
    elif damage == "bad project":
        for env in ("config", "src"):
            (tmp_path / env / ".env").write_text("COMPOSE_PROJECT_NAME=a b\n", encoding="utf-8")
    elif damage == "unknown add-on":
        addon = "data"
    elif damage == "deployment":
        (tmp_path / "config" / "deployment.yaml").write_text("addons: [", encoding="utf-8")
    with pytest.raises(pv.PurgeError):
        pv.plan(tmp_path / "config", tmp_path, "\tflow_db\n", addon=addon)


def test_the_labels_of_a_restored_volume(tmp_path: Path):
    _installation(tmp_path, {
        "flow": {"db": None, "fed": {"name": "${PAPAIA_PROJECT}-fed"}, "ext": {"external": True},
                 "twice": {"name": "twice"}},
        "data": {"twice": {"name": "twice"}}})

    def labels(name: str) -> list[str]:
        return list(pv.labels(tmp_path / "config", tmp_path, name).values())

    assert labels("flow_db") == ["flow", "db"]
    assert labels("papaia-fed") == ["flow", "fed"]
    assert labels("papaia_index") == ["papaia", "index"]
    # Not declared (any more), external, or declared by two: no guess.
    assert labels("flow_old") == labels("ext") == labels("twice") == []


# ── the commands ─────────────────────────────────────────────────────────────

_HARNESS = r"""
set -euo pipefail
CONFIG_DIR="@ROOT@/config"
DEFAULT_CONFIG_DIR="@ROOT@/config"
REPO_ROOT="@ROOT@"
COMPOSE_FILE="@ROOT@/src/docker-compose.yml"
BACKUP_IMAGE="unused"
info() { echo "INFO: $*"; }
warn() { echo "WARN: $*" >&2; }
error() { echo "ERROR: $*" >&2; }
success() { echo "OK: $*"; }
usage() { echo USAGE; }
is_tty() { return 1; }
py_cli() {
    echo "py_cli $*" >> "@LOG@"
    case "$1" in
        addon-path) echo "@ROOT@/addons/${2#--name=}" ;;
        addon-project) echo "${2#--name=}" ;;
        active-addons) echo flow ;;
        purge-volumes|volume-labels)
            PYTHONPATH="@TOOLS@" "@PYTHON@" -m lib.cli --repo-root "$REPO_ROOT" \
                --config-dir "$CONFIG_DIR" "$@" ;;
    esac
}
docker() {
    echo "docker $*" >> "@LOG@"
    local name project=""
    case "$1 $2" in
        "volume ls")
            [ -z "${STUB_DOWN:-}" ] || return 1
            for name in "@VOLUMES@"/*; do
                [ ! -e "$name" ] || printf '%s\t%s\n' "$(cat "$name")" "${name##*/}"
            done ;;
        "volume rm")
            case " ${STUB_IN_USE:-} " in *" $3 "*) echo "volume is in use" >&2; return 1 ;; esac
            rm "@VOLUMES@/$3" ;;
        "volume inspect") [ -e "@VOLUMES@/$3" ] ;;
        "volume create") printf '%s' "${5:-}" > "@VOLUMES@/$3" ;;
        "compose "*)
            case " $* " in
                *" config --profiles "*) echo rag; echo keep ;;
                *" config --services "*) echo app ;;
                *" down -v "*|*" down --volumes "*)
                    project=papaia
                    [ "$2" != -p ] || project="$3"
                    for name in ${STUB_DECLARED:-}; do
                        case " ${STUB_IN_USE:-} " in *" $name "*) continue ;; esac
                        [ -e "@VOLUMES@/$name" ] || continue
                        [ "@COMPOSE@" = old ] \
                            || [ "$(cat "@VOLUMES@/$name")" = "$project" ] || continue
                        rm "@VOLUMES@/$name"
                    done ;;
            esac ;;
    esac
}
source "@SH@/addon.sh"
source "@SH@/backup.sh"
source "@SH@/lifecycle.sh"
_topology_mode() { echo single; }
_require_setup_done() { :; }
_addon_uninstall_sync() { :; }
_addon_release_networks() { :; }
_docker_gate_refresh() { :; }
_require_profiles_resolve() { :; }
"""

both = pytest.mark.parametrize("compose", ["new", "old"])
needs_bash = pytest.mark.skipif(BASH is None, reason="bash is not available")


def _run(root: Path, body: str, volumes: dict[str, str], *, compose: str = "new",
         declared: str = "", in_use: str = "", down: str = ""):  # fmt: skip
    store, log = root / "volumes", root / "calls.log"
    store.mkdir(exist_ok=True)
    for name, label in volumes.items():
        (store / name).write_text(label, encoding="utf-8")
    log.write_text("", encoding="utf-8")
    text = _HARNESS
    for key, value in {"@ROOT@": root, "@LOG@": log, "@TOOLS@": TOOLS, "@VOLUMES@": store,
                       "@PYTHON@": Path(sys.executable), "@SH@": SH}.items():
        text = text.replace(key, value.as_posix())
    script = root / "harness.sh"
    script.write_text(
        f'STUB_DECLARED="{declared}"\nSTUB_IN_USE="{in_use}"\nSTUB_DOWN="{down}"\n'
        + text.replace("@COMPOSE@", compose) + body + "\n", encoding="utf-8", newline="\n")
    assert BASH is not None
    done = subprocess.run([BASH, script.as_posix()], capture_output=True, text=True, timeout=120,
                          check=False)
    return done, sorted(path.name for path in store.iterdir()), log.read_text(encoding="utf-8")


UNINSTALL = "cmd_addon_uninstall flow --purge-data"
FLOW = {"db": None, "cache": None}


@needs_bash
@both
def test_a_restored_add_on_is_purged(tmp_path: Path, compose: str):
    _installation(tmp_path, {"flow": FLOW})
    done, left, calls = _run(tmp_path, UNINSTALL, {"flow_db": "", "flow_cache": "flow", "x": ""},
                             compose=compose, declared="flow_db flow_cache")
    assert done.returncode == 0, done.stderr
    assert left == ["x"]
    assert " down -v" in calls and "py_cli addon-uninstall --name=flow --purge-data" in calls
    assert "OK: addon uninstall complete" in done.stdout


@needs_bash
@both
def test_a_volume_in_use_is_named_and_the_add_on_stays_installed(tmp_path: Path, compose: str):
    _installation(tmp_path, {"flow": FLOW})
    done, left, calls = _run(tmp_path, UNINSTALL, {"flow_db": "flow", "flow_cache": ""},
                             compose=compose, declared="flow_db flow_cache", in_use="flow_db")
    assert done.returncode == 3
    assert left == ["flow_db"]
    assert "Volume flow_db is still there with its data" in done.stderr
    assert "docker volume rm flow_db" in done.stderr
    assert "uninstall complete" not in done.stdout
    assert "py_cli addon-uninstall --name" not in calls


@needs_bash
@both
def test_a_volume_of_another_project_is_never_touched(tmp_path: Path, compose: str):
    _installation(tmp_path, {"flow": FLOW})
    done, left, calls = _run(tmp_path, UNINSTALL, {"flow_db": "elsewhere", "flow_cache": ""},
                             compose=compose, declared="flow_db flow_cache")
    assert done.returncode == 3
    assert left == ["flow_db"]
    assert "names the Compose project elsewhere" in done.stderr
    assert "rm --stop --force --volumes" in calls and "down -v" not in calls
    assert "volume rm flow_db" not in calls


@needs_bash
def test_a_volume_nobody_declares_is_named_and_does_not_fail_the_uninstall(tmp_path: Path):
    _installation(tmp_path, {"flow": FLOW})
    done, left, _calls = _run(tmp_path, UNINSTALL, {"flow_unknown": ""}, declared="flow_db")
    assert done.returncode == 0, done.stderr
    assert left == ["flow_unknown"] and "Volume flow_unknown was left alone" in done.stderr


@needs_bash
@both
def test_the_data_of_a_neighbour_in_the_same_project_stays(tmp_path: Path, compose: str):
    _installation(tmp_path, {"flow": FLOW, "data": {"data": None}},
                  projects={"flow": "papaia-addon", "data": "papaia-addon"})
    project = ("py_cli() { case $1 in addon-project) echo papaia-addon ;; "
               '*) _py_cli "$@" ;; esac; }')
    # As with files that do not load: Compose goes by the label and takes every volume.
    done, left, calls = _run(
        tmp_path, 'eval "$(declare -f py_cli | sed \'1s/py_cli/_py_cli/\')"\n'
        f"{project}\n{UNINSTALL}",
        {"papaia-addon_db": "", "papaia-addon_data": "papaia-addon"},
        compose=compose, declared="papaia-addon_db papaia-addon_data")
    assert done.returncode == 0, done.stderr
    assert left == ["papaia-addon_data"]
    assert "papaia-addon_data" not in done.stdout + done.stderr and "down -v" not in calls


@needs_bash
def test_volumes_that_cannot_be_listed_stop_the_purge(tmp_path: Path):
    _installation(tmp_path, {"flow": FLOW})
    done, left, calls = _run(tmp_path, UNINSTALL, {"flow_db": "flow"}, down="1")
    assert done.returncode == 3 and left == ["flow_db"]
    assert " down" not in calls and "None was removed" in done.stderr


@needs_bash
def test_without_purge_data_no_volume_is_looked_at(tmp_path: Path):
    _installation(tmp_path, {"flow": FLOW})
    done, left, calls = _run(tmp_path, "cmd_addon_uninstall flow", {"flow_db": ""})
    assert done.returncode == 0, done.stderr
    assert left == ["flow_db"] and "docker volume" not in calls


@needs_bash
@both
def test_stop_deletes_a_restored_volume_of_the_named_profile_only(tmp_path: Path, compose: str):
    _installation(tmp_path, {})
    stop = "cmd_stop --clean-up --volumes --profiles=rag"
    volumes = {"papaia_index": "", "papaia_store": ""}
    done, left, _calls = _run(tmp_path, stop, volumes, compose=compose, declared="papaia_index")
    assert done.returncode == 0, done.stderr
    assert left == ["papaia_store"]

    for label, in_use in (("", "papaia_index"), ("elsewhere", "")):
        done, left, _calls = _run(tmp_path, stop, {**volumes, "papaia_index": label},
                                  compose=compose, declared="papaia_index", in_use=in_use)
        assert done.returncode == 3 and "stop complete" not in done.stdout
        assert left == ["papaia_index", "papaia_store"]
        assert "Volume papaia_index is still there" in done.stderr


@needs_bash
@both
def test_uninstall_deletes_restored_volumes_of_the_core_and_its_add_ons(
        tmp_path: Path, compose: str):
    _installation(tmp_path, {"flow": FLOW})
    done, left, _calls = _run(
        tmp_path, "cmd_uninstall --clean-up --addons -y",
        {"papaia_index": "", "papaia_store": "papaia", "flow_db": "", "other_db": "other"},
        compose=compose, declared="papaia_index papaia_store flow_db")
    assert done.returncode == 0, done.stderr
    assert left == ["other_db"] and not (tmp_path / "config").exists()


@needs_bash
@pytest.mark.parametrize("volume", ["papaia_index", "flow_db"])
def test_uninstall_keeps_the_configuration_while_data_is_left(tmp_path: Path, volume: str):
    _installation(tmp_path, {"flow": FLOW})
    done, left, _calls = _run(
        tmp_path, "cmd_uninstall --clean-up --addons -y", {"papaia_index": "", "flow_db": ""},
        declared="papaia_index flow_db", in_use=volume)
    assert done.returncode == 1
    assert left == [volume] and f"Volume {volume} is still there" in done.stderr
    assert (tmp_path / "config" / "deployment.yaml").is_file()


@needs_bash
def test_a_restore_creates_volumes_with_the_labels_of_compose(tmp_path: Path):
    _installation(tmp_path, {"flow": FLOW})
    done, left, calls = _run(
        tmp_path, "_restore_create_volume flow_db; _restore_create_volume flow_gone", {})
    assert done.returncode == 0, done.stderr
    assert ("docker volume create flow_db --label com.docker.compose.project=flow "
            "--label com.docker.compose.volume=db\n") in calls
    assert "docker volume create flow_gone\n" in calls
    assert "config-hash" not in calls
