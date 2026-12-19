"""`restore --restart-clean` keeps the volume an add-on names as the copy of its erasure journal.

Without a journal at the backup target that copy is all that says what was deleted in the
add-on. The add-on names its volume with the label `de.fidonis.erasure.volume` on the service
of its `erasure-replay` action; its containers and its other volumes go as before.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from lib import cli, deployment, erasure_targetless

TOOLS = Path(__file__).resolve().parents[1]
BACKUP_SH = TOOLS / "lib" / "sh" / "backup.sh"
ADDON_SH = TOOLS / "lib" / "sh" / "addon.sh"
LIFECYCLE_SH = TOOLS / "lib" / "sh" / "lifecycle.sh"
BASH = shutil.which("bash")

LABEL = erasure_targetless.VOLUME_LABEL

_HARNESS = r"""
set -euo pipefail
CONFIG_DIR="@CONFIG@"
DEFAULT_CONFIG_DIR="@CONFIG@"
REPO_ROOT="@ROOT@"
COMPOSE_FILE="@ROOT@/src/docker-compose.yml"
info() { echo "INFO: $*"; }
warn() { echo "WARN: $*" >&2; }
error() { echo "ERROR: $*" >&2; }
success() { echo "OK: $*"; }
py_cli() {
    PYTHONPATH="@TOOLS@" "@PYTHON@" -m lib.cli --repo-root "$REPO_ROOT" \
        --config-dir "$CONFIG_DIR" "$@"
}
# Volumes are directories; `docker run` only answers the question whether one holds a file.
docker() {
    echo "docker $*" >> "@LOG@"
    case "$1" in
        volume)
            case "$2" in
                ls)
                    local filter="" name project=""
                    for filter in "$@"; do
                        case "$filter" in
                            name=*) name="${filter#name=}"
                                    ( cd "@VOLUMES@" && ls -d -- *"$name"* 2>/dev/null ) || true ;;
                            label=com.docker.compose.project=*) project="${filter##*=}" ;;
                            label=com.docker.compose.volume=*)
                                    [ ! -d "@VOLUMES@/${project}_${filter##*=}" ] \
                                        || echo "${project}_${filter##*=}" ;;
                        esac
                    done
                    ;;
                rm) rm -rf "@VOLUMES@/$3" ;;
                inspect) [ -d "@VOLUMES@/$3" ] ;;
                create) mkdir -p "@VOLUMES@/$3" ;;
            esac
            ;;
        run)
            local spec=""
            while [ $# -gt 0 ]; do
                [ "$1" != -v ] || spec="${2%%:*}"
                shift
            done
            find "@VOLUMES@/$spec" -type f -size +0 -print -quit
            ;;
    esac
}
source "@ADDON@"
source "@BACKUP@"
source "@LIFECYCLE@"
_topology_mode() { echo single; }
_addon_path() { echo "@ADDONS@/$1"; }
"""


def _compose(labels: object = None, volumes: dict | None = None) -> dict:
    service: dict = {"image": "stub"}
    if labels is not None:
        service["labels"] = labels
    return {
        "services": {"app": {"image": "stub"}, "migrate": service},
        "volumes": volumes if volumes is not None
        else {"db": None, "journal": None, "cache": None},
    }


def _addon(path: Path, compose: dict) -> Path:
    path.mkdir(parents=True)
    (path / "docker-compose.yml").write_text(
        yaml.safe_dump(compose, sort_keys=False), encoding="utf-8")
    (path / "papaia-app.yaml").write_text(
        yaml.safe_dump({
            "name": path.name,
            "actions": {"erasure-replay": {"service": "migrate", "args": ["erasure-replay"]}},
        }),
        encoding="utf-8",
    )
    return path


# ── which volume is which ────────────────────────────────────────────────────


@pytest.mark.parametrize("labels", [{LABEL: "journal"}, [f"{LABEL}=journal"]])
def test_the_named_volume_is_kept_and_the_others_go(tmp_path: Path, labels: object):
    addon = _addon(tmp_path / "flow", _compose(labels, {
        "db": None, "journal": None, "shared": {"external": True},
        "cache": {"name": "flow-cache"}, "tmp": {"name": "${TMP_VOLUME}"},
    }))
    plan = erasure_targetless.journal_volumes(addon, "migrate", "flow")
    assert plan.problem is None
    assert plan.keep == ("journal", "flow_journal")
    assert plan.drop == (("db", "flow_db"), ("cache", "flow-cache"), ("tmp", ""))


def test_an_add_on_without_the_label_has_no_plan(tmp_path: Path):
    addon = _addon(tmp_path / "flow", _compose({"de.fidonis.erasure.local-copy": "1"}))
    assert erasure_targetless.journal_volumes(addon, "migrate", "flow") is None


@pytest.mark.parametrize("manifest", [None, "name: [", "actions: {erasure-replay: broken}"])
def test_an_unreadable_manifest_still_keeps_the_named_volume(
        tmp_path: Path, monkeypatch, manifest):
    addon = _addon(tmp_path / "flow", _compose({LABEL: "journal"}))
    if manifest is None:
        (addon / "papaia-app.yaml").unlink()
    else:
        (addon / "papaia-app.yaml").write_text(manifest, encoding="utf-8")
    monkeypatch.setattr(deployment, "addon_project_of", lambda *args: "flow")
    plan = cli._journal_volumes(tmp_path, tmp_path, "flow", addon)
    assert plan.problem is None
    assert plan.keep == ("journal", "flow_journal")


def test_labels_that_disagree_without_a_manifest_delete_nothing(tmp_path: Path):
    compose = _compose({LABEL: "journal"})
    compose["services"]["app"]["labels"] = {LABEL: "db"}
    addon = _addon(tmp_path / "flow", compose)
    plan = erasure_targetless.journal_volumes(addon, None, "flow")
    assert plan.problem and plan.keep is None and not plan.drop


def test_an_unreadable_manifest_without_the_label_changes_nothing(tmp_path: Path, monkeypatch):
    addon = _addon(tmp_path / "flow", _compose())
    (addon / "papaia-app.yaml").unlink()
    monkeypatch.setattr(deployment, "addon_project_of", lambda *args: "flow")
    assert cli._journal_volumes(tmp_path, tmp_path, "flow", addon) is None


def test_a_label_that_names_no_volume_is_a_problem(tmp_path: Path):
    addon = _addon(tmp_path / "flow", _compose({LABEL: "journals"}))
    plan = erasure_targetless.journal_volumes(addon, "migrate", "flow")
    assert plan.keep is None and "'journals'" in plan.problem


def test_a_compose_file_that_cannot_be_read_is_a_problem(tmp_path: Path):
    addon = _addon(tmp_path / "flow", _compose())
    (addon / "docker-compose.yml").write_text("services: [", encoding="utf-8")
    assert erasure_targetless.journal_volumes(addon, "migrate", "flow").problem


# ── the teardown ─────────────────────────────────────────────────────────────


@pytest.fixture
def stack(tmp_path: Path) -> dict:
    if BASH is None:
        pytest.skip("bash missing")
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "docker-compose.yml").write_text("services: {}\n", encoding="utf-8")
    config = tmp_path / "papaia-config"
    config.mkdir()
    (config / ".env").write_text("COMPOSE_PROJECT_NAME=papaia\n", encoding="utf-8")
    volumes = tmp_path / "volumes"
    for name in ("flow_db", "flow_journal", "flow_cache"):
        (volumes / name).mkdir(parents=True)
        (volumes / name / "data").write_text(name, encoding="utf-8")
    return {"tmp": tmp_path, "repo": repo, "config": config, "volumes": volumes,
            "addons": tmp_path / "addons"}


def _install(stack: dict, compose: dict) -> None:
    path = _addon(stack["addons"] / "flow", compose)
    (stack["config"] / "deployment.yaml").write_text(
        yaml.safe_dump({"addons": [{"name": "flow", "path": str(path), "project": "flow",
                                    "active": True}]}),
        encoding="utf-8",
    )


def _run(stack: dict, body: str) -> tuple[subprocess.CompletedProcess, list[str]]:
    log = stack["tmp"] / "docker.log"
    log.write_text("", encoding="utf-8")
    script = stack["tmp"] / "harness.sh"
    text = _HARNESS
    for key, value in {
        "@CONFIG@": stack["config"].as_posix(), "@ROOT@": stack["repo"].as_posix(),
        "@TOOLS@": TOOLS.as_posix(), "@PYTHON@": Path(sys.executable).as_posix(),
        "@LOG@": log.as_posix(), "@VOLUMES@": stack["volumes"].as_posix(),
        "@ADDONS@": stack["addons"].as_posix(), "@ADDON@": ADDON_SH.as_posix(),
        "@BACKUP@": BACKUP_SH.as_posix(), "@LIFECYCLE@": LIFECYCLE_SH.as_posix(),
    }.items():
        text = text.replace(key, value)
    script.write_text(text + body + "\n", encoding="utf-8", newline="\n")
    done = subprocess.run([BASH, script.as_posix()], capture_output=True, text=True,
                          timeout=120, check=False)
    assert done.returncode == 0, done.stdout + done.stderr
    return done, log.read_text(encoding="utf-8").splitlines()


def _addon_calls(calls: list[str]) -> list[str]:
    """What the teardown did to the add-on: its compose verbs and the volumes it removed."""
    found = []
    for call in calls:
        if call.startswith("docker volume rm "):
            found.append(call.removeprefix("docker "))
        elif call.startswith("docker compose -p flow ") and " config -q" not in call:
            verb = next(word for word in call.split() if word in ("down", "rm"))
            found.append(verb + call.split(f" {verb}", 1)[1])
    return found


def _left(stack: dict) -> list[str]:
    return sorted(path.name for path in stack["volumes"].iterdir())


def test_a_clean_teardown_keeps_the_copy_of_the_journal(stack: dict):
    _install(stack, _compose({LABEL: "journal"}))
    done, calls = _run(stack, '_restore_teardown 1; echo "kept=$_RESTORE_KEPT_VOLUMES"')
    assert _addon_calls(calls) == [
        "rm --stop --force --volumes", "down", "volume rm flow_db", "volume rm flow_cache",
    ]
    assert _left(stack) == ["flow_journal"]
    assert "kept=flow_journal" in done.stdout
    assert "keeping volume flow_journal" in done.stdout
    assert calls[-1].endswith(" down -v")  # the core, as before


def test_without_the_label_every_volume_goes_as_before(stack: dict):
    _install(stack, _compose())
    done, calls = _run(stack, '_restore_teardown 1; echo "kept=$_RESTORE_KEPT_VOLUMES"')
    assert _addon_calls(calls) == ["down -v"]
    assert "kept=\n" in done.stdout


def test_a_label_that_cannot_be_followed_deletes_no_volume(stack: dict):
    _install(stack, _compose({LABEL: "journals"}))
    done, calls = _run(stack, "_restore_teardown 1")
    assert _addon_calls(calls) == ["rm --stop --force --volumes", "down"]
    assert _left(stack) == ["flow_cache", "flow_db", "flow_journal"]
    assert "none of its volumes is deleted" in done.stderr


def test_a_plan_that_cannot_be_made_deletes_no_volume(stack: dict):
    _install(stack, _compose({LABEL: "journal"}))
    _done, calls = _run(
        stack,
        'eval "$(declare -f py_cli | sed \'1s/py_cli/_real_py_cli/\')"\n'
        'py_cli() { [ "$1" != erasure-volumes ] || return 3; _real_py_cli "$@"; }\n'
        "_restore_teardown 1",
    )
    assert _addon_calls(calls) == ["rm --stop --force --volumes", "down"]
    assert _left(stack) == ["flow_cache", "flow_db", "flow_journal"]


def test_a_plain_teardown_does_not_look_at_volumes(stack: dict):
    _install(stack, _compose({LABEL: "journal"}))
    _done, calls = _run(stack, "_restore_teardown 0")
    assert _addon_calls(calls) == ["down"]
    assert _left(stack) == ["flow_cache", "flow_db", "flow_journal"]


# ── the restore of the kept volume ───────────────────────────────────────────


@pytest.mark.parametrize("content, overwritten", [("newer entries", False), ("", True)])
def test_a_kept_volume_is_overwritten_only_when_it_holds_nothing(
    stack: dict, content: str, overwritten: bool
):
    (stack["volumes"] / "flow_journal" / "data").write_text(content, encoding="utf-8")
    snapshot = stack["tmp"] / "snapshot"
    snapshot.mkdir()
    (snapshot / "flow_journal.tar").write_bytes(b"")
    done, calls = _run(
        stack,
        "_docker_hostpath() { echo \"$1\"; }\n"
        "_RESTORE_KEPT_VOLUMES=flow_journal\n"
        f'_restore_artifact "{snapshot.as_posix()}" volume flow_journal.tar flow_journal addon:flow'
        " || true",
    )
    assert ("kept as it is" in done.stdout) is not overwritten
    assert any(call.startswith("docker volume inspect") for call in calls) is overwritten


# ── what rollback warns about ────────────────────────────────────────────────


def test_only_add_ons_without_a_copy_of_their_own_are_named(stack: dict):
    _install(stack, _compose({LABEL: "journal"}))
    deployment = yaml.safe_load((stack["config"] / "deployment.yaml").read_text(encoding="utf-8"))
    other = _addon(stack["addons"] / "studio", _compose())
    deployment["addons"].append({"name": "studio", "path": str(other), "active": True})
    (stack["config"] / "deployment.yaml").write_text(
        yaml.safe_dump(deployment), encoding="utf-8")
    done, _calls = _run(stack, "py_cli erasure-volumes --unnamed")
    assert done.stdout.split() == ["studio"]
