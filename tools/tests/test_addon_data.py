"""Data an add-on keeps in the directory of its version (lib/addon_data.py, #778).

Two versions of one add-on in directories of their own, mounted like Paperless: three data
folders by a relative default, each with a variable. Covered: `addon upgrade` and `addon
install --path` refuse before anything changes, the steps they print lead to an upgrade that
keeps the data, and the upgrade plan, `addon rollback`, `addon uninstall` and `doctor` name
files that a version left behind.
"""

from __future__ import annotations

import argparse
import json
import re
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml
from jsonschema import Draft202012Validator

from lib import addon_data, addon_upgrade, backup, cli_addon, common, doctor, envtree

FIXTURES = Path(__file__).parent / "fixtures"
SCHEMA = json.loads(
    (Path(__file__).resolve().parents[1] / "schemas" / "addon-upgrade.schema.json").read_text(
        "utf-8"
    )
)
NAME = "paperless"
FOLDERS = {"MEDIA_DIRECTORY": "media", "EXPORT_DIRECTORY": "export", "CONSUME_DIRECTORY": "consume"}

# The gate is what `addon install paperless` asks of every version (lib/paperless_gate.py).
GATE = """\
services:
  paperless-gate:
    image: stub
    network_mode: service:paperless
"""
COMPOSE = GATE + """\
  paperless:
    image: stub
    volumes:
      - data:/usr/src/paperless/data
      - ${MEDIA_DIRECTORY:-./data/media}:/usr/src/paperless/media
      - ${EXPORT_DIRECTORY:-./data/export}:/usr/src/paperless/export
      - ${CONSUME_DIRECTORY:-./data/consume}:/usr/src/paperless/consume
      - ./gate:/etc/gate:ro
volumes:
  data:
"""

posix = pytest.mark.skipif(sys.platform != "linux", reason="the printed commands are for Linux")


def _args(world: dict, **fields) -> argparse.Namespace:
    base = {"config_dir": str(world["config"]), "repo_root": str(world["repo"]), "name": NAME}
    return argparse.Namespace(**{**base, **fields})


def _plan(world: dict, path: Path | None = None, **fields) -> int:
    fields = {"force": False, "json": False, "answers_file": None, "answers_out": None, **fields}
    return cli_addon.cmd_addon_upgrade_plan(
        _args(world, path=str(path or world["v2"]), **fields)
    )


def _apply(world: dict, path: Path | None = None) -> int:
    return cli_addon.cmd_addon_upgrade_apply(
        _args(world, path=str(path or world["v2"]), force=False,
              answers_file=str(world["answers"]), restore_point=None)
    )


def _install(world: dict, path: Path | None, **fields) -> int:
    return cli_addon.cmd_addon_install(
        _args(world, path=str(path) if path else None, version=None,
              **{"force": False, **fields})
    )


def _entry(world: dict) -> dict:
    deployed = yaml.safe_load((world["config"] / "deployment.yaml").read_text("utf-8"))
    return next(a for a in deployed["addons"] if a["name"] == NAME)


def _state(world: dict) -> tuple:
    """Everything a refusal must leave alone: the registration, the bundle, both versions."""
    return (
        (world["config"] / "deployment.yaml").read_bytes(),
        (world["config"] / "addons" / NAME / ".env").read_bytes(),
        sorted(
            (str(p.relative_to(world["tmp"])), p.read_bytes() if p.is_file() else b"")
            for version in (world["v1"], world["v2"])
            for p in version.rglob("*")
        ),
    )


def _set(world: dict, **values: str) -> None:
    common.write_env_file(world["config"] / "addons" / NAME / ".env", values)


def _start(world: dict, version: str = "v1") -> None:
    """What `addon start` does to the version's directory: the `.env` from the bundle, and
    Docker creates each folder that is missing."""
    shutil.copy(world["config"] / "addons" / NAME / ".env", world[version] / ".env")
    env = common.parse_env_file(world[version] / ".env")
    for bind in backup.addon_bind_sources(world[version], env, world["config"]):
        bind.path.mkdir(parents=True, exist_ok=True)


def _document(folder: Path, name: str = "0000001.pdf", text: str = "an old document") -> Path:
    path = folder / "documents" / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


@pytest.fixture
def world(tmp_path, repo_root, config_dir) -> dict:
    """v1 installed and started once, with one document; v2 next to it."""
    envtree.init(config_dir, repo_root, env_name="papaia")
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    common.write_env_file(config_dir / ".env", {"PAPAIA_WORKSPACE_DIR": str(workspace)})
    made: dict = {"tmp": tmp_path, "repo": repo_root, "config": config_dir, "ws": workspace}
    for version, fixture in (("v1", "addon-paperless"), ("v2", "addon-paperless-v2")):
        made[version] = tmp_path / version / NAME
        shutil.copytree(FIXTURES / fixture, made[version])
        (made[version] / "docker-compose.yml").write_text(COMPOSE, encoding="utf-8")
        (made[version] / "gate").mkdir()
        (made[version] / "gate" / "nginx.conf").write_text("# shipped\n", encoding="utf-8")
    answers = tmp_path / "answers"
    answers.write_text("PAPERLESS_ADMIN_MAIL=ops@example.org\n", encoding="utf-8")
    answers.chmod(0o600)
    made["answers"] = answers
    assert _install(made, made["v1"]) == 0
    _start(made)
    made["document"] = _document(made["v1"] / "data" / "media")
    return made


# ── the refusal ──────────────────────────────────────────────────────────────


def test_an_upgrade_is_refused_while_the_version_holds_data_and_changes_nothing(world, capsys):
    before = _state(world)
    capsys.readouterr()

    assert _plan(world, answers_file=str(world["answers"]),
                 answers_out=str(world["tmp"] / "out")) == 2

    err = capsys.readouterr().err
    for variable, folder in FOLDERS.items():
        assert f"{world['v1'] / 'data' / folder} ({variable}" in err
    assert str(world["config"] / "addons" / NAME / ".env") in err
    assert f"papaia-ctl addon stop {NAME}" in err
    assert f"papaia-ctl addon upgrade {NAME} --path={world['v2']}" in err
    assert not (world["tmp"] / "out").exists()
    assert _state(world) == before


def test_the_plan_for_machines_is_printed_with_the_folders_and_blocked(world, capsys):
    capsys.readouterr()

    assert _plan(world, json=True) == 2

    plan = json.loads(capsys.readouterr().out)
    assert not list(Draft202012Validator(SCHEMA).iter_errors(plan))
    assert plan["blocked"] is True
    assert plan["data"]["blocking"] == [
        {"path": str(world["v1"] / "data" / "media"), "variable": "MEDIA_DIRECTORY",
         "files": True},
        {"path": str(world["v1"] / "data" / "export"), "variable": "EXPORT_DIRECTORY",
         "files": False},
        {"path": str(world["v1"] / "data" / "consume"), "variable": "CONSUME_DIRECTORY",
         "files": False},
    ]
    assert "addon stop" in plan["data"]["message"]
    assert plan["compat"]["status"] == "OK"


def test_the_text_plan_says_it_too(world, capsys):
    capsys.readouterr()
    assert _plan(world) == 2
    assert "Data in the directory of the installed version (3 folder(s)): REFUSED" in (
        capsys.readouterr().out
    )


def test_force_does_not_get_past_it(world):
    assert _plan(world, force=True) == 2


def test_the_apply_step_checks_again(world, capsys):
    before = _state(world)
    assert _apply(world) == 2
    assert "MEDIA_DIRECTORY" in capsys.readouterr().err
    assert _state(world) == before


def test_an_empty_folder_counts(world, capsys):
    """A network share or a scanner can still point at the old consume folder."""
    shutil.rmtree(world["v1"] / "data" / "media")
    shutil.rmtree(world["v1"] / "data" / "export")
    capsys.readouterr()

    assert _plan(world) == 2

    err = capsys.readouterr().err
    assert f"{world['v1'] / 'data' / 'consume'} (CONSUME_DIRECTORY, empty)" in err
    assert "MEDIA_DIRECTORY" not in err


def test_the_folder_above_them_does_not_count(world):
    """Only what the compose file mounts: an empty `data/` left after the move is nothing."""
    for folder in FOLDERS.values():
        shutil.rmtree(world["v1"] / "data" / folder)
    assert (world["v1"] / "data").is_dir()
    assert _plan(world) == 0


def test_an_upgrade_in_the_same_directory_is_not_refused(world):
    assert _plan(world, world["v1"]) == 0


def test_a_variable_that_was_set_but_not_applied_does_not_hide_the_folder(world, capsys):
    """Set in the bundle, the folder not moved and the add-on not restarted: its containers
    still write to the folder in the version's directory."""
    _set(world, MEDIA_DIRECTORY=str(world["ws"] / "media"),
         EXPORT_DIRECTORY=str(world["ws"] / "export"),
         CONSUME_DIRECTORY=str(world["ws"] / "consume"))
    capsys.readouterr()

    assert _plan(world) == 2
    assert str(world["v1"] / "data" / "media") in capsys.readouterr().err


def test_an_absolute_path_into_the_version_directory_is_refused(world):
    _set(world, MEDIA_DIRECTORY=str(world["v1"] / "data" / "media"))
    _start(world)
    assert _plan(world) == 2


def test_a_folder_next_to_the_version_is_refused_when_the_path_is_relative(world, capsys):
    """`../shared` is another folder from another directory."""
    for folder in FOLDERS.values():
        shutil.rmtree(world["v1"] / "data" / folder)
    _set(world, MEDIA_DIRECTORY="../shared", EXPORT_DIRECTORY=str(world["ws"] / "e"),
         CONSUME_DIRECTORY=str(world["ws"] / "c"))
    _start(world)
    capsys.readouterr()

    assert _plan(world) == 2
    assert str(world["tmp"] / "v1" / "shared") in capsys.readouterr().err


@posix
def test_the_printed_steps_lead_to_an_upgrade_that_keeps_the_documents(world, capsys):
    capsys.readouterr()
    assert _plan(world) == 2
    err = capsys.readouterr().err

    commands = [line.strip() for line in err.splitlines() if line.strip().startswith("sudo ")]
    assert len(commands) == 4
    for command in commands:
        subprocess.run(shlex.split(command)[1:], check=True)
    values = dict(re.findall(r"^\s+([A-Z_]+_DIRECTORY)=(.+)$", err, re.M))
    assert set(values) == set(FOLDERS)
    _set(world, **values)
    _start(world)

    assert _plan(world) == 0
    assert _apply(world) == 0
    env = common.parse_env_file(world["v2"] / ".env")
    media = next(
        b.path for b in backup.addon_bind_sources(world["v2"], env, world["config"])
        if b.variable == "MEDIA_DIRECTORY"
    )
    assert media == world["ws"] / "addon-data" / NAME / "media"
    assert (media / "documents" / "0000001.pdf").read_text("utf-8") == "an old document"
    assert not (world["v2"] / "data").exists()
    assert _entry(world)["path"] == str(world["v2"])


@posix
def test_the_printed_move_does_not_nest_into_a_folder_docker_made_already(world, capsys):
    """The variable set and the add-on started before the move: the new place exists."""
    new = world["ws"] / "addon-data" / NAME / "media"
    new.mkdir(parents=True)
    capsys.readouterr()
    _plan(world)
    line = next(li for li in capsys.readouterr().err.splitlines() if "/data/media " in li
                and "sudo mv" in li)

    subprocess.run(shlex.split(line)[1:], check=True)

    assert (new / "documents" / "0000001.pdf").is_file()
    assert not (new / "media").exists()


def test_the_variable_may_wait_for_the_next_start(world):
    """Moved and set, but not started again: the upgrade writes the new `.env`."""
    target = world["ws"] / "addon-data" / NAME
    target.mkdir(parents=True)
    for variable, folder in FOLDERS.items():
        shutil.move(world["v1"] / "data" / folder, target / folder)
        _set(world, **{variable: str(target / folder)})
    assert _plan(world) == 0


def test_without_a_workspace_the_steps_name_the_directory_of_the_checkout(world):
    for value in ("", "/srv/papaia/workspace"):
        common.write_env_file(world["config"] / ".env", {"PAPAIA_WORKSPACE_DIR": value})
        assert addon_data.suggested_root(NAME, world["config"], world["repo"]) == (
            world["repo"].resolve().parent / "addon-data" / NAME
        )


# ── a folder without a variable ──────────────────────────────────────────────


def _without_variable(world: dict) -> None:
    for version in ("v1", "v2"):
        (world[version] / "docker-compose.yml").write_text(
            f"{GATE}  paperless:\n    image: stub\n    volumes:\n      - ./conf:/conf\n",
            encoding="utf-8",
        )
        (world[version] / "conf").mkdir()
        (world[version] / "conf" / "app.ini").write_text("shipped\n", encoding="utf-8")


def test_a_writable_folder_the_new_version_ships_as_well_is_not_data(world):
    _without_variable(world)
    assert _plan(world) == 0


def test_a_file_the_new_version_does_not_have_is_data(world, capsys):
    _without_variable(world)
    (world["v1"] / "conf" / "app.db").write_text("rows", encoding="utf-8")
    capsys.readouterr()

    assert _plan(world) == 2

    err = capsys.readouterr().err
    assert f"No variable moves {world['v1'] / 'conf'}" in err
    assert "sudo mv" not in err
    shutil.copy(world["v1"] / "conf" / "app.db", world["v2"] / "conf")
    assert _plan(world) == 0


# ── registering another directory with `addon install` ───────────────────────


@pytest.mark.parametrize("active", [True, False])
def test_install_over_a_registration_is_refused_the_same_way(world, capsys, active):
    deployed = yaml.safe_load((world["config"] / "deployment.yaml").read_text("utf-8"))
    next(a for a in deployed["addons"] if a["name"] == NAME)["active"] = active
    (world["config"] / "deployment.yaml").write_text(yaml.safe_dump(deployed), encoding="utf-8")
    before = _state(world)
    capsys.readouterr()

    assert _install(world, world["v2"], force=True) == 2

    err = capsys.readouterr().err
    assert "MEDIA_DIRECTORY" in err
    assert f"papaia-ctl addon install {NAME} --path={world['v2']}" in err
    assert _state(world) == before


def test_installing_the_registered_directory_again_is_fine(world):
    assert _install(world, world["v1"]) == 0
    assert _install(world, None) == 0


# ── files a version left behind ──────────────────────────────────────────────


@pytest.fixture
def left(world) -> dict:
    """An upgrade from before this check: the documents stayed in v1, v2 runs with folders of
    its own, and v3 is the next version."""
    kept = {folder: world["v1"] / "data" / folder for folder in FOLDERS.values()}
    aside = world["tmp"] / "aside"
    shutil.move(world["v1"] / "data", aside)
    assert _apply(world) == 0
    shutil.move(aside, world["v1"] / "data")
    _start(world, "v2")
    world["v3"] = world["tmp"] / "v3" / NAME
    shutil.copytree(world["v2"], world["v3"], ignore=shutil.ignore_patterns("data", ".env"))
    world["kept"] = kept
    return world


def test_the_plan_names_the_files_in_the_previous_version(left, capsys):
    capsys.readouterr()
    assert _plan(left, left["v3"], json=True) == 2
    out, err = capsys.readouterr()

    warnings = json.loads(out)["data"]["warnings"]
    assert len(warnings) == 1
    assert str(left["kept"]["media"]) in warnings[0]
    assert "Do not delete" in warnings[0]
    # Empty folders of the version before hold nothing to lose.
    assert str(left["kept"]["export"]) not in warnings[0]
    assert f"WARNING: {warnings[0]}" in err


def test_files_that_were_brought_over_are_not_left_behind(left):
    shutil.copytree(left["kept"]["media"], left["v2"] / "data" / "media", dirs_exist_ok=True)
    assert addon_data.warnings(NAME, _entry(left), left["v2"], left["v1"], left["config"]) == []


def test_files_the_version_no_longer_reads_are_named(world):
    """The variable set and applied, the folder never moved."""
    _set(world, MEDIA_DIRECTORY=str(world["ws"] / "media"))
    _start(world)
    found = addon_data.warnings(NAME, _entry(world), world["v1"], None, world["config"])
    assert len(found) == 1
    assert str(world["v1"] / "data" / "media") in found[0]


def test_a_rollback_warns_about_the_files_of_the_newer_version_and_goes_on(left, capsys):
    new = _document(left["v2"] / "data" / "media", "0000002.pdf")
    capsys.readouterr()

    assert cli_addon.cmd_addon_rollback_plan(_args(left, force=False)) == 0

    out, err = capsys.readouterr()
    assert str(new.parents[1]) in err
    # Standard output is read by bash, one KEY<TAB>value line each.
    assert all("\t" in line for line in out.splitlines())


def test_a_rollback_after_the_move_says_nothing(left, capsys):
    for variable, folder in FOLDERS.items():
        _set(left, **{variable: str(left["ws"] / folder)})
    _start(left, "v2")
    _document(left["ws"] / "media", "0000002.pdf")
    capsys.readouterr()
    assert cli_addon.cmd_addon_rollback_plan(_args(left, force=False)) == 0
    assert "WARNING" not in capsys.readouterr().err


def test_uninstall_names_the_folders_it_leaves(world, capsys):
    capsys.readouterr()
    assert cli_addon.cmd_addon_uninstall(_args(world, purge_data=False)) == 0
    err = capsys.readouterr().err
    assert str(world["v1"] / "data" / "media") in err
    assert world["document"].is_file()


# ── doctor ───────────────────────────────────────────────────────────────────


def _doctor(world: dict) -> doctor.CheckResult:
    check = dict(doctor.CHECKS)["addon_data"]
    return check(
        doctor.Context(world["config"], world["repo"], run=None, probes=None, now=None)
    )


def test_doctor_warns_about_the_running_add_on(world):
    found = _doctor(world)
    assert found.status == doctor.WARN
    assert str(world["v1"] / "data" / "media") in found.summary
    assert "addon upgrade" in found.summary


def test_doctor_names_the_files_in_the_previous_version(left):
    found = _doctor(left)
    assert found.status == doctor.WARN
    assert str(left["kept"]["media"]) in found.summary
    assert "Do not delete" in found.summary


def _moved(world: dict, root: Path) -> None:
    root.mkdir(parents=True)
    for variable, folder in FOLDERS.items():
        shutil.move(world["v1"] / "data" / folder, root / folder)
        _set(world, **{variable: str(root / folder)})
    _start(world)


def test_doctor_passes_once_the_folders_are_moved(world):
    _moved(world, world["ws"] / "addon-data" / NAME)
    found = _doctor(world)
    assert (found.status, found.details["addons"][0]["warnings"]) == (doctor.PASS, [])


def test_doctor_names_a_folder_it_cannot_reach(world):
    """As inside papaia-manager, which mounts three directories of the host only."""
    _moved(world, world["tmp"] / "elsewhere")
    shutil.move(world["tmp"] / "elsewhere", world["tmp"] / "unseen")
    found = _doctor(world)
    assert found.status == doctor.WARN
    assert str(world["tmp"] / "elsewhere" / "media") in found.summary
    assert "NOT in a backup" in found.summary


def test_doctor_names_what_the_newest_restore_point_lacks(world):
    """A scheduled backup in papaia-manager warns where nobody reads it; doctor on the host
    sees the folder and would find nothing wrong."""
    _moved(world, world["tmp"] / "elsewhere")
    target = world["tmp"] / "backups"
    target.mkdir()
    common.write_env_file(world["config"] / ".env", {"PAPAIA_BACKUP_DIR": str(target)})
    media = str(world["tmp"] / "elsewhere" / "media")
    old = {"id": "old", "created_at": "2026-12-01T00:00:00Z", "result": "ok", "addons": [NAME],
           "missing_dirs": [{"addon": NAME, "path": media}]}
    backup.save_index(target, {"version": 1, "backups": [old]})
    assert _doctor(world).status == doctor.WARN
    assert "restore point old" in _doctor(world).summary

    new = {"id": "new", "created_at": "2026-12-02T00:00:00Z", "result": "ok", "addons": [NAME]}
    backup.save_index(target, {"version": 1, "backups": [old, new]})
    assert _doctor(world).status == doctor.PASS


def test_the_next_upgrade_is_refused_until_the_second_version_is_cleared_too(left):
    assert _plan(left, left["v3"]) == 2
    assert addon_upgrade.SCHEMA_VERSION == 1
